from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from stackwatch import db
from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult
from stackwatch.version_matcher import cvss_to_severity, normalize_version_str


MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_CVRF_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf"

MICROSOFT_KEYWORDS = (
    "microsoft",
    "windows",
    "iis",
    ".net",
    "dotnet",
    "asp.net",
    "sql server",
    "exchange",
    "sharepoint",
    "edge",
    "azure",
    "office",
    "visual studio",
    "powershell",
    "defender",
    "hyper-v",
    "active directory",
)


def is_microsoft_target(target: ModuleTarget) -> bool:
    eco = (target.ecosystem or "").lower()
    if eco in ("microsoft", "windows", "dotnet", ".net", "nuget"):
        return True
    blob = f"{target.vendor} {target.tech_stack} {target.name}".lower()
    return any(kw in blob for kw in MICROSOFT_KEYWORDS)


def _is_fresh(updated_at_iso: str, hours: int) -> bool:
    try:
        dt = datetime.fromisoformat(updated_at_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - dt < timedelta(hours=hours)
    except Exception:
        return False


def _compact_cvrf_doc(doc: dict[str, Any]) -> dict[str, Any]:
    """Extract only product map and vulnerability summaries to keep SQLite cache small and fast."""
    product_map: dict[str, str] = {}
    pt = doc.get("ProductTree") or {}
    for fp in pt.get("FullProductName") or []:
        if isinstance(fp, dict) and fp.get("ProductID") and fp.get("Value"):
            product_map[str(fp["ProductID"])] = str(fp["Value"])

    def _walk_branches(branches: list[Any]) -> None:
        for b in branches:
            if not isinstance(b, dict):
                continue
            for fp in b.get("Items") or []:
                if isinstance(fp, dict) and fp.get("ProductID") and fp.get("Value"):
                    product_map[str(fp["ProductID"])] = str(fp["Value"])
            if b.get("Branches"):
                _walk_branches(b["Branches"])

    if pt.get("Branch"):
        _walk_branches(pt["Branch"] if isinstance(pt["Branch"], list) else [pt["Branch"]])

    vulns: list[dict[str, Any]] = []
    for v in doc.get("Vulnerability") or []:
        if not isinstance(v, dict):
            continue
        cve_id = str(v.get("CVE") or "").upper()
        if not cve_id:
            continue
        title = ""
        if isinstance(v.get("Title"), dict):
            title = str(v["Title"].get("Value") or "")
        notes_text = ""
        for n in v.get("Notes") or []:
            if isinstance(n, dict) and n.get("Type") in (1, 2, "Description", "Summary"):
                notes_text = str(n.get("Value") or "")
                if notes_text:
                    break

        best_score: float | None = None
        best_vec = ""
        for cs in v.get("CVSSScoreSets") or []:
            if isinstance(cs, dict):
                raw_s = cs.get("BaseScore")
                try:
                    fs = float(raw_s) if raw_s is not None else None
                except (TypeError, ValueError):
                    fs = None
                if fs is not None and (best_score is None or fs > best_score):
                    best_score = fs
                    best_vec = str(cs.get("Vector") or "")

        prod_ids: set[str] = set()
        for ps in v.get("ProductStatuses") or []:
            if isinstance(ps, dict):
                for pid in ps.get("ProductID") or []:
                    prod_ids.add(str(pid))

        kb_urls: list[str] = []
        fixed_builds: list[str] = []
        for rem in v.get("Remediations") or []:
            if isinstance(rem, dict):
                if rem.get("URL"):
                    kb_urls.append(str(rem["URL"]))
                if rem.get("FixedBuild"):
                    fixed_builds.append(str(rem["FixedBuild"]))

        cwe = str(v.get("CWE") or "")
        vulns.append(
            {
                "cve_id": cve_id,
                "title": title,
                "description": notes_text,
                "cvss_score": best_score,
                "cvss_vector": best_vec,
                "product_ids": list(prod_ids),
                "kb_urls": kb_urls[:10],
                "fixed_builds": fixed_builds[:10],
                "cwe": cwe,
                "release_id": str((doc.get("DocumentTracking") or {}).get("Identification", {}).get("ID", {}).get("Value", "")),
            }
        )

    return {"products": product_map, "vulns": vulns}


async def _load_recent_msrc_docs(
    client: httpx.AsyncClient,
    db_path: Path,
    cache_hours: int,
    max_releases: int = 2,
) -> list[dict[str, Any]]:
    headers = {"Accept": "application/json"}
    cached_index = db.get_cache(db_path, "msrc_updates_index")
    updates: list[dict[str, Any]]
    if cached_index and _is_fresh(cached_index[1], cache_hours):
        updates = cached_index[0] or []
    else:
        resp = await client.get(MSRC_UPDATES_URL, headers=headers)
        resp.raise_for_status()
        payload = resp.json()
        updates = payload.get("value") if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
        updates.sort(key=lambda u: str(u.get("CurrentReleaseDate") or ""), reverse=True)
        db.set_cache(db_path, "msrc_updates_index", updates[:24])

    docs: list[dict[str, Any]] = []
    for upd in updates[:max_releases]:
        rel_id = str(upd.get("ID") or "")
        if not rel_id:
            continue
        cache_key = f"msrc_cvrf_{rel_id}"
        cached_doc = db.get_cache(db_path, cache_key)
        if cached_doc and _is_fresh(cached_doc[1], cache_hours * 2):
            if cached_doc[0]:
                docs.append(cached_doc[0])
            continue
        doc_resp = await client.get(f"{MSRC_CVRF_URL}/{rel_id}", headers=headers)
        if doc_resp.status_code == 200:
            compact = _compact_cvrf_doc(doc_resp.json())
            db.set_cache(db_path, cache_key, compact)
            docs.append(compact)
    return docs


async def query_msrc(
    client: httpx.AsyncClient,
    target: ModuleTarget,
    db_path: Path,
    cache_hours: int = 12,
) -> SourceQueryResult:
    t0 = time.monotonic()
    if not is_microsoft_target(target):
        return SourceQueryResult(
            source="MSRC v3.0",
            status="skipped",
            message="Non-Microsoft module; MSRC CVRF scan skipped (still used for CVE enrichment if applicable)",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )

    try:
        docs = await _load_recent_msrc_docs(client, db_path, cache_hours=cache_hours, max_releases=2)
        name_low = target.name.lower()
        ver_norm = normalize_version_str(target.version).lower()
        hits_by_cve: dict[str, AdvisoryHit] = {}

        for doc in docs:
            products: dict[str, str] = doc.get("products") or {}
            for v in doc.get("vulns") or []:
                prod_names = [products.get(pid, "") for pid in v.get("product_ids") or []]
                matched_products = [p for p in prod_names if name_low in p.lower()]
                if not matched_products:
                    continue
                if ver_norm and not any(ver_norm in p.lower() for p in matched_products):
                    # If version is major like "8" or "2022", allow substring; otherwise still include as product match
                    major = ver_norm.split(".")[0]
                    if len(major) >= 2 and not any(major in p.lower() for p in matched_products):
                        continue

                cve_id = v["cve_id"]
                score = v.get("cvss_score")
                cwes = [v["cwe"]] if v.get("cwe", "").startswith("CWE-") else []
                refs = [f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"] + list(v.get("kb_urls") or [])
                hits_by_cve[cve_id] = AdvisoryHit(
                    cve_id=cve_id,
                    primary_id=cve_id,
                    source="MSRC v3.0",
                    aliases=[cve_id],
                    summary=v.get("title") or cve_id,
                    description=v.get("description") or v.get("title") or "",
                    severity=cvss_to_severity(score),
                    cvss_score=score,
                    cvss_vector=v.get("cvss_vector") or "",
                    cwe_ids=cwes,
                    fixed_versions=v.get("fixed_builds") or [],
                    match_confidence="range" if ver_norm else "keyword",
                    references=refs,
                    raw_enrichment={"msrc": {"release_id": v.get("release_id", ""), "products": matched_products[:5]}},
                )

        hits = list(hits_by_cve.values())
        return SourceQueryResult(
            source="MSRC v3.0",
            status="ok",
            hits=hits,
            message=f"{len(hits)} Microsoft CVRF advisories matched",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="MSRC v3.0",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )


async def enrich_cve_msrc(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    """Checks MSRC v3.0 updates('{cve_id}') endpoint to see if Microsoft tracks this CVE."""
    try:
        resp = await client.get(
            f"{MSRC_UPDATES_URL}('{cve_id}')",
            headers={"Accept": "application/json"},
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        entries = data.get("value") if isinstance(data, dict) else (data if isinstance(data, list) else [])
        if not entries:
            return None
        return {
            "source": "MSRC v3.0",
            "releases": [e.get("ID") for e in entries if isinstance(e, dict) and e.get("ID")],
            "reference": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}",
        }
    except Exception:
        return None
