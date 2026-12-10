from __future__ import annotations

import time
import urllib.parse
from typing import Any

import httpx

from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult, extract_cve_id
from stackwatch.version_matcher import cvss_to_severity, normalize_version_str


CIRCL_BASE = "https://vulnerability.circl.lu/api"


def _parse_circl_vuln(item: dict[str, Any], target: ModuleTarget) -> AdvisoryHit | None:
    cve_id = ""
    cna = item.get("containers", {}).get("cna", {}) if isinstance(item.get("containers"), dict) else {}
    meta = item.get("cveMetadata") or {}
    if meta.get("cveId"):
        cve_id = str(meta["cveId"]).upper()
    else:
        cve_id = extract_cve_id([str(item.get("id") or "")]) or str(item.get("id") or "")

    if not cve_id:
        return None

    descs = cna.get("descriptions") or []
    desc = ""
    if descs and isinstance(descs, list):
        desc = str(descs[0].get("value") or "")
    elif item.get("summary"):
        desc = str(item.get("summary") or "")

    ver_norm = normalize_version_str(target.version).lower()
    if target.name.lower() not in desc.lower():
        # Check affected list
        affected_str = str(cna.get("affected") or "").lower()
        if target.name.lower() not in affected_str:
            return None
        if ver_norm and ver_norm not in affected_str and ver_norm not in desc.lower():
            return None
    elif ver_norm and ver_norm not in desc.lower() and ver_norm not in str(cna.get("affected") or "").lower():
        return None

    score: float | None = None
    vector = ""
    for m in cna.get("metrics") or []:
        if isinstance(m, dict):
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if isinstance(m.get(k), dict):
                    try:
                        score = float(m[k].get("baseScore"))
                    except (TypeError, ValueError):
                        score = None
                    vector = str(m[k].get("vectorString") or "")
                    break
            if score is not None:
                break

    if score is None and item.get("cvss"):
        try:
            score = float(item["cvss"])
        except (TypeError, ValueError):
            pass

    refs = [str(r.get("url")) for r in (cna.get("references") or []) if isinstance(r, dict) and r.get("url")]

    return AdvisoryHit(
        cve_id=cve_id,
        primary_id=cve_id,
        source="CIRCL Vulnerability-Lookup",
        aliases=[cve_id],
        summary=desc.splitlines()[0][:180] if desc else cve_id,
        description=desc,
        severity=cvss_to_severity(score),
        cvss_score=score,
        cvss_vector=vector,
        match_confidence="keyword",
        published_at=str(meta.get("datePublished") or item.get("Published") or ""),
        modified_at=str(meta.get("dateUpdated") or item.get("Modified") or ""),
        references=refs,
        raw_enrichment={"circl": {"id": cve_id}},
    )


async def query_circl(client: httpx.AsyncClient, target: ModuleTarget) -> SourceQueryResult:
    t0 = time.monotonic()
    vendor = (target.vendor or target.name).strip().lower()
    product = target.name.strip().lower()
    url = f"{CIRCL_BASE}/search/{urllib.parse.quote(vendor, safe='')}/{urllib.parse.quote(product, safe='')}"

    try:
        resp = await client.get(url)
        if resp.status_code == 404:
            return SourceQueryResult(
                source="CIRCL Vulnerability-Lookup",
                status="ok",
                hits=[],
                message="No entries found",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        if resp.status_code == 429:
            return SourceQueryResult(
                source="CIRCL Vulnerability-Lookup",
                status="rate_limited",
                message="HTTP 429 rate limited",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        resp.raise_for_status()
        data = resp.json()
        items = data.get("results") if isinstance(data, dict) else (data if isinstance(data, list) else [])
        hits: list[AdvisoryHit] = []
        for item in (items or [])[:40]:
            if isinstance(item, dict):
                parsed = _parse_circl_vuln(item, target)
                if parsed:
                    hits.append(parsed)
        return SourceQueryResult(
            source="CIRCL Vulnerability-Lookup",
            status="ok",
            hits=hits,
            message=f"{len(hits)} advisories matched",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="CIRCL Vulnerability-Lookup",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )


async def enrich_cve_circl(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    try:
        resp = await client.get(f"{CIRCL_BASE}/vulnerability/{urllib.parse.quote(cve_id, safe='')}")
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict):
            return None
        return {
            "source": "CIRCL Vulnerability-Lookup",
            "id": cve_id,
            "reference": f"https://vulnerability.circl.lu/vuln/{cve_id}",
        }
    except Exception:
        return None
