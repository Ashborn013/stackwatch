from __future__ import annotations

import time
from typing import Any

import httpx

from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult, extract_cve_id
from stackwatch.version_matcher import cvss_to_severity, normalize_version_str


EUVD_SEARCH_URL = "https://euvdservices.enisa.europa.eu/api/search"
EUVD_ENISAID_URL = "https://euvdservices.enisa.europa.eu/api/enisaid"


def _parse_euvd_item(item: dict[str, Any], target: ModuleTarget) -> AdvisoryHit | None:
    enisa_id = str(item.get("id") or "")
    aliases_raw = item.get("aliases") or []
    if isinstance(aliases_raw, str):
        aliases = [a.strip() for a in aliases_raw.replace("\n", " ").split() if a.strip()]
    elif isinstance(aliases_raw, list):
        aliases = [str(a) for a in aliases_raw if a]
    else:
        aliases = []

    cve_id = extract_cve_id([enisa_id, *aliases]) or enisa_id
    if not cve_id:
        return None

    desc = str(item.get("description") or "").strip()
    name_low = target.name.lower()
    ver_norm = normalize_version_str(target.version).lower()

    # Verify the module name & version appear either in affected products or description
    prod_blob = ""
    for p in item.get("enisaIdProduct") or []:
        if isinstance(p, dict):
            prod_name = str((p.get("product") or {}).get("name") or "")
            prod_ver = str(p.get("product_version") or "")
            prod_blob += f" {prod_name} {prod_ver}"

    combined_low = f"{prod_blob} {desc}".lower()
    if name_low not in combined_low:
        return None

    confidence = "range" if (ver_norm and ver_norm in prod_blob.lower()) else "keyword"
    if ver_norm and ver_norm not in combined_low:
        # Don't include unrelated CVEs for the same product if version isn't even mentioned
        return None

    raw_score = item.get("baseScore")
    try:
        score = float(raw_score) if raw_score is not None else None
    except (TypeError, ValueError):
        score = None

    refs = []
    if enisa_id:
        refs.append(f"https://euvd.enisa.europa.eu/vulnerability/{enisa_id}")

    return AdvisoryHit(
        cve_id=cve_id,
        primary_id=enisa_id or cve_id,
        source="ENISA EUVD",
        aliases=sorted(set([enisa_id, *aliases])),
        summary=desc.splitlines()[0][:180] if desc else cve_id,
        description=desc,
        severity=cvss_to_severity(score),
        cvss_score=score,
        cvss_vector=str(item.get("baseScoreVector") or ""),
        match_confidence=confidence,
        published_at=str(item.get("datePublished") or ""),
        modified_at=str(item.get("dateUpdated") or ""),
        references=refs,
        raw_enrichment={"euvd": {"enisa_id": enisa_id, "epss": item.get("epss")}},
    )


async def query_euvd(client: httpx.AsyncClient, target: ModuleTarget) -> SourceQueryResult:
    t0 = time.monotonic()
    ver = normalize_version_str(target.version)
    q = f"{target.name} {ver}".strip()
    try:
        resp = await client.get(EUVD_SEARCH_URL, params={"text": q, "size": 25})
        if resp.status_code == 429:
            return SourceQueryResult(
                source="ENISA EUVD",
                status="rate_limited",
                message="HTTP 429 rate limited",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        resp.raise_for_status()
        data = resp.json()
        items = data.get("items") if isinstance(data, dict) else (data if isinstance(data, list) else [])
        hits: list[AdvisoryHit] = []
        for item in items or []:
            if isinstance(item, dict):
                parsed = _parse_euvd_item(item, target)
                if parsed:
                    hits.append(parsed)
        return SourceQueryResult(
            source="ENISA EUVD",
            status="ok",
            hits=hits,
            message=f"{len(hits)} advisories matched",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="ENISA EUVD",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )


async def enrich_cve_euvd(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    try:
        resp = await client.get(EUVD_ENISAID_URL, params={"id": cve_id})
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict) or not data.get("id"):
            return None
        return {
            "source": "ENISA EUVD",
            "enisa_id": data.get("id"),
            "baseScore": data.get("baseScore"),
            "exploited": bool(data.get("exploited")),
            "reference": f"https://euvd.enisa.europa.eu/vulnerability/{data.get('id')}",
        }
    except Exception:
        return None
