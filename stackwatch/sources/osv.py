from __future__ import annotations

import time
from typing import Any

import httpx

from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult, extract_cve_id
from stackwatch.version_matcher import cvss_to_severity, map_ecosystem, normalize_version_str


OSV_QUERY_URL = "https://api.osv.dev/v1/query"


def _parse_osv_vuln(vuln: dict[str, Any], target: ModuleTarget) -> AdvisoryHit:
    vid = str(vuln.get("id") or "")
    aliases = [str(a) for a in (vuln.get("aliases") or []) if a]
    cve_id = extract_cve_id([vid, *aliases]) or vid

    summary = str(vuln.get("summary") or "").strip()
    details = str(vuln.get("details") or "").strip()
    if not summary and details:
        summary = details.splitlines()[0][:180]

    cvss_score: float | None = None
    cvss_vector = ""
    for sev in vuln.get("severity") or []:
        if isinstance(sev, dict):
            score_val = str(sev.get("score") or "")
            if score_val.startswith("CVSS:"):
                cvss_vector = score_val
            else:
                try:
                    cvss_score = float(score_val)
                except ValueError:
                    pass

    db_sev = ""
    if isinstance(vuln.get("database_specific"), dict):
        db_sev = str(vuln["database_specific"].get("severity") or "")
        cwes = [str(c) for c in (vuln["database_specific"].get("cwe_ids") or []) if c]
    else:
        cwes = []

    fixed_versions: list[str] = []
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if pkg.get("name") and target.name.lower() not in str(pkg.get("name")).lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed_versions.append(str(ev["fixed"]))

    refs = [
        str(r.get("url"))
        for r in (vuln.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ]

    return AdvisoryHit(
        cve_id=cve_id,
        primary_id=vid,
        source="OSV.dev",
        aliases=sorted(set([vid, *aliases])),
        summary=summary,
        description=details,
        severity=cvss_to_severity(cvss_score, fallback=db_sev or "UNKNOWN"),
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cwe_ids=cwes,
        fixed_versions=sorted(set(fixed_versions)),
        match_confidence="exact",
        published_at=str(vuln.get("published") or ""),
        modified_at=str(vuln.get("modified") or ""),
        references=refs,
        raw_enrichment={"osv": {"id": vid, "aliases": aliases}},
    )


async def query_osv(client: httpx.AsyncClient, target: ModuleTarget) -> SourceQueryResult:
    t0 = time.monotonic()
    eco_map = map_ecosystem(target.ecosystem)
    osv_eco = eco_map.get("osv")
    version = normalize_version_str(target.version)

    payload: dict[str, Any]
    if target.purl:
        payload = {"package": {"purl": target.purl}}
        if version and "@" not in target.purl:
            payload["version"] = version
    elif osv_eco:
        payload = {
            "package": {"name": target.name, "ecosystem": osv_eco},
            "version": version,
        }
    else:
        return SourceQueryResult(
            source="OSV.dev",
            status="skipped",
            message=f"Ecosystem '{target.ecosystem}' requires a PURL or package ecosystem for OSV.dev",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )

    try:
        resp = await client.post(OSV_QUERY_URL, json=payload)
        if resp.status_code == 429:
            return SourceQueryResult(
                source="OSV.dev",
                status="rate_limited",
                message="HTTP 429 rate limited",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        resp.raise_for_status()
        data = resp.json()
        vulns = data.get("vulns") or []
        hits = [_parse_osv_vuln(v, target) for v in vulns if isinstance(v, dict)]
        return SourceQueryResult(
            source="OSV.dev",
            status="ok",
            hits=hits,
            message=f"{len(hits)} advisories matched",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="OSV.dev",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
