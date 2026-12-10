from __future__ import annotations

import time
import urllib.parse
from typing import Any

import httpx

from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult, extract_cve_id
from stackwatch.version_matcher import cvss_to_severity, map_ecosystem, normalize_version_str


DEPSDEV_BASE = "https://api.deps.dev/v3"


async def query_depsdev(client: httpx.AsyncClient, target: ModuleTarget) -> SourceQueryResult:
    t0 = time.monotonic()
    system = map_ecosystem(target.ecosystem).get("depsdev")
    ver = normalize_version_str(target.version)
    if not system or not ver:
        return SourceQueryResult(
            source="Deps.dev",
            status="skipped",
            message=f"Ecosystem '{target.ecosystem}' or version not supported by Deps.dev v3",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )

    pkg_enc = urllib.parse.quote(target.name, safe="")
    ver_enc = urllib.parse.quote(ver, safe="")
    url = f"{DEPSDEV_BASE}/systems/{system}/packages/{pkg_enc}/versions/{ver_enc}"

    try:
        resp = await client.get(url)
        if resp.status_code == 404:
            return SourceQueryResult(
                source="Deps.dev",
                status="ok",
                hits=[],
                message="Package version not found on Deps.dev",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        if resp.status_code == 429:
            return SourceQueryResult(
                source="Deps.dev",
                status="rate_limited",
                message="HTTP 429 rate limited",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        resp.raise_for_status()
        data = resp.json()
        adv_keys = data.get("advisoryKeys") or []
        hits: list[AdvisoryHit] = []

        for ak in adv_keys[:30]:
            adv_id = str((ak or {}).get("id") or "")
            if not adv_id:
                continue
            adv_resp = await client.get(f"{DEPSDEV_BASE}/advisories/{urllib.parse.quote(adv_id, safe='')}")
            if adv_resp.status_code != 200:
                continue
            adv = adv_resp.json()
            aliases = [str(a) for a in (adv.get("aliases") or []) if a]
            cve_id = extract_cve_id([adv_id, *aliases]) or adv_id
            raw_score = adv.get("cvss3Score")
            try:
                score = float(raw_score) if raw_score is not None else None
            except (TypeError, ValueError):
                score = None
            adv_url = str(adv.get("url") or "")
            hits.append(
                AdvisoryHit(
                    cve_id=cve_id,
                    primary_id=adv_id,
                    source="Deps.dev",
                    aliases=sorted(set([adv_id, *aliases])),
                    summary=str(adv.get("title") or adv_id),
                    description=str(adv.get("title") or ""),
                    severity=cvss_to_severity(score),
                    cvss_score=score,
                    cvss_vector=str(adv.get("cvss3Vector") or ""),
                    match_confidence="exact",
                    references=[adv_url] if adv_url else [],
                    raw_enrichment={"depsdev": {"licenses": data.get("licenses", []), "advisory_id": adv_id}},
                )
            )

        return SourceQueryResult(
            source="Deps.dev",
            status="ok",
            hits=hits,
            message=f"{len(hits)} advisories matched",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="Deps.dev",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
