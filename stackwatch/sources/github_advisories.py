from __future__ import annotations

import time
from typing import Any

import httpx

from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult
from stackwatch.version_matcher import cvss_to_severity, map_ecosystem, match_ghsa_range, normalize_version_str


GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"


def _parse_gh_advisory(adv: dict[str, Any], target: ModuleTarget) -> AdvisoryHit | None:
    ghsa_id = str(adv.get("ghsa_id") or "")
    cve_id = str(adv.get("cve_id") or "").upper() or ghsa_id
    ver = normalize_version_str(target.version)
    gh_eco = map_ecosystem(target.ecosystem).get("github")

    vulns = adv.get("vulnerabilities") or []
    matched = False
    fixed_versions: list[str] = []
    confidence = "range"

    for v in vulns:
        if not isinstance(v, dict):
            continue
        pkg = v.get("package") or {}
        pkg_name = str(pkg.get("name") or "")
        pkg_eco = str(pkg.get("ecosystem") or "").lower()
        if pkg_name.lower() != target.name.lower() and target.name.lower() not in pkg_name.lower():
            continue
        if gh_eco and pkg_eco and pkg_eco != gh_eco.lower():
            continue
        rng = str(v.get("vulnerable_version_range") or "")
        patched = v.get("first_patched_version")
        if patched:
            fixed_versions.append(str(patched))
        if rng:
            if match_ghsa_range(ver, rng):
                matched = True
                confidence = "exact" if rng.strip().startswith("=") else "range"
        else:
            # No explicit range on entry: accept if API returned it for affects=pkg@version
            matched = True
            confidence = "range"

    if vulns and not matched:
        return None
    if not vulns:
        # Keyword fallback without vulnerability objects
        confidence = "keyword"

    cvss = adv.get("cvss") or {}
    raw_score = cvss.get("score")
    try:
        score = float(raw_score) if raw_score is not None else None
    except (TypeError, ValueError):
        score = None
    vector = str(cvss.get("vector_string") or "")
    severity = cvss_to_severity(score, fallback=str(adv.get("severity") or "UNKNOWN"))

    cwes = [str(c.get("cwe_id")) for c in (adv.get("cwes") or []) if isinstance(c, dict) and c.get("cwe_id")]
    refs = [str(adv.get("html_url"))] if adv.get("html_url") else []
    refs.extend(str(r) for r in (adv.get("references") or []) if r)

    aliases = [ghsa_id]
    if adv.get("cve_id"):
        aliases.append(str(adv["cve_id"]).upper())

    return AdvisoryHit(
        cve_id=cve_id,
        primary_id=ghsa_id or cve_id,
        source="GitHub Advisories",
        aliases=sorted(set(aliases)),
        summary=str(adv.get("summary") or "").strip(),
        description=str(adv.get("description") or "").strip(),
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        cwe_ids=sorted(set(cwes)),
        fixed_versions=sorted(set(fixed_versions)),
        match_confidence=confidence,
        published_at=str(adv.get("published_at") or ""),
        modified_at=str(adv.get("updated_at") or ""),
        references=refs,
        raw_enrichment={"github": {"ghsa_id": ghsa_id, "html_url": adv.get("html_url", "")}},
    )


async def query_github_advisories(
    client: httpx.AsyncClient,
    target: ModuleTarget,
    token: str = "",
) -> SourceQueryResult:
    t0 = time.monotonic()
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    gh_eco = map_ecosystem(target.ecosystem).get("github")
    ver = normalize_version_str(target.version)
    params: dict[str, Any] = {"per_page": 50}
    if gh_eco:
        params["ecosystem"] = gh_eco
        params["affects"] = f"{target.name}@{ver}" if ver else target.name
    else:
        params["affects"] = target.name

    try:
        resp = await client.get(GITHUB_ADVISORIES_URL, params=params, headers=headers)
        if resp.status_code in (403, 429):
            return SourceQueryResult(
                source="GitHub Advisories",
                status="rate_limited",
                message=f"HTTP {resp.status_code} rate limited (add GitHub Token in Settings for higher limits)",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        if resp.status_code == 422 and "affects" in params:
            # Fallback to keyword search if package name isn't valid for `affects`
            params.pop("affects", None)
            params.pop("ecosystem", None)
            params["keywords"] = target.name
            resp = await client.get(GITHUB_ADVISORIES_URL, params=params, headers=headers)

        resp.raise_for_status()
        items = resp.json()
        if not isinstance(items, list):
            items = []

        hits: list[AdvisoryHit] = []
        for adv in items:
            if isinstance(adv, dict):
                parsed = _parse_gh_advisory(adv, target)
                if parsed:
                    hits.append(parsed)

        return SourceQueryResult(
            source="GitHub Advisories",
            status="ok",
            hits=hits,
            message=f"{len(hits)} advisories matched",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="GitHub Advisories",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
