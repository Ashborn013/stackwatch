from __future__ import annotations

import re
import time
from typing import Any

import httpx

from stackwatch.sources.base import AdvisoryHit, ModuleTarget, SourceQueryResult
from stackwatch.version_matcher import compare_versions, cvss_to_severity, is_version_in_range, normalize_version_str


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _norm_token(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def _extract_nvd_cvss(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries and isinstance(entries, list):
            first = entries[0]
            cvss_data = first.get("cvssData") or {}
            score = cvss_data.get("baseScore")
            vector = str(cvss_data.get("vectorString") or "")
            sev = str(first.get("baseSeverity") or cvss_data.get("baseSeverity") or "")
            try:
                fscore = float(score) if score is not None else None
            except (TypeError, ValueError):
                fscore = None
            return fscore, vector, cvss_to_severity(fscore, fallback=sev)
    return None, "", "UNKNOWN"


def _match_nvd_configurations(cve: dict[str, Any], target: ModuleTarget) -> tuple[bool, str, list[str]]:
    """
    Returns (is_match, confidence, fixed_versions).
    Inspects NVD CPE match configurations to verify version applicability.
    """
    target_norm = _norm_token(target.name)
    vendor_norm = _norm_token(target.vendor)
    ver = normalize_version_str(target.version)
    configs = cve.get("configurations") or []

    saw_product_entry = False
    matched = False
    confidence = "range"
    fixed_versions: list[str] = []

    for cfg in configs:
        for node in cfg.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                if not cm.get("vulnerable", False):
                    continue
                criteria = str(cm.get("criteria") or "")
                parts = criteria.split(":")
                # cpe:2.3:part:vendor:product:version:...
                cpe_vendor = _norm_token(parts[3]) if len(parts) > 3 else ""
                cpe_product = _norm_token(parts[4]) if len(parts) > 4 else ""
                cpe_version = parts[5] if len(parts) > 5 else "*"

                product_match = (
                    target_norm == cpe_product
                    or (len(target_norm) >= 4 and target_norm in cpe_product)
                    or (len(cpe_product) >= 4 and cpe_product in target_norm)
                )
                if not product_match:
                    continue
                if vendor_norm and cpe_vendor and vendor_norm not in cpe_vendor and cpe_vendor not in vendor_norm:
                    # Only reject if vendor is explicitly given and clearly unrelated
                    if len(vendor_norm) >= 3 and len(cpe_vendor) >= 3:
                        continue

                saw_product_entry = True
                start_inc = cm.get("versionStartIncluding")
                start_exc = cm.get("versionStartExcluding")
                end_inc = cm.get("versionEndIncluding")
                end_exc = cm.get("versionEndExcluding")

                if end_exc:
                    fixed_versions.append(str(end_exc))

                if any((start_inc, start_exc, end_inc, end_exc)):
                    if is_version_in_range(
                        ver,
                        start_inc=start_inc,
                        start_exc=start_exc,
                        end_inc=end_inc,
                        end_exc=end_exc,
                    ):
                        matched = True
                        confidence = "range"
                elif cpe_version not in ("*", "-", ""):
                    if compare_versions(ver, cpe_version) == 0:
                        matched = True
                        confidence = "exact"
                else:
                    # Wildcard version without bounds in CPE
                    matched = True
                    confidence = "keyword"

    if saw_product_entry:
        return matched, confidence, sorted(set(fixed_versions))

    # Fallback: if NVD has no CPE entries for this product yet, check description for explicit version
    desc = " ".join(str(d.get("value") or "") for d in (cve.get("descriptions") or []))
    desc_low = desc.lower()
    if target.name.lower() in desc_low and ver and ver.lower() in desc_low:
        return True, "keyword", []
    return False, "keyword", []


def _parse_nvd_cve(cve: dict[str, Any], confidence: str, fixed_versions: list[str]) -> AdvisoryHit:
    cve_id = str(cve.get("id") or "")
    descs = cve.get("descriptions") or []
    en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), None)
    desc = str(en_desc or (descs[0].get("value") if descs else "") or "").strip()
    summary = desc.splitlines()[0][:180] if desc else cve_id

    score, vector, severity = _extract_nvd_cvss(cve.get("metrics") or {})

    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = str(d.get("value") or "")
            if val.startswith("CWE-"):
                cwes.append(val)

    refs = [str(r.get("url")) for r in (cve.get("references") or []) if isinstance(r, dict) and r.get("url")]

    return AdvisoryHit(
        cve_id=cve_id,
        primary_id=cve_id,
        source="NVD v2.0",
        aliases=[cve_id],
        summary=summary,
        description=desc,
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        cwe_ids=sorted(set(cwes)),
        fixed_versions=fixed_versions,
        match_confidence=confidence,
        published_at=str(cve.get("published") or ""),
        modified_at=str(cve.get("lastModified") or ""),
        references=refs,
        raw_enrichment={"nvd": {"vulnStatus": cve.get("vulnStatus", "")}},
    )


async def query_nvd(
    client: httpx.AsyncClient,
    target: ModuleTarget,
    api_key: str = "",
) -> SourceQueryResult:
    t0 = time.monotonic()
    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    params: dict[str, Any] = {"resultsPerPage": 50}
    if target.cpe:
        params["virtualMatchString"] = target.cpe
    else:
        kw = f"{target.vendor} {target.name}".strip() if target.vendor else target.name
        params["keywordSearch"] = kw

    try:
        resp = await client.get(NVD_API_URL, params=params, headers=headers)
        if resp.status_code in (403, 429):
            return SourceQueryResult(
                source="NVD v2.0",
                status="rate_limited",
                message=f"HTTP {resp.status_code} rate limited (add NVD API key in Settings for higher limits)",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        resp.raise_for_status()
        data = resp.json()
        vulns = data.get("vulnerabilities") or []
        hits: list[AdvisoryHit] = []
        for entry in vulns:
            cve = entry.get("cve") if isinstance(entry, dict) else None
            if not isinstance(cve, dict):
                continue
            ok, conf, fixed = _match_nvd_configurations(cve, target)
            if ok:
                hits.append(_parse_nvd_cve(cve, conf, fixed))
        return SourceQueryResult(
            source="NVD v2.0",
            status="ok",
            hits=hits,
            message=f"{len(hits)} matched out of {len(vulns)} NVD candidates",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
    except Exception as exc:
        return SourceQueryResult(
            source="NVD v2.0",
            status="error",
            message=str(exc),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
