from __future__ import annotations

from typing import Any

import httpx

from stackwatch.version_matcher import cvss_to_severity


CVEORG_API_URL = "https://cveawg.mitre.org/api/cve"


async def enrich_cve_cveorg(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    if not cve_id.upper().startswith("CVE-"):
        return None
    try:
        resp = await client.get(f"{CVEORG_API_URL}/{cve_id.upper()}")
        if resp.status_code != 200:
            return None
        data = resp.json()
        meta = data.get("cveMetadata") or {}
        cna = (data.get("containers") or {}).get("cna") or {}

        descs = cna.get("descriptions") or []
        en_desc = next((d.get("value") for d in descs if isinstance(d, dict) and str(d.get("lang", "")).startswith("en")), None)
        description = str(en_desc or (descs[0].get("value") if descs and isinstance(descs[0], dict) else "") or "").strip()

        score: float | None = None
        vector = ""
        sev = ""
        for m in cna.get("metrics") or []:
            if not isinstance(m, dict):
                continue
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if isinstance(m.get(key), dict):
                    raw_s = m[key].get("baseScore")
                    try:
                        score = float(raw_s) if raw_s is not None else None
                    except (TypeError, ValueError):
                        score = None
                    vector = str(m[key].get("vectorString") or "")
                    sev = str(m[key].get("baseSeverity") or "")
                    break
            if score is not None:
                break

        cwes: list[str] = []
        for pt in cna.get("problemTypes") or []:
            for d in pt.get("descriptions") or []:
                if isinstance(d, dict) and d.get("cweId"):
                    cwes.append(str(d["cweId"]))

        refs = [str(r.get("url")) for r in (cna.get("references") or []) if isinstance(r, dict) and r.get("url")]
        refs.append(f"https://www.cve.org/CVERecord?id={cve_id.upper()}")

        return {
            "source": "CVE.org",
            "state": meta.get("state", ""),
            "title": str(cna.get("title") or "").strip(),
            "description": description,
            "cvss_score": score,
            "cvss_vector": vector,
            "severity": cvss_to_severity(score, fallback=sev),
            "cwe_ids": sorted(set(cwes)),
            "published_at": str(meta.get("datePublished") or ""),
            "modified_at": str(meta.get("dateUpdated") or ""),
            "references": refs,
        }
    except Exception:
        return None
