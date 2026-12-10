from __future__ import annotations

from typing import Any

import httpx


FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"


async def fetch_epss_scores(
    client: httpx.AsyncClient,
    cve_ids: list[str],
) -> tuple[dict[str, dict[str, float]], str]:
    """Batch fetches EPSS score and percentile for CVE-YYYY-NNNN IDs."""
    cves = sorted({c.upper() for c in cve_ids if c and c.upper().startswith("CVE-")})
    if not cves:
        return {}, "no CVE IDs to query"

    scores: dict[str, dict[str, float]] = {}
    chunk_size = 50
    try:
        for i in range(0, len(cves), chunk_size):
            chunk = cves[i : i + chunk_size]
            resp = await client.get(FIRST_EPSS_URL, params={"cve": ",".join(chunk)})
            if resp.status_code == 429:
                return scores, "rate_limited"
            resp.raise_for_status()
            data = resp.json()
            for row in data.get("data") or []:
                if not isinstance(row, dict) or not row.get("cve"):
                    continue
                cid = str(row["cve"]).upper()
                try:
                    scores[cid] = {
                        "epss": float(row["epss"]),
                        "percentile": float(row.get("percentile", 0.0)),
                    }
                except (TypeError, ValueError):
                    continue
        return scores, f"fetched ({len(scores)}/{len(cves)} scored)"
    except Exception as exc:
        return scores, f"error: {exc}"
