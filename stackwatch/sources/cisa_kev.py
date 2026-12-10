from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from stackwatch import db


CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _is_fresh(updated_at_iso: str, hours: int) -> bool:
    try:
        dt = datetime.fromisoformat(updated_at_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - dt < timedelta(hours=hours)
    except Exception:
        return False


async def load_kev_index(
    client: httpx.AsyncClient,
    db_path: Path,
    cache_hours: int = 6,
) -> tuple[dict[str, dict[str, Any]], str]:
    """Returns (cve_id -> kev_entry map, status_message)."""
    cached = db.get_cache(db_path, "cisa_kev_catalog")
    if cached and _is_fresh(cached[1], cache_hours) and isinstance(cached[0], dict):
        return cached[0], f"cached ({len(cached[0])} CVEs)"

    try:
        resp = await client.get(CISA_KEV_URL)
        resp.raise_for_status()
        data = resp.json()
        vulns = data.get("vulnerabilities") or []
        index: dict[str, dict[str, Any]] = {}
        for v in vulns:
            if not isinstance(v, dict):
                continue
            cid = str(v.get("cveID") or "").upper()
            if not cid:
                continue
            index[cid] = {
                "dateAdded": str(v.get("dateAdded") or ""),
                "dueDate": str(v.get("dueDate") or ""),
                "knownRansomwareCampaignUse": str(v.get("knownRansomwareCampaignUse") or ""),
                "requiredAction": str(v.get("requiredAction") or ""),
                "vendorProject": str(v.get("vendorProject") or ""),
                "product": str(v.get("product") or ""),
                "vulnerabilityName": str(v.get("vulnerabilityName") or ""),
            }
        db.set_cache(db_path, "cisa_kev_catalog", index)
        return index, f"fetched ({len(index)} CVEs)"
    except Exception as exc:
        if cached and isinstance(cached[0], dict):
            return cached[0], f"stale cache fallback ({exc})"
        return {}, f"error: {exc}"
