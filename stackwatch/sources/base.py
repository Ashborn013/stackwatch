from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def extract_cve_id(values: list[str] | str | None) -> str | None:
    if not values:
        return None
    if isinstance(values, str):
        m = CVE_ID_RE.search(values)
        return m.group(0).upper() if m else None
    for v in values:
        if not v:
            continue
        m = CVE_ID_RE.search(str(v))
        if m:
            return m.group(0).upper()
    return None


@dataclass
class ModuleTarget:
    id: int
    app_id: int
    name: str
    version: str
    tech_stack: str = ""
    ecosystem: str = "generic"
    vendor: str = ""
    purl: str = ""
    cpe: str = ""


@dataclass
class AdvisoryHit:
    cve_id: str  # Canonical CVE-YYYY-NNNN if available, else advisory ID (e.g. GHSA-..., OSV-...)
    primary_id: str
    source: str
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    description: str = ""
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    cvss_vector: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    match_confidence: str = "range"  # exact | range | keyword
    published_at: str = ""
    modified_at: str = ""
    references: list[str] = field(default_factory=list)
    raw_enrichment: dict[str, Any] = field(default_factory=dict)


@dataclass
class SourceQueryResult:
    source: str
    status: str  # ok | skipped | error | rate_limited
    hits: list[AdvisoryHit] = field(default_factory=list)
    message: str = ""
    duration_ms: int = 0
