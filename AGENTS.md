# AGENTS.md — Developer & Agent Guide for StackWatch

This document gives AI coding agents and contributors an accurate mental model of **StackWatch**'s architecture, invariants, and extension points.

## 1. Project Overview & Runtime Stack

- **Package manager**: `uv` (`pyproject.toml`, Python `>=3.14`).
- **Web framework**: Flask (`stackwatch/__init__.py`, `stackwatch/routes.py`), served via `main.py` on `0.0.0.0:8888` (`threaded=True`).
- **HTTP client**: `httpx.AsyncClient` for concurrent upstream CVE API queries (`stackwatch/scanner.py`, `stackwatch/sources/*.py`).
- **Persistence**: Local SQLite (`data/stackwatch.db`) using Python's built-in `sqlite3` with WAL mode (`stackwatch/db.py`).
- **Frontend**: Vanilla HTML/CSS/JS SPA served directly by Flask (`stackwatch/templates/index.html`, `stackwatch/static/styles.css`, `stackwatch/static/app.js`) — no Node/npm build step.

## 2. Directory Layout

```text
├── main.py                      # Entrypoint: loads AppConfig and runs Flask on port 8888
├── pyproject.toml               # uv dependencies + pytest pythonpath config
├── README.md                    # User-facing documentation
├── AGENTS.md                    # This guide
├── stackwatch/
│   ├── __init__.py              # create_app(config) factory, initializes SQLite schema & blueprint
│   ├── config.py                # AppConfig dataclass & env var defaults
│   ├── db.py                    # SQLite schema, connection lock, CRUD, triage, cache, settings
│   ├── version_matcher.py       # Ecosystem aliases, PEP 440 + fallback version comparison, range matchers
│   ├── scanner.py               # Two-phase scan orchestrator (Discovery -> Dedupe -> Enrichment)
│   ├── routes.py                # Web UI & JSON/CSV REST API routes + bulk module parser
│   ├── sources/
│   │   ├── __init__.py          # Exports all source query & enrichment helpers
│   │   ├── base.py              # ModuleTarget, AdvisoryHit, SourceQueryResult, CVE_ID_RE
│   │   ├── osv.py               # OSV.dev (/v1/query)
│   │   ├── nvd.py               # NVD v2.0 (CPE/keyword + configurations version matching)
│   │   ├── github_advisories.py # GitHub Advisories REST API (GHSA + vulnerable_version_range)
│   │   ├── msrc.py              # MSRC CVRF v3.0 (cached monthly releases + updates('{cve_id}'))
│   │   ├── depsdev.py           # Google Deps.dev v3 (/systems/.../versions/... & /advisories/...)
│   │   ├── euvd.py              # ENISA EUVD (/api/search & /api/enisaid)
│   │   ├── circl.py             # CIRCL Vulnerability-Lookup (/api/search & /api/vulnerability)
│   │   ├── cveorg.py            # CVE.org CVE Services v5 CNA enrichment
│   │   ├── cisa_kev.py          # CISA KEV JSON catalog (cached in SQLite cache_entries)
│   │   └── epss.py              # FIRST EPSS batch score lookup
│   ├── templates/index.html     # Dashboard UI (Apps & Tech Stacks, CVE Check Table, Scan History)
│   └── static/
│       ├── styles.css
│       └── app.js
└── tests/
    ├── test_app_api.py          # Flask test_client CRUD, bulk import, triage, export, settings
    ├── test_sources_and_scanner.py # End-to-end async scanner with httpx.MockTransport
    └── test_version_matcher.py  # Version comparison, ranges, CVSS mapping
```

## 3. Core Architecture & Scan Data Flow

1. **Inventory Model (`stackwatch/db.py`)**:
   - `apps` (1) → `modules` (N): Each module represents a tech stack component (`name`, `version`, `tech_stack`, `ecosystem`, optional `vendor`, `purl`, `cpe`).
   - `cves`: Global deduplicated CVE/advisory catalog keyed by `cve_id` (canonical `CVE-YYYY-NNNN` when known, otherwise advisory ID such as `GHSA-...`).
   - `findings`: Join table `(module_id, cve_id)` holding module-specific `matched_sources_json`, `match_confidence` (`exact` > `range` > `keyword`), `fixed_versions_json`, `triage_status`, and `triage_notes`.
   - `cache_entries`: Caches large/slow catalogs (`cisa_kev_catalog` with 6h TTL; `msrc_updates_index` & compacted `msrc_cvrf_<release_id>` with 12h/24h TTL).

2. **Two-Phase Scan Pipeline (`stackwatch/scanner.py`)**:
   - **Background Execution**: `start_background_scan()` creates a `scan_runs` row and spawns a daemon `threading.Thread` calling `asyncio.run(scan_modules_async(...))`.
   - **Phase 1 — Discovery (per module)**: Runs enabled discovery clients concurrently via `asyncio.gather` (`osv`, `nvd`, `github`, `msrc`, `depsdev`, `euvd`, `circl`). Hits are merged by canonical `cve_id` in `_merge_hits()`, keeping the highest CVSS/severity and highest `match_confidence`.
   - **Phase 2 — Enrichment (per unique CVE)**:
     - Looks up `CISA KEV` in O(1) from the cached index.
     - Batch-queries `FIRST EPSS` in chunks of 50 CVEs.
     - Concurrently (bounded by `asyncio.Semaphore(8)`, capped at 40 CVEs per scan) queries `CVE.org`, `MSRC v3.0`, `ENISA EUVD`, and `CIRCL` to fill in official descriptions, CWEs, CVSS scores, and references.
   - **Persistence**: Calls `db.upsert_cve()` and `db.replace_module_findings()`. **Important**: `replace_module_findings` preserves existing `triage_status`, `triage_notes`, and `first_seen_at` for recurring CVEs on that module.

## 4. Critical Engineering Invariants & Gotchas

- **SQLite Connection Discipline (`stackwatch/db.py`)**:
  - `get_conn()` uses a module-level `threading.RLock()` (`_DB_LOCK`) and commits on context exit.
  - **Never** open a nested `get_conn()` inside an active `with get_conn(...) as conn:` block that writes! Because `get_conn()` creates a new `sqlite3.connect` instance, reading from a second connection before the first commits will either read stale uncommitted data or hit a write-lock conflict. Always exit the `with get_conn(...)` block before calling another `db.*` helper, or reuse the same `conn`.
- **Source Fault Tolerance**:
  - Every `sources/*.py` client must return a `SourceQueryResult` and **never** raise unhandled exceptions into `asyncio.gather`. HTTP `429`/`403` should return `status="rate_limited"`, unsupported ecosystems should return `status="skipped"`, and network/parse failures should return `status="error"` with a clear `message`.
- **Adding a New Discovery/Enrichment Source**:
  1. Add `stackwatch/sources/<name>.py` returning `SourceQueryResult` (for discovery) or `dict | None` (for enrichment).
  2. Export it in `stackwatch/sources/__init__.py`.
  3. Wire it into `SUPPORTED_SOURCES` in `stackwatch/routes.py` and `_get_enabled_sources()` + `scan_modules_async()` in `stackwatch/scanner.py`.
  4. Add mock coverage in `tests/test_sources_and_scanner.py`.
- **Adding a New Ecosystem**:
  - Add its alias mapping in `ECOSYSTEM_ALIASES` (`stackwatch/version_matcher.py`) and add it to `SUPPORTED_ECOSYSTEMS` (`stackwatch/routes.py`).
- **Windows Sandbox Note for Agents**:
  - On Windows, Python's `asyncio.run()` initializes `ProactorEventLoop` via `socket.socketpair()`, which is blocked inside restricted sandboxes, and Flask bound inside a sandbox is not reachable from the user's browser. Run `uv run pytest` and `uv run python main.py` outside the restricted network/socket sandbox when testing `asyncio` or serving to the browser.

## 5. Common Commands

```bash
# Install / sync dependencies
uv sync

# Run unit & API integration tests
uv run pytest -v

# Start StackWatch web server on port 8888
uv run python main.py
```
