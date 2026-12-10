# StackWatch

**StackWatch** is a Python Flask web server (managed with `uv`) for tracking applications, their tech stacks, modules, and identified versions, and enumerating known CVEs across 10 vulnerability intelligence APIs on a unified Web UI running on **port 8888**.

## Key Features

- **Application & Tech Stack Inventory**: Create applications (name, environment, owner, description) and attach tech stacks/modules with identified versions, ecosystems, vendors, optional PURLs, and CPE 2.3 identifiers.
- **Bulk Import**: Paste `requirements.txt`, `package.json`, or delimited lines (`name | version | ecosystem | tech_stack | vendor`) directly in the Web UI.
- **Multi-Source CVE Enumeration & Enrichment**: Queries discovery feeds concurrently, deduplicates findings by canonical CVE ID, and enriches every CVE with exploitation intelligence and CNA metadata.
- **Interactive CVE Check Table**: Filter by app, module, severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`), source, CISA KEV status, triage state (`open`, `investigating`, `mitigated`, `accepted_risk`, `false_positive`), or keyword search.
- **Triage & Export**: Persist triage statuses and notes across re-scans, inspect full CVE metadata and references in a detail modal, and export filtered tables as **CSV** or **JSON**.
- **Configurable Sources & API Keys**: Toggle individual intelligence sources and store optional NVD / GitHub API keys locally in SQLite via the Web UI.

## Integrated Vulnerability & Intelligence Sources

| Source | Role | API / Feed |
| :--- | :--- | :--- |
| **OSV.dev** | Discovery | `https://api.osv.dev/v1/query` |
| **NVD v2.0** | Discovery & CVSS | `https://services.nvd.nist.gov/rest/json/cves/2.0` |
| **GitHub Advisories** | Discovery | `https://api.github.com/advisories` |
| **MSRC v3.0** | Discovery & Enrichment | `https://api.msrc.microsoft.com/cvrf/v3.0` |
| **Deps.dev v3** | Discovery | `https://api.deps.dev/v3` |
| **ENISA EUVD** | Discovery & Enrichment | `https://euvdservices.enisa.europa.eu/api` |
| **CIRCL Vulnerability-Lookup** | Discovery & Enrichment | `https://vulnerability.circl.lu/api` |
| **CVE.org** | Enrichment (CNA v5) | `https://cveawg.mitre.org/api/cve/{cve_id}` |
| **CISA KEV** | Exploitation Intel | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| **FIRST EPSS** | Exploitation Intel | `https://api.first.org/data/v1/epss` |

## Supported Ecosystems

`pypi`, `npm`, `maven`, `go`, `cargo`, `nuget`, `rubygems`, `packagist`, `pub`, `hex`, `swift`, `debian`, `ubuntu`, `alpine`, `linux`, `microsoft`, `docker`, and `generic`.

## Quick Start

```bash
uv sync
uv run python main.py
```

Open the Web UI at: `http://127.0.0.1:8888`

## How to Add Tech Stacks & Scan for CVEs (Examples)

1. Click **+ Add App** in the left sidebar to create an application (e.g., `Customer Portal`).
2. Click **+ Add Module** (or **📋 Bulk Import**) to add each detected framework, package, or library you want to check for CVEs, then click **⚡ Scan App**.

### What Each Field Does

| Field | Used for CVE Matching? | Guidance |
| :--- | :--- | :--- |
| **Module / Package Name \*** | Yes | Use the canonical package or product name (e.g., `jquery`, `font-awesome`, `.NET Framework`, `ASP.NET`). |
| **Identified Version \*** | Yes | Use the clean release version (`4.8`, `3.6.0`, `4.0.3`) rather than internal CLR/build strings like `4.0.30319` or `4.8.4805.0`. |
| **Ecosystem \*** | Yes | Controls which package registries are queried (`OSV.dev`, `GitHub Advisories`, `Deps.dev`) and activates `MSRC v3.0` for Microsoft targets. |
| **Tech Stack Layer / Label** | MSRC keywords & UI search | Logical grouping (e.g., `Web Framework`, `Frontend JS`). Also searchable in the CVE Check Table. |
| **Vendor** *(optional)* | Yes (NVD, MSRC, CIRCL) | Helps narrow NVD/CIRCL searches (e.g., `microsoft`, `jquery`, `fontawesome`). |
| **PURL** *(optional)* | Yes (OSV.dev) | Package URL for registry lookups (e.g., `pkg:npm/jquery@3.6.0`). Leave blank for OS/runtime components. |
| **CPE 2.3** *(optional)* | Yes (NVD v2.0) | Switches NVD from keyword search to exact CPE `virtualMatchString` matching. |
| **Notes** *(optional)* | **No** (reference only) | Stored for analyst context (e.g., `Detected via X-AspNet-Version: 4.0.30319` or `jquery-alert-2.2.1.min.js`). Not sent to CVE APIs or searched in the CVE table. |

### Example 1: Windows / `.NET Framework` & `ASP.NET` Runtimes

When recon reveals `.NET 4.0.30319` (the shared .NET 4.x CLR header) and `ASP.NET 4.8.4805.0` (a `.NET Framework 4.8` build):

- Use **`Microsoft / Windows`** (`microsoft`) instead of `.NET (NuGet)` (`nuget`). `.NET Framework` and `ASP.NET` are Windows runtimes, not NuGet packages—`microsoft` triggers **MSRC v3.0**, **NVD v2.0**, **ENISA EUVD**, and **CIRCL** while skipping irrelevant NuGet registry lookups. (Use `nuget` for NuGet libraries like `Newtonsoft.Json`.)
- Enter **`4.8`** as the **Identified Version** so NVD CPEs and advisory text match properly, and keep the raw build/CLR strings in **Notes**.

| Module / Package Name | Version | Ecosystem | Tech Stack | Vendor | CPE 2.3 *(optional)* | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `.NET Framework` | `4.8` | `microsoft` | `Runtime / Framework` | `microsoft` | `cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*` | `CLR 4.0.30319 / build 4.8.4805.0` |
| `ASP.NET` | `4.8` | `microsoft` | `Web Framework` | `microsoft` | `cpe:2.3:a:microsoft:asp.net:4.8:*:*:*:*:*:*:*` | `Detected ASP.NET 4.8.4805.0` |

### Example 2: Frontend JavaScript & CSS Libraries (`npm` vs Standalone `.min.js`)

For standard frontend packages (e.g., `font-awesome` `4.0.3`, `jquery` `3.6.0`), use **`Node.js (npm)`** (`npm`). For standalone/vendored `.min.js` plugins without a known npm package name (e.g., `jquery-alert-2.2.1.min.js`), use **`Generic / Other`** (`generic`) unless the file's header comment identifies an exact npm package name:

| Module / Package Name | Version | Ecosystem | Tech Stack | Vendor | PURL / CPE 2.3 *(optional)* | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `font-awesome` | `4.0.3` | `npm` | `Frontend UI` | `fontawesome` | `pkg:npm/font-awesome@4.0.3` | `font-awesome-4.0.3` |
| `jquery` | `3.6.0` | `npm` | `Frontend JS` | `jquery` | `pkg:npm/jquery@3.6.0` | `Core jQuery library` |
| `jquery-alert` | `2.2.1` | `generic` | `Frontend JS` | *(blank)* | *(blank)* | `Found as jquery-alert-2.2.1.min.js` |

### Example 3: Bulk Import

Click **📋 Bulk Import** and paste delimited lines (`name | version | ecosystem | tech_stack | vendor`):

```text
.NET Framework | 4.8 | microsoft | Runtime / Framework | microsoft
ASP.NET | 4.8 | microsoft | Web Framework | microsoft
font-awesome | 4.0.3 | npm | Frontend UI | fontawesome
jquery | 3.6.0 | npm | Frontend JS | jquery
jquery-alert | 2.2.1 | generic | Frontend JS |
Newtonsoft.Json | 12.0.3 | nuget | Backend Library |
```

You can also paste `requirements.txt` lines (e.g., `flask==2.2.2`) or `package.json` dependency blocks directly.

### Triaging Findings

After scanning, open the **🔍 CVE Check Table** tab to review discovered CVEs, update each finding's **Triage** dropdown (`open`, `investigating`, `mitigated`, `accepted_risk`, `false_positive`), or click **Details** to view CISA KEV / EPSS data, references, and save **Triage Notes** (preserved across future re-scans).

## Configuration (Environment Variables)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CVECHECK_HOST` | `0.0.0.0` | Bind address for the Flask server |
| `CVECHECK_PORT` | `8888` | HTTP port for the Web UI and API |
| `CVECHECK_DATA_DIR` | `./data` | Directory where SQLite database is stored |
| `CVECHECK_DB_PATH` | `./data/stackwatch.db` | Explicit path to the SQLite database file |
| `CVECHECK_HTTP_TIMEOUT` | `15.0` | Per-request HTTP timeout (seconds) for upstream CVE APIs |
| `NVD_API_KEY` | `""` | Optional NIST NVD v2.0 API key (can also be set in UI Settings) |
| `GITHUB_TOKEN` | `""` | Optional GitHub token for higher GHSA rate limits (can also be set in UI Settings) |

## REST API Overview

- `GET /api/health` — Server health & port check
- `GET /api/summary` — Dashboard KPIs, supported ecosystems/sources, recent scans
- `GET/POST /api/apps`, `PUT/DELETE /api/apps/<id>` — Manage applications
- `GET/POST /api/modules`, `POST /api/modules/bulk`, `PUT/DELETE /api/modules/<id>` — Manage tech stack modules
- `POST /api/scan` — Trigger async scan (`{}` for all, `{"app_id": ...}`, or `{"module_id": ...}`)
- `GET /api/scans`, `GET /api/scans/<id>` — Inspect scan progress and per-source status
- `GET /api/findings`, `PATCH /api/findings/<id>`, `GET /api/findings/export?format=csv|json` — Query, triage, and export CVE findings
- `GET/PUT /api/settings` — Manage enabled sources and API keys

## Running Tests

```bash
uv run pytest -v
```
