<div align="center">

# 🛡️ StackWatch

**Application Inventory, Tech Stack Tracker & Multi-Source CVE Enumerator**

[![Python](https://img.shields.io/badge/Python-%3E%3D3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1%2B-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![httpx](https://img.shields.io/badge/Async-httpx-2C5BB4?style=for-the-badge)](https://www.python-httpx.org/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![uv](https://img.shields.io/badge/Managed%20with-uv-DE5FE9?style=for-the-badge)](https://docs.astral.sh/uv/)

Query **10 vulnerability & threat-intelligence APIs** concurrently, deduplicate advisories by canonical CVE ID, enrich findings with **CISA KEV** & **FIRST EPSS**, and triage everything in a zero-build Web UI on port `8888`.

[Features](#-key-features) · [Architecture](#-scan-pipeline) · [Quick Start](#-quick-start) · [Usage Examples](#-how-to-add-tech-stacks--scan-for-cves) · [Sources](#-integrated-intelligence-sources) · [API](#-rest-api-overview)

</div>

---

## ✨ Key Features

- **📦 App & Tech Stack Inventory** — Organize applications (`name`, `environment`, `owner`, `description`) and track each component's `version`, `ecosystem`, `vendor`, `PURL`, and `CPE 2.3`.
- **⚡ Two-Phase Async Scanner** — Runs concurrent discovery across 7 feeds per module, merges hits by canonical `CVE-YYYY-NNNN` ID, and enriches findings with exploitation and CNA metadata.
- **📋 Smart Bulk Import** — Paste `requirements.txt`, `package.json`, or delimited lines (`name | version | ecosystem | tech_stack | vendor`) directly into the UI.
- **🔍 Interactive CVE Check Table** — Filter by application, severity (`CRITICAL` → `UNKNOWN`), source, triage state, **CISA KEV** status, or full-text search.
- **🏷️ Persistent Triage & Exports** — Track status (`open`, `investigating`, `mitigated`, `accepted_risk`, `false_positive`) and analyst notes across re-scans, and export filtered views to **CSV** or **JSON**.
- **⚙️ Live Source & Key Management** — Enable/disable individual intelligence feeds and store optional NVD / GitHub API keys in local SQLite settings.

---

## 🔄 Scan Pipeline

```mermaid
flowchart LR
    A["📦 App Module\n(Name, Version, Ecosystem,\nVendor, PURL, CPE)"] --> B["⚡ Phase 1: Concurrent Discovery\nOSV · NVD · GitHub · MSRC\nDeps.dev · EUVD · CIRCL"]
    B --> C["🧩 Deduplicate & Rank\nCanonical CVE ID · Max CVSS\nMatch Confidence"]
    C --> D["🎯 Phase 2: Enrichment\nCISA KEV · FIRST EPSS\nCVE.org · MSRC · EUVD · CIRCL"]
    D --> E["🗄️ SQLite (WAL)\nPreserves Triage & Notes"]
    E --> F["🖥️ Web UI / CSV / JSON"]
```

---

## 🚀 Quick Start

```bash
# Install dependencies
uv sync

# Start StackWatch (http://127.0.0.1:8888)
uv run python main.py
```

> [!TIP]
> StackWatch runs directly with Flask + vanilla HTML/CSS/JS—no Node.js build step required.

---

## 🧭 How to Add Tech Stacks & Scan for CVEs

1. Click **+ Add App** in the left sidebar to create an application (e.g., `Customer Portal`).
2. Click **+ Add Module** (or **📋 Bulk Import**) to add each detected runtime, framework, or library.
3. Click **⚡ Scan App** (or **⚡ Scan All Apps**) and review results in **🔍 CVE Check Table**.

### Field Reference

| Field | Used for CVE Matching? | Guidance |
| :--- | :---: | :--- |
| **Module / Package Name \*** | ✅ | Canonical package or product name (e.g., `jquery`, `font-awesome`, `.NET Framework`, `ASP.NET`). |
| **Identified Version \*** | ✅ | Clean release version (`4.8`, `3.6.0`, `4.0.3`) rather than internal CLR/build numbers (`4.0.30319`, `4.8.4805.0`). |
| **Ecosystem \*** | ✅ | Controls package-registry lookups (`OSV.dev`, `GitHub Advisories`, `Deps.dev`) and triggers `MSRC v3.0` for Microsoft targets. |
| **Tech Stack Layer / Label** | 🟡 Partial | Organizational label (e.g., `Web Framework`, `Frontend JS`). Used in MSRC keyword detection and UI search. |
| **Vendor** *(optional)* | ✅ | Narrows **NVD v2.0**, **MSRC v3.0**, and **CIRCL** searches (e.g., `microsoft`, `jquery`, `fontawesome`). |
| **PURL** *(optional)* | ✅ | Package URL for **OSV.dev** (e.g., `pkg:npm/jquery@3.6.0`). Leave blank for OS/runtime components. |
| **CPE 2.3** *(optional)* | ✅ | Switches **NVD v2.0** from keyword search to `virtualMatchString` matching. |
| **Notes** *(optional)* | ❌ Reference only | Shown under the module in the inventory table (e.g., `CLR 4.0.30319`, `jquery-alert-2.2.1.min.js`). **Not** sent to CVE APIs or searched in the CVE table. |

### Example 1 — Windows / `.NET Framework` & `ASP.NET` Runtimes

When recon reports `.NET 4.0.30319` (the shared .NET 4.x CLR header) and `ASP.NET 4.8.4805.0` (a `.NET Framework 4.8` build):

- Select **`Microsoft / Windows`** (`microsoft`) rather than `.NET (NuGet)` (`nuget`) — `.NET Framework` and `ASP.NET` are Windows runtimes, not NuGet packages. (`nuget` is for NuGet libraries such as `Newtonsoft.Json`.)
- Set **Identified Version** to **`4.8`** so NVD CPEs and advisory text match accurately, and store the raw CLR/build numbers in **Notes**.

| Module / Package Name | Version | Ecosystem | Tech Stack | Vendor | CPE 2.3 *(optional)* | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `.NET Framework` | `4.8` | `microsoft` | `Runtime / Framework` | `microsoft` | `cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*` | `CLR 4.0.30319 / build 4.8.4805.0` |
| `ASP.NET` | `4.8` | `microsoft` | `Web Framework` | `microsoft` | `cpe:2.3:a:microsoft:asp.net:4.8:*:*:*:*:*:*:*` | `Detected ASP.NET 4.8.4805.0` |

### Example 2 — Frontend Libraries (`npm` vs. Standalone `.min.js`)

Use **`Node.js (npm)`** (`npm`) for standard frontend packages (`font-awesome`, `jquery`). For standalone/vendored `.min.js` files without a known npm package name (e.g., `jquery-alert-2.2.1.min.js`), use **`Generic / Other`** (`generic`) unless the file's header comment names an upstream npm package.

| Module / Package Name | Version | Ecosystem | Tech Stack | Vendor | PURL *(optional)* | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `font-awesome` | `4.0.3` | `npm` | `Frontend UI` | `fontawesome` | `pkg:npm/font-awesome@4.0.3` | `font-awesome-4.0.3` |
| `jquery` | `3.6.0` | `npm` | `Frontend JS` | `jquery` | `pkg:npm/jquery@3.6.0` | `Core jQuery library` |
| `jquery-alert` | `2.2.1` | `generic` | `Frontend JS` | *(blank)* | *(blank)* | `Found as jquery-alert-2.2.1.min.js` |

### Example 3 — Bulk Import & Triage

Click **📋 Bulk Import** and paste delimited lines (`name | version | ecosystem | tech_stack | vendor`), `requirements.txt` specs (`flask==2.2.2`), or `package.json` dependency blocks:

```text
.NET Framework | 4.8 | microsoft | Runtime / Framework | microsoft
ASP.NET | 4.8 | microsoft | Web Framework | microsoft
font-awesome | 4.0.3 | npm | Frontend UI | fontawesome
jquery | 3.6.0 | npm | Frontend JS | jquery
jquery-alert | 2.2.1 | generic | Frontend JS |
Newtonsoft.Json | 12.0.3 | nuget | Backend Library |
```

After scanning, switch to **🔍 CVE Check Table** to filter findings, set triage states (`open`, `investigating`, `mitigated`, `accepted_risk`, `false_positive`), save **Triage Notes** in the CVE details modal (preserved across future scans), and export **CSV** or **JSON**.

---

## 📡 Integrated Intelligence Sources

| Source | Role | Endpoint / Feed |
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

---

## 🌐 Supported Ecosystems

| Category | Ecosystem IDs |
| :--- | :--- |
| **Package Managers** | `pypi` · `npm` · `maven` · `go` · `cargo` · `nuget` · `rubygems` · `packagist` · `pub` · `hex` · `swift` |
| **Linux / OS** | `debian` · `ubuntu` · `alpine` · `linux` |
| **Platform / Other** | `microsoft` · `docker` · `generic` |

---

## ⚙️ Configuration (Environment Variables)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CVECHECK_HOST` | `0.0.0.0` | Bind address for the Flask server |
| `CVECHECK_PORT` | `8888` | HTTP port for the Web UI and API |
| `CVECHECK_DATA_DIR` | `./data` | Directory where SQLite database is stored |
| `CVECHECK_DB_PATH` | `./data/stackwatch.db` | Explicit path to the SQLite database file |
| `CVECHECK_HTTP_TIMEOUT` | `15.0` | Per-request HTTP timeout (seconds) for upstream CVE APIs |
| `NVD_API_KEY` | `""` | Optional NIST NVD v2.0 API key *(also configurable in UI Settings)* |
| `GITHUB_TOKEN` | `""` | Optional GitHub token for higher GHSA rate limits *(also configurable in UI Settings)* |

---

## 🔌 REST API Overview

| Method & Path | Purpose |
| :--- | :--- |
| `GET /api/health` | Server health & port check |
| `GET /api/summary` | Dashboard KPIs, supported ecosystems/sources, recent scans |
| `GET` / `POST /api/apps` · `PUT` / `DELETE /api/apps/<id>` | Create, list, update, and delete applications |
| `GET` / `POST /api/modules` · `POST /api/modules/bulk` · `PUT` / `DELETE /api/modules/<id>` | Manage or bulk-import tech stack modules |
| `POST /api/scan` | Trigger async scan (`{}` all, `{"app_id": ...}`, or `{"module_id": ...}`) |
| `GET /api/scans` · `GET /api/scans/<id>` | Inspect scan progress and per-source status |
| `GET /api/findings` · `PATCH /api/findings/<id>` · `GET /api/findings/export?format=csv\|json` | Query, triage, and export CVE findings |
| `GET` / `PUT /api/settings` | Manage enabled sources and API keys |

---

## 🗂️ Project Layout

```text
├── main.py                      # Entrypoint (runs Flask on port 8888)
├── pyproject.toml               # uv dependencies & pytest configuration
├── stackwatch/
│   ├── __init__.py              # Flask app factory & SQLite initialization
│   ├── config.py                # AppConfig dataclass & env var defaults
│   ├── db.py                    # SQLite persistence (WAL mode), triage & cache
│   ├── version_matcher.py       # Ecosystem aliases, version & range matchers
│   ├── scanner.py               # Two-phase async discovery & enrichment engine
│   ├── routes.py                # Web UI, REST API & bulk module parser
│   ├── sources/                 # OSV, NVD, GitHub, MSRC, Deps.dev, EUVD, CIRCL, CVE.org, KEV, EPSS
│   ├── templates/index.html     # Single-page dashboard UI
│   └── static/                  # Vanilla JS & CSS frontend
└── tests/                       # API, scanner & version matcher test suite
```

---

## 🧪 Running Tests

```bash
uv run pytest -v
```
