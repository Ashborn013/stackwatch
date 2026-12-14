from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, render_template, request

from stackwatch import db
from stackwatch.config import AppConfig
from stackwatch.scanner import start_background_scan


bp = Blueprint("main", __name__)

SUPPORTED_ECOSYSTEMS = [
    {"id": "pypi", "label": "Python (PyPI)"},
    {"id": "npm", "label": "Node.js (npm)"},
    {"id": "maven", "label": "Java (Maven)"},
    {"id": "go", "label": "Go"},
    {"id": "cargo", "label": "Rust (crates.io)"},
    {"id": "nuget", "label": ".NET (NuGet)"},
    {"id": "rubygems", "label": "Ruby (RubyGems)"},
    {"id": "packagist", "label": "PHP (Packagist)"},
    {"id": "pub", "label": "Dart / Flutter (Pub)"},
    {"id": "hex", "label": "Elixir / Erlang (Hex)"},
    {"id": "swift", "label": "Swift"},
    {"id": "debian", "label": "Debian"},
    {"id": "ubuntu", "label": "Ubuntu"},
    {"id": "alpine", "label": "Alpine Linux"},
    {"id": "linux", "label": "Linux Kernel / OS"},
    {"id": "microsoft", "label": "Microsoft / Windows"},
    {"id": "docker", "label": "Container / Docker"},
    {"id": "generic", "label": "Generic / Other"},
]

SUPPORTED_SOURCES = [
    {"id": "osv", "name": "OSV.dev", "role": "Discovery", "description": "Open Source Vulnerabilities (PyPI, npm, Maven, Go, Cargo, NuGet, Linux)"},
    {"id": "nvd", "name": "NVD v2.0", "role": "Discovery & CVSS", "description": "NIST National Vulnerability Database API v2.0 (CPE & keyword ranges)"},
    {"id": "github", "name": "GitHub Advisories", "role": "Discovery", "description": "GitHub Security Advisory Database (GHSA)"},
    {"id": "msrc", "name": "MSRC v3.0", "role": "Discovery & Enrichment", "description": "Microsoft Security Response Center CVRF v3.0"},
    {"id": "depsdev", "name": "Deps.dev", "role": "Discovery", "description": "Google Open Source Insights v3 Advisories"},
    {"id": "euvd", "name": "ENISA EUVD", "role": "Discovery & Enrichment", "description": "European Union Vulnerability Database"},
    {"id": "circl", "name": "CIRCL Vulnerability-Lookup", "role": "Discovery & Enrichment", "description": "CIRCL Open Source Vulnerability Aggregator"},
    {"id": "cveorg", "name": "CVE.org", "role": "Enrichment", "description": "Official CVE Services v5 CNA Record API"},
    {"id": "cisa_kev", "name": "CISA KEV", "role": "Exploitation Intel", "description": "CISA Known Exploited Vulnerabilities Catalog"},
    {"id": "epss", "name": "FIRST EPSS", "role": "Exploitation Intel", "description": "FIRST Exploit Prediction Scoring System"},
]


def _db_path() -> Path:
    return Path(current_app.config["CVE_DB_PATH"])


def _app_config() -> AppConfig:
    return current_app.config["CVE_APP_CONFIG"]


@bp.route("/")
def index() -> str:
    return render_template("index.html")


@bp.route("/api/health")
def health() -> Response:
    return jsonify({"status": "ok", "port": _app_config().port})


@bp.route("/api/summary")
def summary() -> Response:
    db_path = _db_path()
    data = db.get_dashboard_summary(db_path)
    data["ecosystems"] = SUPPORTED_ECOSYSTEMS
    data["sources"] = SUPPORTED_SOURCES
    data["recent_scans"] = db.list_scan_runs(db_path, limit=5)
    return jsonify(data)


# --- Apps ---

@bp.route("/api/apps", methods=["GET"])
def api_list_apps() -> Response:
    return jsonify({"apps": db.list_apps(_db_path())})


@bp.route("/api/apps", methods=["POST"])
def api_create_app() -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name") or "").strip()
    if not name:
        return jsonify({"error": "App name is required"}), 400
    try:
        app_obj = db.create_app(
            _db_path(),
            name=name,
            description=str(payload.get("description") or ""),
            owner=str(payload.get("owner") or ""),
            environment=str(payload.get("environment") or "production"),
        )
        return jsonify({"app": app_obj}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": f"App '{name}' already exists"}), 409


@bp.route("/api/apps/<int:app_id>", methods=["PUT"])
def api_update_app(app_id: int) -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    try:
        updated = db.update_app(
            _db_path(),
            app_id=app_id,
            name=payload.get("name"),
            description=payload.get("description"),
            owner=payload.get("owner"),
            environment=payload.get("environment"),
        )
    except sqlite3.IntegrityError:
        return jsonify({"error": "App name already exists"}), 409
    if not updated:
        return jsonify({"error": "App not found"}), 404
    return jsonify({"app": updated}), 200


@bp.route("/api/apps/<int:app_id>", methods=["DELETE"])
def api_delete_app(app_id: int) -> tuple[Response, int]:
    ok = db.delete_app(_db_path(), app_id)
    if not ok:
        return jsonify({"error": "App not found"}), 404
    return jsonify({"deleted": True}), 200


# --- Modules / Tech Stacks ---

@bp.route("/api/modules", methods=["GET"])
def api_list_modules() -> Response:
    app_id = request.args.get("app_id", type=int)
    return jsonify({"modules": db.list_modules(_db_path(), app_id=app_id)})


@bp.route("/api/modules", methods=["POST"])
def api_create_module() -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    app_id = payload.get("app_id")
    name = str(payload.get("name") or "").strip()
    version = str(payload.get("version") or "").strip()
    if not app_id or not db.get_app(_db_path(), int(app_id)):
        return jsonify({"error": "Valid app_id is required"}), 400
    if not name or not version:
        return jsonify({"error": "Module name and identified version are required"}), 400

    mod = db.create_module(
        _db_path(),
        app_id=int(app_id),
        name=name,
        version=version,
        tech_stack=str(payload.get("tech_stack") or ""),
        ecosystem=str(payload.get("ecosystem") or "generic"),
        vendor=str(payload.get("vendor") or ""),
        purl=str(payload.get("purl") or ""),
        cpe=str(payload.get("cpe") or ""),
        notes=str(payload.get("notes") or ""),
    )
    return jsonify({"module": mod}), 201


def _parse_bulk_modules(raw_text: str, default_ecosystem: str, default_tech_stack: str) -> list[dict[str, str]]:
    text = raw_text.strip()
    if not text:
        return []

    parsed: list[dict[str, str]] = []

    # Try package.json format first
    if text.startswith("{"):
        try:
            pkg = json.loads(text)
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                deps = pkg.get(section)
                if isinstance(deps, dict):
                    for name, ver in deps.items():
                        clean_ver = re.sub(r"^[~^=<>v\s]+", "", str(ver)).split(" ")[0]
                        if name and clean_ver and clean_ver != "*":
                            parsed.append(
                                {
                                    "name": str(name),
                                    "version": clean_ver,
                                    "ecosystem": "npm" if default_ecosystem == "generic" else default_ecosystem,
                                    "tech_stack": default_tech_stack or "Node.js",
                                    "vendor": "",
                                }
                            )
            if parsed:
                return parsed
        except Exception:
            pass

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comment
        line = line.split(" #", 1)[0].strip()

        # Pipe or comma-separated: name, version, ecosystem, tech_stack, vendor
        if "|" in line or ("," in line and "==" not in line):
            sep = "|" if "|" in line else ","
            parts = [p.strip() for p in line.split(sep)]
            if len(parts) >= 2 and parts[0] and parts[1]:
                parsed.append(
                    {
                        "name": parts[0],
                        "version": parts[1],
                        "ecosystem": parts[2].lower() if len(parts) > 2 and parts[2] else default_ecosystem,
                        "tech_stack": parts[3] if len(parts) > 3 and parts[3] else default_tech_stack,
                        "vendor": parts[4] if len(parts) > 4 else "",
                    }
                )
                continue

        # requirements.txt / pip style: pkg==1.2.3 or pkg>=1.2.3
        m = re.match(r"^([A-Za-z0-9_.\-\[\]/@]+)\s*(?:==|>=|<=|~=|@)\s*([A-Za-z0-9._+\-]+)", line)
        if m:
            pkg_name = re.sub(r"\[.*\]$", "", m.group(1)).strip()
            ver = m.group(2).strip()
            eco = default_ecosystem
            if eco == "generic" and "@" in line and not line.startswith("@"):
                eco = "npm"
            elif eco == "generic" and "==" in line:
                eco = "pypi"
            parsed.append(
                {
                    "name": pkg_name,
                    "version": ver,
                    "ecosystem": eco,
                    "tech_stack": default_tech_stack,
                    "vendor": "",
                }
            )
            continue

        # Space-separated: "nginx 1.24.0"
        parts = line.split()
        if len(parts) >= 2:
            parsed.append(
                {
                    "name": parts[0],
                    "version": parts[1].lstrip("v"),
                    "ecosystem": default_ecosystem,
                    "tech_stack": default_tech_stack,
                    "vendor": "",
                }
            )

    return parsed


@bp.route("/api/modules/bulk", methods=["POST"])
def api_bulk_create_modules() -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    app_id = payload.get("app_id")
    if not app_id or not db.get_app(_db_path(), int(app_id)):
        return jsonify({"error": "Valid app_id is required"}), 400

    raw_text = str(payload.get("raw_text") or "")
    default_ecosystem = str(payload.get("ecosystem") or "generic").lower()
    default_tech_stack = str(payload.get("tech_stack") or "")

    entries = _parse_bulk_modules(raw_text, default_ecosystem, default_tech_stack)
    if not entries:
        return jsonify({"error": "No valid modules found in input"}), 400

    created = []
    for entry in entries:
        created.append(
            db.create_module(
                _db_path(),
                app_id=int(app_id),
                name=entry["name"],
                version=entry["version"],
                tech_stack=entry["tech_stack"],
                ecosystem=entry["ecosystem"],
                vendor=entry["vendor"],
            )
        )
    return jsonify({"created": created, "count": len(created)}), 201


@bp.route("/api/modules/<int:module_id>", methods=["PUT"])
def api_update_module(module_id: int) -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    updated = db.update_module(_db_path(), module_id, payload)
    if not updated:
        return jsonify({"error": "Module not found"}), 404
    return jsonify({"module": updated}), 200


@bp.route("/api/modules/<int:module_id>", methods=["DELETE"])
def api_delete_module(module_id: int) -> tuple[Response, int]:
    ok = db.delete_module(_db_path(), module_id)
    if not ok:
        return jsonify({"error": "Module not found"}), 404
    return jsonify({"deleted": True}), 200


# --- Scanning ---

@bp.route("/api/scan", methods=["POST"])
def api_start_scan() -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    app_id = payload.get("app_id")
    module_id = payload.get("module_id")
    app_id_int = int(app_id) if app_id is not None else None
    module_id_int = int(module_id) if module_id is not None else None

    scan = start_background_scan(_db_path(), _app_config(), app_id=app_id_int, module_id=module_id_int)
    return jsonify({"scan": scan}), 202


@bp.route("/api/scans", methods=["GET"])
def api_list_scans() -> Response:
    return jsonify({"scans": db.list_scan_runs(_db_path(), limit=25)})


@bp.route("/api/scans/<int:scan_id>", methods=["GET"])
def api_get_scan(scan_id: int) -> tuple[Response, int]:
    scan = db.get_scan_run(_db_path(), scan_id)
    if not scan:
        return jsonify({"error": "Scan run not found"}), 404
    return jsonify({"scan": scan}), 200


# --- Findings / CVE Check Table ---

def _findings_from_query() -> list[dict[str, Any]]:
    app_id = request.args.get("app_id", type=int)
    module_id = request.args.get("module_id", type=int)
    severity = request.args.get("severity") or None
    kev_only = request.args.get("kev_only", "").lower() in ("1", "true", "yes")
    triage_status = request.args.get("triage_status") or None
    source = request.args.get("source") or None
    search = request.args.get("search") or None
    return db.list_findings(
        _db_path(),
        app_id=app_id,
        module_id=module_id,
        severity=severity,
        kev_only=kev_only,
        triage_status=triage_status,
        source=source,
        search=search,
    )


@bp.route("/api/findings", methods=["GET"])
def api_list_findings() -> Response:
    items = _findings_from_query()
    return jsonify({"findings": items, "count": len(items)})


@bp.route("/api/findings/<int:finding_id>", methods=["PATCH"])
def api_update_finding(finding_id: int) -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    updated = db.update_finding_triage(
        _db_path(),
        finding_id=finding_id,
        triage_status=payload.get("triage_status"),
        triage_notes=payload.get("triage_notes"),
    )
    if not updated:
        return jsonify({"error": "Finding not found"}), 404
    return jsonify({"finding": updated}), 200


@bp.route("/api/findings/export", methods=["GET"])
def api_export_findings() -> Response:
    fmt = (request.args.get("format") or "json").lower()
    items = _findings_from_query()
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "CVE ID",
                "App",
                "Tech Stack",
                "Ecosystem",
                "Module",
                "Version",
                "Latest Version",
                "Severity",
                "CVSS",
                "EPSS",
                "CISA KEV",
                "Confidence",
                "Triage Status",
                "Fixed Versions",
                "Matched Sources",
                "All Sources",
                "Summary",
            ]
        )
        for f in items:
            writer.writerow(
                [
                    f["cve_id"],
                    f["app_name"],
                    f["tech_stack"],
                    f["ecosystem"],
                    f["module_name"],
                    f["module_version"],
                    f.get("latest_version") or "",
                    f["severity"],
                    f["cvss_score"] if f["cvss_score"] is not None else "",
                    f"{f['epss_score']:.4f}" if f["epss_score"] is not None else "",
                    "YES" if f["in_kev"] else "NO",
                    f["match_confidence"],
                    f["triage_status"],
                    ", ".join(f["fixed_versions"]),
                    ", ".join(f["matched_sources"]),
                    ", ".join(f["sources"]),
                    f["summary"],
                ]
            )
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=cve_check_table.csv"},
        )
    return Response(
        json.dumps({"findings": items}, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=cve_check_table.json"},
    )


# --- Settings ---

@bp.route("/api/settings", methods=["GET"])
def api_get_settings() -> Response:
    raw = db.get_settings(_db_path())
    enabled_raw = raw.get("enabled_sources")
    try:
        enabled = json.loads(enabled_raw) if enabled_raw else [s["id"] for s in SUPPORTED_SOURCES]
    except Exception:
        enabled = [s["id"] for s in SUPPORTED_SOURCES]
    return jsonify(
        {
            "has_nvd_api_key": bool(raw.get("nvd_api_key") or _app_config().nvd_api_key),
            "has_github_token": bool(raw.get("github_token") or _app_config().github_token),
            "enabled_sources": enabled,
        }
    )


@bp.route("/api/settings", methods=["PUT"])
def api_update_settings() -> Response:
    payload = request.get_json(silent=True) or {}
    updates: dict[str, str] = {}
    if "nvd_api_key" in payload and payload["nvd_api_key"] is not None:
        updates["nvd_api_key"] = str(payload["nvd_api_key"]).strip()
    if "github_token" in payload and payload["github_token"] is not None:
        updates["github_token"] = str(payload["github_token"]).strip()
    if "enabled_sources" in payload and isinstance(payload["enabled_sources"], list):
        updates["enabled_sources"] = json.dumps([str(s).lower() for s in payload["enabled_sources"]])
    db.save_settings(_db_path(), updates)
    return api_get_settings()
