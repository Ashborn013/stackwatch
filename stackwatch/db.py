from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from stackwatch.version_matcher import compare_versions, normalize_version_str

_DB_LOCK = threading.RLock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def get_conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    with _DB_LOCK:
        conn = _connect(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db(db_path: Path) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                owner TEXT NOT NULL DEFAULT '',
                environment TEXT NOT NULL DEFAULT 'production',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS modules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                tech_stack TEXT NOT NULL DEFAULT '',
                ecosystem TEXT NOT NULL DEFAULT 'generic',
                vendor TEXT NOT NULL DEFAULT '',
                version TEXT NOT NULL,
                purl TEXT NOT NULL DEFAULT '',
                cpe TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                latest_version TEXT NOT NULL DEFAULT '',
                latest_version_checked_at TEXT,
                last_scanned_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_modules_app_id ON modules(app_id);

            CREATE TABLE IF NOT EXISTS cves (
                cve_id TEXT PRIMARY KEY,
                primary_id TEXT NOT NULL,
                aliases_json TEXT NOT NULL DEFAULT '[]',
                summary TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'UNKNOWN',
                cvss_score REAL,
                cvss_vector TEXT NOT NULL DEFAULT '',
                cwe_ids_json TEXT NOT NULL DEFAULT '[]',
                epss_score REAL,
                epss_percentile REAL,
                in_kev INTEGER NOT NULL DEFAULT 0,
                kev_date_added TEXT NOT NULL DEFAULT '',
                kev_due_date TEXT NOT NULL DEFAULT '',
                kev_ransomware TEXT NOT NULL DEFAULT '',
                kev_required_action TEXT NOT NULL DEFAULT '',
                published_at TEXT NOT NULL DEFAULT '',
                modified_at TEXT NOT NULL DEFAULT '',
                references_json TEXT NOT NULL DEFAULT '[]',
                sources_json TEXT NOT NULL DEFAULT '[]',
                raw_enrichment_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id INTEGER NOT NULL,
                module_id INTEGER NOT NULL,
                cve_id TEXT NOT NULL,
                matched_sources_json TEXT NOT NULL DEFAULT '[]',
                match_confidence TEXT NOT NULL DEFAULT 'range',
                fixed_versions_json TEXT NOT NULL DEFAULT '[]',
                triage_status TEXT NOT NULL DEFAULT 'open',
                triage_notes TEXT NOT NULL DEFAULT '',
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                UNIQUE(module_id, cve_id),
                FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE,
                FOREIGN KEY (module_id) REFERENCES modules(id) ON DELETE CASCADE,
                FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_findings_app_id ON findings(app_id);
            CREATE INDEX IF NOT EXISTS idx_findings_module_id ON findings(module_id);
            CREATE INDEX IF NOT EXISTS idx_findings_cve_id ON findings(cve_id);

            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id INTEGER,
                module_id INTEGER,
                status TEXT NOT NULL,
                total_modules INTEGER NOT NULL DEFAULT 0,
                completed_modules INTEGER NOT NULL DEFAULT 0,
                total_findings INTEGER NOT NULL DEFAULT 0,
                source_stats_json TEXT NOT NULL DEFAULT '{}',
                error_message TEXT NOT NULL DEFAULT '',
                started_at TEXT NOT NULL,
                finished_at TEXT
            );

            CREATE TABLE IF NOT EXISTS cache_entries (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(modules)").fetchall()}
        if "latest_version" not in cols:
            conn.execute("ALTER TABLE modules ADD COLUMN latest_version TEXT NOT NULL DEFAULT ''")
        if "latest_version_checked_at" not in cols:
            conn.execute("ALTER TABLE modules ADD COLUMN latest_version_checked_at TEXT")


def _compute_version_status(installed: str, latest: str) -> str:
    inst = normalize_version_str(installed)
    lat = normalize_version_str(latest)
    if not inst or not lat:
        return ""
    if not any(c.isdigit() for c in inst) or not any(c.isdigit() for c in lat):
        return ""
    cmp = compare_versions(inst, lat)
    if cmp < 0:
        return "outdated"
    if cmp == 0:
        return "current"
    return "ahead"


def _attach_module_version_status(mod: dict[str, Any]) -> dict[str, Any]:
    mod.setdefault("latest_version", "")
    mod["version_status"] = _compute_version_status(
        str(mod.get("version") or ""),
        str(mod.get("latest_version") or ""),
    )
    return mod


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


# --- Apps ---

def list_apps(db_path: Path) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                a.*,
                COUNT(DISTINCT m.id) AS module_count,
                COUNT(DISTINCT f.id) AS finding_count,
                SUM(CASE WHEN c.severity = 'CRITICAL' AND f.id IS NOT NULL THEN 1 ELSE 0 END) AS critical_count,
                SUM(CASE WHEN c.severity = 'HIGH' AND f.id IS NOT NULL THEN 1 ELSE 0 END) AS high_count,
                SUM(CASE WHEN c.in_kev = 1 AND f.id IS NOT NULL THEN 1 ELSE 0 END) AS kev_count
            FROM apps a
            LEFT JOIN modules m ON m.app_id = a.id
            LEFT JOIN findings f ON f.module_id = m.id
            LEFT JOIN cves c ON c.cve_id = f.cve_id
            GROUP BY a.id
            ORDER BY a.updated_at DESC, a.id DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def get_app(db_path: Path, app_id: int) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
        return dict(row) if row else None


def create_app(
    db_path: Path,
    name: str,
    description: str = "",
    owner: str = "",
    environment: str = "production",
) -> dict[str, Any]:
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO apps (name, description, owner, environment, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (name.strip(), description.strip(), owner.strip(), environment.strip() or "production", now, now),
        )
        row = conn.execute("SELECT * FROM apps WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)


def update_app(
    db_path: Path,
    app_id: int,
    name: str | None = None,
    description: str | None = None,
    owner: str | None = None,
    environment: str | None = None,
) -> dict[str, Any] | None:
    existing = get_app(db_path, app_id)
    if not existing:
        return None
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            UPDATE apps
            SET name = ?, description = ?, owner = ?, environment = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                name.strip() if name is not None else existing["name"],
                description.strip() if description is not None else existing["description"],
                owner.strip() if owner is not None else existing["owner"],
                environment.strip() if environment is not None else existing["environment"],
                now,
                app_id,
            ),
        )
        row = conn.execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
        return dict(row) if row else None


def delete_app(db_path: Path, app_id: int) -> bool:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM apps WHERE id = ?", (app_id,))
        return cur.rowcount > 0


# --- Modules / Tech Stacks ---

def list_modules(db_path: Path, app_id: int | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT
            m.*,
            a.name AS app_name,
            COUNT(DISTINCT f.id) AS finding_count,
            SUM(CASE WHEN c.severity = 'CRITICAL' AND f.id IS NOT NULL THEN 1 ELSE 0 END) AS critical_count,
            SUM(CASE WHEN c.severity = 'HIGH' AND f.id IS NOT NULL THEN 1 ELSE 0 END) AS high_count,
            SUM(CASE WHEN c.in_kev = 1 AND f.id IS NOT NULL THEN 1 ELSE 0 END) AS kev_count
        FROM modules m
        JOIN apps a ON a.id = m.app_id
        LEFT JOIN findings f ON f.module_id = m.id
        LEFT JOIN cves c ON c.cve_id = f.cve_id
    """
    params: tuple[Any, ...] = ()
    if app_id is not None:
        query += " WHERE m.app_id = ?"
        params = (app_id,)
    query += " GROUP BY m.id ORDER BY a.name ASC, m.tech_stack ASC, m.name ASC"
    with get_conn(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [_attach_module_version_status(dict(r)) for r in rows]


def get_module(db_path: Path, module_id: int) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute(
            """
            SELECT m.*, a.name AS app_name
            FROM modules m
            JOIN apps a ON a.id = m.app_id
            WHERE m.id = ?
            """,
            (module_id,),
        ).fetchone()
        return _attach_module_version_status(dict(row)) if row else None


def create_module(
    db_path: Path,
    app_id: int,
    name: str,
    version: str,
    tech_stack: str = "",
    ecosystem: str = "generic",
    vendor: str = "",
    purl: str = "",
    cpe: str = "",
    notes: str = "",
) -> dict[str, Any]:
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO modules (
                app_id, name, tech_stack, ecosystem, vendor, version, purl, cpe, notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                app_id,
                name.strip(),
                tech_stack.strip(),
                (ecosystem or "generic").strip().lower(),
                vendor.strip(),
                version.strip(),
                purl.strip(),
                cpe.strip(),
                notes.strip(),
                now,
                now,
            ),
        )
        conn.execute("UPDATE apps SET updated_at = ? WHERE id = ?", (now, app_id))
        row = conn.execute(
            "SELECT m.*, a.name AS app_name FROM modules m JOIN apps a ON a.id = m.app_id WHERE m.id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return _attach_module_version_status(dict(row))


def update_module(db_path: Path, module_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
    existing = get_module(db_path, module_id)
    if not existing:
        return None
    now = utc_now_iso()
    allowed = ("name", "tech_stack", "ecosystem", "vendor", "version", "purl", "cpe", "notes")
    updated = {k: (str(fields[k]).strip() if k in fields and fields[k] is not None else existing[k]) for k in allowed}
    updated["ecosystem"] = (updated["ecosystem"] or "generic").lower()
    identity_changed = (
        updated["name"] != existing["name"] or updated["ecosystem"] != (existing["ecosystem"] or "generic").lower()
    )
    latest_version = "" if identity_changed else existing.get("latest_version", "")
    latest_checked = None if identity_changed else existing.get("latest_version_checked_at")
    with get_conn(db_path) as conn:
        conn.execute(
            """
            UPDATE modules
            SET name = ?, tech_stack = ?, ecosystem = ?, vendor = ?, version = ?,
                purl = ?, cpe = ?, notes = ?, latest_version = ?, latest_version_checked_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                updated["name"],
                updated["tech_stack"],
                updated["ecosystem"],
                updated["vendor"],
                updated["version"],
                updated["purl"],
                updated["cpe"],
                updated["notes"],
                latest_version,
                latest_checked,
                now,
                module_id,
            ),
        )
    return get_module(db_path, module_id)


def mark_module_scanned(db_path: Path, module_id: int, latest_version: str | None = None) -> None:
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        if latest_version:
            conn.execute(
                """
                UPDATE modules
                SET latest_version = ?, latest_version_checked_at = ?, last_scanned_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (latest_version.strip(), now, now, now, module_id),
            )
        else:
            conn.execute("UPDATE modules SET last_scanned_at = ?, updated_at = ? WHERE id = ?", (now, now, module_id))


def delete_module(db_path: Path, module_id: int) -> bool:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM modules WHERE id = ?", (module_id,))
        return cur.rowcount > 0


# --- CVEs & Findings ---

def upsert_cve(db_path: Path, cve_data: dict[str, Any]) -> None:
    now = utc_now_iso()
    cve_id = cve_data["cve_id"]
    with get_conn(db_path) as conn:
        existing_row = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
        existing = dict(existing_row) if existing_row else {}

        aliases = sorted(set(_json_loads(existing.get("aliases_json"), [])) | set(cve_data.get("aliases", [])))
        cwes = sorted(set(_json_loads(existing.get("cwe_ids_json"), [])) | set(cve_data.get("cwe_ids", [])))
        refs = list(dict.fromkeys(_json_loads(existing.get("references_json"), []) + list(cve_data.get("references", []))))[:40]
        sources = sorted(set(_json_loads(existing.get("sources_json"), [])) | set(cve_data.get("sources", [])))

        raw_enrichment = _json_loads(existing.get("raw_enrichment_json"), {})
        if cve_data.get("raw_enrichment"):
            raw_enrichment.update(cve_data["raw_enrichment"])

        summary = cve_data.get("summary") or existing.get("summary") or ""
        description = cve_data.get("description") or existing.get("description") or ""
        if len(existing.get("description") or "") > len(description):
            description = existing["description"]

        severity = cve_data.get("severity") or existing.get("severity") or "UNKNOWN"
        if severity == "UNKNOWN" and existing.get("severity"):
            severity = existing["severity"]

        cvss_score = cve_data.get("cvss_score")
        if cvss_score is None:
            cvss_score = existing.get("cvss_score")
        cvss_vector = cve_data.get("cvss_vector") or existing.get("cvss_vector") or ""

        epss_score = cve_data.get("epss_score") if cve_data.get("epss_score") is not None else existing.get("epss_score")
        epss_percentile = (
            cve_data.get("epss_percentile")
            if cve_data.get("epss_percentile") is not None
            else existing.get("epss_percentile")
        )

        in_kev = 1 if (cve_data.get("in_kev") or existing.get("in_kev")) else 0
        kev_date_added = cve_data.get("kev_date_added") or existing.get("kev_date_added") or ""
        kev_due_date = cve_data.get("kev_due_date") or existing.get("kev_due_date") or ""
        kev_ransomware = cve_data.get("kev_ransomware") or existing.get("kev_ransomware") or ""
        kev_required_action = cve_data.get("kev_required_action") or existing.get("kev_required_action") or ""

        published_at = cve_data.get("published_at") or existing.get("published_at") or ""
        modified_at = cve_data.get("modified_at") or existing.get("modified_at") or ""

        conn.execute(
            """
            INSERT INTO cves (
                cve_id, primary_id, aliases_json, summary, description, severity,
                cvss_score, cvss_vector, cwe_ids_json, epss_score, epss_percentile,
                in_kev, kev_date_added, kev_due_date, kev_ransomware, kev_required_action,
                published_at, modified_at, references_json, sources_json, raw_enrichment_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                primary_id = excluded.primary_id,
                aliases_json = excluded.aliases_json,
                summary = excluded.summary,
                description = excluded.description,
                severity = excluded.severity,
                cvss_score = excluded.cvss_score,
                cvss_vector = excluded.cvss_vector,
                cwe_ids_json = excluded.cwe_ids_json,
                epss_score = excluded.epss_score,
                epss_percentile = excluded.epss_percentile,
                in_kev = excluded.in_kev,
                kev_date_added = excluded.kev_date_added,
                kev_due_date = excluded.kev_due_date,
                kev_ransomware = excluded.kev_ransomware,
                kev_required_action = excluded.kev_required_action,
                published_at = excluded.published_at,
                modified_at = excluded.modified_at,
                references_json = excluded.references_json,
                sources_json = excluded.sources_json,
                raw_enrichment_json = excluded.raw_enrichment_json,
                updated_at = excluded.updated_at
            """,
            (
                cve_id,
                cve_data.get("primary_id") or cve_id,
                json.dumps(aliases),
                summary,
                description,
                severity,
                cvss_score,
                cvss_vector,
                json.dumps(cwes),
                epss_score,
                epss_percentile,
                in_kev,
                kev_date_added,
                kev_due_date,
                kev_ransomware,
                kev_required_action,
                published_at,
                modified_at,
                json.dumps(refs),
                json.dumps(sources),
                json.dumps(raw_enrichment),
                now,
            ),
        )


def replace_module_findings(
    db_path: Path,
    app_id: int,
    module_id: int,
    new_findings: list[dict[str, Any]],
) -> None:
    """Replace findings for a module while preserving user triage status/notes on recurring CVEs."""
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        existing_rows = conn.execute(
            "SELECT cve_id, triage_status, triage_notes, first_seen_at FROM findings WHERE module_id = ?",
            (module_id,),
        ).fetchall()
        preserved = {r["cve_id"]: dict(r) for r in existing_rows}

        conn.execute("DELETE FROM findings WHERE module_id = ?", (module_id,))

        for item in new_findings:
            cve_id = item["cve_id"]
            prev = preserved.get(cve_id, {})
            conn.execute(
                """
                INSERT INTO findings (
                    app_id, module_id, cve_id, matched_sources_json, match_confidence,
                    fixed_versions_json, triage_status, triage_notes, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    app_id,
                    module_id,
                    cve_id,
                    json.dumps(sorted(set(item.get("matched_sources", [])))),
                    item.get("match_confidence", "range"),
                    json.dumps(sorted(set(item.get("fixed_versions", [])))),
                    prev.get("triage_status", "open"),
                    prev.get("triage_notes", ""),
                    prev.get("first_seen_at", now),
                    now,
                ),
            )


def list_findings(
    db_path: Path,
    app_id: int | None = None,
    module_id: int | None = None,
    severity: str | None = None,
    kev_only: bool = False,
    triage_status: str | None = None,
    source: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    query = """
        SELECT
            f.id,
            f.app_id,
            f.module_id,
            f.cve_id,
            f.matched_sources_json,
            f.match_confidence,
            f.fixed_versions_json,
            f.triage_status,
            f.triage_notes,
            f.first_seen_at,
            f.last_seen_at,
            a.name AS app_name,
            a.environment AS app_environment,
            m.name AS module_name,
            m.tech_stack AS tech_stack,
            m.ecosystem AS ecosystem,
            m.vendor AS vendor,
            m.version AS module_version,
            m.latest_version AS latest_version,
            c.primary_id,
            c.aliases_json,
            c.summary,
            c.description,
            c.severity,
            c.cvss_score,
            c.cvss_vector,
            c.cwe_ids_json,
            c.epss_score,
            c.epss_percentile,
            c.in_kev,
            c.kev_date_added,
            c.kev_due_date,
            c.kev_ransomware,
            c.kev_required_action,
            c.published_at,
            c.modified_at,
            c.references_json,
            c.sources_json,
            c.raw_enrichment_json
        FROM findings f
        JOIN apps a ON a.id = f.app_id
        JOIN modules m ON m.id = f.module_id
        JOIN cves c ON c.cve_id = f.cve_id
        WHERE 1=1
    """
    params: list[Any] = []
    if app_id is not None:
        query += " AND f.app_id = ?"
        params.append(app_id)
    if module_id is not None:
        query += " AND f.module_id = ?"
        params.append(module_id)
    if severity:
        query += " AND UPPER(c.severity) = ?"
        params.append(severity.upper())
    if kev_only:
        query += " AND c.in_kev = 1"
    if triage_status:
        query += " AND f.triage_status = ?"
        params.append(triage_status)
    if search:
        like = f"%{search.strip()}%"
        query += (
            " AND (f.cve_id LIKE ? OR c.summary LIKE ? OR c.description LIKE ? "
            "OR m.name LIKE ? OR m.tech_stack LIKE ? OR a.name LIKE ? OR c.aliases_json LIKE ?)"
        )
        params.extend([like, like, like, like, like, like, like])

    query += """
        ORDER BY
            c.in_kev DESC,
            CASE UPPER(c.severity)
                WHEN 'CRITICAL' THEN 5
                WHEN 'HIGH' THEN 4
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 2
                ELSE 1
            END DESC,
            COALESCE(c.cvss_score, 0) DESC,
            COALESCE(c.epss_score, 0) DESC,
            f.cve_id DESC
    """
    with get_conn(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["matched_sources"] = _json_loads(item.pop("matched_sources_json"), [])
            item["fixed_versions"] = _json_loads(item.pop("fixed_versions_json"), [])
            item["aliases"] = _json_loads(item.pop("aliases_json"), [])
            item["cwe_ids"] = _json_loads(item.pop("cwe_ids_json"), [])
            item["references"] = _json_loads(item.pop("references_json"), [])
            item["sources"] = _json_loads(item.pop("sources_json"), [])
            item["raw_enrichment"] = _json_loads(item.pop("raw_enrichment_json"), {})
            item["in_kev"] = bool(item["in_kev"])
            item["latest_version"] = item.get("latest_version") or ""
            item["version_status"] = _compute_version_status(
                str(item.get("module_version") or ""),
                str(item["latest_version"]),
            )
            if source:
                all_sources = {s.lower() for s in (item["matched_sources"] + item["sources"])}
                if source.lower() not in all_sources:
                    continue
            results.append(item)
        return results


def update_finding_triage(
    db_path: Path,
    finding_id: int,
    triage_status: str | None = None,
    triage_notes: str | None = None,
) -> dict[str, Any] | None:
    valid_statuses = {"open", "investigating", "mitigated", "accepted_risk", "false_positive"}
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            return None
        new_status = row["triage_status"]
        if triage_status is not None and triage_status in valid_statuses:
            new_status = triage_status
        new_notes = row["triage_notes"] if triage_notes is None else triage_notes
        conn.execute(
            "UPDATE findings SET triage_status = ?, triage_notes = ? WHERE id = ?",
            (new_status, new_notes, finding_id),
        )
    items = list_findings(db_path)
    for item in items:
        if item["id"] == finding_id:
            return item
    return None


# --- Scan Runs ---

def create_scan_run(db_path: Path, app_id: int | None, module_id: int | None, total_modules: int) -> int:
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_runs (app_id, module_id, status, total_modules, started_at)
            VALUES (?, ?, 'running', ?, ?)
            """,
            (app_id, module_id, total_modules, now),
        )
        return int(cur.lastrowid)


def update_scan_run(
    db_path: Path,
    scan_id: int,
    status: str | None = None,
    completed_modules: int | None = None,
    total_findings: int | None = None,
    source_stats: dict[str, Any] | None = None,
    error_message: str | None = None,
    finished: bool = False,
) -> None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return
        conn.execute(
            """
            UPDATE scan_runs
            SET status = ?, completed_modules = ?, total_findings = ?, source_stats_json = ?,
                error_message = ?, finished_at = ?
            WHERE id = ?
            """,
            (
                status if status is not None else row["status"],
                completed_modules if completed_modules is not None else row["completed_modules"],
                total_findings if total_findings is not None else row["total_findings"],
                json.dumps(source_stats) if source_stats is not None else row["source_stats_json"],
                error_message if error_message is not None else row["error_message"],
                utc_now_iso() if finished else row["finished_at"],
                scan_id,
            ),
        )


def list_scan_runs(db_path: Path, limit: int = 20) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["source_stats"] = _json_loads(item.pop("source_stats_json"), {})
            result.append(item)
        return result


def get_scan_run(db_path: Path, scan_id: int) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["source_stats"] = _json_loads(item.pop("source_stats_json"), {})
        return item


# --- Cache & Settings ---

def get_cache(db_path: Path, cache_key: str) -> tuple[Any, str] | None:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT payload_json, updated_at FROM cache_entries WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        return _json_loads(row["payload_json"], None), row["updated_at"]


def set_cache(db_path: Path, cache_key: str, payload: Any) -> None:
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO cache_entries (cache_key, payload_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at
            """,
            (cache_key, json.dumps(payload), now),
        )


def get_settings(db_path: Path) -> dict[str, str]:
    with get_conn(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}


def save_settings(db_path: Path, updates: dict[str, str]) -> dict[str, str]:
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        for k, v in updates.items():
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (k, str(v), now),
            )
    return get_settings(db_path)


def get_dashboard_summary(db_path: Path) -> dict[str, Any]:
    with get_conn(db_path) as conn:
        apps_count = conn.execute("SELECT COUNT(*) FROM apps").fetchone()[0]
        modules_count = conn.execute("SELECT COUNT(*) FROM modules").fetchone()[0]
        findings_count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        distinct_cves = conn.execute("SELECT COUNT(DISTINCT cve_id) FROM findings").fetchone()[0]
        kev_findings = conn.execute(
            "SELECT COUNT(*) FROM findings f JOIN cves c ON c.cve_id = f.cve_id WHERE c.in_kev = 1"
        ).fetchone()[0]
        sev_rows = conn.execute(
            """
            SELECT UPPER(c.severity) AS severity, COUNT(*) AS cnt
            FROM findings f
            JOIN cves c ON c.cve_id = f.cve_id
            GROUP BY UPPER(c.severity)
            """
        ).fetchall()
        severity_breakdown = {r["severity"]: r["cnt"] for r in sev_rows}
        return {
            "apps_count": apps_count,
            "modules_count": modules_count,
            "findings_count": findings_count,
            "distinct_cves": distinct_cves,
            "kev_findings": kev_findings,
            "severity_breakdown": severity_breakdown,
        }
