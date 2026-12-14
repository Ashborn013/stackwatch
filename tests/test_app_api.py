import json
from pathlib import Path

from stackwatch import create_app, db
from stackwatch.config import AppConfig


def test_web_ui_and_crud_api(tmp_path: Path):
    cfg = AppConfig(db_path=tmp_path / "api.db", port=8888)
    flask_app = create_app(cfg)
    client = flask_app.test_client()

    # Health & Web UI
    assert client.get("/api/health").json["status"] == "ok"
    home = client.get("/")
    assert home.status_code == 200
    assert b"StackWatch" in home.data

    # Create App
    res = client.post("/api/apps", json={"name": "Payments API", "environment": "production", "owner": "Core"})
    assert res.status_code == 201
    app_id = res.json["app"]["id"]

    # Duplicate App returns 409
    dup = client.post("/api/apps", json={"name": "Payments API"})
    assert dup.status_code == 409

    # Create single module
    mod_res = client.post(
        "/api/modules",
        json={
            "app_id": app_id,
            "name": "flask",
            "version": "2.2.2",
            "ecosystem": "pypi",
            "tech_stack": "Web Framework",
        },
    )
    assert mod_res.status_code == 201
    mod_id = mod_res.json["module"]["id"]

    # Bulk import requirements.txt style
    bulk_res = client.post(
        "/api/modules/bulk",
        json={
            "app_id": app_id,
            "ecosystem": "pypi",
            "tech_stack": "Backend",
            "raw_text": "requests==2.28.0\nurllib3==1.26.5\n",
        },
    )
    assert bulk_res.status_code == 201
    assert bulk_res.json["count"] == 2

    # Bulk import package.json style
    pkg_res = client.post(
        "/api/modules/bulk",
        json={
            "app_id": app_id,
            "ecosystem": "generic",
            "raw_text": json.dumps({"dependencies": {"express": "^4.18.2"}}),
        },
    )
    assert pkg_res.status_code == 201
    assert pkg_res.json["created"][0]["ecosystem"] == "npm"

    # Update module
    upd_mod = client.put(f"/api/modules/{mod_id}", json={"version": "2.3.3"})
    assert upd_mod.status_code == 200
    assert upd_mod.json["module"]["version"] == "2.3.3"

    # Seed finding and test filtering + CSV export + triage
    db.upsert_cve(
        cfg.db_path,
        {
            "cve_id": "CVE-2023-30861",
            "primary_id": "CVE-2023-30861",
            "summary": "Flask session cookie caching issue",
            "severity": "HIGH",
            "cvss_score": 7.5,
            "in_kev": True,
            "sources": ["OSV.dev", "CISA KEV"],
        },
    )
    db.replace_module_findings(
        cfg.db_path,
        app_id,
        mod_id,
        [{"cve_id": "CVE-2023-30861", "matched_sources": ["OSV.dev"], "fixed_versions": ["2.3.2"]}],
    )

    # Mark module scanned with latest_version and check API + CSV export
    db.mark_module_scanned(cfg.db_path, mod_id, latest_version="2.3.3")
    mods_res = client.get(f"/api/modules?app_id={app_id}")
    assert mods_res.status_code == 200
    mod_row = next(m for m in mods_res.json["modules"] if m["id"] == mod_id)
    assert mod_row["latest_version"] == "2.3.3"
    assert mod_row["version_status"] == "current"

    f_res = client.get("/api/findings?kev_only=true&severity=HIGH")
    assert f_res.status_code == 200
    assert f_res.json["count"] == 1
    assert f_res.json["findings"][0]["latest_version"] == "2.3.3"
    finding_id = f_res.json["findings"][0]["id"]

    triage_res = client.patch(
        f"/api/findings/{finding_id}",
        json={"triage_status": "investigating", "triage_notes": "Checking Vary Cookie header"},
    )
    assert triage_res.status_code == 200
    assert triage_res.json["finding"]["triage_status"] == "investigating"

    csv_res = client.get("/api/findings/export?format=csv")
    assert csv_res.status_code == 200
    assert b"Latest Version" in csv_res.data
    assert b"2.3.3" in csv_res.data
    assert b"CVE-2023-30861" in csv_res.data

    # Settings
    set_res = client.put("/api/settings", json={"nvd_api_key": "dummy-key", "enabled_sources": ["osv", "nvd"]})
    assert set_res.status_code == 200
    assert set_res.json["has_nvd_api_key"] is True
    assert set_res.json["enabled_sources"] == ["osv", "nvd"]
