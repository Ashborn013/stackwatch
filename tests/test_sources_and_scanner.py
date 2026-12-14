import asyncio
import json
from pathlib import Path

import httpx

from stackwatch import db
from stackwatch.config import AppConfig
from stackwatch.scanner import scan_modules_async
from stackwatch.sources import ModuleTarget, fetch_latest_version


def _mock_transport_handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)

    if "api.osv.dev/v1/query" in url:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-j8r2-6x86-q33q",
                        "aliases": ["CVE-2023-32681"],
                        "summary": "Requests leaks Proxy-Authorization header",
                        "details": "Unintended leak of Proxy-Authorization header on redirect.",
                        "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-200"]},
                        "affected": [
                            {
                                "package": {"name": "requests", "ecosystem": "PyPI"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
                            }
                        ],
                        "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-32681"}],
                    }
                ]
            },
        )

    if "services.nvd.nist.gov/rest/json/cves/2.0" in url:
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-32681",
                            "descriptions": [{"lang": "en", "value": "Requests before 2.31.0 leaks Proxy-Authorization."}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {"cvssData": {"baseScore": 6.1, "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", "baseSeverity": "MEDIUM"}}
                                ]
                            },
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": "cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*",
                                                    "versionStartIncluding": "2.3.0",
                                                    "versionEndExcluding": "2.31.0",
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                        }
                    },
                    {
                        # Out of range CVE should be filtered out
                        "cve": {
                            "id": "CVE-2018-18074",
                            "descriptions": [{"lang": "en", "value": "Old requests issue"}],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": "cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*",
                                                    "versionEndExcluding": "2.20.0",
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                        }
                    },
                ]
            },
        )

    if "api.github.com/advisories" in url:
        return httpx.Response(
            200,
            json=[
                {
                    "ghsa_id": "GHSA-j8r2-6x86-q33q",
                    "cve_id": "CVE-2023-32681",
                    "summary": "Unintended leak of Proxy-Authorization header in Requests",
                    "severity": "medium",
                    "cvss": {"score": 6.1, "vector_string": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"},
                    "vulnerabilities": [
                        {
                            "package": {"name": "requests", "ecosystem": "pip"},
                            "vulnerable_version_range": ">= 2.3.0, < 2.31.0",
                            "first_patched_version": "2.31.0",
                        }
                    ],
                    "html_url": "https://github.com/advisories/GHSA-j8r2-6x86-q33q",
                }
            ],
        )

    if "api.deps.dev/v3/systems/" in url:
        return httpx.Response(200, json={"advisoryKeys": [{"id": "GHSA-j8r2-6x86-q33q"}], "licenses": ["Apache-2.0"]})

    if "api.deps.dev/v3/advisories/" in url:
        return httpx.Response(
            200,
            json={
                "advisoryKey": {"id": "GHSA-j8r2-6x86-q33q"},
                "aliases": ["CVE-2023-32681"],
                "title": "Requests Proxy-Authorization leak",
                "cvss3Score": 6.1,
                "url": "https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q",
            },
        )

    if "known_exploited_vulnerabilities.json" in url:
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2023-32681",
                        "dateAdded": "2024-01-10",
                        "dueDate": "2024-01-31",
                        "knownRansomwareCampaignUse": "Known",
                        "requiredAction": "Upgrade requests to 2.31.0 or later.",
                    }
                ]
            },
        )

    if "api.first.org/data/v1/epss" in url:
        return httpx.Response(
            200,
            json={"data": [{"cve": "CVE-2023-32681", "epss": "0.1452", "percentile": "0.891"}]},
        )

    if "cveawg.mitre.org/api/cve/CVE-2023-32681" in url:
        return httpx.Response(
            200,
            json={
                "cveMetadata": {"state": "PUBLISHED", "datePublished": "2023-05-22T00:00:00Z"},
                "containers": {
                    "cna": {
                        "title": "Requests Proxy-Authorization Header Leak",
                        "descriptions": [{"lang": "en", "value": "Official CNA description from CVE.org."}],
                        "problemTypes": [{"descriptions": [{"cweId": "CWE-200"}]}],
                    }
                },
            },
        )

    if "euvdservices.enisa.europa.eu" in url:
        return httpx.Response(200, json={"items": []})

    if "vulnerability.circl.lu" in url:
        return httpx.Response(404, json={})

    if "api.msrc.microsoft.com" in url:
        return httpx.Response(200, json={"value": []})

    if "pypi.org/pypi/requests/json" in url:
        return httpx.Response(200, json={"info": {"version": "2.32.3"}})

    return httpx.Response(404, json={})


def test_full_scan_orchestration_and_deduplication(tmp_path: Path):
    db_path = tmp_path / "test.db"
    db.init_db(db_path)
    cfg = AppConfig(db_path=db_path)

    app_rec = db.create_app(db_path, "Billing Service", owner="SecOps")
    mod_rec = db.create_module(
        db_path,
        app_id=app_rec["id"],
        name="requests",
        version="2.28.0",
        tech_stack="Python HTTP Client",
        ecosystem="pypi",
        vendor="python",
    )

    transport = httpx.MockTransport(_mock_transport_handler)

    async def _run():
        async with httpx.AsyncClient(transport=transport) as client:
            return await scan_modules_async(db_path, cfg, [mod_rec], client=client)

    summary = asyncio.run(_run())
    assert summary["status"] == "completed"
    assert summary["total_findings"] == 1
    assert summary["distinct_cves"] == 1

    findings = db.list_findings(db_path, app_id=app_rec["id"])
    assert len(findings) == 1
    f = findings[0]
    assert f["cve_id"] == "CVE-2023-32681"
    assert f["in_kev"] is True
    assert f["epss_score"] == 0.1452
    assert f["cvss_score"] == 6.1
    assert "2.31.0" in f["fixed_versions"]
    assert "OSV.dev" in f["matched_sources"]
    assert "NVD v2.0" in f["matched_sources"]
    assert "GitHub Advisories" in f["matched_sources"]
    assert "Deps.dev" in f["matched_sources"]
    assert "CVE.org" in f["sources"]
    assert "CISA KEV" in f["sources"]
    assert "FIRST EPSS" in f["sources"]
    assert f["latest_version"] == "2.32.3"
    assert f["version_status"] == "outdated"

    mod_after = db.get_module(db_path, mod_rec["id"])
    assert mod_after is not None
    assert mod_after["latest_version"] == "2.32.3"
    assert mod_after["version_status"] == "outdated"
    assert mod_after["latest_version_checked_at"]

    # Triage persistence across re-scan
    db.update_finding_triage(db_path, f["id"], triage_status="mitigated", triage_notes="Upgrading next sprint")

    async def _rerun():
        async with httpx.AsyncClient(transport=transport) as client:
            return await scan_modules_async(db_path, cfg, [mod_rec], client=client)

    asyncio.run(_rerun())
    findings_after = db.list_findings(db_path, app_id=app_rec["id"])
    assert findings_after[0]["triage_status"] == "mitigated"
    assert findings_after[0]["triage_notes"] == "Upgrading next sprint"


def test_fetch_latest_version_across_ecosystems():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "registry.npmjs.org/-/package/@fortawesome/fontawesome-free/dist-tags" in url:
            return httpx.Response(200, json={"latest": "6.7.2", "next": "7.0.0-alpha.1"})
        if "api.deps.dev/v3/systems/GO/packages/" in url:
            return httpx.Response(
                200,
                json={
                    "versions": [
                        {"versionKey": {"version": "v1.2.0"}, "isDefault": False},
                        {"versionKey": {"version": "v1.3.1"}, "isDefault": True},
                    ]
                },
            )
        if "crates.io/api/v1/crates/serde" in url:
            return httpx.Response(200, json={"crate": {"max_stable_version": "1.0.219", "max_version": "1.0.219"}})
        return httpx.Response(404, json={})

    transport = httpx.MockTransport(handler)

    async def _run():
        async with httpx.AsyncClient(transport=transport) as client:
            npm_ver, _ = await fetch_latest_version(
                client,
                ModuleTarget(id=1, app_id=1, name="@fortawesome/fontawesome-free", version="6.5.2", ecosystem="npm"),
            )
            go_ver, _ = await fetch_latest_version(
                client,
                ModuleTarget(id=2, app_id=1, name="github.com/gin-gonic/gin", version="v1.3.0", ecosystem="go"),
            )
            rust_ver, _ = await fetch_latest_version(
                client,
                ModuleTarget(id=3, app_id=1, name="serde", version="1.0.219", ecosystem="cargo"),
            )
            gen_ver, _ = await fetch_latest_version(
                client,
                ModuleTarget(id=4, app_id=1, name="custom-tool", version="1.0.0", ecosystem="generic"),
            )
            return npm_ver, go_ver, rust_ver, gen_ver

    npm_ver, go_ver, rust_ver, gen_ver = asyncio.run(_run())
    assert npm_ver == "6.7.2"
    assert go_ver == "v1.3.1"
    assert rust_ver == "1.0.219"
    assert gen_ver is None
