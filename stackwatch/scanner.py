from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from typing import Any

import httpx

from stackwatch import db
from stackwatch.config import AppConfig
from stackwatch.sources import (
    AdvisoryHit,
    ModuleTarget,
    SourceQueryResult,
    enrich_cve_circl,
    enrich_cve_cveorg,
    enrich_cve_euvd,
    enrich_cve_msrc,
    fetch_epss_scores,
    fetch_latest_version,
    load_kev_index,
    query_circl,
    query_depsdev,
    query_euvd,
    query_github_advisories,
    query_msrc,
    query_nvd,
    query_osv,
)
from stackwatch.version_matcher import cvss_to_severity


CONFIDENCE_RANK = {"exact": 3, "range": 2, "keyword": 1}
SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NONE": 1, "UNKNOWN": 0}


def _merge_hits(hits: list[AdvisoryHit]) -> dict[str, dict[str, Any]]:
    """Merge advisory hits from multiple discovery sources by canonical cve_id."""
    merged: dict[str, dict[str, Any]] = {}

    for h in hits:
        cid = (h.cve_id or h.primary_id).upper()
        if not cid:
            continue
        cur = merged.get(cid)
        if not cur:
            merged[cid] = {
                "cve_id": cid,
                "primary_id": h.primary_id or cid,
                "aliases": set(h.aliases),
                "summary": h.summary,
                "description": h.description,
                "severity": h.severity,
                "cvss_score": h.cvss_score,
                "cvss_vector": h.cvss_vector,
                "cwe_ids": set(h.cwe_ids),
                "fixed_versions": set(h.fixed_versions),
                "matched_sources": {h.source},
                "sources": {h.source},
                "match_confidence": h.match_confidence,
                "published_at": h.published_at,
                "modified_at": h.modified_at,
                "references": list(h.references),
                "raw_enrichment": dict(h.raw_enrichment),
            }
            continue

        cur["aliases"].update(h.aliases)
        cur["cwe_ids"].update(h.cwe_ids)
        cur["fixed_versions"].update(h.fixed_versions)
        cur["matched_sources"].add(h.source)
        cur["sources"].add(h.source)
        cur["references"].extend(h.references)
        cur["raw_enrichment"].update(h.raw_enrichment)

        if len(h.description) > len(cur["description"]):
            cur["description"] = h.description
        if not cur["summary"] and h.summary:
            cur["summary"] = h.summary
        if h.cvss_score is not None and (cur["cvss_score"] is None or h.cvss_score > cur["cvss_score"]):
            cur["cvss_score"] = h.cvss_score
            cur["cvss_vector"] = h.cvss_vector or cur["cvss_vector"]
        if SEVERITY_RANK.get(h.severity, 0) > SEVERITY_RANK.get(cur["severity"], 0):
            cur["severity"] = h.severity
        if CONFIDENCE_RANK.get(h.match_confidence, 0) > CONFIDENCE_RANK.get(cur["match_confidence"], 0):
            cur["match_confidence"] = h.match_confidence
        if not cur["published_at"] and h.published_at:
            cur["published_at"] = h.published_at
        if h.modified_at and h.modified_at > cur["modified_at"]:
            cur["modified_at"] = h.modified_at

    # Normalize sets to lists
    for item in merged.values():
        item["aliases"] = sorted(a for a in item["aliases"] if a)
        item["cwe_ids"] = sorted(c for c in item["cwe_ids"] if c)
        item["fixed_versions"] = sorted(v for v in item["fixed_versions"] if v)
        item["matched_sources"] = sorted(item["matched_sources"])
        item["sources"] = sorted(item["sources"])
        item["references"] = list(dict.fromkeys(r for r in item["references"] if r))[:40]
        if item["cvss_score"] is not None:
            item["severity"] = cvss_to_severity(item["cvss_score"], fallback=item["severity"])
    return merged


def _get_enabled_sources(settings: dict[str, str]) -> set[str]:
    raw = settings.get("enabled_sources")
    default = {
        "osv",
        "nvd",
        "github",
        "msrc",
        "depsdev",
        "euvd",
        "circl",
        "cveorg",
        "cisa_kev",
        "epss",
    }
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return {str(x).lower() for x in parsed}
    except Exception:
        pass
    return default


async def scan_modules_async(
    db_path: Path,
    config: AppConfig,
    modules: list[dict[str, Any]],
    scan_id: int | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    settings = db.get_settings(db_path)
    nvd_key = settings.get("nvd_api_key") or config.nvd_api_key
    gh_token = settings.get("github_token") or config.github_token
    enabled = _get_enabled_sources(settings)

    source_stats: dict[str, dict[str, Any]] = {}
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(config.http_timeout),
            headers={"User-Agent": config.user_agent},
            follow_redirects=True,
        )

    assert client is not None
    total_findings = 0
    completed_modules = 0

    try:
        # Preload CISA KEV catalog once per scan
        kev_index: dict[str, dict[str, Any]] = {}
        if "cisa_kev" in enabled:
            kev_index, kev_msg = await load_kev_index(client, db_path, cache_hours=config.kev_cache_hours)
            source_stats["CISA KEV"] = {"status": "ok" if kev_index else "error", "message": kev_msg, "hits": 0}
        else:
            source_stats["CISA KEV"] = {"status": "skipped", "message": "Disabled in settings", "hits": 0}

        all_discovered_cves: dict[str, dict[str, Any]] = {}
        per_module_merged: list[tuple[dict[str, Any], dict[str, dict[str, Any]]]] = []
        latest_versions_by_mod: dict[int, str] = {}
        latest_resolved = 0

        # Phase 1: Discovery across sources for each module (+ latest version lookup)
        for mod in modules:
            target = ModuleTarget(
                id=int(mod["id"]),
                app_id=int(mod["app_id"]),
                name=str(mod["name"]),
                version=str(mod["version"]),
                tech_stack=str(mod.get("tech_stack") or ""),
                ecosystem=str(mod.get("ecosystem") or "generic"),
                vendor=str(mod.get("vendor") or ""),
                purl=str(mod.get("purl") or ""),
                cpe=str(mod.get("cpe") or ""),
            )

            tasks = []
            if "osv" in enabled:
                tasks.append(query_osv(client, target))
            if "nvd" in enabled:
                tasks.append(query_nvd(client, target, api_key=nvd_key))
            if "github" in enabled:
                tasks.append(query_github_advisories(client, target, token=gh_token))
            if "msrc" in enabled:
                tasks.append(query_msrc(client, target, db_path, cache_hours=config.msrc_cache_hours))
            if "depsdev" in enabled:
                tasks.append(query_depsdev(client, target))
            if "euvd" in enabled:
                tasks.append(query_euvd(client, target))
            if "circl" in enabled:
                tasks.append(query_circl(client, target))

            latest_task = fetch_latest_version(client, target)
            if tasks:
                gathered = await asyncio.gather(latest_task, *tasks)
                latest_ver, latest_msg = gathered[0]
                results: list[SourceQueryResult] = list(gathered[1:])
            else:
                latest_ver, latest_msg = await latest_task
                results = []

            if latest_ver:
                latest_versions_by_mod[int(mod["id"])] = latest_ver
                latest_resolved += 1
            source_stats["Latest Version"] = {
                "status": "ok",
                "message": f"Resolved {latest_resolved}/{completed_modules + 1} module(s); last: {latest_msg}",
                "hits": latest_resolved,
            }

            module_hits: list[AdvisoryHit] = []
            for res in results:
                module_hits.extend(res.hits)
                stat = source_stats.setdefault(res.source, {"status": res.status, "message": res.message, "hits": 0})
                stat["hits"] += len(res.hits)
                if res.status in ("error", "rate_limited"):
                    stat["status"] = res.status
                    stat["message"] = res.message
                elif stat["status"] == "skipped" and res.status == "ok":
                    stat["status"] = "ok"
                    stat["message"] = res.message

            merged = _merge_hits(module_hits)
            per_module_merged.append((mod, merged))
            for cid, cdata in merged.items():
                if cid not in all_discovered_cves:
                    all_discovered_cves[cid] = cdata
                else:
                    # Merge across modules for global CVE enrichment
                    existing = all_discovered_cves[cid]
                    existing["sources"] = sorted(set(existing["sources"]) | set(cdata["sources"]))
                    existing["aliases"] = sorted(set(existing["aliases"]) | set(cdata["aliases"]))

            completed_modules += 1
            if scan_id is not None:
                db.update_scan_run(
                    db_path,
                    scan_id,
                    completed_modules=completed_modules,
                    source_stats=source_stats,
                )

        # Phase 2: Global CVE Enrichment (FIRST EPSS, CISA KEV, CVE.org, MSRC, EUVD, CIRCL)
        cve_ids = [cid for cid in all_discovered_cves if cid.startswith("CVE-")]

        if "epss" in enabled and cve_ids:
            epss_map, epss_msg = await fetch_epss_scores(client, cve_ids)
            source_stats["FIRST EPSS"] = {
                "status": "ok" if epss_map or "fetched" in epss_msg else "error",
                "message": epss_msg,
                "hits": len(epss_map),
            }
        else:
            epss_map = {}
            source_stats["FIRST EPSS"] = {
                "status": "skipped",
                "message": "Disabled or no CVE IDs",
                "hits": 0,
            }

        # Apply KEV + EPSS to all discovered CVEs
        kev_hits = 0
        for cid, cdata in all_discovered_cves.items():
            if cid in kev_index:
                k = kev_index[cid]
                cdata["in_kev"] = True
                cdata["kev_date_added"] = k["dateAdded"]
                cdata["kev_due_date"] = k["dueDate"]
                cdata["kev_ransomware"] = k["knownRansomwareCampaignUse"]
                cdata["kev_required_action"] = k["requiredAction"]
                cdata["sources"] = sorted(set(cdata["sources"]) | {"CISA KEV"})
                kev_hits += 1
            if cid in epss_map:
                cdata["epss_score"] = epss_map[cid]["epss"]
                cdata["epss_percentile"] = epss_map[cid]["percentile"]
                cdata["sources"] = sorted(set(cdata["sources"]) | {"FIRST EPSS"})
        if "CISA KEV" in source_stats:
            source_stats["CISA KEV"]["hits"] = kev_hits

        # Enrich up to 40 discovered CVEs with CVE.org, MSRC, EUVD, CIRCL concurrently
        sem = asyncio.Semaphore(8)
        cveorg_hits = 0
        msrc_enrich_hits = 0

        async def _enrich_one(cid: str) -> None:
            nonlocal cveorg_hits, msrc_enrich_hits
            cdata = all_discovered_cves[cid]
            async with sem:
                coros = []
                keys = []
                if "cveorg" in enabled:
                    coros.append(enrich_cve_cveorg(client, cid))
                    keys.append("cveorg")
                if "msrc" in enabled:
                    coros.append(enrich_cve_msrc(client, cid))
                    keys.append("msrc")
                if "euvd" in enabled and "ENISA EUVD" not in cdata["sources"]:
                    coros.append(enrich_cve_euvd(client, cid))
                    keys.append("euvd")
                if "circl" in enabled and "CIRCL Vulnerability-Lookup" not in cdata["sources"]:
                    coros.append(enrich_cve_circl(client, cid))
                    keys.append("circl")

                if not coros:
                    return
                res_list = await asyncio.gather(*coros, return_exceptions=True)
                for key, res in zip(keys, res_list):
                    if not isinstance(res, dict):
                        continue
                    if key == "cveorg":
                        cveorg_hits += 1
                        cdata["sources"] = sorted(set(cdata["sources"]) | {"CVE.org"})
                        if res.get("description") and len(res["description"]) > len(cdata["description"]):
                            cdata["description"] = res["description"]
                        if not cdata["summary"] and res.get("title"):
                            cdata["summary"] = res["title"]
                        if res.get("cvss_score") is not None and (
                            cdata["cvss_score"] is None or res["cvss_score"] > cdata["cvss_score"]
                        ):
                            cdata["cvss_score"] = res["cvss_score"]
                            cdata["cvss_vector"] = res.get("cvss_vector") or cdata["cvss_vector"]
                            cdata["severity"] = cvss_to_severity(cdata["cvss_score"], fallback=cdata["severity"])
                        elif cdata["severity"] == "UNKNOWN" and res.get("severity"):
                            cdata["severity"] = res["severity"]
                        cdata["cwe_ids"] = sorted(set(cdata["cwe_ids"]) | set(res.get("cwe_ids") or []))
                        cdata["references"] = list(dict.fromkeys(cdata["references"] + (res.get("references") or [])))[:40]
                        cdata["raw_enrichment"]["cveorg"] = {"state": res.get("state", "")}
                    elif key == "msrc":
                        msrc_enrich_hits += 1
                        cdata["sources"] = sorted(set(cdata["sources"]) | {"MSRC v3.0"})
                        if res.get("reference"):
                            cdata["references"] = list(dict.fromkeys(cdata["references"] + [res["reference"]]))[:40]
                        cdata["raw_enrichment"]["msrc_releases"] = res.get("releases", [])
                    elif key == "euvd":
                        cdata["sources"] = sorted(set(cdata["sources"]) | {"ENISA EUVD"})
                        if res.get("reference"):
                            cdata["references"] = list(dict.fromkeys(cdata["references"] + [res["reference"]]))[:40]
                    elif key == "circl":
                        cdata["sources"] = sorted(set(cdata["sources"]) | {"CIRCL Vulnerability-Lookup"})
                        if res.get("reference"):
                            cdata["references"] = list(dict.fromkeys(cdata["references"] + [res["reference"]]))[:40]

        if cve_ids:
            await asyncio.gather(*[_enrich_one(cid) for cid in cve_ids[:40]])
            if "cveorg" in enabled:
                source_stats["CVE.org"] = {
                    "status": "ok",
                    "message": f"Enriched {cveorg_hits}/{min(len(cve_ids), 40)} CVEs",
                    "hits": cveorg_hits,
                }
            if "MSRC v3.0" in source_stats and msrc_enrich_hits > 0:
                source_stats["MSRC v3.0"]["hits"] += msrc_enrich_hits
                source_stats["MSRC v3.0"]["status"] = "ok"
        elif "cveorg" in enabled:
            source_stats["CVE.org"] = {"status": "ok", "message": "No CVE IDs to enrich", "hits": 0}

        # Persist enriched CVEs and per-module findings
        for cdata in all_discovered_cves.values():
            db.upsert_cve(db_path, cdata)

        for mod, merged in per_module_merged:
            mod_findings = [
                {
                    "cve_id": cid,
                    "matched_sources": cdata["matched_sources"],
                    "match_confidence": cdata["match_confidence"],
                    "fixed_versions": cdata["fixed_versions"],
                }
                for cid, cdata in merged.items()
            ]
            db.replace_module_findings(db_path, int(mod["app_id"]), int(mod["id"]), mod_findings)
            db.mark_module_scanned(
                db_path,
                int(mod["id"]),
                latest_version=latest_versions_by_mod.get(int(mod["id"])),
            )
            total_findings += len(mod_findings)

        if scan_id is not None:
            db.update_scan_run(
                db_path,
                scan_id,
                status="completed",
                completed_modules=completed_modules,
                total_findings=total_findings,
                source_stats=source_stats,
                finished=True,
            )

        return {
            "scan_id": scan_id,
            "status": "completed",
            "total_modules": len(modules),
            "total_findings": total_findings,
            "distinct_cves": len(all_discovered_cves),
            "source_stats": source_stats,
        }
    except Exception as exc:
        if scan_id is not None:
            db.update_scan_run(
                db_path,
                scan_id,
                status="failed",
                completed_modules=completed_modules,
                total_findings=total_findings,
                source_stats=source_stats,
                error_message=str(exc),
                finished=True,
            )
        raise
    finally:
        if owns_client:
            await client.aclose()


def start_background_scan(
    db_path: Path,
    config: AppConfig,
    app_id: int | None = None,
    module_id: int | None = None,
) -> dict[str, Any]:
    if module_id is not None:
        mod = db.get_module(db_path, module_id)
        modules = [mod] if mod else []
    elif app_id is not None:
        modules = db.list_modules(db_path, app_id=app_id)
    else:
        modules = db.list_modules(db_path)

    scan_id = db.create_scan_run(db_path, app_id=app_id, module_id=module_id, total_modules=len(modules))

    if not modules:
        db.update_scan_run(
            db_path,
            scan_id,
            status="completed",
            completed_modules=0,
            total_findings=0,
            source_stats={},
            finished=True,
        )
        return db.get_scan_run(db_path, scan_id) or {"id": scan_id, "status": "completed"}

    def _runner() -> None:
        try:
            asyncio.run(scan_modules_async(db_path, config, modules, scan_id=scan_id))
        except Exception:
            pass

    thread = threading.Thread(target=_runner, daemon=True, name=f"cve-scan-{scan_id}")
    thread.start()
    return db.get_scan_run(db_path, scan_id) or {"id": scan_id, "status": "running"}
