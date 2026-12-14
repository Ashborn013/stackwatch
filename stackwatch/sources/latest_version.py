from __future__ import annotations

import urllib.parse
from typing import Any

import httpx

from stackwatch.sources.base import ModuleTarget
from stackwatch.version_matcher import compare_versions, map_ecosystem, normalize_version_str

DEPSDEV_BASE = "https://api.deps.dev/v3"


def _is_prerelease(ver: str) -> bool:
    v = normalize_version_str(ver).lower()
    if not v:
        return True
    if "-" in v:
        return True
    for marker in ("alpha", "beta", "rc", "dev", "preview", "canary", "snapshot"):
        if marker in v:
            return True
    return False


def _pick_highest_version(versions: list[str]) -> str | None:
    cleaned = [str(v).strip() for v in versions if str(v).strip()]
    if not cleaned:
        return None
    stable = [v for v in cleaned if not _is_prerelease(v)]
    pool = stable if stable else cleaned
    best = pool[0]
    for candidate in pool[1:]:
        if compare_versions(candidate, best) > 0:
            best = candidate
    return best


async def _fetch_from_depsdev(client: httpx.AsyncClient, system: str, name: str) -> str | None:
    pkg_enc = urllib.parse.quote(name, safe="")
    url = f"{DEPSDEV_BASE}/systems/{system}/packages/{pkg_enc}"
    resp = await client.get(url)
    if resp.status_code != 200:
        return None
    data = resp.json()
    versions_raw = data.get("versions")
    if not isinstance(versions_raw, list) or not versions_raw:
        return None

    for entry in versions_raw:
        if isinstance(entry, dict) and entry.get("isDefault"):
            ver = str((entry.get("versionKey") or {}).get("version") or "").strip()
            if ver:
                return ver

    candidates = [
        str((entry.get("versionKey") or {}).get("version") or "").strip()
        for entry in versions_raw
        if isinstance(entry, dict)
    ]
    return _pick_highest_version(candidates)


async def _fetch_from_registry(client: httpx.AsyncClient, eco: str, name: str) -> str | None:
    if eco in ("npm", "node", "javascript"):
        pkg_enc = urllib.parse.quote(name, safe="@/")
        resp = await client.get(f"https://registry.npmjs.org/-/package/{pkg_enc}/dist-tags")
        if resp.status_code == 200:
            data = resp.json()
            latest = str(data.get("latest") or "").strip()
            if latest:
                return latest
        return None

    if eco in ("pypi", "python", "pip"):
        pkg_enc = urllib.parse.quote(name, safe="")
        resp = await client.get(f"https://pypi.org/pypi/{pkg_enc}/json")
        if resp.status_code == 200:
            data = resp.json()
            ver = str((data.get("info") or {}).get("version") or "").strip()
            if ver:
                return ver
        return None

    if eco in ("cargo", "rust", "crates.io"):
        pkg_enc = urllib.parse.quote(name, safe="")
        resp = await client.get(f"https://crates.io/api/v1/crates/{pkg_enc}")
        if resp.status_code == 200:
            crate = (resp.json() or {}).get("crate") or {}
            ver = str(crate.get("max_stable_version") or crate.get("max_version") or "").strip()
            if ver:
                return ver
        return None

    if eco in ("rubygems", "ruby"):
        pkg_enc = urllib.parse.quote(name, safe="")
        resp = await client.get(f"https://rubygems.org/api/v1/gems/{pkg_enc}.json")
        if resp.status_code == 200:
            ver = str((resp.json() or {}).get("version") or "").strip()
            if ver:
                return ver
        return None

    if eco in ("packagist", "composer", "php"):
        pkg_low = name.strip().lower()
        pkg_enc = urllib.parse.quote(pkg_low, safe="/")
        resp = await client.get(f"https://repo.packagist.org/p2/{pkg_enc}.json")
        if resp.status_code == 200:
            pkgs = (resp.json() or {}).get("packages") or {}
            entries = pkgs.get(pkg_low) or []
            versions = [
                str(item.get("version") or "").strip()
                for item in entries
                if isinstance(item, dict) and not str(item.get("version") or "").startswith("dev-")
            ]
            return _pick_highest_version(versions)
        return None

    if eco in ("nuget", "dotnet", ".net"):
        pkg_low = urllib.parse.quote(name.strip().lower(), safe="")
        resp = await client.get(f"https://api.nuget.org/v3-flatcontainer/{pkg_low}/index.json")
        if resp.status_code == 200:
            versions = [str(v) for v in ((resp.json() or {}).get("versions") or [])]
            return _pick_highest_version(versions)
        return None

    if eco == "pub":
        pkg_enc = urllib.parse.quote(name, safe="")
        resp = await client.get(f"https://pub.dev/api/packages/{pkg_enc}")
        if resp.status_code == 200:
            ver = str(((resp.json() or {}).get("latest") or {}).get("version") or "").strip()
            if ver:
                return ver
        return None

    if eco == "hex":
        pkg_enc = urllib.parse.quote(name, safe="")
        resp = await client.get(f"https://hex.pm/api/packages/{pkg_enc}")
        if resp.status_code == 200:
            releases = (resp.json() or {}).get("releases") or []
            versions = [str(r.get("version") or "").strip() for r in releases if isinstance(r, dict)]
            return _pick_highest_version(versions)
        return None

    return None


async def fetch_latest_version(client: httpx.AsyncClient, target: ModuleTarget) -> tuple[str | None, str]:
    """
    Resolve the latest stable version available for a module from its package registry or Deps.dev.
    Returns (latest_version_or_None, status_message). Never raises.
    """
    eco = (target.ecosystem or "generic").strip().lower()
    name = (target.name or "").strip()
    if not name:
        return None, "Missing module name"

    depsdev_system = map_ecosystem(eco).get("depsdev")
    has_registry = eco in (
        "npm",
        "node",
        "javascript",
        "pypi",
        "python",
        "pip",
        "cargo",
        "rust",
        "crates.io",
        "rubygems",
        "ruby",
        "packagist",
        "composer",
        "php",
        "nuget",
        "dotnet",
        ".net",
        "pub",
        "hex",
    )

    if not has_registry and not depsdev_system:
        return None, f"Ecosystem '{eco}' does not have a package registry lookup"

    try:
        if has_registry:
            ver = await _fetch_from_registry(client, eco, name)
            if ver:
                return ver, "Resolved from package registry"
        if depsdev_system:
            ver = await _fetch_from_depsdev(client, depsdev_system, name)
            if ver:
                return ver, "Resolved from Deps.dev"
        return None, "Latest version not found"
    except Exception as exc:
        return None, str(exc)
