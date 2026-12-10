from __future__ import annotations

import re
from packaging.version import InvalidVersion, Version

_LEADING_V_RE = re.compile(r"^[vV](?=\d)")
_TOKEN_RE = re.compile(r"(\d+|[a-zA-Z]+)")

ECOSYSTEM_ALIASES: dict[str, dict[str, str | None]] = {
    "pypi": {"osv": "PyPI", "github": "pip", "depsdev": "PYPI", "label": "Python (PyPI)"},
    "python": {"osv": "PyPI", "github": "pip", "depsdev": "PYPI", "label": "Python (PyPI)"},
    "pip": {"osv": "PyPI", "github": "pip", "depsdev": "PYPI", "label": "Python (PyPI)"},
    "npm": {"osv": "npm", "github": "npm", "depsdev": "NPM", "label": "Node.js (npm)"},
    "node": {"osv": "npm", "github": "npm", "depsdev": "NPM", "label": "Node.js (npm)"},
    "javascript": {"osv": "npm", "github": "npm", "depsdev": "NPM", "label": "Node.js (npm)"},
    "maven": {"osv": "Maven", "github": "maven", "depsdev": "MAVEN", "label": "Java (Maven)"},
    "java": {"osv": "Maven", "github": "maven", "depsdev": "MAVEN", "label": "Java (Maven)"},
    "go": {"osv": "Go", "github": "go", "depsdev": "GO", "label": "Go"},
    "golang": {"osv": "Go", "github": "go", "depsdev": "GO", "label": "Go"},
    "cargo": {"osv": "crates.io", "github": "rust", "depsdev": "CARGO", "label": "Rust (crates.io)"},
    "rust": {"osv": "crates.io", "github": "rust", "depsdev": "CARGO", "label": "Rust (crates.io)"},
    "crates.io": {"osv": "crates.io", "github": "rust", "depsdev": "CARGO", "label": "Rust (crates.io)"},
    "nuget": {"osv": "NuGet", "github": "nuget", "depsdev": "NUGET", "label": ".NET (NuGet)"},
    "dotnet": {"osv": "NuGet", "github": "nuget", "depsdev": "NUGET", "label": ".NET (NuGet)"},
    ".net": {"osv": "NuGet", "github": "nuget", "depsdev": "NUGET", "label": ".NET (NuGet)"},
    "rubygems": {"osv": "RubyGems", "github": "rubygems", "depsdev": None, "label": "Ruby (RubyGems)"},
    "ruby": {"osv": "RubyGems", "github": "rubygems", "depsdev": None, "label": "Ruby (RubyGems)"},
    "packagist": {"osv": "Packagist", "github": "composer", "depsdev": None, "label": "PHP (Packagist)"},
    "composer": {"osv": "Packagist", "github": "composer", "depsdev": None, "label": "PHP (Packagist)"},
    "php": {"osv": "Packagist", "github": "composer", "depsdev": None, "label": "PHP (Packagist)"},
    "pub": {"osv": "Pub", "github": "pub", "depsdev": None, "label": "Dart / Flutter (Pub)"},
    "hex": {"osv": "Hex", "github": "erlang", "depsdev": None, "label": "Elixir / Erlang (Hex)"},
    "swift": {"osv": "SwiftURL", "github": "swift", "depsdev": None, "label": "Swift"},
    "debian": {"osv": "Debian", "github": None, "depsdev": None, "label": "Debian"},
    "ubuntu": {"osv": "Ubuntu", "github": None, "depsdev": None, "label": "Ubuntu"},
    "alpine": {"osv": "Alpine", "github": None, "depsdev": None, "label": "Alpine Linux"},
    "linux": {"osv": "Linux", "github": None, "depsdev": None, "label": "Linux Kernel / OS"},
    "microsoft": {"osv": None, "github": None, "depsdev": None, "label": "Microsoft / Windows"},
    "windows": {"osv": None, "github": None, "depsdev": None, "label": "Microsoft / Windows"},
    "docker": {"osv": None, "github": None, "depsdev": None, "label": "Container / Docker"},
    "generic": {"osv": None, "github": None, "depsdev": None, "label": "Generic / Other"},
}


def map_ecosystem(ecosystem: str) -> dict[str, str | None]:
    key = (ecosystem or "generic").strip().lower()
    return ECOSYSTEM_ALIASES.get(key, ECOSYSTEM_ALIASES["generic"])


def normalize_version_str(raw: str) -> str:
    s = (raw or "").strip()
    s = _LEADING_V_RE.sub("", s)
    if "+" in s:
        s = s.split("+", 1)[0]
    return s


def _fallback_key(ver: str) -> list[tuple[int, int | str]]:
    tokens: list[tuple[int, int | str]] = []
    for tok in _TOKEN_RE.findall(ver.lower()):
        if tok.isdigit():
            tokens.append((1, int(tok)))
        else:
            tokens.append((0, tok))
    return tokens


def compare_versions(a: str, b: str) -> int:
    """Return -1 if a < b, 0 if a == b, 1 if a > b."""
    va_str = normalize_version_str(a)
    vb_str = normalize_version_str(b)
    if va_str == vb_str:
        return 0
    try:
        va = Version(va_str)
        vb = Version(vb_str)
        if va < vb:
            return -1
        if va > vb:
            return 1
        return 0
    except InvalidVersion:
        ka = _fallback_key(va_str)
        kb = _fallback_key(vb_str)
        if ka < kb:
            return -1
        if ka > kb:
            return 1
        return 0


def is_version_in_range(
    version: str,
    *,
    exact: str | None = None,
    start_inc: str | None = None,
    start_exc: str | None = None,
    end_inc: str | None = None,
    end_exc: str | None = None,
) -> bool:
    v = normalize_version_str(version)
    if not v:
        return False
    if exact and exact not in ("*", "-"):
        return compare_versions(v, exact) == 0

    has_bound = any(x is not None and x not in ("", "*", "-") for x in (start_inc, start_exc, end_inc, end_exc))
    if not has_bound:
        return False

    if start_inc and start_inc not in ("*", "-") and compare_versions(v, start_inc) < 0:
        return False
    if start_exc and start_exc not in ("*", "-") and compare_versions(v, start_exc) <= 0:
        return False
    if end_inc and end_inc not in ("*", "-") and compare_versions(v, end_inc) > 0:
        return False
    if end_exc and end_exc not in ("*", "-") and compare_versions(v, end_exc) >= 0:
        return False
    return True


def match_ghsa_range(version: str, range_str: str) -> bool:
    """Match GitHub Advisory vulnerable_version_range strings like '>= 1.0.0, < 1.2.5'."""
    if not range_str or not version:
        return False
    clauses = [c.strip() for c in range_str.split(",") if c.strip()]
    if not clauses:
        return False
    for clause in clauses:
        m = re.match(r"^(<=|>=|<|>|=|==)\s*(.+)$", clause)
        if not m:
            if compare_versions(version, clause) != 0:
                return False
            continue
        op, target = m.group(1), m.group(2).strip()
        cmp_val = compare_versions(version, target)
        if op in ("=", "==") and cmp_val != 0:
            return False
        if op == "<" and not (cmp_val < 0):
            return False
        if op == "<=" and not (cmp_val <= 0):
            return False
        if op == ">" and not (cmp_val > 0):
            return False
        if op == ">=" and not (cmp_val >= 0):
            return False
    return True


def cvss_to_severity(score: float | None, fallback: str = "UNKNOWN") -> str:
    if score is None:
        upper = (fallback or "UNKNOWN").upper()
        if upper in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
            return upper
        if upper == "MODERATE":
            return "MEDIUM"
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"
