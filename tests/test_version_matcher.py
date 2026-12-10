from stackwatch.version_matcher import (
    compare_versions,
    cvss_to_severity,
    is_version_in_range,
    map_ecosystem,
    match_ghsa_range,
)


def test_compare_versions():
    assert compare_versions("v2.28.0", "2.31.0") == -1
    assert compare_versions("2.31.0", "2.31.0") == 0
    assert compare_versions("3.0.0", "2.99.9") == 1
    assert compare_versions("10.0.19045.4291", "10.0.19045.4290") == 1


def test_is_version_in_range():
    assert is_version_in_range("2.28.0", start_inc="2.20.0", end_exc="2.31.0") is True
    assert is_version_in_range("2.31.0", start_inc="2.20.0", end_exc="2.31.0") is False
    assert is_version_in_range("2.31.0", start_inc="2.20.0", end_inc="2.31.0") is True
    assert is_version_in_range("1.24.0", exact="1.24.0") is True
    assert is_version_in_range("1.24.1", exact="1.24.0") is False


def test_match_ghsa_range():
    assert match_ghsa_range("2.28.0", ">= 2.3.0, < 2.31.0") is True
    assert match_ghsa_range("2.31.0", ">= 2.3.0, < 2.31.0") is False
    assert match_ghsa_range("1.0.0", "= 1.0.0") is True
    assert match_ghsa_range("4.18.2", "<= 4.19.1") is True


def test_cvss_to_severity():
    assert cvss_to_severity(9.8) == "CRITICAL"
    assert cvss_to_severity(7.5) == "HIGH"
    assert cvss_to_severity(5.3) == "MEDIUM"
    assert cvss_to_severity(2.1) == "LOW"
    assert cvss_to_severity(None, "moderate") == "MEDIUM"


def test_map_ecosystem():
    assert map_ecosystem("python")["osv"] == "PyPI"
    assert map_ecosystem("npm")["github"] == "npm"
    assert map_ecosystem("cargo")["depsdev"] == "CARGO"
