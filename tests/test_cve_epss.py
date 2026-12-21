"""Unit Tests for CVE, CPE, EPSS, and CISA KEV Intelligence Engine."""

import pytest
from modules.cve_lookup import lookup_cves_for_technology, correlate_technologies_with_cves


def test_apache_2449_cve_lookup():
    """Verify detection of CVE-2021-41773 with EPSS score and CISA KEV flag."""
    cves = lookup_cves_for_technology("Apache", "2.4.49")
    assert len(cves) >= 1

    match = next((c for c in cves if c["cve_id"] == "CVE-2021-41773"), None)
    assert match is not None
    assert match["match_confidence"] == "CONFIRMED_MATCH"
    assert match["cisa_kev"] is True
    assert match["epss_score"] > 0.90
    assert "cpe:2.3:a:apache:http_server" in match.get("cpe", "")


def test_php_cgi_cve_lookup():
    """Verify detection of CVE-2024-4577 (PHP CGI) with critical CVSS."""
    cves = lookup_cves_for_technology("PHP", "8.3.7")
    match = next((c for c in cves if c["cve_id"] == "CVE-2024-4577"), None)
    assert match is not None
    assert match["severity"] == "CRITICAL"
    assert match["cisa_kev"] is True


def test_unknown_version_sets_insufficient_evidence():
    """Verify that detected technology with unknown version does not produce false positive CONFIRMED_MATCH."""
    cves = lookup_cves_for_technology("Apache", "Unknown")
    for c in cves:
        assert c["match_confidence"] == "INSUFFICIENT_VERSION_EVIDENCE"

    # Correlate should produce 0 confirmed findings
    _, findings = correlate_technologies_with_cves([{"name": "Apache", "version": "Unknown"}])
    assert len(findings) == 0
