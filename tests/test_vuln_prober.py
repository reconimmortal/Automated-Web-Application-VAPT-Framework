"""Unit tests for Safe Vulnerability Prober module."""

from unittest.mock import MagicMock
import pytest
from modules.vuln_prober import (
    check_cors_misconfiguration,
    check_html_information_disclosure,
    run_vulnerability_probe,
)


def test_check_cors_misconfiguration_arbitrary_origin(mocker):
    mock_resp = MagicMock()
    mock_resp.headers = {
        "Access-Control-Allow-Origin": "https://evil-attacker-vapt-test.com",
        "Access-Control-Allow-Credentials": "true",
    }
    mocker.patch("modules.vuln_prober.safe_request", return_value=mock_resp)

    data, findings = check_cors_misconfiguration("https://example.com", None)
    assert data["vulnerable"] is True
    assert len(findings) == 1
    assert "CORS Misconfiguration" in findings[0]["title"]
    assert findings[0]["severity"] == "CRITICAL"


def test_check_html_information_disclosure():
    html = """
    <html>
        <!-- TODO: Remove hardcoded admin password: Password123! -->
        <!-- Internal DB: 192.168.1.150 -->
        <body><h1>Welcome</h1></body>
    </html>
    """
    items, findings = check_html_information_disclosure(html)
    assert len(findings) >= 2
    titles = [f["title"] for f in findings]
    assert any("Password" in t for t in titles)
    assert any("Internal Private IP" in t for t in titles)


def test_run_vulnerability_probe(mocker):
    mocker.patch("modules.vuln_prober.check_cors_misconfiguration", return_value=({"vulnerable": False}, []))
    mock_resp = MagicMock()
    mock_resp.text = "<html><body>Clean</body></html>"
    mocker.patch("modules.vuln_prober.safe_request", return_value=mock_resp)

    res = run_vulnerability_probe("https://example.com")
    assert res["success"] is True
