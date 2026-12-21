"""Unit tests for Reconnaissance & OSINT module."""

from unittest.mock import MagicMock, patch
import pytest
from modules.recon import (
    analyze_robots_and_sitemap,
    fingerprint_technologies,
    query_dns_records,
    run_reconnaissance,
)


def test_fingerprint_technologies_headers_and_body():
    headers = {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.10"}
    body = '<html><head><meta name="generator" content="WordPress 6.4"></head><body><div id="_reactRootContainer"></div></body></html>'
    cookies = {"phpsessid": "123456"}

    detected = fingerprint_technologies(headers, body, cookies)
    names = [t["name"] for t in detected]

    assert "Nginx" in names
    assert "PHP" in names
    assert "WordPress" in names
    assert "React" in names


def test_analyze_robots_and_sitemap(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/plain"}
    mock_resp.text = "User-agent: *\nDisallow: /admin/\nDisallow: /private_backup/\n"

    mocker.patch("modules.recon.safe_request", return_value=mock_resp)

    meta, findings = analyze_robots_and_sitemap("https://example.com")
    assert meta["robots_found"] is True
    assert "/admin/" in meta["disallowed_paths"]
    assert len(findings) > 0
    assert "Sensitive Directory Paths Disclosed" in findings[0]["title"]


def test_run_reconnaissance_pipeline(mocker):
    mocker.patch("modules.recon.query_dns_records", return_value={"A": ["93.184.216.34"]})
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Server": "Apache/2.4.51 (Unix)", "X-Powered-By": "Express"}
    mock_resp.text = "<html><body>Hello World</body></html>"
    mock_resp.cookies.get_dict.return_value = {}

    mocker.patch("modules.recon.safe_request", return_value=mock_resp)

    result = run_reconnaissance("https://example.com")
    assert result["success"] is True
    assert result["module_name"] == "Reconnaissance & OSINT"
    assert len(result["findings"]) >= 2  # Server banner + X-Powered-By
