"""Unit tests for Security Headers and Cookie Security module."""

from unittest.mock import MagicMock
import pytest
from modules.headers_cookies import audit_cookies, audit_headers, run_headers_and_cookies_audit


def test_audit_headers_missing_all():
    headers = {"Server": "CustomServer"}
    status, findings = audit_headers(headers, is_https=True)

    titles = [f["title"] for f in findings]
    assert any("HSTS" in t for t in titles)
    assert any("Content Security Policy" in t for t in titles)
    assert any("X-Frame-Options" in t for t in titles)
    assert any("X-Content-Type-Options" in t for t in titles)


def test_audit_headers_present():
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=()",
    }
    status, findings = audit_headers(headers, is_https=True)
    assert len(findings) == 0


def test_audit_cookies_insecure():
    raw_cookies = ["session_id=abc12345; Path=/"]
    cookies_list, findings = audit_cookies(None, raw_cookies, is_https=True)

    titles = [f["title"] for f in findings]
    assert any("Missing 'Secure' Flag" in t for t in titles)
    assert any("Missing 'HttpOnly' Flag" in t for t in titles)
    assert any("Missing 'SameSite' Attribute" in t for t in titles)


def test_run_headers_and_cookies_audit(mocker):
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.cookies = MagicMock()
    mock_resp.raw.headers.getlist.return_value = []

    mocker.patch("modules.headers_cookies.safe_request", return_value=mock_resp)

    res = run_headers_and_cookies_audit("https://example.com")
    assert res["success"] is True
    assert len(res["findings"]) > 0
