"""Unit tests for CMS & Framework Security Auditor module."""

from unittest.mock import MagicMock
import pytest
from modules.cms_auditor import audit_cms_vulnerabilities, run_cms_audit


def test_audit_cms_wordpress_user_enumeration(mocker):
    def mock_safe_request(method, url, **kwargs):
        if "/wp-json/wp/v2/users" in url:
            resp = MagicMock()
            resp.status_code = 200
            resp.text = '[{"id":1,"name":"admin","slug":"admin"}]'
            return resp
        resp = MagicMock()
        resp.status_code = 404
        resp.text = "Not Found"
        return resp

    mocker.patch("modules.cms_auditor.safe_request", side_effect=mock_safe_request)

    data, findings = audit_cms_vulnerabilities("https://example.com", None)
    assert len(findings) > 0
    assert any("WordPress REST API User Enumeration" in f["title"] for f in findings)


def test_run_cms_audit(mocker):
    mocker.patch("modules.cms_auditor.audit_cms_vulnerabilities", return_value=({"detected_cms_issues": []}, []))
    res = run_cms_audit("https://example.com")
    assert res["success"] is True
    assert res["module_name"] == "CMS & Framework Security"
