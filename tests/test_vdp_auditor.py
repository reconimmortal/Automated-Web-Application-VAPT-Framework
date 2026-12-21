"""Unit tests for RFC 9116 security.txt & VDP module."""

from unittest.mock import MagicMock
import pytest
from modules.vdp_auditor import (
    audit_vulnerability_disclosure_policy,
    parse_security_txt,
    run_vdp_audit,
)


def test_parse_security_txt():
    content = """
    # Security policy
    Contact: mailto:security@example.com
    Expires: 2028-12-31T23:59:59.000Z
    Encryption: https://example.com/pgp-key.txt
    """
    directives = parse_security_txt(content)
    assert "contact" in directives
    assert directives["contact"][0] == "mailto:security@example.com"
    assert "expires" in directives


def test_audit_vulnerability_disclosure_policy_found(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "Contact: mailto:sec@example.com\nExpires: 2029-01-01T00:00:00Z\n"

    mocker.patch("modules.vdp_auditor.safe_request", return_value=mock_resp)

    path, data, findings = audit_vulnerability_disclosure_policy("https://example.com", None)
    assert path is not None
    assert data["found"] is True


def test_run_vdp_audit(mocker):
    mocker.patch("modules.vdp_auditor.audit_vulnerability_disclosure_policy", return_value=("/.well-known/security.txt", {"found": True}, []))
    res = run_vdp_audit("https://example.com")
    assert res["success"] is True
