from unittest.mock import MagicMock
import pytest
from modules.email_security import (
    audit_dmarc_record,
    audit_spf_record,
    classify_domain_scope,
    is_platform_domain,
    run_email_security_audit,
)


def test_audit_spf_record_permissive(mocker):
    mock_resolver = MagicMock()
    mock_rdata = MagicMock()
    mock_rdata.strings = [b"v=spf1 include:_spf.google.com +all"]
    mock_resolver.resolve.return_value = [mock_rdata]

    spf_rec, findings = audit_spf_record("example.com", mock_resolver)
    assert spf_rec is not None
    assert len(findings) == 1
    assert "Insecure SPF Record" in findings[0]["title"]
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["status"] == "CONFIRMED"
    assert findings[0]["scope"] == "TARGET_DOMAIN"


def test_audit_dmarc_record_missing(mocker):
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = Exception("NXDOMAIN")

    dmarc_rec, findings = audit_dmarc_record("example.com", mock_resolver)
    assert dmarc_rec is None
    assert len(findings) == 1
    assert "Missing DMARC" in findings[0]["title"]
    assert findings[0]["status"] == "CONFIRMED"


def test_target_domain_scope():
    """Exact target domain receives TARGET_DOMAIN scope classification."""
    scope = classify_domain_scope("example.com", "example.com")
    assert scope == "TARGET_DOMAIN"


def test_parent_domain_scope():
    """Parent organizational domain receives PARENT_DOMAIN scope classification."""
    scope = classify_domain_scope("example.com", "sub.example.com")
    assert scope == "PARENT_DOMAIN"


def test_platform_domain_scope():
    """Shared cloud/PaaS domains receive PLATFORM_DOMAIN scope classification."""
    assert is_platform_domain("appspot.com") is True
    assert is_platform_domain("test.appspot.com") is True
    assert is_platform_domain("my-site.github.io") is True
    assert is_platform_domain("app.vercel.app") is True

    scope = classify_domain_scope("appspot.com", "public-firing-range.appspot.com")
    assert scope == "PLATFORM_DOMAIN"


def test_third_party_domain_not_counted_as_target_vulnerability(mocker):
    """Missing SPF on a parent platform domain (appspot.com) must be OUT_OF_SCOPE."""
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = Exception("NXDOMAIN")

    spf_rec, findings = audit_spf_record("public-firing-range.appspot.com", mock_resolver)
    assert len(findings) == 1
    finding = findings[0]
    assert finding["status"] == "OUT_OF_SCOPE"
    assert finding["finding_type"] == "OBSERVATION"
    assert finding["severity"] == "INFO"
    assert finding["scope"] == "PLATFORM_DOMAIN"


def test_run_email_security_audit(mocker):
    mocker.patch("modules.email_security.audit_spf_record", return_value=("v=spf1 -all", []))
    mocker.patch("modules.email_security.audit_dmarc_record", return_value=("v=DMARC1; p=reject", []))

    res = run_email_security_audit("https://example.com")
    assert res["success"] is True
    assert res["data"]["spf_record"] == "v=spf1 -all"
