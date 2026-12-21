"""Unit tests for Subresource Integrity (SRI) module."""

from unittest.mock import MagicMock
import pytest
from modules.sri_auditor import (
    audit_subresource_integrity,
    run_sri_audit,
)


def test_audit_subresource_integrity_missing():
    html = """
    <html>
        <head>
            <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
        </head>
    </html>
    """
    data, findings = audit_subresource_integrity(html, "https://example.com")
    assert data["missing_sri_count"] == 1
    assert len(findings) == 1
    assert "Subresource Integrity" in findings[0]["title"]


def test_audit_subresource_integrity_present():
    html = """
    <html>
        <head>
            <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js" integrity="sha384-geWF76RCwLtnZ8qwWowPQNguL3RmwHVBC9FhGdlKrxdiJJigb/j/68SIy3Te4Bkz" crossorigin="anonymous"></script>
        </head>
    </html>
    """
    data, findings = audit_subresource_integrity(html, "https://example.com")
    assert data["missing_sri_count"] == 0
    assert len(findings) == 0


def test_run_sri_audit(mocker):
    mock_resp = MagicMock()
    mock_resp.text = "<html><body>Clean</body></html>"
    mock_resp.status_code = 200

    mocker.patch("modules.sri_auditor.safe_request", return_value=mock_resp)

    res = run_sri_audit("https://example.com")
    assert res["success"] is True
