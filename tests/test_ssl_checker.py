"""Unit tests for SSL/TLS Configuration module."""

from unittest.mock import MagicMock, patch
import pytest
from modules.ssl_checker import inspect_certificate, run_ssl_audit


def test_inspect_certificate_connection_failure(mocker):
    mocker.patch("socket.create_connection", side_effect=ConnectionRefusedError("Connection refused"))
    cert_info, findings = inspect_certificate("invalid-host-999.test", port=443)
    assert cert_info == {}
    assert len(findings) == 0


def test_run_ssl_audit_http_fallback(mocker):
    # Mocking inspect_certificate on port 443 for an http:// URL
    mocker.patch(
        "modules.ssl_checker.inspect_certificate",
        return_value=({"negotiated_protocol": "TLSv1.3", "days_remaining": 90}, []),
    )

    result = run_ssl_audit("http://example.com")
    assert result["success"] is True
    assert any("Unencrypted HTTP Scheme" in f["title"] for f in result["findings"])


def test_verified_expired_tls_certificate_finding(mocker):
    """Verified expired TLS certificate creates a CONFIRMED, HIGH confidence MISCONFIGURATION finding."""
    import datetime

    mock_sock = MagicMock()
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.side_effect = lambda binary_form=False: b"dummy_der_bytes" if binary_form else {}
    mock_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    mock_ssock.version.return_value = "TLSv1.3"

    mock_context = MagicMock()
    mock_context.wrap_socket.return_value.__enter__.return_value = mock_ssock
    mocker.patch("ssl.create_default_context", return_value=mock_context)
    mocker.patch("socket.create_connection", return_value=MagicMock(__enter__=MagicMock(return_value=mock_sock)))

    mock_x509 = MagicMock()
    mock_x509.subject = []
    mock_x509.issuer = []
    now = datetime.datetime.now(datetime.timezone.utc)
    mock_x509.not_valid_before_utc = now - datetime.timedelta(days=400)
    mock_x509.not_valid_after_utc = now - datetime.timedelta(days=20)
    mock_x509.extensions.get_extension_for_oid.side_effect = Exception("No SAN")
    mock_x509.serial_number = 12345
    mock_x509.signature_algorithm_oid._name = "sha256WithRSAEncryption"

    mocker.patch("cryptography.x509.load_der_x509_certificate", return_value=mock_x509)

    cert_info, findings = inspect_certificate("expired.example.com", port=443)

    assert cert_info["days_remaining"] < 0
    expired_findings = [f for f in findings if f["title"] == "Expired TLS/SSL Certificate"]
    assert len(expired_findings) == 1

    f = expired_findings[0]
    assert f["title"] == "Expired TLS/SSL Certificate"
    assert f["classification"] == "MISCONFIGURATION"
    assert f["status"] == "CONFIRMED"
    assert f["confidence"] == "HIGH"
    assert f["severity"] == "CRITICAL"
    assert "Valid To:" in f["evidence"]
    assert "Expired" in f["evidence"]
    assert "client trust and secure connectivity failures" in f["impact"]
    assert "Renew and correctly deploy a valid TLS certificate." in f["recommendation"]


def test_generic_tls_failure_does_not_create_expired_finding(mocker):
    """Generic TLS handshake or network connection failures must NOT create an expired certificate finding."""
    import ssl

    # 1. TLS handshake failure
    mocker.patch("socket.create_connection", side_effect=ssl.SSLError("SSLV3_ALERT_HANDSHAKE_FAILURE"))
    cert_info, findings = inspect_certificate("broken-tls.example.com", port=443)
    assert cert_info == {}
    assert len(findings) == 0

    res = run_ssl_audit("https://broken-tls.example.com")
    assert not any("Expired TLS/SSL Certificate" in f.get("title", "") for f in res.get("findings", []))
    assert res["status"] in ("INCONCLUSIVE", "FAILED", "WARNING")

    # 2. Network connection reset / timeout
    mocker.patch("socket.create_connection", side_effect=ConnectionResetError("Connection reset by peer"))
    cert_info2, findings2 = inspect_certificate("reset.example.com", port=443)
    assert cert_info2 == {}
    assert len(findings2) == 0
    res2 = run_ssl_audit("https://reset.example.com")
    assert not any("Expired TLS/SSL Certificate" in f.get("title", "") for f in res2.get("findings", []))
