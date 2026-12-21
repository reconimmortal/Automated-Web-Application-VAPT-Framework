from unittest.mock import MagicMock
import pytest
from modules.http_methods import (
    audit_http_methods,
    run_http_methods_audit,
    validate_http_delete,
    validate_http_put,
)


def test_audit_http_methods_trace_vulnerable(mocker):
    def mock_safe_request(method, url, **kwargs):
        resp = MagicMock()
        if method == "TRACE":
            resp.status_code = 200
            resp.text = "TRACE / HTTP/1.1\r\nX-VAPT-Trace-Test: VAPTCrossSiteTracingTest\r\n"
            resp.headers = {"Content-Type": "message/http"}
            return resp
        elif method == "OPTIONS":
            resp.status_code = 200
            resp.headers = {"Allow": "GET, POST, OPTIONS, TRACE"}
            resp.text = ""
            return resp
        else:
            resp.status_code = 200
            resp.text = ""
            resp.headers = {}
            return resp

    mocker.patch("modules.http_methods.safe_request", side_effect=mock_safe_request)

    data, findings = audit_http_methods("https://example.com")
    assert any("Cross-Site Tracing" in f["title"] for f in findings)


def test_run_http_methods_audit_safe(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 405
    mock_resp.headers = {"Allow": "GET, POST"}
    mock_resp.text = ""

    mocker.patch("modules.http_methods.safe_request", return_value=mock_resp)

    res = run_http_methods_audit("https://example.com")
    assert res["success"] is True


def test_put_200_not_high(mocker):
    """PUT returning HTTP 200 without verified GET readback must NOT be HIGH."""
    def mock_safe_req(method, url, **kwargs):
        resp = MagicMock()
        if method == "PUT":
            resp.status_code = 200
            resp.headers = {"Content-Type": "text/plain"}
            return resp
        elif method == "GET":
            # Server returns 404 on probe retrieval (write did not actually happen)
            resp.status_code = 404
            resp.text = "Not Found"
            return resp
        return None

    mocker.patch("modules.http_methods.safe_request", side_effect=mock_safe_req)

    finding = validate_http_put("https://example.com", session=MagicMock())
    assert finding is not None
    assert finding["severity"] == "INFO"
    assert finding["finding_type"] == "INCONCLUSIVE"
    assert finding["status"] == "INCONCLUSIVE"
    assert finding["confidence"] == "LOW"


def test_delete_200_not_high(mocker):
    """DELETE returning HTTP 200 must NOT be treated as confirmed HIGH vulnerability."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.text = '{"message": "deleted"}'

    mocker.patch("modules.http_methods.safe_request", return_value=mock_resp)

    finding = validate_http_delete("https://example.com", session=MagicMock())
    assert finding is not None
    assert finding["severity"] == "INFO"
    assert finding["finding_type"] == "INCONCLUSIVE"
    assert finding["status"] == "INCONCLUSIVE"
    assert finding["confidence"] == "LOW"


def test_put_201_not_confirmed_without_evidence(mocker):
    """PUT returning 201 Created without verifiable content readback is INCONCLUSIVE."""
    def mock_safe_req(method, url, **kwargs):
        resp = MagicMock()
        if method == "PUT":
            resp.status_code = 201
            resp.headers = {"Content-Type": "text/plain"}
            return resp
        elif method == "GET":
            resp.status_code = 403
            resp.text = "Forbidden"
            return resp
        return None

    mocker.patch("modules.http_methods.safe_request", side_effect=mock_safe_req)

    finding = validate_http_put("https://example.com", session=MagicMock())
    assert finding is not None
    assert finding["finding_type"] == "INCONCLUSIVE"
    assert finding["severity"] != "HIGH"
    assert finding["severity"] != "CRITICAL"


def test_delete_204_not_confirmed_without_evidence(mocker):
    """DELETE returning 204 No Content without destructive confirmation is INCONCLUSIVE."""
    mock_resp = MagicMock()
    mock_resp.status_code = 204
    mock_resp.headers = {}
    mock_resp.text = ""

    mocker.patch("modules.http_methods.safe_request", return_value=mock_resp)

    finding = validate_http_delete("https://example.com", session=MagicMock())
    assert finding is not None
    assert finding["finding_type"] == "INCONCLUSIVE"
    assert finding["severity"] == "INFO"


def test_confirmed_unsafe_method_requires_evidence(mocker):
    """Only confirmed readback of uploaded payload yields CRITICAL/CONFIRMED finding."""
    stored_data = {}

    def mock_safe_req(method, url, **kwargs):
        resp = MagicMock()
        if method == "PUT":
            stored_data["payload"] = kwargs.get("data", "")
            resp.status_code = 201
            resp.headers = {"Content-Type": "text/plain"}
            return resp
        elif method == "GET":
            resp.status_code = 200
            resp.text = stored_data.get("payload", "")
            return resp
        elif method == "DELETE":
            resp.status_code = 204
            return resp
        return None

    mocker.patch("modules.http_methods.safe_request", side_effect=mock_safe_req)

    finding = validate_http_put("https://example.com", session=MagicMock())
    assert finding is not None
    assert finding["severity"] == "CRITICAL"
    assert finding["finding_type"] == "VULNERABILITY"
    assert finding["status"] == "CONFIRMED"
    assert finding["confidence"] == "HIGH"
