"""Unit tests for API Security & GraphQL Introspection module."""

from unittest.mock import MagicMock
import pytest
from modules.api_auditor import (
    audit_api_documentation_endpoints,
    audit_graphql_endpoints,
    run_api_security_audit,
)


def test_audit_graphql_endpoints_introspection_enabled(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"}
            }
        }
    }
    mocker.patch("modules.api_auditor.safe_request", return_value=mock_resp)

    endpoints, findings = audit_graphql_endpoints("https://example.com", None)
    assert len(endpoints) > 0
    assert len(findings) == 1
    assert "GraphQL Schema Introspection" in findings[0]["title"]
    assert findings[0]["severity"] == "MEDIUM"


def test_audit_api_documentation_endpoints(mocker):
    def mock_safe_request(method, url, **kwargs):
        if "swagger-ui" in url:
            resp = MagicMock()
            resp.status_code = 200
            resp.text = "<html><head><title>Swagger UI</title></head></html>"
            return resp
        resp = MagicMock()
        resp.status_code = 404
        resp.text = "Not Found"
        return resp

    mocker.patch("modules.api_auditor.safe_request", side_effect=mock_safe_request)

    exposed, findings = audit_api_documentation_endpoints("https://example.com", None)
    assert len(exposed) > 0
    assert any("Interactive API Documentation" in f["title"] for f in findings)


def test_run_api_security_audit(mocker):
    mocker.patch("modules.api_auditor.audit_graphql_endpoints", return_value=([], []))
    mocker.patch("modules.api_auditor.audit_api_documentation_endpoints", return_value=([], []))

    res = run_api_security_audit("https://example.com")
    assert res["success"] is True
