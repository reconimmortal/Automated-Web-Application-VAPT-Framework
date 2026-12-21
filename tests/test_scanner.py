"""Unit tests for Assessment Pipeline Orchestrator."""

from unittest.mock import MagicMock
import pytest
from modules.database_manager import db_manager
from modules.scanner import execute_pipeline, run_assessment_async


def test_execute_pipeline(mocker, tmp_path):
    # Mock all submodules so test runs fast and offline
    mocker.patch("modules.scanner.run_reconnaissance", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_waf_detection", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_subdomain_enumeration", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_threat_intelligence", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_email_security_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_vdp_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_ssl_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch(
        "modules.scanner.run_headers_and_cookies_audit",
        return_value={
            "success": True,
            "data": {},
            "findings": [
                {
                    "title": "Missing HSTS",
                    "severity": "MEDIUM",
                    "category": "Security Headers",
                    "description": "HSTS is missing.",
                    "evidence": "No header",
                    "recommendation": "Add HSTS",
                }
            ],
            "errors": [],
            "execution_time_seconds": 0.1,
        },
    )
    mocker.patch("modules.scanner.run_http_methods_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_port_scan", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_content_discovery", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_api_security_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_cms_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_sri_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_js_analysis", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_vulnerability_probe", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.generate_pdf_report", return_value=str(tmp_path / "report.pdf"))

    scan_id = db_manager.create_assessment("https://example.com", "https://example.com/")

    result = execute_pipeline(scan_id, "https://example.com/")
    assert result["status"] == "COMPLETED"
    assert result["risk_level"] == "MEDIUM"
    assert result["total_findings"] == 1

    # Verify DB state
    db_record = db_manager.get_assessment(scan_id)
    assert db_record["status"] == "COMPLETED"
    assert db_record["medium_count"] == 1
