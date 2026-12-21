"""Integration tests for Flask application routes and REST API endpoints."""

from __future__ import annotations

import json
from unittest.mock import MagicMock
import pytest


class TestFlaskRoutes:
    """Test standard HTTP web and API routes."""

    def test_index_page(self, test_client):
        response = test_client.get("/")
        assert response.status_code == 200
        assert b"Web VAPT Framework" in response.data

    def test_dashboard_page(self, test_client):
        response = test_client.get("/dashboard")
        assert response.status_code == 200
        assert b"Security Posture Dashboard" in response.data

    def test_scan_page(self, test_client):
        response = test_client.get("/scan")
        assert response.status_code == 200
        assert b"Launch Security Assessment" in response.data

    def test_history_page(self, test_client):
        response = test_client.get("/history")
        assert response.status_code == 200
        assert b"Assessment Audit History" in response.data

    def test_health_api(self, test_client):
        response = test_client.get("/api/health")
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "healthy"
        assert data["database"] == "connected"
        assert "version" in data

    def test_validate_target_api_valid(self, test_client):
        response = test_client.post(
            "/api/target/validate",
            json={"target": "example.com", "check_dns": False},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert data["is_valid"] is True
        assert data["normalized_url"] == "https://example.com/"
        assert data["hostname"] == "example.com"

    def test_validate_target_api_invalid(self, test_client):
        response = test_client.post(
            "/api/target/validate",
            json={"target": "ftp://malformed-target:99999", "check_dns": False},
        )
        assert response.status_code == 400
        data = response.get_json()
        assert data["is_valid"] is False

    def test_start_scan_api(self, test_client):
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com"},
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 201
        data = response.get_json()
        assert data["success"] is True
        assert "assessment_id" in data
        assert data["target"] == "https://example.com/"

        # Retrieve the assessment via API
        scan_id = data["assessment_id"]
        get_res = test_client.get(f"/api/assessment/{scan_id}")
        assert get_res.status_code == 200
        get_data = get_res.get_json()
        assert get_data["assessment"]["id"] == scan_id

        # Retrieve status via API
        status_res = test_client.get(f"/api/assessment/{scan_id}/status")
        assert status_res.status_code == 200
        status_data = status_res.get_json()
        assert status_data["id"] == scan_id

    def test_start_scan_invalid(self, test_client):
        response = test_client.post(
            "/scan/start",
            json={"target": ""},
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 400

    def test_download_report_endpoint(self, test_client, mocker, tmp_path):
        # Create an assessment first
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com"},
            headers={"Accept": "application/json"},
        )
        scan_id = response.get_json()["assessment_id"]

        dummy_pdf = tmp_path / "dummy.pdf"
        dummy_pdf.write_bytes(b"%PDF-1.4 dummy content")

        mocker.patch("modules.report_generator.generate_pdf_report", return_value=str(dummy_pdf))
        mocker.patch("app.generate_pdf_report", return_value=str(dummy_pdf))

        rep_res = test_client.get(f"/assessment/{scan_id}/report")
        assert rep_res.status_code == 200
        assert rep_res.mimetype == "application/pdf"

    def test_api_stats_endpoint(self, test_client):
        response = test_client.get("/api/stats")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert "stats" in data

    def test_delete_and_rerun_assessment(self, test_client, mocker):
        # Create scan
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com"},
            headers={"Accept": "application/json"},
        )
        scan_id = response.get_json()["assessment_id"]

        # Rerun
        mocker.patch("app.run_assessment_async")
        rerun_res = test_client.post(
            f"/assessment/{scan_id}/rerun",
            headers={"Accept": "application/json"},
        )
        assert rerun_res.status_code == 201
        new_id = rerun_res.get_json()["new_assessment_id"]
        assert new_id != scan_id

        # Delete
        del_res = test_client.post(
            f"/assessment/{scan_id}/delete",
            headers={"Accept": "application/json"},
        )
        assert del_res.status_code == 200
        assert del_res.get_json()["success"] is True

    def test_security_headers_present(self, test_client):
        response = test_client.get("/")
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in response.headers
