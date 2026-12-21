"""Unit tests for Content & Directory Discovery module."""

from unittest.mock import MagicMock
import pytest
from modules.content_discovery import detect_soft_404, discover_content, run_content_discovery


def test_detect_soft_404(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "<html><body>Catch All Page</body></html>"

    mocker.patch("modules.content_discovery.safe_request", return_value=mock_resp)

    is_soft, length, h = detect_soft_404("https://example.com", None)
    assert is_soft is True
    assert length > 0


def test_discover_content_hits(mocker):
    # Mock soft 404 detector returning False
    mocker.patch("modules.content_discovery.detect_soft_404", return_value=(False, 0, ""))

    def mock_safe_request(method, url, **kwargs):
        resp = MagicMock()
        if ".git/HEAD" in url:
            resp.status_code = 200
            resp.text = "ref: refs/heads/main\n"
            resp.content = b"ref: refs/heads/main\n"
            return resp
        elif ".env" in url:
            resp.status_code = 200
            resp.text = "DB_PASSWORD=secret\n"
            resp.content = b"DB_PASSWORD=secret\n"
            return resp
        else:
            resp.status_code = 404
            resp.text = "Not Found"
            resp.content = b"Not Found"
            return resp

    mocker.patch("modules.content_discovery.safe_request", side_effect=mock_safe_request)

    data, findings = discover_content("https://example.com")
    titles = [f["title"] for f in findings]

    assert any("Git Repository Metadata" in t for t in titles)
    assert any("Environment Configuration File" in t for t in titles)


def test_binary_file_html_false_positive_rejection(mocker):
    """Verify that 200 OK responses with HTML for .zip or .sqlite are rejected as false positives."""
    mocker.patch("modules.content_discovery.detect_soft_404", return_value=(False, 0, ""))

    def mock_safe_request(method, url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {"Content-Type": "text/html; charset=utf-8"}
        resp.text = "<html><body>Welcome to My Site</body></html>"
        resp.content = b"<html><body>Welcome to My Site</body></html>"
        return resp

    mocker.patch("modules.content_discovery.safe_request", side_effect=mock_safe_request)

    data, findings = discover_content("https://example.com")
    # All binary paths (.zip, .sqlite, .DS_Store) and dotfiles must be rejected because they returned HTML
    assert len(findings) == 0


def test_binary_zip_valid_detection(mocker):
    """Verify that a genuine zip archive with PK magic bytes is correctly reported."""
    mocker.patch("modules.content_discovery.detect_soft_404", return_value=(False, 0, ""))

    def mock_safe_request(method, url, **kwargs):
        resp = MagicMock()
        if "backup.zip" in url:
            resp.status_code = 200
            resp.headers = {"Content-Type": "application/zip"}
            resp.content = b"PK\x03\x04\x14\x00\x00\x00"
            resp.text = "PK\x03\x04"
            return resp
        resp.status_code = 404
        resp.headers = {}
        resp.content = b"404"
        resp.text = "404"
        return resp

    mocker.patch("modules.content_discovery.safe_request", side_effect=mock_safe_request)

    data, findings = discover_content("https://example.com")
    titles = [f["title"] for f in findings]
    assert any("Backup Archive" in t for t in titles)


def test_run_content_discovery(mocker):
    mocker.patch("modules.content_discovery.detect_soft_404", return_value=(False, 0, ""))
    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_resp.text = "Not Found"
    mock_resp.content = b"Not Found"

    mocker.patch("modules.content_discovery.safe_request", return_value=mock_resp)

    res = run_content_discovery("https://example.com")
    assert res["success"] is True
