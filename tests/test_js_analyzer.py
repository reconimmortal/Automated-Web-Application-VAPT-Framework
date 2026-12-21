"""Unit tests for Client-Side JavaScript Secret Analyzer module."""

from unittest.mock import MagicMock
import pytest

from modules.js_analyzer import (
    extract_script_urls,
    run_js_analysis,
    scan_js_content,
)


def test_scan_js_content_detects_aws_and_stripe_keys():
    aws_key = "AKIA" + ("A" * 16)
    stripe_key = "sk_live_" + ("A" * 24)

    js_sample = f"""
    const awsKey = "{aws_key}";
    const stripe = "{stripe_key}";
    """

    findings = scan_js_content(js_sample, "test_bundle.js")

    titles = [f["title"] for f in findings]

    assert len(findings) == 2
    assert any("AWS Access Key" in t for t in titles)
    assert any("Stripe Live Secret Key" in t for t in titles)


def test_scan_js_content_ignores_dummy_placeholders():
    dummy_sample = """
    const awsKey = "AKIAIOSFODNN7EXAMPLE";
    const fakeKey = "AKIA0000000000000000";
    """

    findings = scan_js_content(dummy_sample, "example_code.js")

    assert len(findings) == 0


def test_extract_script_urls():
    html = """
    <html>
        <head>
            <script src="/static/js/main.js"></script>
            <script src="https://cdn.external.com/lib.js"></script>
        </head>
    </html>
    """

    urls = extract_script_urls(html, "https://example.com")

    assert len(urls) >= 1
    assert urls[0] == "https://example.com/static/js/main.js"


def test_run_js_analysis(mocker):
    mock_resp = MagicMock()
    mock_resp.text = "<html><script>var x = 1;</script></html>"
    mock_resp.status_code = 200

    mocker.patch(
        "modules.js_analyzer.safe_request",
        return_value=mock_resp
    )

    res = run_js_analysis("https://example.com")

    assert res["success"] is True