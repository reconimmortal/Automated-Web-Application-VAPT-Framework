from __future__ import annotations

import pytest
from modules.target_validator import (
    is_valid_hostname,
    is_valid_ipv4,
    is_valid_target,
    normalize_target,
    validate_target,
)


class TestIPv4Validation:
    """Test IPv4 address verification."""

    def test_valid_ipv4(self):
        assert is_valid_ipv4("127.0.0.1") is True
        assert is_valid_ipv4("192.168.1.1") is True
        assert is_valid_ipv4("93.184.216.34") is True
        assert is_valid_ipv4("8.8.8.8") is True

    def test_invalid_ipv4(self):
        assert is_valid_ipv4("999.999.999.999") is False
        assert is_valid_ipv4("192.168.1.256") is False
        assert is_valid_ipv4("192.168.1") is False
        assert is_valid_ipv4("abc.def.ghi.jkl") is False
        assert is_valid_ipv4("") is False


class TestHostnameValidation:
    """Test RFC 1123 hostname syntax verification."""

    def test_valid_hostnames(self):
        assert is_valid_hostname("example.com") is True
        assert is_valid_hostname("subdomain.example.co.uk") is True
        assert is_valid_hostname("test-site.org") is True
        assert is_valid_hostname("localhost") is True
        assert is_valid_hostname("127.0.0.1") is True

    def test_invalid_hostnames(self):
        assert is_valid_hostname("") is False
        assert is_valid_hostname("-badstart.com") is False
        assert is_valid_hostname("badend-.com") is False
        assert is_valid_hostname("..badformat.com") is False
        assert is_valid_hostname("invalid..dot") is False
        assert is_valid_hostname("999.999.999.999") is False


class TestTargetNormalization:
    """Test URL normalization to canonical representation."""

    def test_https_normalization(self):
        assert normalize_target("https://example.com") == "https://example.com/"
        assert normalize_target("https://example.com/app/path") == "https://example.com/app/path"
        assert normalize_target("https://example.com:443") == "https://example.com/"

    def test_http_normalization(self):
        assert normalize_target("http://example.com") == "http://example.com/"
        assert normalize_target("http://example.com:80/index.html") == "http://example.com/index.html"
        assert normalize_target("http://example.com:8080/api") == "http://example.com:8080/api"

    def test_hostname_normalization(self):
        assert normalize_target("example.com") == "https://example.com/"
        assert normalize_target("sub.target.co.in") == "https://sub.target.co.in/"

    def test_ip_target(self):
        assert normalize_target("127.0.0.1") == "https://127.0.0.1/"
        assert normalize_target("http://192.168.1.100:8080") == "http://192.168.1.100:8080/"


class TestValidateTarget:
    """Test comprehensive validate_target output structure."""

    def test_validate_valid_domain(self):
        result = validate_target("example.com")
        assert result["is_valid"] is True
        assert result["original"] == "example.com"
        assert result["normalized_url"] == "https://example.com/"
        assert result["scheme"] == "https"
        assert result["hostname"] == "example.com"
        assert result["port"] == 443
        assert result["is_ip"] is False
        assert result["reason"] is None

    def test_ip_target_validation(self):
        result = validate_target("127.0.0.1")
        assert result["is_valid"] is True
        assert result["normalized_url"] == "https://127.0.0.1/"
        assert result["is_ip"] is True
        assert result["ip_address"] == "127.0.0.1"

    def test_unsupported_scheme(self):
        result = validate_target("ftp://example.com")
        assert result["is_valid"] is False
        assert "Unsupported scheme" in result["reason"]

        result2 = validate_target("file:///etc/passwd")
        assert result2["is_valid"] is False
        assert "Unsupported scheme" in result2["reason"]

    def test_invalid_url(self):
        result = validate_target("https://")
        assert result["is_valid"] is False

        result2 = validate_target("invalid..hostname")
        assert result2["is_valid"] is False

    def test_whitespace_input(self):
        result = validate_target("   ")
        assert result["is_valid"] is False
        assert "empty" in result["reason"].lower() or "whitespace" in result["reason"].lower()

    def test_is_valid_target_helper(self):
        assert is_valid_target("https://example.com") is True
        assert is_valid_target("invalid..hostname") is False
        assert is_valid_target("gopher://target.com") is False
