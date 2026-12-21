"""Unit tests for Threat Intelligence and IP Reputation module."""

from unittest.mock import MagicMock
import pytest
from modules.threat_intel import (
    check_dnsbl_reputation,
    identify_cloud_provider,
    reverse_dns_lookup,
    run_threat_intelligence,
)


def test_identify_cloud_provider():
    assert identify_cloud_provider("104.16.12.34") == "Cloudflare"
    assert identify_cloud_provider("52.84.12.99") == "AWS / CloudFront"
    assert identify_cloud_provider("192.168.1.1") == "Independent / Enterprise Hosting"


def test_reverse_dns_lookup(mocker):
    mocker.patch("socket.gethostbyaddr", return_value=("one.one.one.one", [], ["1.1.1.1"]))
    res = reverse_dns_lookup("1.1.1.1")
    assert res == "one.one.one.one"


def test_check_dnsbl_reputation_listed(mocker):
    mock_resolver = MagicMock()
    mock_resolver.resolve.return_value = ["127.0.0.2"]
    mocker.patch("dns.resolver.Resolver", return_value=mock_resolver)

    listed, findings = check_dnsbl_reputation("198.51.100.5")
    assert len(listed) > 0
    assert len(findings) == 1
    assert "Reputation Blocklist" in findings[0]["title"]


def test_run_threat_intelligence(mocker):
    mocker.patch("socket.gethostbyname", return_value="93.184.216.34")
    mocker.patch("socket.gethostbyaddr", return_value=("example.com", [], ["93.184.216.34"]))
    mocker.patch("modules.threat_intel.check_dnsbl_reputation", return_value=([], []))

    res = run_threat_intelligence("https://example.com")
    assert res["success"] is True
    assert res["data"]["resolved_ip"] == "93.184.216.34"
