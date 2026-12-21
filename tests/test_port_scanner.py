"""Unit tests for Port & Service Discovery module."""

from unittest.mock import MagicMock
import pytest
from modules.port_scanner import parse_port_range, probe_single_port, run_port_scan, scan_ports


def test_parse_port_range():
    ports = parse_port_range("80,443,8080")
    assert ports == [80, 443, 8080]

    range_ports = parse_port_range("20-25")
    assert range_ports == [20, 21, 22, 23, 24, 25]


def test_scan_ports_dangerous_detection(mocker):
    # Mock probe_single_port returning open ports for 23 (Telnet) and 3306 (MySQL)
    def mock_probe(ip, port, timeout):
        if port == 23:
            return {"port": 23, "state": "OPEN", "service": "Telnet", "banner": "Telnet Server"}
        if port == 3306:
            return {"port": 3306, "state": "OPEN", "service": "MySQL Database", "banner": "5.7.34"}
        return None

    mocker.patch("modules.port_scanner.probe_single_port", side_effect=mock_probe)

    open_ports, findings = scan_ports("127.0.0.1", ports=[23, 3306, 80])
    assert len(open_ports) == 2
    titles = [f["title"] for f in findings]
    assert any("Telnet Service" in t for t in titles)
    assert any("Database Listener" in t for t in titles)


def test_run_port_scan(mocker):
    mocker.patch("modules.port_scanner.scan_ports", return_value=([], []))
    res = run_port_scan("https://example.com", port_range="80,443")
    assert res["success"] is True
    assert res["module_name"] == "Port & Service Discovery"
