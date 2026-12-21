"""Comprehensive Unit and Regression tests for External Attack Surface Mapping."""

from __future__ import annotations

import pytest
from modules.attack_surface import build_attack_surface


def test_build_attack_surface_basic():
    """Verify attack surface synthesis from module execution logs."""
    target = "https://app.example.com"
    modules = [
        {
            "module_name": "Subdomain Enumeration",
            "status": "SUCCESS",
            "data": {
                "subdomains": [
                    {"subdomain": "api.example.com", "ip": "93.184.216.34"},
                    {"subdomain": "admin.example.com", "ip": "93.184.216.35"},
                ]
            },
        },
        {
            "module_name": "Port & Service Discovery",
            "status": "SUCCESS",
            "data": {
                "open_ports": [
                    {"port": 80, "service": "http", "banner": "Apache/2.4.49"},
                    {"port": 443, "service": "https", "banner": "OpenSSL"},
                ]
            },
        },
        {
            "module_name": "Reconnaissance & OSINT",
            "status": "SUCCESS",
            "data": {
                "technologies": [{"name": "Apache", "category": "Web Server"}],
                "robots_disallowed_paths": ["/admin", "/backup"],
            },
        },
    ]

    surface = build_attack_surface(target, modules)
    assert surface["target"] == target
    assert "example.com" in surface["domains"]
    assert "app.example.com" in surface["subdomains"]
    assert "api.example.com" in surface["subdomains"]
    assert "admin.example.com" in surface["subdomains"]
    assert "93.184.216.34" in surface["ip_addresses"]
    assert "93.184.216.35" in surface["ip_addresses"]
    assert len(surface["open_ports"]) == 2
    assert surface["total_nodes"] >= 6


def test_target_with_dns_a_aaaa_records():
    """Verify extraction of DNS A, AAAA, CNAME, and MX records."""
    target = "https://example.com"
    modules = [
        {
            "module_name": "Reconnaissance & OSINT",
            "status": "SUCCESS",
            "data": {
                "dns_records": {
                    "A": ["93.184.216.34", "93.184.216.35"],
                    "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
                    "CNAME": ["alias.example.com.", "external-cdn.net."],
                    "MX": ["10 mail.example.com."],
                },
                "resolved_ip": "93.184.216.34",
            },
        }
    ]

    surface = build_attack_surface(target, modules)
    assert "93.184.216.34" in surface["ip_addresses"]
    assert "93.184.216.35" in surface["ip_addresses"]
    assert "2606:2800:220:1:248:1893:25c8:1946" in surface["ip_addresses"]
    assert "alias.example.com" in surface["subdomains"]
    assert "mail.example.com" in surface["subdomains"]
    assert "external-cdn.net" in surface["domains"]
    assert "example.com" in surface["domains"]


def test_target_with_discovered_subdomains():
    """Verify subdomain enumeration mapping including nested IPs and base domain."""
    target = "https://example.org"
    modules = [
        {
            "module_name": "Subdomain Enumeration",
            "status": "SUCCESS",
            "data": {
                "base_domain": "example.org",
                "discovered_subdomains": [
                    {"subdomain": "auth.example.org", "ips": ["198.51.100.10", "198.51.100.11"]},
                    {"host": "vpn.example.org", "ips": ["198.51.100.20"]},
                    "static.example.org",
                ],
            },
        }
    ]

    surface = build_attack_surface(target, modules)
    assert "example.org" in surface["domains"]
    assert "auth.example.org" in surface["subdomains"]
    assert "vpn.example.org" in surface["subdomains"]
    assert "static.example.org" in surface["subdomains"]
    assert "198.51.100.10" in surface["ip_addresses"]
    assert "198.51.100.11" in surface["ip_addresses"]
    assert "198.51.100.20" in surface["ip_addresses"]


def test_target_with_open_ports():
    """Verify open ports strictly extracted with services and banners."""
    target = "https://demo.owasp-juice.shop"
    modules = [
        {
            "module_name": "Port & Service Discovery",
            "status": "SUCCESS",
            "data": {
                "open_ports": [
                    {"port": 21, "service": "FTP", "state": "OPEN", "banner": "vsftpd 3.0.3"},
                    {"port": 80, "service": "HTTP", "state": "OPEN", "banner": "nginx/1.18.0"},
                    {"port": 443, "service": "HTTPS", "state": "OPEN", "banner": None},
                    {"port": 8080, "service": "HTTP-Proxy", "state": "OPEN", "banner": "NodeJS Express"},
                ]
            },
        }
    ]

    surface = build_attack_surface(target, modules)
    assert len(surface["open_ports"]) == 4
    port_nums = [p["port"] for p in surface["open_ports"]]
    assert port_nums == [21, 80, 443, 8080]
    assert surface["port_scan_status"] == "SUCCESS"
    assert len(surface["services"]) == 4


def test_target_with_no_open_ports():
    """Verify clean handling when port scan ran successfully but found zero open ports."""
    target = "https://example.com"
    modules = [
        {
            "module_name": "Port & Service Discovery",
            "status": "SUCCESS",
            "data": {"open_ports": [], "scanned_count": 50, "open_ports_count": 0},
        }
    ]

    surface = build_attack_surface(target, modules)
    assert surface["open_ports"] == []
    assert surface["port_scan_status"] == "SUCCESS"


def test_failed_port_scanner():
    """Verify that failed port scanner does NOT infer ports from URL or default fallback."""
    target = "https://example.com:8443/app"
    modules = [
        {
            "module_name": "Port & Service Discovery",
            "status": "FAILED",
            "data": {},
            "errors": ["Connection timeout during socket scan"],
        }
    ]

    surface = build_attack_surface(target, modules)
    assert surface["open_ports"] == []
    assert surface["port_scan_status"] == "FAILED"
    # Port 8443 or 443 must NOT be inferred
    assert not any(p["port"] in (443, 8443) for p in surface["open_ports"])


def test_duplicate_domains_ips_ports_endpoints():
    """Verify complete deduplication across all entities."""
    target = "https://demo.owasp-juice.shop"
    modules = [
        {
            "module_name": "Reconnaissance & OSINT",
            "status": "SUCCESS",
            "data": {
                "resolved_ip": "81.169.145.156",
                "dns_records": {"A": ["81.169.145.156", "81.169.145.156"]},
                "technologies": [{"name": "Node.js", "category": "Backend"}, "Node.js"],
                "robots_sitemap": {"disallowed_paths": ["/admin", "/admin"]},
            },
        },
        {
            "module_name": "Threat Intelligence & Reputation",
            "status": "SUCCESS",
            "data": {
                "resolved_ip": "81.169.145.156",
                "target_hostname": "demo.owasp-juice.shop",
            },
        },
        {
            "module_name": "Port & Service Discovery",
            "status": "SUCCESS",
            "data": {
                "open_ports": [
                    {"port": 80, "service": "HTTP"},
                    {"port": 80, "service": "HTTP", "banner": "nginx"},
                    {"port": 443, "service": "HTTPS"},
                ]
            },
        },
        {
            "module_name": "Content & Directory Discovery",
            "status": "SUCCESS",
            "data": {
                "accessible_paths": [
                    {"path": "/admin", "status_code": 200},
                    {"path": "/admin", "status_code": 200},
                    {"path": "/api", "status_code": 200},
                ]
            },
        },
    ]

    surface = build_attack_surface(target, modules)
    # Check deduplication
    assert surface["ip_addresses"] == ["81.169.145.156"]
    assert surface["domains"] == ["owasp-juice.shop"]
    assert surface["subdomains"] == ["demo.owasp-juice.shop"]
    assert len(surface["open_ports"]) == 2
    assert len(surface["technologies"]) == 1

    # Endpoints must contain unique entries
    assert len(surface["endpoints"]) == len(set(surface["endpoints"]))


def test_missing_optional_module_results():
    """Verify graceful handling when only a subset of modules is present."""
    target = "https://api.example.com"
    modules = [
        {
            "module_name": "API & GraphQL Security",
            "status": "SUCCESS",
            "data": {
                "graphql_endpoints": [{"path": "/graphql", "status_code": 200}],
                "exposed_api_docs": ["/docs"],
                "openapi_spec_found": "/openapi.json",
            },
        },
        {
            "module_name": "WAF & Perimeter Defense",
            "status": "SUCCESS",
            "data": {"waf_name": "Cloudflare"},
        },
    ]

    surface = build_attack_surface(target, modules)
    assert surface["port_scan_status"] == "NO_DATA"
    assert surface["subdomain_status"] == "NO_DATA"
    assert surface["open_ports"] == []
    assert any("graphql" in ep for ep in surface["endpoints"])
    assert any("openapi.json" in ep for ep in surface["endpoints"])
    assert any(t["name"] == "Cloudflare" for t in surface["technologies"])


def test_empty_assessment():
    """Verify safe fallback for empty assessment results."""
    target = "https://standalone.example.com"
    surface = build_attack_surface(target, module_records=[])
    assert surface["target"] == target
    assert "example.com" in surface["domains"]
    assert "standalone.example.com" in surface["subdomains"]
    assert surface["ip_addresses"] == []
    assert surface["open_ports"] == []
    assert surface["total_nodes"] >= 2


def test_normalized_target_consistency_ip():
    """Verify attack surface creation for raw IP target."""
    target = "http://192.168.1.100:8080/dashboard"
    modules = [
        {
            "module_name": "Port & Service Discovery",
            "status": "SUCCESS",
            "data": {
                "open_ports": [{"port": 8080, "service": "HTTP-Dev", "state": "OPEN"}]
            },
        }
    ]

    surface = build_attack_surface(target, modules)
    assert surface["domains"] == []
    assert surface["subdomains"] == []
    assert "192.168.1.100" in surface["ip_addresses"]
    assert len(surface["open_ports"]) == 1
    assert surface["open_ports"][0]["port"] == 8080


def test_provenance_and_evidence_preservation():
    """Verify that node provenance and technical evidence are recorded."""
    target = "https://app.secure.org"
    modules = [
        {
            "module_name": "Port & Service Discovery",
            "status": "SUCCESS",
            "data": {
                "open_ports": [
                    {"port": 443, "service": "HTTPS", "state": "OPEN", "banner": "OpenSSL 1.1.1"}
                ]
            },
        },
        {
            "module_name": "Reconnaissance & OSINT",
            "status": "SUCCESS",
            "data": {
                "resolved_ip": "203.0.113.5",
                "technologies": [{"name": "Nginx", "category": "Web Server", "version": "1.20"}],
            },
        },
    ]

    surface = build_attack_surface(target, modules)
    provenance = surface.get("provenance", [])
    assert len(provenance) > 0

    port_prov = next((p for p in provenance if p.get("type") == "OPEN_PORT"), None)
    assert port_prov is not None
    assert port_prov["source"] == "Port & Service Discovery"
    assert port_prov["port"] == 443

    ip_prov = next((p for p in provenance if p.get("type") == "IP_ADDRESS"), None)
    assert ip_prov is not None
    assert ip_prov["ip"] == "203.0.113.5"
