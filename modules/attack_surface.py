"""Attack Surface Mapping and Visual Inventory Engine for Web VAPT Framework.

Synthesizes reconnaissance, DNS records, port scanning, technology fingerprinting,
and API/content discovery into a structured multi-tier Attack Surface node graph.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from core.models import AttackSurface
from core.scope import extract_apex_domain
from core.validators import is_valid_ip, is_valid_ipv4, is_valid_ipv6, parse_target_string


def build_attack_surface(
    target: str,
    module_records: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Aggregate multi-stage scan records into a structured, deduplicated Attack Surface model.

    Preserves provenance and strict verification:
    - Port data comes strictly from verified port scanner outputs.
    - DNS records, subdomains, and resolved IPs are extracted and deduplicated.
    - Endpoints, APIs, and technologies are collected across all relevant modules.
    - Preserves evidence, source modules, and execution statuses for graceful handling.
    """
    records = module_records or []
    findings_list = findings or []

    # 1. Target Normalization and Scope Identification
    try:
        scheme, hostname, target_port, path = parse_target_string(target)
    except Exception:
        hostname = str(target).strip()
        scheme = "https"
        target_port = 443
        path = "/"

    is_raw_ip = is_valid_ip(hostname)
    apex = extract_apex_domain(hostname) if not is_raw_ip else hostname

    # Initialize collections
    domains: List[str] = []
    subdomains: List[str] = []
    ip_addresses: List[str] = []
    open_ports: List[Dict[str, Any]] = []
    services: List[Dict[str, Any]] = []
    technologies: List[Dict[str, Any]] = []
    apis: List[Dict[str, Any]] = []
    endpoints: List[str] = []

    # Canonical base URL for constructing full endpoint URLs
    is_standard_port = (scheme == "http" and target_port == 80) or (scheme == "https" and target_port == 443)
    canonical_base = f"{scheme}://{hostname}" if is_standard_port else f"{scheme}://{hostname}:{target_port}"
    canonical_root_endpoint = f"{canonical_base}{path}" if path else f"{canonical_base}/"
    endpoints.append(canonical_root_endpoint)

    # Initial scope population based on target structure
    if is_raw_ip:
        ip_addresses.append(hostname)
    else:
        if apex:
            domains.append(apex)
        if hostname and apex and hostname.lower() != apex.lower():
            subdomains.append(hostname)
        elif hostname and not apex:
            domains.append(hostname)

    # Module execution tracking
    module_status_map: Dict[str, str] = {}
    port_scan_status = "NO_DATA"
    subdomain_status = "NO_DATA"
    recon_status = "NO_DATA"
    content_status = "NO_DATA"
    api_status = "NO_DATA"

    # Track asset provenance
    provenance_records: List[Dict[str, Any]] = []

    # 2. Iterate through module records and extract verified telemetry
    for mod in records:
        mod_name = mod.get("module_name", "")
        status = mod.get("status", "SUCCESS")
        module_status_map[mod_name] = status
        data = mod.get("data", {}) or {}

        # -------------------------------------------------------------
        # A. Reconnaissance & OSINT (DNS records, resolved IPs, technologies, robots/sitemap)
        # -------------------------------------------------------------
        if "Recon" in mod_name or "OSINT" in mod_name:
            recon_status = status
            if status != "FAILED":
                # Resolved IP
                res_ip = data.get("resolved_ip") or data.get("ip_address")
                if res_ip and is_valid_ip(str(res_ip)):
                    _add_ip(ip_addresses, str(res_ip), provenance_records, source=mod_name, evidence=f"Resolved host {hostname} -> {res_ip}")

                # DNS Records: A, AAAA, CNAME, MX, NS
                dns_recs = data.get("dns_records") or {}
                if isinstance(dns_recs, dict):
                    # IPv4 (A records)
                    for ip in dns_recs.get("A", []):
                        if ip and is_valid_ip(str(ip)):
                            _add_ip(ip_addresses, str(ip), provenance_records, source=mod_name, evidence=f"DNS A record for {hostname}")
                    # IPv6 (AAAA records)
                    for ip in dns_recs.get("AAAA", []):
                        if ip and is_valid_ip(str(ip)):
                            _add_ip(ip_addresses, str(ip), provenance_records, source=mod_name, evidence=f"DNS AAAA record for {hostname}")
                    # CNAME aliases
                    for cname in dns_recs.get("CNAME", []):
                        clean_cname = str(cname).strip().rstrip(".")
                        if clean_cname:
                            if apex and (clean_cname.endswith(f".{apex}") or clean_cname == apex):
                                _add_subdomain(subdomains, clean_cname, apex, provenance_records, source=mod_name, evidence="DNS CNAME record")
                            else:
                                _add_domain(domains, clean_cname, provenance_records, source=mod_name, evidence="DNS CNAME record")
                    # MX hostnames
                    for mx in dns_recs.get("MX", []):
                        # MX format: "10 mail.example.com" or "mail.example.com"
                        mx_parts = str(mx).strip().rstrip(".").split()
                        mx_host = mx_parts[-1] if mx_parts else ""
                        if mx_host and not mx_host.isdigit():
                            if apex and (mx_host.endswith(f".{apex}") or mx_host == apex):
                                _add_subdomain(subdomains, mx_host, apex, provenance_records, source=mod_name, evidence="DNS MX record")
                            else:
                                _add_domain(domains, mx_host, provenance_records, source=mod_name, evidence="DNS MX record")

                # Detected technologies
                for t in data.get("technologies") or []:
                    _add_technology(technologies, t, provenance_records, source=mod_name)

                # Robots.txt disallowed paths / sitemap
                robots_meta = data.get("robots_sitemap") or {}
                if isinstance(robots_meta, dict):
                    for p in robots_meta.get("disallowed_paths", []):
                        full_ep = _normalize_endpoint(canonical_base, p)
                        _add_endpoint(endpoints, full_ep, provenance_records, source=mod_name, evidence="robots.txt Disallow rule")
                    if robots_meta.get("sitemap_found"):
                        sm_ep = f"{canonical_base}/sitemap.xml"
                        _add_endpoint(endpoints, sm_ep, provenance_records, source=mod_name, evidence="robots.txt Sitemap directive")

                # Alternative robots paths key
                for p in data.get("robots_disallowed_paths", []):
                    full_ep = _normalize_endpoint(canonical_base, p)
                    _add_endpoint(endpoints, full_ep, provenance_records, source=mod_name, evidence="robots.txt Disallow rule")

        # -------------------------------------------------------------
        # B. Subdomain Enumeration (Active DNS discovery)
        # -------------------------------------------------------------
        if "Subdomain" in mod_name:
            subdomain_status = status
            if status != "FAILED":
                subs = data.get("discovered_subdomains") or data.get("subdomains") or data.get("discovered") or []
                for s in subs:
                    if isinstance(s, dict):
                        sub_host = s.get("subdomain") or s.get("host") or s.get("name")
                        if sub_host:
                            _add_subdomain(subdomains, str(sub_host), apex, provenance_records, source=mod_name, evidence="Active DNS resolution")
                        s_ips = s.get("ips") or s.get("ip") or []
                        if isinstance(s_ips, list):
                            for ip in s_ips:
                                if ip and is_valid_ip(str(ip)):
                                    _add_ip(ip_addresses, str(ip), provenance_records, source=mod_name, evidence=f"Resolved subdomain {sub_host}")
                        elif isinstance(s_ips, str) and is_valid_ip(s_ips):
                            _add_ip(ip_addresses, s_ips, provenance_records, source=mod_name, evidence=f"Resolved subdomain {sub_host}")
                    elif isinstance(s, str) and s:
                        _add_subdomain(subdomains, s, apex, provenance_records, source=mod_name, evidence="Active DNS resolution")

                base_dom = data.get("base_domain")
                if base_dom and base_dom not in domains and base_dom not in subdomains:
                    _add_domain(domains, str(base_dom), provenance_records, source=mod_name, evidence="Base target domain")

        # -------------------------------------------------------------
        # C. Port & Service Discovery (Strictly verified open TCP sockets only)
        # -------------------------------------------------------------
        if "Port" in mod_name:
            port_scan_status = status
            if status != "FAILED":
                ports_data = data.get("open_ports") or []
                seen_ports: Set[int] = set()
                for p in ports_data:
                    if isinstance(p, dict):
                        p_num = p.get("port")
                        if p_num is not None:
                            try:
                                port_int = int(p_num)
                            except (ValueError, TypeError):
                                continue
                            if 1 <= port_int <= 65535 and port_int not in seen_ports:
                                seen_ports.add(port_int)
                                srv_name = p.get("service") or "unknown"
                                banner_val = p.get("banner")
                                proto = str(p.get("protocol", "TCP")).upper()
                                state_val = str(p.get("state", "OPEN")).upper()

                                port_entry = {
                                    "port": port_int,
                                    "service": srv_name,
                                    "state": state_val,
                                    "banner": banner_val,
                                    "protocol": proto,
                                    "source": mod_name,
                                    "evidence": f"Port {port_int}/{proto} verified {state_val}" + (f" (Banner: {banner_val[:80]})" if banner_val else ""),
                                }
                                open_ports.append(port_entry)
                                services.append({
                                    "port": port_int,
                                    "service": srv_name,
                                    "banner": banner_val,
                                    "protocol": proto,
                                })
                                provenance_records.append({
                                    "type": "OPEN_PORT",
                                    "label": f"{port_int}/{proto} ({srv_name})",
                                    "port": port_int,
                                    "service": srv_name,
                                    "protocol": proto,
                                    "source": mod_name,
                                    "status": state_val,
                                    "evidence": port_entry["evidence"],
                                })
                    elif isinstance(p, int) and 1 <= p <= 65535:
                        if p not in seen_ports:
                            seen_ports.add(p)
                            port_entry = {
                                "port": p,
                                "service": "unknown",
                                "state": "OPEN",
                                "banner": None,
                                "protocol": "TCP",
                                "source": mod_name,
                                "evidence": f"Port {p}/TCP verified OPEN",
                            }
                            open_ports.append(port_entry)
                            services.append({
                                "port": p,
                                "service": "unknown",
                                "banner": None,
                                "protocol": "TCP",
                            })

        # -------------------------------------------------------------
        # D. Threat Intelligence & IP Reputation
        # -------------------------------------------------------------
        if "Threat" in mod_name:
            if status != "FAILED":
                t_ip = data.get("resolved_ip") or data.get("ip_address")
                if t_ip and is_valid_ip(str(t_ip)):
                    _add_ip(ip_addresses, str(t_ip), provenance_records, source=mod_name, evidence=f"Threat intelligence resolved IP for {hostname}")

                t_host = data.get("target_hostname")
                if t_host and not is_valid_ip(t_host):
                    if apex and (t_host.endswith(f".{apex}") or t_host == apex):
                        _add_subdomain(subdomains, t_host, apex, provenance_records, source=mod_name, evidence="Threat intelligence target host")
                    else:
                        _add_domain(domains, t_host, provenance_records, source=mod_name, evidence="Threat intelligence target host")

                provider = data.get("hosting_provider") or data.get("cloud_provider")
                if provider and provider not in ("Unknown", "Independent / Enterprise Hosting", "None"):
                    _add_technology(technologies, {"name": provider, "category": "Cloud Infrastructure", "confidence": "HIGH"}, provenance_records, source=mod_name)

        # -------------------------------------------------------------
        # E. WAF & Perimeter Defense
        # -------------------------------------------------------------
        if "WAF" in mod_name:
            if status != "FAILED":
                waf_name = data.get("waf_name")
                if waf_name and waf_name not in ("None", "Unprotected", "Unknown"):
                    _add_technology(technologies, {"name": waf_name, "category": "WAF / Perimeter", "confidence": "HIGH"}, provenance_records, source=mod_name)

        # -------------------------------------------------------------
        # F. CMS & Framework Security
        # -------------------------------------------------------------
        if "CMS" in mod_name:
            if status != "FAILED":
                cms_info = data.get("cms")
                if isinstance(cms_info, dict):
                    cms_name = cms_info.get("name")
                    if cms_name:
                        _add_technology(
                            technologies,
                            {"name": cms_name, "category": "CMS", "version": cms_info.get("version"), "confidence": "HIGH"},
                            provenance_records,
                            source=mod_name,
                        )
                elif isinstance(cms_info, str) and cms_info:
                    _add_technology(technologies, {"name": cms_info, "category": "CMS", "confidence": "HIGH"}, provenance_records, source=mod_name)

                for issue in data.get("detected_cms_issues", []):
                    c_name = issue.get("cms")
                    if c_name:
                        _add_technology(technologies, {"name": c_name, "category": "CMS", "confidence": "HIGH"}, provenance_records, source=mod_name)
                    c_path = issue.get("path")
                    if c_path:
                        full_c_ep = _normalize_endpoint(canonical_base, c_path)
                        _add_endpoint(endpoints, full_c_ep, provenance_records, source=mod_name, evidence="CMS sensitive path response")

        # -------------------------------------------------------------
        # G. Content & Directory Discovery
        # -------------------------------------------------------------
        if "Content" in mod_name or "Directory" in mod_name:
            content_status = status
            if status != "FAILED":
                discovered_paths = data.get("accessible_paths") or data.get("discovered_paths") or data.get("paths") or []
                for item in discovered_paths:
                    if isinstance(item, dict):
                        p_val = item.get("url") or item.get("path")
                        if p_val:
                            full_ep = _normalize_endpoint(canonical_base, p_val)
                            status_code = item.get("status_code", 200)
                            _add_endpoint(endpoints, full_ep, provenance_records, source=mod_name, evidence=f"HTTP {status_code} accessible resource")
                    elif isinstance(item, str) and item:
                        full_ep = _normalize_endpoint(canonical_base, item)
                        _add_endpoint(endpoints, full_ep, provenance_records, source=mod_name, evidence="Discovered path")

        # -------------------------------------------------------------
        # H. API & GraphQL Security
        # -------------------------------------------------------------
        if "API" in mod_name or "GraphQL" in mod_name:
            api_status = status
            if status != "FAILED":
                # GraphQL endpoints
                for gql in data.get("graphql_endpoints", []):
                    p = gql.get("path") if isinstance(gql, dict) else str(gql)
                    full_gql = _normalize_endpoint(canonical_base, p)
                    _add_endpoint(endpoints, full_gql, provenance_records, source=mod_name, evidence="GraphQL endpoint probe")
                    _add_api(apis, {"endpoint": full_gql, "type": "GraphQL", "status": gql.get("status_code", 200) if isinstance(gql, dict) else 200}, provenance_records, source=mod_name)

                # Exposed API documentation
                for doc_p in data.get("exposed_api_docs", []):
                    p = doc_p.get("path") if isinstance(doc_p, dict) else str(doc_p)
                    full_doc = _normalize_endpoint(canonical_base, p)
                    _add_endpoint(endpoints, full_doc, provenance_records, source=mod_name, evidence="Exposed API documentation UI")
                    _add_api(apis, {"endpoint": full_doc, "type": "API Documentation", "status": 200}, provenance_records, source=mod_name)

                # OpenAPI spec
                op_spec = data.get("openapi_spec_found")
                if op_spec:
                    full_spec = _normalize_endpoint(canonical_base, op_spec)
                    _add_endpoint(endpoints, full_spec, provenance_records, source=mod_name, evidence="Raw OpenAPI / Swagger specification")
                    _add_api(apis, {"endpoint": full_spec, "type": "OpenAPI Spec", "status": 200}, provenance_records, source=mod_name)

    # 3. Findings cross-correlation for additional verified evidence
    for f in findings_list:
        ev = str(f.get("evidence", ""))
        source_mod = f.get("source_module") or f.get("source_modules", ["Findings"])[0] if f.get("source_modules") else "Findings"
        # Check for IP mentions in evidence
        ip_matches = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", ev)
        for matched_ip in ip_matches:
            if is_valid_ipv4(matched_ip) and not matched_ip.startswith("127.") and not matched_ip.startswith("0."):
                _add_ip(ip_addresses, matched_ip, provenance_records, source=str(source_mod), evidence=f"Extracted from finding '{f.get('title', '')}'")

    # 4. Deduplicate all collections while strictly preserving order
    clean_domains = _deduplicate_strings(domains)
    clean_subdomains = _deduplicate_strings(subdomains)
    clean_ips = _deduplicate_strings(ip_addresses)
    clean_endpoints = _deduplicate_strings(endpoints)

    # Ensure apex domain in clean_domains is not duplicated in clean_subdomains
    if clean_domains:
        apex_set = {d.lower() for d in clean_domains}
        clean_subdomains = [s for s in clean_subdomains if s.lower() not in apex_set]

    # Deduplicate open_ports by port number
    deduped_ports: List[Dict[str, Any]] = []
    seen_port_nums: Set[int] = set()
    for p in open_ports:
        p_num = p.get("port")
        if p_num is not None and p_num not in seen_port_nums:
            seen_port_nums.add(p_num)
            deduped_ports.append(p)
    deduped_ports.sort(key=lambda x: x["port"])

    # Deduplicate services by port number
    deduped_services: List[Dict[str, Any]] = []
    seen_srv_ports: Set[int] = set()
    for s in services:
        s_num = s.get("port")
        if s_num is not None and s_num not in seen_srv_ports:
            seen_srv_ports.add(s_num)
            deduped_services.append(s)
    deduped_services.sort(key=lambda x: x["port"])

    # 5. Calculate total unique surface nodes
    total_nodes = (
        len(clean_domains)
        + len(clean_subdomains)
        + len(clean_ips)
        + len(deduped_ports)
        + len(technologies)
        + len(clean_endpoints)
    )

    # 6. Build structured model
    surface = AttackSurface(
        target=target,
        domains=clean_domains,
        subdomains=clean_subdomains,
        ip_addresses=clean_ips,
        open_ports=deduped_ports,
        services=deduped_services,
        technologies=technologies,
        apis=apis,
        endpoints=clean_endpoints,
        total_nodes=total_nodes,
    )
    result_dict = surface.to_dict()

    # Provide backward-compatible aliases for templates/APIs
    result_dict["ips"] = clean_ips
    result_dict["ports"] = deduped_ports
    result_dict["module_status"] = module_status_map
    result_dict["port_scan_status"] = port_scan_status
    result_dict["subdomain_status"] = subdomain_status
    result_dict["recon_status"] = recon_status
    result_dict["content_status"] = content_status
    result_dict["api_status"] = api_status
    result_dict["provenance"] = provenance_records

    return result_dict


def _add_domain(
    domain_list: List[str],
    domain: str,
    provenance: List[Dict[str, Any]],
    source: str,
    evidence: str,
) -> None:
    """Helper to append domain with provenance."""
    clean = domain.strip().lower().rstrip(".")
    if clean and not is_valid_ip(clean):
        if not any(d.lower() == clean for d in domain_list):
            domain_list.append(clean)
            provenance.append({
                "type": "DOMAIN",
                "label": clean,
                "hostname": clean,
                "source": source,
                "status": "CONFIRMED",
                "evidence": evidence,
            })


def _add_subdomain(
    subdomain_list: List[str],
    subdomain: str,
    apex: Optional[str],
    provenance: List[Dict[str, Any]],
    source: str,
    evidence: str,
) -> None:
    """Helper to append subdomain with provenance."""
    clean = subdomain.strip().lower().rstrip(".")
    if clean and not is_valid_ip(clean):
        if apex and clean == apex.lower():
            return
        if not any(s.lower() == clean for s in subdomain_list):
            subdomain_list.append(clean)
            provenance.append({
                "type": "SUBDOMAIN",
                "label": clean,
                "hostname": clean,
                "source": source,
                "status": "VERIFIED",
                "evidence": evidence,
            })


def _add_ip(
    ip_list: List[str],
    ip_str: str,
    provenance: List[Dict[str, Any]],
    source: str,
    evidence: str,
) -> None:
    """Helper to append IP address with provenance."""
    clean = ip_str.strip()
    if clean and is_valid_ip(clean):
        if clean not in ip_list:
            ip_list.append(clean)
            provenance.append({
                "type": "IP_ADDRESS",
                "label": clean,
                "ip": clean,
                "source": source,
                "status": "RESOLVED",
                "evidence": evidence,
            })


def _add_endpoint(
    endpoint_list: List[str],
    endpoint_url: str,
    provenance: List[Dict[str, Any]],
    source: str,
    evidence: str,
) -> None:
    """Helper to append endpoint URL with provenance."""
    clean = endpoint_url.strip()
    if clean and not any(ep.lower() == clean.lower() for ep in endpoint_list):
        endpoint_list.append(clean)
        provenance.append({
            "type": "ENDPOINT",
            "label": clean,
            "url": clean,
            "source": source,
            "status": "ACTIVE",
            "evidence": evidence,
        })


def _add_api(
    api_list: List[Dict[str, Any]],
    api_entry: Dict[str, Any],
    provenance: List[Dict[str, Any]],
    source: str,
) -> None:
    """Helper to append API entry with provenance."""
    ep = api_entry.get("endpoint", "")
    if ep and not any(a.get("endpoint", "").lower() == ep.lower() for a in api_list):
        api_list.append(api_entry)
        provenance.append({
            "type": "API",
            "label": f"{api_entry.get('type', 'API')} ({ep})",
            "endpoint": ep,
            "api_type": api_entry.get("type", "API"),
            "source": source,
            "status": "ACTIVE",
            "evidence": f"API interface reachable at {ep}",
        })


def _add_technology(
    tech_list: List[Dict[str, Any]],
    item: Any,
    provenance: Optional[List[Dict[str, Any]]] = None,
    source: str = "Reconnaissance",
) -> None:
    """Helper to append and deduplicate technology entries with provenance."""
    if not item:
        return
    if isinstance(item, str):
        t_dict = {"name": item.strip(), "category": "General", "confidence": "HIGH"}
    elif isinstance(item, dict):
        t_dict = {
            "name": str(item.get("name", "")).strip(),
            "category": str(item.get("category", "Component")).strip(),
            "version": item.get("version"),
            "confidence": item.get("confidence", "HIGH"),
        }
    else:
        return

    if not t_dict["name"]:
        return

    # Deduplicate by lowercase name
    if not any(t.get("name", "").lower() == t_dict["name"].lower() for t in tech_list):
        tech_list.append(t_dict)
        if provenance is not None:
            provenance.append({
                "type": "TECHNOLOGY",
                "label": f"{t_dict['name']} ({t_dict['category']})",
                "name": t_dict["name"],
                "category": t_dict["category"],
                "version": t_dict.get("version"),
                "source": source,
                "status": "IDENTIFIED",
                "evidence": f"Fingerprinted {t_dict['name']}" + (f" version {t_dict['version']}" if t_dict.get('version') else ""),
            })


def _normalize_endpoint(base_url: str, path_or_url: str) -> str:
    """Safely format endpoint as full canonical URL."""
    p = str(path_or_url).strip()
    if p.startswith("http://") or p.startswith("https://"):
        return p
    if not p.startswith("/"):
        p = f"/{p}"
    return urljoin(base_url.rstrip("/") + "/", p.lstrip("/"))


def _deduplicate_strings(items: List[str]) -> List[str]:
    """Deduplicate strings case-insensitively while preserving original order."""
    seen: Set[str] = set()
    result: List[str] = []
    for it in items:
        if not it:
            continue
        cleaned = str(it).strip()
        lowered = cleaned.lower()
        if lowered not in seen:
            seen.add(lowered)
            result.append(cleaned)
    return result
