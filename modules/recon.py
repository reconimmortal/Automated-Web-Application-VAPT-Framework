"""Reconnaissance and OSINT Security Module for Web VAPT Framework.

Performs DNS enumeration, server banner fingerprinting, web technology detection,
and robots.txt / sitemap metadata analysis.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import dns.resolver
from bs4 import BeautifulSoup
from config import config
from modules.common import (
    Category,
    Confidence,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    get_logger,
    safe_request,
)
from modules.target_validator import is_valid_ipv4, normalize_target, parse_target_string

logger = get_logger("recon")

# Common technology signatures
TECH_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "WordPress": {
        "headers": ["x-pingback"],
        "body_patterns": [r"/wp-content/", r"/wp-includes/", r'name="generator"\s+content="WordPress'],
        "category": "CMS",
    },
    "Joomla": {
        "headers": [],
        "body_patterns": [r'name="generator"\s+content="Joomla', r"/media/jui/"],
        "category": "CMS",
    },
    "Drupal": {
        "headers": ["x-drupal-cache", "x-generator"],
        "body_patterns": [r'name="generator"\s+content="Drupal', r"Drupal.settings"],
        "category": "CMS",
    },
    "React": {
        "headers": [],
        "body_patterns": [r"_reactRootContainer", r"data-reactroot", r"react\.production\.min\.js", r"/static/js/main\.[a-z0-9]+\.js"],
        "category": "Frontend Framework",
    },
    "Vue.js": {
        "headers": [],
        "body_patterns": [r"data-v-[a-z0-9]+", r"vue\.runtime", r"vue\.min\.js", r"/app\.[a-z0-9]+\.js"],
        "category": "Frontend Framework",
    },
    "Angular": {
        "headers": [],
        "body_patterns": [r"ng-version=", r"ng-app=", r"angular\.min\.js"],
        "category": "Frontend Framework",
    },
    "jQuery": {
        "headers": [],
        "body_patterns": [r"jquery[.-]([0-9.]+)?(\.min)?\.js", r"jQuery\s+v([0-9.]+)"],
        "category": "JavaScript Library",
    },
    "Bootstrap": {
        "headers": [],
        "body_patterns": [r"bootstrap[.-]([0-9.]+)?(\.min)?\.(css|js)"],
        "category": "UI Framework",
    },
    "Cloudflare": {
        "headers": ["cf-ray", "cf-cache-status", "server"],
        "body_patterns": [r"cloudflare\.com"],
        "category": "CDN / WAF",
    },
    "AWS CloudFront": {
        "headers": ["x-amz-cf-id", "x-amz-cf-pop", "via"],
        "body_patterns": [],
        "category": "CDN",
    },
    "Nginx": {
        "headers": ["server"],
        "body_patterns": [],
        "category": "Web Server",
    },
    "Apache": {
        "headers": ["server"],
        "body_patterns": [],
        "category": "Web Server",
    },
    "Microsoft IIS": {
        "headers": ["server", "x-powered-by", "x-aspnet-version"],
        "body_patterns": [],
        "category": "Web Server",
    },
    "Express / Node.js": {
        "headers": ["x-powered-by"],
        "body_patterns": [],
        "category": "Backend Framework",
    },
    "Django": {
        "headers": [],
        "cookies": ["csrftoken"],
        "body_patterns": [r"csrfmiddlewaretoken"],
        "category": "Backend Framework",
    },
    "Flask": {
        "headers": ["server"],
        "cookies": ["session"],
        "body_patterns": [],
        "category": "Backend Framework",
    },
    "PHP": {
        "headers": ["x-powered-by"],
        "cookies": ["phpsessid"],
        "body_patterns": [],
        "category": "Programming Language",
    },
    "ASP.NET": {
        "headers": ["x-powered-by", "x-aspnet-version"],
        "cookies": ["asp.net_sessionid"],
        "body_patterns": [],
        "category": "Backend Framework",
    },
}


def query_dns_records(hostname: str, timeout: float = 3.0) -> Dict[str, List[str]]:
    """Query common DNS records for a given hostname."""
    records: Dict[str, List[str]] = {}
    if is_valid_ipv4(hostname) or hostname.lower() == "localhost":
        return records

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    for rtype in record_types:
        try:
            answers = resolver.resolve(hostname, rtype)
            records[rtype] = [str(r.to_text()).strip('"') for r in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except Exception as e:
            logger.debug(f"DNS lookup error for {rtype} on {hostname}: {e}")
            continue

    return records


def fingerprint_technologies(
    headers: Dict[str, str],
    body: str,
    cookies: Dict[str, str],
) -> List[Dict[str, str]]:
    """Identify technologies from HTTP response headers, cookies, and HTML content."""
    detected: List[Dict[str, str]] = []
    headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
    cookies_lower = {k.lower(): v.lower() for k, v in cookies.items()}

    for tech_name, rules in TECH_SIGNATURES.items():
        found = False
        evidence = ""

        # Check headers
        for h in rules.get("headers", []):
            if h in headers_lower:
                val = headers_lower[h]
                if tech_name.lower() in val or (h != "server" and h != "via"):
                    found = True
                    evidence = f"Header '{h}: {headers.get(h, val)}'"
                    break
                elif h == "server" and tech_name.lower() in val:
                    found = True
                    evidence = f"Server Header: {headers.get('Server', val)}"
                    break

        # Check cookies
        if not found and "cookies" in rules:
            for c in rules["cookies"]:
                if c in cookies_lower:
                    found = True
                    evidence = f"Cookie '{c}' identified"
                    break

        # Check body patterns
        if not found and "body_patterns" in rules and body:
            for pat in rules["body_patterns"]:
                match = re.search(pat, body, re.IGNORECASE)
                if match:
                    found = True
                    matched_text = match.group(0)
                    evidence = f"HTML Match: {matched_text[:80]}"
                    break

        if found:
            detected.append({
                "name": tech_name,
                "category": rules.get("category", "General"),
                "evidence": evidence,
            })

    return detected


def analyze_robots_and_sitemap(
    base_url: str,
    session: Optional[Any] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Inspect robots.txt and sitemap.xml for information disclosure and sensitive endpoints."""
    meta: Dict[str, Any] = {"robots_found": False, "sitemap_found": False, "disallowed_paths": []}
    findings: List[Dict[str, Any]] = []

    # Check robots.txt
    robots_url = urljoin(base_url, "/robots.txt")
    resp = safe_request("GET", robots_url, session=session, timeout=config.DEFAULT_TIMEOUT)

    if resp and resp.status_code == 200 and "text" in resp.headers.get("Content-Type", ""):
        meta["robots_found"] = True
        disallowed = []
        for line in resp.text.splitlines():
            clean = line.strip()
            if clean.lower().startswith("disallow:"):
                path = clean.split(":", 1)[1].strip()
                if path and path != "/":
                    disallowed.append(path)

        meta["disallowed_paths"] = disallowed[:30]

        # Check if sensitive paths are exposed in robots.txt
        sensitive_keywords = ["admin", "backup", "db", "config", "private", "secret", "api/v", "internal", "root"]
        exposed_sensitive = [p for p in disallowed if any(kw in p.lower() for kw in sensitive_keywords)]

        if exposed_sensitive:
            findings.append(
                create_finding(
                    title="Sensitive Directory Paths Disclosed in robots.txt",
                    severity=Severity.LOW.value,
                    category=Category.INFORMATION_DISCLOSURE.value,
                    description=(
                        "The application's robots.txt file contains Disallow rules that explicitly reference "
                        "sensitive administrative, internal, or backup directories, assisting attackers in reconnaissance."
                    ),
                    evidence=f"Exposed paths in robots.txt: {', '.join(exposed_sensitive[:10])}",
                    recommendation="Remove references to sensitive administrative directories from robots.txt. Use proper authentication and authorization controls instead of security through obscurity.",
                    owasp="A05:2021-Security Misconfiguration",
                    cwe="CWE-200",
                    cvss=3.1,
                    confidence=Confidence.HIGH.value,
                    impact="Reveals internal URL structure and sensitive endpoints to unauthorized observers.",
                    remediation_effort="LOW",
                )
            )

    # Check sitemap.xml
    sitemap_url = urljoin(base_url, "/sitemap.xml")
    sitemap_resp = safe_request("GET", sitemap_url, session=session, timeout=config.DEFAULT_TIMEOUT)
    if sitemap_resp and sitemap_resp.status_code == 200 and ("xml" in sitemap_resp.headers.get("Content-Type", "") or "<?xml" in sitemap_resp.text[:50]):
        meta["sitemap_found"] = True

    return meta, findings


def run_reconnaissance(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute comprehensive reconnaissance assessment against target."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    try:
        scheme, hostname, port, path = parse_target_string(target)
        canonical_base = f"{scheme}://{hostname}" if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{scheme}://{hostname}:{port}"
    except Exception as e:
        return create_module_result(
            module_name="Reconnaissance & OSINT",
            target=target,
            success=False,
            errors=[f"Target parsing failed: {e}"],
            execution_time_seconds=time.time() - start_time,
        )

    normalized_url = normalize_target(target)

    # 1. DNS Records
    try:
        dns_data = query_dns_records(hostname, timeout=float(timeout or config.DEFAULT_TIMEOUT))
        data["dns_records"] = dns_data
    except Exception as e:
        logger.warning(f"DNS lookup failed for {hostname}: {e}")
        errors.append(f"DNS lookup error: {e}")

    # 2. HTTP Banner & Tech Detection (probe target URL preserving application path)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)
    try:
        probe_target = normalized_url if path and path != "/" else canonical_base
        resp = safe_request(
            "GET",
            probe_target,
            session=session,
            timeout=timeout or (config.CONNECT_TIMEOUT, config.READ_TIMEOUT),
            allow_redirects=True,
        )
        if resp is not None:
            data["http_status"] = resp.status_code
            data["server_header"] = resp.headers.get("Server", "Undisclosed")
            data["x_powered_by"] = resp.headers.get("X-Powered-By", "")

            # Check server banner disclosure
            server_hdr = resp.headers.get("Server", "")
            if server_hdr and re.search(r"\/[0-9.]+", server_hdr):
                findings.append(
                    create_finding(
                        title="Web Server Version Information Disclosure",
                        severity=Severity.LOW.value,
                        category=Category.INFORMATION_DISCLOSURE.value,
                        description="The Web Server header exposes exact product name and version numbers.",
                        evidence=f"Server: {server_hdr}",
                        recommendation="Configure the web server (e.g. ServerTokens Prod in Apache, server_tokens off in Nginx) to conceal granular version banners.",
                        owasp="A05:2021-Security Misconfiguration",
                        cwe="CWE-200",
                        cvss=2.6,
                        confidence=Confidence.HIGH.value,
                        impact="Facilitates attacker reconnaissance by exposing specific software versions that may have known CVEs.",
                        remediation_effort="LOW",
                    )
                )

            # Check X-Powered-By
            powered_by = resp.headers.get("X-Powered-By", "")
            if powered_by:
                findings.append(
                    create_finding(
                        title="Backend Technology Disclosed via X-Powered-By Header",
                        severity=Severity.LOW.value,
                        category=Category.INFORMATION_DISCLOSURE.value,
                        description="The application broadcasts its backend programming language or framework via the X-Powered-By HTTP response header.",
                        evidence=f"X-Powered-By: {powered_by}",
                        recommendation="Disable the X-Powered-By header in web application/framework configuration.",
                        owasp="A05:2021-Security Misconfiguration",
                        cwe="CWE-200",
                        cvss=2.6,
                        confidence=Confidence.HIGH.value,
                        impact="Helps attackers tailor technology-specific exploit payloads.",
                        remediation_effort="LOW",
                    )
                )

            # Tech fingerprinting
            techs = fingerprint_technologies(
                headers=dict(resp.headers),
                body=resp.text,
                cookies=resp.cookies.get_dict(),
            )
            data["technologies"] = techs

        else:
            diag_err = getattr(session, "last_error", None) or f"Unable to establish HTTP connection to {probe_target}"
            errors.append(diag_err)
    except Exception as e:
        logger.error(f"Recon HTTP probe failed: {e}")
        errors.append(f"HTTP probe exception: {e}")

    # 3. Robots.txt and Sitemap.xml
    try:
        robots_meta, robot_findings = analyze_robots_and_sitemap(canonical_base, session=session)
        data["robots_sitemap"] = robots_meta
        findings.extend(robot_findings)
    except Exception as e:
        logger.warning(f"Robots/Sitemap analysis failed: {e}")
        errors.append(f"Robots analysis error: {e}")

    duration = time.time() - start_time
    return create_module_result(
        module_name="Reconnaissance & OSINT",
        target=target,
        success=len(data) > 0,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
