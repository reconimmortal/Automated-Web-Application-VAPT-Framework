"""Scope boundary classification and domain hierarchy management for Web VAPT Framework."""

from __future__ import annotations
from dataclasses import dataclass, field
import ipaddress
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse
from core.models import FindingScope

# Well-known multi-part second-level domains (ccTLD extensions)
MULTI_PART_CCTLDS: Set[str] = {
    "co.uk", "gov.uk", "org.uk", "ac.uk", "net.uk", "me.uk", "plc.uk", "ltd.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.in", "gov.in", "ac.in", "edu.in", "org.in", "net.in", "res.in", "gen.in",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz", "school.nz",
    "co.za", "gov.za", "ac.za", "org.za", "net.za",
    "com.br", "org.br", "gov.br", "edu.br",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "com.mx", "org.mx", "edu.mx", "gob.mx", "net.mx",
    "co.kr", "ne.kr", "or.kr", "re.kr", "pe.kr", "go.kr",
    "com.tr", "edu.tr", "gov.tr", "org.tr", "net.tr",
    "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
    "com.my", "org.my", "gov.my", "edu.my", "net.my",
}

# Public Cloud / SaaS platform wildcard domains
KNOWN_PLATFORM_DOMAINS: Set[str] = {
    "appspot.com",
    "github.io",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudrun.app",
    "run.app",
    "vercel.app",
    "netlify.app",
    "elasticbeanstalk.com",
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "workers.dev",
    "onrender.com",
    "gitlab.io",
    "s3.amazonaws.com",
    "amazonaws.com",
    "cloudfront.net",
}


@dataclass
class ScopePolicy:
    """Rigorous scope containment policy for authorized assessment operations."""

    target_host: str
    target_scope_type: str = FindingScope.TARGET_DOMAIN.value
    allowed_domains: List[str] = field(default_factory=list)
    allowed_subdomains: List[str] = field(default_factory=list)
    allowed_ports: List[int] = field(default_factory=lambda: [80, 443, 8080, 8443])
    excluded_paths: List[str] = field(default_factory=lambda: ["/logout", "/signout", "/delete", "/destroy"])
    excluded_hosts: List[str] = field(default_factory=list)
    max_crawl_depth: int = 3
    max_urls: int = 50
    request_rate_limit: float = 10.0  # requests per second
    request_timeout: int = 10
    time_window_start: Optional[str] = None
    time_window_end: Optional[str] = None

    def __post_init__(self):
        norm = self.target_host.lower().strip(".")
        if norm and norm not in self.allowed_domains:
            self.allowed_domains.append(norm)


def is_platform_domain(domain: str) -> bool:
    """Check if the domain belongs to a multi-tenant cloud/PaaS/SaaS platform provider."""
    d = domain.lower().strip(".")
    return any(d == plat or d.endswith(f".{plat}") for plat in KNOWN_PLATFORM_DOMAINS)


def extract_apex_domain(hostname: str) -> str:
    """Extract the apex / organizational domain from a hostname, handling multi-part ccTLDs correctly.

    Example:
        app.sub.example.com -> example.com
        app.sub.example.co.uk -> example.co.uk
        127.0.0.1 -> 127.0.0.1
    """
    cleaned = hostname.lower().strip(".")
    # If IP, return as is
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    parts = cleaned.split(".")
    if len(parts) <= 2:
        return cleaned

    two_part = f"{parts[-2]}.{parts[-1]}"
    if two_part in MULTI_PART_CCTLDS and len(parts) >= 3:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


def classify_domain_scope(domain: str, target_domain: Optional[str] = None) -> str:
    """Classify the scope relationship of a domain relative to the target application.

    Returns:
        One of FindingScope enum values (TARGET_DOMAIN, PARENT_DOMAIN, SUBDOMAIN, PLATFORM_DOMAIN, EXTERNAL_INFRASTRUCTURE)
    """
    d = domain.lower().strip(".")
    tgt = (target_domain or domain).lower().strip(".")

    if is_platform_domain(d):
        return FindingScope.PLATFORM_DOMAIN.value
    if d == tgt:
        return FindingScope.TARGET_DOMAIN.value
    if tgt.endswith(f".{d}"):
        return FindingScope.PARENT_DOMAIN.value
    if d.endswith(f".{tgt}"):
        return FindingScope.SUBDOMAIN.value
    return FindingScope.EXTERNAL_INFRASTRUCTURE.value


def is_in_target_scope(host_or_url: str, canonical_target_host: str) -> bool:
    """Determine whether a given hostname or URL falls strictly within the authorized target scope."""
    host = host_or_url.lower().strip(".")
    if "://" in host:
        host = (urlparse(host).hostname or host).lower().strip(".")

    tgt = canonical_target_host.lower().strip(".")
    if host == tgt:
        return True
    if host.endswith(f".{tgt}"):
        return True
    return False


def validate_scope_boundary(
    url_or_host: str,
    policy: Optional[ScopePolicy] = None,
    target_host: Optional[str] = None,
) -> bool:
    """Evaluate whether an HTTP request or URL is within the authorized scope policy."""
    if not url_or_host:
        return False

    raw = url_or_host.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().strip(".")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
    else:
        host = raw.lower().strip(".")
        port = 80
        path = "/"

    # Check against simple target_host if no policy provided
    if policy is None:
        if not target_host:
            return True
        return is_in_target_scope(host, target_host)

    # 1. Check excluded hosts
    if any(host == eh.lower().strip(".") for eh in policy.excluded_hosts):
        return False

    # 2. Check excluded paths
    if any(path.startswith(ep) for ep in policy.excluded_paths):
        return False

    # 3. Check allowed ports if specified
    if policy.allowed_ports and port not in policy.allowed_ports:
        return False

    # 4. Check domain & subdomain matching
    tgt = policy.target_host.lower().strip(".")
    if host == tgt:
        return True
    if any(host == ad.lower().strip(".") for ad in policy.allowed_domains):
        return True
    if policy.target_scope_type in (FindingScope.TARGET_DOMAIN.value, FindingScope.PARENT_DOMAIN.value):
        if host.endswith(f".{tgt}"):
            return True
    elif policy.target_scope_type == FindingScope.SUBDOMAIN.value:
        return host == tgt
    elif policy.target_scope_type == FindingScope.URL.value:
        return host == tgt

    return False
