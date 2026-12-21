"""Canonical target validation and normalization engine for Web VAPT Framework."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse, urlunparse

from core.exceptions import TargetValidationError
from core.models import FindingScope, TargetInfo
from core.scope import extract_apex_domain

# RFC 1123 compliant hostname regex pattern
HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)

ALLOWED_SCHEMES = {"http", "https"}


def is_valid_ipv4(address: str) -> bool:
    """Check if the provided string is a valid IPv4 address."""
    try:
        ip = ipaddress.IPv4Address(address.strip())
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def is_valid_ipv6(address: str) -> bool:
    """Check if the provided string is a valid IPv6 address."""
    try:
        # Strip brackets if URL formatted: [::1]
        raw = address.strip().strip("[]")
        ip = ipaddress.IPv6Address(raw)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def is_valid_ip(address: str) -> bool:
    """Check if the string is either an IPv4 or IPv6 address."""
    return is_valid_ipv4(address) or is_valid_ipv6(address)


def is_private_or_loopback_ip(address: str) -> bool:
    """Check if the IP is a private RFC1918, loopback, or link-local address."""
    try:
        raw = address.strip().strip("[]")
        ip = ipaddress.ip_address(raw)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def is_valid_hostname(hostname: str) -> bool:
    """Check if the provided string conforms to valid RFC 1123 hostname syntax."""
    if not hostname or len(hostname) > 253:
        return False

    # Handle localhost explicitly
    if hostname.lower() == "localhost":
        return True

    # Strip trailing dot if present
    stripped = hostname.rstrip(".")
    if not stripped:
        return False

    # Check if this is an IPv4 or IPv6 representation
    if is_valid_ip(stripped):
        return True

    # Disallow pseudo-IP strings that fail IP validation (e.g. 999.999.999.999)
    parts = stripped.split(".")
    if all(part.isdigit() for part in parts):
        return is_valid_ipv4(stripped)

    # Check hostname pattern
    if not HOSTNAME_REGEX.match(stripped):
        return False

    # Top-level domain check (at least 2 alphabetic characters or punycode if multiple parts)
    if len(parts) > 1:
        tld = parts[-1]
        if not tld.isalpha() and not tld.startswith("xn--"):
            return False

    return True


def parse_target_string(target: str) -> Tuple[str, str, int, str]:
    """Parse raw target input into canonical (scheme, hostname, port, path).

    Args:
        target: User supplied target (e.g. 'example.com', 'https://example.com:8443/app')

    Returns:
        Tuple of (scheme, hostname, port, path)

    Raises:
        TargetValidationError: If input format is invalid
    """
    if not target or not isinstance(target, str):
        raise TargetValidationError("Target must be a non-empty string.")

    cleaned = target.strip()
    if not cleaned:
        raise TargetValidationError("Target cannot be empty or whitespace.")

    try:
        if "://" in cleaned:
            parsed = urlparse(cleaned)
            scheme = parsed.scheme.lower()
            if scheme not in ALLOWED_SCHEMES:
                raise TargetValidationError(
                    f"Unsupported scheme '{scheme}'. Only HTTP and HTTPS are permitted for web VAPT."
                )
            hostname = parsed.hostname
            port = parsed.port
            path = parsed.path or "/"
        else:
            # Default to https
            scheme = "https"
            parsed = urlparse(f"https://{cleaned}")
            hostname = parsed.hostname
            port = parsed.port
            path = parsed.path or "/"
    except ValueError as e:
        raise TargetValidationError(f"Invalid target syntax or port specification: {e}")

    if not hostname:
        raise TargetValidationError("Unable to extract a valid hostname from the supplied target.")

    # Validate port range
    if port is not None:
        if not (1 <= port <= 65535):
            raise TargetValidationError(f"Invalid port number '{port}'. Must be between 1 and 65535.")
    else:
        port = 443 if scheme == "https" else 80

    return scheme, hostname.lower(), port, path


def normalize_target(target: str) -> str:
    """Normalize a target string into a canonical URL representation.

    Example:
        'example.com' -> 'https://example.com/'
        'http://example.com:8080/api' -> 'http://example.com:8080/api'
    """
    scheme, hostname, port, path = parse_target_string(target)

    # Format netloc with port if non-standard
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        netloc = hostname
    else:
        netloc = f"{hostname}:{port}"

    clean_path = path if path else "/"
    return urlunparse((scheme, netloc, clean_path, "", "", ""))


def build_target_url(base_url: str, subpath: str) -> str:
    """Safely append or join a subpath to a base URL without dropping application path prefixes.

    Example:
        build_target_url('http://localhost:8080/WebGoat/', '/robots.txt')
        -> 'http://localhost:8080/WebGoat/robots.txt'
        build_target_url('http://localhost:8080/WebGoat', 'api/v1')
        -> 'http://localhost:8080/WebGoat/api/v1'
    """
    if not subpath:
        return base_url
    base = base_url.rstrip("/")
    clean_sub = subpath.lstrip("/")
    return f"{base}/{clean_sub}"


def resolve_host(hostname: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """Attempt DNS resolution for the given hostname safely.

    Returns:
        Tuple of (is_resolvable: bool, ip_address: Optional[str], error_message: Optional[str])
    """
    if is_valid_ipv4(hostname):
        return True, hostname, None

    if is_valid_ipv6(hostname):
        return True, hostname.strip("[]"), None

    try:
        ip = socket.gethostbyname(hostname)
        return True, ip, None
    except socket.gaierror as e:
        return False, None, str(e)
    except Exception as e:
        return False, None, str(e)


def validate_target(target: str, check_dns: bool = False) -> Dict[str, Any]:
    """Perform complete validation and normalization of a target, returning structured dictionary."""
    try:
        scheme, hostname, port, path = parse_target_string(target)
    except TargetValidationError as e:
        return {
            "is_valid": False,
            "original": target,
            "raw_target": target,
            "normalized_url": None,
            "scheme": None,
            "hostname": None,
            "port": None,
            "path": None,
            "ip_address": None,
            "is_ip": False,
            "is_resolvable": False,
            "reason": str(e),
        }
    except Exception as e:
        return {
            "is_valid": False,
            "original": target,
            "raw_target": target,
            "normalized_url": None,
            "scheme": None,
            "hostname": None,
            "port": None,
            "path": None,
            "ip_address": None,
            "is_ip": False,
            "is_resolvable": False,
            "reason": f"Malformed target: {e}",
        }

    is_ip = is_valid_ip(hostname)
    is_ipv6_addr = is_valid_ipv6(hostname)

    if not is_ip and not is_valid_hostname(hostname):
        return {
            "is_valid": False,
            "original": target,
            "raw_target": target,
            "normalized_url": None,
            "scheme": None,
            "hostname": hostname,
            "port": port,
            "path": path,
            "ip_address": None,
            "is_ip": False,
            "is_resolvable": False,
            "reason": f"Invalid hostname or IP address format: '{hostname}'",
        }

    normalized = normalize_target(target)
    apex = extract_apex_domain(hostname)

    ip_addr = hostname if is_ip else None
    is_resolvable = is_ip

    if check_dns and not is_ip:
        resolvable, resolved_ip, err = resolve_host(hostname)
        is_resolvable = resolvable
        ip_addr = resolved_ip
        if not is_resolvable:
            return {
                "is_valid": False,
                "original": target,
                "raw_target": target,
                "normalized_url": normalized,
                "scheme": scheme,
                "hostname": hostname,
                "port": port,
                "path": path,
                "ip_address": None,
                "is_ip": False,
                "is_resolvable": False,
                "reason": f"Hostname could not be resolved via DNS: {err}",
            }

    return {
        "is_valid": True,
        "original": target,
        "raw_target": target,
        "normalized_url": normalized,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "ip_address": ip_addr,
        "is_ip": is_ip,
        "is_ipv6": is_ipv6_addr,
        "is_resolvable": is_resolvable,
        "apex_domain": apex,
        "scope": FindingScope.TARGET_DOMAIN.value,
        "reason": None,
    }


def validate_target_info(target: str, check_dns: bool = False) -> TargetInfo:
    """Validate target and return typed TargetInfo dataclass."""
    data = validate_target(target, check_dns=check_dns)
    if not data["is_valid"]:
        return TargetInfo(
            raw_target=target,
            normalized_url="",
            scheme="",
            hostname="",
            port=80,
            is_valid=False,
            reason=data.get("reason"),
        )
    return TargetInfo(
        raw_target=data["raw_target"],
        normalized_url=data["normalized_url"],
        scheme=data["scheme"],
        hostname=data["hostname"],
        port=data["port"],
        path=data["path"],
        ip_address=data["ip_address"],
        is_ip=data["is_ip"],
        is_ipv6=data.get("is_ipv6", False),
        is_resolvable=data["is_resolvable"],
        apex_domain=data.get("apex_domain"),
        scope=data["scope"],
        is_valid=True,
    )


def is_valid_target(target: str, check_dns: bool = False) -> bool:
    """Convenience predicate returning True if target syntax and optional DNS check passes."""
    try:
        res = validate_target(target, check_dns=check_dns)
        return bool(res.get("is_valid"))
    except Exception:
        return False
