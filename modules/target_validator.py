"""Target validation and normalization module for Web VAPT Framework.

Validates hostnames, IP addresses, and URLs. Normalizes user input into
canonical target representations and checks DNS resolvability safely.
"""

from __future__ import annotations

from core.exceptions import TargetValidationError
from core.models import FindingScope, TargetInfo
from core.scope import extract_apex_domain, is_platform_domain
from core.validators import (
    ALLOWED_SCHEMES,
    HOSTNAME_REGEX,
    build_target_url,
    is_valid_hostname,
    is_valid_ip,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_target,
    normalize_target,
    parse_target_string,
    resolve_host,
    validate_target,
    validate_target_info,
)

__all__ = [
    "HOSTNAME_REGEX",
    "ALLOWED_SCHEMES",
    "is_valid_ipv4",
    "is_valid_ipv6",
    "is_valid_ip",
    "is_valid_hostname",
    "parse_target_string",
    "normalize_target",
    "build_target_url",
    "resolve_host",
    "is_valid_target",
    "validate_target",
    "validate_target_info",
    "extract_apex_domain",
    "is_platform_domain",
]
