"""Unit & Integration Tests for Target Scope Boundary Validation and Scope Policy."""

import pytest
from core.models import FindingScope
from core.scope import (
    ScopePolicy,
    classify_domain_scope,
    extract_apex_domain,
    is_in_target_scope,
    is_platform_domain,
    validate_scope_boundary,
)


def test_classify_domain_scope_target_vs_subdomain():
    """Verify classification of exact target domain vs subdomain."""
    target = "example.com"
    assert classify_domain_scope("example.com", target) == FindingScope.TARGET_DOMAIN.value
    assert classify_domain_scope("api.example.com", target) == FindingScope.SUBDOMAIN.value


def test_classify_domain_scope_external_and_platform():
    """Verify classification of platform domains and external infrastructure."""
    target = "my-org.github.io"
    assert is_platform_domain("github.io") is True
    assert classify_domain_scope("appspot.com", target) == FindingScope.PLATFORM_DOMAIN.value
    assert classify_domain_scope("fonts.googleapis.com", target) == FindingScope.EXTERNAL_INFRASTRUCTURE.value


def test_extract_apex_domain_cc_tlds():
    """Verify apex domain extraction for multi-part ccTLDs."""
    assert extract_apex_domain("api.sub.example.co.uk") == "example.co.uk"
    assert extract_apex_domain("app.example.com") == "example.com"
    assert extract_apex_domain("127.0.0.1") == "127.0.0.1"


def test_scope_policy_boundary_validation():
    """Verify that ScopePolicy correctly restricts or allows targets based on policy."""
    policy = ScopePolicy(
        target_host="example.com",
        excluded_hosts=["admin.example.com"],
        allowed_ports=[80, 443, 8080],
        excluded_paths=["/logout", "/delete"],
    )

    # In-scope subdomain
    assert validate_scope_boundary("https://api.example.com", policy) is True

    # Excluded subdomain
    assert validate_scope_boundary("https://admin.example.com", policy) is False

    # Excluded path
    assert validate_scope_boundary("https://example.com/logout", policy) is False

    # Out-of-scope domain
    assert validate_scope_boundary("https://malicious.com", policy) is False

