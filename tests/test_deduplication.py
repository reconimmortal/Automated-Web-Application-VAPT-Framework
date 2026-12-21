"""Unit tests for Finding Deduplication and Normalization."""

from __future__ import annotations

import pytest
from core.deduplication import deduplicate_findings, generate_finding_fingerprint
from core.models import Severity
from modules.common import create_finding


def test_fingerprint_deterministic():
    """Verify finding fingerprint is deterministic regardless of casing/spacing."""
    f1 = {"title": "Missing Content-Security-Policy", "target": "https://example.com", "affected_component": "HTTP Response Headers"}
    f2 = {"title": "Missing Content-Security-Policy Header", "target": "https://example.com/", "affected_component": "HTTP Response Headers"}

    fp1 = generate_finding_fingerprint(f1)
    fp2 = generate_finding_fingerprint(f2)
    assert len(fp1) == 16
    assert fp1 == fp2


def test_deduplicate_findings_merges_sources():
    """Verify duplicate findings from multiple modules merge and combine source references."""
    f1 = create_finding(
        title="Missing Content-Security-Policy",
        severity=Severity.HIGH.value,
        category="Security Headers",
        description="CSP is missing.",
        evidence="No CSP header.",
        recommendation="Add CSP.",
        source_modules=["Security Headers Audit"],
        target="https://example.com",
    )
    f2 = create_finding(
        title="CSP Not Configured",
        severity=Severity.HIGH.value,
        category="Security Headers",
        description="Content security policy missing.",
        evidence="Header absent.",
        recommendation="Add CSP.",
        source_modules=["RFC 9116 Audit"],
        target="https://example.com",
    )

    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1
    assert "Security Headers Audit" in deduped[0]["source_modules"]
    assert "RFC 9116 Audit" in deduped[0]["source_modules"]
