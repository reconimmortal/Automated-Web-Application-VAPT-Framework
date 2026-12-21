"""Unit tests for Finding Confidence Engine."""

from __future__ import annotations

import pytest
from core.confidence import evaluate_confidence
from core.models import Confidence, FindingStatus, FindingType


def test_confidence_scanner_error_never_high():
    """Verify that timeout or scanner errors never produce HIGH confidence."""
    finding = {
        "title": "Connection Timeout on Target Port 443",
        "description": "The socket connection timed out.",
        "evidence": "Socket timeout after 10s",
        "status": FindingStatus.INCONCLUSIVE.value,
        "validated": False,
    }
    conf = evaluate_confidence(finding)
    assert conf == Confidence.LOW.value


def test_confidence_direct_evidence_high():
    """Verify that direct cryptographic, header, or payload verification produces HIGH confidence."""
    finding = {
        "title": "Missing Strict-Transport-Security Header",
        "description": "HSTS header is absent from server response.",
        "evidence": "Missing header: Strict-Transport-Security in HTTP/1.1 response",
        "status": FindingStatus.CONFIRMED.value,
        "validated": True,
    }
    conf = evaluate_confidence(finding)
    assert conf == Confidence.HIGH.value


def test_confidence_unverified_medium():
    """Verify unverified or potential findings produce MEDIUM confidence."""
    finding = {
        "title": "Potential Sensitive Endpoint",
        "description": "Endpoint returned ambiguous 403 response.",
        "evidence": "HTTP 403 Forbidden observed.",
        "status": FindingStatus.POTENTIAL.value,
        "validated": False,
    }
    conf = evaluate_confidence(finding)
    assert conf == Confidence.MEDIUM.value
