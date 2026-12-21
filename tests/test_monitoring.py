"""Unit tests for Continuous Security Monitoring and Scan Comparison."""

from __future__ import annotations

import pytest
from modules.common import create_finding
from modules.database_manager import DatabaseManager
from modules.security_monitor import compare_assessments


def test_monitoring_schedule_crud(test_db_manager: DatabaseManager):
    """Verify monitoring schedule creation and listing."""
    sched_id = test_db_manager.create_monitoring_schedule("https://example.com", interval_minutes=720)
    assert sched_id is not None

    schedules = test_db_manager.list_monitoring_schedules()
    assert len(schedules) == 1
    assert schedules[0]["target"] == "https://example.com"
    assert schedules[0]["interval_minutes"] == 720


def test_compare_assessments(test_db_manager: DatabaseManager, mocker):
    """Verify scan-to-scan change detection (new, resolved, unchanged, score delta)."""
    mocker.patch("modules.security_monitor.db_manager", test_db_manager)

    # Scan 1
    scan1 = test_db_manager.create_assessment("https://example.com", "https://example.com/")
    test_db_manager.update_assessment(scan1, status="COMPLETED", security_score=50.0, risk_score=50.0)

    f1 = create_finding(title="Issue A", severity="HIGH", category="Security Headers", description="A", evidence="Ev", recommendation="Rec")
    f2 = create_finding(title="Issue B", severity="MEDIUM", category="SSL/TLS", description="B", evidence="Ev", recommendation="Rec")
    test_db_manager.save_findings_batch(scan1, [f1, f2])

    # Scan 2: Issue A resolved, Issue B unchanged, Issue C introduced
    scan2 = test_db_manager.create_assessment("https://example.com", "https://example.com/")
    test_db_manager.update_assessment(scan2, status="COMPLETED", security_score=75.0, risk_score=25.0)

    f3 = create_finding(title="Issue C", severity="LOW", category="Info", description="C", evidence="Ev", recommendation="Rec")
    test_db_manager.save_findings_batch(scan2, [f2, f3])

    comparison = compare_assessments(scan1, scan2)
    assert comparison["target"] == "https://example.com"
    assert comparison["previous_score"] == 50.0
    assert comparison["current_score"] == 75.0
    assert comparison["score_delta"] == 25.0
    assert comparison["posture_improved"] is True

    assert len(comparison["resolved_findings"]) == 1
    assert comparison["resolved_findings"][0]["title"] == "Issue A"

    assert len(comparison["new_findings"]) == 1
    assert comparison["new_findings"][0]["title"] == "Issue C"

    assert len(comparison["unchanged_findings"]) == 1
    assert comparison["unchanged_findings"][0]["title"] == "Issue B"
