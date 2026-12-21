"""Unit Tests for Client, Project, Retesting, and Security Audit Logging Governance."""

import pytest
from core.client_manager import client_manager


def test_client_and_project_hierarchy(test_db_manager):
    """Test full hierarchy: Organization -> Client -> Project."""
    cid = test_db_manager.create_client(
        name="Acme Corp Fintech",
        organization="Acme Corporation",
        contact_email="security@acme.com",
    )
    assert cid.startswith("CLIENT-")

    client = test_db_manager.get_client(cid)
    assert client is not None
    assert client["name"] == "Acme Corp Fintech"

    pid = test_db_manager.create_project(
        client_id=cid,
        name="Fintech Payment Portal Assessment",
        description="Annual authorized penetration test",
    )
    assert pid.startswith("PROJ-")

    projects = test_db_manager.list_projects(client_id=cid)
    assert len(projects) == 1
    assert projects[0]["name"] == "Fintech Payment Portal Assessment"


def test_retest_lifecycle_and_verification(test_db_manager):
    """Test recording retest verification of a remediated vulnerability."""
    fp = "test-finding-fingerprint-001"
    aid = "test-assessment-id-001"

    # Create dummy assessment to satisfy foreign key
    test_db_manager.create_assessment(
        target="https://example.com",
        normalized_url="https://example.com",
        assessment_id=aid,
    )

    retest_id = test_db_manager.create_retest(
        finding_fingerprint=fp,
        assessment_id=aid,
        status="VERIFIED",
        previous_evidence="Server header revealed Apache/2.4.49",
        new_evidence="Server header removed. Re-tested with 404 response.",
        notes="Remediation verified by security engineer.",
    )
    assert retest_id.startswith("RETEST-")

    history = test_db_manager.get_retests_for_finding(fp)
    assert len(history) == 1
    assert history[0]["status"] == "VERIFIED"


def test_security_audit_logging(test_db_manager):
    """Test writing and retrieving immutable security audit log entries."""
    log_id = test_db_manager.log_audit_event(
        event_type="AUTH_SCOPE_CHANGE",
        message="Expanded scope boundary to include api.corp.com",
        level="INFO",
        actor="CISO_ADMIN",
        details={"previous_scope": "corp.com", "new_scope": "*.corp.com"},
    )
    assert log_id > 0

    logs = test_db_manager.list_audit_logs(limit=10)
    assert len(logs) >= 1
    match = next((l for l in logs if l.get("module") == "AUTH_SCOPE_CHANGE"), None)
    assert match is not None
    assert match["actor"] == "CISO_ADMIN"
