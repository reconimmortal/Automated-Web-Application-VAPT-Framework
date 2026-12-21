"""Unit & Integration Tests for Target Authorization and Scope Governance Gate."""

import pytest
from core.authorization import verify_target_authorization
from core.models import AuthorizationStatus
from modules.database_manager import db_manager


def test_lab_demo_mode_authorization():
    """Verify that localhost, 127.0.0.1, and approved test domains pass in lab mode."""
    is_auth, reason, rec = verify_target_authorization("http://localhost:5000", allow_lab_mode=True)
    assert is_auth is True
    assert "LAB/DEMO" in reason

    is_auth, reason, rec = verify_target_authorization("https://127.0.0.1:8443", allow_lab_mode=True)
    assert is_auth is True

    is_auth, reason, rec = verify_target_authorization("https://demo.owasp-juice.shop", allow_lab_mode=True)
    assert is_auth is True


def test_unauthorized_target_rejected_when_no_auth():
    """Verify that an unauthorized domain is rejected when not in lab mode or pre-approved list."""
    is_auth, reason, rec = verify_target_authorization("https://unauthorized-bank-target.com", allow_lab_mode=False)
    assert is_auth is False
    assert "lacks an active authorization" in reason


def test_database_backed_authorization(test_db_manager):
    """Verify that registering an authorization in DB allows scanning the target."""
    target_host = "test-corp-internal.local"
    auth_id = test_db_manager.create_authorization(
        target=target_host,
        authorized_by="Chief Information Security Officer",
        scope="TARGET_DOMAIN",
        notes="Q3 Authorized Penetration Testing Scope",
    )
    assert auth_id.startswith("AUTH-")

    is_auth, reason, rec = verify_target_authorization(f"https://{target_host}", allow_lab_mode=False, db_manager=test_db_manager)
    assert is_auth is True
    assert rec["authorized_by"] == "Chief Information Security Officer"

    # Revoke authorization
    test_db_manager.revoke_authorization(auth_id)
    is_auth_after, reason_after, _ = verify_target_authorization(f"https://{target_host}", allow_lab_mode=False, db_manager=test_db_manager)
    assert is_auth_after is False
