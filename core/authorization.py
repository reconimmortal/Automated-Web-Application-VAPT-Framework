"""Target Authorization, Scope Governance, and Pre-Scan Authorization Gate for Web VAPT Framework."""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from config import config
from core.exceptions import ScopeViolationError
from core.logging_config import get_logger
from core.models import AuthorizationRecord, AuthorizationStatus, FindingScope
from core.scope import is_in_target_scope, validate_scope_boundary

logger = get_logger("authorization")

# Whitelisted Lab & Demonstration domains allowed in LAB / DEMO mode without explicit customer contract
LAB_DEMO_DOMAINS = {
    "localhost",
    "127.0.0.1",
    "::1",
    "example.com",
    "example.org",
    "example.net",
    "demo.owasp-juice.shop",
    "juice-shop.herokuapp.com",
    "testphp.vulnweb.com",
    "testfire.net",
}


def is_lab_demo_target(target: str) -> bool:
    """Check if the target belongs to the pre-approved local or lab demonstration targets."""
    raw = target.strip().lower()
    if "://" in raw:
        host = (urlparse(raw).hostname or "").lower().strip(".")
    else:
        host = raw.split("/")[0].split(":")[0].strip(".")

    if host in LAB_DEMO_DOMAINS:
        return True
    if any(host.endswith(f".{d}") for d in LAB_DEMO_DOMAINS):
        return True
    return False


def verify_target_authorization(
    target: str,
    authorization: Optional[AuthorizationRecord] = None,
    allow_lab_mode: bool = True,
    db_manager: Optional[Any] = None,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Verify that a target has valid, active, non-expired authorization before scanning.

    Args:
        target: Target URL, domain, or IP
        authorization: Optional pre-fetched AuthorizationRecord or dict
        allow_lab_mode: Whether LAB/DEMO mode is permitted for safe local/demo targets
        db_manager: Optional DatabaseManager instance (defaults to global db_manager)

    Returns:
        Tuple of (is_authorized: bool, reason: str, auth_record: Optional[Dict])
    """
    if not target or not target.strip():
        return False, "Target cannot be empty.", None

    raw_target = target.strip().lower()
    if "://" in raw_target:
        hostname = (urlparse(raw_target).hostname or "").lower().strip(".")
    else:
        hostname = raw_target.split("/")[0].split(":")[0].strip(".")

    # 1. LAB / DEMO mode check
    if allow_lab_mode and is_lab_demo_target(raw_target):
        logger.info(f"Target '{hostname}' authorized under LAB/DEMO mode.")
        lab_record = {
            "authorization_id": "AUTH-LAB-DEMO",
            "target": target,
            "scope": FindingScope.TARGET_DOMAIN.value,
            "authorized_by": "LAB_ENVIRONMENT_POLICY",
            "status": AuthorizationStatus.AUTHORIZED.value,
            "notes": "Pre-approved testing/demonstration environment.",
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        return True, "Authorized under LAB/DEMO mode policy.", lab_record

    # 2. Explicit Authorization Check
    if not authorization:
        # Check database for active authorization if DB available
        try:
            if db_manager is None:
                from modules.database_manager import db_manager as global_db
                mgr = global_db
            else:
                mgr = db_manager
            db_auth = mgr.get_active_authorization_for_target(hostname)
            if db_auth:
                authorization = AuthorizationRecord(
                    authorization_id=db_auth["id"],
                    target=db_auth["target"],
                    scope=db_auth.get("scope", FindingScope.TARGET_DOMAIN.value),
                    authorized_by=db_auth["authorized_by"],
                    status=db_auth.get("status", AuthorizationStatus.AUTHORIZED.value),
                    client_id=db_auth.get("client_id"),
                    project_id=db_auth.get("project_id"),
                    start_date=db_auth.get("start_date"),
                    end_date=db_auth.get("end_date"),
                    allowed_ports=db_auth.get("allowed_ports"),
                    notes=db_auth.get("notes"),
                    created_at=db_auth.get("created_at"),
                )
        except Exception as e:
            logger.debug(f"DB lookup for authorization skipped: {e}")

    if not authorization:
        return (
            False,
            f"Target '{hostname}' lacks an active authorization record. Scanning unauthorized targets is strictly prohibited.",
            None,
        )

    # 3. Check status
    auth_status = str(getattr(authorization, "status", authorization.get("status") if isinstance(authorization, dict) else "")).upper()
    if auth_status == AuthorizationStatus.REVOKED.value:
        return False, "Target authorization has been revoked by security administrator.", None
    if auth_status == AuthorizationStatus.PENDING.value:
        return False, "Target authorization is pending client approval.", None
    if auth_status == AuthorizationStatus.EXPIRED.value:
        return False, "Target authorization has expired.", None

    # 4. Check time window / expiration
    now = datetime.datetime.now(datetime.timezone.utc)
    end_date_str = getattr(authorization, "end_date", authorization.get("end_date") if isinstance(authorization, dict) else None)
    if end_date_str:
        try:
            end_date = datetime.datetime.fromisoformat(end_date_str.replace("Z", "+00:00"))
            if now > end_date:
                return False, f"Target authorization expired on {end_date_str}.", None
        except Exception:
            pass

    start_date_str = getattr(authorization, "start_date", authorization.get("start_date") if isinstance(authorization, dict) else None)
    if start_date_str:
        try:
            start_date = datetime.datetime.fromisoformat(start_date_str.replace("Z", "+00:00"))
            if now < start_date:
                return False, f"Target authorization starts on {start_date_str}.", None
        except Exception:
            pass

    # 5. Check scope boundary
    auth_target = getattr(authorization, "target", authorization.get("target") if isinstance(authorization, dict) else "")
    if auth_target and not is_in_target_scope(hostname, auth_target):
        return (
            False,
            f"Target '{hostname}' falls outside the authorized boundary of '{auth_target}'.",
            None,
        )

    auth_dict = authorization.to_dict() if hasattr(authorization, "to_dict") else dict(authorization)
    return True, f"Target '{hostname}' successfully verified against authorization '{auth_dict.get('authorization_id')}'.", auth_dict
