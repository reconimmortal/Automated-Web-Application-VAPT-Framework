"""Continuous Security Monitoring and Scan-to-Scan Change Detection Engine."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set
from core.models import ScanComparison
from modules.database_manager import db_manager


def compare_assessments(
    base_assessment_id: str,
    comparison_assessment_id: str,
) -> Dict[str, Any]:
    """Compare two assessments for the same target to detect newly identified, resolved, and regressed issues."""
    base_scan = db_manager.get_assessment(base_assessment_id)
    comp_scan = db_manager.get_assessment(comparison_assessment_id)

    if not base_scan or not comp_scan:
        return {
            "error": "One or both assessment IDs do not exist.",
            "base_assessment_id": base_assessment_id,
            "comparison_assessment_id": comparison_assessment_id,
        }

    base_findings = db_manager.get_findings(base_assessment_id)
    comp_findings = db_manager.get_findings(comparison_assessment_id)

    # Index findings by fingerprint or (category + title)
    def make_key(f: Dict[str, Any]) -> str:
        return f.get("fingerprint") or f"{f.get('category')}:{f.get('title')}".lower().strip()

    base_map: Dict[str, Dict[str, Any]] = {make_key(f): f for f in base_findings}
    comp_map: Dict[str, Dict[str, Any]] = {make_key(f): f for f in comp_findings}

    base_keys: Set[str] = set(base_map.keys())
    comp_keys: Set[str] = set(comp_map.keys())

    # In comparison scan but not in base scan -> NEW FINDINGS
    new_keys = comp_keys - base_keys
    new_findings = [comp_map[k] for k in new_keys]

    # In base scan but not in comparison scan -> RESOLVED FINDINGS
    resolved_keys = base_keys - comp_keys
    resolved_findings = [base_map[k] for k in resolved_keys]

    # Present in both
    common_keys = base_keys & comp_keys
    unchanged_findings: List[Dict[str, Any]] = []
    changed_severity: List[Dict[str, Any]] = []

    sev_weights = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

    for k in common_keys:
        bf = base_map[k]
        cf = comp_map[k]
        b_sev = str(bf.get("severity", "INFO")).upper()
        c_sev = str(cf.get("severity", "INFO")).upper()

        if b_sev == c_sev:
            unchanged_findings.append(cf)
        else:
            changed_severity.append({
                "finding": cf,
                "previous_severity": b_sev,
                "current_severity": c_sev,
                "is_escalated": sev_weights.get(c_sev, 0) > sev_weights.get(b_sev, 0),
            })

    # Regressed findings are resolved items that reappear, or escalated severity
    regressed_findings = [c["finding"] for c in changed_severity if c.get("is_escalated")]

    base_score = float(base_scan.get("security_score") or 100.0)
    comp_score = float(comp_scan.get("security_score") or 100.0)
    score_delta = round(comp_score - base_score, 1)
    posture_improved = score_delta > 0

    comparison = ScanComparison(
        base_assessment_id=base_assessment_id,
        comparison_assessment_id=comparison_assessment_id,
        target=comp_scan.get("target") or base_scan.get("target") or "",
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        unchanged_findings=unchanged_findings,
        regressed_findings=regressed_findings,
        changed_severity=changed_severity,
        score_delta=score_delta,
        previous_score=base_score,
        current_score=comp_score,
        posture_improved=posture_improved,
    )
    return comparison.to_dict()


def verify_monitoring_authorization(target: str) -> bool:
    """Verify that a target has valid active authorization before executing a scheduled monitoring scan."""
    from core.authorization import verify_target_authorization
    is_auth, _, _ = verify_target_authorization(target, allow_lab_mode=True)
    return is_auth
