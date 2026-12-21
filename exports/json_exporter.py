"""Structured JSON Assessment Exporter for Web VAPT Framework."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config


def export_assessment_json(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    modules: Optional[List[Dict[str, Any]]] = None,
    attack_surface: Optional[Dict[str, Any]] = None,
    output_path: Optional[Path] = None,
) -> str:
    """Generate a comprehensive, machine-readable JSON document of the security assessment.

    Args:
        assessment: Assessment record dictionary
        findings: Normalized and deduplicated findings
        modules: Execution traces of all assessment modules
        attack_surface: External attack surface inventory mapping
        output_path: Optional destination path

    Returns:
        Absolute string path to the saved JSON file
    """
    export_dir = config.BASE_DIR / "exports" / "json"
    export_dir.mkdir(parents=True, exist_ok=True)

    scan_id = str(assessment.get("id", "unknown"))[:8]
    dest_path = output_path or (export_dir / f"assessment_{scan_id}.json")

    cov_raw = assessment.get("assessment_coverage")
    if cov_raw is None:
        coverage = 100.0
    else:
        try:
            coverage = round(float(cov_raw), 1)
        except (ValueError, TypeError):
            coverage = 100.0

    if coverage >= 90.0:
        conf = "HIGH"
        status = "COMPLETE"
        warning = None
    elif coverage >= 70.0:
        conf = "MEDIUM"
        status = "PARTIAL"
        warning = None
    else:
        conf = "LOW"
        status = "PARTIAL"
        warning = "PARTIAL ASSESSMENT — Security posture may not represent the complete target security state."

    assessment_copy = dict(assessment)
    assessment_copy["assessment_coverage"] = coverage
    assessment_copy["assessment_status"] = status
    assessment_copy["assessment_confidence"] = conf
    assessment_copy["assessment_warning"] = warning

    payload = {
        "framework": {
            "name": config.PROJECT_NAME,
            "version": config.VERSION,
            "description": config.DESCRIPTION,
        },
        "assessment": assessment_copy,
        "summary": {
            "target": assessment.get("normalized_url") or assessment.get("target"),
            "risk_level": assessment.get("risk_level"),
            "security_score": assessment.get("security_score"),
            "assessment_coverage": coverage,
            "assessment_status": status,
            "assessment_confidence": conf,
            "assessment_warning": warning,
            "total_findings": len(findings),
            "critical_count": assessment.get("critical_count", 0),
            "high_count": assessment.get("high_count", 0),
            "medium_count": assessment.get("medium_count", 0),
            "low_count": assessment.get("low_count", 0),
            "info_count": assessment.get("info_count", 0),
        },
        "findings": findings,
        "attack_surface": attack_surface or {},
        "modules": modules or [],
    }

    with open(dest_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return str(dest_path)
