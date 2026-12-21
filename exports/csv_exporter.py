"""Normalized CSV Findings Exporter for Web VAPT Framework."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config


def export_assessment_csv(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    output_path: Optional[Path] = None,
) -> str:
    """Generate a tabular CSV export of normalized security findings.

    Args:
        assessment: Assessment record dictionary
        findings: Normalized and deduplicated findings
        output_path: Optional destination path

    Returns:
        Absolute string path to the saved CSV file
    """
    export_dir = config.BASE_DIR / "exports" / "csv"
    export_dir.mkdir(parents=True, exist_ok=True)

    scan_id = str(assessment.get("id", "unknown"))[:8]
    dest_path = output_path or (export_dir / f"findings_{scan_id}.csv")

    fieldnames = [
        "finding_id",
        "title",
        "severity",
        "confidence",
        "category",
        "status",
        "owasp",
        "cwe",
        "cvss",
        "target",
        "affected_component",
        "remediation_status",
        "remediation_effort",
        "evidence",
        "recommendation",
    ]

    with open(dest_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            writer.writerow({
                "finding_id": finding.get("finding_id") or finding.get("id", ""),
                "title": finding.get("title", ""),
                "severity": finding.get("severity", ""),
                "confidence": finding.get("confidence", ""),
                "category": finding.get("category", ""),
                "status": finding.get("status", ""),
                "owasp": finding.get("owasp", ""),
                "cwe": finding.get("cwe", ""),
                "cvss": finding.get("cvss", ""),
                "target": finding.get("target", assessment.get("normalized_url", "")),
                "affected_component": finding.get("affected_component", ""),
                "remediation_status": finding.get("remediation_status", "OPEN"),
                "remediation_effort": finding.get("remediation_effort", "LOW"),
                "evidence": finding.get("evidence", "").replace("\n", " "),
                "recommendation": finding.get("recommendation", "").replace("\n", " "),
            })

    return str(dest_path)
