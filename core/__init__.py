"""Core package for the Web VAPT Framework.

Exports domain models, validation engines, normalization pipelines,
risk and confidence scorers, deduplication handlers, and assessment orchestrators.
"""

from __future__ import annotations

from core.exceptions import (
    DatabaseError,
    ModuleExecutionError,
    ReportGenerationError,
    ScopeViolationError,
    TargetValidationError,
    VAPTError,
)
from core.models import (
    AttackSurface,
    Confidence,
    Finding,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    RemediationStatus,
    RiskProfile,
    ScanComparison,
    Severity,
    TargetInfo,
)

__all__ = [
    "VAPTError",
    "TargetValidationError",
    "ScopeViolationError",
    "ModuleExecutionError",
    "DatabaseError",
    "ReportGenerationError",
    "Severity",
    "Confidence",
    "FindingType",
    "FindingStatus",
    "FindingScope",
    "RemediationStatus",
    "TargetInfo",
    "Finding",
    "ModuleResult",
    "RiskProfile",
    "AttackSurface",
    "ScanComparison",
]
