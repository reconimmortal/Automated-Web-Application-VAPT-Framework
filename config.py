"""Central configuration module for the Web VAPT Framework.

Provides centralized management for application settings, network timeouts,
risk engine weights, database paths, and directory locations.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

# Base Directory of the Project
BASE_DIR = Path(__file__).resolve().parent


def _ensure_dir(path: Path) -> Path:
    """Ensure a directory exists and return the Path object."""
    path.mkdir(parents=True, exist_ok=True)
    return path


@dataclass(frozen=True)
class Config:
    """Immutable application configuration dataclass."""

    # Project metadata
    PROJECT_NAME: str = "Web VAPT Framework"
    VERSION: str = "1.0.0"
    DESCRIPTION: str = "Automated Web Application Vulnerability Assessment & Penetration Testing Framework"

    # Filesystem Paths
    BASE_DIR: Path = BASE_DIR
    DATA_DIR: Path = field(default_factory=lambda: _ensure_dir(BASE_DIR / "database"))
    REPORTS_DIR: Path = field(default_factory=lambda: _ensure_dir(BASE_DIR / "reports"))
    LOGS_DIR: Path = field(default_factory=lambda: _ensure_dir(BASE_DIR / "logs"))
    TEMPLATES_DIR: Path = BASE_DIR / "templates"
    STATIC_DIR: Path = BASE_DIR / "static"

    # Database
    DATABASE_PATH: Path = field(
        default_factory=lambda: BASE_DIR / os.getenv("DATABASE_PATH", "database/vapt_framework.db")
    )

    # Web Application
    FLASK_HOST: str = os.getenv("FLASK_HOST", "127.0.0.1")
    FLASK_PORT: int = int(os.getenv("FLASK_PORT", "5000"))
    FLASK_DEBUG: bool = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-vapt-framework-secret-key-change-in-production")

    # Assessment & Network Timeouts (Seconds)
    DEFAULT_TIMEOUT: int = int(os.getenv("DEFAULT_TIMEOUT", "10"))
    CONNECT_TIMEOUT: int = int(os.getenv("CONNECT_TIMEOUT", "5"))
    READ_TIMEOUT: int = int(os.getenv("READ_TIMEOUT", "10"))
    MAX_REDIRECTS: int = int(os.getenv("MAX_REDIRECTS", "5"))
    DEFAULT_USER_AGENT: str = os.getenv(
        "DEFAULT_USER_AGENT",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36 WebVAPTSecurityScanner/1.0",
    )
    VERIFY_SSL: bool = os.getenv("VERIFY_SSL", "True").lower() in ("true", "1", "yes")

    # Port Scanner Configuration
    NMAP_PATH: str = os.getenv("NMAP_PATH", "nmap")
    DEFAULT_PORT_RANGE: str = os.getenv("DEFAULT_PORT_RANGE", "1-1024")
    PORT_SCAN_TIMEOUT: int = int(os.getenv("PORT_SCAN_TIMEOUT", "60"))

    # Web Directory / Content Discovery Defaults
    DIRECTORY_SCAN_MAX_PATHS: int = int(os.getenv("DIRECTORY_SCAN_MAX_PATHS", "50"))
    DIRECTORY_SCAN_DELAY_MS: int = int(os.getenv("DIRECTORY_SCAN_DELAY_MS", "50"))

    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()
    LOG_FILE: Path = field(default_factory=lambda: BASE_DIR / "logs" / "framework.log")

    # Risk Engine Scoring Weights
    RISK_WEIGHTS: Dict[str, float] = field(
        default_factory=lambda: {
            "CRITICAL": 10.0,
            "HIGH": 7.0,
            "MEDIUM": 4.0,
            "LOW": 1.0,
            "INFO": 0.0,
        }
    )

    # Severity Thresholds for Overall Posture Score
    SEVERITY_LEVELS: tuple = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


# Global configuration instance
config = Config()
