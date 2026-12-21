"""Safe Authentication Context & Session Management for Authenticated Web VAPT Assessment."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
import requests

from core.logging_config import get_logger

logger = get_logger("auth_context")


def mask_sensitive_token(secret: Optional[str]) -> str:
    """Mask a token or key so it can be safely logged without exposing raw secrets."""
    if not secret:
        return "[NOT_SET]"
    s = str(secret).strip()
    if len(s) <= 8:
        return "***"
    return f"{s[:3]}***{s[-3:]}"


@dataclass
class AuthContext:
    """Encapsulates safe session authentication credentials for scoped scanning."""

    auth_type: str = "NONE"  # NONE, COOKIE, BEARER_TOKEN, CUSTOM_HEADER
    session_cookies: Dict[str, str] = field(default_factory=dict)
    bearer_token: Optional[str] = None
    custom_headers: Dict[str, str] = field(default_factory=dict)
    login_url: Optional[str] = None

    def apply_to_session(self, session: requests.Session) -> None:
        """Inject authentication headers and cookies into a requests Session."""
        if self.auth_type == "COOKIE" and self.session_cookies:
            for k, v in self.session_cookies.items():
                session.cookies.set(k, v)
        elif self.auth_type == "BEARER_TOKEN" and self.bearer_token:
            session.headers["Authorization"] = f"Bearer {self.bearer_token}"
        elif self.auth_type == "CUSTOM_HEADER" and self.custom_headers:
            session.headers.update(self.custom_headers)

    def to_safe_dict(self) -> Dict[str, Any]:
        """Produce a sanitized dictionary safe for reporting and database persistence."""
        safe_cookies = {k: mask_sensitive_token(v) for k, v in self.session_cookies.items()}
        safe_headers = {k: mask_sensitive_token(v) for k, v in self.custom_headers.items()}
        return {
            "auth_type": self.auth_type,
            "session_cookies_masked": safe_cookies,
            "bearer_token_masked": mask_sensitive_token(self.bearer_token) if self.bearer_token else None,
            "custom_headers_masked": safe_headers,
            "is_authenticated": self.auth_type != "NONE",
        }
