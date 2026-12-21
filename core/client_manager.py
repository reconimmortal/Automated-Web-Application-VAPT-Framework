"""Client, Project, and Organization Governance for Web VAPT Framework."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from core.models import ClientRecord, ProjectRecord

logger = get_logger("client_manager")


class ClientProjectManager:
    """Manages hierarchical grouping: Organization -> Client -> Project -> Target."""

    def __init__(self, db_manager: Optional[Any] = None) -> None:
        self._db = db_manager

    @property
    def db(self):
        if self._db is None:
            from modules.database_manager import db_manager
            self._db = db_manager
        return self._db

    def create_client(
        self,
        name: str,
        organization: str,
        contact_email: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> str:
        """Create a new client entity record."""
        client_id = f"CLIENT-{uuid.uuid4().hex[:8].upper()}"
        return self.db.create_client(
            client_id=client_id,
            name=name,
            organization=organization,
            contact_email=contact_email,
            notes=notes,
        )

    def create_project(
        self,
        client_id: str,
        name: str,
        description: Optional[str] = None,
    ) -> str:
        """Create a new project grouped under a client."""
        project_id = f"PROJ-{uuid.uuid4().hex[:8].upper()}"
        return self.db.create_project(
            project_id=project_id,
            client_id=client_id,
            name=name,
            description=description,
        )

    def list_clients(self) -> List[Dict[str, Any]]:
        """List all client records."""
        return self.db.list_clients()

    def list_projects(self, client_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """List project records, optionally filtered by client."""
        return self.db.list_projects(client_id=client_id)


client_manager = ClientProjectManager()
