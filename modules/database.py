"""Database interface module for Web VAPT Framework."""

from __future__ import annotations

from database.db import db_session, get_db_connection, init_db
from modules.database_manager import DatabaseManager, db_manager

__all__ = [
    "DatabaseManager",
    "db_manager",
    "db_session",
    "get_db_connection",
    "init_db",
]
