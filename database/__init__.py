"""Database package for Web VAPT Framework."""

from database.db import get_db_connection, init_db
from database.models import CREATE_TABLES_SQL

__all__ = ["get_db_connection", "init_db", "CREATE_TABLES_SQL"]
