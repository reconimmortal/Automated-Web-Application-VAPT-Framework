"""Database connection management and initialization for Web VAPT Framework."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional, Union

from config import config
from database.migrations import apply_migrations
from core.exceptions import DatabaseError
from core.logging_config import get_logger

logger = get_logger("database")


def get_db_connection(db_path: Optional[Union[str, Path]] = None) -> sqlite3.Connection:
    """Create a configured SQLite database connection.

    Enables WAL mode, foreign keys enforcement, and row factory.
    """
    target_path = Path(db_path) if db_path else config.DATABASE_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        conn = sqlite3.connect(
            str(target_path),
            timeout=30.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        # Enable WAL mode for high concurrency
        conn.execute("PRAGMA journal_mode=WAL;")
        # Enforce foreign key constraints
        conn.execute("PRAGMA foreign_keys=ON;")
        # Set busy timeout
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn
    except sqlite3.Error as e:
        logger.error(f"Failed to connect to database at {target_path}: {e}")
        raise DatabaseError(f"Database connection error: {e}") from e


@contextmanager
def db_session(db_path: Optional[Union[str, Path]] = None) -> Generator[sqlite3.Connection, None, None]:
    """Context manager for SQLite database transactions.

    Automatically commits on success or rolls back on exception.
    """
    conn = get_db_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Transaction failed and was rolled back: {e}")
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[Union[str, Path]] = None) -> None:
    """Initialize the SQLite database schema and apply incremental column migrations."""
    with db_session(db_path) as conn:
        apply_migrations(conn)
    logger.info("Database schema initialized and migrations applied successfully.")
