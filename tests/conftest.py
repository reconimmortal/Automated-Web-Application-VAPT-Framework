"""Pytest fixtures and configuration for Web VAPT Framework tests."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Generator

import pytest
from app import create_app
from database.db import init_db
from modules.database_manager import DatabaseManager


@pytest.fixture
def temp_db_path(tmp_path: Path) -> str:
    """Provide a path to a temporary SQLite database for testing."""
    db_file = tmp_path / "test_vapt.db"
    init_db(str(db_file))
    return str(db_file)


@pytest.fixture
def test_db_manager(temp_db_path: str) -> DatabaseManager:
    """Provide an isolated DatabaseManager instance backed by a temporary DB."""
    return DatabaseManager(db_path=temp_db_path)


@pytest.fixture
def test_client(temp_db_path: str):
    """Provide a Flask test client with an isolated temporary database."""
    app = create_app(
        test_config={
            "TESTING": True,
            "DATABASE_PATH": temp_db_path,
        }
    )
    with app.test_client() as client:
        yield client
