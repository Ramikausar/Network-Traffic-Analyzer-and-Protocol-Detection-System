"""SQLite database initialization and transaction management."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

logger = logging.getLogger(__name__)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


class DatabaseManager:
    """Manages SQLite connections, schema initialization, and safe transactions."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection wrapped in a transaction."""
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception("SQLite transaction failed; rolled back.")
            raise
        finally:
            conn.close()

    def _initialize_schema(self) -> None:
        """Create baseline database tables if they do not exist."""
        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)
        logger.info("SQLite database initialized at %s", self.db_path)
