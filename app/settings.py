"""Application settings model and SQLite-backed persistence."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from database.db import DatabaseManager

logger = logging.getLogger(__name__)


@dataclass
class AppSettings:
    """Typed container for user-configurable application settings."""

    theme: str = "dark"
    ui_refresh_interval_ms: int = 250
    max_in_memory_packets: int = 50000
    captures_dir: str = "captures"
    reports_dir: str = "reports"

    @classmethod
    def defaults(cls, base_dir: Path | None = None) -> "AppSettings":
        """Return default settings, optionally resolving directories from base_dir."""
        if base_dir is None:
            return cls()
        return cls(
            captures_dir=str(base_dir / "captures"),
            reports_dir=str(base_dir / "reports"),
        )


class SettingsManager:
    """Loads and persists AppSettings in the SQLite app_settings table."""

    def __init__(self, db_manager: DatabaseManager, base_dir: Path) -> None:
        self._db = db_manager
        self._base_dir = base_dir
        self._settings = self.load()

    @property
    def current(self) -> AppSettings:
        """Return the currently active AppSettings instance."""
        return self._settings

    def load(self) -> AppSettings:
        """Load settings from SQLite, falling back to defaults for missing keys."""
        defaults = asdict(AppSettings.defaults(self._base_dir))
        stored: dict[str, Any] = {}

        with self._db.connection() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            for row in rows:
                try:
                    stored[row["key"]] = json.loads(row["value"])
                except json.JSONDecodeError:
                    logger.warning("Ignoring invalid JSON setting for key '%s'.", row["key"])

        merged = {**defaults, **{k: v for k, v in stored.items() if k in defaults}}
        if merged["theme"] not in {"light", "dark"}:
            merged["theme"] = "dark"

        settings = AppSettings(**merged)
        self._ensure_directories(settings)
        return settings

    def save(self, settings: AppSettings) -> AppSettings:
        """Persist the supplied AppSettings instance to SQLite."""
        self._ensure_directories(settings)
        payload = asdict(settings)

        with self._db.connection() as conn:
            for key, value in payload.items():
                conn.execute(
                    """
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES (?, ?, datetime('now'))
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = datetime('now')
                    """,
                    (key, json.dumps(value)),
                )

        self._settings = settings
        logger.info("Application settings saved.")
        return self._settings

    def reset_to_defaults(self) -> AppSettings:
        """Reset all settings to defaults and persist them."""
        defaults = AppSettings.defaults(self._base_dir)
        return self.save(defaults)

    @staticmethod
    def _ensure_directories(settings: AppSettings) -> None:
        """Create configured capture and report directories if needed."""
        Path(settings.captures_dir).mkdir(parents=True, exist_ok=True)
        Path(settings.reports_dir).mkdir(parents=True, exist_ok=True)
