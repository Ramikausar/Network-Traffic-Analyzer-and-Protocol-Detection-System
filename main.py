"""Application entry point for Network Traffic Analyzer and Protocol Detection System."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from app.logger import setup_logging
from app.main_window import MainWindow
from app.settings import SettingsManager
from database.db import DatabaseManager


def get_base_dir() -> Path:
    """Resolve the project root (or executable folder when packaged with PyInstaller)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def main() -> int:
    """Initialize logging, storage, settings, and start the PySide6 desktop GUI."""
    base_dir = get_base_dir()
    log_file = setup_logging(base_dir / "logs")
    logger = logging.getLogger(__name__)
    logger.info("Starting Network Traffic Analyzer (log=%s)", log_file)

    db_path = base_dir / "data" / "analyzer.db"
    db_manager = DatabaseManager(db_path)
    settings_manager = SettingsManager(db_manager=db_manager, base_dir=base_dir)

    app = QApplication(sys.argv)
    app.setApplicationName("Network Traffic Analyzer")

    window = MainWindow(settings_manager=settings_manager, db_path=db_path)
    window.show()

    exit_code = app.exec()
    logger.info("Application exited with code %d", exit_code)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
