"""Automated tests for Phase 1 foundation: database, settings, navigation, themes, and GUI shell."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from app.logger import setup_logging
from app.main_window import MainWindow
from app.navigation import NAV_ITEMS
from app.settings import AppSettings, SettingsManager
from app.theme import build_stylesheet, get_palette
from database.db import DatabaseManager


@pytest.fixture(scope="session")
def qapp() -> QApplication:
    """Provide a QApplication instance in offscreen mode for headless UI testing."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_navigation_items_complete() -> None:
    keys = [item.key for item in NAV_ITEMS]
    assert len(NAV_ITEMS) == 10
    assert len(set(keys)) == 10
    expected_titles = [
        "Dashboard",
        "Live Capture",
        "Packet Explorer",
        "Protocol Analysis",
        "Traffic Analytics",
        "IP & Connections",
        "PCAP Analysis",
        "Reports",
        "User Manual",
        "Settings",
    ]
    assert [item.title for item in NAV_ITEMS] == expected_titles


def test_settings_persistence_and_reset(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "test.db"
    db = DatabaseManager(db_path)
    manager = SettingsManager(db, tmp_path)

    assert manager.current.theme == "dark"
    assert Path(manager.current.captures_dir).exists()
    assert Path(manager.current.reports_dir).exists()

    updated = AppSettings(
        theme="light",
        ui_refresh_interval_ms=500,
        max_in_memory_packets=20000,
        captures_dir=str(tmp_path / "custom_captures"),
        reports_dir=str(tmp_path / "custom_reports"),
    )
    manager.save(updated)

    reloaded_manager = SettingsManager(db, tmp_path)
    assert reloaded_manager.current.theme == "light"
    assert reloaded_manager.current.ui_refresh_interval_ms == 500
    assert reloaded_manager.current.max_in_memory_packets == 20000

    defaults = reloaded_manager.reset_to_defaults()
    assert defaults.theme == "dark"
    assert defaults.ui_refresh_interval_ms == 250


def test_themes_generate_valid_qss() -> None:
    for name in ("dark", "light"):
        palette = get_palette(name)
        qss = build_stylesheet(palette)
        assert "QMainWindow" in qss
        assert palette.window_bg in qss


def test_logging_setup(tmp_path: Path) -> None:
    log_file = setup_logging(tmp_path / "logs")
    assert log_file.name == "network_traffic_analyzer.log"
    assert log_file.parent.exists()


def test_main_window_navigation_and_theme_toggle(qapp: QApplication, tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "ui_test.db"
    db = DatabaseManager(db_path)
    manager = SettingsManager(db, tmp_path)

    window = MainWindow(settings_manager=manager, db_path=db_path)
    try:
        assert window._stack.count() == len(NAV_ITEMS)
        for item in NAV_ITEMS:
            window.navigate_to(item.key)
            assert window._header_section_label.text() == item.title

        initial_theme = manager.current.theme
        window._toggle_theme()
        expected_theme = "light" if initial_theme == "dark" else "dark"
        assert manager.current.theme == expected_theme
    finally:
        window.close()
