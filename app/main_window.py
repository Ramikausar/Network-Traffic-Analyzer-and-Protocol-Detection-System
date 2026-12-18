"""Main desktop application window with sidebar navigation, header, and stacked views."""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from app import __app_name__, __version__
from app.navigation import NAV_ITEMS, NavItem
from app.settings import AppSettings, SettingsManager
from app.theme import apply_theme
from ui.analytics.traffic_analytics_view import TrafficAnalyticsView
from ui.capture.live_capture_view import LiveCaptureView
from ui.common.module_placeholder import ModulePlaceholderView
from ui.connections.ip_connections_view import IpConnectionsView
from ui.dashboard.dashboard_view import DashboardView
from ui.packets.packet_explorer_view import PacketExplorerView
from ui.protocols.protocol_analysis_view import ProtocolAnalysisView
from ui.settings.settings_view import SettingsView

logger = logging.getLogger(__name__)


class MainWindow(QMainWindow):
    """Primary desktop shell managing navigation, themes, and safe shutdown."""

    def __init__(self, settings_manager: SettingsManager, db_path: Path) -> None:
        super().__init__()
        self._settings_manager = settings_manager
        self._db_path = db_path
        self._nav_buttons: dict[str, QPushButton] = {}
        self._views: dict[str, QWidget] = {}

        self.setWindowTitle(f"{__app_name__} — Protocol Detection System")
        self.resize(1260, 780)
        self.setMinimumSize(980, 640)

        self._build_ui()
        self._apply_current_theme(self._settings_manager.current.theme)
        self.navigate_to("dashboard")

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("CentralRoot")
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Left Sidebar
        sidebar = self._build_sidebar()
        root_layout.addWidget(sidebar)

        # Right column: Top header + Stacked content area
        right_column = QWidget()
        right_layout = QVBoxLayout(right_column)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        self._header = self._build_top_header()
        right_layout.addWidget(self._header)

        self._stack = QStackedWidget()
        right_layout.addWidget(self._stack, 1)

        self._register_views()
        root_layout.addWidget(right_column, 1)
        self.setCentralWidget(root)

        # Status Bar
        status_bar = QStatusBar()
        self.setStatusBar(status_bar)
        status_bar.showMessage(f"Ready • {__app_name__} ({__version__}) • Local-only analysis")

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(238)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 18, 14, 14)
        layout.setSpacing(6)

        brand_title = QLabel("Traffic Analyzer")
        brand_title.setObjectName("AppTitle")
        brand_sub = QLabel("Protocol Detection System")
        brand_sub.setObjectName("AppSubtitle")

        layout.addWidget(brand_title)
        layout.addWidget(brand_sub)
        layout.addSpacing(12)

        nav_scroll = QScrollArea()
        nav_scroll.setWidgetResizable(True)
        nav_container = QWidget()
        nav_layout = QVBoxLayout(nav_container)
        nav_layout.setContentsMargins(0, 0, 0, 0)
        nav_layout.setSpacing(4)

        for item in NAV_ITEMS:
            btn = QPushButton(item.title)
            btn.setObjectName("NavButton")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setToolTip(item.subtitle)
            btn.setProperty("active", "false")
            btn.clicked.connect(lambda checked=False, key=item.key: self.navigate_to(key))
            self._nav_buttons[item.key] = btn
            nav_layout.addWidget(btn)

        nav_layout.addStretch(1)
        nav_scroll.setWidget(nav_container)
        layout.addWidget(nav_scroll, 1)

        footer = QLabel(f"Build {__version__}")
        footer.setObjectName("MutedText")
        layout.addWidget(footer)
        return sidebar

    def _build_top_header(self) -> QFrame:
        header = QFrame()
        header.setObjectName("TopHeader")
        header.setFixedHeight(58)

        layout = QHBoxLayout(header)
        layout.setContentsMargins(22, 10, 22, 10)
        layout.setSpacing(12)

        self._header_section_label = QLabel("Dashboard")
        self._header_section_label.setObjectName("SectionTitle")
        layout.addWidget(self._header_section_label)

        layout.addStretch(1)

        self._iface_chip = QLabel("Interface: None")
        self._iface_chip.setObjectName("InfoChip")
        self._iface_chip.setToolTip("Active capture network interface.")

        self._status_badge = QLabel("Status: Idle")
        self._status_badge.setObjectName("StatusBadgeIdle")
        self._status_badge.setToolTip("Current capture or analysis session state.")

        self._theme_toggle_btn = QPushButton()
        self._theme_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._theme_toggle_btn.setToolTip("Toggle between Light and Dark themes.")
        self._theme_toggle_btn.clicked.connect(self._toggle_theme)

        layout.addWidget(self._iface_chip)
        layout.addWidget(self._status_badge)
        layout.addWidget(self._theme_toggle_btn)
        return header

    def _register_views(self) -> None:
        dashboard = DashboardView(db_path=self._db_path, parent=self)
        live_capture = LiveCaptureView(settings=self._settings_manager.current, parent=self)
        packet_explorer = PacketExplorerView(packet_model=live_capture.packet_model, parent=self)
        protocol_analysis = ProtocolAnalysisView(packet_model=live_capture.packet_model, parent=self)
        traffic_analytics = TrafficAnalyticsView(packet_model=live_capture.packet_model, parent=self)
        ip_connections = IpConnectionsView(packet_model=live_capture.packet_model, parent=self)
        settings_view = SettingsView(settings_manager=self._settings_manager, parent=self)

        settings_view.theme_changed.connect(self._apply_current_theme)
        settings_view.settings_saved.connect(self._on_settings_saved)

        live_capture.interface_changed.connect(self._on_interface_changed)
        live_capture.interface_changed.connect(dashboard.update_selected_interface)
        live_capture.status_changed.connect(self._on_status_changed)
        live_capture.stats_updated.connect(dashboard.update_live_stats)
        live_capture.stats_updated.connect(self._on_live_stats_updated)
        live_capture.packet_inspect_requested.connect(self._inspect_packet_row)

        self._dashboard_view = dashboard
        self._live_capture_view = live_capture
        self._packet_explorer_view = packet_explorer
        self._protocol_analysis_view = protocol_analysis
        self._traffic_analytics_view = traffic_analytics
        self._ip_connections_view = ip_connections
        self._settings_view = settings_view

        # Initialize header & dashboard with the initially detected interface
        initial_iface = live_capture._current_interface()
        if initial_iface is not None:
            self._on_interface_changed(initial_iface.name)
            dashboard.update_selected_interface(initial_iface.name)

        for item in NAV_ITEMS:
            if item.key == "dashboard":
                widget: QWidget = dashboard
            elif item.key == "live_capture":
                widget = live_capture
            elif item.key == "packet_explorer":
                widget = packet_explorer
            elif item.key == "protocol_analysis":
                widget = protocol_analysis
            elif item.key == "traffic_analytics":
                widget = traffic_analytics
            elif item.key == "ip_connections":
                widget = ip_connections
            elif item.key == "settings":
                widget = settings_view
            else:
                widget = ModulePlaceholderView(item, parent=self)

            self._views[item.key] = widget
            self._stack.addWidget(widget)

    def navigate_to(self, key: str) -> None:
        """Switch the active stacked view and update sidebar highlight state."""
        widget = self._views.get(key)
        if widget is None:
            logger.warning("Attempted navigation to unknown key: %s", key)
            return

        self._stack.setCurrentWidget(widget)
        if key == "protocol_analysis":
            self._protocol_analysis_view.refresh_analysis()
        elif key == "traffic_analytics":
            self._traffic_analytics_view.refresh_analysis()
        elif key == "ip_connections":
            self._ip_connections_view.refresh_analysis()
        nav_item = self._find_nav_item(key)
        if nav_item is not None:
            self._header_section_label.setText(nav_item.title)

        for btn_key, btn in self._nav_buttons.items():
            is_active = btn_key == key
            btn.setProperty("active", "true" if is_active else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _toggle_theme(self) -> None:
        current = self._settings_manager.current
        next_theme = "light" if current.theme == "dark" else "dark"
        current.theme = next_theme
        self._settings_manager.save(current)
        self._settings_view.sync_from_settings(current)
        self._apply_current_theme(next_theme)

    def _apply_current_theme(self, theme_name: str) -> None:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, theme_name)

        analytics_view = getattr(self, "_traffic_analytics_view", None)
        if analytics_view is not None:
            analytics_view.apply_theme(theme_name)

        label = "Switch to Light Theme" if theme_name == "dark" else "Switch to Dark Theme"
        self._theme_toggle_btn.setText(label)

    def _on_settings_saved(self, settings: object) -> None:
        if isinstance(settings, AppSettings):
            self._live_capture_view.apply_settings(settings)
        self.statusBar().showMessage("Settings saved successfully.", 4000)

    def _on_interface_changed(self, interface_name: str) -> None:
        self._iface_chip.setText(f"Interface: {interface_name or 'None'}")

    def _on_status_changed(self, status_text: str) -> None:
        self._status_badge.setText(f"Status: {status_text}")
        badge_map = {
            "Capturing": "StatusBadgeActive",
            "Display Paused": "StatusBadgePaused",
            "Error": "StatusBadgeError",
        }
        self._status_badge.setObjectName(badge_map.get(status_text, "StatusBadgeIdle"))
        self._status_badge.style().unpolish(self._status_badge)
        self._status_badge.style().polish(self._status_badge)
        if status_text == "Idle":
            if self._stack.currentWidget() is self._traffic_analytics_view:
                self._traffic_analytics_view.refresh_analysis()
            elif self._stack.currentWidget() is self._ip_connections_view:
                self._ip_connections_view.refresh_analysis()

    def _on_live_stats_updated(self, _stats: object) -> None:
        current = self._stack.currentWidget()
        if current is self._protocol_analysis_view:
            self._protocol_analysis_view.refresh_analysis()
        elif current is self._traffic_analytics_view:
            self._traffic_analytics_view.refresh_if_changed()
        elif current is self._ip_connections_view:
            self._ip_connections_view.refresh_if_changed()

    def _inspect_packet_row(self, row: int) -> None:
        self.navigate_to("packet_explorer")
        self._packet_explorer_view.select_row(row)

    @staticmethod
    def _find_nav_item(key: str) -> NavItem | None:
        for item in NAV_ITEMS:
            if item.key == key:
                return item
        return None

    def closeEvent(self, event: QCloseEvent) -> None:
        """Handle safe application shutdown and resource cleanup."""
        logger.info("Application shutting down cleanly; stopping capture engine if active.")
        self._live_capture_view.shutdown()
        super().closeEvent(event)
