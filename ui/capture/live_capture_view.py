"""Live Capture view for interface selection, packet capture control, and live table display."""

from __future__ import annotations

import logging
from collections import deque

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from app.settings import AppSettings
from engine.capture_engine import CaptureEngine, CaptureStats
from engine.formatters import format_bytes, format_throughput
from engine.interface_manager import InterfaceManager, NetworkInterfaceInfo
from engine.packet_record import PacketRecord
from ui.capture.packet_table_model import PacketTableModel

logger = logging.getLogger(__name__)


class LiveCaptureView(QWidget):
    """Provides real-time interface selection, capture controls, and a bounded packet table."""

    interface_changed = Signal(str)
    status_changed = Signal(str)
    stats_updated = Signal(object)
    packet_inspect_requested = Signal(int)

    def __init__(
        self,
        settings: AppSettings,
        interface_manager: InterfaceManager | None = None,
        capture_engine: CaptureEngine | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        self._interface_manager = interface_manager or InterfaceManager()
        self._engine = capture_engine or CaptureEngine()
        self._interfaces: list[NetworkInterfaceInfo] = []
        self._paused_buffer: deque[PacketRecord] = deque(maxlen=max(1000, settings.max_in_memory_packets))

        self._table_model = PacketTableModel(max_packets=settings.max_in_memory_packets, parent=self)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(max(100, settings.ui_refresh_interval_ms))
        self._poll_timer.timeout.connect(self._on_poll_tick)

        self._build_ui()
        self.refresh_interfaces()
        self._update_controls_state()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # Page Header
        title = QLabel("Live Capture")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Select a local Wi-Fi, Ethernet, or loopback adapter to capture packets visible to this computer."
        )
        subtitle.setObjectName("MutedText")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Controls Bar Card
        controls_card = QFrame()
        controls_card.setObjectName("Card")
        controls_layout = QVBoxLayout(controls_card)
        controls_layout.setContentsMargins(16, 14, 16, 14)
        controls_layout.setSpacing(10)

        top_row = QHBoxLayout()
        top_row.setSpacing(10)

        iface_label = QLabel("Interface:")
        iface_label.setObjectName("SectionTitle")

        self._iface_combo = QComboBox()
        self._iface_combo.setMinimumWidth(340)
        self._iface_combo.setToolTip("Choose the local network interface to monitor.")
        self._iface_combo.currentIndexChanged.connect(self._on_interface_selected)

        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.setToolTip("Re-scan available network adapters.")
        self._refresh_btn.clicked.connect(self.refresh_interfaces)

        self._start_btn = QPushButton("Start Capture")
        self._start_btn.setObjectName("PrimaryButton")
        self._start_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._start_btn.setToolTip("Start capturing real packets on the selected interface.")
        self._start_btn.clicked.connect(self.start_capture)

        self._stop_btn = QPushButton("Stop Capture")
        self._stop_btn.setObjectName("DangerButton")
        self._stop_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._stop_btn.setToolTip("Stop the active packet capture session safely.")
        self._stop_btn.clicked.connect(self.stop_capture)

        self._pause_btn = QPushButton("Pause Display")
        self._pause_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._pause_btn.setToolTip("Freeze table scrolling/updates while capture continues in the background.")
        self._pause_btn.clicked.connect(self.toggle_pause_display)

        self._clear_btn = QPushButton("Clear")
        self._clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._clear_btn.setToolTip("Clear captured packets and reset session counters.")
        self._clear_btn.clicked.connect(self.clear_session)

        top_row.addWidget(iface_label)
        top_row.addWidget(self._iface_combo, 1)
        top_row.addWidget(self._refresh_btn)
        top_row.addWidget(self._start_btn)
        top_row.addWidget(self._stop_btn)
        top_row.addWidget(self._pause_btn)
        top_row.addWidget(self._clear_btn)
        controls_layout.addLayout(top_row)

        # Adapter metadata & auto-scroll row
        meta_row = QHBoxLayout()
        meta_row.setSpacing(12)
        self._iface_detail_label = QLabel("Adapter details: None selected")
        self._iface_detail_label.setObjectName("MutedText")
        self._iface_detail_label.setWordWrap(True)

        self._autoscroll_chk = QCheckBox("Auto-scroll to latest packet")
        self._autoscroll_chk.setChecked(True)
        self._autoscroll_chk.setToolTip("Keep the newest captured packet visible while capturing.")

        meta_row.addWidget(self._iface_detail_label, 1)
        meta_row.addWidget(self._autoscroll_chk)
        controls_layout.addLayout(meta_row)
        layout.addWidget(controls_card)

        # Live Metrics Strip
        stats_card = QFrame()
        stats_card.setObjectName("SubtleCard")
        stats_row = QHBoxLayout(stats_card)
        stats_row.setContentsMargins(16, 10, 16, 10)
        stats_row.setSpacing(18)

        self._stat_packets = QLabel("Packets: 0")
        self._stat_bytes = QLabel("Bytes: 0 B")
        self._stat_rate = QLabel("Rate: 0.0 pkt/s • 0 B/s")
        self._stat_direction = QLabel("In: 0 • Out: 0")
        self._stat_drops = QLabel("")
        self._stat_drops.setObjectName("MutedText")

        for lbl in (self._stat_packets, self._stat_bytes, self._stat_rate, self._stat_direction):
            lbl.setObjectName("InfoChip")
            stats_row.addWidget(lbl)
        stats_row.addWidget(self._stat_drops)
        stats_row.addStretch(1)
        layout.addWidget(stats_card)

        # Error / Notice Banner (hidden unless needed)
        self._notice_banner = QLabel("")
        self._notice_banner.setObjectName("ErrorBanner")
        self._notice_banner.setWordWrap(True)
        self._notice_banner.setVisible(False)
        layout.addWidget(self._notice_banner)

        # Packet Table
        self._table_view = QTableView()
        self._table_view.setModel(self._table_model)
        self._table_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table_view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table_view.setAlternatingRowColors(True)
        self._table_view.verticalHeader().setVisible(False)
        self._table_view.verticalHeader().setDefaultSectionSize(26)
        self._table_view.setShowGrid(False)
        self._table_view.setSortingEnabled(False)

        header = self._table_view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        col_widths = (60, 105, 175, 175, 72, 72, 82, 80, 115, 90)
        for col_idx, width in enumerate(col_widths):
            self._table_view.setColumnWidth(col_idx, width)
        self._table_view.doubleClicked.connect(lambda idx: self.packet_inspect_requested.emit(idx.row()))

        layout.addWidget(self._table_view, 1)

        # Honest scope footer note
        scope_note = QLabel(
            "Tip: Double-click any packet row to open it in Packet Explorer. "
            "Standard capture on Windows monitors packets passing through your selected local adapter."
        )
        scope_note.setObjectName("MutedText")
        scope_note.setWordWrap(True)
        layout.addWidget(scope_note)

    @property
    def packet_model(self) -> PacketTableModel:
        """Expose the bounded PacketTableModel for shared inspection and analytics views."""
        return self._table_model

    def apply_settings(self, settings: AppSettings) -> None:
        """Apply updated refresh interval and memory cap from SettingsView."""
        self._settings = settings
        self._poll_timer.setInterval(max(100, settings.ui_refresh_interval_ms))
        self._table_model.set_max_packets(settings.max_in_memory_packets)

        # Recreate paused buffer with updated maxlen while preserving newest items
        new_cap = max(1000, settings.max_in_memory_packets)
        if self._paused_buffer.maxlen != new_cap:
            self._paused_buffer = deque(self._paused_buffer, maxlen=new_cap)

    def refresh_interfaces(self) -> None:
        """Re-enumerate local network interfaces and check Npcap readiness."""
        ready, readiness_msg = self._interface_manager.check_capture_readiness()
        self._interfaces = self._interface_manager.list_interfaces(refresh=True)

        previous_net_name = self._current_interface().network_name if self._current_interface() else None

        self._iface_combo.blockSignals(True)
        self._iface_combo.clear()
        for iface in self._interfaces:
            self._iface_combo.addItem(iface.display_label, iface.network_name)

        if previous_net_name:
            idx = self._iface_combo.findData(previous_net_name)
            if idx >= 0:
                self._iface_combo.setCurrentIndex(idx)
        self._iface_combo.blockSignals(False)

        self._on_interface_selected()

        if not ready:
            self._show_notice(readiness_msg)
        elif not self._interfaces:
            self._show_notice(
                "No capture interfaces were detected. Ensure Npcap is installed and your adapter is enabled."
            )
        else:
            self._clear_notice()

    def _current_interface(self) -> NetworkInterfaceInfo | None:
        idx = self._iface_combo.currentIndex()
        if 0 <= idx < len(self._interfaces):
            return self._interfaces[idx]
        return None

    def _on_interface_selected(self) -> None:
        iface = self._current_interface()
        if iface is None:
            self._iface_detail_label.setText("Adapter details: No interface available")
            self.interface_changed.emit("None")
        else:
            ips = ", ".join(iface.ip_addresses) if iface.ip_addresses else "No IP assigned"
            mac_text = iface.mac or "N/A"
            self._iface_detail_label.setText(
                f"Type: {iface.adapter_type}  •  MAC: {mac_text}  •  IP(s): {ips}"
            )
            self.interface_changed.emit(iface.name)
        self._update_controls_state()

    def start_capture(self) -> None:
        """Start background packet capture on the currently selected interface."""
        iface = self._current_interface()
        if iface is None:
            QMessageBox.warning(self, "No Interface", "Please select a valid network interface before starting capture.")
            return

        ready, readiness_msg = self._interface_manager.check_capture_readiness()
        if not ready:
            self._show_notice(readiness_msg)
            QMessageBox.warning(self, "Capture Unavailable", readiness_msg)
            return

        self._clear_notice()
        try:
            self._engine.start(iface)
        except Exception as exc:
            err_msg = str(exc)
            self._show_notice(err_msg)
            self.status_changed.emit("Error")
            QMessageBox.critical(self, "Capture Error", err_msg)
            self._update_controls_state()
            return

        self._poll_timer.start()
        self.status_changed.emit("Capturing")
        self._update_controls_state()
        self._emit_stats()

    def stop_capture(self) -> None:
        """Stop the active packet capture and flush any pending display batch."""
        self._poll_timer.stop()
        self._engine.stop()

        # Flush remaining packets into table
        self._flush_paused_buffer()
        remaining = self._engine.drain_packets(max_items=5000)
        if remaining:
            self._table_model.append_packets(remaining)

        self.status_changed.emit("Idle")
        self._update_controls_state()
        self._emit_stats()

    def toggle_pause_display(self) -> None:
        """Pause or resume packet table display updates without dropping capture."""
        if not self._engine.is_running:
            return

        next_paused = not self._engine.is_display_paused
        self._engine.set_display_paused(next_paused)
        if not next_paused:
            self._flush_paused_buffer()
            self.status_changed.emit("Capturing")
        else:
            self.status_changed.emit("Display Paused")
        self._update_controls_state()

    def clear_session(self) -> None:
        """Clear captured table rows and reset session counters when idle."""
        if self._engine.is_running:
            QMessageBox.information(self, "Capture Active", "Stop the active capture before clearing the session.")
            return

        if self._table_model.rowCount() > 0:
            reply = QMessageBox.question(
                self,
                "Clear Captured Packets",
                "Clear all captured packets and reset session statistics?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        self._engine.reset_session()
        self._paused_buffer.clear()
        self._table_model.clear()
        self._clear_notice()
        self.status_changed.emit("Idle")
        self._emit_stats()
        self._update_controls_state()

    def _on_poll_tick(self) -> None:
        """Drain bounded queue batch and update UI table + real-time stats."""
        runtime_err = self._engine.check_runtime_error()
        if runtime_err is not None:
            self._poll_timer.stop()
            self._show_notice(runtime_err)
            self.status_changed.emit("Error")
            self._update_controls_state()
            self._emit_stats()
            return

        batch = self._engine.drain_packets(max_items=500)
        if batch:
            if self._engine.is_display_paused:
                self._paused_buffer.extend(batch)
            else:
                self._table_model.append_packets(batch)
                if self._autoscroll_chk.isChecked():
                    self._table_view.scrollToBottom()

        self._emit_stats()
        if not self._engine.is_running:
            self._poll_timer.stop()
            self.status_changed.emit("Idle")
            self._update_controls_state()

    def _flush_paused_buffer(self) -> None:
        if not self._paused_buffer:
            return
        buffered = list(self._paused_buffer)
        self._paused_buffer.clear()
        self._table_model.append_packets(buffered)
        if self._autoscroll_chk.isChecked():
            self._table_view.scrollToBottom()

    def _emit_stats(self) -> None:
        stats: CaptureStats = self._engine.get_stats()
        self._stat_packets.setText(f"Packets: {stats.total_packets:,}")
        self._stat_bytes.setText(f"Bytes: {format_bytes(stats.total_bytes)}")
        self._stat_rate.setText(
            f"Rate: {stats.packets_per_sec:.1f} pkt/s • {format_throughput(stats.bytes_per_sec)}"
        )
        self._stat_direction.setText(f"In: {stats.incoming_packets:,} • Out: {stats.outgoing_packets:,}")
        if stats.dropped_packets > 0:
            self._stat_drops.setText(f"Queue drops: {stats.dropped_packets:,}")
        elif self._engine.is_display_paused and self._paused_buffer:
            self._stat_drops.setText(f"Display buffered: {len(self._paused_buffer):,}")
        else:
            self._stat_drops.setText("")

        self.stats_updated.emit(stats)

    def _update_controls_state(self) -> None:
        running = self._engine.is_running
        paused = self._engine.is_display_paused
        has_iface = self._current_interface() is not None

        self._iface_combo.setEnabled(not running)
        self._refresh_btn.setEnabled(not running)
        self._start_btn.setEnabled((not running) and has_iface)
        self._stop_btn.setEnabled(running)
        self._pause_btn.setEnabled(running)
        self._pause_btn.setText("Resume Display" if paused else "Pause Display")
        self._clear_btn.setEnabled((not running) and (self._table_model.rowCount() > 0))

    def _show_notice(self, message: str) -> None:
        self._notice_banner.setText(message)
        self._notice_banner.setVisible(True)

    def _clear_notice(self) -> None:
        self._notice_banner.clear()
        self._notice_banner.setVisible(False)

    def shutdown(self) -> None:
        """Stop polling and terminate any active capture safely during app exit."""
        self._poll_timer.stop()
        self._engine.stop()
