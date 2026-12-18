"""Dashboard view displaying genuine empty-state telemetry and system readiness."""

from __future__ import annotations

import platform
import sys
from pathlib import Path

from PySide6 import __version__ as PYSIDE_VERSION
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from engine.capture_engine import CaptureStats
from engine.formatters import format_bytes, format_throughput
from engine.interface_manager import InterfaceManager


def _create_stat_card(
    label_text: str,
    value_text: str,
    detail_text: str,
) -> tuple[QFrame, QLabel, QLabel]:
    """Create a summary metric card returning the card frame, value label, and detail label."""
    card = QFrame()
    card.setObjectName("Card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(18, 16, 18, 16)
    layout.setSpacing(6)

    label = QLabel(label_text)
    label.setObjectName("StatLabel")

    value = QLabel(value_text)
    value.setObjectName("StatValue")

    detail = QLabel(detail_text)
    detail.setObjectName("MutedText")
    detail.setWordWrap(True)

    layout.addWidget(label)
    layout.addWidget(value)
    layout.addWidget(detail)
    return card, value, detail


class DashboardView(QWidget):
    """Overview dashboard showing live/offline session state without fabricated data."""

    def __init__(self, db_path: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._db_path = db_path
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(20)

        # Page header
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(4)
        title = QLabel("Dashboard")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Real-time and offline traffic summary. All counters remain zero until a "
            "capture session starts or a PCAP file is loaded."
        )
        subtitle.setObjectName("MutedText")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_row.addLayout(title_box)
        header_row.addStretch(1)
        layout.addLayout(header_row)

        # Genuine empty-state metric cards (0 / -- until real packets exist)
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(14)

        card_status, self._status_value, self._status_detail = _create_stat_card(
            "CAPTURE STATUS",
            "Idle",
            "No live capture running and no PCAP file loaded.",
        )
        card_iface, self._iface_value, self._iface_detail = _create_stat_card(
            "SELECTED INTERFACE",
            "None",
            "Select an adapter in Live Capture to begin monitoring.",
        )
        card_packets, self._packets_value, self._packets_detail = _create_stat_card(
            "TOTAL PACKETS",
            "0",
            "Counts only actual captured or imported packets.",
        )
        card_bytes, self._bytes_value, self._bytes_detail = _create_stat_card(
            "TOTAL BYTES",
            "0 B",
            "Throughput: -- (no active session).",
        )

        metrics_grid.addWidget(card_status, 0, 0)
        metrics_grid.addWidget(card_iface, 0, 1)
        metrics_grid.addWidget(card_packets, 0, 2)
        metrics_grid.addWidget(card_bytes, 0, 3)
        layout.addLayout(metrics_grid)

        # Empty-state session panel + System Environment Readiness
        bottom_grid = QGridLayout()
        bottom_grid.setSpacing(14)

        session_card = QFrame()
        session_card.setObjectName("Card")
        session_layout = QVBoxLayout(session_card)
        session_layout.setContentsMargins(20, 18, 20, 18)
        session_layout.setSpacing(10)

        session_title = QLabel("Active Session Overview")
        session_title.setObjectName("SectionTitle")
        session_layout.addWidget(session_title)

        self._session_summary_label = QLabel(
            "No capture session or PCAP file is currently open.\n\n"
            "• Open Live Capture to select a network interface and inspect real-time traffic.\n"
            "• Open Traffic Analytics for protocol distribution, traffic over time, top IPs, and packet-size charts.\n"
            "• Open IP & Connections for observed endpoints, ports, and TCP/UDP flows.\n"
            "• This application never generates simulated packets or placeholder statistics."
        )
        self._session_summary_label.setWordWrap(True)
        self._session_summary_label.setObjectName("MutedText")
        session_layout.addWidget(self._session_summary_label)
        session_layout.addStretch(1)

        env_card = QFrame()
        env_card.setObjectName("Card")
        env_layout = QVBoxLayout(env_card)
        env_layout.setContentsMargins(20, 18, 20, 18)
        env_layout.setSpacing(10)

        env_title = QLabel("Environment Readiness")
        env_title.setObjectName("SectionTitle")
        env_layout.addWidget(env_title)

        capture_ready, _ = InterfaceManager().check_capture_readiness()
        npcap_installed = Path(r"C:\Windows\System32\Npcap").exists()
        if capture_ready:
            npcap_text = "Ready (Npcap + Scapy active)"
        elif npcap_installed:
            npcap_text = "Driver present (Scapy pcap disabled)"
        else:
            npcap_text = "Not detected"
        db_text = f"Ready ({self._db_path.name})" if self._db_path.exists() else "Pending"

        checks = [
            ("Operating System", f"{platform.system()} {platform.release()}"),
            ("Python Runtime", sys.version.split()[0]),
            ("GUI Framework", f"PySide6 {PYSIDE_VERSION}"),
            ("Capture Engine", npcap_text),
            ("SQLite Storage", db_text),
        ]

        for label_text, status_text in checks:
            row = QHBoxLayout()
            k = QLabel(label_text)
            k.setObjectName("MutedText")
            v = QLabel(status_text)
            v.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(k)
            row.addStretch(1)
            row.addWidget(v)
            env_layout.addLayout(row)

        env_layout.addStretch(1)

        bottom_grid.addWidget(session_card, 0, 0)
        bottom_grid.addWidget(env_card, 0, 1)
        bottom_grid.setColumnStretch(0, 3)
        bottom_grid.setColumnStretch(1, 2)
        layout.addLayout(bottom_grid)

        layout.addStretch(1)
        scroll.setWidget(content)
        outer.addWidget(scroll)

    def update_selected_interface(self, interface_name: str) -> None:
        """Update the selected interface metric card from LiveCaptureView."""
        self._iface_value.setText(interface_name or "None")
        if interface_name and interface_name != "None":
            self._iface_detail.setText("Selected in Live Capture.")
        else:
            self._iface_detail.setText("Select an adapter in Live Capture to begin monitoring.")

    def update_live_stats(self, stats: CaptureStats) -> None:
        """Update dashboard cards strictly from real CaptureStats."""
        if stats.is_running:
            status_text = "Display Paused" if stats.is_display_paused else "Capturing"
            status_detail = f"Elapsed: {stats.elapsed_seconds:.1f}s on {stats.interface_name}."
        elif stats.total_packets > 0:
            status_text = "Stopped"
            status_detail = f"Captured {stats.total_packets:,} packets in {stats.elapsed_seconds:.1f}s."
        else:
            status_text = "Idle"
            status_detail = "No live capture running and no PCAP file loaded."

        self._status_value.setText(status_text)
        self._status_detail.setText(status_detail)

        if stats.interface_name and stats.interface_name != "None":
            self._iface_value.setText(stats.interface_name)

        self._packets_value.setText(f"{stats.total_packets:,}")
        if stats.total_packets > 0:
            self._packets_detail.setText(
                f"In: {stats.incoming_packets:,} • Out: {stats.outgoing_packets:,} • Rate: {stats.packets_per_sec:.1f} pkt/s"
            )
        else:
            self._packets_detail.setText("Counts only actual captured or imported packets.")

        self._bytes_value.setText(format_bytes(stats.total_bytes))
        if stats.total_packets > 0:
            rate_str = format_throughput(stats.bytes_per_sec) if stats.is_running else "-- (stopped)"
            self._bytes_detail.setText(f"Throughput: {rate_str}")
            self._session_summary_label.setText(
                f"Interface: {stats.interface_name}\n"
                f"Total Packets: {stats.total_packets:,} ({format_bytes(stats.total_bytes)})\n"
                f"Incoming: {stats.incoming_packets:,} packets ({format_bytes(stats.incoming_bytes)})\n"
                f"Outgoing: {stats.outgoing_packets:,} packets ({format_bytes(stats.outgoing_bytes)})\n"
                f"Queue Drops: {stats.dropped_packets:,}"
            )
        else:
            self._bytes_detail.setText("Throughput: -- (no active session).")
            self._session_summary_label.setText(
                "No capture session or PCAP file is currently open.\n\n"
                "• Open Live Capture to select a network interface and inspect real-time traffic.\n"
                "• Open Traffic Analytics for protocol distribution, traffic over time, top IPs, and packet-size charts.\n"
                "• Open IP & Connections for observed endpoints, ports, and TCP/UDP flows.\n"
                "• This application never generates simulated packets or placeholder statistics."
            )
