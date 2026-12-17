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
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)


def _create_stat_card(label_text: str, value_text: str, detail_text: str) -> tuple[QFrame, QLabel]:
    """Create a summary metric card returning the card frame and mutable value label."""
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
    return card, value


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

        card_status, _ = _create_stat_card(
            "CAPTURE STATUS",
            "Idle",
            "No live capture running and no PCAP file loaded.",
        )
        card_iface, _ = _create_stat_card(
            "SELECTED INTERFACE",
            "None",
            "Interface selection is scheduled for Phase 2.",
        )
        card_packets, _ = _create_stat_card(
            "TOTAL PACKETS",
            "0",
            "Counts only actual captured or imported packets.",
        )
        card_bytes, _ = _create_stat_card(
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

        empty_msg = QLabel(
            "No capture session or PCAP file is currently open.\n\n"
            "• Protocol distribution, recent traffic activity, and top endpoints will "
            "appear here automatically once packet capture (Phase 2) and analytics "
            "(Phase 4) are active.\n"
            "• This application never generates simulated packets or placeholder statistics."
        )
        empty_msg.setWordWrap(True)
        empty_msg.setObjectName("MutedText")
        session_layout.addWidget(empty_msg)
        session_layout.addStretch(1)

        env_card = QFrame()
        env_card.setObjectName("Card")
        env_layout = QVBoxLayout(env_card)
        env_layout.setContentsMargins(20, 18, 20, 18)
        env_layout.setSpacing(10)

        env_title = QLabel("Environment Readiness")
        env_title.setObjectName("SectionTitle")
        env_layout.addWidget(env_title)

        npcap_installed = Path(r"C:\Windows\System32\Npcap").exists()
        npcap_text = "Detected (C:\\Windows\\System32\\Npcap)" if npcap_installed else "Not detected"
        db_text = f"Ready ({self._db_path.name})" if self._db_path.exists() else "Pending"

        checks = [
            ("Operating System", f"{platform.system()} {platform.release()}"),
            ("Python Runtime", sys.version.split()[0]),
            ("GUI Framework", f"PySide6 {PYSIDE_VERSION}"),
            ("Npcap Driver", npcap_text),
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
