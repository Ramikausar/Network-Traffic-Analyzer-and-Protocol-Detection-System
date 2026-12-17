"""Protocol Analysis view showing verified protocol distribution vs. inferred port hints."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from engine.formatters import format_bytes
from engine.protocol_detector import ProtocolAnalysisReport, analyze_protocols
from ui.capture.packet_table_model import PacketTableModel


def _make_metric_card(title: str, initial_value: str, detail: str) -> tuple[QFrame, QLabel]:
    card = QFrame()
    card.setObjectName("Card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(16, 14, 16, 14)
    layout.setSpacing(4)

    lbl = QLabel(title)
    lbl.setObjectName("StatLabel")
    val = QLabel(initial_value)
    val.setObjectName("StatValue")
    det = QLabel(detail)
    det.setObjectName("MutedText")
    det.setWordWrap(True)

    layout.addWidget(lbl)
    layout.addWidget(val)
    layout.addWidget(det)
    return card, val


class ProtocolAnalysisView(QWidget):
    """Displays real protocol statistics, strictly separating Verified decoding from Inferred port hints."""

    def __init__(self, packet_model: PacketTableModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._model = packet_model
        self._build_ui()
        self.refresh_analysis()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(4)
        title = QLabel("Protocol Analysis")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Protocol breakdown computed strictly from captured packets. Port-based hints are kept separate from verified protocols."
        )
        subtitle.setObjectName("MutedText")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        refresh_btn = QPushButton("Refresh Analysis")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.clicked.connect(self.refresh_analysis)

        header_row.addLayout(title_box, 1)
        header_row.addWidget(refresh_btn)
        layout.addLayout(header_row)

        # Summary Cards
        grid = QGridLayout()
        grid.setSpacing(14)
        c1, self._total_val = _make_metric_card("ANALYZED PACKETS", "0", "Total retained packets analyzed.")
        c2, self._verified_val = _make_metric_card("VERIFIED", "0", "Confirmed by header or payload decoding.")
        c3, self._inferred_val = _make_metric_card(
            "INFERRED PORT HINTS", "0", "Estimated from port metadata only (not proof)."
        )
        c4, self._unknown_val = _make_metric_card(
            "UNKNOWN / NOT DECODED", "0", "Unsupported, truncated, or unidentifiable frames."
        )
        grid.addWidget(c1, 0, 0)
        grid.addWidget(c2, 0, 1)
        grid.addWidget(c3, 0, 2)
        grid.addWidget(c4, 0, 3)
        layout.addLayout(grid)

        self._empty_label = QLabel(
            "No packets captured yet. Start a live capture to compute verified protocol distribution."
        )
        self._empty_label.setObjectName("InfoChip")
        layout.addWidget(self._empty_label)

        # Verified Distribution Table
        dist_card = QFrame()
        dist_card.setObjectName("Card")
        dist_layout = QVBoxLayout(dist_card)
        dist_layout.setContentsMargins(16, 14, 16, 14)
        dist_layout.setSpacing(10)

        dist_title = QLabel("Protocol Distribution (Decoded Layers)")
        dist_title.setObjectName("SectionTitle")
        dist_layout.addWidget(dist_title)

        self._dist_table = QTableWidget(0, 7)
        self._dist_table.setHorizontalHeaderLabels(
            ["Protocol", "Layer", "Classification", "Packets", "Packet %", "Bytes", "Byte %"]
        )
        self._configure_table(self._dist_table)
        dist_layout.addWidget(self._dist_table)
        layout.addWidget(dist_card)

        # Inferred Hints Table
        hint_card = QFrame()
        hint_card.setObjectName("Card")
        hint_layout = QVBoxLayout(hint_card)
        hint_layout.setContentsMargins(16, 14, 16, 14)
        hint_layout.setSpacing(10)

        hint_title = QLabel("Inferred Application Hints (Port Metadata Only — Never Treated as Proof)")
        hint_title.setObjectName("SectionTitle")
        hint_layout.addWidget(hint_title)

        self._hint_table = QTableWidget(0, 5)
        self._hint_table.setHorizontalHeaderLabels(
            ["Inferred Protocol", "Verified Transport", "Packets", "Bytes", "Confidence Note"]
        )
        self._configure_table(self._hint_table)
        hint_layout.addWidget(self._hint_table)
        layout.addWidget(hint_card)

        layout.addStretch(1)
        scroll.setWidget(content)
        outer.addWidget(scroll)

    @staticmethod
    def _configure_table(table: QTableWidget) -> None:
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setMinimumHeight(210)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

    def refresh_analysis(self) -> None:
        """Recompute protocol statistics from the current packet model."""
        packets = self._model.all_packets()
        report: ProtocolAnalysisReport = analyze_protocols(packets)

        self._total_val.setText(f"{report.total_packets:,}")
        self._verified_val.setText(f"{report.verified_packets:,}")
        self._inferred_val.setText(f"{report.inferred_hint_packets:,}")
        self._unknown_val.setText(f"{(report.unknown_packets + report.not_decoded_packets):,}")
        self._empty_label.setVisible(report.total_packets == 0)

        self._dist_table.setRowCount(len(report.distribution))
        for row_idx, row in enumerate(report.distribution):
            values = (
                row.protocol,
                row.layer,
                row.confidence_summary,
                f"{row.packet_count:,}",
                f"{row.packet_percent:.1f}%",
                format_bytes(row.byte_count),
                f"{row.byte_percent:.1f}%",
            )
            for col_idx, val in enumerate(values):
                item = QTableWidgetItem(val)
                if col_idx in (3, 4, 5, 6):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self._dist_table.setItem(row_idx, col_idx, item)

        self._hint_table.setRowCount(len(report.inferred_hints))
        for row_idx, hint in enumerate(report.inferred_hints):
            values = (
                hint.inferred_protocol,
                hint.transport,
                f"{hint.packet_count:,}",
                format_bytes(hint.byte_count),
                "Inferred from port number only (payload not verified)",
            )
            for col_idx, val in enumerate(values):
                item = QTableWidgetItem(val)
                if col_idx in (2, 3):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self._hint_table.setItem(row_idx, col_idx, item)
