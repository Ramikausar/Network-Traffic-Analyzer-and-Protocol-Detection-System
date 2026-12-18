"""IP & Connection Analysis view: observed endpoints, ports, and TCP/UDP flows."""

from __future__ import annotations

import math
import time
from datetime import datetime
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from engine.formatters import format_bytes
from engine.ip_connection_analyzer import (
    EndpointStat,
    IpConnectionReport,
    ObservedFlow,
    analyze_ip_connections,
)
from ui.capture.packet_table_model import PacketTableModel

# Tables render at most this many ranked rows to stay responsive on huge captures.
DISPLAY_ROW_LIMIT = 500


def _make_metric_card(title: str, initial_value: str, detail: str) -> tuple[QFrame, QLabel, QLabel]:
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
    return card, val, det


class IpConnectionsView(QWidget):
    """Displays real endpoint/port statistics and observed TCP/UDP flows with honest labels."""

    def __init__(self, packet_model: PacketTableModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._model = packet_model
        self._report: IpConnectionReport | None = None
        self._last_packet_count = -1
        self._last_refresh_monotonic: float | None = None
        self._mono_font = QFont("Consolas", 9)

        self._build_ui()
        self.refresh_analysis()

    # ------------------------------------------------------------------ UI build
    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # Header
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(4)
        title = QLabel("IP & Connection Analysis")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Endpoints, ports, packet/byte totals, and observed TCP/UDP flows are computed strictly from "
            "packets currently retained in the capture table. Flow state labels are inferred from captured "
            "TCP flags only — actual operating-system connection state is never queried."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        refresh_btn = QPushButton("Refresh Analysis")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setToolTip("Recompute endpoints and observed flows from the packets currently retained in memory.")
        refresh_btn.clicked.connect(self.refresh_analysis)

        header_row.addLayout(title_box, 1)
        header_row.addWidget(refresh_btn, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header_row)

        # Metric cards (3 x 2)
        grid = QGridLayout()
        grid.setSpacing(14)
        card_ep, self._endpoints_val, self._endpoints_detail = _make_metric_card(
            "UNIQUE ENDPOINTS",
            "0",
            "Source IPs: 0 • Destination IPs: 0",
        )
        card_flows, self._flows_val, self._flows_detail = _make_metric_card(
            "OBSERVED FLOWS",
            "0",
            "TCP flows: 0 • UDP datagram exchanges: 0",
        )
        card_tcp, self._tcp_val, self._tcp_detail = _make_metric_card(
            "TCP PACKETS",
            "0",
            "TCP segments observed in retained packets.",
        )
        card_udp, self._udp_val, self._udp_detail = _make_metric_card(
            "UDP PACKETS",
            "0",
            "UDP datagrams observed in retained packets.",
        )
        card_unflowed, self._unflowed_val, self._unflowed_detail = _make_metric_card(
            "NOT IN TRACKED FLOWS",
            "0",
            "Packets outside grouped TCP/UDP flows.",
        )
        card_span, self._span_val, self._span_detail = _make_metric_card(
            "OBSERVED PACKET SPAN",
            "0.00 s",
            "Last minus first retained packet timestamp; not a connection duration.",
        )
        cards = (card_ep, card_flows, card_tcp, card_udp, card_unflowed, card_span)
        for idx, card in enumerate(cards):
            grid.addWidget(card, idx // 3, idx % 3)
        layout.addLayout(grid)

        # Filter card
        filter_card = QFrame()
        filter_card.setObjectName("Card")
        filter_layout = QVBoxLayout(filter_card)
        filter_layout.setContentsMargins(16, 14, 16, 14)
        filter_layout.setSpacing(8)

        filter_title = QLabel("Endpoint & Flow Filters")
        filter_title.setObjectName("SectionTitle")
        filter_layout.addWidget(filter_title)

        self._filter_edit = QLineEdit()
        self._filter_edit.setPlaceholderText("Endpoint IP substring (e.g. 192.168.1.10)")
        self._filter_edit.setClearButtonEnabled(True)
        self._filter_edit.setToolTip(
            "Case-insensitive substring match against valid observed IP addresses. "
            "Applies to the endpoint table and to flow endpoints."
        )

        self._role_combo = QComboBox()
        self._role_combo.addItem("Any role", "any")
        self._role_combo.addItem("Source IPs only", "source")
        self._role_combo.addItem("Destination IPs only", "destination")
        self._role_combo.setToolTip(
            "Filters the endpoint list to IPs observed as source or destination, and chooses which "
            "flow side an IP filter matches (A = first observed sender, B = first observed receiver)."
        )

        self._transport_combo = QComboBox()
        self._transport_combo.addItem("All transports", "all")
        self._transport_combo.addItem("TCP only", "TCP")
        self._transport_combo.addItem("UDP only", "UDP")
        self._transport_combo.setToolTip("Restricts the observed-flows table to TCP or UDP traffic.")

        self._clear_btn = QPushButton("Clear Filters")
        self._clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._clear_btn.setToolTip("Reset endpoint, role, and transport filters.")
        self._clear_btn.clicked.connect(self.clear_filters)

        controls_row = QHBoxLayout()
        controls_row.setContentsMargins(0, 0, 0, 0)
        controls_row.setSpacing(12)
        controls_row.addWidget(self._make_field("ENDPOINT IP MATCH", self._filter_edit), 2)
        controls_row.addWidget(self._make_field("ENDPOINT ROLE", self._role_combo), 1)
        controls_row.addWidget(self._make_field("FLOW TRANSPORT", self._transport_combo), 1)
        controls_row.addWidget(self._clear_btn, 0, Qt.AlignmentFlag.AlignBottom)
        filter_layout.addLayout(controls_row)

        self._filter_status = QLabel("No packets retained yet.")
        self._filter_status.setObjectName("MutedText")
        self._filter_status.setWordWrap(True)
        filter_layout.addWidget(self._filter_status)

        filter_hint = QLabel(
            "Endpoint match is a case-insensitive IP substring. Endpoint role filters the endpoint list "
            "(source = packets sent by that IP; destination = packets received by that IP) and selects the "
            "flow side matched when an IP filter is entered. Transport filter applies to observed flows only. "
            "Double-click an endpoint row to filter by its IP."
        )
        filter_hint.setObjectName("MutedText")
        filter_hint.setWordWrap(True)
        filter_layout.addWidget(filter_hint)
        layout.addWidget(filter_card)

        # Endpoints card
        endpoints_card = QFrame()
        endpoints_card.setObjectName("Card")
        endpoints_layout = QVBoxLayout(endpoints_card)
        endpoints_layout.setContentsMargins(16, 14, 16, 14)
        endpoints_layout.setSpacing(8)

        endpoints_title = QLabel("Frequently Communicating Endpoints (Ranked by Total Packets)")
        endpoints_title.setObjectName("SectionTitle")
        self._endpoints_subtitle = QLabel(
            "Unique valid IP endpoints with packets sent/received, byte totals, observed source/destination "
            "ports, transports, and first/last observed timestamps. Total = source + destination appearances."
        )
        self._endpoints_subtitle.setObjectName("MutedText")
        self._endpoints_subtitle.setWordWrap(True)
        self._endpoints_empty = QLabel()
        self._endpoints_empty.setObjectName("InfoChip")
        self._endpoints_empty.setWordWrap(True)

        self._endpoints_table = QTableWidget(0, 13)
        self._endpoints_table.setHorizontalHeaderLabels(
            [
                "IP Address",
                "Ver",
                "Sent Pkts",
                "Sent Bytes",
                "Recv. Pkts",
                "Recv. Bytes",
                "Total Pkts",
                "Total Bytes",
                "Source Ports Observed",
                "Destination Ports Observed",
                "Transports",
                "First Seen",
                "Last Seen",
            ]
        )
        self._configure_table(self._endpoints_table, min_height=230)
        self._endpoints_table.cellDoubleClicked.connect(self._on_endpoint_double_clicked)

        endpoints_layout.addWidget(endpoints_title)
        endpoints_layout.addWidget(self._endpoints_subtitle)
        endpoints_layout.addWidget(self._endpoints_empty)
        endpoints_layout.addWidget(self._endpoints_table)
        layout.addWidget(endpoints_card)

        # Observed flows card
        flows_card = QFrame()
        flows_card.setObjectName("Card")
        flows_layout = QVBoxLayout(flows_card)
        flows_layout.setContentsMargins(16, 14, 16, 14)
        flows_layout.setSpacing(8)

        flows_title = QLabel("Observed Flows (TCP & UDP)")
        flows_title.setObjectName("SectionTitle")
        self._flows_subtitle = QLabel(
            "Bidirectional TCP segments and UDP datagrams grouped by transport + endpoint/port pair, ranked "
            "by packet count. Endpoint A is the source of the first packet observed in that flow and Endpoint B "
            "is its destination. “Observed” labels describe captured packets only; “Inferred” labels are derived "
            "from captured TCP flags — actual OS connection state is not queried. UDP has no connection state."
        )
        self._flows_subtitle.setObjectName("MutedText")
        self._flows_subtitle.setWordWrap(True)
        self._flows_empty = QLabel()
        self._flows_empty.setObjectName("InfoChip")
        self._flows_empty.setWordWrap(True)

        self._flows_table = QTableWidget(0, 12)
        self._flows_table.setHorizontalHeaderLabels(
            [
                "Transport",
                "Endpoint A (First Observed Sender)",
                "Endpoint B (First Observed Receiver)",
                "Pkts A→B / B→A",
                "Bytes A→B / B→A",
                "Total Pkts",
                "Total Bytes",
                "First Seen",
                "Last Seen",
                "Observed Span (s)",
                "TCP Flags Observed",
                "Observed / Inferred State",
            ]
        )
        self._configure_table(self._flows_table, min_height=240)

        flows_layout.addWidget(flows_title)
        flows_layout.addWidget(self._flows_subtitle)
        flows_layout.addWidget(self._flows_empty)
        flows_layout.addWidget(self._flows_table)
        layout.addWidget(flows_card)

        layout.addStretch(1)
        scroll.setWidget(content)
        outer.addWidget(scroll)

        # Live filter interactions (report guard makes early signals harmless).
        self._filter_edit.textChanged.connect(self._apply_filters)
        self._role_combo.currentIndexChanged.connect(self._apply_filters)
        self._transport_combo.currentIndexChanged.connect(self._apply_filters)

    @staticmethod
    def _make_field(label_text: str, widget: QWidget) -> QWidget:
        box = QWidget()
        box_layout = QVBoxLayout(box)
        box_layout.setContentsMargins(0, 0, 0, 0)
        box_layout.setSpacing(4)
        label = QLabel(label_text)
        label.setObjectName("StatLabel")
        box_layout.addWidget(label)
        box_layout.addWidget(widget)
        return box

    def _configure_table(self, table: QTableWidget, *, min_height: int) -> None:
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setSortingEnabled(False)
        table.setMinimumHeight(min_height)
        table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(True)

    # ------------------------------------------------------------------ Refresh
    def refresh_analysis(self) -> None:
        """Recompute endpoint/flow report from retained packets and reapply current filters."""
        packets = self._model.all_packets()
        report = analyze_ip_connections(packets)
        self._report = report
        self._last_packet_count = self._model.rowCount()
        self._last_refresh_monotonic = time.monotonic()

        self._update_cards(report)
        self._set_filters_enabled(not report.is_empty)
        self._apply_filters()

    def refresh_if_changed(self) -> None:
        """Throttled auto-refresh used while live capture updates are arriving."""
        current_count = self._model.rowCount()
        if current_count == self._last_packet_count:
            return
        now = time.monotonic()
        if self._last_refresh_monotonic is not None and (now - self._last_refresh_monotonic) < 1.0:
            return
        self.refresh_analysis()

    def clear_filters(self) -> None:
        """Reset all endpoint/flow filters and re-render tables from the cached report."""
        widgets = (self._filter_edit, self._role_combo, self._transport_combo)
        for widget in widgets:
            widget.blockSignals(True)
        self._filter_edit.clear()
        self._role_combo.setCurrentIndex(0)
        self._transport_combo.setCurrentIndex(0)
        for widget in widgets:
            widget.blockSignals(False)
        self._apply_filters()

    def _set_filters_enabled(self, enabled: bool) -> None:
        for widget in (self._filter_edit, self._role_combo, self._transport_combo, self._clear_btn):
            widget.setEnabled(enabled)

    def _update_cards(self, report: IpConnectionReport) -> None:
        if report.is_empty:
            self._endpoints_val.setText("0")
            self._endpoints_detail.setText("Source IPs: 0 • Destination IPs: 0")
            self._flows_val.setText("0")
            self._flows_detail.setText("TCP flows: 0 • UDP datagram exchanges: 0")
            self._tcp_val.setText("0")
            self._tcp_detail.setText("No packets analyzed yet.")
            self._udp_val.setText("0")
            self._udp_detail.setText("No packets analyzed yet.")
            self._unflowed_val.setText("0")
            self._unflowed_detail.setText("Packets outside grouped TCP/UDP flows.")
            self._span_val.setText("0.00 s")
            self._span_detail.setText(
                "Last minus first retained packet timestamp; not a connection duration."
            )
            return

        self._endpoints_val.setText(f"{report.unique_endpoints:,}")
        self._endpoints_detail.setText(
            f"Source IPs: {report.unique_source_ips:,} • Destination IPs: {report.unique_destination_ips:,}"
        )
        self._flows_val.setText(f"{len(report.flows):,}")
        self._flows_detail.setText(
            f"TCP flows: {report.tcp_flow_count:,} • UDP datagram exchanges: {report.udp_flow_count:,}"
        )
        self._tcp_val.setText(f"{report.tcp_packets:,}")
        self._tcp_detail.setText(f"{format_bytes(report.tcp_bytes)} observed across TCP segments.")
        self._udp_val.setText(f"{report.udp_packets:,}")
        self._udp_detail.setText(f"{format_bytes(report.udp_bytes)} observed across UDP datagrams.")
        self._unflowed_val.setText(f"{report.non_flow_packets:,}")
        if report.non_flow_packets == 0:
            self._unflowed_detail.setText("All retained packets were grouped into observed TCP/UDP flows.")
        else:
            self._unflowed_detail.setText(
                "Not grouped into TCP/UDP flows (e.g., ICMP, ARP, non-IP, or missing endpoint/port data)."
            )
        self._span_val.setText(f"{report.observed_span_seconds:.2f} s")
        if report.total_packets > 1 and report.observed_span_seconds > 0.0:
            self._span_detail.setText(
                "Last minus first retained packet timestamp; not a connection duration."
            )
        else:
            self._span_detail.setText(
                "Requires at least two retained packets with different timestamps."
            )

    # ------------------------------------------------------------------ Filtering & rendering
    def _apply_filters(self, *_args: object) -> None:
        report = self._report
        if report is None:
            return

        query = self._filter_edit.text().strip().lower()
        role = str(self._role_combo.currentData() or "any")
        transport_filter = str(self._transport_combo.currentData() or "all")

        matched_endpoints: list[EndpointStat] = []
        for ep in report.endpoints:
            if query and query not in ep.ip.lower():
                continue
            if role == "source" and ep.packets_sent == 0:
                continue
            if role == "destination" and ep.packets_received == 0:
                continue
            matched_endpoints.append(ep)

        matched_flows: list[ObservedFlow] = []
        for flow in report.flows:
            if transport_filter != "all" and flow.transport != transport_filter:
                continue
            if query:
                ep_a = flow.endpoint_a_ip.lower()
                ep_b = flow.endpoint_b_ip.lower()
                if role == "source" and query not in ep_a:
                    continue
                if role == "destination" and query not in ep_b:
                    continue
                if role == "any" and query not in ep_a and query not in ep_b:
                    continue
            matched_flows.append(flow)

        shown_endpoints = matched_endpoints[:DISPLAY_ROW_LIMIT]
        shown_flows = matched_flows[:DISPLAY_ROW_LIMIT]
        self._populate_endpoints(shown_endpoints)
        self._populate_flows(shown_flows)

        # Endpoint table/empty state visibility
        if not shown_endpoints:
            self._endpoints_table.setVisible(False)
            self._endpoints_empty.setVisible(True)
            if report.is_empty:
                self._endpoints_empty.setText(
                    "No packets available yet. Start a live capture to analyze IP endpoints, ports, and traffic."
                )
            elif not report.endpoints:
                self._endpoints_empty.setText(
                    "No valid IP source or destination addresses were found in the retained packets."
                )
            else:
                self._endpoints_empty.setText("No endpoints match the current filter.")
        else:
            self._endpoints_empty.setVisible(False)
            self._endpoints_table.setVisible(True)

        # Flow table/empty state visibility
        if not shown_flows:
            self._flows_table.setVisible(False)
            self._flows_empty.setVisible(True)
            if report.is_empty:
                self._flows_empty.setText(
                    "No observed flows yet. TCP and UDP traffic between valid IP endpoints will appear here."
                )
            elif not report.flows:
                self._flows_empty.setText(
                    "No TCP or UDP flows with valid IP endpoints and ports were observed. "
                    "Other decoded traffic (e.g., ICMP or ARP) still appears in the endpoint table."
                )
            else:
                self._flows_empty.setText("No observed flows match the current filter.")
        else:
            self._flows_empty.setVisible(False)
            self._flows_table.setVisible(True)

        # Status line
        total_endpoints = len(report.endpoints)
        total_flows = len(report.flows)
        filters_active = bool(query) or role != "any" or transport_filter != "all"
        if report.is_empty:
            self._filter_status.setText("No packets retained yet — endpoint and flow tables are empty.")
            return
        if filters_active:
            status = (
                f"Filter active — endpoints: {len(matched_endpoints):,} of {total_endpoints:,}; "
                f"observed flows: {len(matched_flows):,} of {total_flows:,}."
            )
            if len(matched_endpoints) > DISPLAY_ROW_LIMIT:
                status += f" Showing first {DISPLAY_ROW_LIMIT:,} ranked endpoints."
            if len(matched_flows) > DISPLAY_ROW_LIMIT:
                status += f" Showing first {DISPLAY_ROW_LIMIT:,} ranked flows."
            self._filter_status.setText(status)
        else:
            status = (
                f"Showing {total_endpoints:,} endpoint(s) and {total_flows:,} observed flow(s) "
                f"from {report.total_packets:,} retained packet(s)."
            )
            if total_endpoints > DISPLAY_ROW_LIMIT or total_flows > DISPLAY_ROW_LIMIT:
                status += f" Tables show at most the first {DISPLAY_ROW_LIMIT:,} ranked rows per section."
            self._filter_status.setText(status)

    def _on_endpoint_double_clicked(self, row: int, _column: int) -> None:
        item = self._endpoints_table.item(row, 0)
        if item is not None:
            self._filter_edit.setText(item.text())

    def _populate_endpoints(self, rows: list[EndpointStat]) -> None:
        table = self._endpoints_table
        table.setRowCount(len(rows))
        right_cols = {1, 2, 3, 4, 5, 6, 7}
        mono_cols = {0, 8, 9, 10, 11, 12}
        for row_idx, ep in enumerate(rows):
            values = (
                ep.ip,
                str(ep.ip_version),
                f"{ep.packets_sent:,}",
                format_bytes(ep.bytes_sent),
                f"{ep.packets_received:,}",
                format_bytes(ep.bytes_received),
                f"{ep.total_packets:,}",
                format_bytes(ep.total_bytes),
                self._format_ports(ep.source_ports),
                self._format_ports(ep.destination_ports),
                ", ".join(ep.transports) or "—",
                self._format_timestamp(ep.first_seen),
                self._format_timestamp(ep.last_seen),
            )
            for col_idx, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col_idx in right_cols:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                if col_idx in mono_cols:
                    item.setFont(self._mono_font)
                if col_idx == 0:
                    item.setToolTip("Valid IP address observed as a packet source and/or destination.")
                elif col_idx == 6:
                    item.setToolTip(
                        "Total packets = packets sent by this IP + packets received by this IP "
                        "(source/destination appearances)."
                    )
                elif col_idx == 8:
                    item.setToolTip("Distinct source ports observed when this IP was the packet source.")
                elif col_idx == 9:
                    item.setToolTip("Distinct destination ports observed when this IP was the packet destination.")
                elif col_idx in (11, 12):
                    item.setToolTip("First/last observed packet timestamp for this endpoint in retained packets.")
                table.setItem(row_idx, col_idx, item)

    def _populate_flows(self, rows: list[ObservedFlow]) -> None:
        table = self._flows_table
        table.setRowCount(len(rows))
        right_cols = {3, 4, 5, 6, 9}
        mono_cols = {1, 2, 7, 8, 10}
        for row_idx, flow in enumerate(rows):
            values = (
                flow.transport,
                flow.endpoint_a,
                flow.endpoint_b,
                f"{flow.a_to_b_packets:,} / {flow.b_to_a_packets:,}",
                f"{format_bytes(flow.a_to_b_bytes)} / {format_bytes(flow.b_to_a_bytes)}",
                f"{flow.packet_count:,}",
                format_bytes(flow.byte_count),
                self._format_timestamp(flow.first_seen),
                self._format_timestamp(flow.last_seen),
                f"{flow.observed_span_seconds:.2f}",
                ", ".join(flow.tcp_flags_observed) or "—",
                flow.state_label,
            )
            for col_idx, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col_idx in right_cols:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                if col_idx in mono_cols:
                    item.setFont(self._mono_font)
                if col_idx in (1, 2):
                    item.setToolTip(
                        "Orientation follows the first packet observed for this flow: "
                        "Endpoint A = first observed sender, Endpoint B = first observed receiver."
                    )
                elif col_idx == 9:
                    item.setToolTip(
                        "Last observed packet timestamp minus first observed packet timestamp for this flow. "
                        "0.00 s for a single packet. Not an OS connection duration."
                    )
                elif col_idx == 11:
                    if flow.state_is_inferred:
                        item.setToolTip(
                            "Inferred only from TCP flags observed in captured packets. "
                            "Actual operating-system connection state is not queried."
                        )
                    else:
                        item.setToolTip(
                            "Describes captured packets only. Actual operating-system connection state is not queried."
                        )
                table.setItem(row_idx, col_idx, item)

    @staticmethod
    def _format_ports(ports: tuple[int, ...], max_items: int = 10) -> str:
        if not ports:
            return "—"
        shown = ", ".join(str(port) for port in ports[:max_items])
        remaining = len(ports) - max_items
        if remaining > 0:
            return f"{shown} … (+{remaining} more)"
        return shown

    @staticmethod
    def _format_timestamp(epoch: float) -> str:
        if not math.isfinite(epoch):
            return "—"
        try:
            dt = datetime.fromtimestamp(epoch)
        except (OSError, OverflowError, ValueError):
            return "—"
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
