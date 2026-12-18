"""Traffic Analytics view with real-data metrics cards, PyQtGraph charts, and a protocol doughnut."""

from __future__ import annotations

import math
import time
from datetime import datetime
from typing import Any

import pyqtgraph as pg
from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.theme import ThemePalette, get_palette
from engine.formatters import format_bytes, format_throughput
from engine.traffic_analyzer import TrafficAnalyticsReport, analyze_traffic
from ui.capture.packet_table_model import PacketTableModel

_CHART_COLORS: tuple[str, ...] = (
    "#38BDF8",
    "#22C55E",
    "#F59E0B",
    "#EF4444",
    "#A855F7",
    "#14B8A6",
    "#F97316",
    "#EAB308",
    "#EC4899",
    "#6366F1",
    "#84CC16",
    "#06B6D4",
)


def _make_metric_card(title: str, initial_value: str, detail: str) -> tuple[QFrame, QLabel, QLabel]:
    """Create a summary metric card and return (card, value_label, detail_label)."""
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


class DonutChart(QWidget):
    """Lightweight doughnut chart painted with QPainter from real protocol counts."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._slices: list[tuple[str, int, float]] = []
        self._palette: ThemePalette = get_palette("dark")
        self.setMinimumHeight(260)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setToolTip("Protocol distribution computed from the detected protocol of each retained packet.")

    def set_data(self, slices: list[tuple[str, int, float]], palette: ThemePalette) -> None:
        """Set doughnut slices as (label, value, percent) tuples and repaint."""
        self._slices = list(slices)
        self._palette = palette
        self.update()

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        self.update()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802 - Qt method name
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        p = self._palette
        width = float(self.width())
        height = float(self.height())

        if not self._slices:
            painter.setPen(QColor(p.text_muted))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No protocol data yet")
            return

        total = sum(max(0, value) for _, value, _ in self._slices) or 1
        diameter = max(70.0, min(height - 26.0, width * 0.40, 205.0))
        ring_width = max(14.0, diameter * 0.14)
        left = 14.0
        top = (height - diameter) / 2.0
        arc_rect = QRectF(
            left + ring_width / 2.0,
            top + ring_width / 2.0,
            diameter - ring_width,
            diameter - ring_width,
        )

        start_angle = 90 * 16
        for idx, (label, value, pct) in enumerate(self._slices):
            span = -int(round((max(0, value) / total) * 360 * 16))
            pen = QPen(QColor(_CHART_COLORS[idx % len(_CHART_COLORS)]))
            pen.setWidthF(ring_width)
            pen.setCapStyle(Qt.PenCapStyle.FlatCap)
            painter.setPen(pen)
            painter.drawArc(arc_rect, start_angle, span)
            start_angle += span

        # Center total label
        center_rect = QRectF(left, top, diameter, diameter)
        number_font = QFont(self.font())
        number_font.setPointSize(14)
        number_font.setBold(True)
        painter.setFont(number_font)
        painter.setPen(QColor(p.text_primary))
        painter.drawText(center_rect.adjusted(0, -9, 0, -9), Qt.AlignmentFlag.AlignCenter, f"{total:,}")
        small_font = QFont(self.font())
        small_font.setPointSize(9)
        painter.setFont(small_font)
        painter.setPen(QColor(p.text_muted))
        painter.drawText(center_rect.adjusted(0, 13, 0, 13), Qt.AlignmentFlag.AlignCenter, "packets")

        # Legend entries on the right side of the doughnut
        legend_x = left + diameter + 22.0
        legend_right = width - 10.0
        available = max(0.0, legend_right - legend_x - 16.0)
        fm = QFontMetrics(small_font)
        row_height = 22.0
        legend_y = max(8.0, (height - len(self._slices) * row_height) / 2.0)
        for idx, (label, value, pct) in enumerate(self._slices):
            y = legend_y + idx * row_height
            color = QColor(_CHART_COLORS[idx % len(_CHART_COLORS)])
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(color)
            painter.drawRoundedRect(QRectF(legend_x, y + 5.0, 10.0, 10.0), 2.0, 2.0)
            text = f"{label}  {value:,} ({pct:.1f}%)"
            elided = fm.elidedText(text, Qt.TextElideMode.ElideRight, int(available)) if available > 10 else text
            painter.setPen(QColor(p.text_secondary))
            painter.drawText(
                QRectF(legend_x + 16.0, y, max(0.0, legend_right - legend_x - 16.0), row_height),
                int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                elided,
            )


class TrafficAnalyticsView(QWidget):
    """Displays real-data traffic metrics, distributions, charts, and top conversations."""

    def __init__(self, packet_model: PacketTableModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._model = packet_model
        self._palette: ThemePalette = get_palette("dark")
        self._last_report: TrafficAnalyticsReport | None = None
        self._last_packet_count = -1
        self._last_refresh_monotonic: float | None = None

        self._build_ui()
        self._apply_plot_theme()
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

        # Header + refresh control
        header_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(4)
        title = QLabel("Traffic Analytics")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Traffic metrics, distributions, and charts are computed strictly from packets currently retained "
            "in the capture table — never from simulated or sample data."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        refresh_btn = QPushButton("Refresh Analysis")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setToolTip("Recompute all analytics from the packets currently retained in memory.")
        refresh_btn.clicked.connect(self.refresh_analysis)

        header_row.addLayout(title_box, 1)
        header_row.addWidget(refresh_btn, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header_row)

        self._window_label = QLabel("No packets retained yet.")
        self._window_label.setObjectName("MutedText")
        self._window_label.setWordWrap(True)
        layout.addWidget(self._window_label)

        # Metric cards (4 x 2)
        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(14)

        card_packets, self._packets_val, self._packets_detail = _make_metric_card(
            "TOTAL PACKETS", "0", "Packets currently retained in the capture table."
        )
        card_bytes, self._bytes_val, self._bytes_detail = _make_metric_card(
            "TOTAL BYTES", "0 B", "No packets analyzed yet."
        )
        card_pps, self._pps_val, self._pps_detail = _make_metric_card(
            "PACKETS / SECOND", "0.00", "Computed from observed packet timestamps."
        )
        card_throughput, self._throughput_val, self._throughput_detail = _make_metric_card(
            "THROUGHPUT", "0 B/s", "Average over observed packet timestamps."
        )
        card_avg, self._avg_val, self._avg_detail = _make_metric_card(
            "AVG PACKET SIZE", "0 B", "Mean frame length of retained packets."
        )
        card_minmax, self._minmax_val, self._minmax_detail = _make_metric_card(
            "MIN / MAX SIZE", "—", "Smallest and largest observed frames."
        )
        card_transport, self._transport_val, self._transport_detail = _make_metric_card(
            "TCP VS UDP", "—", "Transport split by packet count."
        )
        card_direction, self._direction_val, self._direction_detail = _make_metric_card(
            "INCOMING / OUTGOING", "—", "Reliable direction from local adapter IPs."
        )

        for idx, card in enumerate(
            (card_packets, card_bytes, card_pps, card_throughput, card_avg, card_minmax, card_transport, card_direction)
        ):
            metrics_grid.addWidget(card, idx // 4, idx % 4)
        layout.addLayout(metrics_grid)

        # Genuine empty state (shown until real packets exist)
        self._empty_banner = QLabel(
            "No packets available yet. Start a live capture in Live Capture (or load a PCAP in Phase 7) "
            "to compute real traffic statistics and charts."
        )
        self._empty_banner.setObjectName("InfoChip")
        self._empty_banner.setWordWrap(True)
        layout.addWidget(self._empty_banner)

        # Charts container (hidden while empty)
        self._charts_container = QWidget()
        charts_grid = QGridLayout(self._charts_container)
        charts_grid.setContentsMargins(0, 0, 0, 0)
        charts_grid.setSpacing(14)
        charts_grid.setColumnStretch(0, 1)
        charts_grid.setColumnStretch(1, 1)

        self._protocol_chart = DonutChart()
        proto_card, self._protocol_subtitle = self._make_chart_card(
            "Protocol Distribution",
            "Packet share by detected protocol.",
            self._protocol_chart,
        )

        self._time_plot = self._create_plot()
        self._setup_time_plot()
        time_card, self._time_subtitle = self._make_chart_card(
            "Traffic Over Time",
            "Packets and bytes per time interval across the observed packet window.",
            self._time_plot,
        )

        self._src_plot = self._create_plot()
        src_card, self._src_subtitle = self._make_chart_card(
            "Top Source IPs",
            "Top source IP addresses by packet count.",
            self._src_plot,
        )

        self._dst_plot = self._create_plot()
        dst_card, self._dst_subtitle = self._make_chart_card(
            "Top Destination IPs",
            "Top destination IP addresses by packet count.",
            self._dst_plot,
        )

        self._transport_plot = self._create_plot()
        transport_card, self._transport_subtitle = self._make_chart_card(
            "TCP vs UDP",
            "Transport layer comparison from decoded packet layers.",
            self._transport_plot,
        )

        self._size_plot = self._create_plot()
        size_card, self._size_subtitle = self._make_chart_card(
            "Packet Size Distribution",
            "Packet count per fixed frame-size bucket.",
            self._size_plot,
        )

        charts_grid.addWidget(proto_card, 0, 0)
        charts_grid.addWidget(time_card, 0, 1)
        charts_grid.addWidget(src_card, 1, 0)
        charts_grid.addWidget(dst_card, 1, 1)
        charts_grid.addWidget(transport_card, 2, 0)
        charts_grid.addWidget(size_card, 2, 1)

        # Top conversations table (full width)
        conv_card = QFrame()
        conv_card.setObjectName("Card")
        conv_layout = QVBoxLayout(conv_card)
        conv_layout.setContentsMargins(16, 14, 16, 14)
        conv_layout.setSpacing(8)
        conv_title = QLabel("Top Communication Endpoints")
        conv_title.setObjectName("SectionTitle")
        self._conv_subtitle = QLabel(
            "Observed source → destination IP pairs among packets with valid IP endpoints."
        )
        self._conv_subtitle.setObjectName("MutedText")
        self._conv_subtitle.setWordWrap(True)
        self._conversation_table = QTableWidget(0, 6)
        self._conversation_table.setHorizontalHeaderLabels(
            ["Source IP", "Destination IP", "Packets", "Bytes", "Packet %", "Byte %"]
        )
        self._configure_table(self._conversation_table)
        self._conversation_table.setMinimumHeight(190)
        conv_layout.addWidget(conv_title)
        conv_layout.addWidget(self._conv_subtitle)
        conv_layout.addWidget(self._conversation_table)
        charts_grid.addWidget(conv_card, 3, 0, 1, 2)

        layout.addWidget(self._charts_container)
        layout.addStretch(1)

        scroll.setWidget(content)
        outer.addWidget(scroll)

    def _make_chart_card(self, title: str, subtitle: str, chart: QWidget) -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setObjectName("Card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 14, 16, 14)
        card_layout.setSpacing(6)

        title_label = QLabel(title)
        title_label.setObjectName("SectionTitle")
        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("MutedText")
        subtitle_label.setWordWrap(True)

        card_layout.addWidget(title_label)
        card_layout.addWidget(subtitle_label)
        card_layout.addWidget(chart, 1)
        return card, subtitle_label

    @staticmethod
    def _create_plot() -> pg.PlotWidget:
        plot = pg.PlotWidget()
        plot.setMenuEnabled(False)
        plot.hideButtons()
        plot.showGrid(x=True, y=True, alpha=0.12)
        plot.setMinimumHeight(240)
        return plot

    def _setup_time_plot(self) -> None:
        plot = self._time_plot
        plot.showAxis("right")
        self._time_right_vb = pg.ViewBox()
        plot.scene().addItem(self._time_right_vb)
        plot.getAxis("right").linkToView(self._time_right_vb)
        self._time_right_vb.setXLink(plot.getViewBox())
        plot.getViewBox().sigResized.connect(self._sync_time_viewboxes)
        self._sync_time_viewboxes()

    def _sync_time_viewboxes(self, *_args: Any) -> None:
        vb = self._time_plot.getViewBox()
        self._time_right_vb.setGeometry(vb.sceneBoundingRect())
        self._time_right_vb.linkedViewChanged(vb, self._time_right_vb.XAxis)

    def _apply_plot_theme(self) -> None:
        p = self._palette
        for plot in (self._time_plot, self._src_plot, self._dst_plot, self._transport_plot, self._size_plot):
            plot.setBackground(p.surface_bg)
            for axis_name in ("left", "bottom", "right", "top"):
                axis = plot.getAxis(axis_name)
                axis.setPen(pg.mkPen(p.border))
                axis.setTextPen(pg.mkPen(p.text_muted))

    def apply_theme(self, theme_name: str) -> None:
        """Refresh chart colors for the selected Light/Dark theme."""
        self._palette = get_palette(theme_name)
        self._apply_plot_theme()
        self._protocol_chart.set_palette(self._palette)
        if self._last_report is not None and not self._last_report.is_empty:
            self._render_charts(self._last_report)

    @staticmethod
    def _configure_table(table: QTableWidget) -> None:
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

    # ------------------------------------------------------------------ Refresh
    def refresh_analysis(self) -> None:
        """Recompute the full analytics report from retained packets and repaint all UI."""
        packets = self._model.all_packets()
        report = analyze_traffic(packets)
        self._last_report = report
        self._last_packet_count = self._model.rowCount()
        self._last_refresh_monotonic = time.monotonic()

        self._update_cards(report)
        if report.is_empty:
            self._clear_charts()
            self._empty_banner.setVisible(True)
            self._charts_container.setVisible(False)
        else:
            self._render_charts(report)
            self._empty_banner.setVisible(False)
            self._charts_container.setVisible(True)

    def refresh_if_changed(self) -> None:
        """Throttled auto-refresh used while live capture updates are arriving."""
        current_count = self._model.rowCount()
        if current_count == self._last_packet_count:
            return
        now = time.monotonic()
        if self._last_refresh_monotonic is not None and (now - self._last_refresh_monotonic) < 1.0:
            return
        self.refresh_analysis()

    def _update_cards(self, report: TrafficAnalyticsReport) -> None:
        if report.is_empty:
            self._packets_val.setText("0")
            self._packets_detail.setText("Packets currently retained in the capture table.")
            self._bytes_val.setText("0 B")
            self._bytes_detail.setText("No packets analyzed yet.")
            self._pps_val.setText("0.00")
            self._pps_detail.setText("Computed from observed packet timestamps.")
            self._throughput_val.setText("0 B/s")
            self._throughput_detail.setText("Average over observed packet timestamps.")
            self._avg_val.setText("0 B")
            self._avg_detail.setText("Mean frame length of retained packets.")
            self._minmax_val.setText("—")
            self._minmax_detail.setText("Smallest and largest observed frames.")
            self._transport_val.setText("—")
            self._transport_detail.setText("Transport split by packet count.")
            self._direction_val.setText("—")
            self._direction_detail.setText("Incoming/outgoing from local adapter IPs.")
            self._window_label.setText(
                "No packets retained yet — charts will populate from real captured or imported packets."
            )
            return

        top_proto = report.protocol_distribution[0]
        self._packets_val.setText(f"{report.total_packets:,}")
        self._packets_detail.setText(
            f"Retained packets analyzed • {len(report.protocol_distribution)} protocol(s) observed."
        )
        self._bytes_val.setText(format_bytes(report.total_bytes))
        self._bytes_detail.setText(
            f"Largest protocol share: {top_proto.protocol} ({top_proto.packet_percent:.1f}% of packets)."
        )

        self._pps_val.setText(f"{report.packets_per_second:,.2f}")
        if report.duration_seconds > 0:
            self._pps_detail.setText(
                f"Averaged over {report.duration_seconds:.2f} s observed packet timestamp span."
            )
        else:
            self._pps_detail.setText("Rate requires at least two packets with different timestamps.")

        self._throughput_val.setText(format_throughput(report.bytes_per_second))
        if report.duration_seconds > 0:
            self._throughput_detail.setText(f"Average over {report.duration_seconds:.2f} s observed span.")
        else:
            self._throughput_detail.setText("Rate requires at least two packets with different timestamps.")

        self._avg_val.setText(f"{report.avg_packet_size:,.1f} B")
        self._avg_detail.setText("Mean frame length of retained packets.")
        self._minmax_val.setText(f"{report.min_packet_size:,} / {report.max_packet_size:,} B")
        self._minmax_detail.setText("Smallest / largest frame length observed.")

        transport_rows = {row.transport: row for row in report.transport_split}
        tcp = transport_rows.get("TCP")
        udp = transport_rows.get("UDP")
        other = transport_rows.get("Other")
        tcp_count = tcp.packet_count if tcp else 0
        udp_count = udp.packet_count if udp else 0
        other_count = other.packet_count if other else 0
        tcp_pct = tcp.packet_percent if tcp else 0.0
        udp_pct = udp.packet_percent if udp else 0.0
        self._transport_val.setText(f"{tcp_pct:.0f}% / {udp_pct:.0f}%")
        self._transport_detail.setText(
            f"TCP: {tcp_count:,} pkts • UDP: {udp_count:,} pkts • Other: {other_count:,} pkts."
        )

        d = report.direction
        self._direction_val.setText(f"{d.incoming_packets:,} / {d.outgoing_packets:,}")
        direction_detail = (
            f"In: {format_bytes(d.incoming_bytes)} • Out: {format_bytes(d.outgoing_bytes)}"
        )
        if d.unknown_packets > 0:
            direction_detail += f" • Unknown: {d.unknown_packets:,} pkts"
        elif d.local_packets > 0:
            direction_detail += f" • Local: {d.local_packets:,} pkts"
        self._direction_detail.setText(direction_detail)

        start = self._format_timestamp(report.window_start)
        end = self._format_timestamp(report.window_end)
        bucket_text = (
            f"{report.bucket_seconds:g} s"
            if report.bucket_seconds < 60
            else f"{report.bucket_seconds / 60:g} min"
        )
        self._window_label.setText(
            f"Observed window: {start} → {end} ({report.duration_seconds:.2f} s) • "
            f"Time bucket: {bucket_text} • Retained packets: {report.total_packets:,}"
        )

    @staticmethod
    def _format_timestamp(epoch: float) -> str:
        try:
            return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")
        except (OSError, OverflowError, ValueError):
            return "—"

    # ------------------------------------------------------------------ Charts
    def _clear_charts(self) -> None:
        """Reset every chart to an empty, non-misleading state."""
        self._protocol_chart.set_data([], self._palette)
        self._protocol_subtitle.setText("Packet share by detected protocol.")
        self._time_plot.clear()
        self._time_right_vb.clear()
        self._time_subtitle.setText("Packets and bytes per time interval across the observed packet window.")
        for plot, subtitle, default_text in (
            (self._src_plot, self._src_subtitle, "Top source IP addresses by packet count."),
            (self._dst_plot, self._dst_subtitle, "Top destination IP addresses by packet count."),
            (
                self._transport_plot,
                self._transport_subtitle,
                "Transport layer comparison from decoded packet layers.",
            ),
            (self._size_plot, self._size_subtitle, "Packet count per fixed frame-size bucket."),
        ):
            plot.clear()
            subtitle.setText(default_text)
        self._conv_subtitle.setText("Observed source → destination IP pairs among packets with valid IP endpoints.")
        self._conversation_table.setRowCount(0)

    def _render_charts(self, report: TrafficAnalyticsReport) -> None:
        self._render_protocol_chart(report)
        self._render_time_chart(report)
        self._render_ip_chart(
            self._src_plot,
            self._src_subtitle,
            report.top_source_ips,
            "source",
            _CHART_COLORS[0],
            report,
        )
        self._render_ip_chart(
            self._dst_plot,
            self._dst_subtitle,
            report.top_destination_ips,
            "destination",
            _CHART_COLORS[4],
            report,
        )
        self._render_transport_chart(report)
        self._render_size_chart(report)
        self._render_conversations(report)

    def _render_protocol_chart(self, report: TrafficAnalyticsReport) -> None:
        dist = report.protocol_distribution
        total_protocols = len(dist)
        slices: list[tuple[str, int, float]] = [
            (row.protocol, row.packet_count, row.packet_percent) for row in dist[:8]
        ]
        if total_protocols > 8:
            other_count = sum(row.packet_count for row in dist[8:])
            other_percent = sum(row.packet_percent for row in dist[8:])
            slices.append((f"Other ({total_protocols - 8} protocols)", other_count, other_percent))
            self._protocol_subtitle.setText(
                f"{total_protocols} protocols detected. Top 8 shown individually; remainder grouped as Other."
            )
        else:
            self._protocol_subtitle.setText(f"{total_protocols} protocol(s) detected by retained packets.")
        self._protocol_chart.set_data(slices, self._palette)

    def _render_time_chart(self, report: TrafficAnalyticsReport) -> None:
        plot = self._time_plot
        p = self._palette
        plot.clear()
        self._time_right_vb.clear()

        buckets = report.time_series
        bucket_text = (
            f"{report.bucket_seconds:g} s"
            if report.bucket_seconds < 60
            else f"{report.bucket_seconds / 60:g} min"
        )
        self._time_subtitle.setText(
            f"Packets (left axis) and bytes (right axis) per {bucket_text} interval across the observed packet window."
        )
        xs = list(range(len(buckets)))
        packet_series = [bucket.packet_count for bucket in buckets]
        byte_series = [bucket.byte_count for bucket in buckets]
        labels = [bucket.label for bucket in buckets]

        tick_step = max(1, math.ceil(len(labels) / 6))
        plot.getAxis("bottom").setTicks(
            [[(i, labels[i]) for i in range(0, len(labels), tick_step)]]
        )
        plot.setLabel("bottom", "Time", color=p.text_muted)
        plot.setLabel("left", "Packets", color=p.accent)
        plot.getAxis("right").setLabel("Bytes", color=p.success)

        plot.plot(
            xs,
            packet_series,
            pen=pg.mkPen(p.accent, width=2),
            symbol="o",
            symbolSize=5,
            symbolBrush=p.accent,
            symbolPen=p.accent,
        )
        bytes_curve = pg.PlotCurveItem(
            x=xs,
            y=byte_series,
            pen=pg.mkPen(p.success, width=2),
            symbol="t",
            symbolSize=5,
            symbolBrush=p.success,
            symbolPen=p.success,
        )
        self._time_right_vb.addItem(bytes_curve)
        self._time_right_vb.enableAutoRange(axis=pg.ViewBox.YAxis, enable=True)
        self._time_right_vb.autoRange(padding=0.1)

        plot.getViewBox().enableAutoRange(axis=pg.ViewBox.YAxis, enable=True)
        plot.setXRange(-0.4, max(0.4, len(buckets) - 0.6), padding=0)
        self._sync_time_viewboxes()

    def _render_ip_chart(
        self,
        plot: pg.PlotWidget,
        subtitle_label: QLabel,
        rows: tuple[Any, ...],
        kind: str,
        color: str,
        report: TrafficAnalyticsReport,
    ) -> None:
        if not rows:
            subtitle_label.setText(f"No valid {kind} IP addresses observed in retained packets.")
            self._show_plot_message(plot, "No valid IP address data")
            return
        subtitle_label.setText(
            f"Top {len(rows)} {kind} IP address(es) by packet count (valid IP endpoints only)."
        )
        items = [(row.ip, row.packet_count) for row in rows]
        self._render_horizontal_bars(plot, items, color, "Packets")
        self._attach_counts_tooltips(plot, items, report)

    @staticmethod
    def _attach_counts_tooltips(plot: pg.PlotWidget, items: list[tuple[str, int]], report: TrafficAnalyticsReport) -> None:
        # Static metadata for UI tests / accessibility inspection (chart bars are drawn by pyqtgraph).
        plot.setToolTip(
            f"Analyzed {report.total_packets:,} packets • "
            + ", ".join(f"{label}: {count:,} pkts" for label, count in items)
        )

    def _render_horizontal_bars(
        self,
        plot: pg.PlotWidget,
        items: list[tuple[str, int]],
        color: str,
        bottom_label: str,
    ) -> None:
        plot.clear()
        p = self._palette
        positions = list(range(len(items) - 1, -1, -1))
        labels = [label for label, _ in items]
        counts = [int(count) for _, count in items]

        plot.getAxis("bottom").setTicks(None)
        plot.getAxis("left").setTicks([sorted((pos, label) for pos, label in zip(positions, labels))])
        plot.getAxis("left").setLabel("")
        plot.setLabel("bottom", bottom_label, color=p.text_muted)

        plot.addItem(
            pg.BarGraphItem(
                x0=[0] * len(items),
                x1=counts,
                y=positions,
                height=0.6,
                brush=pg.mkBrush(color),
                pen=pg.mkPen(color),
            )
        )
        max_count = max(counts) if counts else 0
        plot.setXRange(0, max(1, max_count) * 1.15, padding=0)
        plot.setYRange(-0.7, len(items) - 0.3, padding=0)

    def _show_plot_message(self, plot: pg.PlotWidget, message: str) -> None:
        plot.clear()
        plot.getAxis("left").setTicks([])
        plot.getAxis("bottom").setTicks([])
        plot.getAxis("left").setLabel("")
        plot.getAxis("bottom").setLabel("")
        text_item = pg.TextItem(message, anchor=(0.5, 0.5), color=self._palette.text_muted)
        plot.addItem(text_item)
        text_item.setPos(0.5, 0.5)
        plot.setXRange(0, 1, padding=0)
        plot.setYRange(0, 1, padding=0)

    def _render_transport_chart(self, report: TrafficAnalyticsReport) -> None:
        plot = self._transport_plot
        p = self._palette
        plot.clear()
        self._transport_subtitle.setText("Packet counts by transport layer decoded from captured packets.")

        rows = {row.transport: row for row in report.transport_split}
        categories = ["TCP", "UDP", "Other"]
        counts = [rows[cat].packet_count if cat in rows else 0 for cat in categories]
        colors = [_CHART_COLORS[0], _CHART_COLORS[1], p.text_muted]

        plot.getAxis("left").setTicks(None)
        plot.getAxis("bottom").setTicks([[(i, cat) for i, cat in enumerate(categories)]])
        plot.setLabel("left", "Packets", color=p.text_muted)
        plot.setLabel("bottom", "Transport", color=p.text_muted)

        for idx, (count, color) in enumerate(zip(counts, colors)):
            plot.addItem(
                pg.BarGraphItem(
                    x=[idx],
                    height=[count],
                    width=0.6,
                    brush=pg.mkBrush(color),
                    pen=pg.mkPen(color),
                )
            )
            label = pg.TextItem(f"{count:,}", anchor=(0.5, 1.0), color=p.text_secondary)
            label.setPos(idx, count)
            plot.addItem(label)

        max_count = max(counts) if counts else 0
        plot.setXRange(-0.6, len(categories) - 0.4, padding=0)
        plot.setYRange(0, max(1, max_count * 1.2), padding=0)

    def _render_size_chart(self, report: TrafficAnalyticsReport) -> None:
        self._size_subtitle.setText("Packet count per fixed frame-size bucket (7 ranges, bytes).")
        items = [(bucket.label, bucket.packet_count) for bucket in report.size_distribution]
        self._render_horizontal_bars(self._size_plot, items, _CHART_COLORS[5], "Packets")

    def _render_conversations(self, report: TrafficAnalyticsReport) -> None:
        rows = report.top_conversations
        if rows:
            self._conv_subtitle.setText(
                "Top observed source → destination IP pairs by packet count (valid IP endpoints only). "
                "Connection state is not inferred in this view."
            )
        else:
            self._conv_subtitle.setText(
                "No packets with valid IP source and destination addresses were observed."
            )
        self._conversation_table.setRowCount(len(rows))
        for row_idx, row in enumerate(rows):
            values = (
                row.src_ip,
                row.dst_ip,
                f"{row.packet_count:,}",
                format_bytes(row.byte_count),
                f"{row.packet_percent:.1f}%",
                f"{row.byte_percent:.1f}%",
            )
            for col_idx, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col_idx >= 2:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self._conversation_table.setItem(row_idx, col_idx, item)
