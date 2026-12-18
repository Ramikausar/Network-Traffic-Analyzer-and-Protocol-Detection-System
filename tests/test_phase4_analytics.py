"""Automated tests for Phase 4: real-data traffic analytics engine and Traffic Analytics view."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether  # type: ignore import-untyped

from app.main_window import MainWindow
from app.settings import SettingsManager
from database.db import DatabaseManager
from engine.packet_record import PacketRecord, extract_basic_packet_record
from engine.protocol_detector import CONFIDENCE_VERIFIED
from engine.traffic_analyzer import TrafficAnalyticsReport, analyze_traffic
from ui.analytics.traffic_analytics_view import TrafficAnalyticsView
from ui.capture.packet_table_model import PacketTableModel

BASE_TS = 1_700_000_000.0


@pytest.fixture(scope="session")
def qapp() -> QApplication:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _make_record(
    index: int,
    ts_offset: float,
    *,
    src: str = "192.168.1.10",
    dst: str = "8.8.8.8",
    protocol: str = "DNS",
    length: int = 80,
    stack: tuple[str, ...] = ("Ethernet", "IPv4", "UDP", "DNS"),
    direction: str = "Outgoing",
    src_port: int | None = 50000,
    dst_port: int | None = 53,
) -> PacketRecord:
    return PacketRecord(
        index=index,
        timestamp=BASE_TS + ts_offset,
        time_str="00:00:00.000",
        src_ip=src,
        dst_ip=dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags="",
        direction=direction,
        interface_name="Wi-Fi",
        raw_bytes=b"",
        protocol_confidence=CONFIDENCE_VERIFIED,
        protocol_stack=stack,
    )


def _sample_packets() -> list[PacketRecord]:
    return [
        _make_record(1, 0.0, src="192.168.1.10", dst="8.8.8.8", protocol="DNS", length=80),
        _make_record(
            2,
            0.5,
            src="192.168.1.10",
            dst="1.1.1.1",
            protocol="HTTPS/TLS",
            length=520,
            stack=("Ethernet", "IPv4", "TCP", "HTTPS/TLS"),
            dst_port=443,
        ),
        _make_record(
            3,
            1.0,
            src="93.184.216.34",
            dst="192.168.1.10",
            protocol="TCP",
            length=1500,
            stack=("Ethernet", "IPv4", "TCP"),
            direction="Incoming",
            src_port=443,
            dst_port=50000,
        ),
        _make_record(
            4,
            1.0,
            src="192.168.1.1",
            dst="192.168.1.10",
            protocol="ARP",
            length=42,
            stack=("Ethernet", "ARP"),
            direction="Unknown",
            src_port=None,
            dst_port=None,
        ),
        _make_record(5, 2.0, src="192.168.1.10", dst="8.8.8.8", protocol="DNS", length=92),
        _make_record(
            6,
            3.0,
            src="192.168.1.10",
            dst="140.82.113.4",
            protocol="HTTP",
            length=410,
            stack=("Ethernet", "IPv4", "TCP", "HTTP"),
            dst_port=80,
        ),
    ]


def test_empty_traffic_analysis_is_genuine_zero_state() -> None:
    report = analyze_traffic([])
    assert isinstance(report, TrafficAnalyticsReport)
    assert report.is_empty is True
    assert report.total_packets == 0
    assert report.total_bytes == 0
    assert report.min_packet_size == 0
    assert report.max_packet_size == 0
    assert report.avg_packet_size == 0.0
    assert report.packets_per_second == 0.0
    assert report.bytes_per_second == 0.0
    assert report.protocol_distribution == ()
    assert report.top_source_ips == ()
    assert report.top_destination_ips == ()
    assert report.top_endpoints == ()
    assert report.top_conversations == ()
    assert report.transport_split == ()
    assert report.size_distribution == ()
    assert report.time_series == ()
    assert report.direction.incoming_packets == 0
    assert report.direction.outgoing_packets == 0


def test_totals_sizes_duration_and_rates() -> None:
    packets = [
        _make_record(1, 0.0, length=60),
        _make_record(2, 1.0, length=100),
        _make_record(3, 2.0, length=200),
        _make_record(4, 4.0, length=1000),
    ]
    report = analyze_traffic(packets)
    assert report.total_packets == 4
    assert report.total_bytes == 1360
    assert report.min_packet_size == 60
    assert report.max_packet_size == 1000
    assert report.avg_packet_size == pytest.approx(340.0)
    assert report.window_start == BASE_TS
    assert report.window_end == BASE_TS + 4.0
    assert report.duration_seconds == pytest.approx(4.0)
    assert report.packets_per_second == pytest.approx(1.0)
    assert report.bytes_per_second == pytest.approx(340.0)


def test_single_packet_or_equal_timestamps_have_zero_rate() -> None:
    single = analyze_traffic([_make_record(1, 0.0, length=120)])
    assert single.total_packets == 1
    assert single.duration_seconds == 0.0
    assert single.packets_per_second == 0.0
    assert single.bytes_per_second == 0.0

    same_time = analyze_traffic([_make_record(1, 0.0, length=60), _make_record(2, 0.0, length=60)])
    assert same_time.duration_seconds == 0.0
    assert same_time.packets_per_second == 0.0


def test_protocol_transport_size_direction_and_conversations() -> None:
    report = analyze_traffic(_sample_packets())
    assert report.total_packets == 6
    assert report.total_bytes == 2644

    proto_map = {row.protocol: row for row in report.protocol_distribution}
    assert set(proto_map) == {"DNS", "HTTPS/TLS", "TCP", "ARP", "HTTP"}
    assert proto_map["DNS"].packet_count == 2
    assert proto_map["DNS"].packet_percent == pytest.approx(2 / 6 * 100.0)
    assert proto_map["DNS"].byte_count == 172
    assert proto_map["HTTPS/TLS"].packet_count == 1
    assert sum(row.packet_count for row in report.protocol_distribution) == 6
    assert sum(row.byte_count for row in report.protocol_distribution) == 2644
    assert sum(row.packet_percent for row in report.protocol_distribution) == pytest.approx(100.0)
    assert sum(row.byte_percent for row in report.protocol_distribution) == pytest.approx(100.0)

    transport_map = {row.transport: row for row in report.transport_split}
    assert [row.transport for row in report.transport_split] == ["TCP", "UDP", "Other"]
    assert transport_map["TCP"].packet_count == 3  # TLS + TCP + HTTP
    assert transport_map["UDP"].packet_count == 2  # DNS x2
    assert transport_map["Other"].packet_count == 1  # ARP
    assert transport_map["TCP"].packet_percent == pytest.approx(50.0)

    size_map = {row.label: row for row in report.size_distribution}
    assert len(report.size_distribution) == 7
    assert size_map["0-63 B"].packet_count == 1
    assert size_map["64-127 B"].packet_count == 2
    assert size_map["128-255 B"].packet_count == 0
    assert size_map["256-511 B"].packet_count == 1
    assert size_map["512-1023 B"].packet_count == 1
    assert size_map["1024-1500 B"].packet_count == 1
    assert size_map[">1500 B"].packet_count == 0
    assert sum(row.packet_count for row in report.size_distribution) == 6
    assert sum(row.byte_count for row in report.size_distribution) == 2644

    # Top source IPs ordered by packet count
    assert report.top_source_ips[0].ip == "192.168.1.10"
    assert report.top_source_ips[0].packet_count == 4
    assert report.top_source_ips[0].byte_count == 1102
    assert report.top_source_ips[1].packet_count == 1
    # Top destination IPs
    assert report.top_destination_ips[0].ip == "192.168.1.10"
    assert report.top_destination_ips[0].packet_count == 2
    assert report.top_destination_ips[0].byte_count == 1542
    # Top endpoints count source + destination appearances
    endpoints = {row.ip: row for row in report.top_endpoints}
    assert endpoints["192.168.1.10"].packet_count == 6
    # Top conversations (source -> destination pairs)
    convs = {(row.src_ip, row.dst_ip): row for row in report.top_conversations}
    assert convs[("192.168.1.10", "8.8.8.8")].packet_count == 2
    assert convs[("192.168.1.10", "8.8.8.8")].byte_count == 172
    assert convs[("192.168.1.10", "8.8.8.8")].packet_percent == pytest.approx(2 / 6 * 100.0)

    direction = report.direction
    assert direction.outgoing_packets == 4
    assert direction.outgoing_bytes == 1102
    assert direction.incoming_packets == 1
    assert direction.incoming_bytes == 1500
    assert direction.unknown_packets == 1
    assert direction.unknown_bytes == 42
    assert direction.local_packets == 0


def test_time_series_buckets_preserve_all_packets() -> None:
    report = analyze_traffic(_sample_packets())
    assert report.bucket_seconds == 1.0
    assert len(report.time_series) == 4  # timestamps at +0, +1, +2, +3 seconds
    assert [bucket.packet_count for bucket in report.time_series] == [2, 2, 1, 1]
    assert [bucket.byte_count for bucket in report.time_series] == [600, 1542, 92, 410]
    assert sum(bucket.packet_count for bucket in report.time_series) == 6
    assert sum(bucket.byte_count for bucket in report.time_series) == 2644

    # Longer span chooses a wider bucket and still preserves totals
    long_packets = [
        _make_record(i, i * 10.0, length=100) for i in range(11)
    ]  # span 100 s -> 2 s buckets
    long_report = analyze_traffic(long_packets)
    assert long_report.bucket_seconds == 2.0
    assert len(long_report.time_series) == 51
    assert sum(bucket.packet_count for bucket in long_report.time_series) == 11
    assert sum(bucket.byte_count for bucket in long_report.time_series) == 1100
    assert long_report.time_series[0].packet_count == 1
    # packets at 10, 20, ... land in their respective 2-second buckets
    assert long_report.time_series[5].packet_count == 1  # t=10s -> bucket index 5
    assert long_report.time_series[50].packet_count == 1  # t=100s -> bucket index 50


def test_invalid_or_placeholder_ip_endpoints_are_excluded_from_rankings() -> None:
    packets = [
        _make_record(
            1,
            0.0,
            src="—",
            dst="—",
            protocol="Ethernet",
            length=64,
            stack=("Ethernet",),
            direction="Unknown",
            src_port=None,
            dst_port=None,
        ),
        _make_record(
            2,
            0.0,
            src="aa:bb:cc:dd:ee:ff",
            dst="11:22:33:44:55:66",
            protocol="Ethernet",
            length=64,
            stack=("Ethernet",),
            direction="Unknown",
            src_port=None,
            dst_port=None,
        ),
        _make_record(3, 0.0, src="192.168.1.10", dst="8.8.8.8", protocol="DNS", length=80),
    ]
    report = analyze_traffic(packets)
    assert report.total_packets == 3
    assert [row.ip for row in report.top_source_ips] == ["192.168.1.10"]
    assert [row.ip for row in report.top_destination_ips] == ["8.8.8.8"]
    endpoints = {row.ip for row in report.top_endpoints}
    assert endpoints == {"192.168.1.10", "8.8.8.8"}
    assert len(report.top_conversations) == 1
    assert sum(row.packet_count for row in report.size_distribution) == 3


def test_analyze_traffic_from_real_scapy_extracted_records() -> None:
    local = frozenset({"192.168.1.10"})
    raw_packets = [
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(qd=DNSQR(qname="example.com")),
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=53001, dport=443, flags="S"),
        Ether() / IP(src="8.8.8.8", dst="192.168.1.10") / ICMP(),
        Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.10"),
    ]
    records = []
    for idx, pkt in enumerate(raw_packets, start=1):
        pkt.time = BASE_TS + (idx - 1) * 0.5
        records.append(extract_basic_packet_record(pkt, idx, local, "Wi-Fi"))

    report = analyze_traffic(records)
    assert report.total_packets == 4
    assert report.total_bytes == sum(rec.length for rec in records)
    protocol_names = {row.protocol for row in report.protocol_distribution}
    assert {"DNS", "TCP", "ICMP", "ARP"}.issubset(protocol_names)
    transport_map = {row.transport: row.packet_count for row in report.transport_split}
    assert transport_map == {"TCP": 1, "UDP": 1, "Other": 2}
    assert report.direction.outgoing_packets == 2  # DNS + TCP SYN
    assert report.direction.incoming_packets == 2  # ICMP + ARP reply target local IP
    assert report.duration_seconds == pytest.approx(1.5)
    assert report.packets_per_second == pytest.approx(4 / 1.5)
    src_ips = {row.ip for row in report.top_source_ips}
    dst_ips = {row.ip for row in report.top_destination_ips}
    assert "192.168.1.10" in src_ips
    assert "192.168.1.10" in dst_ips


def test_traffic_analytics_view_empty_state_and_populated_charts(qapp: QApplication) -> None:
    model = PacketTableModel()
    view = TrafficAnalyticsView(model)
    try:
        # Genuine empty state
        assert view._empty_banner.isHidden() is False
        assert view._charts_container.isHidden() is True
        assert view._packets_val.text() == "0"
        assert view._bytes_val.text() == "0 B"
        assert view._transport_val.text() == "—"
        assert view._direction_val.text() == "—"
        assert view._protocol_chart._slices == []

        # Populate with real synthetic records and refresh
        model.append_packets(_sample_packets())
        view.refresh_analysis()

        assert view._empty_banner.isHidden() is True
        assert view._charts_container.isHidden() is False
        assert view._packets_val.text() == "6"
        assert view._bytes_val.text() == "2.58 KB"
        assert view._pps_val.text() == "2.00"
        assert view._throughput_val.text() == "881 B/s"
        assert view._avg_val.text() == "440.7 B"
        assert view._minmax_val.text() == "42 / 1,500 B"
        assert view._transport_val.text() == "50% / 33%"
        assert view._direction_val.text() == "1 / 4"

        slices = view._protocol_chart._slices
        assert slices and sum(value for _, value, _ in slices) == 6
        assert len(view._time_plot.getPlotItem().items) >= 1
        assert len(view._time_right_vb.addedItems) >= 1
        assert len(view._src_plot.getPlotItem().items) >= 1
        assert len(view._dst_plot.getPlotItem().items) >= 1
        assert len(view._transport_plot.getPlotItem().items) >= 4  # 3 bars + labels
        assert len(view._size_plot.getPlotItem().items) >= 1
        assert "192.168.1.10: 4 pkts" in view._src_plot.toolTip()

        assert view._conversation_table.rowCount() == 5
        assert view._conversation_table.item(0, 0).text() == "192.168.1.10"
        assert view._conversation_table.item(0, 3).text() == "172 B"

        # Theme switching updates charts without losing data
        view.apply_theme("light")
        assert view._protocol_chart._palette.name == "light"
        assert view._src_plot.backgroundBrush().color().name() == "#ffffff"
        view.apply_theme("dark")
        assert view._protocol_chart._palette.name == "dark"

        # Clearing the model returns to a genuine empty state
        model.clear()
        view.refresh_analysis()
        assert view._empty_banner.isHidden() is False
        assert view._charts_container.isHidden() is True
        assert view._packets_val.text() == "0"
        assert view._protocol_chart._slices == []
    finally:
        view.close()


def test_main_window_wires_traffic_analytics_and_auto_refresh(qapp: QApplication, tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "phase4_ui.db"
    db = DatabaseManager(db_path)
    manager = SettingsManager(db, tmp_path)
    window = MainWindow(settings_manager=manager, db_path=db_path)
    try:
        analytics = window._traffic_analytics_view
        assert isinstance(analytics, TrafficAnalyticsView)

        window.navigate_to("traffic_analytics")
        assert window._stack.currentWidget() is analytics
        assert window._header_section_label.text() == "Traffic Analytics"
        assert analytics._packets_val.text() == "0"

        # Packets captured into the shared model refresh immediately on navigation
        window._live_capture_view.packet_model.append_packets(_sample_packets()[:3])
        window.navigate_to("traffic_analytics")
        assert analytics._packets_val.text() == "3"

        # Live stats polling refreshes analytics (when the view is current and throttle window passed)
        window._live_capture_view.packet_model.append_packets(_sample_packets()[3:])
        analytics._last_refresh_monotonic = time.monotonic() - 5.0
        window._on_live_stats_updated(None)
        assert analytics._packets_val.text() == "6"

        # Theme toggle propagates into chart colors
        window._toggle_theme()
        assert analytics._palette.name == manager.current.theme
    finally:
        window.close()
