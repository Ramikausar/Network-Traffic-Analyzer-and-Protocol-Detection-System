"""Automated tests for Phase 5: IP/endpoint analysis, observed TCP/UDP flows, and connection UI."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication
from scapy.all import (  # type: ignore import-untyped
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
)

from app import __version__
from app.main_window import MainWindow
from app.navigation import NAV_ITEMS
from app.settings import SettingsManager
from database.db import DatabaseManager
from engine.packet_record import PacketRecord, extract_basic_packet_record
from engine.protocol_detector import CONFIDENCE_VERIFIED
from engine.ip_connection_analyzer import (
    EndpointStat,
    IpConnectionReport,
    ObservedFlow,
    analyze_ip_connections,
    format_endpoint_label,
)
from ui.capture.packet_table_model import PacketTableModel
from ui.connections.ip_connections_view import IpConnectionsView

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
    dst: str = "93.184.216.34",
    protocol: str = "TCP",
    length: int = 60,
    stack: tuple[str, ...] = ("Ethernet", "IPv4", "TCP"),
    direction: str = "Outgoing",
    src_port: int | None = 50000,
    dst_port: int | None = 443,
    tcp_flags: str = "",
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
        tcp_flags=tcp_flags,
        direction=direction,
        interface_name="Wi-Fi",
        raw_bytes=b"",
        protocol_confidence=CONFIDENCE_VERIFIED,
        protocol_stack=stack,
    )


def _endpoint_dataset() -> list[PacketRecord]:
    """Five real-ish flows plus one non-IP/ARP packet for endpoint-only/role assertions."""
    return [
        _make_record(1, 0.0, length=100, tcp_flags="SYN"),
        _make_record(
            2,
            0.5,
            src="93.184.216.34",
            dst="192.168.1.10",
            src_port=443,
            dst_port=50000,
            length=120,
            tcp_flags="SYN, ACK",
            direction="Incoming",
        ),
        _make_record(3, 1.0, length=500, tcp_flags="PSH, ACK"),
        _make_record(
            4,
            2.0,
            dst="8.8.8.8",
            protocol="DNS",
            length=74,
            stack=("Ethernet", "IPv4", "UDP", "DNS"),
            src_port=5353,
            dst_port=53,
        ),
        _make_record(
            5,
            3.0,
            src="203.0.113.7",
            dst="192.168.1.10",
            src_port=12345,
            dst_port=22,
            length=60,
            tcp_flags="ACK",
            direction="Incoming",
        ),
        _make_record(
            6,
            4.0,
            src="aa:bb:cc:dd:ee:ff",
            dst="192.168.1.10",
            protocol="ARP",
            length=42,
            stack=("Ethernet", "ARP"),
            src_port=None,
            dst_port=None,
            direction="Unknown",
        ),
    ]


def _ui_dataset() -> list[PacketRecord]:
    return [
        _make_record(1, 0.0, length=100, tcp_flags="SYN"),
        _make_record(
            2,
            0.5,
            src="93.184.216.34",
            dst="192.168.1.10",
            src_port=443,
            dst_port=50000,
            length=120,
            tcp_flags="SYN, ACK",
            direction="Incoming",
        ),
        _make_record(3, 1.0, length=500, tcp_flags="PSH, ACK"),
        _make_record(
            4,
            2.0,
            dst="8.8.8.8",
            protocol="DNS",
            length=74,
            stack=("Ethernet", "IPv4", "UDP", "DNS"),
            src_port=5353,
            dst_port=53,
        ),
        _make_record(
            5,
            3.0,
            src="203.0.113.7",
            dst="192.168.1.10",
            src_port=51000,
            dst_port=22,
            length=60,
            tcp_flags="ACK",
            direction="Incoming",
        ),
    ]


def test_empty_connection_analysis_is_genuine_zero_state() -> None:
    report = analyze_ip_connections([])
    assert isinstance(report, IpConnectionReport)
    assert report.is_empty is True
    assert report.total_packets == 0
    assert report.total_bytes == 0
    assert report.valid_ip_packets == 0
    assert report.flow_packet_count == 0
    assert report.flow_byte_count == 0
    assert report.tcp_packets == 0
    assert report.tcp_bytes == 0
    assert report.udp_packets == 0
    assert report.udp_bytes == 0
    assert report.other_transport_packets == 0
    assert report.other_transport_bytes == 0
    assert report.window_start == 0.0
    assert report.window_end == 0.0
    assert report.observed_span_seconds == 0.0
    assert report.endpoints == ()
    assert report.source_endpoints == ()
    assert report.destination_endpoints == ()
    assert report.flows == ()
    assert report.unique_endpoints == 0
    assert report.unique_source_ips == 0
    assert report.unique_destination_ips == 0
    assert report.tcp_flow_count == 0
    assert report.udp_flow_count == 0
    assert report.non_flow_packets == 0


def test_endpoints_source_destination_ports_bytes_and_rankings() -> None:
    report = analyze_ip_connections(_endpoint_dataset())

    assert report.is_empty is False
    assert report.total_packets == 6
    assert report.total_bytes == 896
    assert report.valid_ip_packets == 6  # ARP packet has a valid target IP
    assert report.tcp_packets == 4
    assert report.tcp_bytes == 780
    assert report.udp_packets == 1
    assert report.udp_bytes == 74
    assert report.other_transport_packets == 1
    assert report.other_transport_bytes == 42
    assert report.flow_packet_count == 5
    assert report.flow_byte_count == 854
    assert report.non_flow_packets == 1
    assert report.window_start == pytest.approx(BASE_TS)
    assert report.window_end == pytest.approx(BASE_TS + 4.0)
    assert report.observed_span_seconds == pytest.approx(4.0)

    # Invalid MAC-like source is excluded from valid IP endpoints.
    assert [ep.ip for ep in report.endpoints] == [
        "192.168.1.10",
        "93.184.216.34",
        "8.8.8.8",
        "203.0.113.7",
    ]
    assert report.unique_endpoints == 4
    assert [ep.ip for ep in report.source_endpoints] == [
        "192.168.1.10",
        "93.184.216.34",
        "203.0.113.7",
    ]
    assert [ep.ip for ep in report.destination_endpoints] == [
        "192.168.1.10",
        "93.184.216.34",
        "8.8.8.8",
    ]
    assert report.unique_source_ips == 3
    assert report.unique_destination_ips == 3

    local = report.endpoints[0]
    assert isinstance(local, EndpointStat)
    assert local.ip_version == 4
    assert local.packets_sent == 3
    assert local.bytes_sent == 674
    assert local.packets_received == 3
    assert local.bytes_received == 222
    assert local.total_packets == 6
    assert local.total_bytes == 896
    assert local.source_ports == (5353, 50000)
    assert local.destination_ports == (22, 50000)
    assert local.observed_ports == (22, 5353, 50000)
    assert local.transports == ("TCP", "UDP", "Other")
    assert local.first_seen == pytest.approx(BASE_TS)
    assert local.last_seen == pytest.approx(BASE_TS + 4.0)
    assert local.observed_span_seconds == pytest.approx(4.0)

    remote_https = report.endpoints[1]
    assert remote_https.packets_sent == 1
    assert remote_https.bytes_sent == 120
    assert remote_https.packets_received == 2
    assert remote_https.bytes_received == 600
    assert remote_https.total_packets == 3
    assert remote_https.total_bytes == 720
    assert remote_https.source_ports == (443,)
    assert remote_https.destination_ports == (443,)
    assert remote_https.transports == ("TCP",)
    assert remote_https.first_seen == pytest.approx(BASE_TS)
    assert remote_https.last_seen == pytest.approx(BASE_TS + 1.0)
    assert remote_https.observed_span_seconds == pytest.approx(1.0)

    dns_server = report.endpoints[2]
    assert dns_server.packets_sent == 0
    assert dns_server.packets_received == 1
    assert dns_server.bytes_sent == 0
    assert dns_server.bytes_received == 74
    assert dns_server.destination_ports == (53,)
    assert dns_server.first_seen == dns_server.last_seen == pytest.approx(BASE_TS + 2.0)
    assert dns_server.observed_span_seconds == 0.0


def test_tcp_udp_flows_bidirectional_totals_flags_and_state_labels() -> None:
    report = analyze_ip_connections(_endpoint_dataset())

    assert len(report.flows) == 3
    assert report.tcp_flow_count == 2
    assert report.udp_flow_count == 1

    https = report.flows[0]
    assert isinstance(https, ObservedFlow)
    assert https.transport == "TCP"
    assert (https.endpoint_a_ip, https.endpoint_a_port) == ("192.168.1.10", 50000)
    assert (https.endpoint_b_ip, https.endpoint_b_port) == ("93.184.216.34", 443)
    assert https.endpoint_a == "192.168.1.10:50000"
    assert https.endpoint_b == "93.184.216.34:443"
    assert https.packet_count == 3
    assert https.byte_count == 720
    assert https.a_to_b_packets == 2
    assert https.a_to_b_bytes == 600
    assert https.b_to_a_packets == 1
    assert https.b_to_a_bytes == 120
    assert https.tcp_flags_observed == ("SYN", "ACK", "PSH")
    assert https.state_is_inferred is True
    assert https.state_label == "Inferred: handshake observed (SYN + SYN/ACK)"
    assert https.first_seen == pytest.approx(BASE_TS)
    assert https.last_seen == pytest.approx(BASE_TS + 1.0)
    assert https.observed_span_seconds == pytest.approx(1.0)

    udp_flow = report.flows[1]
    assert udp_flow.transport == "UDP"
    assert udp_flow.endpoint_a == "192.168.1.10:5353"
    assert udp_flow.endpoint_b == "8.8.8.8:53"
    assert udp_flow.packet_count == 1
    assert udp_flow.byte_count == 74
    assert udp_flow.a_to_b_packets == 1
    assert udp_flow.b_to_a_packets == 0
    assert udp_flow.tcp_flags_observed == ()
    assert udp_flow.state_is_inferred is False
    assert udp_flow.state_label == "Observed: UDP datagrams (connectionless)"
    assert udp_flow.observed_span_seconds == 0.0

    midstream = report.flows[2]
    assert midstream.transport == "TCP"
    assert midstream.endpoint_a == "203.0.113.7:12345"
    assert midstream.endpoint_b == "192.168.1.10:22"
    assert midstream.tcp_flags_observed == ("ACK",)
    assert midstream.state_is_inferred is False
    assert midstream.state_label == "Observed: mid-stream packets (no SYN captured)"


def test_flow_state_variants_single_packet_span_and_missing_ports() -> None:
    packets = [
        # SYN only (no SYN/ACK captured)
        _make_record(1, 0.0, src="10.0.0.1", dst="10.0.0.2", src_port=40000, dst_port=80, tcp_flags="SYN"),
        # Handshake followed by FIN -> inferred closing label, span across first/last
        _make_record(2, 1.0, src="10.0.0.1", dst="10.0.0.2", src_port=40001, dst_port=443, tcp_flags="SYN"),
        _make_record(
            3,
            1.2,
            src="10.0.0.2",
            dst="10.0.0.1",
            src_port=443,
            dst_port=40001,
            tcp_flags="SYN, ACK",
            direction="Incoming",
        ),
        _make_record(4, 2.0, src="10.0.0.1", dst="10.0.0.2", src_port=40001, dst_port=443, tcp_flags="FIN, ACK"),
        # RST observed
        _make_record(5, 3.0, src="10.0.0.1", dst="10.0.0.2", src_port=40002, dst_port=22, tcp_flags="SYN"),
        _make_record(
            6,
            3.1,
            src="10.0.0.2",
            dst="10.0.0.1",
            src_port=22,
            dst_port=40002,
            tcp_flags="RST, ACK",
            direction="Incoming",
        ),
        # Single packet with no flags captured: observed fallback + zero span
        _make_record(7, 4.0, src="10.0.0.1", dst="10.0.0.2", src_port=40003, dst_port=8080, tcp_flags=""),
        # Missing destination port: endpoint counted, no flow invented
        _make_record(8, 5.0, src="10.0.0.1", dst="10.0.0.2", src_port=40004, dst_port=None, tcp_flags="SYN"),
    ]
    report = analyze_ip_connections(packets)

    assert report.total_packets == 8
    assert report.flow_packet_count == 7
    assert report.non_flow_packets == 1
    assert report.tcp_flow_count == 4
    assert report.udp_flow_count == 0
    flows = {flow.endpoint_a_port: flow for flow in report.flows}
    assert set(flows) == {40000, 40001, 40002, 40003}

    syn_only = flows[40000]
    assert syn_only.state_is_inferred is False
    assert syn_only.state_label == "Observed: SYN only (no SYN/ACK captured)"
    assert syn_only.packet_count == 1
    assert syn_only.first_seen == syn_only.last_seen == pytest.approx(BASE_TS)
    assert syn_only.observed_span_seconds == 0.0

    closing = flows[40001]
    assert closing.packet_count == 3
    assert closing.a_to_b_packets == 2
    assert closing.b_to_a_packets == 1
    assert closing.tcp_flags_observed == ("SYN", "ACK", "FIN")
    assert closing.state_is_inferred is True
    assert closing.state_label == "Inferred: closing observed (FIN flag)"
    assert closing.observed_span_seconds == pytest.approx(1.0)

    reset = flows[40002]
    assert reset.state_is_inferred is True
    assert reset.state_label == "Inferred: reset observed (RST flag)"

    flags_missing = flows[40003]
    assert flags_missing.tcp_flags_observed == ()
    assert flags_missing.state_is_inferred is False
    assert flags_missing.state_label == "Observed: TCP packets (flags not captured)"
    assert flags_missing.observed_span_seconds == 0.0

    # Endpoint 10.0.0.1 appears in all 8 packets even though packet 8 has no destination port.
    sender = report.endpoints[0]
    assert sender.ip == "10.0.0.1"
    assert sender.packets_sent == 6
    assert sender.bytes_sent == 360
    assert sender.packets_received == 2
    assert sender.bytes_received == 120
    assert sender.total_packets == 8
    assert sender.total_bytes == 480

    assert format_endpoint_label("192.168.1.10", 443) == "192.168.1.10:443"
    assert format_endpoint_label("2001:db8::1", 443) == "[2001:db8::1]:443"


def test_ipv6_endpoints_and_flows_use_bracketed_labels() -> None:
    packets = [
        _make_record(
            1,
            0.0,
            src="2001:db8::1",
            dst="2001:db8::2",
            src_port=50000,
            dst_port=443,
            protocol="HTTPS/TLS",
            stack=("Ethernet", "IPv6", "TCP", "HTTPS/TLS"),
            tcp_flags="SYN",
        )
    ]
    report = analyze_ip_connections(packets)
    assert report.unique_endpoints == 2
    assert {ep.ip: ep.ip_version for ep in report.endpoints} == {
        "2001:db8::1": 6,
        "2001:db8::2": 6,
    }
    flow = report.flows[0]
    assert flow.endpoint_a == "[2001:db8::1]:50000"
    assert flow.endpoint_b == "[2001:db8::2]:443"


def test_real_scapy_extraction_pipeline_groups_dns_and_tcp_flows() -> None:
    local_ip = "192.168.1.10"
    raw_packets = [
        Ether()
        / IP(src=local_ip, dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(id=1, rd=1, qd=DNSQR(qname="example.com")),
        Ether()
        / IP(src="8.8.8.8", dst=local_ip)
        / UDP(sport=53, dport=53000)
        / DNS(
            id=1,
            qr=1,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", rdata="93.184.216.34"),
        ),
        Ether() / IP(src=local_ip, dst="93.184.216.34") / TCP(sport=53001, dport=443, flags="S"),
        Ether() / IP(src="93.184.216.34", dst=local_ip) / TCP(sport=443, dport=53001, flags="SA"),
        Ether() / IP(src=local_ip, dst="93.184.216.34") / TCP(sport=53001, dport=443, flags="A"),
        Ether()
        / IP(src=local_ip, dst="93.184.216.34")
        / TCP(sport=53001, dport=443, flags="PA")
        / Raw(b"hello"),
        Ether() / IP(src=local_ip, dst="8.8.8.8") / ICMP(),
    ]
    records = []
    for idx, pkt in enumerate(raw_packets):
        pkt.time = BASE_TS + idx * 0.25
        records.append(extract_basic_packet_record(pkt, idx + 1, frozenset({local_ip}), "Wi-Fi"))

    report = analyze_ip_connections(records)
    assert report.total_packets == 7
    assert report.total_bytes == sum(rec.length for rec in records)
    assert report.tcp_packets == 4
    assert report.udp_packets == 2
    assert report.other_transport_packets == 1
    assert report.flow_packet_count == 6
    assert report.non_flow_packets == 1
    assert report.tcp_flow_count == 1
    assert report.udp_flow_count == 1
    assert report.unique_endpoints == 3
    assert {ep.ip for ep in report.endpoints} == {local_ip, "8.8.8.8", "93.184.216.34"}
    assert report.observed_span_seconds == pytest.approx(1.5)

    flows = {flow.transport: flow for flow in report.flows}
    tcp_flow = flows["TCP"]
    assert tcp_flow.endpoint_a == f"{local_ip}:53001"
    assert tcp_flow.endpoint_b == "93.184.216.34:443"
    assert tcp_flow.packet_count == 4
    assert tcp_flow.a_to_b_packets == 3
    assert tcp_flow.b_to_a_packets == 1
    assert tcp_flow.byte_count == sum(
        rec.length for rec in records if rec.protocol_stack and "TCP" in rec.protocol_stack
    )
    assert tcp_flow.tcp_flags_observed == ("SYN", "ACK", "PSH")
    assert tcp_flow.state_is_inferred is True
    assert tcp_flow.state_label == "Inferred: handshake observed (SYN + SYN/ACK)"

    udp_flow = flows["UDP"]
    assert udp_flow.endpoint_a == f"{local_ip}:53000"
    assert udp_flow.endpoint_b == "8.8.8.8:53"
    assert udp_flow.packet_count == 2
    assert udp_flow.a_to_b_packets == 1
    assert udp_flow.b_to_a_packets == 1
    assert udp_flow.state_is_inferred is False
    assert udp_flow.state_label == "Observed: UDP datagrams (connectionless)"


def test_phase5_navigation_and_version_metadata() -> None:
    item = next(item for item in NAV_ITEMS if item.key == "ip_connections")
    assert item.implemented is True
    assert item.phase == 5
    assert item.title == "IP & Connections"
    assert __version__ == "0.6.0-phase6"


def test_ip_connections_view_empty_populated_and_filtering(qapp: QApplication) -> None:
    model = PacketTableModel()
    view = IpConnectionsView(model)
    try:
        # Genuine empty state: zeros, hidden tables, honest empty messages.
        assert view._endpoints_table.isHidden() is True
        assert view._flows_table.isHidden() is True
        assert view._endpoints_empty.isHidden() is False
        assert view._flows_empty.isHidden() is False
        assert "No packets available yet" in view._endpoints_empty.text()
        assert "No observed flows yet" in view._flows_empty.text()
        assert view._endpoints_val.text() == "0"
        assert view._flows_val.text() == "0"
        assert view._tcp_val.text() == "0"
        assert view._udp_val.text() == "0"
        assert view._unflowed_val.text() == "0"
        assert view._span_val.text() == "0.00 s"
        assert view._filter_edit.isEnabled() is False
        assert "No packets retained yet" in view._filter_status.text()

        # Populate shared model and refresh from real records.
        model.append_packets(_ui_dataset())
        view.refresh_analysis()

        assert view._endpoints_table.isHidden() is False
        assert view._flows_table.isHidden() is False
        assert view._endpoints_empty.isHidden() is True
        assert view._flows_empty.isHidden() is True
        assert view._filter_edit.isEnabled() is True
        assert view._endpoints_val.text() == "4"
        assert view._endpoints_detail.text() == "Source IPs: 3 • Destination IPs: 3"
        assert view._flows_val.text() == "3"
        assert view._flows_detail.text() == "TCP flows: 2 • UDP datagram exchanges: 1"
        assert view._tcp_val.text() == "4"
        assert view._udp_val.text() == "1"
        assert view._unflowed_val.text() == "0"
        assert view._span_val.text() == "3.00 s"
        assert view._filter_status.text() == (
            "Showing 4 endpoint(s) and 3 observed flow(s) from 5 retained packet(s)."
        )

        # Ranked endpoints table contents.
        endpoints = view._endpoints_table
        assert endpoints.rowCount() == 4
        assert endpoints.horizontalHeaderItem(0).text() == "IP Address"
        assert endpoints.horizontalHeaderItem(8).text() == "Source Ports Observed"
        assert endpoints.horizontalHeaderItem(9).text() == "Destination Ports Observed"
        assert endpoints.item(0, 0).text() == "192.168.1.10"
        assert endpoints.item(0, 1).text() == "4"
        assert endpoints.item(0, 2).text() == "3"
        assert endpoints.item(0, 3).text() == "674 B"
        assert endpoints.item(0, 4).text() == "2"
        assert endpoints.item(0, 5).text() == "180 B"
        assert endpoints.item(0, 6).text() == "5"
        assert endpoints.item(0, 7).text() == "854 B"
        assert endpoints.item(0, 8).text() == "5353, 50000"
        assert endpoints.item(0, 9).text() == "22, 50000"
        assert endpoints.item(0, 10).text() == "TCP, UDP"
        assert endpoints.item(0, 11).text() != "—"
        assert endpoints.item(0, 12).text() != "—"

        # Ranked observed flows table contents and explicit observed/inferred labels.
        flows = view._flows_table
        assert flows.rowCount() == 3
        assert flows.horizontalHeaderItem(3).text() == "Pkts A→B / B→A"
        assert flows.item(0, 0).text() == "TCP"
        assert flows.item(0, 1).text() == "192.168.1.10:50000"
        assert flows.item(0, 2).text() == "93.184.216.34:443"
        assert flows.item(0, 3).text() == "2 / 1"
        assert flows.item(0, 4).text() == "600 B / 120 B"
        assert flows.item(0, 5).text() == "3"
        assert flows.item(0, 6).text() == "720 B"
        assert flows.item(0, 9).text() == "1.00"
        assert flows.item(0, 10).text() == "SYN, ACK, PSH"
        assert flows.item(0, 11).text() == "Inferred: handshake observed (SYN + SYN/ACK)"
        assert "Inferred" in (flows.item(0, 11).toolTip() or "")
        assert flows.item(1, 0).text() == "UDP"
        assert flows.item(1, 11).text() == "Observed: UDP datagrams (connectionless)"
        assert flows.item(2, 0).text() == "TCP"
        assert flows.item(2, 11).text() == "Observed: mid-stream packets (no SYN captured)"

        # Role filter: source IPs only shows endpoints with sent > 0.
        role_combo = view._role_combo
        role_combo.setCurrentIndex(role_combo.findData("source"))
        assert view._endpoints_table.rowCount() == 3
        assert {view._endpoints_table.item(r, 0).text() for r in range(3)} == {
            "192.168.1.10",
            "93.184.216.34",
            "203.0.113.7",
        }
        assert view._flows_table.rowCount() == 3
        assert "endpoints: 3 of 4; observed flows: 3 of 3" in view._filter_status.text()

        # Any role + IP substring filters both endpoint rows and flow endpoint columns.
        role_combo.setCurrentIndex(role_combo.findData("any"))
        view._filter_edit.setText("8.8.8")
        assert view._endpoints_table.rowCount() == 1
        assert view._endpoints_table.item(0, 0).text() == "8.8.8.8"
        assert view._flows_table.rowCount() == 1
        assert view._flows_table.item(0, 0).text() == "UDP"
        assert "endpoints: 1 of 4; observed flows: 1 of 3" in view._filter_status.text()

        # Transport filter TCP removes the UDP flow for the same IP query -> honest no-match state.
        transport_combo = view._transport_combo
        transport_combo.setCurrentIndex(transport_combo.findData("TCP"))
        assert view._endpoints_table.rowCount() == 1
        assert view._flows_table.rowCount() == 0
        assert view._flows_table.isHidden() is True
        assert view._flows_empty.isHidden() is False
        assert view._flows_empty.text() == "No observed flows match the current filter."
        assert "observed flows: 0 of 3" in view._filter_status.text()

        # Clearing the query leaves only the two TCP flows visible.
        view._filter_edit.clear()
        assert view._endpoints_table.rowCount() == 4
        assert view._flows_table.rowCount() == 2
        assert {view._flows_table.item(r, 1).text() for r in range(2)} == {
            "192.168.1.10:50000",
            "203.0.113.7:51000",
        }

        # Clear Filters resets text, role, and transport.
        view._clear_btn.click()
        assert role_combo.currentData() == "any"
        assert transport_combo.currentData() == "all"
        assert view._filter_edit.text() == ""
        assert view._endpoints_table.rowCount() == 4
        assert view._flows_table.rowCount() == 3

        # Destination role matches Endpoint B (first observed receiver) for IP queries.
        role_combo.setCurrentIndex(role_combo.findData("destination"))
        view._filter_edit.setText("93.184")
        assert view._endpoints_table.rowCount() == 1
        assert view._endpoints_table.item(0, 0).text() == "93.184.216.34"
        assert view._flows_table.rowCount() == 1
        assert view._flows_table.item(0, 0).text() == "TCP"

        # No-match state for endpoint filters.
        view._filter_edit.setText("10.99.99.99")
        assert view._endpoints_table.rowCount() == 0
        assert view._flows_table.rowCount() == 0
        assert view._endpoints_table.isHidden() is True
        assert view._flows_table.isHidden() is True
        assert view._endpoints_empty.text() == "No endpoints match the current filter."
        assert view._flows_empty.text() == "No observed flows match the current filter."

        # Double-clicking an endpoint row populates the endpoint filter with its IP.
        view.clear_filters()
        view._on_endpoint_double_clicked(0, 0)
        assert view._filter_edit.text() == "192.168.1.10"
        assert view._endpoints_table.rowCount() == 1
        assert view._flows_table.rowCount() == 3
        assert "endpoints: 1 of 4; observed flows: 3 of 3" in view._filter_status.text()

        # Clearing the model returns to genuine zero state.
        view.clear_filters()
        model.clear()
        view.refresh_analysis()
        assert view._endpoints_table.isHidden() is True
        assert view._flows_table.isHidden() is True
        assert view._endpoints_empty.isHidden() is False
        assert view._flows_empty.isHidden() is False
        assert view._endpoints_val.text() == "0"
        assert view._flows_val.text() == "0"
        assert view._tcp_val.text() == "0"
        assert view._udp_val.text() == "0"
        assert view._unflowed_val.text() == "0"
        assert view._span_val.text() == "0.00 s"
        assert view._filter_edit.isEnabled() is False
    finally:
        view.close()


def test_main_window_wires_ip_connections_and_auto_refresh(
    qapp: QApplication, tmp_path: Path
) -> None:
    db_path = tmp_path / "data" / "phase5_ui.db"
    db = DatabaseManager(db_path)
    manager = SettingsManager(db, tmp_path)
    window = MainWindow(settings_manager=manager, db_path=db_path)
    try:
        connections = window._ip_connections_view
        assert isinstance(connections, IpConnectionsView)

        window.navigate_to("ip_connections")
        assert window._stack.currentWidget() is connections
        assert window._header_section_label.text() == "IP & Connections"
        assert connections._endpoints_val.text() == "0"

        # Packets captured into the shared model refresh immediately on navigation.
        window._live_capture_view.packet_model.append_packets(_ui_dataset()[:3])
        window.navigate_to("ip_connections")
        assert connections._endpoints_val.text() == "2"
        assert connections._flows_val.text() == "1"
        assert connections._flows_table.item(0, 11).text() == (
            "Inferred: handshake observed (SYN + SYN/ACK)"
        )

        # Live stats-poller refresh is throttled but updates once the window passes.
        window._live_capture_view.packet_model.append_packets(_ui_dataset()[3:])
        connections._last_refresh_monotonic = time.monotonic() - 5.0
        window._on_live_stats_updated(None)
        assert connections._endpoints_val.text() == "4"
        assert connections._flows_val.text() == "3"
        assert "from 5 retained packet(s)" in connections._filter_status.text()

        # A throttled refresh with unchanged packet count keeps the cached table intact.
        before = connections._last_refresh_monotonic
        window._on_live_stats_updated(None)
        assert connections._last_refresh_monotonic == before

        # Idle transition flushes directly even within the throttle window.
        reply = _make_record(
            6,
            3.5,
            src="8.8.8.8",
            dst="192.168.1.10",
            protocol="DNS",
            stack=("Ethernet", "IPv4", "UDP", "DNS"),
            src_port=53,
            dst_port=5353,
            length=90,
            direction="Incoming",
        )
        window._live_capture_view.packet_model.append_packets([reply])
        window._on_status_changed("Idle")
        assert "from 6 retained packet(s)" in connections._filter_status.text()
        # The UDP reply joined the existing bidirectional DNS flow.
        udp_row = next(
            r
            for r in range(connections._flows_table.rowCount())
            if connections._flows_table.item(r, 0).text() == "UDP"
        )
        assert connections._flows_table.item(udp_row, 5).text() == "2"
        assert connections._flows_table.item(udp_row, 3).text() == "1 / 1"

        # Theme toggle remains safe for the table-based view.
        window._toggle_theme()
        assert window._stack.currentWidget() is connections
        assert connections._endpoints_table.rowCount() == 4
    finally:
        window.close()
