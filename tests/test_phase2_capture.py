"""Automated tests for Phase 2: interface detection, capture engine, packet model, and LiveCaptureView."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication
from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, Raw  # type: ignore import-untyped

from app.settings import AppSettings
from engine.capture_engine import CaptureEngine
from engine.formatters import format_bytes, format_throughput
from engine.interface_manager import (
    InterfaceManager,
    NetworkInterfaceInfo,
    _extract_ip_list,
    classify_adapter_type,
)
from engine.packet_record import determine_direction, extract_basic_packet_record
from ui.capture.live_capture_view import LiveCaptureView
from ui.capture.packet_table_model import PacketTableModel


@pytest.fixture(scope="session")
def qapp() -> QApplication:
    """Provide an offscreen QApplication instance for headless Qt widget testing."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class _FakeSniffer:
    """Deterministic test double mimicking Scapy's AsyncSniffer lifecycle."""

    def __init__(self, iface: str, prn: Any, store: bool = False, packets: list[Any] | None = None) -> None:
        self.iface = iface
        self.prn = prn
        self.store = store
        self.running = False
        self.exception: Exception | None = None
        self._packets = packets or []

    def start(self) -> None:
        self.running = True
        for pkt in self._packets:
            self.prn(pkt)

    def stop(self, join: bool = True) -> None:
        self.running = False

    def join(self, timeout: float | None = None) -> None:
        self.running = False


class _FakeInterfaceManager(InterfaceManager):
    """Deterministic interface manager for UI testing without hardware dependencies."""

    def __init__(self, interfaces: list[NetworkInterfaceInfo]) -> None:
        self._interfaces = interfaces

    def check_capture_readiness(self) -> tuple[bool, str]:
        return True, "Ready"

    def list_interfaces(self, refresh: bool = True) -> list[NetworkInterfaceInfo]:
        return list(self._interfaces)


def test_adapter_classification_and_primary_ip() -> None:
    assert classify_adapter_type("Wi-Fi", "MediaTek Wi-Fi 6 MT7920") == "Wi-Fi"
    assert classify_adapter_type("Ethernet", "Realtek PCIe GbE Controller") == "Ethernet"
    assert classify_adapter_type("Loopback Pseudo-Interface 1", "Software Loopback") == "Loopback"
    assert classify_adapter_type("Tailscale", "Tailscale Tunnel") == "Tunnel / VPN"

    iface = NetworkInterfaceInfo(
        name="Wi-Fi",
        description="Wireless LAN",
        network_name=r"\Device\NPF_{TEST}",
        ip_addresses=("169.254.1.2", "192.168.1.50", "fe80::1"),
        mac="aa:bb:cc:dd:ee:ff",
        adapter_type="Wi-Fi",
    )
    assert iface.primary_ip == "192.168.1.50"


def test_extract_basic_packet_record_accuracy_and_direction() -> None:
    local_ips = frozenset({"192.168.1.50"})

    # Port 443 TCP packet must be labeled TCP (never assumed HTTPS just from port 443)
    tcp_pkt = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(
        src="192.168.1.50", dst="93.184.216.34"
    ) / TCP(sport=54321, dport=443, flags="SA")
    tcp_pkt.time = 1700000000.125
    rec_tcp = extract_basic_packet_record(tcp_pkt, index=1, local_ips=local_ips, interface_name="Wi-Fi")

    assert rec_tcp.protocol == "TCP"
    assert rec_tcp.src_ip == "192.168.1.50"
    assert rec_tcp.dst_ip == "93.184.216.34"
    assert rec_tcp.src_port == 54321
    assert rec_tcp.dst_port == 443
    assert rec_tcp.tcp_flags == "SYN, ACK"
    assert rec_tcp.direction == "Outgoing"
    assert rec_tcp.length == len(bytes(tcp_pkt))

    # Incoming UDP packet
    udp_pkt = Ether() / IP(src="8.8.8.8", dst="192.168.1.50") / UDP(sport=53, dport=55123)
    rec_udp = extract_basic_packet_record(udp_pkt, index=2, local_ips=local_ips, interface_name="Wi-Fi")
    assert rec_udp.protocol == "UDP"
    assert rec_udp.direction == "Incoming"

    # ICMP and ARP packets
    icmp_pkt = Ether() / IP(src="192.168.1.50", dst="1.1.1.1") / ICMP()
    assert extract_basic_packet_record(icmp_pkt, 3, local_ips, "Wi-Fi").protocol == "ICMP"

    arp_pkt = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.50")
    rec_arp = extract_basic_packet_record(arp_pkt, 4, local_ips, "Wi-Fi")
    assert rec_arp.protocol == "ARP"
    assert rec_arp.src_ip == "192.168.1.1"
    assert rec_arp.dst_ip == "192.168.1.50"

    # Unknown direction when neither endpoint matches local IPs
    assert determine_direction("10.0.0.1", "224.0.0.251", local_ips) == "Unknown"


def test_capture_engine_lifecycle_and_bounded_queue() -> None:
    iface = NetworkInterfaceInfo(
        name="Wi-Fi",
        description="Test Adapter",
        network_name=r"\Device\NPF_{TEST}",
        ip_addresses=("192.168.1.50",),
        adapter_type="Wi-Fi",
    )
    sample_packets = [
        Ether() / IP(src="192.168.1.50", dst="1.1.1.1") / TCP(sport=1000 + i, dport=80, flags="S")
        for i in range(5)
    ]

    engine = CaptureEngine(
        queue_capacity=2,
        sniffer_factory=lambda iface, prn, store: _FakeSniffer(iface, prn, store, packets=sample_packets),
    )
    engine.start(iface)
    assert engine.is_running is True

    stats = engine.get_stats()
    assert stats.total_packets == 5
    assert stats.outgoing_packets == 5
    assert stats.dropped_packets == 3  # queue_capacity=2 retained 2, dropped 3 cleanly

    drained = engine.drain_packets(max_items=10)
    assert len(drained) == 2

    engine.stop()
    assert engine.is_running is False

    engine.reset_session()
    assert engine.get_stats().total_packets == 0


def test_capture_engine_permission_error_message() -> None:
    iface = NetworkInterfaceInfo(name="Wi-Fi", description="Test", network_name=r"\Device\NPF_{TEST}")

    class _FailingSniffer(_FakeSniffer):
        def start(self) -> None:
            raise PermissionError("Access is denied")

    engine = CaptureEngine(sniffer_factory=lambda iface, prn, store: _FailingSniffer(iface, prn, store))
    with pytest.raises(RuntimeError, match="Permission denied"):
        engine.start(iface)
    assert engine.is_running is False


def test_packet_table_model_bounded_eviction() -> None:
    model = PacketTableModel(max_packets=1000)
    local_ips = frozenset({"192.168.1.50"})
    records = [
        extract_basic_packet_record(
            Ether() / IP(src="192.168.1.50", dst="8.8.8.8") / UDP(sport=1000 + i, dport=53) / Raw(b"test"),
            index=i + 1,
            local_ips=local_ips,
            interface_name="Wi-Fi",
        )
        for i in range(1005)
    ]
    model.append_packets(records)
    assert model.rowCount() == 1000
    assert model.packet_at(0).index == 6
    assert model.packet_at(999).index == 1005

    model.clear()
    assert model.rowCount() == 0


def test_live_capture_view_pause_resume_and_clear(qapp: QApplication, tmp_path: Path) -> None:
    iface = NetworkInterfaceInfo(
        name="Wi-Fi",
        description="Test Adapter",
        network_name=r"\Device\NPF_{TEST}",
        ip_addresses=("192.168.1.50",),
        adapter_type="Wi-Fi",
    )
    sniffer_holder: list[_FakeSniffer] = []

    def factory(iface: str, prn: Any, store: bool) -> _FakeSniffer:
        s = _FakeSniffer(iface, prn, store)
        sniffer_holder.append(s)
        return s

    engine = CaptureEngine(sniffer_factory=factory)
    iface_mgr = _FakeInterfaceManager([iface])
    settings = AppSettings.defaults(tmp_path)

    view = LiveCaptureView(settings=settings, interface_manager=iface_mgr, capture_engine=engine)
    try:
        view.start_capture()
        assert engine.is_running is True

        # Emit first packet while display is active
        pkt1 = Ether() / IP(src="192.168.1.50", dst="1.1.1.1") / TCP(sport=40000, dport=80, flags="S")
        sniffer_holder[0].prn(pkt1)
        view._on_poll_tick()
        assert view._table_model.rowCount() == 1

        # Pause display updates and emit second packet
        view.toggle_pause_display()
        assert engine.is_display_paused is True
        pkt2 = Ether() / IP(src="1.1.1.1", dst="192.168.1.50") / TCP(sport=80, dport=40000, flags="SA")
        sniffer_holder[0].prn(pkt2)
        view._on_poll_tick()

        # Table stays paused at 1 row, while engine stats already count 2 packets
        assert view._table_model.rowCount() == 1
        assert engine.get_stats().total_packets == 2

        # Resuming flushes buffered packet cleanly into the table
        view.toggle_pause_display()
        assert view._table_model.rowCount() == 2

        view.stop_capture()
        assert engine.is_running is False
    finally:
        view.shutdown()
        view.close()


def test_formatters() -> None:
    assert format_bytes(512) == "512 B"
    assert format_bytes(2048) == "2.00 KB"
    assert format_throughput(0) == "0 B/s"
    assert "KB/s" in format_throughput(2048)


def test_extract_ip_list_handles_scapy_mapping() -> None:
    from collections import defaultdict

    mapping = defaultdict(list, {6: ["fe80::1", "2405:f600::1"], 4: ["192.168.0.113"]})
    ips = _extract_ip_list(mapping, single_ip="192.168.0.113")
    assert ips == ["192.168.0.113", "fe80::1", "2405:f600::1"]
    assert _extract_ip_list(defaultdict(list), single_ip="") == []
