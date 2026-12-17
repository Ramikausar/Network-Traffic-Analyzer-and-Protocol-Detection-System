"""Automated tests for Phase 3: protocol detection, packet parsing, PacketExplorer, and ProtocolAnalysis."""

from __future__ import annotations

import os

import pytest
from PySide6.QtWidgets import QApplication
from scapy.all import (  # type: ignore import-untyped
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    NTP,
    TCP,
    UDP,
    Ether,
    IPv6,
    ICMPv6EchoRequest,
    Raw,
)

from engine.packet_parser import format_hex_ascii_dump, parse_packet_details
from engine.packet_record import PacketRecord, extract_basic_packet_record
from engine.protocol_detector import (
    CONFIDENCE_INFERRED,
    CONFIDENCE_NOT_DECODED,
    CONFIDENCE_UNKNOWN,
    CONFIDENCE_VERIFIED,
    analyze_protocols,
    detect_protocol,
)
from ui.capture.packet_table_model import PacketTableModel
from ui.packets.packet_explorer_view import PacketExplorerView
from ui.protocols.protocol_analysis_view import ProtocolAnalysisView


@pytest.fixture(scope="session")
def qapp() -> QApplication:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _build_tls_client_hello(sni: str = "example.com") -> bytes:
    """Build a minimal valid TLS 1.2 ClientHello record with SNI extension."""
    host_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_sni = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    extensions = len(ext_sni).to_bytes(2, "big") + ext_sni

    body = (
        b"\x03\x03"  # Client version TLS 1.2
        + (b"\xaa" * 32)  # Random
        + b"\x00"  # Session ID len 0
        + b"\x00\x02\x13\x01"  # Cipher suites
        + b"\x01\x00"  # Compression null
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    return record


def test_port_443_alone_not_verified_as_https() -> None:
    syn_443 = Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="S")
    res_syn = detect_protocol(syn_443)
    assert res_syn.display_protocol == "TCP"
    assert res_syn.verified_app_protocol is None
    assert res_syn.inferred_app_protocol == "HTTPS/TLS"

    non_tls_443 = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=50000, dport=443, flags="PA")
        / Raw(b"NOT_A_TLS_RECORD_PAYLOAD")
    )
    res_opaque = detect_protocol(non_tls_443)
    assert res_opaque.display_protocol == "TCP"
    assert res_opaque.confidence == CONFIDENCE_INFERRED
    assert res_opaque.inferred_app_protocol == "HTTPS/TLS"


def test_verified_tls_handshake_and_sni_inspection() -> None:
    tls_payload = _build_tls_client_hello("portal.example.edu")
    pkt = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51234, dport=443, flags="PA")
        / Raw(tls_payload)
    )
    rec = extract_basic_packet_record(pkt, 1, frozenset({"192.168.1.10"}), "Wi-Fi")
    assert rec.protocol == "HTTPS/TLS"
    assert rec.protocol_confidence == CONFIDENCE_VERIFIED
    assert rec.is_encrypted is True

    details = parse_packet_details(rec)
    assert details.is_encrypted is True
    assert "cannot be decrypted" in details.payload_note.lower()
    tls_layers = [layer for layer in details.layers if layer.name == "HTTPS / TLS"]
    assert len(tls_layers) == 1
    field_map = dict(tls_layers[0].fields)
    assert field_map["Handshake Message"] == "ClientHello"
    assert field_map["Server Name (SNI)"] == "portal.example.edu"


def test_verified_dns_http_ssh_ftp_dhcp_ntp_icmpv6_arp() -> None:
    local = frozenset({"192.168.1.10"})

    dns_pkt = (
        Ether()
        / IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=54000)
        / DNS(
            id=0x1234,
            qr=1,
            qd=DNSQR(qname="example.com", qtype="A"),
            an=DNSRR(rrname="example.com", rdata="93.184.216.34"),
        )
    )
    dns_rec = extract_basic_packet_record(dns_pkt, 1, local, "Wi-Fi")
    assert dns_rec.protocol == "DNS"
    assert dns_rec.protocol_confidence == CONFIDENCE_VERIFIED
    dns_details = parse_packet_details(dns_rec)
    dns_layer = next(l for l in dns_details.layers if l.name == "DNS")
    assert any("example.com" in val for _, val in dns_layer.fields)
    assert any("93.184.216.34" in val for _, val in dns_layer.fields)

    http_pkt = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=52000, dport=8080, flags="PA")
        / Raw(b"GET /status HTTP/1.1\r\nHost: local.test\r\n\r\n")
    )
    http_rec = extract_basic_packet_record(http_pkt, 2, local, "Wi-Fi")
    assert http_rec.protocol == "HTTP"
    assert http_rec.protocol_confidence == CONFIDENCE_VERIFIED

    ssh_pkt = Ether() / IP() / TCP(sport=22, dport=50001, flags="PA") / Raw(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert detect_protocol(ssh_pkt).display_protocol == "SSH"

    ftp_pkt = Ether() / IP() / TCP(sport=21, dport=50002, flags="PA") / Raw(b"220 FTP Service Ready\r\n")
    assert detect_protocol(ftp_pkt).display_protocol == "FTP"

    dhcp_pkt = (
        Ether()
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=b"\x00\x11\x22\x33\x44\x55")
        / DHCP(options=[("message-type", "discover"), "end"])
    )
    assert detect_protocol(dhcp_pkt).display_protocol == "DHCP"

    ntp_pkt = Ether() / IP() / UDP(sport=123, dport=123) / NTP()
    assert detect_protocol(ntp_pkt).display_protocol == "NTP"

    icmpv6_pkt = Ether() / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest()
    assert detect_protocol(icmpv6_pkt).display_protocol == "ICMPv6"

    arp_pkt = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.10")
    assert detect_protocol(arp_pkt).display_protocol == "ARP"


def test_truncated_and_unknown_packets_handled_safely() -> None:
    # Truncated IPv4 packet claiming len=200 but having only 34 bytes
    truncated = Ether() / IP(src="10.0.0.1", dst="10.0.0.2", len=200) / ICMP()
    rec_trunc = extract_basic_packet_record(truncated, 10, frozenset(), "Wi-Fi")
    assert rec_trunc.is_truncated is True
    assert rec_trunc.protocol_confidence == CONFIDENCE_NOT_DECODED

    details = parse_packet_details(rec_trunc)
    assert details.is_truncated is True
    assert "truncated" in details.decode_warning.lower()

    # Unknown / undecoded EtherType
    unknown_eth = Ether(type=0x88B5) / Raw(b"\x01\x02\x03\x04")
    det = detect_protocol(unknown_eth)
    assert det.confidence == CONFIDENCE_NOT_DECODED

    # Raw garbage bytes without Ethernet layer
    corrupt_rec = PacketRecord(
        index=11,
        timestamp=1700000000.0,
        time_str="00:00:00.000",
        src_ip="—",
        dst_ip="—",
        src_port=None,
        dst_port=None,
        protocol="Unknown",
        length=3,
        tcp_flags="",
        direction="Unknown",
        interface_name="Wi-Fi",
        raw_bytes=b"\xff\x00\x01",
        protocol_confidence=CONFIDENCE_UNKNOWN,
        link_layer="Raw",
    )
    corrupt_details = parse_packet_details(corrupt_rec)
    assert "0000   ff 00 01" in corrupt_details.hex_dump


def test_hex_dump_formatting() -> None:
    dump = format_hex_ascii_dump(b"Hello, World!123")
    assert dump.startswith("0000   48 65 6c 6c 6f 2c 20 57")
    assert "Hello, World!123" in dump


def test_analyze_protocols_and_views(qapp: QApplication) -> None:
    local = frozenset({"192.168.1.10"})
    packets = [
        extract_basic_packet_record(
            Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=50000, dport=53) / DNS(qd=DNSQR(qname="a.com")),
            1,
            local,
            "Wi-Fi",
        ),
        extract_basic_packet_record(
            Ether() / IP(src="192.168.1.10", dst="1.1.1.1") / TCP(sport=50001, dport=443, flags="S"),
            2,
            local,
            "Wi-Fi",
        ),
        extract_basic_packet_record(
            Ether()
            / IP(src="192.168.1.10", dst="1.1.1.1")
            / TCP(sport=50001, dport=443, flags="PA")
            / Raw(_build_tls_client_hello("api.test")),
            3,
            local,
            "Wi-Fi",
        ),
    ]

    report = analyze_protocols(packets)
    assert report.total_packets == 3
    assert report.verified_packets == 2
    assert report.inferred_hint_packets == 1
    assert (
        report.verified_packets + report.inferred_hint_packets + report.unknown_packets + report.not_decoded_packets
        == report.total_packets
    )
    assert any(row.protocol == "DNS" and row.packet_count == 1 for row in report.distribution)
    assert any(row.protocol == "HTTPS/TLS" and row.packet_count == 1 for row in report.distribution)
    assert any(hint.inferred_protocol == "HTTPS/TLS" and hint.packet_count == 1 for hint in report.inferred_hints)

    model = PacketTableModel()
    model.append_packets(packets)

    explorer = PacketExplorerView(model)
    proto_view = ProtocolAnalysisView(model)
    try:
        explorer.select_row(2)
        assert explorer._tree.topLevelItemCount() >= 4
        assert "0000" in explorer._hex_ascii_edit.toPlainText()
        assert explorer._warning_banner.isHidden() is False

        proto_view.refresh_analysis()
        assert proto_view._total_val.text() == "3"
        assert proto_view._dist_table.rowCount() == 3
        assert proto_view._hint_table.rowCount() == 1
    finally:
        explorer.close()
        proto_view.close()
