"""Automated tests for Phase 6: non-destructive packet filters, search, and Packet Explorer UI."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw  # type: ignore import-untyped

from app import __version__
from app.main_window import MainWindow
from app.navigation import NAV_ITEMS
from app.settings import SettingsManager
from database.db import DatabaseManager
from engine.packet_filter import (
    FILTER_SYNTAX_HELP,
    SUPPORTED_FILTER_FIELDS,
    SUPPORTED_PROTOCOL_TOKENS,
    FilterCriteria,
    FilterSyntaxError,
    FilterValueError,
    PacketFilterError,
    build_packet_filter,
    filter_packets,
    normalize_protocol_token,
    parse_optional_packet_size,
    parse_optional_port,
)
from engine.packet_record import PacketRecord, extract_basic_packet_record
from engine.protocol_detector import (
    CONFIDENCE_INFERRED,
    CONFIDENCE_NOT_DECODED,
    CONFIDENCE_VERIFIED,
)
from ui.capture.packet_table_model import PacketTableModel
from ui.packets.packet_explorer_view import PacketExplorerView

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
    length: int = 78,
    stack: tuple[str, ...] = ("Ethernet", "IPv4", "UDP", "DNS"),
    src_port: int | None = 53000,
    dst_port: int | None = 53,
    flags: str = "",
    direction: str = "Outgoing",
    interface: str = "Wi-Fi",
    raw: bytes = b"",
    confidence: str = CONFIDENCE_VERIFIED,
    inferred: str = "",
    reason: str = "Verified protocol header",
    encrypted: bool = False,
    truncated: bool = False,
) -> PacketRecord:
    return PacketRecord(
        index=index,
        timestamp=BASE_TS + ts_offset,
        time_str=f"00:00:{ts_offset:06.3f}",
        src_ip=src,
        dst_ip=dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=flags,
        direction=direction,
        interface_name=interface,
        raw_bytes=raw,
        protocol_confidence=confidence,
        inferred_protocol=inferred,
        protocol_stack=stack,
        detection_reason=reason,
        is_encrypted=encrypted,
        is_truncated=truncated,
        link_layer="Ether",
    )


def _sample_packets() -> list[PacketRecord]:
    return [
        _make_record(
            1,
            0.0,
            raw=b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
            reason="Verified DNS header",
        ),
        _make_record(
            2,
            0.040,
            dst="93.184.216.34",
            protocol="HTTPS/TLS",
            length=517,
            stack=("Ethernet", "IPv4", "TCP", "HTTPS/TLS"),
            src_port=50000,
            dst_port=443,
            flags="PSH, ACK",
            raw=b"\x16\x03\x03\x00\x10client-hello",
            reason="Verified TLS ClientHello",
            encrypted=True,
        ),
        _make_record(
            3,
            0.080,
            src="10.0.0.5",
            dst="192.168.1.10",
            protocol="HTTP",
            length=410,
            stack=("Ethernet", "IPv4", "TCP", "HTTP"),
            src_port=51000,
            dst_port=80,
            flags="PSH, ACK",
            direction="Incoming",
            interface="Ethernet",
            raw=b"GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n",
            reason="Verified HTTP request",
        ),
        _make_record(
            4,
            0.120,
            dst="203.0.113.9",
            protocol="TCP",
            length=74,
            stack=("Ethernet", "IPv4", "TCP"),
            src_port=50001,
            dst_port=443,
            flags="SYN",
            confidence=CONFIDENCE_INFERRED,
            inferred="HTTPS/TLS",
            reason="Verified TCP; Estimated from TCP port 443 (not verified by payload)",
        ),
        _make_record(
            5,
            0.160,
            src="203.0.113.9",
            dst="192.168.1.10",
            protocol="TCP",
            length=74,
            stack=("Ethernet", "IPv4", "TCP"),
            src_port=443,
            dst_port=50001,
            flags="SYN, ACK",
            direction="Incoming",
            confidence=CONFIDENCE_INFERRED,
            inferred="HTTPS/TLS",
            reason="Verified TCP; Estimated from TCP port 443 (not verified by payload)",
        ),
        _make_record(
            6,
            0.200,
            dst="198.51.100.7",
            protocol="UDP",
            length=60,
            stack=("Ethernet", "IPv4", "UDP"),
            src_port=53001,
            dst_port=443,
            reason="Verified UDP transport header; application payload not decoded",
        ),
        _make_record(
            7,
            0.240,
            dst="1.1.1.1",
            protocol="ICMP",
            length=98,
            stack=("Ethernet", "IPv4", "ICMP"),
            src_port=None,
            dst_port=None,
            reason="Verified ICMP header",
        ),
        _make_record(
            8,
            0.280,
            src="192.168.1.1",
            dst="192.168.1.10",
            protocol="ARP",
            length=42,
            stack=("Ethernet", "ARP"),
            src_port=None,
            dst_port=None,
            direction="Unknown",
            interface="Ethernet",
            reason="Verified ARP header",
        ),
        _make_record(
            9,
            0.320,
            src="2001:db8::1",
            dst="2001:db8::2",
            protocol="HTTPS/TLS",
            length=640,
            stack=("Ethernet", "IPv6", "TCP", "HTTPS/TLS"),
            src_port=52000,
            dst_port=443,
            flags="PSH, ACK",
            raw=b"\x16\x03\x03",
            reason="Verified TLS ClientHello",
            encrypted=True,
        ),
        _make_record(
            10,
            0.400,
            src="fe80::1",
            dst="ff02::1",
            protocol="ICMPv6",
            length=86,
            stack=("Ethernet", "IPv6", "ICMPv6"),
            src_port=None,
            dst_port=None,
            interface="Ethernet",
            reason="Verified ICMPv6 header",
        ),
        _make_record(
            11,
            0.440,
            dst="198.51.100.53",
            protocol="TCP",
            length=66,
            stack=("Ethernet", "IPv4", "TCP"),
            src_port=50002,
            dst_port=53,
            flags="SYN",
            reason="Verified TCP transport header; no known application signature in payload",
        ),
        _make_record(
            12,
            0.480,
            src="0.0.0.0",
            dst="255.255.255.255",
            protocol="DHCP",
            length=342,
            stack=("Ethernet", "IPv4", "UDP", "DHCP"),
            src_port=68,
            dst_port=67,
            raw=b"\x01\x01\x06\x00dhcp-discover",
            reason="Verified DHCP header",
        ),
        _make_record(
            13,
            0.520,
            src="—",
            dst="—",
            protocol="Not Decoded",
            length=14,
            stack=("Ethernet",),
            src_port=None,
            dst_port=None,
            direction="Unknown",
            raw=b"\x00\x01\x02",
            confidence=CONFIDENCE_NOT_DECODED,
            reason="Only an Ethernet frame was decoded; upper layers not present",
        ),
    ]


def _matching_indices(criteria: FilterCriteria | None = None) -> list[int]:
    return [packet.index for packet in filter_packets(_sample_packets(), criteria)]


def test_no_filter_is_inactive_and_preserves_original_packets() -> None:
    packets = _sample_packets()
    snapshot = list(packets)

    default_filter = build_packet_filter()
    assert default_filter.is_active is False
    assert filter_packets(packets, FilterCriteria()).__class__ is tuple
    result = filter_packets(packets, FilterCriteria())
    assert [packet.index for packet in result] == list(range(1, 14))
    assert result[0] is packets[0]
    assert packets == snapshot
    assert len(packets) == 13

    whitespace_only = build_packet_filter(FilterCriteria(search_text="   ", expression="  "))
    assert whitespace_only.is_active is False
    assert len(whitespace_only.apply(packets)) == 13


def test_structured_ip_protocol_port_and_size_filters() -> None:
    assert _matching_indices(FilterCriteria(src_ip="192.168.1.10")) == [1, 2, 4, 6, 7, 11]
    assert _matching_indices(FilterCriteria(dst_ip="192.168.1.10")) == [3, 5, 8]
    assert _matching_indices(FilterCriteria(src_ip="2001:DB8::1")) == [9]
    assert _matching_indices(FilterCriteria(dst_ip="2001:db8::2")) == [9]

    assert _matching_indices(FilterCriteria(protocol="tcp")) == [2, 3, 4, 5, 9, 11]
    assert _matching_indices(FilterCriteria(protocol="UDP")) == [1, 6, 12]
    assert _matching_indices(FilterCriteria(protocol="dns")) == [1]
    assert _matching_indices(FilterCriteria(protocol="HTTPS/TLS")) == [2, 9]
    assert _matching_indices(FilterCriteria(protocol="https")) == [2, 9]
    assert _matching_indices(FilterCriteria(protocol="http")) == [3]
    assert _matching_indices(FilterCriteria(protocol="icmp")) == [7]
    assert _matching_indices(FilterCriteria(protocol="icmpv6")) == [10]
    assert _matching_indices(FilterCriteria(protocol="arp")) == [8]
    assert _matching_indices(FilterCriteria(protocol="dhcp")) == [12]
    assert _matching_indices(FilterCriteria(protocol="not_decoded")) == [13]
    assert _matching_indices(FilterCriteria(protocol="ipv4")) == [1, 2, 3, 4, 5, 6, 7, 11, 12]
    assert _matching_indices(FilterCriteria(protocol="ethernet")) == list(range(1, 14))
    assert _matching_indices(FilterCriteria(protocol="unknown")) == []

    # Verified HTTPS/TLS filter must not promote port-443 inferred TCP records.
    assert 4 not in _matching_indices(FilterCriteria(protocol="https"))
    assert 5 not in _matching_indices(FilterCriteria(protocol="https"))

    assert _matching_indices(FilterCriteria(src_port=53000)) == [1]
    assert _matching_indices(FilterCriteria(dst_port=443)) == [2, 4, 6, 9]
    assert _matching_indices(FilterCriteria(dst_port=53)) == [1, 11]
    assert _matching_indices(FilterCriteria(src_port=0)) == []

    assert _matching_indices(FilterCriteria(min_size=500)) == [2, 9]
    assert _matching_indices(FilterCriteria(max_size=60)) == [6, 8, 13]
    assert _matching_indices(FilterCriteria(min_size=60, max_size=80)) == [1, 4, 5, 6, 11]
    assert _matching_indices(FilterCriteria(min_size=42, max_size=42)) == [8]
    assert _matching_indices(FilterCriteria(min_size=0)) == list(range(1, 14))

    combined = FilterCriteria(src_ip="192.168.1.10", protocol="tcp", dst_port=443)
    assert _matching_indices(combined) == [2, 4]


def test_structured_search_matches_metadata_and_ascii_payload() -> None:
    assert _matching_indices(FilterCriteria(search_text="example")) == [1, 3]
    assert _matching_indices(FilterCriteria(search_text="Host: example.org")) == [3]
    assert _matching_indices(FilterCriteria(search_text="GET /index.html")) == [3]
    assert _matching_indices(FilterCriteria(search_text="gEt /InDeX")) == [3]
    assert _matching_indices(FilterCriteria(search_text="https/tls")) == [2, 4, 5, 9]
    assert _matching_indices(FilterCriteria(search_text="Estimated from TCP port 443")) == [4, 5]
    assert _matching_indices(FilterCriteria(search_text="SYN, ACK")) == [5]
    assert _matching_indices(FilterCriteria(search_text="203.0.113.9")) == [4, 5]
    assert _matching_indices(FilterCriteria(search_text="50001")) == [4, 5]
    assert _matching_indices(FilterCriteria(search_text="198.51.100.7:443")) == [6]
    assert _matching_indices(FilterCriteria(search_text="not decoded")) == [6, 13]
    assert _matching_indices(FilterCriteria(search_text="Only an Ethernet frame was decoded")) == [13]
    assert _matching_indices(FilterCriteria(search_text="icmpv6")) == [10]
    assert _matching_indices(FilterCriteria(search_text="definitely-not-in-capture")) == []

    wifi_indices = [p.index for p in _sample_packets() if p.interface_name == "Wi-Fi"]
    assert _matching_indices(FilterCriteria(search_text="wI-fI")) == wifi_indices
    assert _matching_indices(FilterCriteria(protocol="tcp", search_text="syn")) == [4, 5, 11]
    assert _matching_indices(FilterCriteria(expression="tcp.port == 443", search_text="SYN")) == [4, 5]


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("tcp", [2, 3, 4, 5, 9, 11]),
        ("UDP", [1, 6, 12]),
        ("dns", [1]),
        ("http", [3]),
        ("https", [2, 9]),
        ("tls", [2, 9]),
        ("ssh", []),
        ("ftp", []),
        ("icmp", [7]),
        ("icmpv6", [10]),
        ("arp", [8]),
        ("dhcp", [12]),
        ("ntp", []),
        ("not_decoded", [13]),
        ("ipv4", [1, 2, 3, 4, 5, 6, 7, 11, 12]),
        ("ipv6", [9, 10]),
        ("ethernet", list(range(1, 14))),
        ("unknown", []),
        ("ip.addr == 192.168.1.10", [1, 2, 3, 4, 5, 6, 7, 8, 11]),
        ("IP.ADDR == 192.168.1.10", [1, 2, 3, 4, 5, 6, 7, 8, 11]),
        ("ip.addr != 192.168.1.10", [9, 10, 12, 13]),
        ("ip.src == 10.0.0.5", [3]),
        ("ip.dst == 192.168.1.10", [3, 5, 8]),
        ("ip.addr == 2001:DB8::1", [9]),
        ("ip.dst == 2001:db8::2", [9]),
        ("ip.addr != 2001:db8::1", [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13]),
        ("tcp.port == 443", [2, 4, 5, 9]),
        ("tcp.port != 443", [3, 11]),
        ("udp.port == 53", [1]),
        ("udp.port == 443", [6]),
        ("tcp.port == 53", [11]),
        ("tcp.srcport == 50000", [2]),
        ("tcp.srcport == 443", [5]),
        ("tcp.dstport == 443", [2, 4, 9]),
        ("udp.srcport == 53000", [1]),
        ("udp.dstport == 53", [1]),
        ("udp.dstport != 53", [6, 12]),
        ("proto == dns", [1]),
        ("proto != tcp", [1, 6, 7, 8, 10, 12, 13]),
        ("protocol == https", [2, 9]),
        ("proto == https/tls", [2, 9]),
        ("frame.len >= 500", [2, 9]),
        ("frame.len > 500", [2, 9]),
        ("frame.len < 60", [8, 13]),
        ("frame.len <= 60", [6, 8, 13]),
        ("frame.len == 42", [8]),
        ("frame.len != 42", [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13]),
        ("frame.len > 600", [9]),
        ("frame.len < 640", [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13]),
    ],
)
def test_documented_expression_shorthands_and_fields(expression: str, expected: list[int]) -> None:
    assert _matching_indices(FilterCriteria(expression=expression)) == expected


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("tcp && ip.addr == 192.168.1.10", [2, 3, 4, 5, 11]),
        ("tcp && tcp.port == 443 && !(ip.src == 203.0.113.9)", [2, 4, 9]),
        ("dns || tcp.port == 443", [1, 2, 4, 5, 9]),
        # Precedence: http || (tcp && ip.addr == 2001:db8::2), not (http || tcp) && ...
        ("http || tcp && ip.addr == 2001:db8::2", [3, 9]),
        ("(tcp && ip.src == 192.168.1.10) || dns", [1, 2, 4, 11]),
        ("!(dns || icmp)", [2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13]),
        ("!!tcp", [2, 3, 4, 5, 9, 11]),
        ("tcp && !tcp.port == 443", [3, 11]),
        ("dns || http || icmp", [1, 3, 7]),
        ("(udp && udp.dstport == 53) || (tcp && tcp.dstport == 443)", [1, 2, 4, 9]),
        ("tcp&&frame.len>=500", [2, 9]),
        ("IP.SRC == 192.168.1.10 && TCP", [2, 4, 11]),
    ],
)
def test_combined_expression_logic_and_precedence(expression: str, expected: list[int]) -> None:
    assert _matching_indices(FilterCriteria(expression=expression)) == expected


def test_expression_combines_with_structured_filters_using_and() -> None:
    criteria = FilterCriteria(
        src_ip="192.168.1.10",
        min_size=70,
        expression="tcp || dns || frame.len >= 300",
    )
    assert _matching_indices(criteria) == [1, 2, 4]

    assert _matching_indices(FilterCriteria(protocol="tcp", expression="udp")) == []
    assert _matching_indices(FilterCriteria(protocol="tcp", expression="udp.port == 53")) == []
    assert _matching_indices(FilterCriteria(dst_ip="8.8.8.8", expression="tcp")) == []


@pytest.mark.parametrize(
    ("expression", "expected_fragment"),
    [
        ("ip.addr = 192.168.1.10", "Unsupported character '='"),
        ("tcp & udp", "Unsupported character '&'"),
        ("tcp &&& udp", "Unsupported character '&'"),
        ("ip.addr >= 192.168.1.10", "Operator '>=' is not supported for 'ip.addr'"),
        ("tcp.port > 443", "Operator '>' is not supported for 'tcp.port'"),
        ("ip.addr == 999.1.1.1", "Value for 'ip.addr' must be a valid IPv4 or IPv6 address"),
        ("ip.addr == 192.168.1.0/24", "CIDR ranges and hostnames are not supported"),
        ("tcp.port == 70000", "Invalid port 70000 for 'tcp.port'"),
        ("udp.port == abc", "Invalid port 'abc' for 'udp.port'"),
        ("frame.len > -1", "Invalid packet size -1 for 'frame.len'"),
        ("frame.len >= ten", "Invalid packet size 'ten' for 'frame.len'"),
        ("http.host == example.com", "Unsupported filter field 'http.host'"),
        ("tcp == 1", "Unsupported filter field 'tcp'"),
        ("proto == ftp2", "Unsupported protocol 'ftp2' for 'proto'"),
        ("foo", "Unsupported protocol shorthand or field 'foo'"),
        ("ip.addr", "Expected a comparison operator after 'ip.addr'"),
        ("ip.addr ==", "Expected a value after '==' for 'ip.addr' at end of expression"),
        ("ip.addr == && tcp", "Expected a value after '==' for 'ip.addr'"),
        ("tcp &&", "Unexpected end of filter expression"),
        ("&& tcp", "Unexpected token '&&'"),
        ("tcp udp", "Unexpected token 'udp'"),
        ("()", "Empty parentheses"),
        ("(tcp || udp", "Missing closing ')'"),
        (")", "Unexpected token ')'"),
        ("!", "Unexpected end of filter expression"),
        ("tcp || (udp && )", "Unexpected token ')'"),
    ],
)
def test_unsupported_expression_syntax_gives_useful_errors(
    expression: str, expected_fragment: str
) -> None:
    with pytest.raises(FilterSyntaxError) as excinfo:
        build_packet_filter(FilterCriteria(expression=expression))
    message = str(excinfo.value)
    assert expected_fragment in message
    assert len(message) > len(expected_fragment)


def test_expression_error_messages_list_supported_syntax() -> None:
    with pytest.raises(FilterSyntaxError) as field_error:
        build_packet_filter(FilterCriteria(expression="http.host == example.com"))
    for field in ("ip.addr", "tcp.port", "frame.len"):
        assert field in str(field_error.value)
        assert field in SUPPORTED_FILTER_FIELDS

    with pytest.raises(FilterSyntaxError) as token_error:
        build_packet_filter(FilterCriteria(expression="made_up_protocol"))
    for token in ("tcp", "udp", "dns", "https"):
        assert token in str(token_error.value)
        assert token in SUPPORTED_PROTOCOL_TOKENS

    assert normalize_protocol_token(" HTTPS/TLS ") == "https/tls"
    assert normalize_protocol_token("Not Decoded") == "not decoded"
    assert normalize_protocol_token("does-not-exist") is None


@pytest.mark.parametrize(
    ("criteria", "expected_fragment"),
    [
        (FilterCriteria(src_ip="not-an-ip"), "Source IP filter must be a valid IPv4 or IPv6 address"),
        (FilterCriteria(dst_ip="999.1.1.1"), "Destination IP filter must be a valid IPv4 or IPv6 address"),
        (FilterCriteria(src_ip="192.168.1.0/24"), "CIDR ranges and hostnames are not supported"),
        (FilterCriteria(dst_ip="example.com"), "Destination IP filter must be a valid IPv4 or IPv6 address"),
        (FilterCriteria(protocol="made-up"), "Unsupported protocol 'made-up'"),
        (FilterCriteria(src_port=65536), "Source port must be between 0 and 65535"),
        (FilterCriteria(dst_port=-1), "Destination port must be between 0 and 65535"),
        (FilterCriteria(min_size=-1), "Minimum packet size must be 0 or greater"),
        (FilterCriteria(max_size=-5), "Maximum packet size must be 0 or greater"),
        (
            FilterCriteria(min_size=500, max_size=100),
            "Minimum packet size (500) cannot be greater than maximum packet size (100)",
        ),
    ],
)
def test_invalid_structured_criteria_raise_value_errors(
    criteria: FilterCriteria, expected_fragment: str
) -> None:
    with pytest.raises(FilterValueError) as excinfo:
        build_packet_filter(criteria)
    assert expected_fragment in str(excinfo.value)
    assert isinstance(excinfo.value, PacketFilterError)
    assert isinstance(excinfo.value, ValueError)


def test_port_and_size_input_helpers_accept_blank_and_validate() -> None:
    assert parse_optional_port("") is None
    assert parse_optional_port("   ") is None
    assert parse_optional_port(" 443 ") == 443
    assert parse_optional_port("0") == 0
    assert parse_optional_port("65535") == 65535

    for bad, fragment in (
        ("abc", "Source port must be a whole number between 0 and 65535"),
        ("-1", "Source port must be between 0 and 65535"),
        ("65536", "Source port must be between 0 and 65535"),
        ("1.5", "Source port must be a whole number between 0 and 65535"),
    ):
        with pytest.raises(FilterValueError) as excinfo:
            parse_optional_port(bad, field_label="Source port")
        assert fragment in str(excinfo.value)

    assert parse_optional_packet_size("") is None
    assert parse_optional_packet_size("   ") is None
    assert parse_optional_packet_size("0") == 0
    assert parse_optional_packet_size(" 1500 ") == 1500

    for bad, fragment in (
        ("abc", "Maximum packet size must be a whole number of bytes 0 or greater"),
        ("-5", "Maximum packet size must be 0 or greater"),
        ("10.5", "Maximum packet size must be a whole number of bytes 0 or greater"),
    ):
        with pytest.raises(FilterValueError) as excinfo:
            parse_optional_packet_size(bad, field_label="Maximum packet size")
        assert fragment in str(excinfo.value)


def test_filtering_real_scapy_packets_uses_actual_decoded_protocols() -> None:
    dns_packet = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    http_packet = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51000, dport=80, flags="PA")
        / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    icmp_packet = Ether() / IP(src="192.168.1.10", dst="1.1.1.1") / ICMP()
    arp_packet = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.10")
    syn_443_packet = (
        Ether() / IP(src="192.168.1.10", dst="203.0.113.9") / TCP(sport=50001, dport=443, flags="S")
    )
    raw_packets = [dns_packet, http_packet, icmp_packet, arp_packet, syn_443_packet]
    for offset, packet in enumerate(raw_packets, start=1):
        packet.time = BASE_TS + offset

    records = [
        extract_basic_packet_record(packet, offset, frozenset({"192.168.1.10"}), "Wi-Fi")
        for offset, packet in enumerate(raw_packets, start=1)
    ]
    assert [record.protocol for record in records] == ["DNS", "HTTP", "ICMP", "ARP", "TCP"]
    assert records[4].inferred_protocol == "HTTPS/TLS"

    def indices(criteria: FilterCriteria) -> list[int]:
        return [record.index for record in filter_packets(records, criteria)]

    assert indices(FilterCriteria(protocol="dns")) == [1]
    assert indices(FilterCriteria(expression="tcp.port == 80")) == [2]
    assert indices(FilterCriteria(expression="tcp")) == [2, 5]
    assert indices(FilterCriteria(expression="icmp")) == [3]
    assert indices(FilterCriteria(expression="arp")) == [4]
    # The SYN on TCP/443 carries only an inferred port hint and is not verified TLS.
    assert indices(FilterCriteria(expression="https")) == []
    assert indices(FilterCriteria(protocol="https")) == []
    assert indices(FilterCriteria(search_text="GET /index.html")) == [2]
    assert indices(FilterCriteria(search_text="Host: example.com")) == [2]
    assert indices(FilterCriteria(search_text="example")) == [1, 2]
    assert indices(FilterCriteria(search_text="Estimated from TCP port 443")) == [5]
    assert indices(FilterCriteria(expression="ip.addr == 192.168.1.10 && tcp")) == [2, 5]
    assert len(records) == 5


def test_filtered_packet_table_model_is_non_destructive() -> None:
    packets = _sample_packets()
    source = PacketTableModel()
    source.append_packets(packets)
    source_snapshot = source.all_packets()

    from ui.packets.filtered_packet_table_model import FilteredPacketTableModel

    filtered = FilteredPacketTableModel(source)
    packet_filter = build_packet_filter(FilterCriteria(expression="tcp && ip.addr == 192.168.1.10"))
    filtered.set_filter(packet_filter)

    assert filtered.rowCount() == 5
    assert source.rowCount() == 13
    assert source.all_packets() == source_snapshot
    assert [filtered.packet_at(row).index for row in range(filtered.rowCount())] == [2, 3, 4, 5, 11]
    assert filtered.source_row_at(0) == 1
    assert filtered.proxy_row_for_source_row(3) == 2
    assert filtered.proxy_row_for_source_row(8) == -1
    assert filtered.columnCount() == source.columnCount()
    assert filtered.headerData(0, Qt.Orientation.Horizontal, Qt.ItemDataRole.DisplayRole) == "#"
    # Display data is delegated to the source model for the mapped source row.
    visible_second = filtered.index(1, 0)
    source_row_for_second = source.index(filtered.source_row_at(1), 0)
    for column in range(source.columnCount()):
        role = Qt.ItemDataRole.DisplayRole
        assert filtered.data(filtered.index(1, column), role) == source.data(
            source.index(filtered.source_row_at(1), column), role
        )
    assert visible_second.isValid()
    assert source.packet_at(source_row_for_second.row()).index == 3

    # New source packets can be appended without changing older rows or original records.
    filtered.append_source_rows(13, 14)
    assert filtered.rowCount() == 5
    extra_match = _make_record(
        14,
        0.600,
        protocol="TCP",
        length=90,
        stack=("Ethernet", "IPv4", "TCP"),
        src_port=50003,
        dst_port=443,
        flags="SYN",
    )
    _ = extra_match
    assert len(source.all_packets()) == 13

    filtered.set_filter(build_packet_filter(FilterCriteria(expression="udp.port == 53")))
    assert filtered.rowCount() == 1
    assert filtered.packet_at(0).index == 1


def test_packet_explorer_filter_ui_apply_select_search_and_clear(qapp: QApplication) -> None:
    model = PacketTableModel()
    model.append_packets(_sample_packets())
    view = PacketExplorerView(model)
    try:
        assert view._filter_status.text() == "Showing 13 of 13 retained packets."
        assert view._table_view.model() is model
        assert view._empty_banner.isHidden() is True
        assert view._no_match_banner.isHidden() is True
        assert view._filter_error.isHidden() is True

        # The filter panel can collapse to reveal more packet rows without clearing anything.
        assert view._filter_card.isHidden() is False
        view._toggle_filters_btn.click()
        assert view._filters_collapsed is True
        assert view._filter_card.isHidden() is True
        assert view._toggle_filters_btn.text() == "Show Filters"
        view._toggle_filters_btn.click()
        assert view._filters_collapsed is False
        assert view._filter_card.isHidden() is False
        assert view._toggle_filters_btn.text() == "Hide Filters"

        # Structured filters combine: source IP + protocol + destination port.
        view._src_ip_edit.setText("192.168.1.10")
        view._protocol_combo.setCurrentIndex(view._protocol_combo.findData("tcp"))
        view._dst_port_edit.setText("443")
        view._apply_btn.click()

        assert view._current_filter is not None
        assert view._current_filter.is_active is True
        assert view._table_view.model() is view._filtered_model
        assert view._filtered_model.rowCount() == 2
        assert [view._filtered_model.packet_at(row).index for row in range(2)] == [2, 4]
        assert model.rowCount() == 13
        assert view._filter_status.text() == "Showing 2 of 13 retained packets (filters active)."
        assert view._empty_banner.isHidden() is True
        assert view._no_match_banner.isHidden() is True
        assert view._filter_error.isHidden() is True

        # Selecting a visible filtered row inspects the mapped source packet.
        view._table_view.selectRow(1)
        assert view._table_view.currentIndex().row() == 1
        assert view._filtered_model.packet_at(1).index == 4
        assert view._tree.topLevelItemCount() >= 1
        assert view._hex_ascii_edit.toPlainText() != ""
        assert view._filtered_model.source_row_at(1) == 3

        # select_row works with filtered rows and with a hidden source row without changing filters.
        view.select_row(1)
        assert view._table_view.currentIndex().row() == 0
        assert view._tree.topLevelItemCount() >= 1
        view.select_row(8)  # Source row 8 (IPv6 TLS) is hidden by the filter.
        assert view._filtered_model.rowCount() == 2
        assert view._table_view.currentIndex().row() == 0

        # Expression combines with structured fields (AND) and source stays unchanged.
        view.clear_filters()
        assert view._table_view.model() is model
        assert view._current_filter is None
        assert view._src_ip_edit.text() == ""
        assert view._protocol_combo.currentIndex() == 0
        assert view._dst_port_edit.text() == ""
        assert view._filter_status.text() == "Showing 13 of 13 retained packets."

        view._expression_edit.setText("tcp && ip.addr == 192.168.1.10")
        view._protocol_combo.setCurrentIndex(view._protocol_combo.findData("tcp"))
        view._apply_btn.click()
        assert [view._filtered_model.packet_at(row).index for row in range(view._filtered_model.rowCount())] == [
            2,
            3,
            4,
            5,
            11,
        ]

        # Search field is a case-insensitive substring search over metadata and ASCII payload.
        view.clear_filters()
        view._search_edit.setText("gEt /InDeX")
        view._apply_btn.click()
        assert view._filtered_model.rowCount() == 1
        assert view._filtered_model.packet_at(0).index == 3
        assert view._filter_status.text() == "Showing 1 of 13 retained packets (filters active)."

        view.clear_filters()
        assert view._search_edit.text() == ""
        assert view._current_filter is None
        assert view._table_view.model() is model
        assert model.all_packets() == tuple(_sample_packets())
        assert view._filter_status.text() == "Showing 13 of 13 retained packets."
    finally:
        view.close()


def test_packet_explorer_no_match_invalid_input_and_recovery(qapp: QApplication) -> None:
    model = PacketTableModel()
    model.append_packets(_sample_packets())
    view = PacketExplorerView(model)
    try:
        # Valid filter with zero matches shows an honest no-match state, not the empty-capture state.
        view._expression_edit.setText("ip.addr == 10.9.9.9")
        view._apply_btn.click()
        assert view._current_filter is not None
        assert view._filtered_model.rowCount() == 0
        assert view._filter_status.text() == "Showing 0 of 13 retained packets (filters active)."
        assert view._no_match_banner.isHidden() is False
        assert view._empty_banner.isHidden() is True
        assert model.rowCount() == 13

        # Invalid expression reports a useful error and keeps previous valid results active.
        view._expression_edit.setText("ip.addr == 999.1.1.1")
        view._apply_btn.click()
        assert view._filter_error.isHidden() is False
        error_text = view._filter_error.text()
        assert "Filter not applied" in error_text
        assert "Value for 'ip.addr' must be a valid IPv4 or IPv6 address" in error_text
        assert view._filtered_model.rowCount() == 0
        assert view._filter_status.text() == "Showing 0 of 13 retained packets (filters active)."

        view._expression_edit.setText("tcp &&")
        view._apply_btn.click()
        assert "Unexpected end of filter expression" in view._filter_error.text()
        assert view._current_filter is not None
        assert view._table_view.model() is view._filtered_model

        # Invalid structured port input is rejected with a field-specific message.
        view.clear_filters()
        view._src_port_edit.setText("not-a-port")
        view._apply_btn.click()
        assert view._filter_error.isHidden() is False
        assert "Source port must be a whole number between 0 and 65535" in view._filter_error.text()
        assert view._current_filter is None
        assert view._table_view.model() is model
        assert view._no_match_banner.isHidden() is True

        # Size range validation is explicit and non-destructive.
        view._src_port_edit.clear()
        view._min_size_edit.setText("500")
        view._max_size_edit.setText("100")
        view._apply_btn.click()
        assert "Minimum packet size (500) cannot be greater than maximum packet size (100)" in (
            view._filter_error.text()
        )
        assert view._table_view.model() is model

        # Clear Filters also clears the error banner and all fields, restoring all source rows.
        view.clear_filters()
        assert view._filter_error.isHidden() is True
        assert view._min_size_edit.text() == ""
        assert view._max_size_edit.text() == ""
        assert view._table_view.model() is model
        assert view._filter_status.text() == "Showing 13 of 13 retained packets."
        assert model.rowCount() == 13
    finally:
        view.close()


def test_packet_explorer_live_updates_and_empty_capture_states(qapp: QApplication) -> None:
    empty_model = PacketTableModel()
    empty_view = PacketExplorerView(empty_model)
    try:
        assert empty_view._filter_status.text() == "Showing 0 of 0 retained packets."
        assert empty_view._empty_banner.isHidden() is False
        assert empty_view._no_match_banner.isHidden() is True

        empty_view._expression_edit.setText("tcp")
        empty_view._apply_btn.click()
        assert empty_view._current_filter is not None
        assert empty_view._filter_status.text() == "Showing 0 of 0 retained packets (filters active)."
        assert empty_view._empty_banner.isHidden() is False
        assert empty_view._no_match_banner.isHidden() is True

        # New matching and non-matching packets arrive while the filter is already active.
        empty_model.append_packets(_sample_packets()[:2])
        assert [empty_view._filtered_model.packet_at(row).index for row in range(empty_view._filtered_model.rowCount())] == [
            2
        ]
        assert empty_view._empty_banner.isHidden() is True
        assert empty_view._no_match_banner.isHidden() is True
        assert empty_view._filter_status.text() == "Showing 1 of 2 retained packets (filters active)."

        # Appending a non-matching batch updates the total but not the matching count.
        empty_model.append_packets([_sample_packets()[5]])
        assert empty_view._filtered_model.rowCount() == 1
        assert empty_view._filter_status.text() == "Showing 1 of 3 retained packets (filters active)."

        # Resetting the retained source leaves the filter active but shows genuine empty state.
        empty_model.clear()
        assert empty_view._filtered_model.rowCount() == 0
        assert empty_view._filter_status.text() == "Showing 0 of 0 retained packets (filters active)."
        assert empty_view._empty_banner.isHidden() is False
        assert empty_view._no_match_banner.isHidden() is True

        empty_view.clear_filters()
        assert empty_view._filter_status.text() == "Showing 0 of 0 retained packets."
    finally:
        empty_view.close()


def test_packet_explorer_syntax_help_is_documented_and_not_claimed_wireshark_compatible(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    view = PacketExplorerView(PacketTableModel())
    try:
        captured: dict[str, str] = {}

        def fake_information(parent: object, title: str, text: str, *args: object, **kwargs: object) -> QMessageBox.StandardButton:
            captured["title"] = title
            captured["text"] = text
            return QMessageBox.StandardButton.Ok

        monkeypatch.setattr(QMessageBox, "information", fake_information)
        view._help_btn.click()
        assert captured["title"] == "Supported Filter Syntax"
        assert captured["text"] == FILTER_SYNTAX_HELP
        for fragment in ("ip.addr == 192.168.1.10", "tcp.port == 443", "udp.port == 53", "frame.len >= 500"):
            assert fragment in captured["text"]
        assert "not full Wireshark" in captured["text"]
        assert "not Wireshark-compatible syntax" in captured["text"]
        assert "inferred" in captured["text"].lower()
    finally:
        view.close()


def test_main_window_exposes_phase6_filters_in_packet_explorer(
    qapp: QApplication, tmp_path: Path
) -> None:
    db_path = tmp_path / "data" / "phase6_ui.db"
    db = DatabaseManager(db_path)
    manager = SettingsManager(db, tmp_path)
    window = MainWindow(settings_manager=manager, db_path=db_path)
    try:
        assert __version__ == "0.6.0-phase6"
        assert len(NAV_ITEMS) == 10
        explorer = window._packet_explorer_view
        assert isinstance(explorer, PacketExplorerView)
        window.navigate_to("packet_explorer")
        assert window._stack.currentWidget() is explorer
        assert window._header_section_label.text() == "Packet Explorer"

        live_model = window._live_capture_view.packet_model
        live_model.append_packets(_sample_packets())
        explorer._expression_edit.setText("udp.port == 53")
        explorer._apply_btn.click()
        assert explorer._filtered_model.rowCount() == 1
        assert explorer._filtered_model.packet_at(0).index == 1
        assert live_model.rowCount() == 13
        assert explorer._filter_status.text() == "Showing 1 of 13 retained packets (filters active)."

        # A newly captured DNS packet also matches the already-active filter in Packet Explorer.
        extra_dns = _make_record(
            14,
            0.600,
            dst="1.1.1.1",
            protocol="DNS",
            length=80,
            stack=("Ethernet", "IPv4", "UDP", "DNS"),
            src_port=53005,
            dst_port=53,
        )
        live_model.append_packets([extra_dns])
        assert explorer._filtered_model.rowCount() == 2
        assert explorer._filter_status.text() == "Showing 2 of 14 retained packets (filters active)."
        assert live_model.rowCount() == 14

        explorer.clear_filters()
        assert live_model.rowCount() == 14
        assert explorer._table_view.model() is live_model
        assert explorer._filter_status.text() == "Showing 14 of 14 retained packets."
    finally:
        window.close()
