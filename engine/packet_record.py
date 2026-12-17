"""Data models and lightweight extraction for captured network packets."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from engine.protocol_detector import detect_protocol

# Human-readable TCP flag mapping in standard bit order
_TCP_FLAG_NAMES: tuple[tuple[str, str], ...] = (
    ("F", "FIN"),
    ("S", "SYN"),
    ("R", "RST"),
    ("P", "PSH"),
    ("A", "ACK"),
    ("U", "URG"),
    ("E", "ECE"),
    ("C", "CWR"),
)


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """Lightweight immutable metadata record for a captured or loaded packet."""

    index: int
    timestamp: float
    time_str: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    length: int
    tcp_flags: str
    direction: str
    interface_name: str
    raw_bytes: bytes
    protocol_confidence: str = "Verified"
    inferred_protocol: str = ""
    protocol_stack: tuple[str, ...] = field(default_factory=tuple)
    detection_reason: str = ""
    is_encrypted: bool = False
    is_truncated: bool = False
    link_layer: str = "Ether"


def format_tcp_flags(flags_obj: Any) -> str:
    """Convert Scapy TCP FlagValue into readable flag names (e.g. 'SYN, ACK')."""
    if flags_obj is None:
        return ""
    flag_chars = str(flags_obj)
    names = [label for code, label in _TCP_FLAG_NAMES if code in flag_chars]
    return ", ".join(names) if names else flag_chars


def determine_direction(src_ip: str, dst_ip: str, local_ips: frozenset[str]) -> str:
    """Determine packet direction only when local interface IPs reliably identify it."""
    if not local_ips:
        return "Unknown"
    src_is_local = src_ip in local_ips
    dst_is_local = dst_ip in local_ips
    if src_is_local and dst_is_local:
        return "Local"
    if src_is_local:
        return "Outgoing"
    if dst_is_local:
        return "Incoming"
    return "Unknown"


def extract_basic_packet_record(
    packet: Any,
    index: int,
    local_ips: frozenset[str],
    interface_name: str,
) -> PacketRecord:
    """Extract basic Phase 2 metadata from a Scapy packet without guessing protocols."""
    ts = float(getattr(packet, "time", 0.0) or 0.0)
    try:
        dt = datetime.fromtimestamp(ts)
        time_str = dt.strftime("%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"
    except (OSError, OverflowError, ValueError):
        time_str = "00:00:00.000"

    try:
        raw_bytes = bytes(packet)
    except Exception:
        raw_bytes = b""

    length = len(raw_bytes)
    src_ip = ""
    dst_ip = ""
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "Other"
    tcp_flags = ""

    # Identify network layer addresses and protocol accurately (never assume app protocol by port)
    if packet.haslayer("IP"):
        ip_layer = packet.getlayer("IP")
        src_ip = str(getattr(ip_layer, "src", "") or "")
        dst_ip = str(getattr(ip_layer, "dst", "") or "")
        protocol = "IPv4"
    elif packet.haslayer("IPv6"):
        ip6_layer = packet.getlayer("IPv6")
        src_ip = str(getattr(ip6_layer, "src", "") or "")
        dst_ip = str(getattr(ip6_layer, "dst", "") or "")
        protocol = "IPv6"
    elif packet.haslayer("ARP"):
        arp_layer = packet.getlayer("ARP")
        src_ip = str(getattr(arp_layer, "psrc", "") or "")
        dst_ip = str(getattr(arp_layer, "pdst", "") or "")
        protocol = "ARP"
    elif packet.haslayer("Ether"):
        eth_layer = packet.getlayer("Ether")
        src_ip = str(getattr(eth_layer, "src", "") or "")
        dst_ip = str(getattr(eth_layer, "dst", "") or "")
        protocol = "Ethernet"

    # Identify transport / control protocol layer where present
    if packet.haslayer("TCP"):
        tcp_layer = packet.getlayer("TCP")
        src_port = int(getattr(tcp_layer, "sport", 0))
        dst_port = int(getattr(tcp_layer, "dport", 0))
        tcp_flags = format_tcp_flags(getattr(tcp_layer, "flags", None))
        protocol = "TCP"
    elif packet.haslayer("UDP"):
        udp_layer = packet.getlayer("UDP")
        src_port = int(getattr(udp_layer, "sport", 0))
        dst_port = int(getattr(udp_layer, "dport", 0))
        protocol = "UDP"
    elif packet.haslayer("ICMP"):
        protocol = "ICMP"
    elif any(
        packet.haslayer(name)
        for name in (
            "ICMPv6EchoRequest",
            "ICMPv6EchoReply",
            "ICMPv6ND_NS",
            "ICMPv6ND_NA",
            "ICMPv6ND_RS",
            "ICMPv6ND_RA",
            "ICMPv6MLReport2",
            "ICMPv6Unknown",
        )
    ):
        protocol = "ICMPv6"

    if packet.haslayer("Ether"):
        link_layer = "Ether"
    elif packet.haslayer("Loopback"):
        link_layer = "Loopback"
    elif packet.haslayer("IP"):
        link_layer = "IP"
    elif packet.haslayer("IPv6"):
        link_layer = "IPv6"
    else:
        link_layer = "Raw"

    detection = detect_protocol(packet)
    protocol = detection.display_protocol
    direction = determine_direction(src_ip, dst_ip, local_ips) if src_ip or dst_ip else "Unknown"

    return PacketRecord(
        index=index,
        timestamp=ts,
        time_str=time_str,
        src_ip=src_ip or "—",
        dst_ip=dst_ip or "—",
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=tcp_flags,
        direction=direction,
        interface_name=interface_name,
        raw_bytes=raw_bytes,
        protocol_confidence=detection.confidence,
        inferred_protocol=detection.inferred_app_protocol or "",
        protocol_stack=detection.protocol_stack,
        detection_reason=detection.reason,
        is_encrypted=detection.is_encrypted,
        is_truncated=detection.is_truncated,
        link_layer=link_layer,
    )
