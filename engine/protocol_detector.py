"""Accurate protocol detection distinguishing Verified, Inferred, Unknown, and Not Decoded states."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from engine.packet_record import PacketRecord

CONFIDENCE_VERIFIED = "Verified"
CONFIDENCE_INFERRED = "Inferred"
CONFIDENCE_UNKNOWN = "Unknown"
CONFIDENCE_NOT_DECODED = "Not Decoded"

# Conservative well-known port hints used ONLY for 'Inferred' metadata—never as proof.
_WELL_KNOWN_TCP_HINTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS/TLS",
    465: "SMTPS/TLS",
    587: "SMTP",
    993: "IMAPS/TLS",
    995: "POP3S/TLS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

_WELL_KNOWN_UDP_HINTS: dict[int, str] = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    162: "SNMP",
    443: "QUIC/HTTPS",
    500: "IKE/IPsec",
    5353: "mDNS",
    5355: "LLMNR",
}

_HTTP_PREFIXES: tuple[bytes, ...] = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"HTTP/1.",
    b"HTTP/2",
)

_FTP_PREFIXES: tuple[bytes, ...] = (
    b"USER ",
    b"PASS ",
    b"SYST",
    b"FEAT",
    b"PWD",
    b"CWD ",
    b"PASV",
    b"EPSV",
    b"PORT ",
    b"LIST",
    b"RETR ",
    b"STOR ",
    b"QUIT",
    b"TYPE ",
    b"220 ",
    b"230 ",
    b"331 ",
    b"530 ",
)

_TLS_CONTENT_TYPES: dict[int, str] = {
    20: "ChangeCipherSpec",
    21: "Alert",
    22: "Handshake",
    23: "Application Data",
}


@dataclass(frozen=True, slots=True)
class ProtocolDetectionResult:
    """Result of multi-layer protocol identification for a single packet."""

    display_protocol: str
    confidence: str
    protocol_stack: tuple[str, ...]
    transport_protocol: str
    verified_app_protocol: str | None
    inferred_app_protocol: str | None
    reason: str
    is_encrypted: bool = False
    is_truncated: bool = False


def _extract_payload_bytes(packet: Any) -> bytes:
    """Return upper-layer Raw payload bytes if present on TCP/UDP, else empty bytes."""
    try:
        if packet.haslayer("Raw"):
            return bytes(packet.getlayer("Raw").load)
        if packet.haslayer("TCP"):
            return bytes(packet.getlayer("TCP").payload)
        if packet.haslayer("UDP"):
            return bytes(packet.getlayer("UDP").payload)
    except Exception:
        return b""
    return b""


def is_valid_tls_record(payload: bytes) -> tuple[bool, str]:
    """Check whether payload starts with a plausible TLS record header (type + version + length)."""
    if len(payload) < 5:
        return False, ""
    content_type = payload[0]
    major = payload[1]
    minor = payload[2]
    record_len = int.from_bytes(payload[3:5], "big")
    if content_type not in _TLS_CONTENT_TYPES:
        return False, ""
    # TLS / SSLv3 record versions: 0x0300 (SSL 3.0) through 0x0304 (TLS 1.3)
    if major != 3 or minor not in (0, 1, 2, 3, 4):
        return False, ""
    if record_len == 0 or record_len > 18432:
        return False, ""
    return True, _TLS_CONTENT_TYPES[content_type]


def extract_tls_sni(payload: bytes) -> str | None:
    """Safely extract unencrypted Server Name Indication (SNI) from a TLS ClientHello if present."""
    try:
        # TLS Record (5 bytes) + Handshake header (4 bytes) + ClientVersion (2) + Random (32)
        if len(payload) < 44 or payload[0] != 22 or payload[5] != 1:
            return None
        pos = 43
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(payload):
            return None
        cipher_len = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2 + cipher_len
        if pos + 1 > len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return None
        ext_total = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2
        ext_end = min(len(payload), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(payload[pos : pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2 : pos + 4], "big")
            pos += 4
            if ext_type == 0 and pos + ext_len <= ext_end and ext_len >= 5:
                name_type = payload[pos + 2]
                name_len = int.from_bytes(payload[pos + 3 : pos + 5], "big")
                if name_type == 0 and pos + 5 + name_len <= ext_end:
                    return payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace").strip().lower()
            pos += ext_len
    except Exception:
        return None
    return None


def extract_http_host(payload: bytes) -> str | None:
    """Extract the HTTP Host header from a plaintext HTTP request if present."""
    try:
        head_bytes = payload.split(b"\r\n\r\n", 1)[0][:2048]
        text = head_bytes.decode("latin-1", errors="replace")
        for line in text.splitlines()[1:25]:
            if line.lower().startswith("host:"):
                host_val = line.split(":", 1)[1].strip()
                # Strip optional :port suffix (handling IPv6 bracketed hosts safely)
                if host_val.startswith("[") and "]" in host_val:
                    return host_val[1 : host_val.index("]")].lower()
                if ":" in host_val:
                    return host_val.split(":", 1)[0].strip().lower()
                return host_val.lower()
    except Exception:
        return None
    return None


def _detect_tcp_app_payload(payload: bytes) -> tuple[str | None, bool, str]:
    """Inspect actual TCP payload bytes for verifiable application protocols."""
    if not payload:
        return None, False, ""

    is_tls, tls_type = is_valid_tls_record(payload)
    if is_tls:
        return "HTTPS/TLS", True, f"Verified TLS {tls_type} record header"

    if payload.startswith(_HTTP_PREFIXES):
        return "HTTP", False, "Verified HTTP plaintext request/status line"

    if payload.startswith(b"SSH-"):
        return "SSH", True, "Verified SSH protocol identification banner"

    # SSH encrypted binary packets after banner exchange cannot be decoded from payload alone
    upper = payload[:32].upper()
    if any(upper.startswith(prefix) for prefix in _FTP_PREFIXES):
        return "FTP", False, "Verified FTP control command/response"

    return None, False, ""


def _detect_udp_app_layer(packet: Any, payload: bytes) -> tuple[str | None, str]:
    """Inspect actual Scapy decoded layers or payload headers for UDP applications."""
    if packet.haslayer("DNS"):
        return "DNS", "Verified DNS header decoded"
    if packet.haslayer("DHCP") or packet.haslayer("BOOTP"):
        return "DHCP", "Verified DHCP/BOOTP header decoded"
    if packet.haslayer("NTP") or packet.haslayer("NTPHeader"):
        return "NTP", "Verified NTP header decoded"

    # Fallback check for DNS over UDP if Scapy left it undecoded on non-standard port
    if len(payload) >= 12 and packet.haslayer("UDP"):
        udp = packet.getlayer("UDP")
        if int(getattr(udp, "sport", 0)) in (53, 5353) or int(getattr(udp, "dport", 0)) in (53, 5353):
            qdcount = int.from_bytes(payload[4:6], "big")
            if 1 <= qdcount <= 16:
                return "DNS", "Verified DNS header structure"

    return None, ""


def _port_hint(transport: str, sport: int | None, dport: int | None) -> tuple[str | None, str]:
    """Return an explicit port-based inference (never treated as proof)."""
    table = _WELL_KNOWN_TCP_HINTS if transport == "TCP" else _WELL_KNOWN_UDP_HINTS
    for port in (dport, sport):
        if port is not None and port in table:
            return table[port], f"Estimated from {transport} port {port} (not verified by payload)"
    return None, ""


def _check_truncation(packet: Any) -> bool:
    """Detect obvious packet truncation where IP total length exceeds captured bytes."""
    try:
        raw_len = len(bytes(packet))
        if packet.haslayer("IP"):
            ip_layer = packet.getlayer("IP")
            ip_total = int(getattr(ip_layer, "len", 0) or 0)
            eth_overhead = 14 if packet.haslayer("Ether") else 0
            if ip_total > 0 and raw_len < eth_overhead + ip_total:
                return True
        elif packet.haslayer("IPv6"):
            ip6_layer = packet.getlayer("IPv6")
            plen = int(getattr(ip6_layer, "plen", 0) or 0)
            eth_overhead = 14 if packet.haslayer("Ether") else 0
            if plen > 0 and raw_len < eth_overhead + 40 + plen:
                return True
    except Exception:
        return True
    return False


def detect_protocol(packet: Any) -> ProtocolDetectionResult:
    """Classify packet protocols accurately into Verified, Inferred, Unknown, or Not Decoded."""
    stack: list[str] = []
    is_truncated = _check_truncation(packet)

    if packet.haslayer("Ether"):
        stack.append("Ethernet")
    elif packet.haslayer("Loopback"):
        stack.append("Loopback")

    # Layer 2 / Layer 3
    transport = "Unknown"
    if packet.haslayer("ARP"):
        stack.append("ARP")
        return ProtocolDetectionResult(
            display_protocol="ARP",
            confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
            protocol_stack=tuple(stack),
            transport_protocol="ARP",
            verified_app_protocol=None,
            inferred_app_protocol=None,
            reason="Verified ARP header decoded" if not is_truncated else "Truncated ARP packet",
            is_truncated=is_truncated,
        )

    has_ip = False
    if packet.haslayer("IP"):
        stack.append("IPv4")
        transport = "IPv4"
        has_ip = True
    elif packet.haslayer("IPv6"):
        stack.append("IPv6")
        transport = "IPv6"
        has_ip = True

    if not has_ip:
        if stack == ["Ethernet"]:
            eth_type = getattr(packet.getlayer("Ether"), "type", None)
            if packet.haslayer("Raw") or len(bytes(packet)) < 14:
                return ProtocolDetectionResult(
                    display_protocol="Not Decoded",
                    confidence=CONFIDENCE_NOT_DECODED,
                    protocol_stack=tuple(stack),
                    transport_protocol="Ethernet",
                    verified_app_protocol=None,
                    inferred_app_protocol=None,
                    reason=f"Unsupported or undecoded EtherType ({hex(eth_type) if eth_type is not None else 'N/A'})",
                    is_truncated=is_truncated,
                )
            return ProtocolDetectionResult(
                display_protocol="Ethernet",
                confidence=CONFIDENCE_VERIFIED,
                protocol_stack=tuple(stack),
                transport_protocol="Ethernet",
                verified_app_protocol=None,
                inferred_app_protocol=None,
                reason="Verified Ethernet frame header",
                is_truncated=is_truncated,
            )

        return ProtocolDetectionResult(
            display_protocol="Unknown",
            confidence=CONFIDENCE_UNKNOWN,
            protocol_stack=tuple(stack),
            transport_protocol="Unknown",
            verified_app_protocol=None,
            inferred_app_protocol=None,
            reason="No recognizable Ethernet, IP, or ARP layer decoded",
            is_truncated=is_truncated,
        )

    # Layer 4 / Control
    if packet.haslayer("ICMP"):
        stack.append("ICMP")
        return ProtocolDetectionResult(
            display_protocol="ICMP",
            confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
            protocol_stack=tuple(stack),
            transport_protocol="ICMP",
            verified_app_protocol=None,
            inferred_app_protocol=None,
            reason="Verified ICMP header decoded" if not is_truncated else "Truncated ICMP packet",
            is_truncated=is_truncated,
        )

    if any(
        packet.haslayer(name)
        for name in (
            "ICMPv6EchoRequest",
            "ICMPv6EchoReply",
            "ICMPv6ND_NS",
            "ICMPv6ND_NA",
            "ICMPv6ND_RS",
            "ICMPv6ND_RA",
            "ICMPv6MLReport2",
            "ICMPv6DestUnreach",
            "ICMPv6TimeExceeded",
            "ICMPv6ParamProblem",
            "ICMPv6PacketTooBig",
            "ICMPv6Unknown",
        )
    ):
        stack.append("ICMPv6")
        return ProtocolDetectionResult(
            display_protocol="ICMPv6",
            confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
            protocol_stack=tuple(stack),
            transport_protocol="ICMPv6",
            verified_app_protocol=None,
            inferred_app_protocol=None,
            reason="Verified ICMPv6 header decoded" if not is_truncated else "Truncated ICMPv6 packet",
            is_truncated=is_truncated,
        )

    if packet.haslayer("TCP"):
        tcp = packet.getlayer("TCP")
        sport = int(getattr(tcp, "sport", 0))
        dport = int(getattr(tcp, "dport", 0))
        stack.append("TCP")
        payload = _extract_payload_bytes(packet)

        verified_app, is_encrypted, reason = _detect_tcp_app_payload(payload)
        if verified_app:
            stack.append(verified_app)
            return ProtocolDetectionResult(
                display_protocol=verified_app,
                confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
                protocol_stack=tuple(stack),
                transport_protocol="TCP",
                verified_app_protocol=verified_app,
                inferred_app_protocol=None,
                reason=reason if not is_truncated else f"{reason} (packet truncated)",
                is_encrypted=is_encrypted,
                is_truncated=is_truncated,
            )

        hint, hint_reason = _port_hint("TCP", sport, dport)
        if hint:
            # Port alone never promotes the packet's verified protocol to HTTPS/SSH/etc.
            return ProtocolDetectionResult(
                display_protocol="TCP",
                confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_INFERRED,
                protocol_stack=tuple(stack),
                transport_protocol="TCP",
                verified_app_protocol=None,
                inferred_app_protocol=hint,
                reason=f"Verified TCP; {hint_reason}",
                is_encrypted=("TLS" in hint or hint == "SSH"),
                is_truncated=is_truncated,
            )

        return ProtocolDetectionResult(
            display_protocol="TCP",
            confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
            protocol_stack=tuple(stack),
            transport_protocol="TCP",
            verified_app_protocol=None,
            inferred_app_protocol=None,
            reason="Verified TCP transport header; no known application signature in payload",
            is_truncated=is_truncated,
        )

    if packet.haslayer("UDP"):
        udp = packet.getlayer("UDP")
        sport = int(getattr(udp, "sport", 0))
        dport = int(getattr(udp, "dport", 0))
        stack.append("UDP")
        payload = _extract_payload_bytes(packet)

        verified_app, reason = _detect_udp_app_layer(packet, payload)
        if verified_app:
            stack.append(verified_app)
            return ProtocolDetectionResult(
                display_protocol=verified_app,
                confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
                protocol_stack=tuple(stack),
                transport_protocol="UDP",
                verified_app_protocol=verified_app,
                inferred_app_protocol=None,
                reason=reason if not is_truncated else f"{reason} (packet truncated)",
                is_truncated=is_truncated,
            )

        hint, hint_reason = _port_hint("UDP", sport, dport)
        if hint:
            return ProtocolDetectionResult(
                display_protocol="UDP",
                confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_INFERRED,
                protocol_stack=tuple(stack),
                transport_protocol="UDP",
                verified_app_protocol=None,
                inferred_app_protocol=hint,
                reason=f"Verified UDP; {hint_reason}",
                is_encrypted=("QUIC" in hint),
                is_truncated=is_truncated,
            )

        return ProtocolDetectionResult(
            display_protocol="UDP",
            confidence=CONFIDENCE_NOT_DECODED if is_truncated else CONFIDENCE_VERIFIED,
            protocol_stack=tuple(stack),
            transport_protocol="UDP",
            verified_app_protocol=None,
            inferred_app_protocol=None,
            reason="Verified UDP transport header; application payload not decoded",
            is_truncated=is_truncated,
        )

    # IP packet with an undecoded/unknown upper-layer protocol (e.g. GRE, ESP, IGMP, raw)
    return ProtocolDetectionResult(
        display_protocol=transport,
        confidence=CONFIDENCE_NOT_DECODED,
        protocol_stack=tuple(stack),
        transport_protocol=transport,
        verified_app_protocol=None,
        inferred_app_protocol=None,
        reason=f"Verified {transport} header; upper-layer protocol not decoded by engine",
        is_truncated=is_truncated,
    )


@dataclass(frozen=True)
class ProtocolDistributionRow:
    """Aggregated packet and byte metrics for one detected protocol."""

    protocol: str
    layer: str
    confidence_summary: str
    packet_count: int
    packet_percent: float
    byte_count: int
    byte_percent: float


@dataclass(frozen=True)
class InferredHintRow:
    """Aggregated count of packets with port-based application hints (never treated as proof)."""

    inferred_protocol: str
    transport: str
    packet_count: int
    byte_count: int


@dataclass(frozen=True)
class ProtocolAnalysisReport:
    """Complete protocol breakdown computed strictly from actual PacketRecord items."""

    total_packets: int
    total_bytes: int
    verified_packets: int
    inferred_hint_packets: int
    unknown_packets: int
    not_decoded_packets: int
    distribution: tuple[ProtocolDistributionRow, ...]
    inferred_hints: tuple[InferredHintRow, ...]


_PROTOCOL_LAYER_MAP: dict[str, str] = {
    "Ethernet": "Data Link (L2)",
    "Loopback": "Loopback (L2)",
    "ARP": "Network / Link (L2/L3)",
    "IPv4": "Network (L3)",
    "IPv6": "Network (L3)",
    "ICMP": "Control (L3)",
    "ICMPv6": "Control (L3)",
    "TCP": "Transport (L4)",
    "UDP": "Transport (L4)",
    "DNS": "Application (L7)",
    "DHCP": "Application (L7)",
    "HTTP": "Application (L7)",
    "HTTPS/TLS": "Application (L7)",
    "SSH": "Application (L7)",
    "FTP": "Application (L7)",
    "NTP": "Application (L7)",
}


def analyze_protocols(packets: Sequence["PacketRecord"]) -> ProtocolAnalysisReport:
    """Compute protocol distribution and classification counts from real PacketRecord objects."""
    total_packets = len(packets)
    if total_packets == 0:
        return ProtocolAnalysisReport(
            total_packets=0,
            total_bytes=0,
            verified_packets=0,
            inferred_hint_packets=0,
            unknown_packets=0,
            not_decoded_packets=0,
            distribution=(),
            inferred_hints=(),
        )

    total_bytes = sum(p.length for p in packets)
    proto_counts: dict[str, int] = defaultdict(int)
    proto_bytes: dict[str, int] = defaultdict(int)
    proto_confidences: dict[str, set[str]] = defaultdict(set)
    hint_counts: dict[tuple[str, str], int] = defaultdict(int)
    hint_bytes: dict[tuple[str, str], int] = defaultdict(int)

    verified_packets = 0
    inferred_hint_packets = 0
    unknown_packets = 0
    not_decoded_packets = 0

    for pkt in packets:
        proto_counts[pkt.protocol] += 1
        proto_bytes[pkt.protocol] += pkt.length
        proto_confidences[pkt.protocol].add(pkt.protocol_confidence)

        if pkt.protocol_confidence == CONFIDENCE_VERIFIED:
            verified_packets += 1
        elif pkt.protocol_confidence == CONFIDENCE_INFERRED:
            inferred_hint_packets += 1
        elif pkt.protocol_confidence == CONFIDENCE_UNKNOWN:
            unknown_packets += 1
        else:
            not_decoded_packets += 1

        if pkt.inferred_protocol:
            # Avoid double-counting if confidence was already Inferred; keep inferred_hint_packets accurate
            key = (pkt.inferred_protocol, pkt.protocol)
            hint_counts[key] += 1
            hint_bytes[key] += pkt.length

    dist_rows = [
        ProtocolDistributionRow(
            protocol=proto,
            layer=_PROTOCOL_LAYER_MAP.get(proto, "Other"),
            confidence_summary=", ".join(sorted(proto_confidences[proto])),
            packet_count=count,
            packet_percent=(count / total_packets) * 100.0,
            byte_count=proto_bytes[proto],
            byte_percent=(proto_bytes[proto] / total_bytes) * 100.0 if total_bytes > 0 else 0.0,
        )
        for proto, count in sorted(proto_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    hint_rows = [
        InferredHintRow(
            inferred_protocol=inferred_proto,
            transport=transport,
            packet_count=count,
            byte_count=hint_bytes[(inferred_proto, transport)],
        )
        for (inferred_proto, transport), count in sorted(hint_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return ProtocolAnalysisReport(
        total_packets=total_packets,
        total_bytes=total_bytes,
        verified_packets=verified_packets,
        inferred_hint_packets=inferred_hint_packets,
        unknown_packets=unknown_packets,
        not_decoded_packets=not_decoded_packets,
        distribution=tuple(dist_rows),
        inferred_hints=tuple(hint_rows),
    )
