"""Structured packet parser producing layer trees, payload summaries, and hex/ASCII dumps."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from engine.packet_record import PacketRecord, format_tcp_flags
from engine.protocol_detector import ProtocolDetectionResult, detect_protocol, is_valid_tls_record

logger = logging.getLogger(__name__)

_ETHERTYPE_NAMES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x86DD: "IPv6",
    0x8100: "802.1Q VLAN",
    0x88CC: "LLDP",
}

_DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

_TLS_VERSION_NAMES: dict[tuple[int, int], str] = {
    (3, 0): "SSL 3.0",
    (3, 1): "TLS 1.0",
    (3, 2): "TLS 1.1",
    (3, 3): "TLS 1.2 / 1.3 Record",
    (3, 4): "TLS 1.3",
}

_TLS_HANDSHAKE_TYPES: dict[int, str] = {
    1: "ClientHello",
    2: "ServerHello",
    11: "Certificate",
    12: "ServerKeyExchange",
    14: "ServerHelloDone",
    16: "ClientKeyExchange",
    20: "Finished",
}

_DHCP_MSG_TYPES: dict[int, str] = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}


@dataclass(frozen=True)
class ProtocolLayerInfo:
    """Decoded fields for a single protocol layer in the packet inspection tree."""

    name: str
    summary: str
    fields: tuple[tuple[str, str], ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ParsedPacketDetails:
    """Complete structured breakdown of a single packet for inspection UI."""

    summary: tuple[tuple[str, str], ...]
    layers: tuple[ProtocolLayerInfo, ...]
    detection: ProtocolDetectionResult
    payload_size: int
    payload_note: str
    payload_preview: str
    hex_dump: str
    hex_only: str
    ascii_only: str
    is_truncated: bool
    is_encrypted: bool
    decode_warning: str


def format_hex_ascii_dump(data: bytes, bytes_per_line: int = 16) -> str:
    """Format raw bytes in classic Wireshark-style offset + hex + ASCII layout."""
    if not data:
        return "(No raw packet bytes available)"

    lines: list[str] = []
    for offset in range(0, len(data), bytes_per_line):
        chunk = data[offset : offset + bytes_per_line]
        hex_parts = [f"{b:02x}" for b in chunk]
        left = " ".join(hex_parts[:8])
        right = " ".join(hex_parts[8:])
        hex_col = f"{left:<23}  {right:<23}" if len(chunk) > 8 else f"{left:<23}  {'':<23}"
        ascii_col = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}   {hex_col}   {ascii_col}")
    return "\n".join(lines)


def format_hex_only(data: bytes, bytes_per_line: int = 16) -> str:
    """Format raw bytes as spaced hexadecimal lines."""
    if not data:
        return "(No raw packet bytes available)"
    return "\n".join(
        " ".join(f"{b:02x}" for b in data[offset : offset + bytes_per_line])
        for offset in range(0, len(data), bytes_per_line)
    )


def format_ascii_only(data: bytes, chars_per_line: int = 64) -> str:
    """Format raw bytes replacing non-printable characters with dots."""
    if not data:
        return "(No raw packet bytes available)"
    printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in data)
    return "\n".join(printable[i : i + chars_per_line] for i in range(0, len(printable), chars_per_line))


def _extract_tls_sni(payload: bytes) -> str | None:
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
                # Server Name List
                name_type = payload[pos + 2]
                name_len = int.from_bytes(payload[pos + 3 : pos + 5], "big")
                if name_type == 0 and pos + 5 + name_len <= ext_end:
                    return payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace")
            pos += ext_len
    except Exception:
        return None
    return None


def _decode_dns_layer(dns: Any) -> ProtocolLayerInfo:
    tx_id = getattr(dns, "id", 0)
    qr = "Response" if getattr(dns, "qr", 0) else "Query"
    opcode = getattr(dns, "opcode", 0)
    rcode = getattr(dns, "rcode", 0)
    qdcount = int(getattr(dns, "qdcount", 0) or 0)
    ancount = int(getattr(dns, "ancount", 0) or 0)

    fields: list[tuple[str, str]] = [
        ("Transaction ID", f"0x{int(tx_id):04x} ({tx_id})"),
        ("Message Type", qr),
        ("Opcode", str(opcode)),
        ("Response Code (RCode)", str(rcode)),
        ("Questions", str(qdcount)),
        ("Answers", str(ancount)),
    ]

    queries: list[str] = []
    raw_qd = getattr(dns, "qd", None)
    qd_list = list(raw_qd) if isinstance(raw_qd, list) else ([raw_qd] if raw_qd is not None else [])
    for idx, qd in enumerate(qd_list[:10]):
        if getattr(qd, "qname", None) is None:
            continue
        qname = qd.qname.decode("utf-8", errors="replace") if isinstance(qd.qname, bytes) else str(qd.qname)
        qtype_num = int(getattr(qd, "qtype", 0) or 0)
        qtype = _DNS_QTYPES.get(qtype_num, str(qtype_num))
        queries.append(f"{qname} ({qtype})")
        fields.append((f"Query [{idx + 1}]", f"{qname} — Type {qtype}"))

    raw_an = getattr(dns, "an", None)
    an_list = list(raw_an) if isinstance(raw_an, list) else ([raw_an] if raw_an is not None else [])
    for ans_idx, an in enumerate(an_list[:10]):
        if getattr(an, "rrname", None) is None:
            continue
        rrname = an.rrname.decode("utf-8", errors="replace") if isinstance(an.rrname, bytes) else str(an.rrname)
        rdata = getattr(an, "rdata", "")
        if isinstance(rdata, bytes):
            rdata = rdata.decode("utf-8", errors="replace")
        rtype_num = int(getattr(an, "type", 0) or 0)
        rtype = _DNS_QTYPES.get(rtype_num, str(rtype_num))
        fields.append((f"Answer [{ans_idx + 1}]", f"{rrname} ({rtype}) -> {rdata}"))

    summary_target = queries[0] if queries else f"{qdcount} queries, {ancount} answers"
    return ProtocolLayerInfo(name="DNS", summary=f"DNS {qr}: {summary_target}", fields=tuple(fields))


def _decode_app_layer_from_payload(
    detection: ProtocolDetectionResult,
    payload: bytes,
) -> ProtocolLayerInfo | None:
    if detection.verified_app_protocol == "HTTPS/TLS" and payload:
        valid, content_type = is_valid_tls_record(payload)
        if valid:
            ver = _TLS_VERSION_NAMES.get((payload[1], payload[2]), f"0x{payload[1]:02x}{payload[2]:02x}")
            rec_len = int.from_bytes(payload[3:5], "big")
            fields: list[tuple[str, str]] = [
                ("Record Content Type", f"{content_type} ({payload[0]})"),
                ("Record Version", ver),
                ("Record Length", f"{rec_len} bytes"),
            ]
            if payload[0] == 22 and len(payload) >= 6:
                hs_name = _TLS_HANDSHAKE_TYPES.get(payload[5], f"Type {payload[5]}")
                fields.append(("Handshake Message", hs_name))
                if payload[5] == 1:
                    sni = _extract_tls_sni(payload)
                    if sni:
                        fields.append(("Server Name (SNI)", sni))
            fields.append(
                (
                    "Encryption Notice",
                    "Application data is encrypted; plaintext content cannot be inspected without decryption keys.",
                )
            )
            return ProtocolLayerInfo(
                name="HTTPS / TLS",
                summary=f"TLS {content_type} ({ver})",
                fields=tuple(fields),
            )

    if detection.verified_app_protocol == "HTTP" and payload:
        head_bytes = payload.split(b"\r\n\r\n", 1)[0][:1024]
        text = head_bytes.decode("latin-1", errors="replace")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        fields = []
        if lines:
            fields.append(("Start Line", lines[0]))
            for line in lines[1:12]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    fields.append((k.strip(), v.strip()))
        return ProtocolLayerInfo(
            name="HTTP",
            summary=lines[0] if lines else "HTTP Plaintext",
            fields=tuple(fields),
        )

    if detection.verified_app_protocol == "SSH" and payload:
        banner = payload.splitlines()[0].decode("ascii", errors="replace")
        return ProtocolLayerInfo(
            name="SSH",
            summary=f"SSH Banner: {banner}",
            fields=(
                ("Protocol Banner", banner),
                ("Encryption Notice", "Subsequent SSH session payloads are encrypted."),
            ),
        )

    if detection.verified_app_protocol == "FTP" and payload:
        first_line = payload.splitlines()[0].decode("latin-1", errors="replace")
        return ProtocolLayerInfo(
            name="FTP",
            summary=f"FTP Control: {first_line}",
            fields=(("Control Line", first_line),),
        )

    return None


def parse_packet_details(record: PacketRecord) -> ParsedPacketDetails:
    """Parse raw packet bytes and metadata into expandable protocol layers and hex/ASCII views."""
    raw = record.raw_bytes
    decode_warning = ""
    packet: Any = None

    if raw:
        try:
            from scapy.all import IP, Ether, IPv6, Loopback, Raw  # type: ignore import-untyped

            dissector_map = {
                "Ether": Ether,
                "Loopback": Loopback,
                "IP": IP,
                "IPv6": IPv6,
            }
            dissector = dissector_map.get(record.link_layer, Ether)
            packet = dissector(raw)
        except Exception as exc:
            decode_warning = f"Scapy could not fully dissect raw frame: {exc}"
            logger.warning("Packet #%d dissection fallback: %s", record.index, exc)
    else:
        decode_warning = "Raw packet bytes are unavailable for this record."

    detection = detect_protocol(packet) if packet is not None else ProtocolDetectionResult(
        display_protocol=record.protocol,
        confidence=record.protocol_confidence or "Not Decoded",
        protocol_stack=record.protocol_stack,
        transport_protocol=record.protocol,
        verified_app_protocol=None,
        inferred_app_protocol=record.inferred_protocol or None,
        reason=record.detection_reason or "No raw bytes available",
        is_encrypted=record.is_encrypted,
        is_truncated=True,
    )

    try:
        ts_full = datetime.fromtimestamp(record.timestamp).strftime("%Y-%m-%d %H:%M:%S.") + f"{int((record.timestamp % 1) * 1000):03d}"
    except Exception:
        ts_full = record.time_str

    summary_rows: list[tuple[str, str]] = [
        ("Packet #", str(record.index)),
        ("Timestamp", ts_full),
        ("Captured Length", f"{record.length} bytes"),
        ("Source", f"{record.src_ip}" + (f":{record.src_port}" if record.src_port is not None else "")),
        ("Destination", f"{record.dst_ip}" + (f":{record.dst_port}" if record.dst_port is not None else "")),
        ("Detected Protocol", detection.display_protocol),
        ("Classification", f"{detection.confidence} — {detection.reason}"),
        ("Protocol Stack", " -> ".join(detection.protocol_stack) if detection.protocol_stack else "Unknown"),
        ("Capture Interface", record.interface_name or "Unknown"),
        ("Direction", record.direction),
    ]
    if detection.inferred_app_protocol:
        summary_rows.append(
            ("Inferred App Hint", f"{detection.inferred_app_protocol} (port hint only — not verified)")
        )
    if detection.is_truncated:
        summary_rows.append(("Truncation Status", "Truncated or incomplete frame detected"))
        if not decode_warning:
            decode_warning = "Packet appears truncated (captured byte length is shorter than header length)."

    layers: list[ProtocolLayerInfo] = []
    payload_bytes = b""

    if packet is not None:
        if packet.haslayer("Ether"):
            eth = packet.getlayer("Ether")
            eth_type = int(getattr(eth, "type", 0) or 0)
            eth_name = _ETHERTYPE_NAMES.get(eth_type, "Unknown")
            layers.append(
                ProtocolLayerInfo(
                    name="Ethernet II",
                    summary=f"Src: {eth.src} -> Dst: {eth.dst} (0x{eth_type:04x} {eth_name})",
                    fields=(
                        ("Source MAC", str(eth.src)),
                        ("Destination MAC", str(eth.dst)),
                        ("EtherType", f"0x{eth_type:04x} ({eth_name})"),
                    ),
                )
            )

        if packet.haslayer("ARP"):
            arp = packet.getlayer("ARP")
            op = "who-has (Request)" if getattr(arp, "op", 1) == 1 else "is-at (Reply)"
            layers.append(
                ProtocolLayerInfo(
                    name="ARP",
                    summary=f"ARP {op}: {arp.psrc} -> {arp.pdst}",
                    fields=(
                        ("Operation", f"{getattr(arp, 'op', '')} ({op})"),
                        ("Sender MAC", str(getattr(arp, "hwsrc", ""))),
                        ("Sender IP", str(getattr(arp, "psrc", ""))),
                        ("Target MAC", str(getattr(arp, "hwdst", ""))),
                        ("Target IP", str(getattr(arp, "pdst", ""))),
                    ),
                )
            )

        if packet.haslayer("IP"):
            ip = packet.getlayer("IP")
            ihl = int(getattr(ip, "ihl", 5) or 5) * 4
            frag_offset = int(getattr(ip, "frag", 0) or 0)
            ip_flags = str(getattr(ip, "flags", "")) or "None"
            frag_note = f"Flags={ip_flags}, Offset={frag_offset * 8} bytes"
            layers.append(
                ProtocolLayerInfo(
                    name="IPv4",
                    summary=f"{ip.src} -> {ip.dst} (TTL {ip.ttl}, Proto {ip.proto})",
                    fields=(
                        ("Version", "4"),
                        ("Source IP", str(ip.src)),
                        ("Destination IP", str(ip.dst)),
                        ("Header Length", f"{ihl} bytes"),
                        ("Total Length", f"{getattr(ip, 'len', '')} bytes"),
                        ("Time to Live (TTL)", str(getattr(ip, "ttl", ""))),
                        ("Identification", f"0x{int(getattr(ip, 'id', 0) or 0):04x} ({getattr(ip, 'id', 0)})"),
                        ("Fragmentation", frag_note),
                        ("Protocol Number", str(getattr(ip, "proto", ""))),
                    ),
                )
            )
        elif packet.haslayer("IPv6"):
            ip6 = packet.getlayer("IPv6")
            layers.append(
                ProtocolLayerInfo(
                    name="IPv6",
                    summary=f"{ip6.src} -> {ip6.dst} (Hop Limit {ip6.hlim})",
                    fields=(
                        ("Version", "6"),
                        ("Source IP", str(ip6.src)),
                        ("Destination IP", str(ip6.dst)),
                        ("Header Length", "40 bytes (fixed base header)"),
                        ("Payload Length", f"{getattr(ip6, 'plen', '')} bytes"),
                        ("Hop Limit", str(getattr(ip6, "hlim", ""))),
                        ("Next Header", str(getattr(ip6, "nh", ""))),
                        ("Flow Label", hex(int(getattr(ip6, "fl", 0) or 0))),
                    ),
                )
            )

        if packet.haslayer("ICMP"):
            icmp = packet.getlayer("ICMP")
            layers.append(
                ProtocolLayerInfo(
                    name="ICMP",
                    summary=f"Type {icmp.type}, Code {icmp.code}",
                    fields=(
                        ("Type", str(getattr(icmp, "type", ""))),
                        ("Code", str(getattr(icmp, "code", ""))),
                        ("Checksum", hex(int(getattr(icmp, "chksum", 0) or 0))),
                        ("Identifier", str(getattr(icmp, "id", "N/A"))),
                        ("Sequence", str(getattr(icmp, "seq", "N/A"))),
                    ),
                )
            )
        elif detection.transport_protocol == "ICMPv6":
            layers.append(
                ProtocolLayerInfo(
                    name="ICMPv6",
                    summary="ICMPv6 control/neighbor discovery message",
                    fields=(("Info", "Decoded by Scapy ICMPv6 dissector"),),
                )
            )

        if packet.haslayer("TCP"):
            tcp = packet.getlayer("TCP")
            hdr_len = int(getattr(tcp, "dataofs", 5) or 5) * 4
            flags_str = format_tcp_flags(getattr(tcp, "flags", None)) or "None"
            layers.append(
                ProtocolLayerInfo(
                    name="TCP",
                    summary=f"Port {tcp.sport} -> {tcp.dport} [{flags_str}]",
                    fields=(
                        ("Source Port", str(tcp.sport)),
                        ("Destination Port", str(tcp.dport)),
                        ("Sequence Number", str(getattr(tcp, "seq", ""))),
                        ("Acknowledgment Number", str(getattr(tcp, "ack", ""))),
                        ("TCP Flags", flags_str),
                        ("Window Size", str(getattr(tcp, "window", ""))),
                        ("Header Length", f"{hdr_len} bytes"),
                        ("Checksum", hex(int(getattr(tcp, "chksum", 0) or 0))),
                    ),
                )
            )
            try:
                payload_bytes = bytes(packet.getlayer("Raw").load) if packet.haslayer("Raw") else bytes(tcp.payload)
            except Exception:
                payload_bytes = b""
        elif packet.haslayer("UDP"):
            udp = packet.getlayer("UDP")
            layers.append(
                ProtocolLayerInfo(
                    name="UDP",
                    summary=f"Port {udp.sport} -> {udp.dport} (Len {udp.len})",
                    fields=(
                        ("Source Port", str(udp.sport)),
                        ("Destination Port", str(udp.dport)),
                        ("UDP Length", f"{getattr(udp, 'len', '')} bytes"),
                        ("Checksum", hex(int(getattr(udp, "chksum", 0) or 0))),
                    ),
                )
            )
            try:
                payload_bytes = bytes(packet.getlayer("Raw").load) if packet.haslayer("Raw") else bytes(udp.payload)
            except Exception:
                payload_bytes = b""
        elif packet.haslayer("Raw"):
            try:
                payload_bytes = bytes(packet.getlayer("Raw").load)
            except Exception:
                payload_bytes = b""

        if packet.haslayer("DNS"):
            layers.append(_decode_dns_layer(packet.getlayer("DNS")))
        elif packet.haslayer("BOOTP") or packet.haslayer("DHCP"):
            bootp = packet.getlayer("BOOTP")
            dhcp = packet.getlayer("DHCP") if packet.haslayer("DHCP") else None
            msg_type = "Unknown"
            if dhcp is not None:
                for opt in getattr(dhcp, "options", ()):
                    if isinstance(opt, tuple) and len(opt) >= 2 and opt[0] == "message-type":
                        msg_type = _DHCP_MSG_TYPES.get(int(opt[1]), str(opt[1]))
                        break
            fields = [
                ("Message Type", msg_type),
                ("Operation", "BOOTREQUEST" if getattr(bootp, "op", 1) == 1 else "BOOTREPLY"),
                ("Transaction ID", hex(int(getattr(bootp, "xid", 0) or 0))),
                ("Client IP (ciaddr)", str(getattr(bootp, "ciaddr", ""))),
                ("Your IP (yiaddr)", str(getattr(bootp, "yiaddr", ""))),
            ]
            layers.append(ProtocolLayerInfo(name="DHCP / BOOTP", summary=f"DHCP {msg_type}", fields=tuple(fields)))
        elif packet.haslayer("NTP") or packet.haslayer("NTPHeader"):
            ntp = packet.getlayer("NTPHeader") if packet.haslayer("NTPHeader") else packet.getlayer("NTP")
            layers.append(
                ProtocolLayerInfo(
                    name="NTP",
                    summary=f"NTP v{getattr(ntp, 'version', '?')} Mode {getattr(ntp, 'mode', '?')}",
                    fields=(
                        ("Version", str(getattr(ntp, "version", "N/A"))),
                        ("Mode", str(getattr(ntp, "mode", "N/A"))),
                        ("Stratum", str(getattr(ntp, "stratum", "N/A"))),
                    ),
                )
            )
        else:
            app_layer = _decode_app_layer_from_payload(detection, payload_bytes)
            if app_layer is not None:
                layers.append(app_layer)

    if detection.is_encrypted:
        payload_note = (
            f"Encrypted payload ({len(payload_bytes)} bytes). HTTPS/TLS and SSH application contents "
            "cannot be decrypted or read without appropriate session keys."
        )
        payload_preview = "[Encrypted application data — plaintext unavailable]"
    elif not payload_bytes:
        payload_note = "No upper-layer payload bytes in this packet."
        payload_preview = "(Empty payload)"
    else:
        payload_note = f"{len(payload_bytes)} payload bytes available."
        sample = payload_bytes[:512]
        payload_preview = "".join(chr(b) if b in (9, 10, 13) or (32 <= b <= 126) else "." for b in sample)

    return ParsedPacketDetails(
        summary=tuple(summary_rows),
        layers=tuple(layers),
        detection=detection,
        payload_size=len(payload_bytes),
        payload_note=payload_note,
        payload_preview=payload_preview,
        hex_dump=format_hex_ascii_dump(raw),
        hex_only=format_hex_only(raw),
        ascii_only=format_ascii_only(raw),
        is_truncated=detection.is_truncated,
        is_encrypted=detection.is_encrypted,
        decode_warning=decode_warning,
    )
