"""Real-data IP endpoint and observed TCP/UDP flow analysis.

All endpoint, port, packet/byte, and flow information is computed strictly from
retained ``PacketRecord`` objects. Connection state is never queried from the
operating system: TCP state labels are explicitly marked as either *Observed*
(describing captured packets only) or *Inferred* from captured TCP flags, and
UDP exchanges are labelled as connectionless datagram groups.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from engine.packet_record import PacketRecord

_TCP_FLAG_ORDER: tuple[str, ...] = ("SYN", "ACK", "PSH", "FIN", "RST", "URG", "ECE", "CWR")
_UDP_STATE_LABEL = "Observed: UDP datagrams (connectionless)"


def format_endpoint_label(ip: str, port: int) -> str:
    """Format an observed IP:port endpoint, bracketing IPv6 addresses."""
    if ":" in ip:
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


@dataclass(frozen=True, slots=True)
class EndpointStat:
    """Observed traffic statistics for one valid source/destination IP address."""

    ip: str
    ip_version: int
    packets_sent: int
    bytes_sent: int
    packets_received: int
    bytes_received: int
    total_packets: int
    total_bytes: int
    first_seen: float
    last_seen: float
    observed_span_seconds: float
    source_ports: tuple[int, ...]
    destination_ports: tuple[int, ...]
    transports: tuple[str, ...]

    @property
    def observed_ports(self) -> tuple[int, ...]:
        """Union of observed source and destination ports for this endpoint."""
        return tuple(sorted(set(self.source_ports) | set(self.destination_ports)))


@dataclass(frozen=True, slots=True)
class ObservedFlow:
    """Bidirectional observed TCP flow or UDP datagram exchange.

    Endpoint A is the source of the first observed packet for this flow and
    Endpoint B is its destination. This orientation is an observation, not a
    claim about client/server roles.
    """

    transport: str
    endpoint_a_ip: str
    endpoint_a_port: int
    endpoint_b_ip: str
    endpoint_b_port: int
    packet_count: int
    byte_count: int
    a_to_b_packets: int
    a_to_b_bytes: int
    b_to_a_packets: int
    b_to_a_bytes: int
    first_seen: float
    last_seen: float
    observed_span_seconds: float
    tcp_flags_observed: tuple[str, ...]
    state_label: str
    state_is_inferred: bool

    @property
    def endpoint_a(self) -> str:
        """Human-readable Endpoint A label (first observed sender)."""
        return format_endpoint_label(self.endpoint_a_ip, self.endpoint_a_port)

    @property
    def endpoint_b(self) -> str:
        """Human-readable Endpoint B label (first observed receiver)."""
        return format_endpoint_label(self.endpoint_b_ip, self.endpoint_b_port)


@dataclass(frozen=True, slots=True)
class IpConnectionReport:
    """Complete endpoint/flow snapshot computed from retained packets."""

    total_packets: int
    total_bytes: int
    valid_ip_packets: int
    flow_packet_count: int
    flow_byte_count: int
    tcp_packets: int
    tcp_bytes: int
    udp_packets: int
    udp_bytes: int
    other_transport_packets: int
    other_transport_bytes: int
    window_start: float
    window_end: float
    observed_span_seconds: float
    endpoints: tuple[EndpointStat, ...]
    source_endpoints: tuple[EndpointStat, ...]
    destination_endpoints: tuple[EndpointStat, ...]
    flows: tuple[ObservedFlow, ...]

    @property
    def is_empty(self) -> bool:
        """True when no packets were available to analyze."""
        return self.total_packets == 0

    @property
    def unique_endpoints(self) -> int:
        return len(self.endpoints)

    @property
    def unique_source_ips(self) -> int:
        return len(self.source_endpoints)

    @property
    def unique_destination_ips(self) -> int:
        return len(self.destination_endpoints)

    @property
    def tcp_flow_count(self) -> int:
        return sum(1 for flow in self.flows if flow.transport == "TCP")

    @property
    def udp_flow_count(self) -> int:
        return sum(1 for flow in self.flows if flow.transport == "UDP")

    @property
    def non_flow_packets(self) -> int:
        return max(0, self.total_packets - self.flow_packet_count)


def _empty_report() -> IpConnectionReport:
    return IpConnectionReport(
        total_packets=0,
        total_bytes=0,
        valid_ip_packets=0,
        flow_packet_count=0,
        flow_byte_count=0,
        tcp_packets=0,
        tcp_bytes=0,
        udp_packets=0,
        udp_bytes=0,
        other_transport_packets=0,
        other_transport_bytes=0,
        window_start=0.0,
        window_end=0.0,
        observed_span_seconds=0.0,
        endpoints=(),
        source_endpoints=(),
        destination_endpoints=(),
        flows=(),
    )


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IPv4/IPv6 address, rejecting placeholders, MACs, and empty strings."""
    if not value or value == "—":
        return None
    cleaned = value.split("%", 1)[0].strip()
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _safe_timestamp(pkt: PacketRecord) -> float:
    try:
        ts = float(pkt.timestamp)
    except (TypeError, ValueError):
        return 0.0
    return ts if math.isfinite(ts) else 0.0


def _transport_for_packet(pkt: PacketRecord) -> str:
    """Classify transport from the decoded stack with a strict manual-record fallback."""
    stack = pkt.protocol_stack
    if "TCP" in stack:
        return "TCP"
    if "UDP" in stack:
        return "UDP"
    if pkt.protocol in {"TCP", "HTTP", "HTTPS/TLS", "SSH", "FTP"}:
        return "TCP"
    if pkt.protocol in {"UDP", "DNS", "DHCP", "NTP", "QUIC"}:
        return "UDP"
    return "Other"


def _classify_tcp_state(
    *,
    any_flags: bool,
    syn_seen: bool,
    syn_ack_seen: bool,
    fin_seen: bool,
    rst_seen: bool,
) -> tuple[str, bool]:
    """Return (label, is_inferred) describing only what captured TCP flags show."""
    if not any_flags:
        return ("Observed: TCP packets (flags not captured)", False)
    if rst_seen:
        return ("Inferred: reset observed (RST flag)", True)
    if fin_seen:
        return ("Inferred: closing observed (FIN flag)", True)
    if syn_seen and syn_ack_seen:
        return ("Inferred: handshake observed (SYN + SYN/ACK)", True)
    if syn_ack_seen and not syn_seen:
        return ("Observed: SYN/ACK seen (initial SYN not captured)", False)
    if syn_seen:
        return ("Observed: SYN only (no SYN/ACK captured)", False)
    return ("Observed: mid-stream packets (no SYN captured)", False)


class _EndpointAccumulator:
    __slots__ = (
        "ip",
        "ip_version",
        "packets_sent",
        "bytes_sent",
        "packets_received",
        "bytes_received",
        "first_seen",
        "last_seen",
        "source_ports",
        "destination_ports",
        "transports",
    )

    def __init__(self, ip: str, ip_version: int) -> None:
        self.ip = ip
        self.ip_version = ip_version
        self.packets_sent = 0
        self.bytes_sent = 0
        self.packets_received = 0
        self.bytes_received = 0
        self.first_seen: float | None = None
        self.last_seen: float | None = None
        self.source_ports: set[int] = set()
        self.destination_ports: set[int] = set()
        self.transports: set[str] = set()

    def _touch(self, ts: float) -> None:
        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts

    def observe_sent(self, ts: float, length: int, port: int | None, transport: str) -> None:
        self.packets_sent += 1
        self.bytes_sent += length
        if port is not None:
            self.source_ports.add(int(port))
        self.transports.add(transport)
        self._touch(ts)

    def observe_received(self, ts: float, length: int, port: int | None, transport: str) -> None:
        self.packets_received += 1
        self.bytes_received += length
        if port is not None:
            self.destination_ports.add(int(port))
        self.transports.add(transport)
        self._touch(ts)

    def to_stat(self) -> EndpointStat:
        first = self.first_seen if self.first_seen is not None else 0.0
        last = self.last_seen if self.last_seen is not None else 0.0
        total_packets = self.packets_sent + self.packets_received
        total_bytes = self.bytes_sent + self.bytes_received
        transports = tuple(t for t in ("TCP", "UDP", "Other") if t in self.transports)
        return EndpointStat(
            ip=self.ip,
            ip_version=self.ip_version,
            packets_sent=self.packets_sent,
            bytes_sent=self.bytes_sent,
            packets_received=self.packets_received,
            bytes_received=self.bytes_received,
            total_packets=total_packets,
            total_bytes=total_bytes,
            first_seen=first,
            last_seen=last,
            observed_span_seconds=max(0.0, last - first),
            source_ports=tuple(sorted(self.source_ports)),
            destination_ports=tuple(sorted(self.destination_ports)),
            transports=transports,
        )


class _FlowAccumulator:
    __slots__ = (
        "transport",
        "a_ip",
        "a_port",
        "b_ip",
        "b_port",
        "packet_count",
        "byte_count",
        "a_to_b_packets",
        "a_to_b_bytes",
        "b_to_a_packets",
        "b_to_a_bytes",
        "first_seen",
        "last_seen",
        "flags_seen",
        "any_flags",
        "syn_seen",
        "syn_ack_seen",
        "fin_seen",
        "rst_seen",
    )

    def __init__(self, transport: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> None:
        # Orientation follows the first observed packet for this flow.
        self.transport = transport
        self.a_ip = src_ip
        self.a_port = src_port
        self.b_ip = dst_ip
        self.b_port = dst_port
        self.packet_count = 0
        self.byte_count = 0
        self.a_to_b_packets = 0
        self.a_to_b_bytes = 0
        self.b_to_a_packets = 0
        self.b_to_a_bytes = 0
        self.first_seen: float | None = None
        self.last_seen: float | None = None
        self.flags_seen: set[str] = set()
        self.any_flags = False
        self.syn_seen = False
        self.syn_ack_seen = False
        self.fin_seen = False
        self.rst_seen = False

    def add_packet(
        self,
        ts: float,
        length: int,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        tcp_flags: str,
    ) -> None:
        self.packet_count += 1
        self.byte_count += length
        if (src_ip, src_port) == (self.a_ip, self.a_port) and (dst_ip, dst_port) == (self.b_ip, self.b_port):
            self.a_to_b_packets += 1
            self.a_to_b_bytes += length
        else:
            self.b_to_a_packets += 1
            self.b_to_a_bytes += length

        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts

        if self.transport == "TCP":
            parts = {part.strip().upper() for part in (tcp_flags or "").split(",") if part.strip()}
            if parts:
                self.any_flags = True
                self.flags_seen.update(parts)
                has_syn = "SYN" in parts
                has_ack = "ACK" in parts
                if has_syn and has_ack:
                    self.syn_ack_seen = True
                elif has_syn:
                    self.syn_seen = True
                if "FIN" in parts:
                    self.fin_seen = True
                if "RST" in parts:
                    self.rst_seen = True

    def to_stat(self) -> ObservedFlow:
        first = self.first_seen if self.first_seen is not None else 0.0
        last = self.last_seen if self.last_seen is not None else 0.0
        if self.transport == "TCP":
            ordered_flags = tuple(
                [flag for flag in _TCP_FLAG_ORDER if flag in self.flags_seen]
                + sorted(self.flags_seen - set(_TCP_FLAG_ORDER))
            )
            state_label, state_is_inferred = _classify_tcp_state(
                any_flags=self.any_flags,
                syn_seen=self.syn_seen,
                syn_ack_seen=self.syn_ack_seen,
                fin_seen=self.fin_seen,
                rst_seen=self.rst_seen,
            )
        else:
            ordered_flags = ()
            state_label, state_is_inferred = _UDP_STATE_LABEL, False

        return ObservedFlow(
            transport=self.transport,
            endpoint_a_ip=self.a_ip,
            endpoint_a_port=self.a_port,
            endpoint_b_ip=self.b_ip,
            endpoint_b_port=self.b_port,
            packet_count=self.packet_count,
            byte_count=self.byte_count,
            a_to_b_packets=self.a_to_b_packets,
            a_to_b_bytes=self.a_to_b_bytes,
            b_to_a_packets=self.b_to_a_packets,
            b_to_a_bytes=self.b_to_a_bytes,
            first_seen=first,
            last_seen=last,
            observed_span_seconds=max(0.0, last - first),
            tcp_flags_observed=ordered_flags,
            state_label=state_label,
            state_is_inferred=state_is_inferred,
        )


def _flow_key(transport: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> tuple[object, ...]:
    pair = sorted(((src_ip, src_port), (dst_ip, dst_port)))
    return (transport, pair[0][0], pair[0][1], pair[1][0], pair[1][1])


def _endpoint_total_sort_key(ep: EndpointStat) -> tuple[int, int, str]:
    return (-ep.total_packets, -ep.total_bytes, ep.ip)


def _endpoint_source_sort_key(ep: EndpointStat) -> tuple[int, int, str]:
    return (-ep.packets_sent, -ep.bytes_sent, ep.ip)


def _endpoint_destination_sort_key(ep: EndpointStat) -> tuple[int, int, str]:
    return (-ep.packets_received, -ep.bytes_received, ep.ip)


def _flow_sort_key(flow: ObservedFlow) -> tuple[object, ...]:
    return (
        -flow.packet_count,
        -flow.byte_count,
        flow.transport,
        flow.endpoint_a_ip,
        flow.endpoint_a_port,
        flow.endpoint_b_ip,
        flow.endpoint_b_port,
    )


def analyze_ip_connections(packets: Sequence[PacketRecord]) -> IpConnectionReport:
    """Compute endpoint lists and observed TCP/UDP flows from retained packets."""
    total_packets = len(packets)
    if total_packets == 0:
        return _empty_report()

    endpoint_acc: dict[str, _EndpointAccumulator] = {}
    flow_acc: dict[tuple[object, ...], _FlowAccumulator] = {}

    total_bytes = 0
    valid_ip_packets = 0
    flow_packet_count = 0
    flow_byte_count = 0
    tcp_packets = tcp_bytes = 0
    udp_packets = udp_bytes = 0
    other_packets = other_bytes = 0
    window_start = math.inf
    window_end = -math.inf

    for pkt in packets:
        length = max(0, int(pkt.length))
        total_bytes += length
        ts = _safe_timestamp(pkt)
        if ts < window_start:
            window_start = ts
        if ts > window_end:
            window_end = ts

        transport = _transport_for_packet(pkt)
        if transport == "TCP":
            tcp_packets += 1
            tcp_bytes += length
        elif transport == "UDP":
            udp_packets += 1
            udp_bytes += length
        else:
            other_packets += 1
            other_bytes += length

        src_raw = str(pkt.src_ip or "")
        dst_raw = str(pkt.dst_ip or "")
        src_parsed = _parse_ip(src_raw)
        dst_parsed = _parse_ip(dst_raw)
        src_valid = src_parsed is not None
        dst_valid = dst_parsed is not None
        if src_valid or dst_valid:
            valid_ip_packets += 1

        if src_valid and src_parsed is not None:
            acc = endpoint_acc.get(src_raw)
            if acc is None:
                acc = _EndpointAccumulator(src_raw, src_parsed.version)
                endpoint_acc[src_raw] = acc
            acc.observe_sent(ts, length, pkt.src_port, transport)

        if dst_valid and dst_parsed is not None:
            acc = endpoint_acc.get(dst_raw)
            if acc is None:
                acc = _EndpointAccumulator(dst_raw, dst_parsed.version)
                endpoint_acc[dst_raw] = acc
            acc.observe_received(ts, length, pkt.dst_port, transport)

        if (
            transport in ("TCP", "UDP")
            and src_valid
            and dst_valid
            and pkt.src_port is not None
            and pkt.dst_port is not None
        ):
            src_port = int(pkt.src_port)
            dst_port = int(pkt.dst_port)
            key = _flow_key(transport, src_raw, src_port, dst_raw, dst_port)
            flow = flow_acc.get(key)
            if flow is None:
                flow = _FlowAccumulator(transport, src_raw, src_port, dst_raw, dst_port)
                flow_acc[key] = flow
            flow.add_packet(ts, length, src_raw, src_port, dst_raw, dst_port, pkt.tcp_flags)
            flow_packet_count += 1
            flow_byte_count += length

    endpoint_stats = [acc.to_stat() for acc in endpoint_acc.values()]
    endpoints = tuple(sorted(endpoint_stats, key=_endpoint_total_sort_key))
    source_endpoints = tuple(
        sorted((ep for ep in endpoints if ep.packets_sent > 0), key=_endpoint_source_sort_key)
    )
    destination_endpoints = tuple(
        sorted((ep for ep in endpoints if ep.packets_received > 0), key=_endpoint_destination_sort_key)
    )
    flows = tuple(sorted((acc.to_stat() for acc in flow_acc.values()), key=_flow_sort_key))

    if not math.isfinite(window_start):
        window_start = 0.0
    if not math.isfinite(window_end):
        window_end = 0.0
    observed_span_seconds = max(0.0, window_end - window_start) if total_packets > 1 else 0.0

    return IpConnectionReport(
        total_packets=total_packets,
        total_bytes=total_bytes,
        valid_ip_packets=valid_ip_packets,
        flow_packet_count=flow_packet_count,
        flow_byte_count=flow_byte_count,
        tcp_packets=tcp_packets,
        tcp_bytes=tcp_bytes,
        udp_packets=udp_packets,
        udp_bytes=udp_bytes,
        other_transport_packets=other_packets,
        other_transport_bytes=other_bytes,
        window_start=window_start,
        window_end=window_end,
        observed_span_seconds=observed_span_seconds,
        endpoints=endpoints,
        source_endpoints=source_endpoints,
        destination_endpoints=destination_endpoints,
        flows=flows,
    )
