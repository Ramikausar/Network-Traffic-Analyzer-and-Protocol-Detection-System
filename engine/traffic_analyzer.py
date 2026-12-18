"""Real-data traffic analytics computed strictly from retained PacketRecord objects.

Every metric, distribution, histogram bucket, time bucket, and endpoint ranking is
calculated from actual captured or imported packets. Empty inputs always produce a
genuine zero/empty report; nothing is simulated or hardcoded.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

import pandas as pd

if TYPE_CHECKING:
    from engine.packet_record import PacketRecord

# Fixed, documented frame-size buckets (bytes). Intervals are left-closed: [low, high).
SIZE_BIN_EDGES: tuple[float, ...] = (0.0, 64.0, 128.0, 256.0, 512.0, 1024.0, 1501.0, float("inf"))
SIZE_BIN_LABELS: tuple[str, ...] = (
    "0-63 B",
    "64-127 B",
    "128-255 B",
    "256-511 B",
    "512-1023 B",
    "1024-1500 B",
    ">1500 B",
)

# Candidate time-series bucket widths (seconds), chosen so a capture fits <= ~60 buckets.
_TIME_BUCKET_STEPS: tuple[float, ...] = (
    1.0,
    2.0,
    5.0,
    10.0,
    15.0,
    30.0,
    60.0,
    120.0,
    300.0,
    600.0,
    900.0,
    1800.0,
    3600.0,
    7200.0,
    14400.0,
    21600.0,
    43200.0,
    86400.0,
)


@dataclass(frozen=True, slots=True)
class ProtocolShareRow:
    """Packet and byte share for one detected display protocol."""

    protocol: str
    packet_count: int
    packet_percent: float
    byte_count: int
    byte_percent: float


@dataclass(frozen=True, slots=True)
class IpTrafficRow:
    """Traffic volume attributed to one IP address."""

    ip: str
    packet_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class ConversationStat:
    """Observed source -> destination IP pair ranked by packet count."""

    src_ip: str
    dst_ip: str
    packet_count: int
    byte_count: int
    packet_percent: float
    byte_percent: float


@dataclass(frozen=True, slots=True)
class TransportShareRow:
    """Packet and byte share for a transport classification (TCP, UDP, Other)."""

    transport: str
    packet_count: int
    packet_percent: float
    byte_count: int
    byte_percent: float


@dataclass(frozen=True, slots=True)
class SizeBucket:
    """Packet-size histogram bucket."""

    label: str
    packet_count: int
    packet_percent: float
    byte_count: int


@dataclass(frozen=True, slots=True)
class TrafficTimeBucket:
    """Packets and bytes observed in one contiguous time bucket."""

    bucket_start: float
    label: str
    packet_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class DirectionBreakdown:
    """Incoming/outgoing/local/unknown split based strictly on PacketRecord.direction."""

    incoming_packets: int = 0
    incoming_bytes: int = 0
    outgoing_packets: int = 0
    outgoing_bytes: int = 0
    local_packets: int = 0
    local_bytes: int = 0
    unknown_packets: int = 0
    unknown_bytes: int = 0


@dataclass(frozen=True, slots=True)
class TrafficAnalyticsReport:
    """Complete analytics snapshot for retained packets."""

    total_packets: int
    total_bytes: int
    min_packet_size: int
    max_packet_size: int
    avg_packet_size: float
    duration_seconds: float
    packets_per_second: float
    bytes_per_second: float
    window_start: float
    window_end: float
    bucket_seconds: float
    protocol_distribution: tuple[ProtocolShareRow, ...]
    top_source_ips: tuple[IpTrafficRow, ...]
    top_destination_ips: tuple[IpTrafficRow, ...]
    top_endpoints: tuple[IpTrafficRow, ...]
    top_conversations: tuple[ConversationStat, ...]
    transport_split: tuple[TransportShareRow, ...]
    size_distribution: tuple[SizeBucket, ...]
    time_series: tuple[TrafficTimeBucket, ...]
    direction: DirectionBreakdown

    @property
    def is_empty(self) -> bool:
        """True when no packets were available to analyze."""
        return self.total_packets == 0


def _empty_report() -> TrafficAnalyticsReport:
    return TrafficAnalyticsReport(
        total_packets=0,
        total_bytes=0,
        min_packet_size=0,
        max_packet_size=0,
        avg_packet_size=0.0,
        duration_seconds=0.0,
        packets_per_second=0.0,
        bytes_per_second=0.0,
        window_start=0.0,
        window_end=0.0,
        bucket_seconds=0.0,
        protocol_distribution=(),
        top_source_ips=(),
        top_destination_ips=(),
        top_endpoints=(),
        top_conversations=(),
        transport_split=(),
        size_distribution=(),
        time_series=(),
        direction=DirectionBreakdown(),
    )


def _is_valid_ip(value: str) -> bool:
    """Return True only when value parses as an IPv4/IPv6 address (never MAC/placeholder)."""
    if not value or value == "—":
        return False
    cleaned = value.split("%", 1)[0].strip()
    if not cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return True


def _transport_for_packet(pkt: PacketRecord) -> str:
    """Classify packet transport from decoded protocol stack, with a strict fallback."""
    stack = pkt.protocol_stack
    if "TCP" in stack:
        return "TCP"
    if "UDP" in stack:
        return "UDP"
    # Fallback for manually constructed records without a decoded stack.
    if pkt.protocol in {"TCP", "HTTP", "HTTPS/TLS", "SSH", "FTP"}:
        return "TCP"
    if pkt.protocol in {"UDP", "DNS", "DHCP", "NTP", "QUIC"}:
        return "UDP"
    return "Other"


def _choose_bucket_seconds(span: float) -> float:
    """Pick a human-friendly time bucket width keeping total buckets bounded."""
    if span <= 0.0:
        return 1.0
    raw = span / 60.0
    for step in _TIME_BUCKET_STEPS:
        if step >= raw:
            return step
    return math.ceil(raw / 86400.0) * 86400.0


def _format_bucket_label(epoch_seconds: float, step_seconds: float, span_seconds: float) -> str:
    """Format a bucket start timestamp as local wall-clock time."""
    try:
        dt = datetime.fromtimestamp(epoch_seconds)
    except (OSError, OverflowError, ValueError):
        return f"{epoch_seconds:.0f}"
    if span_seconds > 86400.0:
        return dt.strftime("%m-%d %H:%M")
    if step_seconds >= 60.0:
        return dt.strftime("%H:%M")
    return dt.strftime("%H:%M:%S")


def _top_ip_rows(frame: pd.DataFrame, ip_column: str, valid_column: str, top_n: int) -> list[IpTrafficRow]:
    subset = frame[frame[valid_column]]
    if subset.empty:
        return []
    grouped = (
        subset.groupby(ip_column, observed=True)["length"]
        .agg(packet_count="count", byte_count="sum")
        .reset_index()
        .sort_values(
            ["packet_count", "byte_count", ip_column],
            ascending=[False, False, True],
        )
        .head(top_n)
    )
    return [
        IpTrafficRow(ip=str(row[ip_column]), packet_count=int(row["packet_count"]), byte_count=int(row["byte_count"]))
        for _, row in grouped.iterrows()
    ]


def _direction_breakdown(frame: pd.DataFrame) -> DirectionBreakdown:
    grouped = frame.groupby("direction", observed=True)["length"].agg(packet_count="count", byte_count="sum")
    totals: dict[str, tuple[int, int]] = {
        str(direction): (int(row["packet_count"]), int(row["byte_count"])) for direction, row in grouped.iterrows()
    }
    incoming = totals.get("Incoming", (0, 0))
    outgoing = totals.get("Outgoing", (0, 0))
    local = totals.get("Local", (0, 0))
    unknown = totals.get("Unknown", (0, 0))
    # Any unexpected direction label is conservatively folded into Unknown.
    known = {"Incoming", "Outgoing", "Local", "Unknown"}
    for label, counts in totals.items():
        if label not in known:
            unknown = (unknown[0] + counts[0], unknown[1] + counts[1])
    return DirectionBreakdown(
        incoming_packets=incoming[0],
        incoming_bytes=incoming[1],
        outgoing_packets=outgoing[0],
        outgoing_bytes=outgoing[1],
        local_packets=local[0],
        local_bytes=local[1],
        unknown_packets=unknown[0],
        unknown_bytes=unknown[1],
    )


def analyze_traffic(packets: Sequence[PacketRecord], top_n: int = 5) -> TrafficAnalyticsReport:
    """Compute real traffic statistics from retained PacketRecord objects."""
    total_packets = len(packets)
    if total_packets == 0:
        return _empty_report()

    top_n = max(1, int(top_n))
    lengths = [max(0, int(pkt.length)) for pkt in packets]
    timestamps = [float(pkt.timestamp) for pkt in packets]
    src_ips = [str(pkt.src_ip or "") for pkt in packets]
    dst_ips = [str(pkt.dst_ip or "") for pkt in packets]

    frame = pd.DataFrame(
        {
            "protocol": [str(pkt.protocol or "Unknown") for pkt in packets],
            "length": lengths,
            "timestamp": timestamps,
            "src_ip": src_ips,
            "dst_ip": dst_ips,
            "src_is_ip": [_is_valid_ip(ip) for ip in src_ips],
            "dst_is_ip": [_is_valid_ip(ip) for ip in dst_ips],
            "transport": [_transport_for_packet(pkt) for pkt in packets],
            "direction": [str(pkt.direction or "Unknown") for pkt in packets],
        }
    )

    length_stats = frame["length"].agg(["sum", "min", "max", "mean"])
    total_bytes = int(length_stats["sum"])
    min_packet_size = int(length_stats["min"])
    max_packet_size = int(length_stats["max"])
    avg_packet_size = float(length_stats["mean"])

    window_start = float(frame["timestamp"].min())
    window_end = float(frame["timestamp"].max())
    if not math.isfinite(window_start) or not math.isfinite(window_end):
        window_start = 0.0
        window_end = 0.0
        duration_seconds = 0.0
    else:
        duration_seconds = max(0.0, window_end - window_start) if total_packets > 1 else 0.0
    packets_per_second = total_packets / duration_seconds if duration_seconds > 0.0 else 0.0
    bytes_per_second = total_bytes / duration_seconds if duration_seconds > 0.0 else 0.0

    # Protocol distribution
    proto_group = (
        frame.groupby("protocol", observed=True)["length"]
        .agg(packet_count="count", byte_count="sum")
        .reset_index()
        .sort_values(["packet_count", "byte_count", "protocol"], ascending=[False, False, True])
    )
    protocol_distribution = tuple(
        ProtocolShareRow(
            protocol=str(row["protocol"]),
            packet_count=int(row["packet_count"]),
            packet_percent=(int(row["packet_count"]) / total_packets) * 100.0,
            byte_count=int(row["byte_count"]),
            byte_percent=(int(row["byte_count"]) / total_bytes) * 100.0 if total_bytes > 0 else 0.0,
        )
        for _, row in proto_group.iterrows()
    )

    # Source / destination IP rankings
    top_source_ips = tuple(_top_ip_rows(frame, "src_ip", "src_is_ip", top_n))
    top_destination_ips = tuple(_top_ip_rows(frame, "dst_ip", "dst_is_ip", top_n))

    # Communication endpoints (source + destination appearances) and top conversations
    src_ep = frame[frame["src_is_ip"]][["src_ip", "length"]].rename(columns={"src_ip": "ip"})
    dst_ep = frame[frame["dst_is_ip"]][["dst_ip", "length"]].rename(columns={"dst_ip": "ip"})
    endpoint_data = pd.concat([src_ep, dst_ep], ignore_index=True)
    if endpoint_data.empty:
        top_endpoints: tuple[IpTrafficRow, ...] = ()
    else:
        endpoint_group = (
            endpoint_data.groupby("ip", observed=True)["length"]
            .agg(packet_count="count", byte_count="sum")
            .reset_index()
            .sort_values(["packet_count", "byte_count", "ip"], ascending=[False, False, True])
            .head(top_n)
        )
        top_endpoints = tuple(
            IpTrafficRow(ip=str(row["ip"]), packet_count=int(row["packet_count"]), byte_count=int(row["byte_count"]))
            for _, row in endpoint_group.iterrows()
        )

    valid_both = frame[frame["src_is_ip"] & frame["dst_is_ip"]]
    if valid_both.empty:
        top_conversations: tuple[ConversationStat, ...] = ()
    else:
        conv_group = (
            valid_both.groupby(["src_ip", "dst_ip"], observed=True)["length"]
            .agg(packet_count="count", byte_count="sum")
            .reset_index()
            .sort_values(["packet_count", "byte_count", "src_ip", "dst_ip"], ascending=[False, False, True, True])
            .head(top_n)
        )
        top_conversations = tuple(
            ConversationStat(
                src_ip=str(row["src_ip"]),
                dst_ip=str(row["dst_ip"]),
                packet_count=int(row["packet_count"]),
                byte_count=int(row["byte_count"]),
                packet_percent=(int(row["packet_count"]) / total_packets) * 100.0,
                byte_percent=(int(row["byte_count"]) / total_bytes) * 100.0 if total_bytes > 0 else 0.0,
            )
            for _, row in conv_group.iterrows()
        )

    # Transport split (TCP vs UDP, plus non-TCP/UDP traffic)
    transport_group = frame.groupby("transport", observed=True)["length"].agg(packet_count="count", byte_count="sum")
    transport_lookup = {
        str(transport): (int(row["packet_count"]), int(row["byte_count"])) for transport, row in transport_group.iterrows()
    }
    transport_rows: list[TransportShareRow] = []
    for transport in ("TCP", "UDP", "Other"):
        count, byte_count = transport_lookup.get(transport, (0, 0))
        transport_rows.append(
            TransportShareRow(
                transport=transport,
                packet_count=count,
                packet_percent=(count / total_packets) * 100.0,
                byte_count=byte_count,
                byte_percent=(byte_count / total_bytes) * 100.0 if total_bytes > 0 else 0.0,
            )
        )
    transport_split = tuple(transport_rows)

    # Packet-size histogram over fixed bins
    bin_index = pd.cut(
        frame["length"],
        bins=list(SIZE_BIN_EDGES),
        labels=False,
        right=False,
    )
    size_rows: list[SizeBucket] = []
    for idx, label in enumerate(SIZE_BIN_LABELS):
        in_bin = frame[bin_index == idx]
        count = int(len(in_bin))
        byte_count = int(in_bin["length"].sum()) if count else 0
        size_rows.append(
            SizeBucket(
                label=label,
                packet_count=count,
                packet_percent=(count / total_packets) * 100.0,
                byte_count=byte_count,
            )
        )
    size_distribution = tuple(size_rows)

    # Traffic over time using epoch-aligned buckets
    span = max(0.0, window_end - window_start)
    bucket_seconds = _choose_bucket_seconds(span)
    anchor = math.floor(window_start / bucket_seconds) * bucket_seconds
    bucket_counts: dict[int, int] = {}
    bucket_bytes: dict[int, int] = {}
    for ts, length in zip(timestamps, lengths):
        if not math.isfinite(ts):
            idx = 0
        else:
            idx = max(0, int(math.floor((ts - anchor) / bucket_seconds)))
        bucket_counts[idx] = bucket_counts.get(idx, 0) + 1
        bucket_bytes[idx] = bucket_bytes.get(idx, 0) + length

    if math.isfinite(window_end):
        bucket_count = max(1, int(math.floor((window_end - anchor) / bucket_seconds)) + 1)
    else:
        bucket_count = 1
    # Guard against pathological timestamps while preserving every packet in some bucket.
    bucket_count = min(bucket_count, 122)
    last_idx = bucket_count - 1
    for overflow_key in [key for key in bucket_counts if key > last_idx]:
        bucket_counts[last_idx] = bucket_counts.get(last_idx, 0) + bucket_counts.pop(overflow_key)
        bucket_bytes[last_idx] = bucket_bytes.get(last_idx, 0) + bucket_bytes.pop(overflow_key, 0)
    time_series = tuple(
        TrafficTimeBucket(
            bucket_start=anchor + i * bucket_seconds,
            label=_format_bucket_label(anchor + i * bucket_seconds, bucket_seconds, span),
            packet_count=bucket_counts.get(i, 0),
            byte_count=bucket_bytes.get(i, 0),
        )
        for i in range(bucket_count)
    )

    return TrafficAnalyticsReport(
        total_packets=total_packets,
        total_bytes=total_bytes,
        min_packet_size=min_packet_size,
        max_packet_size=max_packet_size,
        avg_packet_size=avg_packet_size,
        duration_seconds=duration_seconds,
        packets_per_second=packets_per_second,
        bytes_per_second=bytes_per_second,
        window_start=window_start,
        window_end=window_end,
        bucket_seconds=bucket_seconds,
        protocol_distribution=protocol_distribution,
        top_source_ips=top_source_ips,
        top_destination_ips=top_destination_ips,
        top_endpoints=top_endpoints,
        top_conversations=top_conversations,
        transport_split=transport_split,
        size_distribution=size_distribution,
        time_series=time_series,
        direction=_direction_breakdown(frame),
    )
