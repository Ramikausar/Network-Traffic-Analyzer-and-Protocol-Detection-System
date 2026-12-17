"""Shared formatting utilities for byte sizes, traffic rates, and durations."""

from __future__ import annotations


def format_bytes(num_bytes: int | float) -> str:
    """Format a byte count using binary IEC-style readable units (B, KB, MB, GB)."""
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} GB"


def format_throughput(bytes_per_sec: float) -> str:
    """Format throughput in readable bytes/s and Mbps."""
    if bytes_per_sec <= 0:
        return "0 B/s"
    bps_str = f"{format_bytes(bytes_per_sec)}/s"
    mbps = (bytes_per_sec * 8.0) / 1_000_000.0
    if mbps >= 0.01:
        return f"{bps_str} ({mbps:.2f} Mbps)"
    return bps_str
