"""Thread-safe live packet capture engine with bounded queuing and rate metrics."""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

from engine.interface_manager import NetworkInterfaceInfo
from engine.packet_record import PacketRecord, extract_basic_packet_record

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CaptureStats:
    """Snapshot of real-time statistics computed strictly from captured packets."""

    is_running: bool
    is_display_paused: bool
    interface_name: str
    total_packets: int
    total_bytes: int
    incoming_packets: int
    incoming_bytes: int
    outgoing_packets: int
    outgoing_bytes: int
    dropped_packets: int
    packets_per_sec: float
    bytes_per_sec: float
    elapsed_seconds: float


class CaptureEngine:
    """Coordinates background Scapy packet capture and bounded UI delivery."""

    def __init__(
        self,
        queue_capacity: int = 10000,
        sniffer_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._queue: queue.Queue[PacketRecord] = queue.Queue(maxsize=queue_capacity)
        self._sniffer_factory = sniffer_factory
        self._lock = threading.RLock()

        self._sniffer: Any = None
        self._interface: NetworkInterfaceInfo | None = None
        self._local_ips: frozenset[str] = frozenset()
        self._is_running = False
        self._is_display_paused = False
        self._started_at: float | None = None
        self._stopped_at: float | None = None

        self._packet_seq = 0
        self._total_packets = 0
        self._total_bytes = 0
        self._incoming_packets = 0
        self._incoming_bytes = 0
        self._outgoing_packets = 0
        self._outgoing_bytes = 0
        self._dropped_packets = 0

        # Rolling (monotonic_ts, byte_len) samples over a 2-second window for smooth rate display.
        self._rate_window: deque[tuple[float, int]] = deque()
        self._last_error: str | None = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._is_running

    @property
    def is_display_paused(self) -> bool:
        with self._lock:
            return self._is_display_paused

    def set_display_paused(self, paused: bool) -> None:
        """Pause or resume UI display updates without stopping packet capture."""
        with self._lock:
            self._is_display_paused = paused
        logger.info("Capture display updates %s.", "paused" if paused else "resumed")

    def start(self, interface: NetworkInterfaceInfo) -> None:
        """Start capturing live packets on the specified network interface."""
        with self._lock:
            if self._is_running:
                raise RuntimeError("A capture session is already running.")

            self._interface = interface
            self._local_ips = frozenset(interface.ip_addresses)
            self._last_error = None
            self._started_at = time.monotonic()
            self._stopped_at = None

            factory = self._sniffer_factory
            if factory is None:
                from scapy.all import AsyncSniffer  # type: ignore import-untyped

                factory = AsyncSniffer

            sniffer = factory(
                iface=interface.network_name,
                prn=self._on_packet_captured,
                store=False,
            )
            self._sniffer = sniffer

            try:
                sniffer.start()
            except Exception as exc:
                self._sniffer = None
                self._is_running = False
                self._stopped_at = time.monotonic()
                msg = self._format_capture_error(exc, interface)
                self._last_error = msg
                logger.exception("Failed to start capture on %s", interface.name)
                raise RuntimeError(msg) from exc

            self._is_running = True
            logger.info("Live capture started on interface '%s' (%s).", interface.name, interface.network_name)

    def stop(self) -> None:
        """Stop an active capture session safely and wait briefly for thread cleanup."""
        with self._lock:
            sniffer = self._sniffer
            was_running = self._is_running
            self._is_running = False
            self._is_display_paused = False
            if self._started_at is not None and self._stopped_at is None:
                self._stopped_at = time.monotonic()

        if sniffer is not None:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop(join=False)
                if hasattr(sniffer, "join"):
                    sniffer.join(timeout=2.0)
            except Exception as exc:
                logger.warning("Capture stop raised a non-fatal warning: %s", exc)
            finally:
                with self._lock:
                    self._sniffer = None

        if was_running:
            logger.info("Live capture stopped.")

    def reset_session(self) -> None:
        """Clear counters, rolling rates, and queued records when capture is idle."""
        with self._lock:
            if self._is_running:
                raise RuntimeError("Cannot clear session while capture is running.")
            self._packet_seq = 0
            self._total_packets = 0
            self._total_bytes = 0
            self._incoming_packets = 0
            self._incoming_bytes = 0
            self._outgoing_packets = 0
            self._outgoing_bytes = 0
            self._dropped_packets = 0
            self._started_at = None
            self._stopped_at = None
            self._rate_window.clear()
            self._last_error = None

        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def _on_packet_captured(self, packet: Any) -> None:
        """Callback invoked from Scapy's capture thread for each received packet."""
        try:
            with self._lock:
                self._packet_seq += 1
                seq = self._packet_seq
                local_ips = self._local_ips
                iface_name = self._interface.name if self._interface else "Unknown"

            record = extract_basic_packet_record(
                packet=packet,
                index=seq,
                local_ips=local_ips,
                interface_name=iface_name,
            )

            now = time.monotonic()
            with self._lock:
                self._total_packets += 1
                self._total_bytes += record.length
                if record.direction == "Incoming":
                    self._incoming_packets += 1
                    self._incoming_bytes += record.length
                elif record.direction == "Outgoing":
                    self._outgoing_packets += 1
                    self._outgoing_bytes += record.length

                self._rate_window.append((now, record.length))
                cutoff = now - 2.0
                while self._rate_window and self._rate_window[0][0] < cutoff:
                    self._rate_window.popleft()

            try:
                self._queue.put_nowait(record)
            except queue.Full:
                with self._lock:
                    self._dropped_packets += 1
        except Exception:
            # Never allow malformed packets or extraction bugs to kill the sniffer loop.
            logger.exception("Error processing captured packet.")

    def drain_packets(self, max_items: int = 500) -> list[PacketRecord]:
        """Drain up to max_items PacketRecord objects from the bounded queue."""
        batch: list[PacketRecord] = []
        for _ in range(max_items):
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def check_runtime_error(self) -> str | None:
        """Check if the background sniffer terminated unexpectedly with an exception."""
        with self._lock:
            sniffer = self._sniffer
            if sniffer is None or not self._is_running:
                return self._last_error

            exc = getattr(sniffer, "exception", None)
            still_running = getattr(sniffer, "running", True)
            if exc is not None:
                msg = self._format_capture_error(exc, self._interface)
                self._last_error = msg
                self._is_running = False
                self._stopped_at = time.monotonic()
                self._sniffer = None
                logger.error("Capture worker terminated with error: %s", msg)
                return msg

            if not still_running and self._is_running:
                # Sniffer exited without explicit stop() call
                self._is_running = False
                self._stopped_at = time.monotonic()
                self._sniffer = None
        return None

    def get_stats(self) -> CaptureStats:
        """Return a thread-safe snapshot of current capture statistics."""
        now = time.monotonic()
        with self._lock:
            cutoff = now - 2.0
            while self._rate_window and self._rate_window[0][0] < cutoff:
                self._rate_window.popleft()

            elapsed = 0.0
            if self._started_at is not None:
                end_time = self._stopped_at if self._stopped_at is not None else now
                elapsed = max(0.0, end_time - self._started_at)

            if self._is_running and self._rate_window:
                window_span = max(0.25, min(2.0, elapsed if elapsed > 0 else 2.0))
                pkt_rate = len(self._rate_window) / window_span
                byte_rate = sum(size for _, size in self._rate_window) / window_span
            else:
                pkt_rate = 0.0
                byte_rate = 0.0

            return CaptureStats(
                is_running=self._is_running,
                is_display_paused=self._is_display_paused,
                interface_name=self._interface.name if self._interface else "None",
                total_packets=self._total_packets,
                total_bytes=self._total_bytes,
                incoming_packets=self._incoming_packets,
                incoming_bytes=self._incoming_bytes,
                outgoing_packets=self._outgoing_packets,
                outgoing_bytes=self._outgoing_bytes,
                dropped_packets=self._dropped_packets,
                packets_per_sec=pkt_rate,
                bytes_per_sec=byte_rate,
                elapsed_seconds=elapsed,
            )

    @staticmethod
    def _format_capture_error(exc: Exception, interface: NetworkInterfaceInfo | None) -> str:
        """Convert low-level Scapy/Npcap exceptions into clear user-facing guidance."""
        raw = str(exc)
        iface_name = interface.name if interface else "selected interface"
        lowered = raw.lower()
        if isinstance(exc, PermissionError) or "access is denied" in lowered or "permission" in lowered:
            return (
                f"Permission denied while opening '{iface_name}'. "
                "Npcap may require Administrator privileges on this system. "
                "Close the app and run it as Administrator, or reinstall Npcap without the Admin-only restriction."
            )
        if "not found" in lowered or "no such device" in lowered:
            return (
                f"Interface '{iface_name}' is no longer available. "
                "Click 'Refresh' to update the adapter list and select an active adapter."
            )
        return f"Capture error on '{iface_name}': {raw}"
