"""Sidebar navigation registry matching the application's 10 core sections."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NavItem:
    """Metadata describing a sidebar navigation destination."""

    key: str
    title: str
    subtitle: str
    phase: int
    implemented: bool
    planned_summary: str


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem(
        key="dashboard",
        title="Dashboard",
        subtitle="Overview of active or imported analysis sessions",
        phase=1,
        implemented=True,
        planned_summary="Displays real-time session status, interface info, packet/byte counters, and environment checks.",
    ),
    NavItem(
        key="live_capture",
        title="Live Capture",
        subtitle="Capture real packets from Wi-Fi and Ethernet interfaces",
        phase=2,
        implemented=True,
        planned_summary="Interface selection via Scapy/Npcap, start/stop/pause controls, and bounded live packet table.",
    ),
    NavItem(
        key="packet_explorer",
        title="Packet Explorer",
        subtitle="Inspect packet headers, payloads, hex/ASCII, and filter/search retained packets",
        phase=3,
        implemented=True,
        planned_summary="Expandable protocol layer tree, Ethernet/IP/TCP/UDP/DNS fields, hex/ASCII inspector, and non-destructive packet filtering/search (Phase 6).",
    ),
    NavItem(
        key="protocol_analysis",
        title="Protocol Analysis",
        subtitle="Classify verified vs. inferred protocols and distributions",
        phase=3,
        implemented=True,
        planned_summary="Deep protocol decoding, verified/inferred/unknown classification, and byte/packet breakdowns.",
    ),
    NavItem(
        key="traffic_analytics",
        title="Traffic Analytics",
        subtitle="Charts and metrics computed strictly from captured packets",
        phase=4,
        implemented=True,
        planned_summary="Real-data packet/byte/rate metrics, protocol doughnut, traffic-over-time lines, top source/destination IPs, TCP vs. UDP, packet-size histogram, and top conversations.",
    ),
    NavItem(
        key="ip_connections",
        title="IP & Connections",
        subtitle="Analyze observed endpoints, ports, and TCP/UDP flows",
        phase=5,
        implemented=True,
        planned_summary="Observed valid IP endpoints, source/destination port and byte counts, ranked frequent endpoints, observed TCP/UDP flows with explicit Observed/Inferred labels, and endpoint-based filtering.",
    ),
    NavItem(
        key="pcap_analysis",
        title="PCAP Analysis",
        subtitle="Open, inspect, and save PCAP / PCAPNG capture files",
        phase=7,
        implemented=False,
        planned_summary="Offline PCAP/PCAPNG reader and capture export reusing the shared decoding pipeline.",
    ),
    NavItem(
        key="reports",
        title="Reports",
        subtitle="Export CSV packet tables, statistics, and PDF summaries",
        phase=8,
        implemented=False,
        planned_summary="Export verified packet records, traffic summaries, and structured PDF reports.",
    ),
    NavItem(
        key="user_manual",
        title="User Manual",
        subtitle="Built-in documentation, networking guide, and troubleshooting",
        phase=9,
        implemented=False,
        planned_summary="Complete student-friendly manual covering Npcap, permissions, protocols, filters, and limitations.",
    ),
    NavItem(
        key="settings",
        title="Settings",
        subtitle="Configure theme, capture buffers, refresh rate, and storage paths",
        phase=1,
        implemented=True,
        planned_summary="Theme selection, UI refresh interval, buffer bounds, and local storage directories.",
    ),
)
