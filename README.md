# Network Traffic Analyzer and Protocol Detection System

A lightweight, Wireshark-style Windows desktop application built with **Python**, **PySide6**, **Scapy**, **Npcap**, **SQLite**, **Pandas**, and **PyQtGraph** for capturing real network traffic, decoding protocols, analyzing traffic statistics, inspecting endpoints, filtering packets, and inspecting offline PCAP/PCAPNG files.

> **Current Stage:** Phase 6 — Packet Filtering and Search (Completed locally; Phases 7–10 upcoming)

## Current Capabilities (Phases 1–6)

- Modular layered project architecture (`app/`, `ui/`, `engine/`, `database/`, `tests/`).
- PySide6 desktop shell with sidebar navigation across all 10 planned modules and Light/Dark themes.
- **Network Interface Detection & Live Capture (`engine/interface_manager.py`, `engine/capture_engine.py`):** Enumerates Wi-Fi, Ethernet, Loopback, and Tunnel/VPN adapters via Scapy + Npcap, runs background `AsyncSniffer` with bounded `Queue(10000)`, virtualized `PacketTableModel`, Start/Stop/Pause Display/Clear controls, and live stats.
- **Protocol Detection (`engine/protocol_detector.py`, `ui/protocols/protocol_analysis_view.py`):** Identifies Ethernet, IPv4, IPv6, ARP, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, HTTPS/TLS, SSH, FTP, and NTP, explicitly distinguishing **Verified**, **Inferred** (port metadata only), **Unknown**, and **Not Decoded**.
- **Packet Inspection (`engine/packet_parser.py`, `ui/packets/packet_explorer_view.py`):** Three-pane Wireshark-style Packet Explorer with expandable layer tree, header fields, TLS/SSH encryption notices, truncation detection, and Hex + ASCII / Hex / ASCII payload views.
- **Packet Filtering & Search (`engine/packet_filter.py`, `ui/packets/packet_explorer_view.py`, `ui/packets/filtered_packet_table_model.py`):** Non-destructive filtering in Packet Explorer by exact source/destination IPv4/IPv6, decoded protocol, source/destination port, min/max packet size, and case-insensitive metadata/ASCII payload search. Supports a documented Wireshark-inspired subset with clear validation errors, live matching count, no-match state, collapsible filter panel, and Clear Filters without modifying retained packets. Supported expressions: protocol shorthands `tcp`, `udp`, `dns`, `http`, `https` (also `tls`, `https/tls`), `ssh`, `ftp`, `dhcp`, `ntp`, `icmp`, `icmpv6`, `arp`, `ipv4`, `ipv6`, `ethernet`, `unknown`, `not_decoded`; fields `ip.src`, `ip.dst`, `ip.addr` (`==`, `!=`), `tcp.port`, `udp.port`, `tcp.srcport`, `tcp.dstport`, `udp.srcport`, `udp.dstport` (`==`, `!=`), `frame.len` (`==`, `!=`, `<`, `<=`, `>`, `>=`), `proto`/`protocol` (`==`, `!=`); combine with `!`, `&&`, `||`, and parentheses. **This is a documented subset, not full Wireshark syntax.** Protocol filters use decoded layers only and never promote port-based inferred hints to verified protocols.
- **Traffic Analytics (`engine/traffic_analyzer.py`, `ui/analytics/traffic_analytics_view.py`):** Pandas-computed packet/byte totals, min/avg/max packet size, packets-per-second and throughput from observed timestamps, protocol distribution doughnut, dual-axis traffic-over-time line chart, top source/destination IP bar charts, TCP vs. UDP comparison, packet-size histogram, incoming/outgoing breakdown, and top source → destination conversations table. Charts are styled for both Light and Dark themes and show a genuine empty state when no packets exist.
- **IP & Connection Analysis (`engine/ip_connection_analyzer.py`, `ui/connections/ip_connections_view.py`):** Real-data endpoint and flow analysis from retained packets: valid IPv4/IPv6 endpoints ranked by total packets, source/destination IP lists, packets/bytes sent and received, observed source/destination ports, transports, first/last observed timestamps, bidirectional observed TCP flows and UDP datagram exchanges, directional packet/byte totals, and observed TCP flag history. TCP state labels are explicitly **Observed** or **Inferred** from captured flags only (actual OS connection state is never queried), UDP is labelled connectionless, and single-packet flows report a 0.00 s observed span rather than a fabricated duration. Includes endpoint IP substring/role/transport filters, double-click endpoint filtering, genuine empty/no-match states, and throttled live refresh.
- Live-synchronized Dashboard, rotating logging (`logs/network_traffic_analyzer.log`), and SQLite settings persistence (`data/analyzer.db`).

## Environment Requirements

- **OS:** Windows 11 (64-bit)
- **Python:** 3.11+ (verified on Python 3.14.6)
- **Npcap:** Required for live packet capture (`C:\Windows\System32\Npcap` detected on this system)

## Running the Application

```powershell
.\.venv\Scripts\python.exe main.py
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
