# Network Traffic Analyzer and Protocol Detection System

A lightweight, Wireshark-style Windows desktop application built with **Python**, **PySide6**, **Scapy**, **Npcap**, **SQLite**, **Pandas**, and **PyQtGraph** for capturing real network traffic, decoding protocols, analyzing endpoints, and inspecting offline PCAP/PCAPNG files.

> **Current Stage:** Phase 3 — Packet Parsing and Protocol Detection (Completed locally; Phases 4–10 upcoming)

## Current Capabilities (Phases 1–3)

- Modular layered project architecture (`app/`, `ui/`, `engine/`, `database/`, `tests/`).
- PySide6 desktop shell with sidebar navigation across all 10 planned modules and Light/Dark themes.
- **Network Interface Detection & Live Capture (`engine/interface_manager.py`, `engine/capture_engine.py`):** Enumerates Wi-Fi, Ethernet, Loopback, and Tunnel/VPN adapters via Scapy + Npcap, runs background `AsyncSniffer` with bounded `Queue(10000)`, virtualized `PacketTableModel`, Start/Stop/Pause Display/Clear controls, and live stats.
- **Protocol Detection (`engine/protocol_detector.py`, `ui/protocols/protocol_analysis_view.py`):** Identifies Ethernet, IPv4, IPv6, ARP, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, HTTPS/TLS, SSH, FTP, and NTP, explicitly distinguishing **Verified**, **Inferred** (port metadata only), **Unknown**, and **Not Decoded**.
- **Packet Inspection (`engine/packet_parser.py`, `ui/packets/packet_explorer_view.py`):** Three-pane Wireshark-style Packet Explorer with expandable layer tree, header fields, TLS/SSH encryption notices, truncation detection, and Hex + ASCII / Hex / ASCII payload views.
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
