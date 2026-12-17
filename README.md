# Network Traffic Analyzer and Protocol Detection System

A lightweight, Wireshark-style Windows desktop application built with **Python**, **PySide6**, **Scapy**, **Npcap**, **SQLite**, **Pandas**, and **PyQtGraph** for capturing real network traffic, decoding protocols, analyzing endpoints, and inspecting offline PCAP/PCAPNG files.

> **Current Stage:** Phase 2 — Network Interface Detection and Live Capture (Completed locally; Phases 3–10 upcoming)

## Current Capabilities (Phases 1–2)

- Modular layered project architecture (`app/`, `ui/`, `engine/`, `database/`, `tests/`).
- PySide6 desktop shell with sidebar navigation across all 10 planned modules and Light/Dark themes.
- **Network Interface Detection (`engine/interface_manager.py`):** Enumerates Wi-Fi, Ethernet, Loopback, and Tunnel/VPN adapters via Scapy + Npcap with IP/MAC metadata and readiness checks.
- **Live Packet Capture (`engine/capture_engine.py`, `ui/capture/live_capture_view.py`):** Background `AsyncSniffer` worker, bounded `Queue` (`maxsize=10000`), virtualized `QAbstractTableModel` table, Start/Stop/Pause Display/Clear controls, live PPS/throughput/direction stats, and safe shutdown.
- Live-synchronized Dashboard showing real captured counts (and genuine zeroed empty state when idle).
- Rotating application logging (`logs/network_traffic_analyzer.log`) and SQLite settings persistence (`data/analyzer.db`).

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
