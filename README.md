# Network Traffic Analyzer and Protocol Detection System

A lightweight, Wireshark-style Windows desktop application built with **Python**, **PySide6**, **Scapy**, **Npcap**, **SQLite**, **Pandas**, and **PyQtGraph** for capturing real network traffic, decoding protocols, analyzing endpoints, and inspecting offline PCAP/PCAPNG files.

> **Current Stage:** Phase 1 — Project Foundation and Desktop UI (Completed locally; Phases 2–10 upcoming)

## Current Capabilities (Phase 1)

- Modular layered project architecture (`app/`, `ui/`, `database/`, `tests/`).
- PySide6 desktop shell with sidebar navigation across all 10 planned modules.
- Light and Dark themes with live toggle and SQLite-backed persistence.
- Empty-state Dashboard displaying genuine zeroed metrics and system environment readiness checks (Python, PySide6, Npcap detection, SQLite).
- Rotating application logging (`logs/network_traffic_analyzer.log`).
- Automated unit and headless GUI tests via `pytest`.

## Environment Requirements

- **OS:** Windows 11 (64-bit)
- **Python:** 3.11+ (verified on Python 3.14.6)
- **Npcap:** Required starting in Phase 2 for live packet capture (`C:\Windows\System32\Npcap` detected on this system)

## Running the Application

```powershell
.\.venv\Scripts\python.exe main.py
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
