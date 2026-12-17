# PROJECT_DOCUMENTATION.md
# Network Traffic Analyzer and Protocol Detection System

> **Authoritative Project Memory File**
> Per project rules, read this file completely before planning or implementing any modification, feature, bug fix, or refactoring. Update it after every completed task or phase, preserving historical decisions and logs accurately.

---

## 1. Project Overview

- **Project Name:** Network Traffic Analyzer and Protocol Detection System
- **Academic Context:** MCA Semester 4 Final-Year Academic Project
- **Application Type:** Windows 11 Native Desktop Application (no web server or browser UI)
- **Primary Purpose:** A lightweight, Wireshark-style desktop utility that captures real network traffic from local Windows interfaces (Wi-Fi / Ethernet via Npcap + Scapy), decodes packet headers and protocol stacks accurately, computes statistics from real data, inspects endpoints/flows, filters packets, reads/writes PCAP/PCAPNG files, and exports analysis reports.
- **Operating Modes:**
  1. **Live Network Analysis** — real-time packet capture from a selected local adapter.
  2. **Offline PCAP Analysis** — opening and inspecting saved `.pcap` / `.pcapng` files through the same decoding and analytics engine.
- **Target Users:** Students, networking learners, and system administrators inspecting local host traffic for educational and diagnostic purposes.
- **Current Development Stage:** **Phase 3 Completed Locally** (Packet Parsing and Protocol Detection). Phases 1–2 were also completed locally (GitHub push not yet confirmed). Phases 4–10 remain pending.

---

## 2. Requirements

### 2.1 Functional Requirements
1. **Live Traffic Monitoring (Module 1):** Detect adapters, select interface, start/stop/pause-display capture, bounded live packet table (timestamp, src/dst IP, src/dst port, protocol, length, TCP flags), packet/byte counts, throughput, and reliable direction where determinable.
2. **Protocol Detection (Module 2):** Identify Ethernet, IPv4, IPv6, ARP, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, HTTPS/TLS, SSH, FTP, NTP, etc., strictly distinguishing **Verified** (decoded), **Inferred** (port/metadata hint), **Unknown**, and **Not Decoded**. Never claim port 443 alone proves HTTPS.
3. **Packet Inspection (Module 3):** Packet summary, Ethernet/IP/TCP/UDP/DNS header breakdown, expandable protocol tree, payload summary, hexadecimal and ASCII view, explicit handling of encrypted TLS/HTTPS and truncated packets.
4. **Traffic Statistics & Analytics (Module 4):** Packet/byte totals, min/avg/max packet sizes, PPS, throughput, protocol distribution, top source/destination IPs and endpoints, TCP vs. UDP split, traffic over time, and packet size distribution — 100% computed from real captured/imported packets with genuine empty states.
5. **IP & Connection Analysis (Module 5):** Endpoint listing, observed ports, TCP/UDP flows, packet/byte counts, first/last seen timestamps, endpoint filtering, with inferred connection state explicitly labelled as observed/inferred.
6. **Packet Filtering & Search (Module 6):** Filter by IP, protocol, port, size, and text search; combine filters; show match count; document supported Wireshark-like expressions strictly matching what is implemented and tested; never mutate underlying captured packets.
7. **Reports & PCAP Analysis (Module 7):** Save/open PCAP & PCAPNG (where verified), CSV export, analysis summary, and PDF reporting with charts.
8. **Built-in User Manual & Settings:** Student-friendly documentation reflecting only actual implemented capabilities, plus Light/Dark themes and local configuration.

### 2.2 Non-Functional Requirements
- Responsive desktop GUI during capture (background worker threads, bounded queues, batched UI updates).
- Safe shutdown: stop capture workers, flush/close capture files, release resources cleanly.
- Fault tolerance: malformed/truncated packets or adapter disconnects must not crash the app.
- Memory safety: bounded in-memory buffers; original captures preserved in PCAP/PCAPNG files rather than unbounded RAM or SQLite-only storage.
- Privacy & Honesty: local-only processing (no external telemetry/uploads); no fabricated statistics, dummy live packets, or fake charts.

### 2.3 Explicitly Excluded Features
Do **not** implement unless requirements are explicitly changed:
- Alerts and event detection / alert engine
- Anomaly detection or intrusion detection (IDS)
- Repeated connection alerts or DNS threshold alerts
- Security notifications
- IP blocking, firewall management, or network access control
- Automatic threat detection or automatic device disconnection

### 2.4 Technical Constraints
- OS: Windows 11 (development machine: Lenovo LOQ, 32 GB RAM, 1 TB SSD, NVIDIA RTX 5060).
- Desktop-only: Python 3 + PySide6. **No** React, Node.js, FastAPI, Flask, or browser-based UI.
- Live capture relies on Npcap + Scapy and Windows capture privileges (Administrator permissions where required by Npcap configuration).

---

## 3. Technology Stack

| Component | Technology | Installed / Verified Version | Purpose & Rationale |
|---|---|---|---|
| Language | Python 3 | `3.14.6` (verified) | Primary development language |
| Desktop GUI | PySide6 (Qt) | `6.11.1` (verified) | Native cross-platform Qt6 desktop interface |
| Packet Capture & PCAP | Scapy | `2.8.0` (verified in `.venv`) | Packet sniffing, protocol dissection, PCAP/PCAPNG I/O |
| Windows Capture Driver | Npcap | Detected at `C:\Windows\System32\Npcap` | Low-level Windows packet capture driver |
| Database | SQLite (`sqlite3`) | Built-in Python stdlib | Local settings, session metadata, history |
| Data Analysis | Pandas | `3.0.5` (system site-packages) | Tabular traffic analytics & report aggregation (Phase 4/8) |
| Charts | PyQtGraph | `0.14.0` (system site-packages) | Fast Qt-native interactive charts (Phase 4) |
| PDF Reports | ReportLab | `5.0.0` (system site-packages) | Structured PDF summary generation (Phase 8) |
| Testing | Pytest | `9.1.1` (verified in `.venv`) | Automated unit and headless Qt UI tests |
| Packaging | PyInstaller | Pending install (Phase 10) | Standalone `NetworkTrafficAnalyzer.exe` build |
| Version Control | Git & GitHub | Git `2.55.0.windows.3` | Incremental milestone tracking |

*Note on Virtual Environment:* `.venv` was created using `python -m venv --system-site-packages .venv` so it has isolated project capability while inheriting the already-installed `PySide6`, `pandas`, `pyqtgraph`, `reportlab`, and `pytest` packages on this machine. `scapy 2.8.0` is now installed inside `.venv`; `pyinstaller` will be added in Phase 10.

---

## 4. Architecture

### 4.1 Layered Architecture
1. **Layer 1 — Presentation Layer (`app/`, `ui/`):** PySide6 main window, sidebar navigation, top header bar, Light/Dark QSS themes, Dashboard, Settings, and upcoming module views. Never runs blocking capture or heavy parsing directly on the Qt main thread.
2. **Layer 2 — Application & Processing Layer (`engine/`, `services/` — Phases 2–8):** Capture session orchestration, bounded queues, protocol classification, filtering, connection tracking, statistics computation, PCAP orchestration, and export/report services.
3. **Layer 3 — Capture & Network Layer (`engine/` — Phases 2–3):** Interface detection and packet capture/decoding via Scapy + Npcap.
4. **Layer 4 — Storage Layer (`database/`, `captures/`, `reports/`):** SQLite (`data/analyzer.db`) for settings and session/report metadata; original raw packets stored in PCAP/PCAPNG files under `captures/`.

### 4.2 Phase 3 Data Flow (Current)
```text
main.py
  ├── setup_logging(logs/)
  ├── DatabaseManager(data/analyzer.db) -> initializes app_settings table
  ├── SettingsManager(db, base_dir)     -> loads AppSettings & creates captures/, reports/
  └── MainWindow(settings_manager, db_path)
        ├── Layer 3: InterfaceManager + CaptureEngine (AsyncSniffer -> detect_protocol -> PacketRecord)
        ├── Layer 2: protocol_detector (Verified/Inferred/Unknown/Not Decoded) + packet_parser (layers + hex/ASCII)
        ├── QStackedWidget:
        │     ├── DashboardView (live-synced CaptureStats or genuine zero/empty state)
        │     ├── LiveCaptureView (adapter picker, Start/Stop/Pause/Clear, shared PacketTableModel)
        │     ├── PacketExplorerView (3-pane table, expandable layer tree, Hex+ASCII/Hex/ASCII tabs)
        │     ├── ProtocolAnalysisView (Verified protocol distribution vs. Inferred port hints)
        │     ├── SettingsView  (persisted settings -> live refresh & memory cap updates)
        │     └── ModulePlaceholderView (honest "Scheduled for Phase X" screens for Phases 4–9)
        └── closeEvent -> LiveCaptureView.shutdown() -> CaptureEngine.stop()
```

---

## 5. Project Structure

```text
Network Traffic Analyzer and Protocol Detection System/
├── main.py                              # Application entry point, logging, DB/settings bootstrap
├── requirements.txt                     # Declared project dependencies
├── README.md                            # Quick-start and current phase summary
├── PROJECT_DOCUMENTATION.md             # Persistent project memory (this file)
├── .gitignore                           # Ignores .venv, data/, logs/, captures/*.pcap*, reports/*
├── app/
│   ├── __init__.py                      # App name and phase version metadata
│   ├── logger.py                        # RotatingFileHandler + stderr logging setup
│   ├── main_window.py                   # MainWindow shell, sidebar, header, stacked views, shutdown
│   ├── navigation.py                    # 10 sidebar route definitions and roadmap metadata
│   ├── settings.py                      # AppSettings dataclass & SQLite-backed SettingsManager
│   └── theme.py                         # Dark & Light ThemePalette and QSS stylesheet builder
├── database/
│   ├── __init__.py
│   └── db.py                            # SQLite DatabaseManager, schema init, transaction context
├── engine/
│   ├── __init__.py
│   ├── capture_engine.py                # Thread-safe AsyncSniffer orchestration, Queue(10000), CaptureStats
│   ├── formatters.py                    # Shared byte-size and throughput formatting helpers
│   ├── interface_manager.py             # Scapy/Npcap readiness check, adapter classification & IP extraction
│   ├── packet_parser.py                 # Reusable L2-L7 layer dissection, SNI/DNS/HTTP/DHCP, hex/ASCII dumps
│   ├── packet_record.py                 # Immutable PacketRecord + link-layer-aware extraction & direction
│   └── protocol_detector.py             # Verified/Inferred/Unknown/Not Decoded detection + analyze_protocols
├── ui/
│   ├── __init__.py
│   ├── capture/
│   │   ├── __init__.py
│   │   ├── live_capture_view.py         # Live Capture controls, stats bar, pause buffer, QTableView
│   │   └── packet_table_model.py        # Virtualized bounded QAbstractTableModel for captured packets
│   ├── common/
│   │   ├── __init__.py
│   │   └── module_placeholder.py        # Honest Phase X placeholder widget for pending modules
│   ├── dashboard/
│   │   ├── __init__.py
│   │   └── dashboard_view.py            # Live-synced session overview + genuine empty state + readiness
│   ├── packets/
│   │   ├── __init__.py
│   │   └── packet_explorer_view.py      # 3-pane Packet Explorer (table, protocol tree, Hex/ASCII tabs)
│   ├── protocols/
│   │   ├── __init__.py
│   │   └── protocol_analysis_view.py    # Verified protocol distribution vs. Inferred port hints view
│   └── settings/
│       ├── __init__.py
│       └── settings_view.py             # Theme, buffer/refresh, and directory configuration UI
├── tests/
│   ├── test_phase1_foundation.py        # Automated unit + offscreen Qt tests for Phase 1
│   ├── test_phase2_capture.py           # Automated unit + offscreen Qt tests for Phase 2
│   └── test_phase3_protocols_and_inspection.py # Automated tests for Phase 3 decoding & UI
├── captures/                            # Created at runtime for PCAP/PCAPNG captures
├── reports/                             # Created at runtime for CSV/PDF exports
├── data/                                # Created at runtime for SQLite database (gitignored)
└── logs/                                # Created at runtime for rotating logs (gitignored)
```

---

## 6. Feature Implementation Status

| Feature | Target Phase | Status | Notes |
|---|---|---|---|
| Project Foundation & Desktop UI Shell | Phase 1 | Tested | MainWindow, 10-item sidebar, Light/Dark themes, logging, SQLite settings |
| Interface Detection | Phase 2 | Tested | `InterfaceManager` enumerates 12 Windows NPF adapters with IPv4/IPv6 & readiness checks |
| Live Capture | Phase 2 | Tested | `CaptureEngine`, bounded queue, `PacketTableModel`, `LiveCaptureView`, Pause/Resume, Dashboard sync |
| Protocol Detection | Phase 3 | Tested | `protocol_detector.py` + `ProtocolAnalysisView`: Verified, Inferred (port hints), Unknown, Not Decoded |
| Packet Inspection | Phase 3 | Tested | `packet_parser.py` + `PacketExplorerView`: expandable layer tree, TLS/SSH notice, Hex & ASCII tabs |
| Traffic Analytics | Phase 4 | Pending | PyQtGraph charts + Pandas metrics from real packets |
| IP & Connection Analysis | Phase 5 | Pending | Observed endpoints, ports, and inferred flows |
| Filtering & Search | Phase 6 | Pending | Documented filter expressions + non-destructive filtering |
| PCAP Import/Export | Phase 7 | Pending | Save/open PCAP & PCAPNG reusing shared parser |
| Reports & CSV/PDF Export | Phase 8 | Pending | CSV packet/stats export + ReportLab PDF summaries |
| Built-in User Manual | Phase 9 | Pending | 22-topic student-friendly manual + final UI polish |
| Windows Packaging (`NetworkTrafficAnalyzer.exe`) | Phase 10 | Pending | Full validation, Wireshark comparison, PyInstaller build |

---

## 7. Database Documentation

**Database Path:** `data/analyzer.db` (SQLite 3, `PRAGMA foreign_keys = ON`)

### Table: `app_settings` (Implemented in Phase 1)
Stores user-configurable application settings as JSON-encoded values keyed by setting name.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `key` | `TEXT` | `PRIMARY KEY` | Setting identifier (`theme`, `ui_refresh_interval_ms`, `max_in_memory_packets`, `captures_dir`, `reports_dir`) |
| `value` | `TEXT` | `NOT NULL` | JSON-serialized setting value |
| `updated_at` | `TEXT` | `NOT NULL DEFAULT (datetime('now'))` | UTC timestamp of last update |

*Future tables (capture sessions, analysis history, report metadata) will be added in Phases 2, 7, and 8 when needed.*

---

## 8. Development Roadmap

- **Phase 1: Project Foundation and Desktop UI** *(Completed Locally)* — Repo setup, venv, PySide6 shell, 10-route sidebar, Light/Dark themes, SQLite settings, empty-state dashboard, logging, initial tests, `PROJECT_DOCUMENTATION.md`.
- **Phase 2: Network Interface Detection and Live Capture** *(Completed Locally)* — Installed `scapy 2.8.0`, implemented `InterfaceManager`, `PacketRecord`, `CaptureEngine`, `PacketTableModel`, `LiveCaptureView`, live Dashboard & Header synchronization, permission/error handling, and safe shutdown.
- **Phase 3: Packet Parsing and Protocol Detection** *(Completed Locally)* — Reusable `protocol_detector.py` and `packet_parser.py`, Verified vs. Inferred vs. Unknown vs. Not Decoded classification, `PacketExplorerView` (layer tree + Hex/ASCII), and `ProtocolAnalysisView`.
- **Phase 4: Traffic Analytics and Statistics** — Real-data packet/byte/PPS/throughput counters, Pandas summaries, PyQtGraph charts (protocol share, traffic over time, top IPs, TCP vs. UDP, packet size histogram).
- **Phase 5: IP and Connection Analysis** — Endpoint table, observed TCP/UDP flows, timestamps, packet/byte totals, endpoint filtering, explicit "observed/inferred" state labels.
- **Phase 6: Packet Filtering and Search** — Non-destructive filter engine (IP, protocol, port, size, search, combined expressions, clear error reporting on unsupported syntax).
- **Phase 7: PCAP and Offline Analysis** — Save live captures to PCAP/PCAPNG, open existing PCAP/PCAPNG through shared parser/analytics pipeline, large-file safeguards.
- **Phase 8: Reports and Export** — CSV packet & statistics exports, structured analysis summary, PDF report generation with charts.
- **Phase 9: User Manual and Final UI Improvements** — 22-topic built-in manual matching actual features, UI/UX audit, tooltips, empty states, theme polish.
- **Phase 10: Testing, Optimization and Windows Packaging** — Automated + live + malformed/truncated + large PCAP testing, Wireshark comparison, PyInstaller `NetworkTrafficAnalyzer.exe` build & verification.

---

## 9. Development History

| Date | Phase | Task | Summary of Changes | Tests & Results |
|---|---|---|---|---|
| 2026-12-17 | Phase 1 | Initial Setup & Desktop Shell | Inspected environment (Python 3.14.6, Git 2.55.0, Npcap detected). Initialized Git (`main`), created `.venv` (`--system-site-packages`), `.gitignore`, `requirements.txt`, `README.md`, `main.py`, `app/` (`__init__.py`, `logger.py`, `theme.py`, `navigation.py`, `settings.py`, `main_window.py`), `database/` (`__init__.py`, `db.py`), `ui/` (`dashboard_view.py`, `settings_view.py`, `module_placeholder.py`), `tests/test_phase1_foundation.py`, and `PROJECT_DOCUMENTATION.md`. | `pytest -v`: 5 passed in 0.78s. Live `MainWindow` startup/close smoke test exited with code 0. |
| 2026-12-17 | Phase 2 | Interface Detection & Live Capture | Installed `scapy 2.8.0` into `.venv`. Added `engine/` (`interface_manager.py`, `packet_record.py`, `capture_engine.py`, `formatters.py`) and `ui/capture/` (`packet_table_model.py`, `live_capture_view.py`). Updated `app/theme.py`, `app/navigation.py`, `app/main_window.py`, `app/__init__.py`, `ui/dashboard/dashboard_view.py`, `README.md`, and `tests/test_phase2_capture.py`. Fixed `Scapy iface.ips` `defaultdict` extraction so IPv4+IPv6 addresses populate cleanly without bogus key entries. | `pytest -v`: 13 passed in 10.63s. Live `Wi-Fi` capture test captured 43 packets (11,651 B: 22 Incoming, 21 Outgoing). GUI `live_capture` navigation/shutdown smoke test exited with code 0. |
| 2026-12-17 | Phase 3 | Packet Parsing & Protocol Detection | Added `engine/protocol_detector.py`, `engine/packet_parser.py`, `ui/packets/packet_explorer_view.py`, `ui/protocols/protocol_analysis_view.py`, and `tests/test_phase3_protocols_and_inspection.py`. Updated `engine/packet_record.py` (added confidence, hint, stack, link_layer), `ui/capture/live_capture_view.py` (double-click to inspect), `app/main_window.py`, `app/navigation.py`, `app/theme.py`, `app/__init__.py`, and `README.md`. Fixed Scapy 2.8 DNS `PacketListField` deprecation and Qt6 alignment deprecation so tests run with zero warnings. | `pytest -v`: 19 passed (0 warnings). Live `Wi-Fi` GUI end-to-end test captured 3 packets, inspected 5 tree layers + hex dump in `PacketExplorerView`, and rendered `ProtocolAnalysisView`. |

---

## 10. Testing Documentation

### Phase 1 Automated Tests (`tests/test_phase1_foundation.py`)
Command executed: `.\.venv\Scripts\python.exe -m pytest -v`
- `test_navigation_items_complete` — **PASSED** (verifies all 10 required sections and unique keys)
- `test_settings_persistence_and_reset` — **PASSED** (verifies SQLite persistence, reload, directory creation, and reset to defaults)
- `test_themes_generate_valid_qss` — **PASSED** (verifies Dark and Light QSS stylesheet generation)
- `test_logging_setup` — **PASSED** (verifies rotating log file creation)
- `test_main_window_navigation_and_theme_toggle` — **PASSED** (offscreen `MainWindow` instantiation, switching through all 10 views, and theme toggle persistence)

### Phase 1 Startup Smoke Verification
- Verified `MainWindow` instantiates, renders on Windows desktop, and exits cleanly (`exit code 0`) via `QTimer.singleShot` close/quit test.

### Phase 2 Automated Tests (`tests/test_phase2_capture.py`)
Command executed: `.\.venv\Scripts\python.exe -m pytest -v` (13 total tests passed in 10.63s, including all 5 Phase 1 tests):
- `test_adapter_classification_and_primary_ip` — **PASSED**
- `test_extract_basic_packet_record_accuracy_and_direction` — **PASSED** (verifies TCP on port 443 stays labeled `TCP`, plus UDP, ICMP, ARP, and Incoming/Outgoing/Unknown direction)
- `test_capture_engine_lifecycle_and_bounded_queue` — **PASSED** (verifies bounded queue capacity=2 dropping overflow cleanly)
- `test_capture_engine_permission_error_message` — **PASSED**
- `test_packet_table_model_bounded_eviction` — **PASSED**
- `test_live_capture_view_pause_resume_and_clear` — **PASSED** (verifies Pause Display buffers packets without losing stats and Resume flushes into table)
- `test_formatters` — **PASSED**
- `test_extract_ip_list_handles_scapy_mapping` — **PASSED**

### Phase 2 Live Capture Verification (Real Windows 11 `Wi-Fi` Adapter)
- `InterfaceManager.list_interfaces()` detected 12 Windows NPF interfaces (`Wi-Fi`, `Ethernet`, `Tailscale`, `Loopback Pseudo-Interface 1`, etc.) with both IPv4 and IPv6 addresses.
- `CaptureEngine` captured 43 real packets (`11,651 B`) over 2.0s on `Wi-Fi` (`MediaTek Wi-Fi 6 MT7920 Wireless LAN Card`), accurately classifying `22 Incoming` (`6,219 B`) and `21 Outgoing` (`5,432 B`) IPv6 TCP packets with `0` queue drops and clean thread shutdown.
- GUI startup + `navigate_to('live_capture')` + `close()` smoke test exited with code 0.

### Phase 3 Automated Tests (`tests/test_phase3_protocols_and_inspection.py`)
Command executed: `.\.venv\Scripts\python.exe -m pytest -v` (19 total tests passed, 0 warnings):
- `test_port_443_alone_not_verified_as_https` — **PASSED** (verifies TCP SYN and opaque payload on port 443 remain `TCP`, with `HTTPS/TLS` only as an `Inferred` port hint)
- `test_verified_tls_handshake_and_sni_inspection` — **PASSED** (verifies TLS ClientHello header detection, SNI extraction, and encryption notice)
- `test_verified_dns_http_ssh_ftp_dhcp_ntp_icmpv6_arp` — **PASSED**
- `test_truncated_and_unknown_packets_handled_safely` — **PASSED** (verifies truncated IPv4, unknown EtherType, and raw bytes do not crash)
- `test_hex_dump_formatting` — **PASSED**
- `test_analyze_protocols_and_views` — **PASSED** (verifies `analyze_protocols()`, `PacketExplorerView`, and `ProtocolAnalysisView` widgets)

### Phase 3 Live Capture & Inspection Verification
- Live `Wi-Fi` GUI test captured real packets, opened `PacketExplorerView` (`5` protocol tree layers + formatted hex dump), and updated `ProtocolAnalysisView` summary cards (`total = verified + inferred + unknown/not_decoded`) cleanly with exit code 0.

---

## 11. Issues and Troubleshooting

1. **Global vs. Virtual Environment Packages:** `PySide6`, `pandas`, `pyqtgraph`, `reportlab`, and `pytest` were pre-installed in the global Python 3.14.6 environment, while `scapy` and `pyinstaller` are not yet installed. Creating `.venv` with `--system-site-packages` allows immediate Phase 1 execution without duplicating large packages; `scapy` will be installed before Phase 2 live capture work.
2. **Harmless `pyreadline3` teardown message on pytest exit:** Observed `OSError: [WinError -1073741816]` inside `pyreadline3` `__del__` after `pytest` completed with exit code 0 (external package teardown artifact when stdout handle closes in non-interactive shell; does not affect application or test results).
3. **`main.py` base directory resolution bug caught during Phase 1:** Initial draft used `Path(__file__).resolve().parent.parent` instead of `.parent`; corrected to `Path(__file__).resolve().parent` before testing.
4. **Scapy `iface.ips` `defaultdict` structure caught during Phase 2 live test:** In Scapy 2.8.0 on Windows, `iface.ips` is a `defaultdict(list, {4: [...], 6: [...]})` rather than a flat list. Iterating over it directly produced bogus `4`/`6` strings and dropped IPv6 addresses (causing IPv6 traffic direction to show `Unknown`). Fixed via `_extract_ip_list()` in `engine/interface_manager.py` and verified with unit + live `Wi-Fi` capture tests.
5. **Loopback capture permissions on Npcap:** On this Windows 11 host, capturing `\Device\NPF_Loopback` inside restricted/non-admin contexts can fail with Npcap's *"Admin-only Mode"* error, whereas `Wi-Fi` (`\Device\NPF_{...}`) captured cleanly in standard user context. `CaptureEngine` catches this safely and surfaces actionable permission guidance.
6. **Scapy 2.8.0 DNS `PacketListField` & PySide6 Alignment Deprecations Resolved:** Accessed `dns.qd` / `dns.an` as `list` items rather than `.payload` attributes and passed `Qt.AlignmentFlag` directly to `QTableWidgetItem.setTextAlignment()`, eliminating all 39 deprecation warnings observed during initial Phase 3 testing.

---

## 12. Technical Decisions

1. **SQLite-backed Settings in Phase 1:** Rather than creating a separate JSON config file that would later be replaced or duplicated, `DatabaseManager` + `SettingsManager` store settings in `data/analyzer.db` (`app_settings` table) from Phase 1. This aligns directly with Layer 4 architecture and sets up transactional storage early.
2. **Explicit Phase-Labelled Placeholders (`ModulePlaceholderView`):** Unimplemented modules (Phases 2–9) are wired into the sidebar so navigation works end-to-end without dead buttons, while clearly stating *"Scheduled for Phase X — Not Yet Implemented"* and showing zero fabricated metrics.
3. **Header + Settings Synchronization:** Toggling Light/Dark theme from either the top header button or `SettingsView` updates SQLite immediately and synchronizes both controls.
4. **Virtualized `QAbstractTableModel` + Bounded `Queue(10000)`:** Used `PacketTableModel` (`QAbstractTableModel`) instead of `QTableWidget` and bounded both the background capture queue (`10,000` items) and retained UI rows (`settings.max_in_memory_packets`, default `50,000`) plus paused-display buffer (`deque(maxlen=...)`) so high-traffic captures do not freeze the GUI or exhaust memory.
5. **Conservative Phase 2 Protocol & Direction Accuracy:** In Phase 2, packets are labeled strictly by decoded network/transport layers (`TCP`, `UDP`, `ICMP`, `ICMPv6`, `ARP`, `IPv4`, `IPv6`, `Ethernet`) without guessing application protocols from ports, and `Incoming`/`Outgoing` direction is assigned only when source or destination IP matches the selected adapter's actual IPv4/IPv6 addresses.
6. **Verified vs. Inferred Protocol Separation (Phase 3):** Port-based guesses never promote a packet's `display_protocol` to `HTTPS/TLS`, `HTTP`, `SSH`, etc. Only verified payload/header decoding (`DNS`, `DHCP`, `NTP`, `TLS` record header, `HTTP` start line, `SSH-` banner, `FTP` control commands) marks an application protocol as `Verified`. Port-matched segments without verified payload carry `CONFIDENCE_INFERRED` and populate a separate *Inferred Application Hints* table, keeping `verified + inferred + unknown + not_decoded == total_packets`.
7. **Link-Layer Aware Re-dissection:** `PacketRecord.link_layer` preserves whether raw bytes start at `Ether`, `Loopback`, `IP`, or `IPv6`, allowing `packet_parser.py` to dissect Ethernet, Windows Loopback, and L3 VPN/Tunnel packets accurately.

---

## 13. Current Project State

- **What works:** Everything from Phases 1–2 plus accurate multi-layer protocol detection (`Verified`, `Inferred`, `Unknown`, `Not Decoded`), reusable packet parser (Ethernet, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, HTTPS/TLS with ClientHello SNI, SSH, FTP, NTP), `PacketExplorerView` (table, expandable layer tree, TLS/SSH encryption notices, truncation warnings, Hex+ASCII/Hex/ASCII tabs), `ProtocolAnalysisView`, double-click packet inspection from `LiveCaptureView`, and 19 passing automated tests with zero warnings.
- **What is incomplete:** Modules 4–7 (`Traffic Analytics`, `IP & Connections`, `Packet Filtering`, `PCAP Analysis`, `Reports`), built-in `User Manual`, and PyInstaller `.exe` packaging.
- **What is broken:** Nothing known in Phases 1–3 scope.
- **Next step:** Phase 4 — Implement `engine/traffic_analyzer.py` and `ui/analytics/traffic_analytics_view.py` with real-data Pandas metrics and PyQtGraph charts (Protocol distribution, Traffic over time, Top source/destination IPs, TCP vs. UDP, Packet size histogram).

---

## 14. Future Improvements

- Configurable PCAP ring-buffer / max capture file rotation for very long capture sessions (to evaluate during Phase 2/7).
- Optional keyboard shortcuts (`Ctrl+E` start/stop capture, `Ctrl+F` focus filter bar) in later UI polish (Phase 9).

---

## 15. Deployment and Packaging

- Target executable: `NetworkTrafficAnalyzer.exe` via PyInstaller (Phase 10).
- Current Phase 1 run command: `.\.venv\Scripts\python.exe main.py`
- Npcap prerequisite: `C:\Windows\System32\Npcap` was detected on the development machine. Live packet capture permissions (Administrator privileges if Npcap was installed in Admin-only mode) will be tested and documented in Phase 2 and Phase 10.

---

## 16. GitHub Progress

- **Repository Status:** Local Git repository initialized on branch `main` (`git init -b main`). Remote origin not yet configured/verified.
- **Milestone Status:**
  - **Phase 1 (Project Foundation and Desktop UI):** **Completed locally** (Git commit & GitHub push not yet confirmed).
  - **Phase 2 (Network Interface Detection and Live Capture):** **Completed locally** (Git commit & GitHub push not yet confirmed).
  - **Phase 3 (Packet Parsing and Protocol Detection):** **Completed locally** (Git commit & GitHub push pending user execution and confirmation).
- **Recommended Phase 3 Commit Message:** `Complete Phase 3: Protocol detection, packet parser, Packet Explorer, and Protocol Analysis UI`
- **Confirmation Policy:** Do not mark Phase 1 as pushed to GitHub until the user confirms the push or it is verified via Git output.
