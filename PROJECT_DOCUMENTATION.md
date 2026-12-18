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
- **Current Development Stage:** **Phase 5 Completed Locally** (IP and Connection Analysis). Phases 1–4 were completed earlier; Phases 6–10 remain pending.

---

## 2. Requirements

### 2.1 Functional Requirements
1. **Live Traffic Monitoring (Module 1):** Detect adapters, select interface, start/stop/pause-display capture, bounded live packet table (timestamp, src/dst IP, src/dst port, protocol, length, TCP flags), packet/byte counts, throughput, and reliable direction where determinable.
2. **Protocol Detection (Module 2):** Identify Ethernet, IPv4, IPv6, ARP, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, HTTPS/TLS, SSH, FTP, NTP, etc., strictly distinguishing **Verified** (decoded), **Inferred** (port/metadata hint), **Unknown**, and **Not Decoded**. Never claim port 443 alone proves HTTPS.
3. **Packet Inspection (Module 3):** Packet summary, Ethernet/IP/TCP/UDP/DNS header breakdown, expandable protocol tree, payload summary, hexadecimal and ASCII view, explicit handling of encrypted TLS/HTTPS and truncated packets.
4. **Traffic Statistics & Analytics (Module 4):** Packet/byte totals, min/avg/max packet sizes, PPS, throughput, protocol distribution, top source/destination IPs and endpoints, TCP vs. UDP split, traffic over time, and packet size distribution — 100% computed from real captured/imported packets with genuine empty states.
5. **IP & Connection Analysis (Module 5):** Endpoint listing, observed ports, TCP/UDP flows, packet/byte counts, first/last seen timestamps, endpoint filtering, with inferred connection state explicitly labelled as observed/inferred — implemented in Phase 5.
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

### 4.2 Phase 5 Data Flow (Current)
```text
main.py
  ├── setup_logging(logs/)
  ├── DatabaseManager(data/analyzer.db) -> initializes app_settings table
  ├── SettingsManager(db, base_dir)     -> loads AppSettings & creates captures/, reports/
  └── MainWindow(settings_manager, db_path)
        ├── Layer 3: InterfaceManager + CaptureEngine (AsyncSniffer -> detect_protocol -> PacketRecord)
        ├── Layer 2: protocol_detector (Verified/Inferred/Unknown/Not Decoded)
        │            + packet_parser (layers + hex/ASCII)
        │            + traffic_analyzer (Pandas real-data metrics, distributions, time buckets)
        │            + ip_connection_analyzer (valid IP endpoints, ports, observed TCP/UDP flows)
        ├── QStackedWidget:
        │     ├── DashboardView (live-synced CaptureStats or genuine zero/empty state)
        │     ├── LiveCaptureView (adapter picker, Start/Stop/Pause/Clear, shared PacketTableModel)
        │     ├── PacketExplorerView (3-pane table, expandable layer tree, Hex+ASCII/Hex/ASCII tabs)
        │     ├── ProtocolAnalysisView (Verified protocol distribution vs. Inferred port hints)
        │     ├── TrafficAnalyticsView (metric cards, protocol doughnut, dual-axis time chart,
        │     │                        top source/dest IP bars, TCP vs UDP, size histogram, conversations)
        │     ├── IpConnectionsView (endpoint/port/byte tables, observed TCP/UDP flows,
        │     │                      Observed/Inferred state labels, endpoint/role/transport filters)
        │     ├── SettingsView  (persisted settings -> live refresh & memory cap updates)
        │     └── ModulePlaceholderView (honest "Scheduled for Phase X" screens for Phases 6–9)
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
│   ├── ip_connection_analyzer.py        # Phase 5: valid IP endpoints, ports, observed TCP/UDP flows & state labels
│   ├── packet_parser.py                 # Reusable L2-L7 layer dissection, SNI/DNS/HTTP/DHCP, hex/ASCII dumps
│   ├── packet_record.py                 # Immutable PacketRecord + link-layer-aware extraction & direction
│   ├── protocol_detector.py             # Verified/Inferred/Unknown/Not Decoded detection + analyze_protocols
│   └── traffic_analyzer.py              # Pandas real-data metrics, protocol/transport/size/time distributions
├── ui/
│   ├── __init__.py
│   ├── analytics/
│   │   ├── __init__.py
│   │   └── traffic_analytics_view.py    # Phase 4: metric cards, PyQtGraph charts, doughnut, conversations table
│   ├── capture/
│   │   ├── __init__.py
│   │   ├── live_capture_view.py         # Live Capture controls, stats bar, pause buffer, QTableView
│   │   └── packet_table_model.py        # Virtualized bounded QAbstractTableModel for captured packets
│   ├── common/
│   │   ├── __init__.py
│   │   └── module_placeholder.py        # Honest Phase X placeholder widget for pending modules
│   ├── connections/
│   │   ├── __init__.py
│   │   └── ip_connections_view.py       # Phase 5: endpoint & observed flow tables, filtering, state labels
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
│   ├── test_phase3_protocols_and_inspection.py # Automated tests for Phase 3 decoding & UI
│   ├── test_phase4_analytics.py         # Automated tests for Phase 4 analytics engine & UI charts
│   └── test_phase5_connections.py       # Automated tests for Phase 5 endpoints, flows & filtering UI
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
| Traffic Analytics | Phase 4 | Tested | `traffic_analyzer.py` (Pandas metrics) + `TrafficAnalyticsView`: real-data cards, doughnut, dual-axis time chart, top IP bars, TCP vs UDP, size histogram, top conversations, Light/Dark chart theming |
| IP & Connection Analysis | Phase 5 | Tested | `ip_connection_analyzer.py` + `IpConnectionsView`: valid IPv4/IPv6 endpoints, source/destination port/byte counts, observed TCP/UDP flows, explicit Observed/Inferred state labels, endpoint/role/transport filtering |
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
- **Phase 4: Traffic Analytics and Statistics** *(Completed & pushed, `78449d8`)* — Pandas-computed `analyze_traffic()` metrics (packets, bytes, min/avg/max size, PPS, throughput, protocol distribution, top source/destination IPs, top endpoints, top conversations, TCP vs. UDP split, fixed packet-size histogram, epoch-aligned time buckets, incoming/outgoing split) and `TrafficAnalyticsView` with PyQtGraph charts (protocol doughnut, dual-axis traffic over time, source/destination bars, TCP vs. UDP, size histogram) plus top conversations table and genuine empty states.
- **Phase 5: IP and Connection Analysis** *(Completed Locally)* — `analyze_ip_connections()` + `IpConnectionsView`: valid IPv4/IPv6 endpoint lists, ranked frequently communicating endpoints, source/destination ports and packet/byte counts, bidirectional observed TCP flows and UDP datagram exchanges, observed first/last timestamps and spans, explicit `Observed:`/`Inferred:` TCP state labels from captured flags only (never OS state), endpoint IP/role/transport filtering, empty/no-match states, and throttled live refresh.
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
| 2026-12-18 | Prep | Working-Tree Refactor | Committed pending changes (`1854bdd`): moved TLS SNI extraction from `packet_parser.py` into `protocol_detector.py` as public `extract_tls_sni()`; added reusable `extract_http_host()` helper (reserved for later host/endpoint analysis). | `pytest -v`: 19 passed. |
| 2026-12-18 | Phase 4 | Traffic Analytics & Statistics | Added `engine/traffic_analyzer.py` (Pandas real-data metrics: totals, min/avg/max sizes, duration, PPS, throughput, protocol distribution, top source/destination IPs, top endpoints, top conversations, TCP/UDP/Other split, 7-bucket size histogram, epoch-aligned time buckets, incoming/outgoing/local/unknown direction split, genuine empty report). Added `ui/analytics/traffic_analytics_view.py` (8 metric cards, custom `QPainter` protocol doughnut, PyQtGraph dual-axis traffic-over-time line chart, top source/destination horizontal bar charts, TCP vs. UDP vertical bars, size histogram, top conversations table, explicit empty state, Light/Dark chart theming, throttled live auto-refresh). Wired into `app/main_window.py` (navigation, live stats updates, Idle flush, theme propagation), `app/navigation.py`, version `0.4.0-phase4`, dashboard copy, and new `tests/test_phase4_analytics.py`. Updated `README.md` and `PROJECT_DOCUMENTATION.md`. | `pytest -v`: 28 passed in 8.19s (0 warnings). Live `Wi-Fi` capture smoke: 7 real packets, 634 B, 4.40 pkt/s, TCP/UDP `86% / 14%`, HTTPS/TLS/TCP/UDP doughnut slices, 3 conversation rows rendered; `LIVE ANALYTICS OK`. |
| 2026-12-18 | Phase 5 | IP & Connection Analysis | Added `engine/ip_connection_analyzer.py` (`EndpointStat`, `ObservedFlow`, `IpConnectionReport`, `analyze_ip_connections()`; valid IPv4/IPv6 endpoints, source/destination port & byte counts, ranked frequent endpoints, canonical bidirectional TCP flow + UDP datagram grouping, directional packet/byte totals, first/last timestamps, observed spans, TCP flags observed, explicit `Observed:`/`Inferred:` state labels, genuine empty report). Added `ui/connections/ip_connections_view.py` (6 metric cards, endpoint/role/transport filters, ranked endpoints table, observed flows table, double-click endpoint filtering, empty/no-match states, throttled refresh). Wired into `app/main_window.py`, `app/navigation.py`, version `0.5.0-phase5`, dashboard copy; added `tests/test_phase5_connections.py`. Updated `README.md` and `PROJECT_DOCUMENTATION.md`. | `pytest -v`: 37 passed in 11.83s (0 warnings). Live `Wi-Fi` smoke: 14 real packets (1,800 B), 7 endpoints, 5 observed flows (4 TCP / 1 UDP), UI tables 7/5; `LIVE CONNECTIONS OK`. 10k synthetic packets analyzed in 0.137 s. |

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

### Phase 4 Automated Tests (`tests/test_phase4_analytics.py`)
Command executed: `.\.venv\Scripts\python.exe -m pytest -v` (28 total tests passed in 8.19s, 0 warnings):
- `test_empty_traffic_analysis_is_genuine_zero_state` — **PASSED** (empty input returns zero totals and empty tuples; no fabricated stats)
- `test_totals_sizes_duration_and_rates` — **PASSED** (4 packets: 1,360 B, min 60, max 1,000, avg 340 B, 4 s span, 1.0 pkt/s, 340 B/s)
- `test_single_packet_or_equal_timestamps_have_zero_rate` — **PASSED** (rates never invented without timestamp span)
- `test_protocol_transport_size_direction_and_conversations` — **PASSED** (protocol/byte/percent sums, TCP/UDP/Other split, all 7 size buckets, top sources/destinations/endpoints/conversations, direction breakdown)
- `test_time_series_buckets_preserve_all_packets` — **PASSED** (1 s and 2 s bucket selection; per-bucket counts and totals preserved across 100 s span)
- `test_invalid_or_placeholder_ip_endpoints_are_excluded_from_rankings` — **PASSED** (MAC addresses and `—` excluded from IP rankings while still counted in totals)
- `test_analyze_traffic_from_real_scapy_extracted_records` — **PASSED** (DNS/UDP, TCP SYN, ICMP, ARP extracted through real Scapy detection pipeline)
- `test_traffic_analytics_view_empty_state_and_populated_charts` — **PASSED** (empty banner/charts hidden, populated cards, doughnut slices sum, PyQtGraph data items, conversations rows, Light/Dark theme switch, clear returns to empty state)
- `test_main_window_wires_traffic_analytics_and_auto_refresh` — **PASSED** (navigation, header title, shared model refresh, live stats throttled refresh, theme toggle propagation)

### Phase 4 Live Capture Verification (Real Windows 11 `Wi-Fi` Adapter)
- Enumerated 12 Windows NPF adapters; selected `Wi-Fi` (`192.168.0.113` / IPv6).
- Captured 7 real packets (`634 B`) over ~1.6 s; analytics cards showed `4.40` pkt/s and `398 B/s`, min/max `74 / 102 B`, TCP/UDP `86% / 14%`, direction `5 / 2`.
- Protocol doughnut rendered real slices (`HTTPS/TLS: 4`, `TCP: 2`, `UDP: 1`); top-conversations table showed 3 rows; charts became visible and empty banner hid (`LIVE ANALYTICS OK`).

### Phase 5 Automated Tests (`tests/test_phase5_connections.py`)
Command executed: `.\.venv\Scripts\python.exe -m pytest -v` (37 total tests passed in 11.83s, 0 warnings; Phase 5 file alone: 9 passed in 3.86s):
- `test_empty_connection_analysis_is_genuine_zero_state` — **PASSED** (empty input returns genuine zero totals and empty endpoints/flows/rankings; no fabricated durations or IPs)
- `test_endpoints_source_destination_ports_bytes_and_rankings` — **PASSED** (valid IPv4 endpoints, source/destination IP lists, sent/received packet/byte counts, sorted observed source/destination ports, transports, first/last seen spans, ranking, invalid MAC exclusion, ARP endpoint-only handling)
- `test_tcp_udp_flows_bidirectional_totals_flags_and_state_labels` — **PASSED** (bidirectional TCP flow grouping, A→B/B→A packet & byte totals, TCP flags observed, `Inferred: handshake observed (SYN + SYN/ACK)` label, UDP connectionless label, mid-stream `Observed:` label)
- `test_flow_state_variants_single_packet_span_and_missing_ports` — **PASSED** (SYN-only, FIN closing, RST reset, missing-flags fallback, zero span for single packet, missing destination port counted only at endpoint level)
- `test_ipv6_endpoints_and_flows_use_bracketed_labels` — **PASSED** (IPv6 endpoints validated with version 6 and bracketed `[ipv6]:port` flow labels)
- `test_real_scapy_extraction_pipeline_groups_dns_and_tcp_flows` — **PASSED** (real Scapy DNS query/reply + TCP handshake/data + ICMP extraction produces 3 endpoints, 2 flows, correct byte/time totals)
- `test_phase5_navigation_and_version_metadata` — **PASSED** (IP & Connections implemented at Phase 5; version `0.5.0-phase5`)
- `test_ip_connections_view_empty_populated_and_filtering` — **PASSED** (zero state, hidden tables, populated metric cards/tables, source role, IP substring, TCP transport no-match state, destination role, Clear Filters, double-click endpoint filter, model clear returns to genuine empty state)
- `test_main_window_wires_ip_connections_and_auto_refresh` — **PASSED** (navigation/header, shared model refresh, throttled live stats tick, Idle immediate flush with bidirectional UDP reply merging, theme toggle safety)

### Phase 5 Live Capture Verification (Real Windows 11 `Wi-Fi` Adapter)
- Enumerated 12 Windows NPF adapters; selected `Wi-Fi` (`192.168.0.113`, IPv6 `2405:f600:...`).
- Captured 14 real packets (`1,800 B`) over ~5 s on `Wi-Fi`; endpoint analysis reported 7 valid endpoints (6 unique source IPs, 6 unique destination IPs), 5 observed flows (4 TCP, 1 UDP), 11 TCP packets, 2 UDP packets, 1 packet not in tracked flows (ICMPv6/non-flow), and an observed packet span of `4.52 s`.
- Live IPv6 flows rendered with bracketed endpoints (e.g. `[2405:f600:14:f060:795a:3d2f:1af2:4aa4]:1213 -> [2600:1901:1:d18::]:443`); flows without a captured SYN were labelled `Observed: mid-stream packets (no SYN captured)`; UDP was labelled `Observed: UDP datagrams (connectionless)`; all live flows had `state_is_inferred = False` (no handshake observed in this sample).
- `IpConnectionsView` cards showed `endpoints=7 flows=5 tcp=11 udp=2 unflowed=1 span=4.52 s` with matching tables (7 endpoint rows, 5 flow rows); `LIVE CONNECTIONS OK`.
- Performance: 10,000 synthetic packets produced 228 endpoints / 3,200 flows in `0.137 s`, confirming responsive analysis for large retained captures.

---

## 11. Issues and Troubleshooting

1. **Global vs. Virtual Environment Packages:** `PySide6`, `pandas`, `pyqtgraph`, `reportlab`, and `pytest` were pre-installed in the global Python 3.14.6 environment, while `scapy` and `pyinstaller` are not yet installed. Creating `.venv` with `--system-site-packages` allows immediate Phase 1 execution without duplicating large packages; `scapy` will be installed before Phase 2 live capture work.
2. **Harmless `pyreadline3` teardown message on pytest exit:** Observed `OSError: [WinError -1073741816]` inside `pyreadline3` `__del__` after `pytest` completed with exit code 0 (external package teardown artifact when stdout handle closes in non-interactive shell; does not affect application or test results).
3. **`main.py` base directory resolution bug caught during Phase 1:** Initial draft used `Path(__file__).resolve().parent.parent` instead of `.parent`; corrected to `Path(__file__).resolve().parent` before testing.
4. **Scapy `iface.ips` `defaultdict` structure caught during Phase 2 live test:** In Scapy 2.8.0 on Windows, `iface.ips` is a `defaultdict(list, {4: [...], 6: [...]})` rather than a flat list. Iterating over it directly produced bogus `4`/`6` strings and dropped IPv6 addresses (causing IPv6 traffic direction to show `Unknown`). Fixed via `_extract_ip_list()` in `engine/interface_manager.py` and verified with unit + live `Wi-Fi` capture tests.
5. **Loopback capture permissions on Npcap:** On this Windows 11 host, capturing `\Device\NPF_Loopback` inside restricted/non-admin contexts can fail with Npcap's *"Admin-only Mode"* error, whereas `Wi-Fi` (`\Device\NPF_{...}`) captured cleanly in standard user context. `CaptureEngine` catches this safely and surfaces actionable permission guidance.
6. **Scapy 2.8.0 DNS `PacketListField` & PySide6 Alignment Deprecations Resolved:** Accessed `dns.qd` / `dns.an` as `list` items rather than `.payload` attributes and passed `Qt.AlignmentFlag` directly to `QTableWidgetItem.setTextAlignment()`, eliminating all 39 deprecation warnings observed during initial Phase 3 testing.
7. **PyQtGraph Transparent Background vs. Dark Theme (Phase 4):** Leaving `PlotWidget` background transparent made plot viewports render on a light backing with muted axis labels hard to read and initially hid categorical Y-axis label widths. Fixed by explicitly setting `plot.setBackground(palette.surface_bg)` plus axis pen/text pens in `TrafficAnalyticsView._apply_plot_theme()`, and re-styling on every theme toggle.
8. **PySide6 6.11 `setTextAlignment(int)` Deprecation (Phase 4):** Passing `int(...)` to `QTableWidgetItem.setTextAlignment()` raised 112 deprecation warnings during analytics UI tests; fixed by passing the `Qt.AlignmentFlag` combination directly, restoring a zero-warning test run.
9. **Phase 5 Verification Note:** No new runtime errors or Qt/Scapy deprecation warnings appeared in Phase 5 (full suite: 37 passed, 0 warnings; live `Wi-Fi` analysis and 10k-packet benchmark clean). Port tuples in endpoint/flow statistics are stored sorted numerically, while flow orientation (`a_to_b_*`/`b_to_a_*`) follows the first observed packet so directional totals never get attributed to the wrong side.

---

## 12. Technical Decisions

1. **SQLite-backed Settings in Phase 1:** Rather than creating a separate JSON config file that would later be replaced or duplicated, `DatabaseManager` + `SettingsManager` store settings in `data/analyzer.db` (`app_settings` table) from Phase 1. This aligns directly with Layer 4 architecture and sets up transactional storage early.
2. **Explicit Phase-Labelled Placeholders (`ModulePlaceholderView`):** Unimplemented modules (Phases 2–9) are wired into the sidebar so navigation works end-to-end without dead buttons, while clearly stating *"Scheduled for Phase X — Not Yet Implemented"* and showing zero fabricated metrics.
3. **Header + Settings Synchronization:** Toggling Light/Dark theme from either the top header button or `SettingsView` updates SQLite immediately and synchronizes both controls.
4. **Virtualized `QAbstractTableModel` + Bounded `Queue(10000)`:** Used `PacketTableModel` (`QAbstractTableModel`) instead of `QTableWidget` and bounded both the background capture queue (`10,000` items) and retained UI rows (`settings.max_in_memory_packets`, default `50,000`) plus paused-display buffer (`deque(maxlen=...)`) so high-traffic captures do not freeze the GUI or exhaust memory.
5. **Conservative Phase 2 Protocol & Direction Accuracy:** In Phase 2, packets are labeled strictly by decoded network/transport layers (`TCP`, `UDP`, `ICMP`, `ICMPv6`, `ARP`, `IPv4`, `IPv6`, `Ethernet`) without guessing application protocols from ports, and `Incoming`/`Outgoing` direction is assigned only when source or destination IP matches the selected adapter's actual IPv4/IPv6 addresses.
6. **Verified vs. Inferred Protocol Separation (Phase 3):** Port-based guesses never promote a packet's `display_protocol` to `HTTPS/TLS`, `HTTP`, `SSH`, etc. Only verified payload/header decoding (`DNS`, `DHCP`, `NTP`, `TLS` record header, `HTTP` start line, `SSH-` banner, `FTP` control commands) marks an application protocol as `Verified`. Port-matched segments without verified payload carry `CONFIDENCE_INFERRED` and populate a separate *Inferred Application Hints* table, keeping `verified + inferred + unknown + not_decoded == total_packets`.
7. **Link-Layer Aware Re-dissection:** `PacketRecord.link_layer` preserves whether raw bytes start at `Ether`, `Loopback`, `IP`, or `IPv6`, allowing `packet_parser.py` to dissect Ethernet, Windows Loopback, and L3 VPN/Tunnel packets accurately.
8. **Real-Data Analytics Engine with Pandas (`engine/traffic_analyzer.py`):** All metrics are derived from the retained `PacketRecord` sequence via Pandas groupby/agg operations; empty input short-circuits to a genuine zero report. Rate metrics (`packets_per_second`, `bytes_per_second`) are computed only from the observed packet timestamp span and remain `0.0` for single packets or identical timestamps rather than inventing elapsed time.
9. **Conservative IP Ranking & Fixed Buckets:** IP source/destination/endpoint/conversation rankings validate addresses with `ipaddress` and exclude placeholders (`—`) and MAC addresses from IP analytics while keeping those packets in overall totals. Packet-size histogram uses 7 documented left-closed ranges (`0-63`, `64-127`, `128-255`, `256-511`, `512-1023`, `1024-1500`, `>1500 B`); time buckets pick a friendly 1 s–24 h step targeting ≤ ~60 buckets and preserve every packet.
10. **Responsive Live Analytics Refresh:** `TrafficAnalyticsView` recalculates on navigation, on manual refresh, when capture stops (`Idle`), and on live stats ticks while visible; `refresh_if_changed()` skips recomputation when the packet count is unchanged and throttles auto-refresh to at most once per second for large captures. Protocol doughnut displays top 8 protocols individually with a grouped `Other (N protocols)` remainder so the legend stays readable.
11. **Theme-Aware Charts & Honest Empty State:** Charts use explicit theme palette colors (`surface_bg`, `border`, `text_muted`, `accent`, `success`) and re-render on Light/Dark toggle. When no packets exist, all metric cards remain zero, charts are hidden, and an explanatory empty-state banner is shown instead of sample charts. The unused `extract_http_host()` helper from prep commit `1854bdd` is retained for upcoming endpoint/host analysis phases.
12. **Valid-Endpoint and Flow Boundary Rules (Phase 5):** Only syntactically valid IPv4/IPv6 addresses (validated via `ipaddress`) become endpoints; placeholders (`—`), MAC addresses, and malformed values are excluded from endpoint/flow statistics while their packets still count in overall totals. A TCP/UDP flow is created only when transport is TCP/UDP, both source and destination IPs are valid, and both ports are present; otherwise the packet still contributes to endpoint stats where possible and to `non_flow_packets`, and no flow is invented. Endpoint `total_packets`/`total_bytes` are source + destination appearances (a loopback packet where an IP is both source and destination contributes to both sides).
13. **Honest Observed vs. Inferred Connection State (Phase 5):** The application never queries operating-system socket tables. Flows are grouped bidirectionally by canonical `(transport, sorted(endpoint_ip, endpoint_port) pair)`; display orientation follows the first observed packet (Endpoint A = first observed sender, Endpoint B = first observed receiver) and does not claim client/server roles. TCP `state_label` is prefixed `Inferred:` only when derived from captured flags (RST → reset observed, FIN → closing observed, SYN + SYN/ACK → handshake observed) with `state_is_inferred=True`; otherwise it is prefixed `Observed:` (e.g., SYN only, SYN/ACK without SYN, mid-stream packets, flags not captured) with `state_is_inferred=False`. UDP is always labelled `Observed: UDP datagrams (connectionless)`. Observed spans are `last_seen - first_seen` from observed packet timestamps only (`0.0` for a single packet) and are explicitly not OS connection durations.
14. **Phase 5 Endpoint Filtering & Table Rendering:** The filter text is a case-insensitive substring match on valid endpoint IPs. The endpoint role filters the endpoint table (`source` = endpoints with `packets_sent > 0`, `destination` = endpoints with `packets_received > 0`) and, when an IP query is entered, selects which flow endpoint side matches (`A` = first observed sender, `B` = first observed receiver; `any` matches either). Transport filter (`All`/`TCP`/`UDP`) applies only to observed flows. `Clear Filters` resets all three controls, and double-clicking an endpoint row fills the IP filter with that endpoint. The engine always returns the full report; the UI renders at most the first 500 ranked rows per table and reports matched/total counts and truncation honestly. Empty and filtered-no-match states use explicit labels; tables hide and filter controls disable with zero retained packets.
15. **Phase 5 Live Refresh & Label Surface:** `IpConnectionsView.refresh_analysis()` recomputes from `PacketTableModel.all_packets()` on view creation, navigation, manual Refresh Analysis, and capture Idle transitions; `refresh_if_changed()` skips unchanged packet counts and throttles live updates to at most once per second. TCP flags observed are preserved in canonical order (`SYN, ACK, PSH, FIN, RST, URG, ECE, CWR`), IPv6 endpoint labels are bracketed (`[addr]:port`), and timestamps are shown as local `YYYY-MM-DD HH:MM:SS.mmm` values. No charts are used in this view, so theme switching preserves tables automatically via QSS.

---

## 13. Current Project State

- **What works:** Everything from Phases 1–4 plus Phase 5 IP & Connection Analysis: `ip_connection_analyzer.py` computes valid IPv4/IPv6 endpoint lists (source/destination rankings), observed source/destination ports, per-endpoint sent/received packet/byte counts and first/last seen timestamps, bidirectional observed TCP flows and UDP datagram exchanges with directional packet/byte totals, observed TCP flags, and explicit `Observed:`/`Inferred:` state labels derived only from captured packets/flags. `IpConnectionsView` renders 6 real-data metric cards (Unique Endpoints, Observed Flows, TCP Packets, UDP Packets, Not in Tracked Flows, Observed Packet Span), endpoint IP / role / transport filters with Clear Filters and double-click endpoint filtering, ranked endpoints and observed-flows tables, genuine empty/no-match states, and throttled live refresh. 37 automated tests pass with zero warnings; live Wi-Fi capture verified real IPv6 endpoint/flow rendering (`LIVE CONNECTIONS OK`); 10k synthetic packets analyzed in 0.137 s.
- **What is incomplete:** Modules 6–7 (`Packet Filtering & Search`, `PCAP/Offline Analysis`), `Reports & Export`, built-in `User Manual`, final UI polish, comprehensive malformed/large-file testing, and PyInstaller `.exe` packaging (Phases 6–10).
- **What is broken:** Nothing known in Phases 1–5 scope.
- **Next step:** Phase 6 — Packet Filtering and Search: implement a non-destructive filter/search engine (source/destination IP, protocol, source/destination port, packet size, text search, combined supported expressions with clear validation errors) and its desktop UI wired to the shared retained packet model without mutating captured packets.

---

## 14. Future Improvements

- Configurable PCAP ring-buffer / max capture file rotation for very long capture sessions (to evaluate during Phase 2/7).
- Optional keyboard shortcuts (`Ctrl+E` start/stop capture, `Ctrl+F` focus filter bar) in later UI polish (Phase 9).

---

## 15. Deployment and Packaging

- Target executable: `NetworkTrafficAnalyzer.exe` via PyInstaller (Phase 10).
- Current run command: `.\.venv\Scripts\python.exe main.py`
- Npcap prerequisite: `C:\Windows\System32\Npcap` was detected on the development machine. Live packet capture permissions (Administrator privileges if Npcap was installed in Admin-only mode) will be tested and documented in Phase 2 and Phase 10.

---

## 16. GitHub Progress

- **Repository Status:** Local Git repository on branch `main` with remote `origin` configured to `https://github.com/Ramikausar/Network-Traffic-Analyzer-and-Protocol-Detection-System.git`.
- **Push Verification (2026-12-18):** `git ls-remote origin refs/heads/main` returned `78449d8cec1bc5c4782a15831681cbd481f413db`, matching local `HEAD` (`78449d8`), confirming both the prep refactor (`1854bdd`) and Phase 4 (`78449d8`) are pushed to GitHub on `origin/main`. Earlier documentation stating those commits were pending push was outdated.
- **Milestone Status:**
  - **Phase 1 (Project Foundation and Desktop UI):** **Completed & pushed** (`ff69e7e`).
  - **Phase 2 (Network Interface Detection and Live Capture):** **Completed & pushed** (`8acffb4`).
  - **Phase 3 (Packet Parsing and Protocol Detection):** **Completed & pushed** (`e5c3210`).
  - **Prep Refactor (TLS SNI move + HTTP Host helper):** **Completed & pushed** (`1854bdd`, included in verified `origin/main` at `78449d8`).
  - **Phase 4 (Traffic Analytics and Statistics):** **Completed & pushed** (`78449d8`, verified on `origin/main` via `git ls-remote` on 2026-12-18).
  - **Phase 5 (IP and Connection Analysis):** **Completed locally** (pending push confirmation after local commit).
- **Recommended Phase 5 Commit Message:** `Complete Phase 5: IP/connection analysis engine, observed TCP/UDP flows, and IP & Connections UI`
- **Git Commands for User:**
```powershell
git status
git add .
git commit -m "Complete Phase 5: IP/connection analysis engine, observed TCP/UDP flows, and IP & Connections UI"
git push origin main
```
- **Confirmation Policy:** Do not mark Phase 5 as pushed to GitHub until the user confirms the push or it is verified via Git output.
