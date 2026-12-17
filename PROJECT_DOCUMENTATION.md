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
- **Current Development Stage:** **Phase 1 Completed Locally** (Project Foundation & PySide6 Desktop Shell). Phases 2–10 remain pending.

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
| Packet Capture & PCAP | Scapy | Pending install in `.venv` (Phase 2) | Packet sniffing, protocol dissection, PCAP/PCAPNG I/O |
| Windows Capture Driver | Npcap | Detected at `C:\Windows\System32\Npcap` | Low-level Windows packet capture driver |
| Database | SQLite (`sqlite3`) | Built-in Python stdlib | Local settings, session metadata, history |
| Data Analysis | Pandas | `3.0.5` (system site-packages) | Tabular traffic analytics & report aggregation (Phase 4/8) |
| Charts | PyQtGraph | `0.14.0` (system site-packages) | Fast Qt-native interactive charts (Phase 4) |
| PDF Reports | ReportLab | `5.0.0` (system site-packages) | Structured PDF summary generation (Phase 8) |
| Testing | Pytest | `9.1.1` (verified in `.venv`) | Automated unit and headless Qt UI tests |
| Packaging | PyInstaller | Pending install (Phase 10) | Standalone `NetworkTrafficAnalyzer.exe` build |
| Version Control | Git & GitHub | Git `2.55.0.windows.3` | Incremental milestone tracking |

*Note on Virtual Environment:* `.venv` was created using `python -m venv --system-site-packages .venv` so it has isolated project capability while inheriting the already-installed `PySide6`, `pandas`, `pyqtgraph`, `reportlab`, and `pytest` packages on this machine. `scapy` and `pyinstaller` will be added when entering Phase 2 and Phase 10 respectively.

---

## 4. Architecture

### 4.1 Layered Architecture
1. **Layer 1 — Presentation Layer (`app/`, `ui/`):** PySide6 main window, sidebar navigation, top header bar, Light/Dark QSS themes, Dashboard, Settings, and upcoming module views. Never runs blocking capture or heavy parsing directly on the Qt main thread.
2. **Layer 2 — Application & Processing Layer (`engine/`, `services/` — Phases 2–8):** Capture session orchestration, bounded queues, protocol classification, filtering, connection tracking, statistics computation, PCAP orchestration, and export/report services.
3. **Layer 3 — Capture & Network Layer (`engine/` — Phases 2–3):** Interface detection and packet capture/decoding via Scapy + Npcap.
4. **Layer 4 — Storage Layer (`database/`, `captures/`, `reports/`):** SQLite (`data/analyzer.db`) for settings and session/report metadata; original raw packets stored in PCAP/PCAPNG files under `captures/`.

### 4.2 Phase 1 Data Flow (Current)
```text
main.py
  ├── setup_logging(logs/)
  ├── DatabaseManager(data/analyzer.db) -> initializes app_settings table
  ├── SettingsManager(db, base_dir)     -> loads AppSettings & creates captures/, reports/
  └── MainWindow(settings_manager, db_path)
        ├── Sidebar (10 routes from app/navigation.py)
        ├── Top Header (section title, status badge, interface chip, theme toggle)
        ├── QStackedWidget:
        │     ├── DashboardView (genuine zero/empty state + environment checks)
        │     ├── SettingsView  (theme, refresh ms, buffer cap, folder paths -> SQLite)
        │     └── ModulePlaceholderView (honest "Scheduled for Phase X" screens)
        └── QStatusBar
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
├── ui/
│   ├── __init__.py
│   ├── common/
│   │   ├── __init__.py
│   │   └── module_placeholder.py        # Honest Phase X placeholder widget for pending modules
│   ├── dashboard/
│   │   ├── __init__.py
│   │   └── dashboard_view.py            # Empty-state overview metrics + environment readiness
│   └── settings/
│       ├── __init__.py
│       └── settings_view.py             # Theme, buffer/refresh, and directory configuration UI
├── tests/
│   └── test_phase1_foundation.py        # Automated unit + offscreen Qt tests for Phase 1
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
| Interface Detection | Phase 2 | Pending | Will use Scapy/Npcap |
| Live Capture | Phase 2 | Pending | Background worker + bounded queue + live packet table |
| Protocol Detection | Phase 3 | Pending | Verified vs. Inferred vs. Unknown vs. Not Decoded |
| Packet Inspection | Phase 3 | Pending | Layer tree + Hex/ASCII payload inspector |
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
- **Phase 2: Network Interface Detection and Live Capture** — Install/verify `scapy` with Npcap, enumerate adapters, background capture worker, bounded queue, batched live packet table, start/stop/pause-display, permission/error handling, safe shutdown.
- **Phase 3: Packet Parsing and Protocol Detection** — Reusable parser & protocol classifier (Ethernet, IPv4/IPv6, ARP, ICMP/ICMPv6, TCP, UDP, DNS, DHCP, HTTP, TLS, SSH, FTP, NTP), Verified/Inferred/Unknown/Not Decoded tags, Packet Explorer layer tree + Hex/ASCII view.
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

---

## 11. Issues and Troubleshooting

1. **Global vs. Virtual Environment Packages:** `PySide6`, `pandas`, `pyqtgraph`, `reportlab`, and `pytest` were pre-installed in the global Python 3.14.6 environment, while `scapy` and `pyinstaller` are not yet installed. Creating `.venv` with `--system-site-packages` allows immediate Phase 1 execution without duplicating large packages; `scapy` will be installed before Phase 2 live capture work.
2. **Harmless `pyreadline3` teardown message on pytest exit:** Observed `OSError: [WinError -1073741816]` inside `pyreadline3` `__del__` after `pytest` completed with exit code 0 (external package teardown artifact when stdout handle closes in non-interactive shell; does not affect application or test results).
3. **`main.py` base directory resolution bug caught during Phase 1:** Initial draft used `Path(__file__).resolve().parent.parent` instead of `.parent`; corrected to `Path(__file__).resolve().parent` before testing.

---

## 12. Technical Decisions

1. **SQLite-backed Settings in Phase 1:** Rather than creating a separate JSON config file that would later be replaced or duplicated, `DatabaseManager` + `SettingsManager` store settings in `data/analyzer.db` (`app_settings` table) from Phase 1. This aligns directly with Layer 4 architecture and sets up transactional storage early.
2. **Explicit Phase-Labelled Placeholders (`ModulePlaceholderView`):** Unimplemented modules (Phases 2–9) are wired into the sidebar so navigation works end-to-end without dead buttons, while clearly stating *"Scheduled for Phase X — Not Yet Implemented"* and showing zero fabricated metrics.
3. **Header + Settings Synchronization:** Toggling Light/Dark theme from either the top header button or `SettingsView` updates SQLite immediately and synchronizes both controls.

---

## 13. Current Project State

- **What works:** Application entry point (`main.py`), rotating file + console logging (`logs/`), SQLite `app_settings` table (`data/analyzer.db`), 10-route sidebar navigation, Light & Dark themes with live toggle, empty-state Dashboard with genuine system environment checks (OS, Python, PySide6, Npcap presence, SQLite), persistent Settings page, and 5 passing automated tests.
- **What is incomplete:** Modules 1–7 (`Live Capture`, `Packet Explorer`, `Protocol Analysis`, `Traffic Analytics`, `IP & Connections`, `PCAP Analysis`, `Reports`), built-in `User Manual`, `scapy` installation, and PyInstaller `.exe` packaging.
- **What is broken:** Nothing known in Phase 1 scope.
- **Next step:** Phase 2 — Install `scapy`, implement `engine/interface_manager.py` and `engine/capture_engine.py`, and build the Live Capture view (`ui/capture/`).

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
  - **Phase 1 (Project Foundation and Desktop UI):** **Completed locally** (Git commit & GitHub push pending user execution and confirmation).
- **Recommended Phase 1 Commit Message:** `Complete Phase 1: Project foundation, PySide6 shell, themes, and SQLite settings`
- **Confirmation Policy:** Do not mark Phase 1 as pushed to GitHub until the user confirms the push or it is verified via Git output.
