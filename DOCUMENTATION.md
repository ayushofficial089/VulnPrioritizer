# VulnPrioritizer v1.0 — Complete Documentation

> **Network Scanner & Vulnerability Report Generator**
> A modular, automated tool that orchestrates Nmap scans, parses results, and produces professional HTML, JSON and CSV reports with an interactive dashboard.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Architecture](#2-architecture)
3. [File Reference](#3-file-reference)
4. [Installation & Setup](#4-installation--setup)
5. [Quick Start](#5-quick-start)
6. [CLI Reference](#6-cli-reference)
7. [Target File Format](#7-target-file-format)
8. [Output Files & Formats](#8-output-files--formats)
9. [JSON Schema Reference](#9-json-schema-reference)
10. [Risk Classification System](#10-risk-classification-system)
11. [Dashboard Guide](#11-dashboard-guide)
12. [Error Handling](#12-error-handling)
13. [Security & Legal Notice](#13-security--legal-notice)
14. [Future Roadmap](#14-future-roadmap)

---

## 1. Project Overview

VulnPrioritizer automates the full vulnerability scanning workflow:

```
targets.txt  →  Nmap Scan  →  XML  →  JSON  →  HTML / CSV / Dashboard
```

### What it does

| Capability | Detail |
|---|---|
| **Batch scanning** | Reads any number of IPs, ranges, and hostnames from a text file |
| **Service detection** | Uses Nmap `-sV` to fingerprint service names and versions |
| **OS detection** | Attempts OS fingerprinting (requires admin/root) |
| **Risk classification** | Auto-tags every port as CRITICAL / HIGH / MEDIUM / LOW / INFO |
| **Structured output** | Produces JSON, HTML, and CSV from a single command |
| **Interactive dashboard** | Browser-based dashboard with charts, filters, sorting |
| **Cross-platform** | Bash script for Linux/macOS/WSL + PowerShell for Windows native |

### Tech Stack

| Component | Technology |
|---|---|
| Scan orchestration | Bash (`scan.sh`) + PowerShell (`scan.ps1`) |
| XML parsing | Python 3 — `xml.etree.ElementTree` (stdlib, zero dependencies) |
| Report generation | Python 3 — `csv`, `json`, `pathlib`, `argparse` |
| Dashboard | Vanilla HTML + CSS + JavaScript (no framework, no CDN) |
| Scanner | Nmap 7.x |

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     VulnPrioritizer v1.0                        │
└─────────────────────────────────────────────────────────────────┘

   targets.txt
       │
       ▼
 ┌───────────┐    Nmap -sV       ┌──────────────────┐
 │  scan.sh  │ ───────────────►  │  scans/xml/*.xml  │
 │ scan.ps1  │  --top-ports 100  └──────────┬───────┘
 └───────────┘  --host-timeout              │
                                            │
                                            ▼
                                   ┌──────────────────┐
                                   │  parse_nmap.py   │
                                   │                  │
                                   │  • Addresses     │
                                   │  • Hostnames     │
                                   │  • OS detection  │
                                   │  • Ports/svcs    │
                                   │  • Risk tags     │
                                   │  • Statistics    │
                                   └────────┬─────────┘
                                            │
                                            ▼
                                   scan_results.json
                                            │
                                            ▼
                                  ┌──────────────────────┐
                                  │  generate_report.py  │
                                  └──────────┬───────────┘
                                             │
                          ┌──────────────────┼──────────────────┐
                          ▼                  ▼                  ▼
                    report.json         report.html         report.csv
                          │                  │
                          └────────┬─────────┘
                                   ▼
                            dashboard.html
                          (load report.json)
```

---

## 3. File Reference

```
d:\VulnPrioritizer\
│
├── scan.sh                ← Bash orchestrator (Linux/macOS/WSL)
├── scan.ps1               ← PowerShell orchestrator (Windows)
├── parse_nmap.py          ← Nmap XML → structured JSON parser
├── generate_report.py     ← JSON → HTML/JSON/CSV report generator
├── dashboard.html         ← Interactive browser dashboard
│
├── targets.txt            ← Your scan target list (edit this)
├── requirements.txt       ← Python dependencies
├── README.md              ← Quick setup guide
│
├── scans/
│   └── xml/
│       └── <timestamp>/   ← Raw Nmap XML output (auto-created)
│           ├── 192_168_1_1.xml
│           └── scanme_nmap_org.xml
│
├── reports/               ← Generated reports (auto-created)
│   ├── report.json        ← Master JSON report
│   ├── report.html        ← Standalone HTML report
│   ├── report.csv         ← CSV for Excel/Sheets
│   ├── scan_results.json  ← Intermediate parsed JSON
│   └── scan_logs/
│       └── scan_2026-06-10.log
│
└── demo_output/           ← Pre-generated sample output
    ├── report.json
    ├── report.html
    └── scan.log
```

---

## 4. Installation & Setup

### Prerequisites

#### Nmap

| Platform | Command |
|---|---|
| Windows | Download: [nmap.org/download#windows](https://nmap.org/download#windows) — or run: `winget install --id Insecure.Nmap` |
| Ubuntu/Debian | `sudo apt update && sudo apt install nmap` |
| CentOS/RHEL | `sudo yum install nmap` |
| macOS | `brew install nmap` |

Verify: `nmap --version`

#### Python 3.8+

| Platform | Command |
|---|---|
| Windows | Download: [python.org/downloads](https://python.org/downloads) |
| Ubuntu/Debian | `sudo apt install python3 python3-pip` |
| macOS | `brew install python3` |

Verify: `python3 --version`

#### Python Dependencies

```bash
pip install -r requirements.txt
```

> **Note:** The core parser uses only Python stdlib (`xml.etree.ElementTree`). The `requirements.txt` only lists `python-nmap` as an optional helper library.

### Windows — Allow PowerShell Scripts

If you get a script execution error on Windows:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

---

## 5. Quick Start

### Windows (PowerShell)

```powershell
# 1. Navigate to project
cd d:\VulnPrioritizer

# 2. Edit targets (add your IPs)
notepad targets.txt

# 3. Run full scan
.\scan.ps1

# 4. Open dashboard
Start-Process dashboard.html
# → Click "Load report.json" → select reports\report.json
```

### Linux / macOS / WSL

```bash
# 1. Navigate to project
cd /path/to/VulnPrioritizer

# 2. Edit targets
nano targets.txt

# 3. Run full scan
bash scan.sh

# 4. Open report
xdg-open reports/report.html    # Linux
open reports/report.html         # macOS
```

### Python Only (parse & report without orchestrator)

```bash
# Parse existing Nmap XML files
python3 parse_nmap.py \
  --input  scans/xml/my_scan_folder/ \
  --output reports/scan_results.json

# Generate reports from JSON
python3 generate_report.py \
  --input      reports/scan_results.json \
  --output-dir reports/ \
  --title      "My Security Audit — June 2026"
```

---

## 6. CLI Reference

### `scan.ps1` — Windows PowerShell Orchestrator

```
.\scan.ps1 [OPTIONS]

Parameters:
  -Targets  <file>    Target file (default: targets.txt)
  -Output   <dir>     Output directory (default: reports)
  -Ports    <spec>    Port spec (default: "--top-ports 100")
  -Timeout  <int>     Per-host timeout in seconds (default: 30)
  -Verbose            Enable verbose output

Examples:
  .\scan.ps1
  .\scan.ps1 -Targets corp_hosts.txt
  .\scan.ps1 -Ports "22,80,443,3306,3389" -Timeout 60
  .\scan.ps1 -Ports "1-1000" -Output "C:\Audits\June-2026"
```

### `scan.sh` — Bash Orchestrator

```
bash scan.sh [OPTIONS]

Options:
  -t FILE      Target file (default: targets.txt)
  -o DIR       Output directory (default: reports/)
  -p PORTS     Port range (default: --top-ports 100)
  -T TIMEOUT   Per-host timeout in seconds (default: 30)
  -v           Verbose mode
  -h           Show help

Examples:
  bash scan.sh
  bash scan.sh -t my_targets.txt -o my_reports/
  bash scan.sh -p "22,80,443,3306" -T 60
  bash scan.sh -p "1-65535" -v
```

### `parse_nmap.py` — XML Parser

```
python3 parse_nmap.py [OPTIONS]

Required:
  --input   PATH    XML file OR directory of XML files

Optional:
  --output  PATH    Output JSON file (default: scan_results.json)
  --timestamp STR   ISO-8601 timestamp to embed in output
  --verbose         Enable debug-level logging
  -h, --help        Show help

Examples:
  python3 parse_nmap.py --input scans/xml/2026-06-10/
  python3 parse_nmap.py --input single_scan.xml --output my_results.json
  python3 parse_nmap.py --input scans/ --verbose
```

### `generate_report.py` — Report Generator

```
python3 generate_report.py [OPTIONS]

Required:
  --input      PATH    JSON file from parse_nmap.py

Optional:
  --output-dir DIR     Output directory (default: reports/)
  --timestamp  STR     Timestamp string for log filenames
  --title      STR     HTML report title
  -h, --help           Show help

Examples:
  python3 generate_report.py --input reports/scan_results.json
  python3 generate_report.py --input results.json --output-dir /tmp/audit/
  python3 generate_report.py --input results.json --title "Client XYZ Pentest"
```

---

## 7. Target File Format

File: `targets.txt`

```
# ─────────────────────────────────────────────────────────
# VulnPrioritizer Target File
# Rules:
#   • Lines starting with # are comments (ignored)
#   • Blank lines are ignored
#   • One target per line
# ─────────────────────────────────────────────────────────

# Single IP address
192.168.1.1

# CIDR range — scans entire subnet
192.168.1.0/24
10.0.0.0/8

# Dash range — scans .50 through .100
192.168.1.50-100

# Hostnames / domain names
scanme.nmap.org
example.com
internal.mycompany.com
```

> ⚠️ **Large CIDR ranges** (e.g. `/8`, `/16`) can contain thousands of IPs and take hours. Use `/24` or smaller for practical scans.

---

## 8. Output Files & Formats

### `report.json`

Machine-readable master report. Contains all scan data in a single structured document. Load into the dashboard or process with other tools.

### `report.html`

Standalone, single-file HTML report. Opens in any browser. No internet connection required. Includes:
- Summary statistics cards
- Risk breakdown donut chart
- Top services bar chart
- Expandable host-by-host findings table
- Live search filter

### `report.csv`

Flat table — one row per port per host. Columns:

| Column | Description |
|---|---|
| `scan_timestamp` | ISO-8601 scan time |
| `ip` | Host IP address |
| `hostname` | Resolved hostname(s) |
| `status` | `up` or `down` |
| `os` | Detected OS |
| `port` | Port number |
| `protocol` | `tcp` or `udp` |
| `state` | `open`, `filtered`, `closed` |
| `service` | Service name (e.g. `ssh`, `http`) |
| `version` | Full version string |
| `risk` | Risk level |
| `cpe` | CPE identifier(s) |

### `scan_results.json`

Intermediate JSON produced by `parse_nmap.py` before report generation. Identical to `report.json`.

### `scan_logs/scan_YYYY-MM-DD.log`

Full timestamped log of every scan step, written by the orchestrator scripts.

---

## 9. JSON Schema Reference

### Top-level structure

```json
{
  "scan_timestamp":       "2026-06-10T10:30:00Z",
  "generator":            "VulnPrioritizer v1.0",
  "total_hosts_scanned":  4,
  "hosts_up":             3,
  "hosts_down":           1,
  "total_open_ports":     18,
  "unique_services":      10,
  "service_frequency":    { "http": 3, "ssh": 2 },
  "risk_breakdown":       { "CRITICAL": 4, "HIGH": 3, "MEDIUM": 6, "LOW": 3, "INFO": 2 },
  "scan_metadata":        [ ... ],
  "hosts":                [ ... ]
}
```

### Host object

```json
{
  "ip":               "192.168.1.1",
  "mac":              "AA:BB:CC:DD:EE:FF",
  "mac_vendor":       "Cisco Systems",
  "hostnames":        ["gateway.local"],
  "status":           "up",
  "status_reason":    "arp-response",
  "os":               "Cisco IOS 15.x",
  "os_details": {
    "name":     "Cisco IOS 15.x",
    "accuracy": 92,
    "type":     "router",
    "vendor":   "Cisco",
    "family":   "IOS",
    "gen":      "15.X"
  },
  "start_time":       "1749548893",
  "end_time":         "1749548910",
  "open_port_count":  7,
  "services":         [ ... ],
  "scripts":          [ ... ]
}
```

### Service object

```json
{
  "port":       3306,
  "protocol":   "tcp",
  "state":      "open",
  "reason":     "syn-ack",
  "service":    "mysql",
  "version":    "MySQL 5.7.39",
  "tunnel":     "",
  "cpe":        ["cpe:/a:mysql:mysql:5.7.39"],
  "risk":       "CRITICAL"
}
```

### Scan metadata object

```json
{
  "nmap_version":    "7.94",
  "nmap_args":       "nmap -sV --top-ports 100 ...",
  "scan_start_str":  "Tue Jun 10 10:28:00 2026",
  "xml_source":      "192_168_1_1.xml",
  "scan_elapsed_s":  "16.02",
  "scan_exit":       "success",
  "hosts_up":        1,
  "hosts_down":      0,
  "hosts_total":     1
}
```

---

## 10. Risk Classification System

Ports are classified automatically by `parse_nmap.py` using a built-in lookup table.

### Risk Levels

| Level | Color | Meaning |
|---|---|---|
| 🔴 **CRITICAL** | Red | Severely dangerous — exploitable, unauthenticated, or highly sensitive |
| 🟠 **HIGH** | Orange | Significant risk — unencrypted protocols or commonly exploited services |
| 🟡 **MEDIUM** | Yellow | Moderate risk — exposed but generally manageable |
| 🟢 **LOW** | Green | Low risk — encrypted or well-hardened services |
| 🔵 **INFO** | Blue | No specific risk assigned — informational only |

### Port Classification Table

| Port | Service | Risk | Reason |
|---|---|---|---|
| 21 | FTP | 🟠 HIGH | Unencrypted file transfer |
| 22 | SSH | 🟡 MEDIUM | Exposed but encrypted |
| 23 | Telnet | 🔴 CRITICAL | Unencrypted — credentials visible in plaintext |
| 25 | SMTP | 🟠 HIGH | Mail relay abuse risk |
| 53 | DNS | 🟡 MEDIUM | Zone transfer / amplification risk |
| 80 | HTTP | 🟡 MEDIUM | Unencrypted web traffic |
| 110 | POP3 | 🟠 HIGH | Unencrypted email |
| 111 | RPC | 🟠 HIGH | Remote procedure call exposure |
| 135 | MS RPC | 🟠 HIGH | Windows RPC — common exploit vector |
| 139 | NetBIOS | 🟠 HIGH | Legacy Windows networking |
| 143 | IMAP | 🟡 MEDIUM | Email access |
| 443 | HTTPS | 🟢 LOW | Encrypted web |
| 445 | SMB | 🔴 CRITICAL | EternalBlue target — WannaCry vector |
| 1433 | MSSQL | 🔴 CRITICAL | Database directly exposed |
| 1521 | Oracle DB | 🔴 CRITICAL | Database directly exposed |
| 3306 | MySQL | 🔴 CRITICAL | Database directly exposed |
| 3389 | RDP | 🔴 CRITICAL | Remote desktop — BlueKeep vector |
| 5432 | PostgreSQL | 🔴 CRITICAL | Database directly exposed |
| 5900 | VNC | 🟠 HIGH | Remote desktop — often unauthenticated |
| 6379 | Redis | 🔴 CRITICAL | Often runs unauthenticated by default |
| 8080 | HTTP alt | 🟡 MEDIUM | Unencrypted web on alternate port |
| 8443 | HTTPS alt | 🟢 LOW | Encrypted alternate web |
| 27017 | MongoDB | 🔴 CRITICAL | Often exposed unauthenticated |
| *other* | — | 🔵 INFO | Not in risk table |

---

## 11. Dashboard Guide

**File:** `d:\VulnPrioritizer\dashboard.html`

### Loading Data

The dashboard is a standalone HTML file. Since it can't auto-fetch local files, you must load data manually:

| Method | Steps |
|---|---|
| **Load button** | Click **📂 Load report.json** (top-right) → navigate to `reports\report.json` |
| **Drag & Drop** | Drag `reports\report.json` from Explorer onto the dashboard page |
| **Demo button** | Click **⚡ Load Demo Data** → loads pre-built sample data |

### Navigation Tabs

#### 🏠 Overview
- **8 animated stat cards** — total hosts, online, offline, open ports, unique services, critical, high, medium counts
- **Risk distribution donut chart** — canvas-rendered pie by risk level
- **Top services bar chart** — animated horizontal bars
- **Hosts at a glance table** — quick summary of all hosts

#### 🖥️ Hosts
- **Expandable host cards** — click any host to reveal all port details
- **Filter by** IP, hostname, service name, port number, or OS
- **Filter by status** — online / offline
- **Filter by risk level** — CRITICAL, HIGH, MEDIUM, LOW
- **Expand All / Collapse All** buttons

#### ⚙️ Services
- **Full flat table** of every port across every host
- **Sortable columns** — click any column header to sort (↕)
- **Filter by** text, state (open/filtered/closed), risk level

#### 🚨 Risk Analysis
- **Bar chart** — risk distribution per host (Canvas API)
- **Critical findings list** — all CRITICAL ports with IP, service, version, port
- **CRITICAL + HIGH list** — combined priority findings

#### 📋 Scan Log
- **Scan metadata** — Nmap version, args, duration, host counts
- **Event timeline** — colour-coded timeline of scan events
- **Raw JSON viewer** — first 5000 chars of the raw report.json

### Sidebar Actions

| Action | What it does |
|---|---|
| **Export CSV** | Downloads all findings as `vulnprioritizer_export.csv` |
| **Print Report** | Opens browser print dialog (all host bodies auto-expanded) |

---

## 12. Error Handling

| Scenario | How it's handled |
|---|---|
| **Nmap not installed** | `scan.sh` / `scan.ps1` detect missing Nmap and exit with clear error |
| **Python not installed** | Orchestrators detect missing Python and exit with install instructions |
| **Target unreachable** | Timeout after `--host-timeout` seconds; placeholder XML written; scan continues |
| **Malformed XML** | `parse_nmap.py` catches `ET.ParseError`, logs a warning, and skips the file |
| **Empty XML dir** | Parser exits with error: `No XML files found in directory` |
| **Missing JSON input** | `generate_report.py` exits with error: `Input JSON not found` |
| **No targets in file** | Orchestrators exit with: `No valid targets found` |
| **Permission denied (OS detect)** | OS detection skipped gracefully if not running as root/admin |

---

## 13. Security & Legal Notice

> [!CAUTION]
> **Only scan hosts you own or have explicit written permission to scan.**
>
> Unauthorized network scanning may violate:
> - **US:** Computer Fraud and Abuse Act (CFAA)
> - **EU:** Computer Misuse Act and national equivalents
> - **India:** IT Act 2000, Section 43 and 66
>
> The public test target **`scanme.nmap.org`** is explicitly authorized by Nmap.org for testing purposes only.

### Safe practice

- Always get written authorization before scanning client/employer networks
- Use `-T2` (polite) Nmap timing on production networks to reduce load
- Store reports securely — they contain sensitive network topology data
- Do not commit `report.json` or `targets.txt` to public version control

---

## 14. Future Roadmap

### Phase 2 — Vulnerability Intelligence
| Feature | Description |
|---|---|
| CVE Lookup | Auto-query NVD/NIST API for CVEs matching detected service versions |
| CVSS Scoring | Attach real CVSS v3 scores to each finding |
| NSE Scripts | Run `--script vuln,auth,smb-*` for deeper checks |
| PDF Export | Generate a professional PDF report for clients |

### Phase 3 — Automation & Storage
| Feature | Description |
|---|---|
| Scheduled Scans | Windows Task Scheduler / cron integration |
| SQLite Database | Store all historical scan data, query trends |
| Scan Comparison | Diff two scans — new ports, fixed ports, changed versions |
| Email Reports | SMTP integration to auto-send reports after scanning |

### Phase 4 — Platform
| Feature | Description |
|---|---|
| Web UI | Flask/FastAPI web interface — trigger scans from browser |
| REST API | Expose scan data via HTTP API for integration |
| Team Support | Multi-user, project-based scan organization |
| Shodan Integration | Cross-reference findings with Shodan's internet-wide data |

---

*VulnPrioritizer v1.0 — Built with Python 3 + Nmap + Vanilla JS*
*For security research and authorized testing only.*
