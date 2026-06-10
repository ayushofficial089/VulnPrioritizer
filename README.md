# VulnPrioritizer

> **Phase 1 — Network Scanner & Report Generator**  
> Automated vulnerability scanning tool powered by Nmap, with structured JSON + professional HTML reporting.

---

## Features

- 🔍 **Batch scanning** — reads any number of targets from a text file
- 🌐 **Flexible targets** — single IPs, CIDR ranges, IP dash ranges, and hostnames
- 🛡️ **Service detection** — Nmap `-sV` with OS fingerprinting
- 📊 **Professional HTML dashboard** — risk-coloured, filterable, expandable host cards
- 📋 **JSON + CSV output** — machine-readable for further automation
- ⚠️ **Risk classification** — ports auto-classified as CRITICAL / HIGH / MEDIUM / LOW / INFO
- 📝 **Full logging** — timestamped per-day log files
- 🔄 **Progress indicator** — real-time scan progress bar
- 🖥️ **Windows + Linux/macOS** — PowerShell wrapper + Bash script included

---

## Project Structure

```
VulnPrioritizer/
├── scan.sh              # Bash orchestrator (Linux / macOS / WSL)
├── scan.ps1             # PowerShell orchestrator (Windows native)
├── parse_nmap.py        # Nmap XML → JSON parser
├── generate_report.py   # JSON → HTML / JSON / CSV report generator
├── targets.txt          # Sample target list
├── requirements.txt     # Python dependencies
├── README.md            # This file
└── demo_output/
    ├── report.json      # Pre-generated sample JSON report
    ├── report.html      # Pre-generated sample HTML dashboard
    └── scan.log         # Sample log file
```

---

## Prerequisites

### 1. Install Nmap

| Platform | Command |
|---|---|
| Ubuntu/Debian | `sudo apt update && sudo apt install nmap` |
| CentOS/RHEL   | `sudo yum install nmap` |
| macOS         | `brew install nmap` |
| Windows       | Download from [nmap.org/download#windows](https://nmap.org/download#windows) |

Verify: `nmap --version`

### 2. Install Python 3

Download from [python.org](https://www.python.org/downloads/) (Python 3.8+).

Verify: `python3 --version` (Linux/macOS) or `python --version` (Windows)

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

---

## Quick Start

### Option A — Bash (Linux / macOS / WSL)

```bash
# 1. Clone or download VulnPrioritizer
cd VulnPrioritizer

# 2. Edit your targets
nano targets.txt

# 3. Run scan (default: top 100 ports, 30s timeout)
bash scan.sh

# 4. Open the report
xdg-open reports/report.html   # Linux
open reports/report.html        # macOS
```

### Option B — PowerShell (Windows native)

```powershell
# Open PowerShell as Administrator (required for some Nmap features)
cd D:\VulnPrioritizer

# Run scan
.\scan.ps1

# Open the report
Start-Process reports\report.html
```

### Option C — Python only (no Bash/PowerShell)

If you've already run an Nmap scan and have XML output:

```bash
# Parse XML → JSON
python3 parse_nmap.py --input scans/xml/ --output reports/scan_results.json

# Generate reports from JSON
python3 generate_report.py --input reports/scan_results.json --output-dir reports/
```

---

## Usage Reference

### `scan.sh` — Bash

```
bash scan.sh [OPTIONS]

Options:
  -t FILE     Target file (default: targets.txt)
  -o DIR      Output directory (default: reports/)
  -p PORTS    Port range or --top-ports N (default: --top-ports 100)
  -T TIMEOUT  Per-host timeout in seconds (default: 30)
  -v          Verbose mode
  -h          Show help

Examples:
  bash scan.sh
  bash scan.sh -t my_targets.txt -o my_reports/
  bash scan.sh -p "22,80,443,3306,3389" -T 60
  bash scan.sh -p "1-1000" -v
```

### `scan.ps1` — PowerShell

```powershell
.\scan.ps1 [-Targets targets.txt] [-Output reports] [-Ports "--top-ports 100"] [-Timeout 30] [-Verbose]

Examples:
  .\scan.ps1
  .\scan.ps1 -Targets corp_hosts.txt -Output pentest_reports
  .\scan.ps1 -Ports "22,80,443,3306" -Timeout 60
```

### `parse_nmap.py` — Standalone XML parser

```
python3 parse_nmap.py --input <xml_file_or_dir> --output <output.json>

Options:
  --input      PATH    XML file or directory of XML files  [required]
  --output     PATH    Output JSON file (default: scan_results.json)
  --timestamp  STR     ISO-8601 timestamp to embed
  --verbose            Detailed logging
```

### `generate_report.py` — Standalone report generator

```
python3 generate_report.py --input <scan.json> --output-dir <dir/>

Options:
  --input        PATH    Input JSON from parse_nmap.py  [required]
  --output-dir   DIR     Output directory (default: reports/)
  --timestamp    STR     Timestamp for filenames
  --title        STR     HTML report title
```

---

## Target File Format (`targets.txt`)

```
# Lines starting with # are comments — ignored
# Blank lines are ignored

# Single IPs
192.168.1.1
10.0.0.5

# CIDR range
192.168.1.0/24

# Dash range
192.168.1.50-100

# Hostnames
scanme.nmap.org
example.com
```

---

## Output Files

After a scan, the `reports/` directory will contain:

```
reports/
├── report.json          # Master JSON report
├── report.html          # Interactive HTML dashboard
├── report.csv           # Flat CSV (one row per port)
└── scan_logs/
    └── scan_2026-06-10.log
```

### `report.json` structure

```json
{
  "scan_timestamp": "2026-06-10T10:30:00Z",
  "generator": "VulnPrioritizer v1.0",
  "total_hosts_scanned": 4,
  "hosts_up": 3,
  "hosts_down": 1,
  "total_open_ports": 18,
  "unique_services": 10,
  "risk_breakdown": {
    "CRITICAL": 4, "HIGH": 3, "MEDIUM": 6, "LOW": 3, "INFO": 2
  },
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostnames": ["gateway.local"],
      "status": "up",
      "os": "Cisco IOS 15.x",
      "open_port_count": 7,
      "services": [
        {
          "port": 3306,
          "protocol": "tcp",
          "state": "open",
          "service": "mysql",
          "version": "MySQL 5.7.39",
          "risk": "CRITICAL",
          "cpe": ["cpe:/a:mysql:mysql:5.7.39"]
        }
      ]
    }
  ]
}
```

---

## Risk Classification

Ports are auto-classified based on their number:

| Risk Level | Example Ports |
|---|---|
| 🔴 **CRITICAL** | 23 (Telnet), 445 (SMB), 3306 (MySQL), 3389 (RDP), 6379 (Redis), 27017 (MongoDB) |
| 🟠 **HIGH**     | 21 (FTP), 25 (SMTP), 110 (POP3), 5900 (VNC) |
| 🟡 **MEDIUM**   | 22 (SSH), 53 (DNS), 80 (HTTP), 8080 (HTTP alt) |
| 🟢 **LOW**      | 443 (HTTPS), 8443 (HTTPS alt) |
| 🔵 **INFO**     | All other ports |

---

## Troubleshooting

**`nmap: command not found`**  
→ Install Nmap and ensure it's in your `$PATH`.

**`Permission denied` running Nmap OS detection**  
→ OS detection (`-O`) requires root. Run `sudo bash scan.sh` or skip OS detection.

**HTML report shows "No hosts found"**  
→ Check `reports/scan_results.json` exists and is non-empty. Re-run `parse_nmap.py`.

**PowerShell: `script cannot be loaded because running scripts is disabled`**  
→ Run: `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned`

**Very slow scans on large CIDR ranges**  
→ Use `-T 10` to reduce per-host timeout, or split your `targets.txt` into smaller files.

---

## Demo

Pre-generated demo output is available in `demo_output/`:

```bash
# View the demo HTML report immediately (no Nmap required)
start demo_output\report.html          # Windows
open demo_output/report.html           # macOS
xdg-open demo_output/report.html       # Linux
```

---

## Legal & Ethical Notice

> ⚠️ **Only scan hosts you own or have explicit written permission to scan.**  
> Unauthorized network scanning may violate laws such as the Computer Fraud and Abuse Act (CFAA) and similar legislation in other jurisdictions.  
> The public test target `scanme.nmap.org` is authorized for testing purposes.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
