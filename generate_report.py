#!/usr/bin/env python3
"""
VulnPrioritizer - generate_report.py
======================================
Reads the parsed JSON scan results and generates:
  - report.json   : clean, timestamped master report
  - report.html   : professional dashboard (embedded CSS + JS, no CDN)
  - report.csv    : flat table of all host/port findings

Usage:
    python3 generate_report.py --input scan_results.json --output-dir reports/

Options:
    --input        PATH    Input JSON file from parse_nmap.py        [required]
    --output-dir   DIR     Directory to write reports (default: reports/)
    --timestamp    STR     Custom timestamp string for filenames
    --title        STR     Report title (default: VulnPrioritizer Report)
    --help                 Show this help message
"""

import argparse
import csv
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("generate_report")

# ─── Risk styling ─────────────────────────────────────────────────────────────
RISK_STYLES: dict[str, dict[str, str]] = {
    "CRITICAL": {"bg": "#ff2d2d", "text": "#fff",     "badge": "risk-critical"},
    "HIGH":     {"bg": "#ff6b2b", "text": "#fff",     "badge": "risk-high"},
    "MEDIUM":   {"bg": "#f59e0b", "text": "#1a1a2e",  "badge": "risk-medium"},
    "LOW":      {"bg": "#10b981", "text": "#fff",     "badge": "risk-low"},
    "INFO":     {"bg": "#3b82f6", "text": "#fff",     "badge": "risk-info"},
}

STATUS_ICON: dict[str, str] = {
    "up":   "🟢",
    "down": "🔴",
}


# ─── JSON Report ──────────────────────────────────────────────────────────────

def write_json_report(data: dict[str, Any], output_path: Path) -> None:
    """Write the master JSON report."""
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    log.info("JSON report → %s", output_path)


# ─── CSV Report ───────────────────────────────────────────────────────────────

def write_csv_report(data: dict[str, Any], output_path: Path) -> None:
    """Write a flat CSV report with one row per open port."""
    fieldnames = [
        "scan_timestamp", "ip", "hostname", "status", "os",
        "port", "protocol", "state", "service", "version", "risk", "cpe",
    ]
    scan_ts = data.get("scan_timestamp", "")
    rows: list[dict[str, Any]] = []

    for host in data.get("hosts", []):
        ip       = host.get("ip", "")
        hostname = ",".join(host.get("hostnames", [])) or ""
        status   = host.get("status", "")
        os_name  = host.get("os", "")

        for svc in host.get("services", []):
            rows.append({
                "scan_timestamp": scan_ts,
                "ip":             ip,
                "hostname":       hostname,
                "status":         status,
                "os":             os_name,
                "port":           svc.get("port", ""),
                "protocol":       svc.get("protocol", ""),
                "state":          svc.get("state", ""),
                "service":        svc.get("service", ""),
                "version":        svc.get("version", ""),
                "risk":           svc.get("risk", ""),
                "cpe":            ",".join(svc.get("cpe", [])),
            })

    with open(output_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    log.info("CSV report  → %s (%d rows)", output_path, len(rows))


# ─── HTML Helpers ─────────────────────────────────────────────────────────────

def _risk_badge(risk: str) -> str:
    s = RISK_STYLES.get(risk, RISK_STYLES["INFO"])
    return f'<span class="badge {s["badge"]}">{risk}</span>'


def _status_badge(status: str) -> str:
    icon = STATUS_ICON.get(status, "⚪")
    cls  = "status-up" if status == "up" else "status-down"
    return f'<span class="status-badge {cls}">{icon} {status.upper()}</span>'


def _service_rows(services: list[dict[str, Any]]) -> str:
    if not services:
        return '<tr><td colspan="6" class="no-data">No ports scanned</td></tr>'
    rows = []
    for svc in services:
        state = svc.get("state", "")
        tr_cls = "row-open" if state == "open" else "row-other"
        rows.append(
            f'<tr class="{tr_cls}">'
            f'<td><code>{svc.get("port","")}/{svc.get("protocol","")}</code></td>'
            f'<td>{state}</td>'
            f'<td>{svc.get("service","")}</td>'
            f'<td class="version-cell">{svc.get("version","")}</td>'
            f'<td>{_risk_badge(svc.get("risk","INFO"))}</td>'
            f'<td class="cpe-cell">{", ".join(svc.get("cpe",[]))}</td>'
            f'</tr>'
        )
    return "\n".join(rows)


def _host_cards(hosts: list[dict[str, Any]]) -> str:
    if not hosts:
        return '<div class="no-data">No hosts found in scan results.</div>'

    cards = []
    for i, host in enumerate(hosts):
        ip         = host.get("ip", "unknown")
        hostnames  = host.get("hostnames", [])
        status     = host.get("status", "unknown")
        os_name    = host.get("os", "Unknown")
        open_count = host.get("open_port_count", 0)
        services   = host.get("services", [])
        mac        = host.get("mac", "")
        mac_vendor = host.get("mac_vendor", "")

        hostname_str = (", ".join(hostnames)) if hostnames else "—"
        mac_str = f"{mac} ({mac_vendor})" if mac else "—"

        svc_rows_html = _service_rows(services)

        card = f"""
<div class="host-card" id="host-{i}">
  <div class="host-header" onclick="toggleHost({i})">
    <div class="host-identity">
      <span class="host-ip">{ip}</span>
      <span class="host-name">{hostname_str}</span>
    </div>
    <div class="host-meta">
      {_status_badge(status)}
      <span class="os-chip">{os_name}</span>
      <span class="port-count">{open_count} open port{"s" if open_count != 1 else ""}</span>
      <span class="toggle-icon" id="icon-{i}">▼</span>
    </div>
  </div>
  <div class="host-body" id="body-{i}">
    <div class="host-info-row">
      <div class="info-item"><span class="info-label">MAC</span><span class="info-val">{mac_str}</span></div>
      <div class="info-item"><span class="info-label">OS</span><span class="info-val">{os_name}</span></div>
      <div class="info-item"><span class="info-label">Status</span><span class="info-val">{status}</span></div>
    </div>
    <table class="port-table">
      <thead>
        <tr>
          <th>Port/Proto</th>
          <th>State</th>
          <th>Service</th>
          <th>Version</th>
          <th>Risk</th>
          <th>CPE</th>
        </tr>
      </thead>
      <tbody>
        {svc_rows_html}
      </tbody>
    </table>
  </div>
</div>"""
        cards.append(card)

    return "\n".join(cards)


def _service_inventory(data: dict[str, Any]) -> str:
    """Build a service frequency bar chart section."""
    freq = data.get("service_frequency", {})
    if not freq:
        return ""

    total = sum(freq.values()) or 1
    items = sorted(freq.items(), key=lambda x: x[1], reverse=True)[:15]
    max_val = items[0][1] if items else 1

    rows = []
    for svc, count in items:
        pct = count / max_val * 100
        rows.append(f"""
    <div class="bar-row">
      <span class="bar-label">{svc}</span>
      <div class="bar-track">
        <div class="bar-fill" style="width:{pct:.1f}%"></div>
      </div>
      <span class="bar-count">{count}</span>
    </div>""")

    return "\n".join(rows)


def _risk_donut(risk_breakdown: dict[str, int]) -> str:
    """Generate SVG donut chart for risk breakdown."""
    total = sum(risk_breakdown.values()) or 1
    colors = {
        "CRITICAL": "#ff2d2d",
        "HIGH":     "#ff6b2b",
        "MEDIUM":   "#f59e0b",
        "LOW":      "#10b981",
        "INFO":     "#3b82f6",
    }
    # Build conic-gradient string
    segments = []
    cumulative = 0
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = risk_breakdown.get(level, 0)
        pct   = count / total * 100
        color = colors[level]
        segments.append(f"{color} {cumulative:.1f}% {cumulative + pct:.1f}%")
        cumulative += pct

    gradient = ", ".join(segments)
    legend_items = "".join(
        f'<div class="legend-item"><span class="legend-dot" style="background:{colors[l]}"></span>'
        f'{l}: <strong>{risk_breakdown.get(l,0)}</strong></div>'
        for l in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
    )
    return f"""
<div class="donut-wrap">
  <div class="donut" style="background: conic-gradient({gradient})">
    <div class="donut-hole">
      <span class="donut-total">{total}</span>
      <span class="donut-label">ports</span>
    </div>
  </div>
  <div class="legend">{legend_items}</div>
</div>"""


# ─── HTML Template ────────────────────────────────────────────────────────────

HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<meta name="description" content="VulnPrioritizer Network Vulnerability Report — {scan_ts}"/>
<title>{title}</title>
<style>
/* ── Reset & Base ── */
*, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
:root {{
  --bg:        #0d1117;
  --surface:   #161b22;
  --surface2:  #21262d;
  --border:    #30363d;
  --accent:    #58a6ff;
  --accent2:   #7c3aed;
  --text:      #e6edf3;
  --text-muted:#8b949e;
  --green:     #3fb950;
  --red:       #f85149;
  --yellow:    #d29922;
  --radius:    10px;
  --shadow:    0 4px 24px rgba(0,0,0,0.4);
  --transition:0.25s ease;
  font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
}}
body {{
  background: var(--bg);
  color: var(--text);
  min-height: 100vh;
  line-height: 1.6;
}}
a {{ color: var(--accent); text-decoration: none; }}
code {{ font-family: 'Cascadia Code', 'Fira Code', monospace; font-size: 0.88em; color: var(--accent); }}

/* ── Layout ── */
.container {{ max-width: 1280px; margin: 0 auto; padding: 0 24px 60px; }}

/* ── Header ── */
.site-header {{
  background: linear-gradient(135deg, #0d1117 0%, #1a1f2e 50%, #0d1117 100%);
  border-bottom: 1px solid var(--border);
  padding: 32px 0 28px;
  position: relative;
  overflow: hidden;
}}
.site-header::before {{
  content: '';
  position: absolute; inset: 0;
  background: radial-gradient(ellipse 80% 60% at 50% -20%, rgba(88,166,255,0.12) 0%, transparent 70%);
}}
.header-inner {{
  max-width: 1280px; margin: 0 auto; padding: 0 24px;
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  position: relative;
}}
.logo-block {{ display: flex; align-items: center; gap: 14px; }}
.logo-icon {{
  width: 48px; height: 48px; border-radius: 12px;
  background: linear-gradient(135deg, var(--accent), var(--accent2));
  display: flex; align-items: center; justify-content: center;
  font-size: 22px; box-shadow: 0 0 20px rgba(88,166,255,0.3);
}}
.logo-text h1 {{ font-size: 1.5rem; font-weight: 700; letter-spacing: -0.5px; }}
.logo-text p  {{ font-size: 0.82rem; color: var(--text-muted); margin-top: 2px; }}
.header-meta {{ text-align: right; font-size: 0.82rem; color: var(--text-muted); line-height: 1.8; }}
.header-meta strong {{ color: var(--text); }}

/* ── Section titles ── */
.section-title {{
  font-size: 1.1rem; font-weight: 600; color: var(--text);
  display: flex; align-items: center; gap: 8px;
  margin-bottom: 20px; padding-bottom: 10px;
  border-bottom: 1px solid var(--border);
}}
.section-title span {{ font-size: 1.2rem; }}

/* ── Stats cards ── */
.stats-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 16px;
  margin: 32px 0;
}}
.stat-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px 24px;
  transition: transform var(--transition), box-shadow var(--transition);
  position: relative; overflow: hidden;
}}
.stat-card:hover {{ transform: translateY(-3px); box-shadow: var(--shadow); }}
.stat-card::before {{
  content: '';
  position: absolute; top: 0; left: 0; right: 0; height: 3px;
  background: var(--card-accent, var(--accent));
}}
.stat-card.card-hosts  {{ --card-accent: #58a6ff; }}
.stat-card.card-up     {{ --card-accent: #3fb950; }}
.stat-card.card-ports  {{ --card-accent: #f85149; }}
.stat-card.card-svcs   {{ --card-accent: #d29922; }}
.stat-card.card-crit   {{ --card-accent: #ff2d2d; }}
.stat-icon {{ font-size: 1.6rem; margin-bottom: 10px; }}
.stat-value {{ font-size: 2.2rem; font-weight: 700; line-height: 1; }}
.stat-label {{ font-size: 0.78rem; color: var(--text-muted); margin-top: 6px; text-transform: uppercase; letter-spacing: 0.5px; }}

/* ── Charts row ── */
.charts-row {{
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
  margin-bottom: 32px;
}}
@media (max-width: 768px) {{ .charts-row {{ grid-template-columns: 1fr; }} }}

.chart-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px 24px;
}}

/* Donut chart */
.donut-wrap {{ display: flex; align-items: center; gap: 24px; flex-wrap: wrap; }}
.donut {{
  width: 140px; height: 140px; border-radius: 50%;
  position: relative; flex-shrink: 0;
  box-shadow: 0 0 0 1px var(--border);
}}
.donut-hole {{
  position: absolute; inset: 24px;
  background: var(--surface);
  border-radius: 50%;
  display: flex; flex-direction: column;
  align-items: center; justify-content: center;
}}
.donut-total {{ font-size: 1.4rem; font-weight: 700; line-height: 1; }}
.donut-label {{ font-size: 0.7rem; color: var(--text-muted); margin-top: 2px; }}
.legend {{ display: flex; flex-direction: column; gap: 8px; }}
.legend-item {{ display: flex; align-items: center; gap: 8px; font-size: 0.82rem; }}
.legend-dot {{ width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }}

/* Bar chart */
.bar-row {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }}
.bar-label {{ width: 90px; font-size: 0.78rem; color: var(--text-muted); text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; flex-shrink: 0; }}
.bar-track {{ flex: 1; background: var(--surface2); border-radius: 4px; height: 10px; overflow: hidden; }}
.bar-fill  {{ height: 100%; border-radius: 4px; background: linear-gradient(90deg, var(--accent), var(--accent2)); transition: width 0.8s ease; }}
.bar-count {{ font-size: 0.78rem; color: var(--text-muted); width: 30px; text-align: right; flex-shrink: 0; }}

/* ── Host cards ── */
.hosts-section {{ margin-bottom: 40px; }}
.host-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 12px;
  overflow: hidden;
  transition: border-color var(--transition);
}}
.host-card:hover {{ border-color: var(--accent); }}
.host-header {{
  padding: 16px 20px;
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  cursor: pointer;
  background: var(--surface);
  user-select: none;
}}
.host-header:hover {{ background: var(--surface2); }}
.host-identity {{ display: flex; align-items: center; gap: 12px; }}
.host-ip {{ font-size: 1rem; font-weight: 600; font-family: monospace; }}
.host-name {{ font-size: 0.82rem; color: var(--text-muted); }}
.host-meta {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.toggle-icon {{ font-size: 0.8rem; color: var(--text-muted); transition: transform var(--transition); }}
.toggle-icon.open {{ transform: rotate(180deg); }}
.host-body {{ display: none; border-top: 1px solid var(--border); }}
.host-body.visible {{ display: block; }}
.host-info-row {{
  display: flex; gap: 24px; padding: 14px 20px;
  background: var(--surface2); flex-wrap: wrap;
}}
.info-item {{ display: flex; flex-direction: column; gap: 2px; }}
.info-label {{ font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); }}
.info-val {{ font-size: 0.88rem; font-family: monospace; }}

/* ── Port table ── */
.port-table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 0.86rem;
}}
.port-table th {{
  background: var(--surface2);
  padding: 10px 14px;
  text-align: left;
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--text-muted);
  border-bottom: 1px solid var(--border);
}}
.port-table td {{
  padding: 9px 14px;
  border-bottom: 1px solid rgba(48,54,61,0.5);
}}
.row-open {{ background: rgba(63,185,80,0.04); }}
.row-other {{ opacity: 0.65; }}
.row-open:hover {{ background: rgba(63,185,80,0.08); }}
.version-cell {{ font-size: 0.8rem; color: var(--text-muted); max-width: 220px; }}
.cpe-cell {{ font-size: 0.75rem; color: var(--text-muted); max-width: 200px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
.no-data {{ color: var(--text-muted); font-size: 0.85rem; padding: 12px 0; text-align: center; }}

/* ── Badges ── */
.badge {{
  display: inline-block; padding: 2px 8px; border-radius: 20px;
  font-size: 0.7rem; font-weight: 700; letter-spacing: 0.5px;
  text-transform: uppercase;
}}
.risk-critical {{ background: #ff2d2d22; color: #ff2d2d; border: 1px solid #ff2d2d44; }}
.risk-high     {{ background: #ff6b2b22; color: #ff6b2b; border: 1px solid #ff6b2b44; }}
.risk-medium   {{ background: #f59e0b22; color: #f59e0b; border: 1px solid #f59e0b44; }}
.risk-low      {{ background: #10b98122; color: #10b981; border: 1px solid #10b98144; }}
.risk-info     {{ background: #3b82f622; color: #3b82f6; border: 1px solid #3b82f644; }}

.status-badge {{
  display: inline-flex; align-items: center; gap: 4px;
  padding: 3px 10px; border-radius: 20px;
  font-size: 0.72rem; font-weight: 600;
}}
.status-up   {{ background: rgba(63,185,80,0.15); color: #3fb950; border: 1px solid rgba(63,185,80,0.3); }}
.status-down {{ background: rgba(248,81,73,0.15); color: #f85149; border: 1px solid rgba(248,81,73,0.3); }}

.os-chip {{
  display: inline-block; padding: 2px 10px; border-radius: 20px;
  font-size: 0.72rem; background: var(--surface2); border: 1px solid var(--border);
  color: var(--text-muted);
}}
.port-count {{
  font-size: 0.72rem; color: var(--text-muted);
  background: var(--surface2); padding: 2px 10px;
  border-radius: 20px; border: 1px solid var(--border);
}}

/* ── Filter bar ── */
.filter-bar {{
  display: flex; gap: 10px; margin-bottom: 20px; flex-wrap: wrap; align-items: center;
}}
.filter-bar input {{
  flex: 1; min-width: 200px;
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 9px 14px;
  color: var(--text); font-size: 0.88rem;
  outline: none; transition: border-color var(--transition);
}}
.filter-bar input:focus {{ border-color: var(--accent); }}
.filter-bar select {{
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 9px 14px;
  color: var(--text); font-size: 0.88rem; cursor: pointer;
  outline: none;
}}
.btn {{
  padding: 9px 18px; border-radius: var(--radius);
  border: 1px solid var(--border);
  background: var(--surface2); color: var(--text);
  font-size: 0.84rem; cursor: pointer;
  transition: background var(--transition), border-color var(--transition);
}}
.btn:hover {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
.btn-primary {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
.btn-primary:hover {{ background: #79bbff; }}

/* ── Footer ── */
.site-footer {{
  border-top: 1px solid var(--border);
  padding: 24px;
  text-align: center;
  font-size: 0.78rem;
  color: var(--text-muted);
  margin-top: 40px;
}}

/* ── Scrollbar ── */
::-webkit-scrollbar {{ width: 6px; height: 6px; }}
::-webkit-scrollbar-track {{ background: var(--bg); }}
::-webkit-scrollbar-thumb {{ background: var(--border); border-radius: 3px; }}

/* ── Animations ── */
@keyframes fadeIn {{ from {{ opacity:0; transform:translateY(8px); }} to {{ opacity:1; transform:translateY(0); }} }}
.stat-card {{ animation: fadeIn 0.4s ease both; }}
.stat-card:nth-child(2) {{ animation-delay: 0.05s; }}
.stat-card:nth-child(3) {{ animation-delay: 0.10s; }}
.stat-card:nth-child(4) {{ animation-delay: 0.15s; }}
.stat-card:nth-child(5) {{ animation-delay: 0.20s; }}

/* Print */
@media print {{
  .site-header {{ background: none !important; }}
  .host-body {{ display: block !important; }}
  .filter-bar {{ display: none; }}
}}
</style>
</head>
<body>

<!-- ── Header ── -->
<header class="site-header">
  <div class="header-inner">
    <div class="logo-block">
      <div class="logo-icon">🔍</div>
      <div class="logo-text">
        <h1>VulnPrioritizer</h1>
        <p>Network Vulnerability Scanner &amp; Report Generator</p>
      </div>
    </div>
    <div class="header-meta">
      <div><strong>Scan Time:</strong> {scan_ts}</div>
      <div><strong>Generator:</strong> VulnPrioritizer v1.0</div>
      <div><strong>Report ID:</strong> {report_id}</div>
    </div>
  </div>
</header>

<!-- ── Main content ── -->
<main class="container">

  <!-- Stats Cards -->
  <div class="stats-grid">
    <div class="stat-card card-hosts">
      <div class="stat-icon">🖥️</div>
      <div class="stat-value">{total_hosts}</div>
      <div class="stat-label">Total Hosts</div>
    </div>
    <div class="stat-card card-up">
      <div class="stat-icon">🟢</div>
      <div class="stat-value">{hosts_up}</div>
      <div class="stat-label">Hosts Online</div>
    </div>
    <div class="stat-card card-ports">
      <div class="stat-icon">🔓</div>
      <div class="stat-value">{total_open_ports}</div>
      <div class="stat-label">Open Ports</div>
    </div>
    <div class="stat-card card-svcs">
      <div class="stat-icon">⚙️</div>
      <div class="stat-value">{unique_services}</div>
      <div class="stat-label">Unique Services</div>
    </div>
    <div class="stat-card card-crit">
      <div class="stat-icon">🚨</div>
      <div class="stat-value">{critical_count}</div>
      <div class="stat-label">Critical Ports</div>
    </div>
  </div>

  <!-- Charts row -->
  <div class="charts-row">
    <div class="chart-card">
      <div class="section-title"><span>🎯</span> Risk Breakdown</div>
      {donut_chart}
    </div>
    <div class="chart-card">
      <div class="section-title"><span>📊</span> Top Services</div>
      {service_bars}
    </div>
  </div>

  <!-- Host results -->
  <section class="hosts-section">
    <div class="section-title"><span>🖥️</span> Host Findings</div>

    <div class="filter-bar">
      <input type="text" id="filter-input" placeholder="🔍 Filter by IP, hostname, service, port…" oninput="filterHosts()"/>
      <select id="filter-status" onchange="filterHosts()">
        <option value="">All statuses</option>
        <option value="up">Online only</option>
        <option value="down">Offline only</option>
      </select>
      <button class="btn" onclick="expandAll()">Expand All</button>
      <button class="btn" onclick="collapseAll()">Collapse All</button>
    </div>

    <div id="host-list">
      {host_cards}
    </div>
  </section>

</main>

<footer class="site-footer">
  Generated by <strong>VulnPrioritizer v1.0</strong> &mdash; {scan_ts} &mdash;
  For security use only. Handle findings responsibly.
</footer>

<script>
// ── Toggle host card ────────────────────────────────────────────────────────
function toggleHost(i) {{
  const body = document.getElementById('body-' + i);
  const icon = document.getElementById('icon-' + i);
  if (!body) return;
  const isOpen = body.classList.contains('visible');
  body.classList.toggle('visible', !isOpen);
  icon.classList.toggle('open', !isOpen);
}}

function expandAll() {{
  document.querySelectorAll('.host-body').forEach(b => b.classList.add('visible'));
  document.querySelectorAll('.toggle-icon').forEach(i => i.classList.add('open'));
}}
function collapseAll() {{
  document.querySelectorAll('.host-body').forEach(b => b.classList.remove('visible'));
  document.querySelectorAll('.toggle-icon').forEach(i => i.classList.remove('open'));
}}

// ── Live filter ─────────────────────────────────────────────────────────────
function filterHosts() {{
  const query  = document.getElementById('filter-input').value.toLowerCase();
  const status = document.getElementById('filter-status').value.toLowerCase();
  document.querySelectorAll('.host-card').forEach(card => {{
    const text   = card.textContent.toLowerCase();
    const hasStatus = !status || text.includes(status);
    const hasQuery  = !query  || text.includes(query);
    card.style.display = (hasStatus && hasQuery) ? '' : 'none';
  }});
}}

// ── Animate bars on load ─────────────────────────────────────────────────────
window.addEventListener('load', () => {{
  document.querySelectorAll('.bar-fill').forEach(bar => {{
    const w = bar.style.width;
    bar.style.width = '0';
    setTimeout(() => {{ bar.style.width = w; }}, 200);
  }});
}});
</script>
</body>
</html>
"""


def write_html_report(data: dict[str, Any], output_path: Path, title: str) -> None:
    """Render the full HTML report from template."""
    stats     = data
    hosts     = data.get("hosts", [])
    scan_ts   = data.get("scan_timestamp", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    risk_bd   = data.get("risk_breakdown", {})

    report_id = f"VPR-{scan_ts[:10].replace('-', '')}"

    html = HTML_TEMPLATE.format(
        title           = title,
        scan_ts         = scan_ts,
        report_id       = report_id,
        total_hosts     = stats.get("total_hosts_scanned", 0),
        hosts_up        = stats.get("hosts_up", 0),
        total_open_ports= stats.get("total_open_ports", 0),
        unique_services = stats.get("unique_services", 0),
        critical_count  = risk_bd.get("CRITICAL", 0),
        donut_chart     = _risk_donut(risk_bd),
        service_bars    = _service_inventory(data),
        host_cards      = _host_cards(hosts),
    )

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    log.info("HTML report → %s", output_path)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="VulnPrioritizer: Generate HTML, JSON, and CSV reports from scan JSON",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--input",      required=True,            help="Input JSON from parse_nmap.py")
    parser.add_argument("--output-dir", default="reports",        help="Output directory")
    parser.add_argument("--timestamp",  default=None,             help="Timestamp string for filenames")
    parser.add_argument("--title",      default="VulnPrioritizer Report", help="HTML report title")
    args = parser.parse_args()

    input_path  = Path(args.input)
    output_dir  = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if not input_path.is_file():
        log.error("Input JSON not found: %s", input_path)
        sys.exit(1)

    log.info("Reading: %s", input_path)
    with open(input_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    ts = args.timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")

    # JSON report
    json_out = output_dir / "report.json"
    write_json_report(data, json_out)

    # HTML report
    html_out = output_dir / "report.html"
    write_html_report(data, html_out, args.title)

    # CSV report
    csv_out = output_dir / "report.csv"
    write_csv_report(data, csv_out)

    log.info("All reports written to: %s", output_dir)
    log.info("  ✓ JSON  → %s", json_out.name)
    log.info("  ✓ HTML  → %s", html_out.name)
    log.info("  ✓ CSV   → %s", csv_out.name)


if __name__ == "__main__":
    main()
