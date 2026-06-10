#!/usr/bin/env python3
"""
VulnPrioritizer - parse_nmap.py
================================
Parses Nmap XML output files into a structured JSON format.

Usage:
    python3 parse_nmap.py --input <xml_file_or_directory> --output <output.json>

Options:
    --input      PATH    Single XML file or directory of XML files  [required]
    --output     PATH    Output JSON file path (default: scan_results.json)
    --timestamp  STR     ISO-8601 timestamp to embed in output
    --verbose            Print detailed parsing info
    --help               Show this help message
"""

import argparse
import json
import logging
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ─── Logging configuration ────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("parse_nmap")


# ─── Port risk classification ─────────────────────────────────────────────────
RISK_MAP: dict[int, str] = {
    21:   "HIGH",    # FTP (unencrypted)
    22:   "MEDIUM",  # SSH (usually OK but exposed)
    23:   "CRITICAL",# Telnet (unencrypted)
    25:   "HIGH",    # SMTP
    53:   "MEDIUM",  # DNS
    80:   "MEDIUM",  # HTTP (unencrypted)
    110:  "HIGH",    # POP3
    111:  "HIGH",    # RPC
    135:  "HIGH",    # MS RPC
    139:  "HIGH",    # NetBIOS
    143:  "MEDIUM",  # IMAP
    443:  "LOW",     # HTTPS
    445:  "CRITICAL",# SMB (EternalBlue target)
    1433: "CRITICAL",# MSSQL
    1521: "CRITICAL",# Oracle DB
    3306: "CRITICAL",# MySQL
    3389: "CRITICAL",# RDP
    5432: "CRITICAL",# PostgreSQL
    5900: "HIGH",    # VNC
    6379: "CRITICAL",# Redis (often unauthenticated)
    8080: "MEDIUM",  # HTTP alt
    8443: "LOW",     # HTTPS alt
    27017:"CRITICAL",# MongoDB
}

def classify_port_risk(port: int) -> str:
    """Return a risk level string for the given port number."""
    return RISK_MAP.get(port, "INFO")


# ─── XML parsing helpers ──────────────────────────────────────────────────────

def parse_address(host_elem: ET.Element) -> dict[str, str]:
    """Extract IP and MAC addresses from a <host> element."""
    addresses: dict[str, str] = {}
    for addr in host_elem.findall("address"):
        addr_type = addr.get("addrtype", "")
        addr_value = addr.get("addr", "")
        if addr_type == "ipv4":
            addresses["ipv4"] = addr_value
        elif addr_type == "ipv6":
            addresses["ipv6"] = addr_value
        elif addr_type == "mac":
            addresses["mac"] = addr_value
            addresses["mac_vendor"] = addr.get("vendor", "Unknown")
    return addresses


def parse_hostnames(host_elem: ET.Element) -> list[str]:
    """Extract all hostnames from a <host> element."""
    names: list[str] = []
    hostnames_elem = host_elem.find("hostnames")
    if hostnames_elem is not None:
        for hn in hostnames_elem.findall("hostname"):
            name = hn.get("name", "").strip()
            if name:
                names.append(name)
    return names


def parse_os(host_elem: ET.Element) -> dict[str, Any]:
    """Extract OS detection info from a <host> element."""
    os_info: dict[str, Any] = {"name": "Unknown", "accuracy": 0, "type": "Unknown", "vendor": "Unknown"}
    os_elem = host_elem.find("os")
    if os_elem is None:
        return os_info

    # Best osmatch by accuracy
    best_match = None
    best_accuracy = 0
    for osmatch in os_elem.findall("osmatch"):
        try:
            acc = int(osmatch.get("accuracy", "0"))
        except ValueError:
            acc = 0
        if acc > best_accuracy:
            best_accuracy = acc
            best_match = osmatch

    if best_match is not None:
        os_info["name"] = best_match.get("name", "Unknown")
        os_info["accuracy"] = best_accuracy
        osclass = best_match.find("osclass")
        if osclass is not None:
            os_info["type"]   = osclass.get("type", "Unknown")
            os_info["vendor"] = osclass.get("vendor", "Unknown")
            os_info["family"] = osclass.get("osfamily", "Unknown")
            os_info["gen"]    = osclass.get("osgen", "Unknown")

    return os_info


def parse_ports(host_elem: ET.Element) -> list[dict[str, Any]]:
    """Extract all port/service info from a <host> element."""
    services: list[dict[str, Any]] = []
    ports_elem = host_elem.find("ports")
    if ports_elem is None:
        return services

    for port_elem in ports_elem.findall("port"):
        try:
            port_num = int(port_elem.get("portid", "0"))
        except ValueError:
            port_num = 0

        protocol = port_elem.get("protocol", "tcp")

        # State
        state_elem = port_elem.find("state")
        state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"
        reason = state_elem.get("reason", "") if state_elem is not None else ""

        # Service
        svc_elem = port_elem.find("service")
        if svc_elem is not None:
            service_name    = svc_elem.get("name", "unknown")
            product         = svc_elem.get("product", "")
            version         = svc_elem.get("version", "")
            extra_info      = svc_elem.get("extrainfo", "")
            tunnel          = svc_elem.get("tunnel", "")
            # Build a clean version string
            version_parts   = filter(None, [product, version, extra_info])
            version_str     = " ".join(version_parts).strip() or "unknown"
            cpe_list        = [cpe.text for cpe in svc_elem.findall("cpe") if cpe.text]
        else:
            service_name = "unknown"
            version_str  = "unknown"
            tunnel       = ""
            reason       = reason
            cpe_list     = []

        service_record: dict[str, Any] = {
            "port":       port_num,
            "protocol":   protocol,
            "state":      state,
            "reason":     reason,
            "service":    service_name,
            "version":    version_str,
            "tunnel":     tunnel,
            "cpe":        cpe_list,
            "risk":       classify_port_risk(port_num),
        }
        services.append(service_record)

    # Sort: open first, then by port number
    services.sort(key=lambda s: (s["state"] != "open", s["port"]))
    return services


def parse_scripts(host_elem: ET.Element) -> list[dict[str, str]]:
    """Extract NSE script results from host-level hostscript elements."""
    scripts: list[dict[str, str]] = []
    hostscript = host_elem.find("hostscript")
    if hostscript is not None:
        for script in hostscript.findall("script"):
            scripts.append({
                "id":     script.get("id", ""),
                "output": script.get("output", "").strip(),
            })
    return scripts


def parse_host(host_elem: ET.Element) -> dict[str, Any] | None:
    """Parse a single <host> XML element into a structured dict."""
    # Status
    status_elem = host_elem.find("status")
    if status_elem is None:
        return None

    state  = status_elem.get("state", "unknown")
    reason = status_elem.get("reason", "")

    # Addresses
    addresses  = parse_address(host_elem)
    ip_address = addresses.get("ipv4") or addresses.get("ipv6", "unknown")

    # Hostnames
    hostnames = parse_hostnames(host_elem)

    # Timing
    start_time = host_elem.get("starttime", "")
    end_time   = host_elem.get("endtime", "")

    # OS
    os_info = parse_os(host_elem)

    # Ports / services
    services = parse_ports(host_elem)
    open_ports = [s for s in services if s["state"] == "open"]

    # Scripts
    script_results = parse_scripts(host_elem)

    host_record: dict[str, Any] = {
        "ip":           ip_address,
        "mac":          addresses.get("mac", ""),
        "mac_vendor":   addresses.get("mac_vendor", ""),
        "hostnames":    hostnames,
        "status":       state,
        "status_reason":reason,
        "os":           os_info["name"],
        "os_details":   os_info,
        "start_time":   start_time,
        "end_time":     end_time,
        "open_port_count": len(open_ports),
        "services":     services,
        "scripts":      script_results,
    }
    return host_record


def parse_xml_file(xml_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Parse a single Nmap XML file.
    Returns (hosts_list, scan_meta).
    """
    hosts: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        log.warning("Malformed XML in %s: %s — skipping", xml_path.name, exc)
        return hosts, meta
    except FileNotFoundError:
        log.warning("File not found: %s — skipping", xml_path)
        return hosts, meta

    if root.tag != "nmaprun":
        log.warning("%s does not appear to be an Nmap XML file — skipping", xml_path.name)
        return hosts, meta

    # Scan-level metadata
    meta = {
        "nmap_version":   root.get("version", ""),
        "nmap_args":      root.get("args", ""),
        "scan_start_str": root.get("startstr", ""),
        "xml_source":     xml_path.name,
    }

    # RunStats
    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        hosts_elem = runstats.find("hosts")
        if finished is not None:
            meta["scan_elapsed_s"] = finished.get("elapsed", "")
            meta["scan_exit"]      = finished.get("exit", "")
        if hosts_elem is not None:
            meta["hosts_up"]   = int(hosts_elem.get("up", 0))
            meta["hosts_down"] = int(hosts_elem.get("down", 0))
            meta["hosts_total"]= int(hosts_elem.get("total", 0))

    # Parse each host
    for host_elem in root.findall("host"):
        parsed = parse_host(host_elem)
        if parsed:
            hosts.append(parsed)

    log.info("  Parsed %s → %d host(s)", xml_path.name, len(hosts))
    return hosts, meta


def parse_all(input_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Parse all XML files from input_path (file or directory).
    Returns (all_hosts, all_scan_metas).
    """
    xml_files: list[Path] = []

    if input_path.is_file():
        xml_files = [input_path]
    elif input_path.is_dir():
        xml_files = sorted(input_path.glob("*.xml"))
        if not xml_files:
            log.error("No XML files found in directory: %s", input_path)
            sys.exit(1)
    else:
        log.error("Input path does not exist: %s", input_path)
        sys.exit(1)

    log.info("Found %d XML file(s) to parse", len(xml_files))

    all_hosts: list[dict[str, Any]] = []
    all_metas: list[dict[str, Any]] = []

    for xml_file in xml_files:
        log.info("Parsing: %s", xml_file.name)
        hosts, meta = parse_xml_file(xml_file)
        all_hosts.extend(hosts)
        if meta:
            all_metas.append(meta)

    return all_hosts, all_metas


# ─── Statistics builder ───────────────────────────────────────────────────────

def compute_stats(hosts: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute aggregate statistics from parsed host list."""
    total_open = 0
    service_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    hosts_up = 0

    for host in hosts:
        if host.get("status") == "up":
            hosts_up += 1
        for svc in host.get("services", []):
            if svc.get("state") == "open":
                total_open += 1
                svc_name = svc.get("service", "unknown")
                service_counts[svc_name] = service_counts.get(svc_name, 0) + 1
                risk = svc.get("risk", "INFO")
                if risk in risk_counts:
                    risk_counts[risk] += 1

    top_services = sorted(service_counts.items(), key=lambda x: x[1], reverse=True)

    return {
        "total_hosts_scanned": len(hosts),
        "hosts_up":            hosts_up,
        "hosts_down":          len(hosts) - hosts_up,
        "total_open_ports":    total_open,
        "unique_services":     len(service_counts),
        "service_frequency":   dict(top_services[:20]),
        "risk_breakdown":      risk_counts,
    }


# ─── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="VulnPrioritizer: Parse Nmap XML output to structured JSON",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--input",     required=True, help="XML file or directory of XML files")
    parser.add_argument("--output",    default="scan_results.json", help="Output JSON file")
    parser.add_argument("--timestamp", default=None,  help="ISO-8601 scan timestamp")
    parser.add_argument("--verbose",   action="store_true", help="Verbose logging")
    args = parser.parse_args()

    if args.verbose:
        log.setLevel(logging.DEBUG)

    input_path  = Path(args.input)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    scan_ts = args.timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    log.info("VulnPrioritizer Parser starting...")
    log.info("Input  : %s", input_path)
    log.info("Output : %s", output_path)

    # Parse
    all_hosts, scan_metas = parse_all(input_path)

    # Stats
    stats = compute_stats(all_hosts)

    # Assemble final document
    output_doc: dict[str, Any] = {
        "scan_timestamp":       scan_ts,
        "generator":            "VulnPrioritizer v1.0",
        **stats,
        "scan_metadata":        scan_metas,
        "hosts":                all_hosts,
    }

    # Write JSON
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(output_doc, fh, indent=2, ensure_ascii=False)

    log.info("Done. Parsed %d host(s), %d open port(s) → %s",
             stats["total_hosts_scanned"], stats["total_open_ports"], output_path)


if __name__ == "__main__":
    main()
