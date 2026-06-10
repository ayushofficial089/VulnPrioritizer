#!/usr/bin/env bash
# =============================================================================
# VulnPrioritizer - scan.sh
# Orchestrates Nmap scans against targets in a file, then calls the Python
# parsing and report-generation scripts.
#
# Usage:
#   bash scan.sh [OPTIONS] [targets_file]
#
# Options:
#   -t  FILE      Target file (default: targets.txt)
#   -o  DIR       Output directory (default: reports/)
#   -p  PORTS     Port range or --top-ports N (default: --top-ports 100)
#   -T  TIMEOUT   Per-host timeout in seconds (default: 30)
#   -v            Verbose mode
#   -h            Show this help
#
# Examples:
#   bash scan.sh
#   bash scan.sh -t my_targets.txt -o my_reports/ -p "1-1000"
# =============================================================================

set -euo pipefail

# ─── Colour helpers ───────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
success() { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
error()   { echo -e "${RED}[ERROR]${RESET} $*" >&2; }
banner()  { echo -e "\n${BOLD}${CYAN}$*${RESET}\n"; }

# ─── Default configuration ────────────────────────────────────────────────────
TARGETS_FILE="targets.txt"
OUTPUT_DIR="reports"
PORT_SPEC="--top-ports 100"
HOST_TIMEOUT=30
VERBOSE=false
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
DATE_ONLY=$(date +"%Y-%m-%d")
XML_DIR="${SCRIPT_DIR}/scans/xml/${TIMESTAMP}"
LOG_DIR="${OUTPUT_DIR}/scan_logs"
LOG_FILE="${LOG_DIR}/scan_${DATE_ONLY}.log"

# ─── Parse arguments ──────────────────────────────────────────────────────────
usage() {
  grep '^#' "$0" | grep -v '#!/' | sed 's/^# \{0,1\}//'
  exit 0
}

while getopts ":t:o:p:T:vh" opt; do
  case $opt in
    t) TARGETS_FILE="$OPTARG" ;;
    o) OUTPUT_DIR="$OPTARG"   ;;
    p) PORT_SPEC="$OPTARG"    ;;
    T) HOST_TIMEOUT="$OPTARG" ;;
    v) VERBOSE=true            ;;
    h) usage                   ;;
    :) error "Option -$OPTARG requires an argument."; exit 1 ;;
    \?) error "Unknown option: -$OPTARG"; exit 1 ;;
  esac
done
shift $((OPTIND - 1))
# Positional override for targets file
[[ $# -gt 0 ]] && TARGETS_FILE="$1"

# ─── Pre-flight checks ────────────────────────────────────────────────────────
banner "╔══════════════════════════════════════════╗"
banner "║        VulnPrioritizer  v1.0            ║"
banner "║   Network Scanner & Report Generator    ║"
banner "╚══════════════════════════════════════════╝"

# Check Nmap
if ! command -v nmap &>/dev/null; then
  error "Nmap is not installed or not in PATH."
  error "Install it from: https://nmap.org/download"
  error "  Linux:  sudo apt install nmap"
  error "  macOS:  brew install nmap"
  exit 1
fi
NMAP_VERSION=$(nmap --version | head -1)
info "Nmap found: ${NMAP_VERSION}"

# Check Python
if ! command -v python3 &>/dev/null; then
  error "Python 3 is not installed or not in PATH."
  exit 1
fi
info "Python found: $(python3 --version)"

# Check targets file
if [[ ! -f "$TARGETS_FILE" ]]; then
  error "Targets file not found: $TARGETS_FILE"
  exit 1
fi

# ─── Setup directories ────────────────────────────────────────────────────────
mkdir -p "$XML_DIR" "$LOG_DIR" "${OUTPUT_DIR}"

# ─── Logging setup ────────────────────────────────────────────────────────────
exec > >(tee -a "$LOG_FILE") 2>&1
info "Log file: ${LOG_FILE}"
info "Scan started at: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
info "Targets file: ${TARGETS_FILE}"

# ─── Read and filter targets ──────────────────────────────────────────────────
mapfile -t TARGETS < <(grep -v '^\s*#' "$TARGETS_FILE" | grep -v '^\s*$')
TOTAL=${#TARGETS[@]}

if [[ $TOTAL -eq 0 ]]; then
  error "No valid targets found in ${TARGETS_FILE}"
  exit 1
fi
info "Total targets loaded: ${TOTAL}"

# ─── Progress bar helper ──────────────────────────────────────────────────────
progress_bar() {
  local current=$1 total=$2 label=${3:-""}
  local pct=$(( current * 100 / total ))
  local filled=$(( pct / 5 ))
  local bar=""
  for ((i=0; i<filled; i++));  do bar+="█"; done
  for ((i=filled; i<20; i++)); do bar+="░"; done
  printf "\r  ${CYAN}[${bar}]${RESET} %3d%% (%d/%d) %s " "$pct" "$current" "$total" "$label"
}

# ─── Scan each target ─────────────────────────────────────────────────────────
echo ""
info "Starting scans..."
echo ""

SCANNED=0
FAILED=0
FAILED_TARGETS=()

for TARGET in "${TARGETS[@]}"; do
  TARGET=$(echo "$TARGET" | xargs)   # trim whitespace
  [[ -z "$TARGET" ]] && continue

  SAFE_NAME=$(echo "$TARGET" | tr '/.:' '_')
  XML_OUT="${XML_DIR}/${SAFE_NAME}.xml"

  progress_bar "$SCANNED" "$TOTAL" "$TARGET"

  # Build nmap command
  NMAP_CMD="nmap -sV --host-timeout ${HOST_TIMEOUT}s"

  # Port specification
  if [[ "$PORT_SPEC" == --top-ports* ]]; then
    NMAP_CMD+=" ${PORT_SPEC}"
  else
    NMAP_CMD+=" -p ${PORT_SPEC}"
  fi

  # OS detection (requires root; attempt gracefully)
  if [[ $EUID -eq 0 ]]; then
    NMAP_CMD+=" -O"
  fi

  NMAP_CMD+=" -oX ${XML_OUT} ${TARGET}"

  [[ "$VERBOSE" == true ]] && info "Running: ${NMAP_CMD}"

  # Execute scan with timeout
  if timeout $(( HOST_TIMEOUT * 3 )) bash -c "$NMAP_CMD" &>/dev/null; then
    SCANNED=$(( SCANNED + 1 ))
    [[ "$VERBOSE" == true ]] && success "Completed: ${TARGET}"
  else
    EXIT_CODE=$?
    FAILED=$(( FAILED + 1 ))
    FAILED_TARGETS+=("$TARGET")
    warn "Failed to scan ${TARGET} (exit code: ${EXIT_CODE})"
    # Write a minimal XML placeholder so parsing still proceeds
    cat > "$XML_OUT" <<EOFXML
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="scan failed" start="$(date +%s)" version="0.0">
  <host><status state="down" reason="scan-failed"/><address addr="${TARGET}" addrtype="ipv4"/></host>
</nmaprun>
EOFXML
  fi

  progress_bar "$SCANNED" "$TOTAL" "Done"
done

echo ""
echo ""

# ─── Scan summary ─────────────────────────────────────────────────────────────
success "Scanning complete: ${SCANNED}/${TOTAL} succeeded, ${FAILED} failed"
if [[ ${#FAILED_TARGETS[@]} -gt 0 ]]; then
  warn "Failed targets:"
  for t in "${FAILED_TARGETS[@]}"; do warn "  - $t"; done
fi

# ─── Parse XML → JSON ─────────────────────────────────────────────────────────
echo ""
info "Parsing XML results..."
PARSE_SCRIPT="${SCRIPT_DIR}/parse_nmap.py"
JSON_OUT="${OUTPUT_DIR}/scan_results.json"

if [[ -f "$PARSE_SCRIPT" ]]; then
  python3 "$PARSE_SCRIPT" \
    --input "$XML_DIR" \
    --output "$JSON_OUT" \
    --timestamp "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  success "Parsed results saved to: ${JSON_OUT}"
else
  error "parse_nmap.py not found at: ${PARSE_SCRIPT}"
  exit 1
fi

# ─── Generate Reports ─────────────────────────────────────────────────────────
echo ""
info "Generating reports..."
REPORT_SCRIPT="${SCRIPT_DIR}/generate_report.py"

if [[ -f "$REPORT_SCRIPT" ]]; then
  python3 "$REPORT_SCRIPT" \
    --input "$JSON_OUT" \
    --output-dir "$OUTPUT_DIR" \
    --timestamp "$TIMESTAMP"
  success "Reports saved to: ${OUTPUT_DIR}/"
else
  error "generate_report.py not found at: ${REPORT_SCRIPT}"
  exit 1
fi

# ─── Final summary ────────────────────────────────────────────────────────────
echo ""
banner "═══════════════════════════════════════════"
success "VulnPrioritizer scan complete!"
info  "  Targets scanned : ${TOTAL}"
info  "  Successful      : ${SCANNED}"
info  "  Failed          : ${FAILED}"
info  "  JSON report     : ${OUTPUT_DIR}/report.json"
info  "  HTML report     : ${OUTPUT_DIR}/report.html"
info  "  CSV report      : ${OUTPUT_DIR}/report.csv"
info  "  Log file        : ${LOG_FILE}"
banner "═══════════════════════════════════════════"
info "Scan ended at: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
