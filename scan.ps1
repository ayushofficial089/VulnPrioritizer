# =============================================================================
# VulnPrioritizer - scan.ps1
# Windows-native PowerShell wrapper for running the full scan pipeline.
#
# Usage:
#   .\scan.ps1 [-Targets targets.txt] [-Output reports] [-Ports "--top-ports 100"] [-Timeout 30]
#
# Requirements:
#   - Nmap installed and in PATH (https://nmap.org/download#windows)
#   - Python 3 installed and in PATH
# =============================================================================

param(
    [string]$Targets = "targets.txt",
    [string]$Output  = "reports",
    [string]$Ports   = "--top-ports 100",
    [int]   $Timeout = 30,
    [switch]$Verbose
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$TIMESTAMP  = (Get-Date -Format "yyyy-MM-dd_HH-mm-ss")
$DATE_ONLY  = (Get-Date -Format "yyyy-MM-dd")
$UTC_NOW    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$SCRIPT_DIR = $PSScriptRoot
$XML_DIR    = Join-Path $SCRIPT_DIR "scans\xml\$TIMESTAMP"
$LOG_DIR    = Join-Path $Output "scan_logs"
$LOG_FILE   = Join-Path $LOG_DIR "scan_$DATE_ONLY.log"

# ── Colour helpers ────────────────────────────────────────────────────────────
function Write-Info    { param($msg) Write-Host "  [INFO]  $msg"  -ForegroundColor Cyan   }
function Write-Success { param($msg) Write-Host "  [OK]    $msg"  -ForegroundColor Green  }
function Write-Warn    { param($msg) Write-Host "  [WARN]  $msg"  -ForegroundColor Yellow }
function Write-Err     { param($msg) Write-Host "  [ERROR] $msg"  -ForegroundColor Red    }

function Write-Banner {
    Write-Host ""
    Write-Host "  ╔══════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "  ║        VulnPrioritizer  v1.0            ║" -ForegroundColor Cyan
    Write-Host "  ║   Network Scanner & Report Generator    ║" -ForegroundColor Cyan
    Write-Host "  ╚══════════════════════════════════════════╝" -ForegroundColor Cyan
    Write-Host ""
}

# ── Pre-flight checks ─────────────────────────────────────────────────────────
Write-Banner

$nmapPath = Get-Command nmap -ErrorAction SilentlyContinue
if (-not $nmapPath) {
    Write-Err "Nmap is not installed or not in PATH."
    Write-Err "Download from: https://nmap.org/download#windows"
    Write-Err "After install, re-open PowerShell so PATH is refreshed."
    exit 1
}
$nmapVer = (nmap --version | Select-Object -First 1)
Write-Info "Nmap found: $nmapVer"

$pyPath = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyPath) {
    Write-Err "Python is not installed or not in PATH."
    Write-Err "Download from: https://python.org/downloads"
    exit 1
}
$pyVer = (python --version 2>&1)
Write-Info "Python found: $pyVer"

if (-not (Test-Path $Targets)) {
    Write-Err "Targets file not found: $Targets"
    exit 1
}

# ── Setup directories ─────────────────────────────────────────────────────────
New-Item -ItemType Directory -Force -Path $XML_DIR, $LOG_DIR, $Output | Out-Null

# ── Start logging ─────────────────────────────────────────────────────────────
Start-Transcript -Path $LOG_FILE -Append | Out-Null
Write-Info "Log: $LOG_FILE"
Write-Info "Scan started: $UTC_NOW"

# ── Load targets ──────────────────────────────────────────────────────────────
$allLines = Get-Content $Targets
$targetList = $allLines | Where-Object { $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*$' } | ForEach-Object { $_.Trim() }
$total = $targetList.Count

if ($total -eq 0) {
    Write-Err "No valid targets found in $Targets"
    Stop-Transcript | Out-Null
    exit 1
}
Write-Info "Total targets: $total"

# ── Progress bar function ─────────────────────────────────────────────────────
function Show-Progress {
    param([int]$Current, [int]$Total, [string]$Label)
    $pct = [int](($Current / $Total) * 100)
    Write-Progress -Activity "VulnPrioritizer Scanning" -Status "$Label ($Current/$Total)" -PercentComplete $pct
}

# ── Scan each target ──────────────────────────────────────────────────────────
Write-Host ""
Write-Info "Starting scans..."
Write-Host ""

$scanned = 0
$failed  = 0
$failedList = @()

foreach ($target in $targetList) {
    if ([string]::IsNullOrWhiteSpace($target)) { continue }

    $safeName = $target -replace '[/.:*]', '_'
    $xmlOut   = Join-Path $XML_DIR "$safeName.xml"

    Show-Progress -Current $scanned -Total $total -Label $target

    # Build nmap args
    $nmapArgs = @("-sV", "--host-timeout", "${Timeout}s")

    if ($Ports -match "^--top-ports") {
        $nmapArgs += $Ports.Split(" ")
    } else {
        $nmapArgs += @("-p", $Ports)
    }

    $nmapArgs += @("-oX", $xmlOut, $target)

    if ($Verbose) { Write-Info "nmap $($nmapArgs -join ' ')" }

    try {
        $proc = Start-Process -FilePath "nmap" -ArgumentList $nmapArgs `
            -Wait -PassThru -NoNewWindow `
            -RedirectStandardOutput "$env:TEMP\nmap_stdout.tmp" `
            -RedirectStandardError  "$env:TEMP\nmap_stderr.tmp"

        if ($proc.ExitCode -eq 0) {
            $scanned++
            if ($Verbose) { Write-Success "Completed: $target" }
        } else {
            throw "Exit code $($proc.ExitCode)"
        }
    } catch {
        $failed++
        $failedList += $target
        Write-Warn "Failed: $target — $_"
        # Write placeholder XML
        @"
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="scan failed" start="0" version="0.0">
  <host><status state="down" reason="scan-failed"/><address addr="$target" addrtype="ipv4"/></host>
</nmaprun>
"@ | Set-Content $xmlOut -Encoding UTF8
    }
}

Write-Progress -Activity "VulnPrioritizer Scanning" -Completed
Write-Host ""
Write-Success "Scans complete: $scanned/$total succeeded, $failed failed"

if ($failedList.Count -gt 0) {
    Write-Warn "Failed targets:"
    $failedList | ForEach-Object { Write-Warn "  - $_" }
}

# ── Parse XML → JSON ──────────────────────────────────────────────────────────
Write-Host ""
Write-Info "Parsing XML results..."
$parseScript = Join-Path $SCRIPT_DIR "parse_nmap.py"
$jsonOut     = Join-Path $Output "scan_results.json"

python $parseScript --input $XML_DIR --output $jsonOut --timestamp $UTC_NOW
Write-Success "Parsed results → $jsonOut"

# ── Generate Reports ──────────────────────────────────────────────────────────
Write-Host ""
Write-Info "Generating reports..."
$reportScript = Join-Path $SCRIPT_DIR "generate_report.py"

python $reportScript --input $jsonOut --output-dir $Output --timestamp $TIMESTAMP
Write-Success "Reports → $Output\"

# ── Final summary ─────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "  ══════════════════════════════════════════" -ForegroundColor Cyan
Write-Success "VulnPrioritizer scan complete!"
Write-Info   "  Targets   : $total"
Write-Info   "  Successful: $scanned"
Write-Info   "  Failed    : $failed"
Write-Info   "  JSON      : $Output\report.json"
Write-Info   "  HTML      : $Output\report.html"
Write-Info   "  CSV       : $Output\report.csv"
Write-Info   "  Log       : $LOG_FILE"
Write-Host "  ══════════════════════════════════════════" -ForegroundColor Cyan

Stop-Transcript | Out-Null
