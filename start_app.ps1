# ============================================================================
#  AI-DevSecOps - Start the automated scan platform (backend + dashboard UI)
#
#  Usage:   .\start_app.ps1
#
#  Opens two PowerShell windows:
#    1. FastAPI backend  -> http://localhost:8000  (API docs at /docs)
#    2. React dashboard  -> http://localhost:5173
#
#  Once both are up, open http://localhost:5173, paste a Git repository URL
#  and press "Clone & Start Scanning". No other commands are needed.
# ============================================================================

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  AI-DevSecOps - Automated Repository Scan Platform" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# Resolve the Python interpreter (prefer the project virtual environment)
# ---------------------------------------------------------------------------
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "[!] .venv not found - falling back to the system 'python'." -ForegroundColor Yellow
    $python = "python"
}

# ---------------------------------------------------------------------------
# Pre-flight checks (informational only - the app degrades gracefully)
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "[*] Checking the scan toolchain..." -ForegroundColor Cyan

if (Get-Command git -ErrorAction SilentlyContinue) {
    Write-Host "    [OK]   git            - repository cloning enabled" -ForegroundColor Green
} else {
    Write-Host "    [FAIL] git            - REQUIRED: install Git before scanning" -ForegroundColor Red
}

if (Get-Command npm -ErrorAction SilentlyContinue) {
    Write-Host "    [OK]   npm            - npm audit (SCA) runs natively" -ForegroundColor Green
} else {
    Write-Host "    [WARN] npm            - npm audit will be skipped" -ForegroundColor Yellow
}

$dockerOk = $false
if (Get-Command docker -ErrorAction SilentlyContinue) {
    try {
        docker info --format '{{.ServerVersion}}' 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $dockerOk = $true }
    } catch { }
}
if ($dockerOk) {
    Write-Host "    [OK]   docker         - Semgrep, Trivy and TruffleHog enabled" -ForegroundColor Green
} else {
    Write-Host "    [WARN] docker         - start Docker Desktop for Semgrep/Trivy/TruffleHog" -ForegroundColor Yellow
}

if (-not (Test-Path (Join-Path $root "frontend\node_modules"))) {
    Write-Host ""
    Write-Host "[*] Installing frontend dependencies (first run only)..." -ForegroundColor Cyan
    Push-Location (Join-Path $root "frontend")
    npm install
    Pop-Location
}

# ---------------------------------------------------------------------------
# Launch backend and frontend
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "[*] Starting FastAPI backend on http://localhost:8000 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "Set-Location '$root'; & '$python' -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload"
)

Start-Sleep -Seconds 4

Write-Host "[*] Starting React dashboard on http://localhost:5173 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "Set-Location '$root\frontend'; npm run dev"
)

Write-Host ""
Write-Host "============================================================================" -ForegroundColor Green
Write-Host "  Dashboard : http://localhost:5173" -ForegroundColor Green
Write-Host "  API docs  : http://localhost:8000/docs" -ForegroundColor Green
Write-Host "============================================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  Open the dashboard, paste a Git repository URL, and press" -ForegroundColor White
Write-Host "  'Clone & Start Scanning'. Everything else is automatic." -ForegroundColor White
Write-Host ""
