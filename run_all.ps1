# AI-DevSecOps Single Command Execution Script (PowerShell)
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  AI-DevSecOps Automated Pipeline Runner" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan

if (Test-Path ".\.venv\Scripts\Activate.ps1") {
    & ".\.venv\Scripts\Activate.ps1"
}

python scripts\run_pipeline.py @args

