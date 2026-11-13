@echo off
REM AI-DevSecOps Single Command Execution Script (Windows Batch)
echo ============================================================================
echo   AI-DevSecOps Automated Pipeline Runner
echo ============================================================================

IF EXIST .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
)

python scripts\run_pipeline.py %*

