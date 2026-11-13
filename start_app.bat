@echo off
REM ==========================================================================
REM  AI-DevSecOps - Start the automated scan platform (backend + dashboard UI)
REM
REM  Dashboard : http://localhost:5173
REM  API docs  : http://localhost:8000/docs
REM ==========================================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_app.ps1" %*
