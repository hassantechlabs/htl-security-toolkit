@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
  py -3 htl_security_toolkit.py %*
  if errorlevel 1 pause
  exit /b
)
where python >nul 2>nul
if not errorlevel 1 (
  python htl_security_toolkit.py %*
  if errorlevel 1 pause
  exit /b
)
echo Python 3.10 or newer is required.
pause
