@echo off
setlocal

for %%F in (forensic_agent.py forensic_chat.py forensic_dashboard.py forensic_windows.py forensic_intel.py forensic_report.py forensic_snapshots.py forensic_tasks.py forensic_memory.py forensic_integrity.py forensic_guidance.py forensic_osint.py forensic_lateral.py forensic_exfiltration.py forensic_graphics.py forensic_inventory.py forensic_inventory.ps1 forensic_network.ps1 forensic_case.py forensic_elevation.py forensic_search.py forensic_columns.py forensic_profiles.py forensic_events.py forensic_activity_view.py dominicus-logo.png) do if not exist "%~dp0%%F" goto incomplete

set "FORENSIC_PYTHON="
call :check "%~dp0.venv\Scripts\python.exe"
if defined FORENSIC_PYTHON goto run_direct
py -3 -B -c "import sys, tkinter; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 goto run_py

for /d %%D in ("%LocalAppData%\Programs\Python\Python3*") do if not defined FORENSIC_PYTHON call :check "%%~fD\python.exe"
for /d %%D in ("%UserProfile%\AppData\Local\Programs\Python\Python3*") do if not defined FORENSIC_PYTHON call :check "%%~fD\python.exe"
if defined FORENSIC_PYTHON goto run_direct
for /f "delims=" %%P in ('where.exe python.exe 2^>nul') do if not defined FORENSIC_PYTHON call :check "%%P"
if not defined FORENSIC_PYTHON goto missing_python

:run_direct
"%FORENSIC_PYTHON%" -B "%~dp0forensic_agent.py" --chat %*
goto finished

:run_py
py -3 -B "%~dp0forensic_agent.py" --chat %*
goto finished

:check
if not exist "%~1" exit /b 1
if /i "%~1"=="%LocalAppData%\Microsoft\WindowsApps\python.exe" exit /b 1
if /i "%~1"=="%UserProfile%\AppData\Local\Microsoft\WindowsApps\python.exe" exit /b 1
"%~1" -B -c "import sys, tkinter; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 set "FORENSIC_PYTHON=%~1"
exit /b 0

:finished
set "FORENSIC_LAUNCH_STATUS=%errorlevel%"
if "%FORENSIC_LAUNCH_STATUS%"=="0" exit /b 0
echo.
echo Forensic Agent exited with code %FORENSIC_LAUNCH_STATUS%. Review the message above.
pause
exit /b %FORENSIC_LAUNCH_STATUS%

:incomplete
echo Extract the entire Forensic Agent ZIP into one folder and run this launcher from that folder.
pause
exit /b 1

:missing_python
echo A Python 3.11 or newer installation with Tkinter is required to open the chat window.
pause
exit /b 1
