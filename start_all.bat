@echo off
setlocal
cd /d "%~dp0"

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo Virtual environment not found at "%PY%".
    echo Please create it first: python -m venv .venv ^&^& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    exit /b 1
)

set "NO_BOOTSTRAP=0"
set "NODE_R_IP="

:parse_args
if "%~1"=="" goto done_args
if /I "%~1"=="--no-bootstrap" (
    set "NO_BOOTSTRAP=1"
) else (
    set "NODE_R_IP=%~1"
)
shift
goto parse_args
:done_args

if "%NODE_R_IP%"=="" (
    for /f "delims=" %%I in ('"%PY%" "%~dp0bootstrap_demo.py" --print-ip') do set "NODE_R_IP=%%I"
)
set "NODE_R_URL=http://%NODE_R_IP%:8000"

if "%NO_BOOTSTRAP%"=="0" (
    echo Running Phase 0 bootstrap and pairing for Node R at %NODE_R_URL% ...
    "%PY%" "%~dp0bootstrap_demo.py" --relay-url "%NODE_R_URL%"
    if errorlevel 1 exit /b 1
)

echo Starting Node R (0.0.0.0:8000), Node A (0.0.0.0:8001 -> %NODE_R_URL%), and Node B (0.0.0.0:8002 -> %NODE_R_URL%)...
start "Node R - Blind Relay (8000)" cmd /k ""%PY%" "%~dp0node-r\node_r.py" serve --host 0.0.0.0 --port 8000 --db "%~dp0data\node_r.db""
start "Node A - Therapist Site (8001)" cmd /k ""%PY%" "%~dp0node-a\app.py" --host 0.0.0.0 --port 8001 --db "%~dp0data\node_a.db" --relay-url "%NODE_R_URL%""
start "Node B - Boss Site (8002)" cmd /k ""%PY%" "%~dp0node-b\app.py" --host 0.0.0.0 --port 8002 --db "%~dp0data\node_b.db" --relay-url "%NODE_R_URL%""

echo.
echo Sites started (LAN accessible via Node R IP %NODE_R_IP%):
echo   Node R (Blind Relay API) : %NODE_R_URL%/api/v2/health
echo   Node A (Therapist Site)  : http://%NODE_R_IP%:8001
echo   Node B (Boss Site)       : http://%NODE_R_IP%:8002
echo.
echo Tip: To specify a custom Node R IP manually, run: .\start_all.bat 192.168.1.10
endlocal
