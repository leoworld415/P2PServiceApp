@echo off
setlocal
cd /d "%~dp0"

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo Virtual environment not found at "%PY%".
    echo Please create it first: python -m venv .venv ^&^& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    exit /b 1
)

if /I NOT "%1"=="--no-bootstrap" (
    echo Running Phase 0 bootstrap and pairing...
    "%PY%" "%~dp0bootstrap_demo.py"
    if errorlevel 1 exit /b 1
)

echo Starting Node R (8000), Node A Therapist Site (8001), and Node B Boss Site (8002)...
start "Node R - Blind Relay (8000)" cmd /k ""%PY%" "%~dp0node-r\node_r.py" serve --host 127.0.0.1 --port 8000 --db "%~dp0data\node_r.db""
start "Node A - Therapist Site (8001)" cmd /k ""%PY%" "%~dp0node-a\app.py" --host 127.0.0.1 --port 8001 --db "%~dp0data\node_a.db""
start "Node B - Boss Site (8002)" cmd /k ""%PY%" "%~dp0node-b\app.py" --host 127.0.0.1 --port 8002 --db "%~dp0data\node_b.db""

echo.
echo Sites started:
echo   Node R (Blind Relay API) : http://127.0.0.1:8000/api/v2/health
echo   Node A (Therapist Site)  : http://127.0.0.1:8001
echo   Node B (Boss Site)       : http://127.0.0.1:8002
endlocal
