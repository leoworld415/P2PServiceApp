@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Node B - 老闆總控台一鍵安裝與啟動 (Boss Site Launcher)
echo ============================================================
echo.

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo 首次啟動：正在自動安裝所需套件（約 1~2 分鐘）...
    where python >nul 2>&1
    if errorlevel 1 (
        echo [錯誤] 尚未安裝 Python！請先安裝 Python 3.10+ 並勾選 Add python.exe to PATH。
        pause
        exit /b 1
    )
    python -m venv "%~dp0.venv"
    "%PY%" -m pip install -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo [錯誤] 套件安裝失敗，請確認網路連線後重試。
        pause
        exit /b 1
    )
)

set "DEFAULT_IP=192.168.1.10"
if exist "%~dp0data\last_node_r_ip.txt" (
    set /p DEFAULT_IP=<"%~dp0data\last_node_r_ip.txt"
)

set /p NODE_R_IP=請輸入店內電腦 Node R 的 IP（直接按 Enter 使用 %DEFAULT_IP%）: 
if "%NODE_R_IP%"=="" set "NODE_R_IP=%DEFAULT_IP%"

if not exist "%~dp0data" mkdir "%~dp0data"
>"%~dp0data\last_node_r_ip.txt" echo %NODE_R_IP%

set "NODE_R_URL=http://%NODE_R_IP%:8000"
echo.
echo 正在啟動 Node B 老闆總控台（連線至 %NODE_R_URL%）並自動開啟瀏覽器...
start "Node B - Boss Site (8002)" cmd /k ""%PY%" "%~dp0node-b\app.py" --host 0.0.0.0 --port 8002 --db "%~dp0data\node_b.db" --relay-url "%NODE_R_URL%""
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:8002"
endlocal
