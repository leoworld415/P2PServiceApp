@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Node B - 老闆總控台一鍵安裝與啟動 (Boss Site Launcher)
echo ============================================================
echo.

set "BIN=%~dp0p2p-service.exe"
if not exist "%BIN%" set "BIN=%~dp0p2p-service-windows-x86_64.exe"
if not exist "%BIN%" set "BIN=%~dp0rust-core\target\release\p2p-service.exe"
set "USE_RUST=0"
if exist "%BIN%" set "USE_RUST=1"

if "%USE_RUST%"=="0" (
    set "PY=%~dp0.venv\Scripts\python.exe"
    if not exist "%PY%" (
        echo 首次啟動：正在自動安裝所需套件（約 1~2 分鐘）...
        where python >nul 2>&1
        if errorlevel 1 (
            echo [錯誤] 尚未安裝 Python！請下載 p2p-service.exe 或安裝 Python 3.10+。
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
)

set "DEFAULT_IP=192.168.1.10"
if exist "%~dp0data\last_node_r_ip.txt" (
    set /p DEFAULT_IP=<"%~dp0data\last_node_r_ip.txt"
)

set /p NODE_R_IP=請輸入店內電腦 Node R 的 IP（直接按 Enter 使用 %DEFAULT_IP%）: 
if "%NODE_R_IP%"=="" set "NODE_R_IP=%DEFAULT_IP%"

if not exist "%~dp0data" mkdir "%~dp0data"
>"%~dp0data\last_node_r_ip.txt" echo %NODE_R_IP%

if not exist "%~dp0data\node_b.db" (
    echo.
    echo [安全設定] 首次啟動請設定 4 碼以上的「老闆密碼 (Boss PIN)」，保護 Node B 總帳與助記詞：
    :ask_pin
    set "USER_PIN="
    set /p USER_PIN=請輸入老闆密碼（至少 4 碼，例如 246810）: 
    if "%USER_PIN%"=="" goto ask_pin
    set "NODE_B_PIN=%USER_PIN%"
)

set "NODE_R_URL=http://%NODE_R_IP%:8000"
echo.
echo 正在啟動 Node B 老闆總控台（連線至 %NODE_R_URL%）並自動開啟瀏覽器...
if "%USE_RUST%"=="1" (
    start "Node B - Boss Site (8002)" cmd /k ""%BIN%" node-b --host 0.0.0.0 --port 8002 --db "%~dp0data\node_b.db" --relay-url "%NODE_R_URL%""
) else (
    start "Node B - Boss Site (8002)" cmd /k ""%PY%" "%~dp0node-b\app.py" --host 0.0.0.0 --port 8002 --db "%~dp0data\node_b.db" --relay-url "%NODE_R_URL%""
)
timeout /t 3 /nobreak >nul
start "" "http://localhost:8002"
endlocal
