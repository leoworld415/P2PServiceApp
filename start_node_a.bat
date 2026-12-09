@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================================
echo   Node A - 技師端一鍵安裝與啟動 (Therapist Site Launcher)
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

set "DEFAULT_ID=T1001"
set /p DEV_ID=請輸入技師編號（僅限英數與 -_，直接按 Enter 使用 %DEFAULT_ID%）: 
if "%DEV_ID%"=="" set "DEV_ID=%DEFAULT_ID%"

set "DEFAULT_NAME=技師小美"
set /p T_NAME=請輸入技師名稱（直接按 Enter 使用 %DEFAULT_NAME%）: 
if "%T_NAME%"=="" set "T_NAME=%DEFAULT_NAME%"

set "DEFAULT_PORT=8001"
set /p PORT=請輸入本機埠號（直接按 Enter 使用 %DEFAULT_PORT%，同機第二位技師可填 8003）: 
if "%PORT%"=="" set "PORT=%DEFAULT_PORT%"

set "NODE_R_URL=http://%NODE_R_IP%:8000"
echo.
echo 正在啟動 Node A（連線至 %NODE_R_URL%，埠號 %PORT%）並自動開啟瀏覽器...
if "%USE_RUST%"=="1" (
    start "Node A - %DEV_ID% (%PORT%)" cmd /k ""%BIN%" node-a --host 0.0.0.0 --port %PORT% --db "%~dp0data\node_a_%DEV_ID%.db" --device-id "%DEV_ID%" --name "%T_NAME%" --relay-url "%NODE_R_URL%""
) else (
    start "Node A - %DEV_ID% (%PORT%)" cmd /k ""%PY%" "%~dp0node-a\app.py" --host 0.0.0.0 --port %PORT% --db "%~dp0data\node_a_%DEV_ID%.db" --device-id "%DEV_ID%" --name "%T_NAME%" --relay-url "%NODE_R_URL%""
)
timeout /t 3 /nobreak >nul
start "" "http://localhost:%PORT%"
endlocal
