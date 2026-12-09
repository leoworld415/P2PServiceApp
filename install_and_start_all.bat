@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================================
echo   P2PServiceApp - One-Click Installer ^& Launcher (v2.1)
echo   一鍵安裝並啟動（Node R 中繼 + Node A 技師端 + Node B 老闆端）
echo ============================================================
echo.

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo [1/4] 首次啟動：檢查 Python 並自動安裝所需套件（約需 1~2 分鐘）...
    where python >nul 2>&1
    if errorlevel 1 (
        echo.
        echo [錯誤] 尚未安裝 Python！
        echo   - 若想「完全免裝 Python」，請改用 Rust 單檔版：下載 p2p-service.exe 後雙擊 start_rust_core.bat
        echo   - 或前往 https://www.python.org/downloads/windows/ 安裝 Python 3.10+
        echo     安裝畫面最下方務必勾選 [Add python.exe to PATH]，再重新雙擊本檔案。
        echo.
        pause
        exit /b 1
    )
    python -m venv "%~dp0.venv"
    if errorlevel 1 (
        echo [錯誤] 建立虛擬環境失敗，請確認 Python 安裝完整。
        pause
        exit /b 1
    )
    "%PY%" -m pip install --upgrade pip
    "%PY%" -m pip install -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo [錯誤] 安裝套件失敗，請確認本機目前可連上網際網路後再試一次。
        pause
        exit /b 1
    )
    echo 套件安裝完成！
) else (
    echo [1/4] 已偵測到安裝環境，略過套件安裝。
)

if not exist "%~dp0data" mkdir "%~dp0data"
if not exist "%~dp0data\node_b.db" (
    echo.
    echo [安全設定] 首次啟動請設定 4 碼以上的「老闆密碼 (Boss PIN)」，保護 Node B 總帳與助記詞：
    :ask_pin
    set "USER_PIN="
    set /p USER_PIN=請輸入老闆密碼（至少 4 碼，例如 246810）: 
    if "%USER_PIN%"=="" goto ask_pin
    set "NODE_B_PIN=%USER_PIN%"
)

set "NODE_R_IP=%~1"
if "%NODE_R_IP%"=="" (
    for /f "delims=" %%I in ('"%PY%" "%~dp0bootstrap_demo.py" --print-ip') do set "NODE_R_IP=%%I"
)
set "NODE_R_URL=http://%NODE_R_IP%:8000"

echo [2/4] 初始化資料庫並完成自動配對（Node R 位址：%NODE_R_URL%）...
"%PY%" "%~dp0bootstrap_demo.py" --relay-url "%NODE_R_URL%"
if errorlevel 1 (
    echo [錯誤] 初始化失敗。
    pause
    exit /b 1
)

echo [3/4] 正在啟動三端服務...
start "Node R - Blind Relay (8000)" cmd /k ""%PY%" "%~dp0node-r\node_r.py" serve --host 0.0.0.0 --port 8000 --db "%~dp0data\node_r.db""
start "Node A - Therapist Site (8001)" cmd /k ""%PY%" "%~dp0node-a\app.py" --host 0.0.0.0 --port 8001 --db "%~dp0data\node_a.db" --relay-url "%NODE_R_URL%""
start "Node B - Boss Site (8002)" cmd /k ""%PY%" "%~dp0node-b\app.py" --host 0.0.0.0 --port 8002 --db "%~dp0data\node_b.db" --relay-url "%NODE_R_URL%""

echo [4/4] 等待服務啟動並自動開啟「門市 QR 連線首頁」...
timeout /t 3 /nobreak >nul
start "" "%NODE_R_URL%/"

echo.
echo ============================================================
echo   啟動完成！手機連上店內 Wi-Fi 後掃描網頁上的 QR Code 即可使用
echo ------------------------------------------------------------
echo   門市 QR 連線首頁 (Portal) : %NODE_R_URL%/
echo   Node A (技師端網站)       : http://%NODE_R_IP%:8001
echo   Node B (老闆總控台)       : http://%NODE_R_IP%:8002
echo ------------------------------------------------------------
echo   若手機無法連線，請對 open_firewall_ports.bat 點右鍵
echo   選擇「以系統管理員身分執行」開放區網埠號即可。
echo ============================================================
echo.
pause
endlocal
