@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================================
echo   P2PServiceApp · 超簡易單檔啟動器 (Rust 原生核心 · 免裝 Python)
echo ============================================================
echo.

set "BIN=%~dp0p2p-service.exe"
if not exist "%BIN%" set "BIN=%~dp0p2p-service-windows-x86_64.exe"
if not exist "%BIN%" set "BIN=%~dp0rust-core\target\release\p2p-service.exe"

if not exist "%BIN%" (
    echo [找不到 p2p-service.exe]
    echo.
    echo 請任選以下超簡易方式取得原生執行檔（只需做一次，約 2.7 MB）：
    echo   1. 前往 GitHub Releases 下載「p2p-service-windows-portable.zip」或「p2p-service-windows-x86_64.exe」
    echo      解壓／放進本資料夾後，再雙擊本檔案即可。
    echo   2. 若已安裝 Python，也可改雙擊 install_and_start_all.bat 啟動。
    echo.
    set /p OPEN_DL=是否立即在瀏覽器打開 GitHub Releases 下載頁面？(Y/N，預設 Y): 
    if /i not "%OPEN_DL%"=="N" (
        start "" "https://github.com/leoworld415/P2PServiceApp/releases/latest"
    )
    pause
    exit /b 1
)

if not exist "%~dp0data" mkdir "%~dp0data"

if not exist "%~dp0data\node_b.db" (
    echo [首次啟動安全設定] 為了防止店內 Wi-Fi 任何人未驗證就開啟老闆總控台 (Node B)，
    echo 請設定一組 4 碼以上的「老闆密碼 (Boss PIN)」（日後可在網頁內修改）。
    echo.
    :ask_pin
    set "USER_PIN="
    set /p USER_PIN=請輸入老闆密碼（至少 4 碼，例如 246810）: 
    if "%USER_PIN%"=="" goto ask_pin
    set "NODE_B_PIN=%USER_PIN%"
    echo.
)

set "RELAY_IP=%~1"
if "%RELAY_IP%"=="" (
    for /f "delims=" %%I in ('"%BIN%" print-ip') do set "RELAY_IP=%%I"
)

echo ============================================================
echo   P2PServiceApp Rust Native Core (Single-Binary Low-RAM Mode)
echo   Store QR Portal : http://%RELAY_IP%:8000/
echo   Node A (技師端)  : http://%RELAY_IP%:8001
echo   Node B (老闆端)  : http://%RELAY_IP%:8002
echo ------------------------------------------------------------
echo   若手機掃碼後連不上，請對 open_firewall_ports.bat 點右鍵
echo   選擇「以系統管理員身分執行」一次即可。
echo   請保持本視窗開啟（按 Ctrl+C 可安全關閉）。
echo ============================================================
echo.

start "" cmd /c "timeout /t 2 /nobreak >nul && start http://%RELAY_IP%:8000/"
"%BIN%" all --relay-ip "%RELAY_IP%" --data-dir "%~dp0data" --threads 2
endlocal
