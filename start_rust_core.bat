@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "BIN=%~dp0p2p-service.exe"
if not exist "%BIN%" set "BIN=%~dp0rust-core\target\release\p2p-service.exe"

if not exist "%BIN%" (
    echo ============================================================
    echo   找不到 p2p-service.exe！
    echo   請執行下列任一方式取得原生執行檔：
    echo     1. 從 GitHub Actions 下載 p2p-service-windows-x86_64 並放到本資料夾
    echo     2. 或於 rust-core 目錄執行：cargo build --release --bin p2p-service
    echo ============================================================
    pause
    exit /b 1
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
echo ============================================================
echo.

start "" cmd /c "timeout /t 2 /nobreak >nul && start http://%RELAY_IP%:8000/"
"%BIN%" all --relay-ip "%RELAY_IP%" --data-dir "%~dp0data" --threads 2
endlocal
