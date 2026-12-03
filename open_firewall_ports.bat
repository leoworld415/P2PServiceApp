@echo off
chcp 65001 >nul
echo ============================================================
echo   P2PServiceApp - 一鍵開放 Windows 私人區網防火牆埠號
echo   Open Windows Private Firewall Ports (8000, 8001, 8002, 8443)
echo ============================================================
echo.

net session >nul 2>&1
if errorlevel 1 (
    echo [請注意] 此工具需要系統管理員權限！
    echo 請關閉此視窗，對此檔案點「滑鼠右鍵」→ 選擇「以系統管理員身分執行」。
    echo.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-NetFirewallRule -DisplayName 'P2PServiceApp LAN Ports' -ErrorAction SilentlyContinue; New-NetFirewallRule -DisplayName 'P2PServiceApp LAN Ports' -Direction Inbound -Protocol TCP -LocalPort 8000,8001,8002,8003,8443 -Profile Private -Action Allow | Out-Null; Write-Host '已成功開放私人區網埠號: TCP 8000, 8001, 8002, 8003, 8443' -ForegroundColor Green"

echo.
echo [重要提醒]
echo 請同時確認您的 Windows Wi-Fi 網路設定檔已設為「私人網路 (Private)」，
echo 這樣同店內 Wi-Fi 的手機才能順利開啟 Node A 與 Node B。
echo.
pause
