param(
    [string]$RelayIp = "",
    [int]$RelayPort = 8000,
    [switch]$NoBootstrap
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $Py)) {
    Write-Error "Virtual environment not found at $Py. Run: python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($RelayIp)) {
    $RelayIp = (& $Py (Join-Path $Root "bootstrap_demo.py") --print-ip).Trim()
}
$RelayUrl = "http://${RelayIp}:${RelayPort}"

if (-not $NoBootstrap) {
    Write-Host "Running Phase 0 bootstrap & pairing for Node R at $RelayUrl ..." -ForegroundColor Cyan
    & $Py (Join-Path $Root "bootstrap_demo.py") --relay-url $RelayUrl
}

Write-Host "Launching Node R (0.0.0.0:$RelayPort), Node A (0.0.0.0:8001 -> $RelayUrl), and Node B (0.0.0.0:8002 -> $RelayUrl)..." -ForegroundColor Green

Start-Process -FilePath $Py -ArgumentList "`"$Root\node-r\node_r.py`" serve --host 0.0.0.0 --port $RelayPort --db `"$Root\data\node_r.db`"" -WorkingDirectory $Root
Start-Process -FilePath $Py -ArgumentList "`"$Root\node-a\app.py`" --host 0.0.0.0 --port 8001 --db `"$Root\data\node_a.db`" --relay-url `"$RelayUrl`"" -WorkingDirectory $Root
Start-Process -FilePath $Py -ArgumentList "`"$Root\node-b\app.py`" --host 0.0.0.0 --port 8002 --db `"$Root\data\node_b.db`" --relay-url `"$RelayUrl`"" -WorkingDirectory $Root

Write-Host ""
Write-Host "Sites started (LAN accessible via Node R IP $RelayIp):" -ForegroundColor Yellow
Write-Host "  Node R (Blind Relay API) : $RelayUrl/api/v2/health"
Write-Host "  Node A (Therapist Site)  : http://${RelayIp}:8001"
Write-Host "  Node B (Boss Site)       : http://${RelayIp}:8002"
