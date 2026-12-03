param(
    [switch]$NoBootstrap
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $Py)) {
    Write-Error "Virtual environment not found at $Py. Run: python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
    exit 1
}

if (-not $NoBootstrap) {
    Write-Host "Running Phase 0 bootstrap & pairing (data/node_*.db)..." -ForegroundColor Cyan
    & $Py (Join-Path $Root "bootstrap_demo.py")
}

Write-Host "Launching Node R (8000), Node A Therapist Site (8001), and Node B Boss Site (8002)..." -ForegroundColor Green

Start-Process -FilePath $Py -ArgumentList "`"$Root\node-r\node_r.py`" serve --host 127.0.0.1 --port 8000 --db `"$Root\data\node_r.db`"" -WorkingDirectory $Root
Start-Process -FilePath $Py -ArgumentList "`"$Root\node-a\app.py`" --host 127.0.0.1 --port 8001 --db `"$Root\data\node_a.db`"" -WorkingDirectory $Root
Start-Process -FilePath $Py -ArgumentList "`"$Root\node-b\app.py`" --host 127.0.0.1 --port 8002 --db `"$Root\data\node_b.db`"" -WorkingDirectory $Root

Write-Host ""
Write-Host "Sites started:" -ForegroundColor Yellow
Write-Host "  Node R (Blind Relay API) : http://127.0.0.1:8000/api/v2/health"
Write-Host "  Node A (Therapist Site)  : http://127.0.0.1:8001"
Write-Host "  Node B (Boss Site)       : http://127.0.0.1:8002"
