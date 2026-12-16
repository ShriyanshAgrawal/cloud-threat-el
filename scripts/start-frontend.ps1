# Starts the dashboard on http://localhost:5173 (needs the backend running).
# Run from the repo root:  .\scripts\start-frontend.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path (Split-Path $PSScriptRoot -Parent) "frontend")

if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: Node.js (npm) is not installed. Install Node 20+ from https://nodejs.org" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path "node_modules")) {
    Write-Host "Installing frontend packages (first run only)..."
    npm install
    if ($LASTEXITCODE -ne 0) { Write-Host "ERROR: npm install failed." -ForegroundColor Red; exit 1 }
}
try {
    Invoke-WebRequest http://127.0.0.1:5000/api/health -UseBasicParsing -TimeoutSec 3 | Out-Null
} catch {
    Write-Host "WARNING: the API is not running on port 5000. Start it in another terminal:" -ForegroundColor Yellow
    Write-Host "  .\scripts\start-backend.ps1"
}
Write-Host "Dashboard: http://localhost:5173"
npm run dev
