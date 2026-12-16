# Starts the local moto emulator, seeds demo resources, scans, and serves the API
# on http://127.0.0.1:5000. No AWS account or credentials are used.
# Run from the repo root:  .\scripts\start-backend.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$py = ".\venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    Write-Host "ERROR: virtual environment not found. Create it first:" -ForegroundColor Red
    Write-Host "  python -m venv venv"
    Write-Host "  .\venv\Scripts\Activate.ps1"
    Write-Host "  pip install -r requirements.txt -r requirements-dev.txt"
    Write-Host "  pip install --no-deps -e ."
    exit 1
}
& $py -c "import sys, flask, boto3, moto.server; assert sys.version_info[:2] == (3, 11)" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Python 3.11 with requirements.txt and requirements-dev.txt must be installed in venv." -ForegroundColor Red
    Write-Host "  .\venv\Scripts\Activate.ps1; pip install -r requirements.txt -r requirements-dev.txt; pip install --no-deps -e ."
    exit 1
}
& $py demo\serve.py @args
exit $LASTEXITCODE
