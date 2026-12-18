<#
Phase 32: start the local stack natively (no Docker).

  .\deployment\local\start.ps1              # backend only (lightest, ~100 MB RAM)
  .\deployment\local\start.ps1 -Frontend    # backend + Next.js dev server
  .\deployment\local\start.ps1 -Frontend -Prod  # backend + built frontend (lower RAM than dev)

Stop with Ctrl+C; both processes are stopped together.
#>
param(
    [switch]$Frontend,
    [switch]$Prod
)
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\..\.."
$py = Join-Path $root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    throw "backend\.venv is missing. Run: python -m venv backend\.venv; backend\.venv\Scripts\pip install -e 'backend[dev]'"
}

$procs = @()
Write-Host "Starting backend on http://127.0.0.1:8000 (1 worker)"
$procs += Start-Process -FilePath $py -WorkingDirectory (Join-Path $root "backend") -NoNewWindow -PassThru `
    -ArgumentList "-m", "uvicorn", "tecxe_api.main:app", "--host", "127.0.0.1", "--port", "8000", "--workers", "1"

if ($Frontend) {
    $fe = Join-Path $root "frontend"
    if (-not (Test-Path (Join-Path $fe "node_modules"))) { throw "Run 'npm ci' in frontend first." }
    if ($Prod) {
        if (-not (Test-Path (Join-Path $fe ".next\BUILD_ID"))) { throw "Run 'npm run build' in frontend first." }
        $npmArgs = "run", "start"
    } else {
        $npmArgs = "run", "dev"
    }
    Write-Host "Starting frontend on http://127.0.0.1:3000"
    $procs += Start-Process -FilePath "npm.cmd" -WorkingDirectory $fe -NoNewWindow -PassThru -ArgumentList $npmArgs
}

try {
    Start-Sleep -Seconds 5
    & $py (Join-Path $PSScriptRoot "healthcheck.py")
    Wait-Process -Id ($procs | ForEach-Object Id)
} finally {
    foreach ($p in $procs) {
        if (-not $p.HasExited) { & taskkill /PID $p.Id /T /F | Out-Null }
    }
}
