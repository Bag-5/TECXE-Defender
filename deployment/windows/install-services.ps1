<#
.SYNOPSIS
  Installs the TECXE-Defender Windows services with NSSM.

.DESCRIPTION
  Registers three services that survive reboots:

    TECXEDefenderApi    FastAPI backend     http://127.0.0.1:8001
    TECXEDefenderWeb    Next.js dashboard   http://127.0.0.1:3000
    TECXEDefenderAgent  endpoint agent      (started only when enrolled)

  NSSM (https://nssm.cc) is a small native service manager: download
  nssm-2.24.zip and put win64\nssm.exe into tools\. Configuration and logs
  live in %ProgramData%\TECXE-Defender; the .env with DATABASE_URL and
  secrets is never copied by this script.

  Must run elevated.

.PARAMETER BaseDir
  Repository root that contains backend\, frontend\ and agent\.

.PARAMETER StartAgent
  Start the agent service too (only after `tecxe_agent enroll`).
#>
[CmdletBinding()]
param(
    [string]$BaseDir = (Resolve-Path "$PSScriptRoot\..\..").Path,
    [string]$Nssm = "$PSScriptRoot\tools\nssm.exe",
    [switch]$StartAgent
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $Nssm)) {
    throw "NSSM not found at $Nssm. Download nssm-2.24.zip from https://nssm.cc and copy win64\nssm.exe into tools\."
}
foreach ($name in "backend", "frontend", "agent") {
    if (-not (Test-Path (Join-Path $BaseDir $name))) {
        throw "Expected $name\ under $BaseDir."
    }
}

$dataDir = Join-Path $env:ProgramData "TECXE-Defender"
$logDir = Join-Path $dataDir "logs"
New-Item -ItemType Directory -Force $logDir | Out-Null

$python = Join-Path $BaseDir "backend\.venv\Scripts\python.exe"
$agentPython = Join-Path $BaseDir "agent\.venv\Scripts\python.exe"
$node = (Get-Command node).Source

function Remove-ServiceIfPresent {
    param([string]$Name)
    if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
        & $Nssm stop $Name 2>$null | Out-Null
        & $Nssm remove $Name confirm | Out-Null
        Start-Sleep -Seconds 1
    }
}

function Install-TecxeService {
    param(
        [string]$Name,
        [string]$DisplayName,
        [string]$Description,
        [string]$Executable,
        [string]$Parameters,
        [string]$WorkingDirectory,
        [string]$LogName,
        [string[]]$Environment = @()
    )
    Remove-ServiceIfPresent $Name
    & $Nssm install $Name $Executable | Out-Null
    & $Nssm set $Name DisplayName $DisplayName | Out-Null
    & $Nssm set $Name Description $Description | Out-Null
    & $Nssm set $Name AppParameters $Parameters | Out-Null
    & $Nssm set $Name AppDirectory $WorkingDirectory | Out-Null
    & $Nssm set $Name AppStdout (Join-Path $logDir "$LogName.log") | Out-Null
    & $Nssm set $Name AppStderr (Join-Path $logDir "$LogName.log") | Out-Null
    & $Nssm set $Name AppRotateFiles 1 | Out-Null
    & $Nssm set $Name AppRotateBytes 10485760 | Out-Null
    & $Nssm set $Name Start SERVICE_AUTO_START | Out-Null
    & $Nssm set $Name AppExit Default Restart | Out-Null
    & $Nssm set $Name AppRestartDelay 10000 | Out-Null
    if ($Environment.Count -gt 0) {
        & $Nssm set $Name AppEnvironmentExtra @Environment | Out-Null
    }
}

Install-TecxeService -Name "TECXEDefenderApi" -DisplayName "TECXE-Defender API" `
    -Description "FastAPI backend for TECXE-Defender (127.0.0.1:8001)." `
    -Executable $python -Parameters "-m uvicorn tecxe_api.main:app --host 127.0.0.1 --port 8001" `
    -WorkingDirectory (Join-Path $BaseDir "backend") -LogName "api"
Install-TecxeService -Name "TECXEDefenderWeb" -DisplayName "TECXE-Defender Web" `
    -Description "Next.js dashboard for TECXE-Defender (127.0.0.1:3000)." `
    -Executable $node -Parameters "node_modules\next\dist\bin\next start --hostname 127.0.0.1 --port 3000" `
    -WorkingDirectory (Join-Path $BaseDir "frontend") -LogName "web" `
    -Environment @("NEXT_PUBLIC_API_URL=http://127.0.0.1:8001")
Install-TecxeService -Name "TECXEDefenderAgent" -DisplayName "TECXE-Defender Agent" `
    -Description "Endpoint monitoring agent for TECXE-Defender." `
    -Executable $agentPython -Parameters "-m tecxe_agent run" `
    -WorkingDirectory (Join-Path $BaseDir "agent") -LogName "agent"

& $Nssm start TECXEDefenderApi | Out-Null
& $Nssm start TECXEDefenderWeb | Out-Null
if ($StartAgent) {
    & $Nssm start TECXEDefenderAgent | Out-Null
}

Write-Host "Services installed. Status:"
Get-Service TECXEDefender* | Format-Table Name, Status -AutoSize
