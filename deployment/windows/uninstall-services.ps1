<#
.SYNOPSIS
  Stops and removes the TECXE-Defender Windows services.

.DESCRIPTION
  Keeps configuration and logs in %ProgramData%\TECXE-Defender untouched.
  Must run elevated.
#>
[CmdletBinding()]
param(
    [string]$Nssm = "$PSScriptRoot\tools\nssm.exe"
)

$ErrorActionPreference = "Stop"
$services = "TECXEDefenderApi", "TECXEDefenderWeb", "TECXEDefenderAgent"

foreach ($name in $services) {
    if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { continue }
    & $Nssm stop $name 2>$null | Out-Null
    & $Nssm remove $name confirm | Out-Null
}

Write-Host "Services removed. Configuration and logs were kept in $env:ProgramData\TECXE-Defender."
