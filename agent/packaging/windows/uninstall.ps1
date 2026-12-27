<#
.SYNOPSIS
  Removes the SIEMAgent service and binary. -Purge also deletes the config,
  token, buffer and logs under %ProgramData%\SIEMAgent.
#>
param([switch]$Purge)

$ErrorActionPreference = "Stop"

$installDir = Join-Path $env:ProgramFiles "SIEMAgent"
$dataDir    = Join-Path $env:ProgramData "SIEMAgent"
$exe        = Join-Path $installDir "siem-agent.exe"

if (Get-Service -Name SIEMAgent -ErrorAction SilentlyContinue) {
    Stop-Service -Name SIEMAgent -Force -ErrorAction SilentlyContinue
    if (Test-Path $exe) {
        & $exe -uninstall
    } else {
        sc.exe delete SIEMAgent | Out-Null
    }
}

# What the agent changed on the host, as the MSI uninstall does: the web
# block, the AMSI provider, the USB/phone access policies and the credential
# settings, put back from the values it saved.
if (Test-Path $exe) {
    & $exe -webblock-cleanup -config (Join-Path $dataDir "config.yaml")
}

# The AMSI provider registration (group policy amsi_provider); the DLL goes with the folder.
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue `
    "HKLM:\SOFTWARE\Microsoft\AMSI\Providers\{7D3A5E2C-4B19-4C8E-9F6A-1E2D3C4B5A69}",
    "HKLM:\SOFTWARE\Classes\CLSID\{7D3A5E2C-4B19-4C8E-9F6A-1E2D3C4B5A69}"

# Undo an isolation (and any IP blocks) the agent may have left behind.
if (Get-NetFirewallRule -DisplayName "SIEM-Isolate-*" -ErrorAction SilentlyContinue) {
    netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound | Out-Null
}
Get-NetFirewallRule -DisplayName "SIEM-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

Remove-Item -Recurse -Force $installDir -ErrorAction SilentlyContinue
if ($Purge) { Remove-Item -Recurse -Force $dataDir -ErrorAction SilentlyContinue }
Write-Host "SIEMAgent removed."
