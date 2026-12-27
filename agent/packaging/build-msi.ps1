<#
.SYNOPSIS
  Builds dist\packages\siem-agent-<version>-x64.msi on Windows (WiX v5 .NET tool).
  Run from agent\:  pwsh packaging\build-msi.ps1 -Version 1.5.0
  The exe and the MSI are Authenticode-signed when WINDOWS_SIGNING_CERT is set
  (packaging\sign-windows.ps1); -RequireSigning fails the build without it.
#>
param([Parameter(Mandatory)][string]$Version, [switch]$RequireSigning)
$ErrorActionPreference = "Stop"

if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    dotnet tool install --global wix --version 5.0.2
    $env:PATH += ";$env:USERPROFILE\.dotnet\tools"
}
wix extension add -g WixToolset.Util.wixext/5.0.2 | Out-Null

$bin = "dist\msi-bin"
New-Item -ItemType Directory -Force -Path $bin, "dist\packages" | Out-Null
$env:CGO_ENABLED = "0"; $env:GOOS = "windows"; $env:GOARCH = "amd64"

# Embed a version resource (File Properties → Details: company, description,
# version). Without it the exe looks anonymous to Defender's heuristics.
# goversioninfo writes a .syso that go build links in; it is deleted after the build.
$nums = [regex]::Matches($Version, '\d+') | ForEach-Object { [int]$_.Value }
$ver = @(0, 0, 0, 0)
for ($i = 0; $i -lt [Math]::Min(4, $nums.Count); $i++) { $ver[$i] = $nums[$i] }
$vi = Get-Content -Raw "packaging\windows\versioninfo.json" | ConvertFrom-Json
# Windows Installer keeps an installed file whose fixed FileVersion is higher than
# the one being installed, so a rollback to an older MSI would leave the newer exe
# in place. The fixed FileVersion therefore stays 0.0.0.0; ProductVersion and the
# string FileVersion carry the real version.
$vi.FixedFileInfo.FileVersion = [pscustomobject]@{ Major = 0; Minor = 0; Patch = 0; Build = 0 }
$vi.FixedFileInfo.ProductVersion = [pscustomobject]@{ Major = $ver[0]; Minor = $ver[1]; Patch = $ver[2]; Build = $ver[3] }
$vi.StringFileInfo.FileVersion = $ver -join "."
$vi.StringFileInfo.ProductVersion = $ver -join "."
$viDir = Join-Path ([IO.Path]::GetTempPath()) "siem-versioninfo"
New-Item -ItemType Directory -Force -Path $viDir | Out-Null
$vi | ConvertTo-Json -Depth 6 | Set-Content -Path "$viDir\versioninfo.json" -Encoding ASCII
$agentDir = (Get-Location).Path
$syso = Join-Path $agentDir "cmd\agent\resource_windows_amd64.syso"
Push-Location $viDir
try {
    go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.0 -64 -o $syso
    if ($LASTEXITCODE -ne 0) { throw "goversioninfo failed" }
} finally { Pop-Location }

# The AMSI provider DLL (internal/amsi/provider), signed like the exe, is
# embedded in the agent (go build -tags amsidll), which writes it out when the
# group policy amsi_provider is on. MinGW-w64 gcc is on the GitHub Windows image.
& bash internal/amsi/provider/build.sh
if ($LASTEXITCODE -ne 0) { throw "AMSI provider DLL build failed (needs MinGW-w64 gcc)" }
& "$PSScriptRoot\sign-windows.ps1" internal\amsi\provider\siem_amsi.dll -Required:$RequireSigning

try {
    go build -tags amsidll -ldflags "-s -w -X main.Version=$Version -X main.UpdateKeys=$env:UPDATE_KEYS" -o "$bin\siem-agent.exe" .\cmd\agent\
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $syso
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $viDir
}

# Signed before WiX embeds it: Smart App Control blocks an unsigned exe, both
# the service and the MSI's uninstall token check (error 1721).
& "$PSScriptRoot\sign-windows.ps1" "$bin\siem-agent.exe" -Required:$RequireSigning

$out = "dist\packages\siem-agent-$Version-x64.msi"
wix build packaging\windows\siem-agent.wxs -arch x64 -ext WixToolset.Util.wixext `
    -d "Version=$Version" -d "BinDir=$bin" -o $out
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
& "$PSScriptRoot\sign-windows.ps1" $out -Required:$RequireSigning
Write-Host "built $out"
