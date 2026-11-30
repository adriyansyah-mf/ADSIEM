<#
.SYNOPSIS
  Authenticode-signs Windows files (siem-agent.exe, the MSI) with signtool.

  Smart App Control and WDAC block unsigned programs: an unsigned agent may not
  start, and its MSI cannot run the uninstall token check (error 1721). The
  certificate comes from the environment:

    WINDOWS_SIGNING_CERT          base64 of a .pfx holding the code signing certificate and key
    WINDOWS_SIGNING_PASSWORD      its password
    WINDOWS_SIGNING_TIMESTAMP_URL RFC 3161 timestamp server (default http://timestamp.digicert.com)

  Without WINDOWS_SIGNING_CERT nothing is signed (a warning, or an error with
  -Required), so pull requests and forks still build.

  pwsh packaging\sign-windows.ps1 dist\msi-bin\siem-agent.exe [-Required]
#>
param(
    [Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Files,
    [switch]$Required
)
$ErrorActionPreference = "Stop"

if (-not $env:WINDOWS_SIGNING_CERT) {
    $msg = "WINDOWS_SIGNING_CERT not set: $($Files -join ', ') left unsigned (Smart App Control will block them)"
    if ($Required) { throw $msg }
    if ($env:GITHUB_ACTIONS) { Write-Host "::warning::$msg" } else { Write-Warning $msg }
    return
}

# signtool ships with the Windows SDK (on GitHub's windows runners); newest x64 one.
$signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
if (-not $signtool) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Directory.Parent.Name } -ErrorAction SilentlyContinue |
        Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $signtool) { throw "signtool.exe not found (install the Windows SDK)" }

$ts = if ($env:WINDOWS_SIGNING_TIMESTAMP_URL) { $env:WINDOWS_SIGNING_TIMESTAMP_URL } else { "http://timestamp.digicert.com" }
$pfx = Join-Path ([IO.Path]::GetTempPath()) "siem-signing-$PID.pfx"
[IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:WINDOWS_SIGNING_CERT.Trim()))
try {
    foreach ($f in $Files) {
        # The timestamp keeps the signature valid after the certificate expires.
        # Timestamp servers fail now and then: retry a few times.
        $ok = $false
        for ($try = 1; $try -le 3 -and -not $ok; $try++) {
            & $signtool sign /fd sha256 /f $pfx /p $env:WINDOWS_SIGNING_PASSWORD /tr $ts /td sha256 /d "SIEM Agent" $f
            $ok = $LASTEXITCODE -eq 0
            if (-not $ok) { Start-Sleep -Seconds (5 * $try) }
        }
        if (-not $ok) { throw "signing $f failed" }
        & $signtool verify /pa $f
        if ($LASTEXITCODE -ne 0) { throw "verifying the signature of $f failed" }
        Write-Host "signed $f"
    }
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $pfx
}
