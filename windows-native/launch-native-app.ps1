<#
.SYNOPSIS
  Launches Triad by Veklom in a native chromeless Windows desktop window using
  the OS-bundled Microsoft Edge WebView2 runtime (zero Electron bundle overhead),
  with RCPT-1428 memory-budget preflight and TRIAD_MEMORY_CAP_MB wiring.
#>
param(
    [string]$Url = "http://127.0.0.1:7000/landing",
    [string]$ProfileDir = (Join-Path $env:LOCALAPPDATA "VEKLOM\TriadDesktopProfile"),
    [int]$MemoryCapMB = 256,
    [switch]$SkipPreflight
)

$ErrorActionPreference = "Stop"
$env:TRIAD_MEMORY_CAP_MB = "$MemoryCapMB"

if (-not $SkipPreflight) {
    $verifyScript = Join-Path $PSScriptRoot "verify-job-memory.ps1"
    if (Test-Path $verifyScript) {
        & $verifyScript | Out-Host
    }
}

New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null

$edgeCandidates = @(
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles}\Microsoft\Edge\Application\msedge.exe"
)
$edgeExe = $edgeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edgeExe) {
    throw "Microsoft Edge (WebView2) not found on this host."
}

Start-Process -FilePath $edgeExe -ArgumentList @(
    "--app=$Url",
    "--user-data-dir=$ProfileDir",
    "--window-size=1360,860",
    "--disable-features=TranslateUI"
) | Out-Null

Write-Output "TRIAD_NATIVE_WINDOW_LAUNCHED: $Url (TRIAD_MEMORY_CAP_MB=$MemoryCapMB)"
