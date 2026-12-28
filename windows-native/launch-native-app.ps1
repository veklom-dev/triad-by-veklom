<#
.SYNOPSIS
  Launches Triad by Veklom in a native chromeless Windows desktop window using
  the OS-bundled Microsoft Edge WebView2 runtime (zero Electron bundle overhead).
#>
param(
    [string]$Url = "http://127.0.0.1:7000/landing",
    [string]$ProfileDir = (Join-Path $env:LOCALAPPDATA "VEKLOM\TriadDesktopProfile")
)

$ErrorActionPreference = "Stop"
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

Write-Output "TRIAD_NATIVE_WINDOW_LAUNCHED: $Url"
