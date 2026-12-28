<#
.SYNOPSIS
  Registers Triad by Veklom as a native Windows Service (SCM) with automatic
  crash recovery (restart after 3s) on locked port 7000. Run as Administrator.
#>
param(
    [string]$ServiceName = "TriadByVeklom",
    [string]$BinaryPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "bin\triadd.exe"),
    [string]$CoreBin = (Join-Path (Split-Path -Parent $PSScriptRoot) "bin\triad-core-mcp.exe"),
    [string]$WebDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "dist"),
    [string]$Listen = "127.0.0.1:7000"
)

$ErrorActionPreference = "Stop"
if (!(Test-Path $BinaryPath)) {
    throw "Missing $BinaryPath — build triadd.exe first."
}

$binCmd = "`"$BinaryPath`" --listen $Listen --core-bin `"$CoreBin`" --web-dir `"$WebDir`""
sc.exe create $ServiceName binPath= $binCmd start= auto DisplayName= "Triad by Veklom Sovereign Engine" | Out-Null
sc.exe description $ServiceName "VEKLOM Inc. (CBCA #1846466-9) — Deterministic Telemetry, Sharded Locks, SHM-WAL & MCP Engine." | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
Write-Output "SERVICE_REGISTERED_OK: $ServiceName ($Listen)"
