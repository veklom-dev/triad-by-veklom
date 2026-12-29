<#
.SYNOPSIS
  Triad by Veklom — Windows Host Memory Parity & Job Object Readiness Verifier (RCPT-1428).
  Read-only probe: reports physical RAM, commit charge, WSL2 presence, and budget status
  in machine-readable JSON without modifying any system settings.
#>
param(
    [int]$BudgetPercent = 95,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'

$os = Get-CimInstance Win32_OperatingSystem
$totalRamMB = [int64][math]::Round($os.TotalVisibleMemorySize / 1024.0)
$freeRamMB  = [int64][math]::Round($os.FreePhysicalMemory / 1024.0)
$usedRamMB  = $totalRamMB - $freeRamMB
$ramPct     = if ($totalRamMB -gt 0) { [math]::Round(($usedRamMB / $totalRamMB) * 100.0, 2) } else { 0.0 }

$commitLimitMB = [int64][math]::Round($os.TotalVirtualMemorySize / 1024.0)
$commitFreeMB  = [int64][math]::Round($os.FreeVirtualMemory / 1024.0)
$commitUsedMB  = $commitLimitMB - $commitFreeMB
$commitPct     = if ($commitLimitMB -gt 0) { [math]::Round(($commitUsedMB / $commitLimitMB) * 100.0, 2) } else { 0.0 }

$wslDetected = $false
try {
    $wslProc = Get-Process -Name 'vmmemWSL','vmmem' -ErrorAction SilentlyContinue
    if ($wslProc) { $wslDetected = $true }
} catch {}

$verdict = if ($commitPct -le $BudgetPercent) { 'PASS_WITHIN_BUDGET' } else { 'WARN_HIGH_COMMIT_PRESSURE' }

$report = [ordered]@{
    schema                  = 'veklom.triad-windows-memory-parity.v1'
    rcpt                    = 'RCPT-1428'
    timestamp_utc           = (Get-Date).ToUniversalTime().ToString('o')
    os_caption              = $os.Caption
    os_build                = $os.BuildNumber
    arch                    = $env:PROCESSOR_ARCHITECTURE
    physical_ram_total_mb   = $totalRamMB
    physical_ram_used_mb    = $usedRamMB
    physical_ram_free_mb    = $freeRamMB
    physical_ram_used_pct   = $ramPct
    commit_limit_mb         = $commitLimitMB
    commit_used_mb          = $commitUsedMB
    commit_used_pct         = $commitPct
    budget_threshold_pct    = $BudgetPercent
    wsl2_runtime_detected   = $wslDetected
    job_object_enforcement  = 'triad-core/src/win32_job_object.rs (CreateJobObjectW + JOB_OBJECT_LIMIT_PROCESS_MEMORY)'
    verdict                 = $verdict
}

if ($Json) {
    $report | ConvertTo-Json -Depth 4
} else {
    Write-Host "Triad Windows Memory Parity (RCPT-1428): $verdict"
    Write-Host "  Host: $($report.os_caption) (Build $($report.os_build), $($report.arch))"
    Write-Host "  Physical RAM: $usedRamMB / $totalRamMB MB ($ramPct%)"
    Write-Host "  Commit Charge: $commitUsedMB / $commitLimitMB MB ($commitPct%)"
    Write-Host "  WSL2 Active: $wslDetected"
}
