<#
.SYNOPSIS
1-command local quickstart for Triad by Veklom (Windows).
Generates ephemeral 256-bit CSPRNG env-kms keys (never hardcoded) and boots
bin\triadd.exe serving the 5-face Web Console (dist\) against local Redis.
#>
param(
    [string]$Listen = "127.0.0.1:7000",
    [string]$RedisUrl = $env:REDIS_URL,
    [string]$DbPath = ""
)

$ErrorActionPreference = "Stop"
$BundleRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$TriaddBin = Join-Path $BundleRoot "bin\triadd.exe"
$CoreBin = Join-Path $BundleRoot "bin\triad-core-mcp.exe"
$WebDir = Join-Path $BundleRoot "dist"

if (-not (Test-Path $TriaddBin)) { throw "Missing $TriaddBin" }
if (-not (Test-Path $CoreBin)) { throw "Missing $CoreBin" }
if (-not (Test-Path (Join-Path $WebDir "index.html"))) { throw "Missing Web Console in $WebDir" }

if ([string]::IsNullOrWhiteSpace($RedisUrl)) {
    throw "REDIS_URL is required (fail-closed). Example: `$env:REDIS_URL='redis://:<pass>@127.0.0.1:6379' (start Redis with --maxmemory-policy noeviction)."
}

function New-HexKey256 {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([System.BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant())
}

if ([string]::IsNullOrWhiteSpace($env:TRIAD_KMS_PROVIDER)) {
    $env:TRIAD_KMS_PROVIDER = "env-kms"
}
if ($env:TRIAD_KMS_PROVIDER -eq "env-kms") {
    if ([string]::IsNullOrWhiteSpace($env:TRIAD_SESSION_HMAC_KEY)) {
        $env:TRIAD_SESSION_HMAC_KEY = New-HexKey256
        Write-Output "Generated ephemeral 256-bit TRIAD_SESSION_HMAC_KEY for this local session."
    }
    if ([string]::IsNullOrWhiteSpace($env:TRIAD_LICENSE_VERIFY_KEY)) {
        $env:TRIAD_LICENSE_VERIFY_KEY = New-HexKey256
        Write-Output "Generated ephemeral 256-bit TRIAD_LICENSE_VERIFY_KEY for this local session."
    }
}

$env:REDIS_URL = $RedisUrl
$env:TRIAD_CORE_BIN = $CoreBin

$args = @("--listen", $Listen, "--core-bin", $CoreBin, "--web-dir", $WebDir)
if (-not [string]::IsNullOrWhiteSpace($DbPath)) {
    $args += @("--db-path", $DbPath)
}

Write-Output "Starting Triad unified daemon on http://$Listen ..."
& $TriaddBin @args
