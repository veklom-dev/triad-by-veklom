$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

New-Item -ItemType Directory -Force -Path (Join-Path $RepoRoot "logs"), (Join-Path $RepoRoot "data") | Out-Null

# Load .env into current process environment
$envFile = Join-Path $RepoRoot ".env"
if (!(Test-Path $envFile)) {
    throw "Missing $envFile — create .env from .env.example before starting Triad."
}
Get-Content $envFile | ForEach-Object {
    $line = $_.Trim()
    if ($line -and !$line.StartsWith("#") -and $line.Contains("=")) {
        $parts = $line.Split("=", 2)
        [System.Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), "Process")
    }
}

# Ensure Redis is reachable on 127.0.0.1:6379 (native or WSL2 localhostForwarding)
$redisReachable = $false
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $iar = $tcp.BeginConnect("127.0.0.1", 6379, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne(500, $false)) {
        $tcp.EndConnect($iar)
        $redisReachable = $true
    }
    $tcp.Close()
} catch { }

if (!$redisReachable) {
    $wsl = Get-Command wsl -ErrorAction SilentlyContinue
    if ($wsl) {
        & wsl -u root -e sh -c 'redis-server --bind 127.0.0.1 --port 6379 --maxmemory-policy noeviction --daemonize yes && redis-cli ping' | Out-Null
        Start-Sleep -Seconds 1
    } else {
        throw "Redis is not reachable on 127.0.0.1:6379 and wsl is unavailable."
    }
}

# Start unified Go triadd.exe daemon on locked port 7000 if not already listening
$triadListening = Get-NetTCPConnection -LocalPort 7000 -State Listen -ErrorAction SilentlyContinue
if (!$triadListening) {
    $triaddExe = Join-Path $RepoRoot "bin\triadd.exe"
    $coreBin = $env:TRIAD_CORE_BIN
    if (!$coreBin) { $coreBin = Join-Path $RepoRoot "bin\triad-core-mcp.exe" }
    $webDir = $env:TRIAD_WEB_DIR
    if (!$webDir) { $webDir = Join-Path $RepoRoot "dist" }
    $listen = $env:TRIAD_DAEMON_LISTEN
    if (!$listen) { $listen = "127.0.0.1:7000" }

    Start-Process -FilePath $triaddExe `
        -WorkingDirectory $RepoRoot `
        -ArgumentList "--listen", $listen, "--core-bin", $coreBin, "--web-dir", $webDir `
        -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $RepoRoot "logs\triadd.out.log") `
        -RedirectStandardError (Join-Path $RepoRoot "logs\triadd.err.log") | Out-Null
}

# Wait up to 8s for /api/health
$ready = $false
for ($i = 0; $i -lt 16; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:7000/api/health" -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            Write-Output "TRIAD_READY_7000=$($resp.Content)"
            $ready = $true
            break
        }
    } catch { }
}
if (!$ready) {
    Write-Output "TRIAD_FAILED_TO_START"
    if (Test-Path (Join-Path $RepoRoot "logs\triadd.err.log")) {
        Get-Content (Join-Path $RepoRoot "logs\triadd.err.log") -Tail 30
    }
    exit 1
}
