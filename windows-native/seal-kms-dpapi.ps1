<#
.SYNOPSIS
  Seals Triad KMS HMAC keys using native Windows DPAPI (TPM-backed CurrentUser/LocalMachine store).
  Zero plaintext secrets are written to disk.
#>
param(
    [ValidateSet("CurrentUser", "LocalMachine")]
    [string]$Scope = "CurrentUser",
    [string]$OutFile = (Join-Path $PSScriptRoot "triad-kms.dpapi.json")
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security

function New-CsprngHex32 {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    return (($bytes | ForEach-Object { $_.ToString("x2") }) -join "")
}

function Protect-DpapiString([string]$PlainText, [string]$ScopeName) {
    $dpapiScope = [System.Security.Cryptography.DataProtectionScope]::$ScopeName
    $raw = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    $enc = [System.Security.Cryptography.ProtectedData]::Protect($raw, $null, $dpapiScope)
    return [Convert]::ToBase64String($enc)
}

$sealed = [ordered]@{
    schemaVersion = "veklom.triad.dpapi.v1"
    scope         = $Scope
    createdUtc    = (Get-Date).ToUniversalTime().ToString("o")
    keys          = [ordered]@{
        TRIAD_SESSION_HMAC_KEY   = Protect-DpapiString (New-CsprngHex32) $Scope
        TRIAD_LICENSE_VERIFY_KEY = Protect-DpapiString (New-CsprngHex32) $Scope
        TRIAD_AUDIT_HMAC_KEY     = Protect-DpapiString (New-CsprngHex32) $Scope
    }
}

$sealed | ConvertTo-Json -Depth 4 | Set-Content -Path $OutFile -Encoding UTF8
Write-Output "SEALED_DPAPI_OK: $OutFile (scope=$Scope)"
