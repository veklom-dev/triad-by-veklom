<#
.SYNOPSIS
Assembles a self-contained Triad v2.0.0 release bundle with optional Authenticode
signing (signtool.exe) and a SHA-256 integrity manifest.

.EXAMPLE
# Unsigned local staging bundle
.\scripts\package-release.ps1

# Signed production bundle using a Windows certificate store thumbprint (HSM / EV cert)
.\scripts\package-release.ps1 -CertThumbprint $env:TRIAD_SIGN_THUMBPRINT -RequireSign

# Signed production bundle using a PFX file + env-supplied password
.\scripts\package-release.ps1 -PfxPath $env:TRIAD_SIGN_PFX -PfxPasswordEnv TRIAD_SIGN_PFX_PASSWORD -RequireSign
#>
param(
    [string]$Version = "2.0.0",
    [string]$OutRoot = "release",
    [string]$CertThumbprint = $env:TRIAD_SIGN_THUMBPRINT,
    [string]$PfxPath = $env:TRIAD_SIGN_PFX,
    [string]$PfxPasswordEnv = "TRIAD_SIGN_PFX_PASSWORD",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$RequireSign,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BundleDir = Join-Path $RepoRoot (Join-Path $OutRoot "triad-v$Version")

if (Test-Path $BundleDir) {
    Remove-Item -Recurse -Force $BundleDir
}
New-Item -ItemType Directory -Force -Path $BundleDir | Out-Null

$Folders = @("bin", "lib", "dist", "sdks", "deploy", "docs", "compliance", "windows-native", "gcloud-native")
foreach ($folder in $Folders) {
    $src = Join-Path $RepoRoot $folder
    if (Test-Path $src) {
        Copy-Item -Recurse -Force $src (Join-Path $BundleDir $folder)
    }
}

# Optional Authenticode signing of Windows PE binaries (.exe / .dll) BEFORE hashing SHA256SUMS.txt
$WantSign = $RequireSign.IsPresent -or (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) -or (-not [string]::IsNullOrWhiteSpace($PfxPath))
$SignedCount = 0

if ($WantSign) {
    $SignTool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if (-not $SignTool) {
        $KitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
        if (Test-Path $KitsRoot) {
            $Found = Get-ChildItem -Path $KitsRoot -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1
            if ($Found) { $SignTool = $Found }
        }
    }
    if (-not $SignTool) {
        throw "Authenticode signing requested, but signtool.exe (Windows SDK) was not found."
    }

    $SignToolPath = if ($SignTool.Path) { $SignTool.Path } else { $SignTool.FullName }
    $Targets = Get-ChildItem -Path (Join-Path $BundleDir "bin"),(Join-Path $BundleDir "lib") -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in ".exe", ".dll" }

    foreach ($target in $Targets) {
        $args = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
        if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
            $args += @("/sha1", $CertThumbprint.Trim())
        } elseif (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
            if (-not (Test-Path $PfxPath)) {
                throw "Authenticode PFX file not found: $PfxPath"
            }
            $args += @("/f", $PfxPath)
            $pfxPwd = [Environment]::GetEnvironmentVariable($PfxPasswordEnv)
            if (-not [string]::IsNullOrWhiteSpace($pfxPwd)) {
                $args += @("/p", $pfxPwd)
            }
        } else {
            throw "Authenticode signing requires -CertThumbprint (TRIAD_SIGN_THUMBPRINT) or -PfxPath (TRIAD_SIGN_PFX)."
        }
        $args += $target.FullName
        & $SignToolPath @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed on $($target.FullName) with exit code $LASTEXITCODE"
        }
        & $SignToolPath verify /pa /v $target.FullName
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe verify /pa /v failed on $($target.FullName) with exit code $LASTEXITCODE"
        }
        $sig = Get-AuthenticodeSignature -FilePath $target.FullName
        if ($sig.Status -ne "Valid") {
            throw "Post-sign Authenticode verification failed on $($target.FullName): Status=$($sig.Status)"
        }
        $SignedCount++
    }
    Write-Output "Authenticode signed $SignedCount PE binary/DLL file(s) with SHA-256 + RFC 3161 timestamp."
} else {
    Write-Output "Authenticode signing skipped (no -CertThumbprint / -PfxPath configured)."
}

# Generate SHA-256 integrity manifest AFTER any signing so hashes match final binaries
$ManifestPath = Join-Path $BundleDir "SHA256SUMS.txt"
$Lines = New-Object System.Collections.Generic.List[string]
Get-ChildItem -Path $BundleDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    if ($_.FullName -eq $ManifestPath) { return }
    $hash = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLowerInvariant()
    $rel = $_.FullName.Substring($BundleDir.Length + 1).Replace('\', '/')
    $Lines.Add("$hash  $rel")
}
Set-Content -Path $ManifestPath -Value $Lines -Encoding UTF8

Write-Output "Release bundle assembled at: $BundleDir"
Write-Output "Files hashed in SHA256SUMS.txt: $($Lines.Count)"
