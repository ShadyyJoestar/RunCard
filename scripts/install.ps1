[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\RunCard\bin"
)

$ErrorActionPreference = "Stop"

$Repo = "ShadyyJoestar/RunCard"
$BinaryName = "runcard.exe"

# Ensure TLS 1.2+ on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7+ manages TLS automatically
}

# Detect architecture (check WOW64 var first for 32-bit PowerShell on 64-bit Windows)
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($arch.ToUpperInvariant()) {
    "AMD64" { $AssetName = "runcard-windows-amd64.exe" }
    default {
        throw "Unsupported Windows architecture '$arch'. Supported: AMD64 (x64). Please build from source with Go."
    }
}

if ([string]::IsNullOrWhiteSpace($Version) -or $Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    $DisplayVer = "latest"
} else {
    $NormalizedTag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$NormalizedTag"
    $DisplayVer = $NormalizedTag
}

$AssetUrl = "$BaseUrl/$AssetName"
$ChecksumsUrl = "$BaseUrl/checksums.txt"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("runcard-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $TempBin = Join-Path $TempDir $AssetName
    $TempChecksums = Join-Path $TempDir "checksums.txt"

    Write-Host "Downloading RunCard ($DisplayVer) for windows/amd64..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $AssetUrl -OutFile $TempBin -UseBasicParsing

    Write-Host "Downloading SHA256 checksums..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $TempChecksums -UseBasicParsing

    $ExpectedHash = $null
    foreach ($line in Get-Content -LiteralPath $TempChecksums) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        $parts = $trimmed -split '\s+', 2
        if ($parts.Length -eq 2) {
            $filePart = ($parts[1].TrimStart('*').Trim()) -replace '^\./', ''
            if ($filePart -eq $AssetName) {
                $ExpectedHash = $parts[0].Trim().ToUpperInvariant()
                break
            }
        }
    }

    if (-not $ExpectedHash) {
        throw "Could not find SHA256 entry for '$AssetName' in checksums.txt."
    }

    $ActualHash = (Get-FileHash -LiteralPath $TempBin -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA256 checksum mismatch for '$AssetName'! Expected: $ExpectedHash, Got: $ActualHash"
    }
    Write-Host "Checksum verified (SHA256 OK)." -ForegroundColor Green

    if (-not (Test-Path -LiteralPath $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }

    $DestPath = Join-Path $InstallDir $BinaryName
    Copy-Item -LiteralPath $TempBin -Destination $DestPath -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = @()
    if ($UserPath) {
        $PathEntries = $UserPath -split ';' | Where-Object { $_.Trim() -ne "" }
    }
    $NormalizedInstall = $InstallDir.TrimEnd('\')
    $AlreadyInPath = $PathEntries | Where-Object { $_.Trim().TrimEnd('\') -ieq $NormalizedInstall }

    if (-not $AlreadyInPath) {
        $NewUserPath = if ([string]::IsNullOrWhiteSpace($UserPath)) {
            $InstallDir
        } else {
            "$($UserPath.TrimEnd(';'));$InstallDir"
        }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        if (-not (($env:Path -split ';') | Where-Object { $_.Trim().TrimEnd('\') -ieq $NormalizedInstall })) {
            $env:Path = "$($env:Path.TrimEnd(';'));$InstallDir"
        }
        Write-Host "Added '$InstallDir' to User PATH." -ForegroundColor Yellow
        Write-Host "Restart other open terminals if 'runcard' is not recognized there yet." -ForegroundColor DarkYellow
    }

    Write-Host ""
    Write-Host "RunCard installed to: $DestPath" -ForegroundColor Green
    Write-Host "Verify with: runcard --version"
}
finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}