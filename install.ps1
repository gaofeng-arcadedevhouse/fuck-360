# fuck-360 PowerShell Installer (Windows PowerShell 5.1 & PowerShell 7 compatible)
# Usage (Run PowerShell as Administrator):
#   irm https://raw.githubusercontent.com/gaofeng-arcadedevhouse/fuck-360/main/install.ps1 | iex
# Download & add to PATH only (skip running `fuck-360 install`):
#   $env:FUCK360_DOWNLOAD_ONLY="1"; irm https://raw.githubusercontent.com/gaofeng-arcadedevhouse/fuck-360/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

# Enforce TLS 1.2 for Windows PowerShell 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-Host "[ERROR] Administrator privileges required. Please right-click PowerShell and choose 'Run as Administrator'." -ForegroundColor Red
    exit 1
}

$Repo = "gaofeng-arcadedevhouse/fuck-360"
$BaseUrl = if ($env:FUCK360_DOWNLOAD_BASE) {
    $env:FUCK360_DOWNLOAD_BASE.TrimEnd("/")
} else {
    "https://github.com/$Repo/releases/latest/download"
}

$InstallDir = Join-Path $env:ProgramFiles "fuck-360"
$InstallExe = Join-Path $InstallDir "fuck-360.exe"
$TmpDir = Join-Path $env:TEMP ("fuck-360-install-" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
    $TmpExe = Join-Path $TmpDir "fuck-360.exe"
    $TmpSha = Join-Path $TmpDir "fuck-360.exe.sha256"

    Write-Host "[1/4] Downloading latest fuck-360.exe ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri "$BaseUrl/fuck-360.exe" -OutFile $TmpExe -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/fuck-360.exe.sha256" -OutFile $TmpSha -UseBasicParsing

    Write-Host "[2/4] Verifying SHA-256 checksum ..." -ForegroundColor Cyan
    $ExpectedHash = ((Get-Content $TmpSha -Raw).Trim() -split "\s+")[0].ToLowerInvariant()
    $ActualHash = (Get-FileHash -Path $TmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch! Expected: $ExpectedHash, Actual: $ActualHash"
    }
    Write-Host "      Verified: $ActualHash" -ForegroundColor Green

    Write-Host "[3/4] Installing to $InstallDir and updating system PATH ..." -ForegroundColor Cyan
    $existingSvc = Get-Service -Name "Fuck360Guard" -ErrorAction SilentlyContinue
    if ($null -ne $existingSvc -and $existingSvc.Status -ne "Stopped") {
        Stop-Service -Name "Fuck360Guard" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
    Get-Process -Name "fuck-360" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path $TmpExe -Destination $InstallExe -Force

    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $segments = if ($machinePath) { $machinePath -split ";" } else { @() }
    $targetNorm = $InstallDir.TrimEnd("\").ToLowerInvariant()
    $hasDir = $segments | Where-Object { $_ -and $_.TrimEnd("\").ToLowerInvariant() -eq $targetNorm }
    if (-not $hasDir) {
        $newPath = if ($machinePath -and -not $machinePath.EndsWith(";")) {
            "$machinePath;$InstallDir"
        } else {
            "$machinePath$InstallDir"
        }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "Machine")
    }
    if (-not ($env:Path -split ";" | Where-Object { $_ -and $_.TrimEnd("\").ToLowerInvariant() -eq $targetNorm })) {
        $env:Path = "$env:Path;$InstallDir"
    }

    if ($env:FUCK360_DOWNLOAD_ONLY -eq "1") {
        Write-Host "[4/4] Binary installed and PATH updated (skipped automatic shield install)." -ForegroundColor Green
        Write-Host "      Next: run 'fuck-360 ui', 'fuck-360 scan', or 'fuck-360 install'."
    } else {
        Write-Host "[4/4] Enabling 4-layer shield, Guard Service and tray autostart ..." -ForegroundColor Cyan
        & $InstallExe install
        Write-Host "      Launching fuck-360 control panel and system tray ..." -ForegroundColor Cyan
        Start-Process -FilePath $InstallExe -ArgumentList "--gui-no-elevate"
    }

    Write-Host ""
    Write-Host "[DONE] fuck-360 is running! Control panel opened and tray icon pinned for startup." -ForegroundColor Green
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
