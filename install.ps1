# Glassgate installer for Windows (PowerShell 5.1+ / 7+ via WSL2).
# Clones or updates the repository, installs inside WSL2 if available, and creates CLI shims in %LOCALAPPDATA%\glassgate\bin.
[CmdletBinding()]
param(
    [string]$Dir = (Join-Path $env:LOCALAPPDATA "glassgate\repo"),
    [string]$Ref = "main",
    [string]$Repo = "https://github.com/Correlens/glassgate.git",
    [switch]$BuildFromSource
)

$ErrorActionPreference = "Stop"

function Write-Info([string]$Msg) { Write-Host "[install] $Msg" }
function Write-Warn([string]$Msg) { Write-Warning "[install] $Msg" }

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is required to install Glassgate. Install Git for Windows (https://git-scm.com/) and re-run."
}

$hasWsl = [bool](Get-Command wsl.exe -ErrorAction SilentlyContinue)
if (-not $hasWsl) {
    Write-Warn "WSL2 was not detected. Glassgate requires Linux (or WSL2 on Windows) for transparent nftables/proc attribution."
}

# Clone or update repo
if (Test-Path (Join-Path $Dir ".git")) {
    Write-Info "Updating existing checkout in $Dir (ref: $Ref)..."
    git -C $Dir fetch --depth 1 origin $Ref
    git -C $Dir checkout -q $Ref 2>$null
    git -C $Dir pull --ff-only origin $Ref
} else {
    if ((Test-Path $Dir) -and ((Get-ChildItem -Force $Dir | Measure-Object).Count -gt 0)) {
        throw "$Dir already exists and is not a git repository. Pass -Dir <path> to pick another folder."
    }
    $parent = Split-Path -Parent $Dir
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    Write-Info "Cloning Glassgate into $Dir..."
    git clone --depth 1 --branch $Ref $Repo $Dir
}

# Install binary inside WSL2 when available
if ($hasWsl) {
    $wslRepo = (& wsl.exe wslpath -a $Dir 2>$null).Trim()
    if ($wslRepo) {
        Write-Info "Installing Glassgate inside WSL2..."
        if ($BuildFromSource) {
            & wsl.exe -- bash -lc '"$1/install.sh" --build --aliases --yes' _ $wslRepo
        } else {
            & wsl.exe -- bash -lc '"$1/install.sh" --aliases --yes' _ $wslRepo
        }
    }
}

# Create glassgate.cmd and ggate.cmd shims in %LOCALAPPDATA%\glassgate\bin
$binDir = Join-Path $env:LOCALAPPDATA "glassgate\bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

foreach ($name in @("glassgate", "ggate")) {
    $shimPath = Join-Path $binDir "$name.cmd"
    $shimLines = @(
        "@echo off",
        "setlocal",
        "where wsl.exe >nul 2>nul",
        "if %ERRORLEVEL%==0 (",
        "  wsl.exe bash -lc ""PATH=`$HOME/.local/bin:`$PATH; exec $name `"`$@`"`" "" -- %*",
        "  exit /b %ERRORLEVEL%",
        ")",
        "echo Glassgate requires WSL2 on Windows. 1>&2",
        "exit /b 1"
    )
    Set-Content -Path $shimPath -Value $shimLines -Encoding Ascii
    Write-Info "Linked $name -> $shimPath"
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$pathEntries = if ($userPath) { $userPath -split ';' } else { @() }
if (-not ($pathEntries -contains $binDir)) {
    $newPath = if ($userPath) { "$userPath;$binDir" } else { $binDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Info "Added $binDir to your User PATH (open a new terminal to use 'glassgate' / 'ggate')."
}

Write-Info "Glassgate installed. Run 'ggate start -d' and 'ggate doctor' in WSL2 or PowerShell."
