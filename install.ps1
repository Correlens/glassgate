# Glasstap installer for Windows (PowerShell 5.1+ / 7+).
# Default: downloads the native glasstap-<tag>-windows-x86_64.exe release binary, verifies its SHA-256 checksum,
# and installs glasstap.exe + gtap.exe into %LOCALAPPDATA%\glasstap\bin.
# Pass -Wsl to use the legacy WSL2 source-checkout installer instead.
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$Repo = "Correlens/glasstap",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "glasstap\bin"),
    [switch]$Wsl,
    [string]$Dir = (Join-Path $env:LOCALAPPDATA "glasstap\repo"),
    [string]$Ref = "main",
    [switch]$BuildFromSource,
    [switch]$NoPathUpdate
)

$ErrorActionPreference = "Stop"

function Write-Info([string]$Msg) { Write-Host "[install] $Msg" }
function Write-Warn([string]$Msg) { Write-Warning "[install] $Msg" }

function Add-ToUserPath([string]$PathEntry) {
    if ($NoPathUpdate) { return }
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $pathEntries = if ($userPath) { $userPath -split ';' | Where-Object { $_ -ne '' } } else { @() }
    if (-not ($pathEntries -contains $PathEntry)) {
        $newPath = if ($userPath) { "$userPath;$PathEntry" } else { $PathEntry }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Info "Added $PathEntry to your User PATH (open a new terminal to use 'glasstap' / 'gtap')."
    }
}

if ($Wsl) {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "Git is required for -Wsl install. Install Git for Windows (https://git-scm.com/) and re-run."
    }
    $hasWsl = [bool](Get-Command wsl.exe -ErrorAction SilentlyContinue)
    if (-not $hasWsl) {
        throw "WSL2 was not detected. Omit -Wsl to install the native Windows executable instead."
    }
    $gitUrl = "https://github.com/$Repo.git"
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
        Write-Info "Cloning Glasstap into $Dir..."
        git clone --depth 1 --branch $Ref $gitUrl $Dir
    }
    $wslRepo = (& wsl.exe wslpath -a $Dir 2>$null).Trim()
    if (-not $wslRepo) { throw "Failed to resolve WSL2 path for $Dir." }
    Write-Info "Installing Glasstap inside WSL2..."
    if ($BuildFromSource) {
        & wsl.exe -- bash -lc '"$1/install.sh" --build --aliases --yes' _ $wslRepo
    } else {
        & wsl.exe -- bash -lc '"$1/install.sh" --aliases --yes' _ $wslRepo
    }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    foreach ($name in @("glasstap", "gtap")) {
        $shimPath = Join-Path $InstallDir "$name.cmd"
        $shimLines = @(
            "@echo off",
            "setlocal",
            "wsl.exe bash -lc ""PATH=`$HOME/.local/bin:`$PATH; exec $name `"`$@`"`" "" -- %*",
            "exit /b %ERRORLEVEL%"
        )
        Set-Content -Path $shimPath -Value $shimLines -Encoding Ascii
        Write-Info "Linked $name -> $shimPath"
    }
    Add-ToUserPath $InstallDir
    Write-Info "Glasstap (WSL2) installed. Run 'gtap start -d' and 'gtap doctor'."
    Write-Info "File Vault (optional, separate root/admin plane): run 'sudo gtap vault service install' inside WSL2 (or 'gtap vault start -d')."
    return
}

# Native Windows x86_64 release installer
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {}

$headers = @{ "User-Agent" = "glasstap-installer" }
$apiUrl = if ($Version -eq "latest") {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    "https://api.github.com/repos/$Repo/releases/tags/$Version"
}

Write-Info "Fetching release metadata from $apiUrl ..."
$release = Invoke-RestMethod -Uri $apiUrl -Headers $headers
$tag = $release.tag_name
if (-not $tag) {
    throw "Could not determine release tag from GitHub API response ($apiUrl)."
}

$exeName = "glasstap-$tag-windows-x86_64.exe"
$shaName = "$exeName.sha256"
$exeAsset = $release.assets | Where-Object { $_.name -eq $exeName } | Select-Object -First 1
$shaAsset = $release.assets | Where-Object { $_.name -eq $shaName } | Select-Object -First 1
if (-not $exeAsset) {
    throw "Release $tag does not include native Windows asset '$exeName'."
}
if (-not $shaAsset) {
    throw "Release $tag is missing required checksum asset '$shaName'. Refusing to install unverified binary."
}

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("glasstap-install-" + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
try {
    $tmpExe = Join-Path $tmpDir $exeName
    $tmpSha = Join-Path $tmpDir $shaName
    Write-Info "Downloading $exeName ..."
    Invoke-WebRequest -Uri $exeAsset.browser_download_url -OutFile $tmpExe -Headers $headers -UseBasicParsing
    Write-Info "Downloading $shaName ..."
    Invoke-WebRequest -Uri $shaAsset.browser_download_url -OutFile $tmpSha -Headers $headers -UseBasicParsing

    $shaRaw = (Get-Content -Path $tmpSha -Raw).Trim()
    if ($shaRaw -notmatch '^([0-9a-fA-F]{64})\b') {
        throw "Invalid checksum format in $shaName (expected 64 hex chars)."
    }
    $expectedHash = $Matches[1].ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $tmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 verification FAILED for $exeName (expected $expectedHash, got $actualHash). Aborting install."
    }
    Write-Info "SHA-256 verified ($expectedHash)."
    if (Get-Command cosign -ErrorAction SilentlyContinue) {
        $sumsA = $release.assets | Where-Object { $_.name -eq "SHA256SUMS" } | Select-Object -First 1
        $sigA = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.sig" } | Select-Object -First 1
        $pemA = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.pem" } | Select-Object -First 1
        if ($sumsA -and $sigA -and $pemA) {
            $tmpSums = Join-Path $tmpDir "SHA256SUMS"
            $tmpSig = Join-Path $tmpDir "SHA256SUMS.sig"
            $tmpPem = Join-Path $tmpDir "SHA256SUMS.pem"
            Invoke-WebRequest -Uri $sumsA.browser_download_url -OutFile $tmpSums -Headers $headers -UseBasicParsing
            Invoke-WebRequest -Uri $sigA.browser_download_url -OutFile $tmpSig -Headers $headers -UseBasicParsing
            Invoke-WebRequest -Uri $pemA.browser_download_url -OutFile $tmpPem -Headers $headers -UseBasicParsing
            $idRe = "^https://github\.com/$Repo/\.github/workflows/release\.yml@refs/tags/$tag$"
            & cosign verify-blob --certificate $tmpPem --signature $tmpSig --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp $idRe $tmpSums
            if ($LASTEXITCODE -ne 0) { throw "cosign signature verification FAILED for $tag; aborting install." }
            Write-Info "cosign keyless signature verified."
        }
    } else {
        Write-Info "Tip: Verify provenance with: gh attestation verify $exeName --repo $Repo (see docs/VERIFY.md)"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $destExe = Join-Path $InstallDir "glasstap.exe"
    $destAlias = Join-Path $InstallDir "gtap.exe"
    Copy-Item -Path $tmpExe -Destination $destExe -Force
    Copy-Item -Path $tmpExe -Destination $destAlias -Force
    Write-Info "Installed glasstap.exe and gtap.exe -> $InstallDir"
} finally {
    Remove-Item -Path $tmpDir -PathType Container -Recurse -Force -ErrorAction SilentlyContinue
}

Add-ToUserPath $InstallDir
Write-Info "Glasstap installed. Run 'gtap start -d' and 'gtap doctor'."
Write-Info "File Vault (optional, native Windows Cloud Filter): run 'gtap vault protect <path>' then 'gtap vault start -d' (elevated) and 'gtap vault panel --open' or 'gtap vault watch'."
