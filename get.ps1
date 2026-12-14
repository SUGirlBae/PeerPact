# PeerPact public installer for 64-bit Windows PowerShell 5.1+ / PowerShell 7+.
#   irm https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.ps1 | iex
# Optional environment variables: PEERPACT_VERSION, PEERPACT_BIN_DIR,
# PEERPACT_CLEAN=1, PEERPACT_SOURCE=1. Local invocation also accepts -Clean,
# -Source, -Version <tag>, and -BinDir <path>.
[CmdletBinding(PositionalBinding=$false)]
param(
    [Parameter(Position=0)][string]$Option,
    [switch]$Clean,
    [switch]$Source,
    [string]$Version,
    [string]$BinDir
)

# Keep helper functions and preference changes local even when piped to iex.
& {
$ErrorActionPreference = "Stop"
$Repo = "SUGirlBae/PeerPact"
if (-not $Version) { $Version = $env:PEERPACT_VERSION }
if ($Option -and $Option -ne '--clean') { throw 'Unexpected installer argument.' }
if ($Option -eq '--clean' -or $env:PEERPACT_CLEAN -eq "1") { $Clean = $true }
if ($env:PEERPACT_SOURCE -eq "1") { $Source = $true }
if (-not $BinDir) { $BinDir = $env:PEERPACT_BIN_DIR }
if (-not $BinDir) {
    $LocalAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    $BinDir = Join-Path $LocalAppData "PeerPact\bin"
}
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "This installer supports Windows only. Use get.sh on Linux or macOS."
}
if (-not [Environment]::Is64BitOperatingSystem) { throw "32-bit Windows is not supported." }
$Architecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($Architecture -ne "AMD64") { throw "Unsupported Windows architecture: $Architecture (expected windows-x86_64)." }
$Platform = "windows-x86_64"
if ($BinDir -notmatch '^[A-Za-z]:[\\/]' -or $BinDir -match '[;\r\n]') { throw 'Use an absolute local binary directory.' }
$BinDir = [IO.Path]::GetFullPath($BinDir)
$Asset = "peerpact-$Platform.zip"
$PluginAsset = 'peerpact-plugin.tar.gz'
$UpdateMode = if ($Clean) { "clean" } else { "incremental" }
$WorkDir = Join-Path ([IO.Path]::GetTempPath()) ("peerpact-install-" + [Guid]::NewGuid().ToString("N"))
$PackageDir = Join-Path $WorkDir "package"

function Save-PublicFile([string]$Uri, [string]$Destination) {
    Invoke-WebRequest -Uri $Uri -OutFile $Destination -UseBasicParsing -Headers $Headers -TimeoutSec 600
}

function Assert-Checksum([string]$File, [string]$SumsFile, [string]$Name) {
    $Expected = $null
    foreach ($RawLine in [IO.File]::ReadAllLines($SumsFile)) {
        $Fields = $RawLine.Trim() -split '\s+', 2
        if ($Fields.Count -eq 2 -and $Fields[1] -cin @($Name, "*$Name")) {
            if ($null -ne $Expected) { throw "Duplicate SHA-256 entry for $Name." }
            $Expected = $Fields[0].ToLowerInvariant()
        }
    }
    if ($Expected -notmatch '^[0-9a-f]{64}$') { throw "Missing or invalid SHA-256 entry for $Name." }
    $Actual = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) { throw "Checksum mismatch for $Name; nothing was installed." }
    Write-Host "SHA-256 verified: $Name"
}

function Expand-PeerPactArchive([string]$Archive, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        if ($Zip.Entries.Count -eq 0) { throw "Empty binary archive: $Archive" }
        foreach ($Entry in $Zip.Entries) {
            if ($Entry.FullName -cnotmatch '^bin([\\/](peerpact-(node|relay)\.exe)?)?\z') {
                throw "Unexpected binary archive entry: $($Entry.FullName)"
            }
        }
    } finally {
        $Zip.Dispose()
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $Destination
}

function Expand-Plugin([string]$Archive, [string]$Destination) {
    $Entries = & tar.exe -tzf $Archive
    if ($LASTEXITCODE -ne 0 -or -not $Entries) { throw 'Cannot read the plugin archive.' }
    foreach ($Entry in $Entries) {
        if ($Entry -cnotmatch '^plugin(/|$)' -or $Entry -match '[\\:]|/\.\.(/|$)|[. ](/|$)') {
            throw "Unsafe plugin entry: $Entry"
        }
    }
    $Details = & tar.exe -tvzf $Archive
    if ($LASTEXITCODE -ne 0 -or -not $Details -or ($Details -notmatch '^[-d]')) { throw 'Unsafe or unreadable plugin archive.' }
    & tar.exe -xzf $Archive -C $Destination
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract the plugin archive.' }
}

function Install-Binary([string]$SourceFile, [string]$Name) {
    $Destination = Join-Path $BinDir $Name
    $Old = "$Destination.old"
    if (Test-Path -LiteralPath $Old) { $Old = "$Old.$([guid]::NewGuid().ToString('N'))" }
    $MovedOld = $false
    if (Test-Path -LiteralPath $Destination -PathType Leaf) {
        # Renaming preserves the running process and its existing workload. Never
        # terminate peerpact-node here: an in-flight task may still be using it.
        for ($Attempt = 1; $Attempt -le 5; $Attempt++) {
            try {
                Move-Item -LiteralPath $Destination -Destination $Old -ErrorAction Stop
                $MovedOld = $true
                break
            } catch {
                if ($Attempt -eq 5) { throw "Cannot stage $Destination as .old: $($_.Exception.Message)" }
                Start-Sleep -Milliseconds 200
            }
        }
    }
    try {
        Move-Item -LiteralPath $SourceFile -Destination $Destination -ErrorAction Stop
    } catch {
        if ($MovedOld -and (Test-Path -LiteralPath $Old) -and -not (Test-Path -LiteralPath $Destination)) {
            Move-Item -LiteralPath $Old -Destination $Destination -ErrorAction Stop
        }
        throw
    }
    if ($MovedOld) { Write-Host "Previous executable: $Old" }
    Write-Host "Installed $Destination"
}

$Headers = @{ 'User-Agent' = 'PeerPact-Installer' }
$Staging = $null
try {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js 22+ is required.' }
    $NodeVersion = & node --version
    if ($LASTEXITCODE -ne 0 -or $NodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 22) { throw 'Node.js 22+ is required.' }
    if (-not $Source -and -not $Version) {
        try {
            $Latest = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30
        } catch {
            if ($null -eq $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 404) { throw }
            Write-Host 'No latest public release (404); building from source.'
            $Source = $true
        }
        if (-not $Source) {
            if ($null -eq $Latest -or $Latest.tag_name -isnot [string] -or -not $Latest.tag_name) { throw 'Invalid release metadata.' }
            $Version = $Latest.tag_name
        }
    }
    if ($Version -and $Version -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]*\z') { throw 'Invalid release tag.' }
    $DisplayVersion = if ($Version) { $Version } else { 'source' }
    Write-Host "==> Installing PeerPact ($DisplayVersion, $Platform; plugin update: $UpdateMode)"
    New-Item -ItemType Directory -Path $WorkDir | Out-Null
    if (-not $Source) {
        $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
        $SumsFile = Join-Path $WorkDir 'SHA256SUMS'
        Save-PublicFile "$BaseUrl/SHA256SUMS" $SumsFile
        foreach ($File in @($Asset, $PluginAsset)) {
            $Archive = Join-Path $WorkDir $File
            Save-PublicFile "$BaseUrl/$File" $Archive
            Assert-Checksum $Archive $SumsFile $File
        }
        Expand-PeerPactArchive (Join-Path $WorkDir $Asset) $PackageDir
        Expand-Plugin (Join-Path $WorkDir $PluginAsset) $PackageDir
    } else {
        foreach ($Command in @("git", "cargo")) {
            if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) {
                throw "$Command is required for the source fallback. Install it, then retry."
            }
        }
        $CloneArgs = @("clone", "--depth", "1")
        if ($Version) { $CloneArgs += @("--branch", $Version) }
        $CloneArgs += @("https://github.com/$Repo.git", (Join-Path $WorkDir "source"))
        & git @CloneArgs
        if ($LASTEXITCODE -ne 0) { throw "Could not clone the PeerPact source." }
        $SourceRoot = Join-Path $WorkDir "source"
        Push-Location -LiteralPath $SourceRoot
        try { & cargo build --target-dir target --release --locked -p peerpact-node -p peerpact-relay }
        finally { Pop-Location }
        if ($LASTEXITCODE -ne 0) { throw "The PeerPact source build failed." }
        New-Item -ItemType Directory -Force -Path (Join-Path $PackageDir "bin") | Out-Null
        Copy-Item -LiteralPath (Join-Path $SourceRoot "target\release\peerpact-node.exe") -Destination (Join-Path $PackageDir "bin\peerpact-node.exe")
        Copy-Item -LiteralPath (Join-Path $SourceRoot "target\release\peerpact-relay.exe") -Destination (Join-Path $PackageDir "bin\peerpact-relay.exe")
        Copy-Item -LiteralPath (Join-Path $SourceRoot "plugin") -Destination (Join-Path $PackageDir "plugin") -Recurse
    }
    $NodeInstaller = Join-Path $PackageDir 'plugin\scripts\install-antigravity.mjs'
    $Binaries = @('peerpact-node.exe', 'peerpact-relay.exe')
    foreach ($Required in @('bin\peerpact-node.exe', 'bin\peerpact-relay.exe', 'plugin\scripts\install-antigravity.mjs', 'plugin\plugin.json')) {
        if (-not (Test-Path -LiteralPath (Join-Path $PackageDir $Required) -PathType Leaf)) { throw "Missing $Required." }
    }
    & node $NodeInstaller --dry-run --update-mode $UpdateMode | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Antigravity plugin preflight failed.' }
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $Staging = Join-Path $BinDir ('.peerpact-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Staging | Out-Null
    foreach ($Name in $Binaries) {
        if (Test-Path -LiteralPath (Join-Path $BinDir $Name) -PathType Container) { throw "Directory conflicts with $Name." }
        Copy-Item -LiteralPath (Join-Path $PackageDir "bin\$Name") -Destination $Staging
    }
    foreach ($Name in $Binaries) { Install-Binary (Join-Path $Staging $Name) $Name }
    & node $NodeInstaller --apply --update-mode $UpdateMode
    if ($LASTEXITCODE -ne 0) { throw "Antigravity plugin installation failed." }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = if ($UserPath) { $UserPath -split ";" } else { @() }
    if ($PathParts -notcontains $BinDir) {
        $NewPath = if ($UserPath) { "$UserPath;$BinDir" } else { $BinDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$BinDir;$env:Path"
        Write-Host "Added $BinDir to the user PATH; restart terminals to pick it up."
    }
    Write-Host 'PeerPact installed. Drain and restart running processes to use the new binaries.'
} finally {
    if ($Staging) { Remove-Item -LiteralPath $Staging -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
}
}
