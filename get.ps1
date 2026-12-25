# PeerPact public installer for 64-bit Windows PowerShell 5.1+ / PowerShell 7+.
#   irm https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.ps1 | iex
# Release installs verify a detached Ed25519 signature before any archive is used.
[CmdletBinding(PositionalBinding=$false)]
param(
    [Parameter(Position=0)][string]$Option,
    [switch]$Clean,
    [switch]$Source,
    [string]$Version,
    [string]$BinDir,
    [string]$Channel,
    [switch]$AllowDowngrade,
    [string]$PubkeyFile
)

# Keep helper functions and preference changes local even when piped to iex.
& {
$ErrorActionPreference = "Stop"
$Repo = "SUGirlBae/PeerPact"
if (-not $Version) { $Version = $env:PEERPACT_VERSION }
if ($Option -and $Option -ne '--clean') { throw 'Unexpected installer argument.' }
if ($Option -eq '--clean' -or $env:PEERPACT_CLEAN -eq "1") { $Clean = $true }
if ($env:PEERPACT_SOURCE -eq "1") { $Source = $true }
$ChannelExplicit = $false
if ($Channel) { $ChannelExplicit = $true }
elseif ($env:PEERPACT_CHANNEL) { $Channel = $env:PEERPACT_CHANNEL; $ChannelExplicit = $true }
else { $Channel = 'stable' }
if ($env:PEERPACT_ALLOW_DOWNGRADE -eq '1') { $AllowDowngrade = $true }
if (-not $PubkeyFile) { $PubkeyFile = $env:PEERPACT_RELEASE_PUBKEY_FILE }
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
$ApiBaseUrl = if ($env:PEERPACT_API_BASE_URL) { $env:PEERPACT_API_BASE_URL.TrimEnd('/') } else { 'https://api.github.com' }
$ReleaseBaseUrl = if ($env:PEERPACT_RELEASE_BASE_URL) { $env:PEERPACT_RELEASE_BASE_URL.TrimEnd('/') } else { "https://github.com/$Repo/releases/download" }
$HomeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$PluginTarget = Join-Path $HomeDir '.gemini\config\plugins\peerpact'
$StateFile = Join-Path $BinDir '.peerpact-release.json'
$TxState = Join-Path $BinDir '.peerpact-tx'
$NodeBin = Join-Path $BinDir 'peerpact-node.exe'
$RelayBin = Join-Path $BinDir 'peerpact-relay.exe'
$WorkDir = Join-Path ([IO.Path]::GetTempPath()) ("peerpact-install-" + [Guid]::NewGuid().ToString("N"))
$PackageDir = Join-Path $WorkDir "package"
$MaxMetadataBytes = 1048576
$MaxSumsBytes = 1048576
$MaxSignatureBytes = 65536
$MaxAssetBytes = 67108864
$MaxUncompressedBytes = 134217728
$MaxArchiveEntries = 2000
$MaxCompressionRatio = 40
function Invoke-NodeScript {
    param(
        [Parameter(Mandatory=$true)][string]$Script,
        [string[]]$ScriptArgs = @()
    )
    # Write CommonJS to a temp .cjs file so Windows PowerShell 5.1 does not strip inner double quotes.
    $ScriptFile = Join-Path ([IO.Path]::GetTempPath()) ("peerpact-node-" + [Guid]::NewGuid().ToString("N") + ".cjs")
    try {
        [IO.File]::WriteAllText($ScriptFile, $Script, (New-Object System.Text.UTF8Encoding($false)))
        & node $ScriptFile @ScriptArgs
    } finally {
        if (Test-Path -LiteralPath $ScriptFile) {
            Remove-Item -LiteralPath $ScriptFile -Force -ErrorAction SilentlyContinue
        }
    }
}
$EndpointMode = Invoke-NodeScript -Script @'
const allow = process.argv[4] === "1";
let allLoopbackHttp = true;
for (const raw of process.argv.slice(2, 4)) {
  const url = new URL(raw);
  if (url.username || url.password || url.search || url.hash) throw new Error("Invalid release base URL");
  if (url.protocol === "http:") {
    if (!(allow && ["127.0.0.1", "localhost"].includes(url.hostname))) throw new Error("Release endpoints require HTTPS");
  } else if (url.protocol === "https:") {
    allLoopbackHttp = false;
  } else {
    throw new Error("Release endpoints require HTTPS");
  }
}
process.stdout.write(allLoopbackHttp && allow ? "loopback" : "strict");
'@ -ScriptArgs @($ApiBaseUrl, $ReleaseBaseUrl, $(if ($env:PEERPACT_ALLOW_LOOPBACK_TEST_HTTP -eq '1') { '1' } else { '0' }))
if ($LASTEXITCODE -ne 0) { throw 'Refusing a non-HTTPS or non-loopback release endpoint.' }
if ($EndpointMode.Trim() -eq 'loopback') {
    $RequireAttestation = ($env:PEERPACT_REQUIRE_ATTESTATION -eq '1')
} else {
    if ($env:PEERPACT_ALLOW_LOOPBACK_TEST_HTTP -eq '1') {
        throw 'Refusing loopback test HTTP override for non-loopback or HTTPS release endpoints.'
    }
    $RequireAttestation = $true
}

# Load a persisted validated channel only when no flag/environment selected one.
if (-not $ChannelExplicit -and (Test-Path -LiteralPath $StateFile -PathType Leaf)) {
    $Persisted = Invoke-NodeScript -Script @'
const fs = require("node:fs");
try {
  const state = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  if (state && (state.channel === "stable" || state.channel === "beta")) process.stdout.write(state.channel);
} catch {}
'@ -ScriptArgs @($StateFile)
    if ($LASTEXITCODE -eq 0 -and ($Persisted -eq 'stable' -or $Persisted -eq 'beta')) { $Channel = $Persisted }
}
if ($Channel -cnotin @('stable', 'beta')) { throw "Invalid release channel: $Channel" }

function Assert-ReleaseEndpoints {
    if (-not $EndpointMode) { throw 'Release endpoint policy was not evaluated.' }
}

function Save-PublicFile([string]$Uri, [string]$Destination, [long]$MaxBytes) {
    $Request = [System.Net.HttpWebRequest]::Create($Uri)
    $Request.Method = 'GET'
    $Request.UserAgent = 'PeerPact-Installer'
    $Request.Timeout = 15000
    $Request.ReadWriteTimeout = 600000
    $Request.AllowAutoRedirect = $Uri.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)
    $UriHost = ([Uri]$Uri).Host
    if ($UriHost -in @('127.0.0.1', 'localhost')) { $Request.Proxy = $null }
    $Response = $null
    $Input = $null
    $Output = $null
    try {
        try { $Response = $Request.GetResponse() }
        catch [System.Net.WebException] {
            $Response = $_.Exception.Response
            $Status = if ($Response) { [int]$Response.StatusCode } else { 0 }
            if ($Status -eq 404) { return 404 }
            throw
        }
        if ([int]$Response.StatusCode -ne 200) { throw "Download returned HTTP $([int]$Response.StatusCode): $Uri" }
        if ($Uri.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase) -and $Response.ResponseUri.Scheme -ne 'https') { throw 'Refusing an HTTPS-to-HTTP redirect.' }
        if ($Response.ContentLength -gt $MaxBytes) { throw "archive_size_exceeded: declared response exceeds $MaxBytes bytes" }
        $Input = $Response.GetResponseStream()
        $Output = [IO.File]::Create($Destination)
        $Buffer = New-Object byte[] 81920
        $Total = [long]0
        while (($Read = $Input.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
            $Total += $Read
            if ($Total -gt $MaxBytes) { throw "archive_size_exceeded: streamed response exceeds $MaxBytes bytes" }
            $Output.Write($Buffer, 0, $Read)
        }
        $Output.Flush()
        return 200
    } catch {
        if ($Output) { $Output.Dispose(); $Output = $null }
        if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue }
        throw
    } finally {
        if ($Output) { $Output.Dispose() }
        if ($Input) { $Input.Dispose() }
        if ($Response) { $Response.Dispose() }
        $Request = $null
    }
}

function Resolve-ReleaseVersion {
    $ReleasePath = if ($Channel -eq 'stable') { 'releases/latest' } else { 'releases?per_page=30' }
    $Metadata = Join-Path $WorkDir 'release.json'
    $Status = Save-PublicFile "$ApiBaseUrl/repos/$Repo/$ReleasePath" $Metadata $MaxMetadataBytes
    if ($Status -eq 404) { throw 'no_eligible_release' }
    $Resolved = Invoke-NodeScript -Script @'
const fs = require("node:fs");
const data = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const channel = process.argv[3];
const candidates = channel === "beta" ? data : [data];
if (!Array.isArray(candidates)) process.exit(1);
const release = candidates.find((item) => item && item.draft !== true && (channel === "beta" || item.prerelease !== true));
const tag = release?.tag_name;
if (typeof tag !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(tag)) process.exit(1);
process.stdout.write(tag);
'@ -ScriptArgs @($Metadata, $Channel)
    if ($LASTEXITCODE -ne 0 -or -not $Resolved) { throw 'no_eligible_release' }
    return $Resolved.Trim()
}

function Assert-ReleaseSignature([string]$SumsFile, [string]$SigFile, [string]$KeyFile, [string]$Tag) {
    $Digest = Invoke-NodeScript -Script @'
const fs = require("node:fs");
const crypto = require("node:crypto");
const [repo, tag, sumsFile, sigFile, keyFile] = process.argv.slice(2);
const sumsText = fs.readFileSync(sumsFile, "utf8");
const envelope = JSON.parse(fs.readFileSync(sigFile, "utf8"));
const keys = envelope && typeof envelope === "object" && !Array.isArray(envelope) ? Object.keys(envelope).sort() : [];
if (JSON.stringify(keys) !== JSON.stringify(["repo", "schemaVersion", "sha256sumsSha256", "signature", "tag"])
  || envelope.schemaVersion !== 1 || envelope.repo !== repo || envelope.tag !== tag
  || !/^[a-f0-9]{64}$/.test(envelope.sha256sumsSha256)) throw new Error("release signature repo/tag/schema mismatch");
const sumsDigest = crypto.createHash("sha256").update(Buffer.from(sumsText, "utf8")).digest("hex");
if (sumsDigest !== envelope.sha256sumsSha256) throw new Error("signed SHA256SUMS digest mismatch");
const signature = Buffer.from(envelope.signature, "base64");
if (signature.length !== 64 || signature.toString("base64") !== envelope.signature) throw new Error("invalid canonical Ed25519 signature");
const pem = fs.readFileSync(keyFile, "utf8");
if (!pem.includes("-----BEGIN PUBLIC KEY-----") || pem.includes("PRIVATE KEY")) throw new Error("a public SPKI key is required");
const key = crypto.createPublicKey(pem);
if (key.asymmetricKeyType !== "ed25519") throw new Error("release key must be Ed25519");
const message = `peerpact-release-v1\nrepo=${repo}\ntag=${tag}\nsha256sums=${sumsDigest}\n${sumsText}`;
if (!crypto.verify(null, Buffer.from(message, "utf8"), key, signature)) throw new Error("release signature invalid");
process.stdout.write(sumsDigest);
'@ -ScriptArgs @($Repo, $Tag, $SumsFile, $SigFile, $KeyFile)
    if ($LASTEXITCODE -ne 0 -or $Digest -cnotmatch '^[0-9a-f]{64}$') { throw 'Release signature verification failed; nothing was installed.' }
    Write-Host "Ed25519 release signature verified: $Tag"
    return $Digest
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
    # Compute SHA-256 via .NET directly so PS 5.1 works even if invoked with a pwsh 7 PSModulePath.
    $Sha256 = [System.Security.Cryptography.SHA256]::Create()
    $FileStream = $null
    try {
        $FileStream = [IO.File]::OpenRead($File)
        $Actual = [BitConverter]::ToString($Sha256.ComputeHash($FileStream)).Replace('-', '').ToLowerInvariant()
    } finally {
        if ($FileStream) { $FileStream.Dispose() }
        $Sha256.Dispose()
    }
    if ($Actual -ne $Expected) { throw "Checksum mismatch for $Name; nothing was installed." }
    Write-Host "SHA-256 verified: $Name"
}

function Assert-SumsAllowlist([string]$SumsFile, [string]$PlatformName) {
    Invoke-NodeScript -Script @'
const fs = require("node:fs");
const [sumsFile, platform] = process.argv.slice(2);
const allowed = new Set([
  "peerpact-windows-x86_64.zip",
  "peerpact-linux-x86_64.tar.gz",
  "peerpact-linux-aarch64.tar.gz",
  "peerpact-darwin-arm64.tar.gz",
  "peerpact-darwin-x86_64.tar.gz",
  "peerpact-plugin.tar.gz",
  "get.sh",
  "get.ps1",
]);
const host = `peerpact-${platform}.zip`;
const required = new Set([host, "peerpact-plugin.tar.gz"]);
const lines = fs.readFileSync(sumsFile, "utf8").split(/\r?\n/);
const seen = new Set();
for (const line of lines) {
  if (line === "") continue;
  const match = /^([0-9a-fA-F]{64})[ \t]+([^\s*].*)$/.exec(line);
  if (!match) throw new Error(`invalid_sha256sums line: ${line}`);
  const name = match[2];
  if (!allowed.has(name)) throw new Error(`disallowed_sha256sums_asset: ${name}`);
  if (/[\\/:]/.test(name) || name !== name.trim() || name.includes("..")) throw new Error(`unsafe SHA256SUMS asset name: ${name}`);
  if (seen.has(name)) throw new Error(`duplicate_sha256sums_asset: ${name}`);
  seen.add(name);
}
if (!seen.size) throw new Error("empty_sha256sums");
for (const name of required) if (!seen.has(name)) throw new Error(`missing_sha256sums_asset: ${name}`);
'@ -ScriptArgs @($SumsFile, $PlatformName)
    if ($LASTEXITCODE -ne 0) { throw 'Invalid or disallowed SHA256SUMS allowlist.' }
}

function Assert-Attestation([string]$AssetPath, [string]$AssetName) {
    if (-not $RequireAttestation) { return }
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'attestation_verification_failed: gh is required for release attestation.' }
    $OutFile = Join-Path $WorkDir "attestation-$AssetName.json"
    $ErrFile = Join-Path $WorkDir "attestation-$AssetName.err"
    $RefFile = Join-Path $WorkDir "attestation-ref-$AssetName.json"
    & gh attestation verify $AssetPath --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml" --format json 1> $OutFile 2> $ErrFile
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutFile)) {
        throw "attestation_verification_failed: gh attestation verification failed for $AssetName."
    }
    & node $AttestScript $OutFile $Repo $Version $AssetPath $script:TagCommit $AssetName $RefFile
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $RefFile -PathType Leaf)) { throw "attestation_verification_failed: invalid attestation claims for $AssetName." }
    Write-Host "GitHub artifact attestation verified: $AssetName"
}

function Expand-PeerPactArchive([string]$Archive, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        if ($Zip.Entries.Count -eq 0) { throw "Empty binary archive: $Archive" }
        if ($Zip.Entries.Count -gt $MaxArchiveEntries) { throw "archive_entry_count_exceeded: binary archive exceeds $MaxArchiveEntries entries" }
        $TotalUncompressed = [long]0
        foreach ($Entry in $Zip.Entries) {
            if ($Entry.FullName -cnotmatch '^bin([\\/](peerpact-(node|relay)\.exe)?)?\z') {
                throw "Unexpected binary archive entry: $($Entry.FullName)"
            }
            $UnixType = ($Entry.ExternalAttributes -shr 16) -band 0xF000
            if ($UnixType -notin @(0, 0x4000, 0x8000)) { throw "Links or special files are forbidden: $($Entry.FullName)" }
            $TotalUncompressed += $Entry.Length
            if ($TotalUncompressed -gt $MaxUncompressedBytes) { throw "archive_uncompressed_size_exceeded: archive exceeds $MaxUncompressedBytes bytes" }
        }
        $CompressedLength = (Get-Item -LiteralPath $Archive).Length
        if (($TotalUncompressed -gt 16777216 -or $CompressedLength -ge 1048576) -and $CompressedLength -gt 0 -and ($TotalUncompressed / $CompressedLength) -gt $MaxCompressionRatio) {
            throw "archive_compression_ratio_exceeded: archive ratio exceeds $MaxCompressionRatio"
        }
    } finally {
        $Zip.Dispose()
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $Destination
}

function Expand-Plugin([string]$Archive, [string]$Destination) {
    & node $ArchiveScript $Archive 'plugin'
    if ($LASTEXITCODE -ne 0) { throw 'Unsafe or unreadable plugin archive.' }
    # Prefer System32 bsdtar so Git Bash's GNU tar on PATH does not interpret C:\ as a remote host.
    $TarExe = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\tar.exe' } else { '' }
    if (-not $TarExe -or -not (Test-Path -LiteralPath $TarExe -PathType Leaf)) { $TarExe = 'tar' }
    & $TarExe -xzf $Archive -C $Destination
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract the plugin archive.' }
}

function Assert-VersionTransition {
    if ($Source) { return }
    $TagArg = if ($Version) { $Version } else { '-' }
    Invoke-NodeScript -Script @'
const fs = require("node:fs");
const [file, rawCandidate, channel, allow] = process.argv.slice(2);
const candidate = rawCandidate === "-" ? "" : rawCandidate;
function parse(value) {
  const match = /^[vV]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(value.trim());
  if (!match) throw new Error("invalid_semver");
  const core = match.slice(1, 4).map(Number);
  if (core.some((number) => !Number.isSafeInteger(number))) throw new Error("invalid_semver");
  const pre = match[4] ? match[4].split(".").map((part) => (/^(?:0|[1-9]\d*)$/.test(part) ? Number(part) : part)) : [];
  return { core, pre };
}
function compare(a, b) {
  for (let i = 0; i < 3; i += 1) if (a.core[i] !== b.core[i]) return a.core[i] < b.core[i] ? -1 : 1;
  if (a.pre.length === 0 || b.pre.length === 0) {
    if (a.pre.length === b.pre.length) return 0;
    return a.pre.length === 0 ? 1 : -1;
  }
  const length = Math.max(a.pre.length, b.pre.length);
  for (let i = 0; i < length; i += 1) {
    if (i >= a.pre.length) return -1;
    if (i >= b.pre.length) return 1;
    if (a.pre[i] === b.pre[i]) continue;
    if (typeof a.pre[i] === "number" && typeof b.pre[i] === "number") return a.pre[i] < b.pre[i] ? -1 : 1;
    if (typeof a.pre[i] === "number") return -1;
    if (typeof b.pre[i] === "number") return 1;
    return a.pre[i] < b.pre[i] ? -1 : 1;
  }
  return 0;
}
const next = parse(candidate);
if (channel === "stable" && next.pre.length) throw new Error("prerelease_disallowed_on_stable");
if (!fs.existsSync(file)) process.exit(0);
const state = JSON.parse(fs.readFileSync(file, "utf8"));
if (state.schemaVersion !== 1) throw new Error("invalid_release_state");
if (state.installedTag === null || state.installedTag === undefined) process.exit(0);
if (typeof state.installedTag !== "string") throw new Error("invalid_release_state");
const current = parse(state.installedTag);
const comparison = compare(next, current);
if (comparison < 0 && allow !== "1") throw new Error("downgrade_blocked");
'@ -ScriptArgs @($StateFile, $TagArg, $Channel, $(if ($AllowDowngrade) { '1' } else { '0' }))
    if ($LASTEXITCODE -ne 0) { throw 'Release transition rejected (downgrade or channel policy).' }
}

function Install-Binary([string]$SourceFile, [string]$Name) {
    $Destination = Join-Path $BinDir $Name
    $Old = "$Destination.old"
    if (Test-Path -LiteralPath $Old) { $Old = "$Old.$([guid]::NewGuid().ToString('N'))" }
    if (Test-Path -LiteralPath $Destination -PathType Leaf) {
        # Renaming preserves a running process and its existing workload.
        for ($Attempt = 1; $Attempt -le 5; $Attempt++) {
            try {
                Move-Item -LiteralPath $Destination -Destination $Old -ErrorAction Stop
                $script:CreatedOld += $Old
                break
            } catch {
                if ($Attempt -eq 5) { throw "Cannot stage $Destination as .old: $($_.Exception.Message)" }
                Start-Sleep -Milliseconds 200
            }
        }
    }
    Move-Item -LiteralPath $SourceFile -Destination $Destination -ErrorAction Stop
    Write-Host "Installed $Destination"
}

$TxHelper = Join-Path $WorkDir 'peerpact-tx.mjs'
$AttestScript = Join-Path $WorkDir 'verify-attestation.cjs'
$ArchiveScript = Join-Path $WorkDir 'validate-archive.cjs'
$TxJs = @'
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
const args = process.argv.slice(2);
const cmd = args[0];
const opts = { bin: [] };
for (let i = 1; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--state') opts.state = args[++i];
  else if (arg === '--plugin') opts.plugin = args[++i];
  else if (arg === '--statefile') opts.statefile = args[++i];
  else if (arg === '--bin') opts.bin.push(args[++i]);
  else if (arg === '--tx') opts.tx = args[++i];
  else if (arg === '--tag') opts.tag = args[++i];
  else if (arg === '--channel') opts.channel = args[++i];
  else if (arg === '--digest') opts.digest = args[++i];
  else if (arg === '--commit') opts.commit = args[++i];
  else if (arg === '--owner-pid') opts.ownerPid = Number(args[++i]);
  else if (arg === '--owner-start-ms') opts.ownerStartMs = Number(args[++i]);
  else if (arg === '--platform') opts.platform = args[++i];
  else if (arg === '--arch') opts.arch = args[++i];
  else if (arg === '--attestation-ref') opts.attestationRef = args[++i];
  else if (arg === '--attestation-ref-file') opts.attestationRefFile = args[++i];
  else throw new Error(`Unknown argument: ${arg}`);
}
const clean = (value) => (value === '-' || value === undefined || value === null ? '' : value);
opts.tag = clean(opts.tag); opts.channel = clean(opts.channel) || 'stable'; opts.digest = clean(opts.digest); opts.commit = clean(opts.commit); opts.platform = clean(opts.platform); opts.arch = clean(opts.arch); opts.attestationRef = clean(opts.attestationRef); opts.attestationRefFile = clean(opts.attestationRefFile);
function coded(code, message) { const error = new Error(message); error.code = code; return error; }
function digestBuffer(buffer) { return crypto.createHash('sha256').update(buffer).digest('hex'); }
function digestFile(file) { return digestBuffer(fs.readFileSync(file)); }
function lstat(file) { try { return fs.lstatSync(file); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; } }
function samePath(left, right) {
  const canonical = (value) => {
    let current = path.resolve(String(value ?? ''));
    const tail = [];
    for (;;) {
      try { return path.join(fs.realpathSync.native(current), ...tail.slice().reverse()); }
      catch { const parent = path.dirname(current); if (parent === current) return path.resolve(String(value ?? '')); tail.push(path.basename(current)); current = parent; }
    }
  };
  const a = canonical(left); const b = canonical(right);
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}
function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try { fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`, 'utf8'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
}
function pidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  try { process.kill(pid, 0); return true; }
  catch (error) { if (error?.code === 'ESRCH' || error?.code === 'EINVAL') return false; if (error?.code === 'EPERM') return true; throw error; }
}
function ownStartMs() { return Date.now() - Math.round(process.uptime() * 1000); }
function processStartMsOf(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return null;
  try {
    if (process.platform === 'linux') {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'); const close = stat.lastIndexOf(')');
      if (close === -1) return null;
      const rest = stat.slice(close + 2).trim().split(/\s+/); const ticks = Number(rest[19]);
      const match = /^btime\s+(\d+)/m.exec(fs.readFileSync('/proc/stat', 'utf8'));
      if (!match || !Number.isFinite(ticks)) return null;
      return Number(match[1]) * 1000 + ticks * 10;
    }
    if (process.platform === 'win32') {
      for (const exe of ['powershell.exe', 'pwsh']) {
        try {
          const out = execFileSync(exe, ['-NoProfile', '-NonInteractive', '-Command', `try { $p = Get-Process -Id ${pid} -ErrorAction Stop; [DateTimeOffset]::new($p.StartTime.ToUniversalTime()).ToUnixTimeMilliseconds() } catch { exit 3 }`], { encoding: 'utf8', timeout: 5000 }).trim();
          const value = Number(out); if (Number.isFinite(value) && value > 0) return value;
        } catch {}
      }
      return null;
    }
    const out = execFileSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', timeout: 5000 }).trim();
    const value = Date.parse(out); return Number.isFinite(value) ? value : null;
  } catch { return null; }
}
function bootIdentity() {
  if (process.platform === 'linux') {
    try { const id = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(); if (/^[a-f0-9-]{16,64}$/i.test(id)) return { bootId: id, bootEpochMs: null }; } catch {}
  }
  const epoch = Date.now() - os.uptime() * 1000;
  return { bootId: `epoch:${Math.round(epoch)}`, bootEpochMs: epoch };
}
const BOOT_ID = bootIdentity();
const SELF_START_MS = ownStartMs();
let selfToken = '';
function recordIsLive(record) {
  if (!record || typeof record !== 'object') return false;
  if (Number.isSafeInteger(record.pid) && record.pid === process.pid) return typeof record.processStartToken === 'string' ? record.processStartToken === selfToken : true;
  const alive = pidAlive(record.pid);
  if (alive !== true) return false;
  if (typeof record.bootId === 'string' && record.bootId !== BOOT_ID.bootId) {
    const bothEpoch = typeof record.bootEpochMs === 'number' && typeof BOOT_ID.bootEpochMs === 'number';
    if (!bothEpoch || Math.abs(record.bootEpochMs - BOOT_ID.bootEpochMs) > 60000) return false;
  }
  if (Number.isSafeInteger(record.processStartMs) && record.processStartMs > 0) {
    const actual = processStartMsOf(record.pid);
    if (actual !== null && Math.abs(actual - record.processStartMs) > 5000) return false;
  }
  return true;
}
function lockFile(stateDir) { return path.join(stateDir, 'update.lock'); }
function journalFile(stateDir) { return path.join(stateDir, 'transaction.json'); }
function acquireLock(stateDir, txId) {
  fs.mkdirSync(stateDir, { recursive: true });
  const file = lockFile(stateDir);
  const ownerPid = Number.isSafeInteger(opts.ownerPid) && opts.ownerPid > 0 ? opts.ownerPid : process.pid;
  const ownerStart = Number.isFinite(opts.ownerStartMs) && opts.ownerStartMs > 0 ? Math.round(opts.ownerStartMs) : Math.round(ownerPid === process.pid ? SELF_START_MS : (processStartMsOf(ownerPid) ?? SELF_START_MS));
  const lockToken = crypto.randomUUID();
  selfToken = lockToken;
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      try { fs.writeFileSync(fd, `${JSON.stringify({ schemaVersion: 1, pid: ownerPid, processStartMs: ownerStart, processStartToken: lockToken, bootId: BOOT_ID.bootId, bootEpochMs: BOOT_ID.bootEpochMs, txId })}\n`, 'utf8'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      return lockToken;
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      let record;
      try { record = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw coded('transaction_locked', `Update lock is unreadable: ${file}`); }
      if (!record || typeof record !== 'object') throw coded('transaction_locked', `Update lock is unreadable: ${file}`);
      if (recordIsLive(record)) throw coded('transaction_locked', `Another installer holds ${file} (PID ${record?.pid})`);
      const quarantine = `${file}.quarantine-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
      try { fs.renameSync(file, quarantine); } catch (e) { if (e?.code === 'ENOENT') continue; throw coded('transaction_locked', `Could not quarantine stale lock ${file}: ${e.message}`); }
      let quarantined;
      try { quarantined = JSON.parse(fs.readFileSync(quarantine, 'utf8')); }
      catch { try { if (!fs.existsSync(file)) fs.renameSync(quarantine, file); } catch {} throw coded('transaction_locked', `Quarantined update lock is unreadable: ${file}`); }
      if (quarantined?.pid !== record.pid || quarantined?.txId !== record.txId || quarantined?.processStartMs !== record.processStartMs || quarantined?.processStartToken !== record.processStartToken) {
        try { if (!fs.existsSync(file)) fs.renameSync(quarantine, file); } catch {}
        throw coded('transaction_locked', `Update lock changed during stale takeover: ${file}`);
      }
      try { fs.unlinkSync(quarantine); } catch (e) { if (e?.code !== 'ENOENT') throw e; }
    }
  }
  throw coded('transaction_locked', `Could not acquire update lock: ${file}`);
}
function releaseLock(stateDir, txId, lockToken) {
  const file = lockFile(stateDir);
  try { const record = JSON.parse(fs.readFileSync(file, 'utf8')); if (record?.txId !== txId) return; if (lockToken && record?.processStartToken !== lockToken) return; fs.unlinkSync(file); }
  catch (error) { if (error?.code !== 'ENOENT') throw error; }
}
function assertLockOwnership(stateDir, journal) {
  const file = lockFile(stateDir);
  let record;
  try { record = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw coded('transaction_locked', `Update lock is missing or unreadable: ${file}`); }
  if (!record || record.txId !== journal.txId || !journal.lockToken || record.processStartToken !== journal.lockToken) throw coded('transaction_locked', `Update lock ownership mismatch for ${file}`);
  if (record.pid !== undefined && pidAlive(record.pid) !== true) throw coded('transaction_locked', `Update lock holder is not alive: ${file}`);
}
function readJournal(stateDir) {
  let journal;
  try { journal = JSON.parse(fs.readFileSync(journalFile(stateDir), 'utf8')); }
  catch (error) { if (error?.code === 'ENOENT') return null; throw coded('invalid_transaction_journal', `Cannot read transaction journal: ${error.message}`); }
  const phases = ['checked', 'verified', 'prepared', 'committing', 'ready', 'rolled_back', 'failed'];
  if (!journal || typeof journal !== 'object' || !phases.includes(journal.phase) || typeof journal.txId !== 'string' || !/^[0-9a-fA-F-]+$/.test(journal.txId) || !Array.isArray(journal.history) || !Array.isArray(journal.binaries)) throw coded('invalid_transaction_journal', 'Invalid transaction journal schema');
  return journal;
}
function assertTarget(target, label) { const info = lstat(target); if (info?.isSymbolicLink()) throw coded('unsafe_transaction_target', `${label} must not be a symbolic link: ${target}`); return info; }
function walkFiles(root, prefix) {
  const out = {};
  function visit(dir, rel) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name); const info = fs.lstatSync(full); const nextRel = rel ? `${rel}/${name}` : name;
      if (info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot contains a symbolic link: ${nextRel}`);
      if (info.isDirectory()) visit(full, nextRel);
      else if (info.isFile()) out[`${prefix}/${nextRel}`] = digestFile(full);
      else throw coded('snapshot_integrity_failed', `Snapshot contains an unsupported file: ${nextRel}`);
    }
  }
  visit(root, '');
  return out;
}
function copyRegularAtomic(source, destination) {
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  const tmp = `${destination}.peerpact-tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.copyFileSync(source, tmp);
  try { fs.renameSync(tmp, destination); }
  catch (error) { try { fs.unlinkSync(tmp); } catch {} throw error; }
}
function validateJournalContainment(journal) {
  const expectedState = path.resolve(opts.state);
  if (!samePath(journal.stateDir ?? '', expectedState)) throw coded('uncontained_journal_path', 'Journal stateDir is outside authorized state directory');
  if (!samePath(journal.pluginDir ?? '', opts.plugin)) throw coded('uncontained_journal_path', 'Journal pluginDir is outside authorized plugin target');
  if (journal.releaseStateFile !== undefined && journal.releaseStateFile !== null && !samePath(journal.releaseStateFile, opts.statefile)) throw coded('uncontained_journal_path', 'Journal releaseStateFile is outside authorized release state path');
  const authorizedBins = opts.bin.map((item) => path.resolve(item));
  if (journal.binaries.length !== authorizedBins.length) throw coded('uncontained_journal_path', 'Journal binary set does not match authorized binaries');
  for (let i = 0; i < journal.binaries.length; i += 1) if (!samePath(journal.binaries[i]?.path ?? '', authorizedBins[i])) throw coded('uncontained_journal_path', 'Journal binary path is outside authorized binary targets');
  const expectedSnapshot = path.resolve(path.join(expectedState, 'lkg', journal.txId));
  if (!samePath(journal.snapshotDir ?? '', expectedSnapshot)) throw coded('uncontained_journal_path', 'Journal snapshotDir escapes LKG root');
}
function validateSnapshot(journal) {
  if (!journal.snapshotDir || !journal.snapshotManifest || typeof journal.snapshotManifest !== 'object' || Array.isArray(journal.snapshotManifest)) throw coded('snapshot_integrity_failed', 'Transaction snapshot manifest is missing');
  const manifest = journal.snapshotManifest;
  if (journal.snapshotManifestSha256 !== digestBuffer(Buffer.from(JSON.stringify(manifest), 'utf8'))) throw coded('snapshot_integrity_failed', 'Snapshot manifest SHA-256 mismatch');
  const actual = {};
  function visit(dir, rel) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name); const info = fs.lstatSync(full); const next = rel ? `${rel}/${name}` : name;
      if (info.isSymbolicLink()) throw coded('snapshot_integrity_failed', `Snapshot symlink rejected: ${next}`);
      if (info.isDirectory()) visit(full, next);
      else if (info.isFile()) actual[next] = digestFile(full);
      else throw coded('snapshot_integrity_failed', `Snapshot special file rejected: ${next}`);
    }
  }
  visit(path.resolve(journal.snapshotDir), '');
  const expectedKeys = Object.keys(manifest).sort();
  const actualKeys = Object.keys(actual).sort();
  if (JSON.stringify(expectedKeys) !== JSON.stringify(actualKeys)) throw coded('snapshot_integrity_failed', 'Snapshot file set does not match manifest');
  for (const key of expectedKeys) {
    if (!/^[a-zA-Z0-9._/-]+$/.test(key) || key.startsWith('/') || key.split('/').some((part) => !part || part === '.' || part === '..')) throw coded('snapshot_integrity_failed', `Unsafe snapshot manifest path: ${key}`);
    if (!/^[a-f0-9]{64}$/.test(manifest[key]) || actual[key] !== manifest[key]) throw coded('snapshot_integrity_failed', `Snapshot hash mismatch: ${key}`);
  }
}
function restoreFromSnapshot(journal) {
  validateJournalContainment(journal); validateSnapshot(journal);
  const snapshotDir = path.resolve(journal.snapshotDir);
  const manifest = journal.snapshotManifest;
  if (journal.pluginExisted) {
    fs.rmSync(journal.pluginDir, { recursive: true, force: true });
    fs.mkdirSync(path.dirname(journal.pluginDir), { recursive: true });
    fs.cpSync(path.join(snapshotDir, 'plugin'), journal.pluginDir, { recursive: true, dereference: false });
  } else fs.rmSync(journal.pluginDir, { recursive: true, force: true });
  for (const binary of journal.binaries) {
    if (binary.existed) {
      const snapDir = path.resolve(snapshotDir, 'binaries');
      const expectedSnap = path.resolve(snapDir, path.basename(binary.path));
      const candidate = path.resolve(binary.snapshot ?? expectedSnap);
      if (!samePath(candidate, expectedSnap)) throw coded('uncontained_journal_path', 'Journal binary snapshot pointer escapes or mismatches authorized snapshot path');
      const rel = path.basename(expectedSnap);
      const key = `binaries/${rel}`;
      if (!manifest[key] || !/^[a-f0-9]{64}$/.test(manifest[key])) throw coded('snapshot_integrity_failed', `Missing snapshot manifest entry for ${key}`);
      if (lstat(expectedSnap)?.isSymbolicLink()) throw coded('snapshot_integrity_failed', 'Snapshot binary must not be a symbolic link');
      if (digestFile(expectedSnap) !== manifest[key]) throw coded('snapshot_integrity_failed', `Snapshot binary hash mismatch for ${key}`);
      copyRegularAtomic(expectedSnap, binary.path);
    } else if (lstat(binary.path)) fs.unlinkSync(binary.path);
  }
  const stateSnap = path.join(snapshotDir, 'release-state.json');
  if (journal.stateExisted) { if (!manifest['release-state.json'] || digestFile(stateSnap) !== manifest['release-state.json']) throw coded('snapshot_integrity_failed', 'Snapshot release-state hash mismatch'); copyRegularAtomic(stateSnap, opts.statefile); }
  else if (lstat(opts.statefile)) fs.unlinkSync(opts.statefile);
}
function makeSnapshot(stateDir, txId) {
  const snapshotDir = path.join(stateDir, 'lkg', txId); fs.mkdirSync(snapshotDir, { recursive: true });
  const manifest = {};
  const pluginInfo = assertTarget(opts.plugin, 'Plugin directory');
  const pluginExisted = Boolean(pluginInfo);
  if (pluginInfo) {
    if (!pluginInfo.isDirectory()) throw coded('unsafe_transaction_target', `Plugin target is not a directory: ${opts.plugin}`);
    fs.cpSync(opts.plugin, path.join(snapshotDir, 'plugin'), { recursive: true, dereference: false, errorOnExist: true });
    Object.assign(manifest, walkFiles(path.join(snapshotDir, 'plugin'), 'plugin'));
  }
  const binaries = opts.bin.map((binaryPath) => {
    const info = assertTarget(binaryPath, 'Binary'); const existed = Boolean(info);
    if (info && !info.isFile()) throw coded('unsafe_transaction_target', `Binary target is not a regular file: ${binaryPath}`);
    const snap = path.join(snapshotDir, 'binaries', path.basename(binaryPath));
    if (existed) { fs.mkdirSync(path.dirname(snap), { recursive: true }); fs.copyFileSync(binaryPath, snap); manifest[`binaries/${path.basename(binaryPath)}`] = digestFile(snap); }
    return { path: path.resolve(binaryPath), existed, snapshot: snap };
  });
  const stateInfo = assertTarget(opts.statefile, 'Release state'); const stateExisted = Boolean(stateInfo);
  if (stateInfo) { if (!stateInfo.isFile()) throw coded('unsafe_transaction_target', `Release state is not a file: ${opts.statefile}`); fs.copyFileSync(opts.statefile, path.join(snapshotDir, 'release-state.json')); manifest['release-state.json'] = digestFile(path.join(snapshotDir, 'release-state.json')); }
  return { snapshotDir, manifest, binaries, pluginExisted, stateExisted };
}
function workingStateBase(stateFile) {
  try { const existing = JSON.parse(fs.readFileSync(stateFile, 'utf8')); if (existing && typeof existing === 'object' && existing.schemaVersion === 1) return existing; } catch {}
  return { schemaVersion: 1, channel: 'stable', installedTag: null, installedVersion: null, installedCommit: null, installedDigest: null, lastKnownGood: null, pendingTransaction: null, allowDowngrade: false, updatedAt: null };
}
function manifestFileSet(entries) {
  const manifest = { schemaVersion: 1, entries };
  return { ...manifest, sha256: digestBuffer(Buffer.from(JSON.stringify(manifest), 'utf8')) };
}
function manifestFor(root) {
  const entries = [];
  function visit(dir, rel) { for (const name of fs.readdirSync(dir).sort()) { const full = path.join(dir, name); const info = fs.lstatSync(full); const next = rel ? `${rel}/${name}` : name; if (info.isSymbolicLink()) throw coded('unsafe_transaction_target', `Plugin manifest encountered symbolic link: ${next}`); if (info.isDirectory()) visit(full, next); else if (info.isFile()) entries.push({ path: next, sha256: digestFile(full), size: info.size }); } }
  if (lstat(root)) visit(root, '');
  return manifestFileSet(entries);
}
function verifyRestoredHealth(journal) {
  const manifest = journal.snapshotManifest ?? {};
  for (const binary of journal.binaries) {
    if (!binary.existed) continue;
    const expected = manifest[`binaries/${path.basename(binary.path)}`];
    const info = lstat(binary.path);
    if (!info?.isFile() || info.isSymbolicLink() || !/^[a-f0-9]{64}$/.test(expected ?? '') || digestFile(binary.path) !== expected) throw coded('health_verifier_failed', `Restored binary does not match snapshot: ${binary.path}`);
  }
  if (journal.stateExisted) {
    const info = lstat(opts.statefile);
    if (!info?.isFile() || info.isSymbolicLink() || !/^[a-f0-9]{64}$/.test(manifest['release-state.json'] ?? '') || digestFile(opts.statefile) !== manifest['release-state.json']) throw coded('health_verifier_failed', 'Restored release state does not match snapshot');
  }
  if (!journal.pluginExisted) return;
  const pluginInfo = lstat(journal.pluginDir);
  if (!pluginInfo?.isDirectory() || pluginInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin directory is missing or linked');
  const actualPlugin = walkFiles(journal.pluginDir, 'plugin');
  const expectedPlugin = Object.fromEntries(Object.entries(manifest).filter(([key]) => key.startsWith('plugin/')));
  if (JSON.stringify(Object.keys(actualPlugin).sort()) !== JSON.stringify(Object.keys(expectedPlugin).sort()) || Object.keys(expectedPlugin).some((key) => actualPlugin[key] !== expectedPlugin[key])) throw coded('health_verifier_failed', 'Restored plugin files do not match snapshot');
  const manifestPath = path.join(journal.pluginDir, 'plugin.json');
  const manifestInfo = lstat(manifestPath);
  if (!manifestInfo?.isFile() || manifestInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin manifest is missing or linked');
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch { throw coded('health_verifier_failed', `Restored plugin manifest is unreadable: ${manifestPath}`); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || JSON.stringify(Object.keys(parsed).sort()) !== JSON.stringify(['author', 'homepage', 'name', 'repository']) || parsed.name !== 'PeerPact') throw coded('health_verifier_failed', 'Restored plugin manifest is invalid');
  const installer = path.join(journal.pluginDir, 'scripts', 'install-antigravity.mjs');
  const installerInfo = lstat(installer);
  if (!installerInfo?.isFile() || installerInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin installer entrypoint is missing or linked');
  try { execFileSync(process.execPath, ['--check', installer], { shell: false, timeout: 30000, windowsHide: true }); }
  catch (error) { throw coded('health_verifier_failed', `Restored plugin installer syntax check failed: ${error.message}`); }
  const markerPath = path.join(journal.pluginDir, '.peerpact-install.json');
  const markerInfo = lstat(markerPath);
  if (markerInfo) {
    if (!markerInfo.isFile() || markerInfo.isSymbolicLink()) throw coded('health_verifier_failed', 'Restored plugin ownership marker is not a regular file');
    let marker;
    try { marker = JSON.parse(fs.readFileSync(markerPath, 'utf8')); } catch { throw coded('health_verifier_failed', 'Restored plugin ownership marker is unreadable'); }
    if (marker?.version !== 1 || marker.name !== 'peerpact' || marker.mode !== 'copy' || !marker.files || typeof marker.files !== 'object' || Array.isArray(marker.files)) throw coded('health_verifier_failed', 'Restored plugin ownership marker is invalid');
    for (const [rel, hash] of Object.entries(marker.files)) {
      const parts = rel.split('/');
      if (!rel || rel === '.peerpact-install.json' || parts.some((part) => !part || part === '.' || part === '..' || /[\\:]/.test(part)) || !/^[a-f0-9]{64}$/.test(hash)) throw coded('health_verifier_failed', 'Restored plugin ownership marker contains an unsafe path or hash');
      let file = journal.pluginDir;
      for (const part of parts) {
        file = path.join(file, part);
        const info = lstat(file);
        if (!info || info.isSymbolicLink()) throw coded('health_verifier_failed', `Restored plugin ownership file is missing or linked: ${rel}`);
      }
      const fileInfo = lstat(file);
      if (!fileInfo.isFile() || digestFile(file) !== hash) throw coded('health_verifier_failed', `Restored plugin ownership hash mismatch: ${rel}`);
    }
  }
}
function recoverUnlocked(stateDir) {
  const journal = readJournal(stateDir);
  if (!journal || journal.phase === 'ready' || journal.phase === 'rolled_back') return;
  journal.stateDir = stateDir;
  try {
    validateJournalContainment(journal);
    if (journal.phase === 'checked' || journal.phase === 'verified') throw coded('missing_health_verifier', 'Cannot mark pre-snapshot recovery healthy without explicit health proof');
    if (!journal.snapshotDir) throw coded('snapshot_integrity_failed', 'Committing journal has no snapshot');
    restoreFromSnapshot(journal);
    verifyRestoredHealth(journal);
    journal.phase = 'rolled_back'; journal.updatedAt = new Date().toISOString(); journal.history.push({ phase: 'rolled_back', at: journal.updatedAt }); writeJsonAtomic(journalFile(stateDir), journal);
  } catch (error) {
    try { journal.phase = 'failed'; journal.failure = { message: error.message, code: error.code ?? null }; journal.updatedAt = new Date().toISOString(); writeJsonAtomic(journalFile(stateDir), journal); } catch {}
    throw error;
  }
}
function begin() {
  fs.mkdirSync(opts.state, { recursive: true });
  const txId = crypto.randomUUID(); const lockToken = acquireLock(opts.state, txId);
  try {
    recoverUnlocked(opts.state);
    const base = { schemaVersion: 1, txId, lockToken, phase: 'checked', stateDir: path.resolve(opts.state), pluginDir: path.resolve(opts.plugin), releaseStateFile: path.resolve(opts.statefile), binaries: opts.bin.map((item) => ({ path: path.resolve(item), existed: false, snapshot: null })), snapshotDir: null, snapshotManifest: {}, snapshotManifestSha256: null, pluginExisted: false, stateExisted: false, history: [], createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
    writeJsonAtomic(journalFile(opts.state), base);
    base.phase = 'verified'; base.history.push({ phase: 'checked', at: base.createdAt }, { phase: 'verified', at: new Date().toISOString() }); writeJsonAtomic(journalFile(opts.state), base);
    const snapshot = makeSnapshot(opts.state, txId);
    base.snapshotDir = snapshot.snapshotDir; base.snapshotManifest = snapshot.manifest; base.snapshotManifestSha256 = digestBuffer(Buffer.from(JSON.stringify(snapshot.manifest), 'utf8')); base.binaries = snapshot.binaries; base.pluginExisted = snapshot.pluginExisted; base.stateExisted = snapshot.stateExisted;
    const pendingState = workingStateBase(opts.statefile); pendingState.pendingTransaction = { txId, phase: 'prepared', startedAt: new Date().toISOString() }; pendingState.updatedAt = new Date().toISOString(); writeJsonAtomic(opts.statefile, pendingState);
    base.phase = 'prepared'; base.history.push({ phase: 'prepared', at: new Date().toISOString() }); writeJsonAtomic(journalFile(opts.state), base);
    base.phase = 'committing'; base.history.push({ phase: 'committing', at: new Date().toISOString() }); writeJsonAtomic(journalFile(opts.state), base);
    assertLockOwnership(opts.state, base);
    process.stdout.write(txId);
  } catch (error) { releaseLock(opts.state, txId, lockToken); throw error; }
}
function rollback() {
  const journal = readJournal(opts.state);
  if (!journal) throw coded('missing_transaction_journal', 'Transaction journal is missing');
  if (opts.tx && journal.txId !== opts.tx) throw coded('invalid_transaction_journal', 'Transaction ID mismatch during rollback');
  assertLockOwnership(opts.state, journal);
  try { restoreFromSnapshot(journal); verifyRestoredHealth(journal); journal.phase = 'rolled_back'; journal.updatedAt = new Date().toISOString(); journal.history.push({ phase: 'rolled_back', at: journal.updatedAt }); writeJsonAtomic(journalFile(opts.state), journal); }
  catch (error) { try { journal.phase = 'failed'; journal.failure = { message: error.message, code: error.code ?? null }; journal.updatedAt = new Date().toISOString(); writeJsonAtomic(journalFile(opts.state), journal); } catch {} releaseLock(opts.state, journal.txId, journal.lockToken); throw error; }
  releaseLock(opts.state, journal.txId, journal.lockToken);
}
function commit() {
  const journal = readJournal(opts.state);
  if (!journal || journal.txId !== opts.tx) throw coded('invalid_transaction_journal', 'Transaction ID mismatch during commit');
  assertLockOwnership(opts.state, journal);
  const now = new Date().toISOString(); const version = opts.tag ? opts.tag.replace(/^[vV]/, '') : null;
  const binaryEntries = [];
  const binTargets = opts.bin.length ? opts.bin : journal.binaries.map((item) => item.path);
  for (const binaryPath of binTargets) { const info = lstat(binaryPath); if (info?.isFile()) binaryEntries.push({ path: path.resolve(binaryPath), sha256: digestFile(binaryPath), size: info.size }); }
  const binaryManifest = manifestFileSet(binaryEntries);
  const pluginManifest = manifestFor(opts.plugin);
  let attestationRef = null;
  if (opts.attestationRefFile) {
    try {
      const parsed = JSON.parse(fs.readFileSync(opts.attestationRefFile, 'utf8'));
      if (parsed && typeof parsed === 'object' && parsed.schemaVersion === 1 && typeof parsed.commit === 'string' && /^[a-f0-9]{40}$/.test(parsed.commit) && typeof parsed.tag === 'string' && typeof parsed.workflow === 'string' && Array.isArray(parsed.artifacts) && parsed.artifacts.length === 2) attestationRef = parsed;
    } catch {}
    if (!attestationRef) throw coded('invalid_attestation_reference', 'Verified attestation reference file is missing or malformed');
  }
  const generation = (opts.tag || opts.commit) ? { tag: opts.tag, version, commit: opts.commit || null, digest: opts.digest || null, channel: opts.channel, platform: opts.platform || process.platform, arch: opts.arch || process.arch, txId: journal.txId, attestationRef, binaryManifest, pluginManifest, verifiedAt: now } : null;
  writeJsonAtomic(opts.statefile, { schemaVersion: 1, channel: opts.channel, installedTag: opts.tag || null, installedVersion: version, installedCommit: opts.commit || null, installedDigest: opts.digest || null, lastKnownGood: generation, pendingTransaction: null, allowDowngrade: false, updatedAt: now });
  journal.phase = 'ready'; journal.updatedAt = now; journal.history.push({ phase: 'ready', at: now }); writeJsonAtomic(journalFile(opts.state), journal);
  releaseLock(opts.state, journal.txId, journal.lockToken);
}
try {
  if (cmd === 'begin') begin();
  else if (cmd === 'rollback') rollback();
  else if (cmd === 'commit') commit();
  else throw coded('invalid_transaction_command', `Unknown transaction command: ${cmd}`);
} catch (error) { process.stderr.write(`Error: ${error.code ?? 'transaction_error'}: ${error.message}\n`); process.exit(1); }
'@
$AttestJs = @'
const fs = require("node:fs");
const crypto = require("node:crypto");
const [claimsFile, repo, tag, assetPath, expectedCommit, assetName, refOutputFile] = process.argv.slice(2);
const parsed = JSON.parse(fs.readFileSync(claimsFile, "utf8"));
const claims = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" ? [parsed] : [];
if (!claims.length) throw new Error("attestation_malformed: no claims");
if (!/^[a-f0-9]{40}$/.test(String(expectedCommit || "").toLowerCase())) throw new Error("attestation_commit_missing: expected full 40-hex release commit");
const expectedCommitLower = String(expectedCommit).toLowerCase();
const expectedDigest = crypto.createHash("sha256").update(fs.readFileSync(assetPath)).digest("hex");
const expectedWorkflow = `${repo}/.github/workflows/release.yml`;
const normalizeWorkflow = (value) => { let input = String(value || "").replace(/^https?:\/\/github\.com\//i, "").replace(/^\.\//, ""); if (!input.startsWith(`${repo}/`)) input = `${repo}/${input}`; return input; };
const normalizeTag = (value) => String(value || "").replace(/^refs\/tags\//, "").replace(/^v/, "");
for (const claim of claims) {
  const result = claim?.verificationResult; const statement = result?.statement; const cert = result?.signature?.certificate;
  if (!claim || typeof claim !== "object" || !statement || typeof statement !== "object" || !Array.isArray(statement.subject) || !statement.subject.length || !cert || typeof cert !== "object") throw new Error("attestation_malformed: missing verificationResult statement/certificate");
  const digests = statement.subject.map((subject) => String(subject?.digest?.sha256 || "").toLowerCase());
  if (!digests.every((item) => /^[a-f0-9]{64}$/.test(item))) throw new Error("attestation_malformed: bad subject digest");
  if (!digests.includes(expectedDigest)) throw new Error("attestation_digest_mismatch: subject digest does not match asset");
  const candidates = [claim.workflow, cert.githubWorkflowRef, cert.buildSignerUri, cert.subjectAlternativeName].filter((value) => typeof value === "string" && value.includes(".github/workflows/"));
  const workflows = new Set(); const refs = [];
  for (const candidate of candidates) { const uri = candidate.replace(/^https?:\/\/(?:www\.)?github\.com\//i, "").replace(/^\.\//, ""); const at = uri.lastIndexOf("@"); const pathPart = at === -1 ? uri : uri.slice(0, at); workflows.add(normalizeWorkflow(pathPart)); if (at !== -1) refs.push(uri.slice(at + 1)); }
  if (workflows.size !== 1 || !workflows.has(expectedWorkflow)) throw new Error("attestation_identity_mismatch: signer workflow mismatch");
  const repositories = new Set();
  if (typeof claim.repository === "string") repositories.add(claim.repository.replace(/^https?:\/\/github\.com\//i, "").replace(/\/+$/, ""));
  for (const uri of [cert.sourceRepositoryUri, cert.buildSourceRepositoryUri]) if (typeof uri === "string" && /github\.com\//i.test(uri)) repositories.add(uri.replace(/^https?:\/\/(?:www\.)?github\.com\//i, "").replace(/\/+$/, ""));
  if (cert.sourceRepositoryOwner !== undefined && cert.sourceRepositoryName !== undefined) repositories.add(`${cert.sourceRepositoryOwner}/${cert.sourceRepositoryName}`);
  if (repositories.size !== 1 || !repositories.has(repo)) throw new Error("attestation_identity_mismatch: repository mismatch");
  for (const ref of [cert.sourceRepositoryRef, claim.ref, claim.tag]) if (typeof ref === "string") refs.push(ref);
  if (!refs.length || !refs.every((ref) => normalizeTag(ref) === normalizeTag(tag))) throw new Error("attestation_ref_mismatch: release tag mismatch");
  if (cert.githubWorkflowSha !== undefined && !/^[a-f0-9]{7,64}$/i.test(String(cert.githubWorkflowSha))) throw new Error("attestation_malformed: invalid workflow commit");
  const certCommits = [cert.sourceRepositoryDigest, cert.githubWorkflowSha].filter((value) => typeof value === "string").map((value) => value.toLowerCase());
  const fullCertCommits = certCommits.filter((value) => /^[a-f0-9]{40}$/.test(value));
  if (!fullCertCommits.length || !fullCertCommits.every((value) => value === expectedCommitLower)) throw new Error("attestation_commit_mismatch: verified certificate commit does not match resolved release commit");
  if (cert.buildSignerDigest !== undefined && !/^[a-f0-9]{40}$/i.test(String(cert.buildSignerDigest))) throw new Error("attestation_malformed: invalid build signer commit");
  if (cert.buildSignerDigest !== undefined && String(cert.buildSignerDigest).toLowerCase() !== expectedCommitLower) throw new Error("attestation_commit_mismatch: build signer commit mismatch");
}
const refPayload = { schemaVersion: 1, repo, workflow: `${repo}/.github/workflows/release.yml`, tag, commit: expectedCommitLower, asset: assetName, digest: expectedDigest, verifiedBy: "gh attestation verify --format json", verifiedAt: new Date().toISOString() };
fs.writeFileSync(refOutputFile, `${JSON.stringify(refPayload, null, 2)}\n`, { flag: "wx" });
process.stdout.write("ok");
'@
$ArchiveJs = @'
const fs = require("node:fs");
const zlib = require("node:zlib");
const [archive, root] = process.argv.slice(2);
const compressed = fs.statSync(archive).size;
const MAX_UNCOMPRESSED = 134217728;
const MAX_ENTRIES = 2000;
const MAX_RATIO = 40;
let data;
try { data = zlib.gunzipSync(fs.readFileSync(archive), { maxOutputLength: MAX_UNCOMPRESSED }); }
catch { throw new Error("Archive decompression cap exceeded or invalid gzip data"); }
const text = (buffer) => buffer.toString("utf8").replace(/\0.*$/s, "");
let offset = 0, entries = 0, totalUncompressed = 0;
while (offset + 512 <= data.length) {
  const header = data.subarray(offset, offset + 512);
  if (header.every((byte) => byte === 0)) break;
  const prefix = text(header.subarray(345, 500));
  const shortName = text(header.subarray(0, 100));
  const name = prefix ? `${prefix}/${shortName}` : shortName;
  const type = String.fromCharCode(header[156] || 48);
  if (!/^[0-7]+$/.test(text(header.subarray(124, 136)).trim())) throw new Error(`Unsafe archive entry size: ${name}`);
  const size = Number.parseInt(text(header.subarray(124, 136)).trim(), 8);
  if (!Number.isSafeInteger(size) || size < 0 || !name || name.startsWith("/") || /[\\:]/.test(name)) throw new Error(`Unsafe archive entry: ${name}`);
  const normalized = name.replace(/\/+$/, "");
  const parts = normalized.split("/");
  if (parts.some((part) => !part || part === "." || part === "..") || (normalized !== root && !normalized.startsWith(`${root}/`))) throw new Error(`Unexpected path: ${name}`);
  if (type !== "0" && type !== "5") throw new Error(`Links or special files are forbidden: ${name}`);
  entries += 1;
  if (entries > MAX_ENTRIES) throw new Error("Archive entry count exceeds cap");
  if (type === "0") totalUncompressed += size;
  if (totalUncompressed > MAX_UNCOMPRESSED) throw new Error("Archive uncompressed size cap exceeded");
  offset += 512 + Math.ceil(size / 512) * 512;
}
if (!entries || offset > data.length) throw new Error("Unsafe or empty archive");
if ((totalUncompressed > 16 * 1024 * 1024 || compressed >= 1024 * 1024) && compressed > 0 && totalUncompressed / compressed > MAX_RATIO) throw new Error("Archive compression ratio exceeds cap");
'@

$Staging = $null
$script:CreatedOld = @()
$TransactionActive = $false
$Committed = $false
$TxId = ''
$SourceCommit = ''
$TAG_COMMIT = ''
$SumsDigest = ''
$script:OwnerStartMs = [DateTimeOffset]::new((Get-Process -Id $PID).StartTime.ToUniversalTime()).ToUnixTimeMilliseconds()
try {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js 22+ is required.' }
    $NodeVersion = & node --version
    if ($LASTEXITCODE -ne 0 -or $NodeVersion -notmatch '^v(\d+)\.' -or [int]$Matches[1] -lt 22) { throw 'Node.js 22+ is required.' }
    Assert-ReleaseEndpoints
    New-Item -ItemType Directory -Path $WorkDir | Out-Null
    [IO.File]::WriteAllText($TxHelper, $TxJs, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($AttestScript, $AttestJs, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($ArchiveScript, $ArchiveJs, (New-Object System.Text.UTF8Encoding($false)))
    if (-not $PubkeyFile) {
        $PubkeyFile = Join-Path $WorkDir 'pinned-release-public.pem'
        $PinnedPublicKey = @'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAgcPQJu0OJj0nW0cafsyTb2z7bUhBuwf52Uf4GmnXLbQ=
-----END PUBLIC KEY-----
'@
        [IO.File]::WriteAllText($PubkeyFile, $PinnedPublicKey, (New-Object System.Text.UTF8Encoding($false)))
    }
    if (-not (Test-Path -LiteralPath $PubkeyFile -PathType Leaf)) { throw 'Release public key must be a regular file.' }
    if (-not $Source -and -not $Version) { $Version = Resolve-ReleaseVersion }
    if ($Version -and $Version -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]*\z') { throw 'Invalid release tag.' }
    if (-not $Source -and -not $Version) { throw 'no_eligible_release' }
    $DisplayVersion = if ($Version) { $Version } else { 'source' }
    Write-Host "==> Installing PeerPact ($DisplayVersion, $Platform; channel: $Channel; plugin update: $UpdateMode)"
    Assert-VersionTransition
    if (-not $Source) {
        $BaseUrl = "$ReleaseBaseUrl/$Version"
        $SumsFile = Join-Path $WorkDir 'SHA256SUMS'
        $SigFile = Join-Path $WorkDir 'SHA256SUMS.sig'
        if ((Save-PublicFile "$BaseUrl/SHA256SUMS" $SumsFile $MaxSumsBytes) -ne 200) { throw 'Could not download SHA256SUMS.' }
        if ((Save-PublicFile "$BaseUrl/SHA256SUMS.sig" $SigFile $MaxSignatureBytes) -ne 200) { throw 'Could not download SHA256SUMS.sig.' }
        $SumsDigest = Assert-ReleaseSignature $SumsFile $SigFile $PubkeyFile $Version
        Assert-SumsAllowlist $SumsFile $Platform
        if ($RequireAttestation) {
            $script:TagCommit = ''
            $MetaFile = Join-Path $WorkDir 'release.json'
            $ResolvedCommit = ''
            if (Test-Path -LiteralPath $MetaFile -PathType Leaf) {
                $ResolvedCommit = (Invoke-NodeScript -Script @'
const fs = require("node:fs"); const [metaFile, tag] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(metaFile, "utf8")); const list = Array.isArray(data) ? data : [data];
const found = list.find((item) => item && item.tag_name === tag);
for (const candidate of [found?.commit, found?.target_commitish]) {
  if (typeof candidate === "string" && /^[a-f0-9]{40}$/i.test(candidate.trim())) { process.stdout.write(candidate.trim().toLowerCase()); process.exit(0); }
}
process.exit(1);
'@ -ScriptArgs @($MetaFile, $Version) 2>$null)
            }
            if (-not $ResolvedCommit -and $env:PEERPACT_RELEASE_COMMIT -match '^[a-fA-F0-9]{40}$') { $ResolvedCommit = $env:PEERPACT_RELEASE_COMMIT.ToLowerInvariant() }
            if (-not $ResolvedCommit) {
                $RefFile = Join-Path $WorkDir 'tag-ref.json'
                $RefUrl = "$ApiBaseUrl/repos/$Repo/git/ref/tags/$Version"
                $RefStatus = Save-PublicFile $RefUrl $RefFile $MaxMetadataBytes
                if ($RefStatus -eq 200) {
                    $RefResult = (Invoke-NodeScript -Script @'
const fs = require("node:fs"); const [refFile, tag] = process.argv.slice(2);
const record = JSON.parse(fs.readFileSync(refFile, "utf8"));
if (!record || record.ref !== `refs/tags/${tag}` || !record.object || typeof record.object !== "object") process.exit(1);
if (record.object.type === "commit" && typeof record.object.sha === "string" && /^[a-f0-9]{40}$/i.test(record.object.sha)) { process.stdout.write(record.object.sha.toLowerCase()); process.exit(0); }
if (record.object.type === "tag" && typeof record.object.sha === "string" && /^[a-f0-9]{40}$/i.test(record.object.sha)) { process.stdout.write("tag:" + record.object.sha.toLowerCase()); process.exit(0); }
process.exit(1);
'@ -ScriptArgs @($RefFile, $Version) 2>$null)
                    if ($RefResult -like 'tag:*') {
                        $TagSha = $RefResult.Substring(4)
                        $TagFile = Join-Path $WorkDir 'tag-object.json'
                        $TagUrl = "$ApiBaseUrl/repos/$Repo/git/tags/$TagSha"
                        $TagStatus = Save-PublicFile $TagUrl $TagFile $MaxMetadataBytes
                        if ($TagStatus -eq 200) {
                            $ResolvedCommit = (Invoke-NodeScript -Script @'
const fs = require("node:fs");
const record = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
if (record && record.object && record.object.type === "commit" && typeof record.object.sha === "string" && /^[a-f0-9]{40}$/i.test(record.object.sha)) { process.stdout.write(record.object.sha.toLowerCase()); process.exit(0); }
process.exit(1);
'@ -ScriptArgs @($TagFile) 2>$null)
                        }
                    } elseif ($RefResult -match '^[a-f0-9]{40}$') {
                        $ResolvedCommit = $RefResult
                    }
                }
            }
            if (-not $ResolvedCommit -or $ResolvedCommit.Trim() -notmatch '^[0-9a-f]{40}$') { throw "attestation_commit_missing: cannot resolve a full 40-hex immutable commit for $Version." }
            $script:TagCommit = $ResolvedCommit.Trim()
        }
        foreach ($File in @($Asset, $PluginAsset)) {
            $Archive = Join-Path $WorkDir $File
            if ((Save-PublicFile "$BaseUrl/$File" $Archive $MaxAssetBytes) -ne 200) { throw "Could not download $File." }
            Assert-Checksum $Archive $SumsFile $File
            Assert-Attestation $Archive $File
        }
        Expand-PeerPactArchive (Join-Path $WorkDir $Asset) $PackageDir
        Expand-Plugin (Join-Path $WorkDir $PluginAsset) $PackageDir
    } else {
        foreach ($Command in @("git", "cargo")) {
            if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) { throw "$Command is required for explicit -Source. Install it, then retry." }
        }
        $CloneArgs = @("clone", "--depth", "1")
        if ($Version) { $CloneArgs += @("--branch", $Version) }
        $CloneArgs += @("https://github.com/$Repo.git", (Join-Path $WorkDir "source"))
        & git @CloneArgs
        if ($LASTEXITCODE -ne 0) { throw "Could not clone the PeerPact source." }
        $SourceRoot = Join-Path $WorkDir "source"
        $SourceCommit = (& git -C $SourceRoot rev-parse HEAD).Trim()
        if ($LASTEXITCODE -ne 0 -or $SourceCommit -cnotmatch '^[0-9a-f]{40}$') { throw 'Could not resolve an immutable source commit.' }
        Write-Host "Source commit: $SourceCommit"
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
    foreach ($Name in $Binaries) {
        if (Test-Path -LiteralPath (Join-Path $BinDir $Name) -PathType Container) { throw "Directory conflicts with $Name." }
    }
    $TxId = (& node $TxHelper begin --state $TxState --plugin $PluginTarget --bin $NodeBin --bin $RelayBin --statefile $StateFile --owner-pid $PID --owner-start-ms $script:OwnerStartMs | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $TxId -notmatch '^[0-9a-fA-F-]+$') { throw 'Could not start durable install transaction (transaction_locked or recovery failed).' }
    $TransactionActive = $true
    $Staging = Join-Path $BinDir ('.peerpact-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Staging | Out-Null
    foreach ($Name in $Binaries) { Copy-Item -LiteralPath (Join-Path $PackageDir "bin\$Name") -Destination $Staging }
    foreach ($Name in $Binaries) { Install-Binary (Join-Path $Staging $Name) $Name }
    & node $NodeInstaller --apply --update-mode $UpdateMode
    if ($LASTEXITCODE -ne 0) { throw "Antigravity plugin installation failed." }
    & node $NodeInstaller --check --mode copy | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Antigravity plugin postcheck failed.' }
    Write-Host 'Antigravity plugin postcheck verified.'
    $TagArg = if ($Version) { $Version } else { '-' }
    $DigestArg = if ($SumsDigest) { $SumsDigest } else { '-' }
    $CommitArg = if ($SourceCommit) { $SourceCommit } elseif ($script:TagCommit) { $script:TagCommit } else { '-' }
    $AttestRefFileArg = if (-not $Source -and $RequireAttestation) { Join-Path $WorkDir 'attestation-ref.json' } else { '-' }
    if (-not $Source -and $RequireAttestation) {
        $HostRefFile = Join-Path $WorkDir "attestation-ref-$Asset.json"
        $PluginRefFile = Join-Path $WorkDir "attestation-ref-$PluginAsset.json"
        Invoke-NodeScript -Script @'
const fs = require("node:fs");
const [hostRef, pluginRef, outFile] = process.argv.slice(2);
const artifacts = [JSON.parse(fs.readFileSync(hostRef, "utf8")), JSON.parse(fs.readFileSync(pluginRef, "utf8"))];
const payload = { schemaVersion: 1, repo: artifacts[0].repo, tag: artifacts[0].tag, commit: artifacts[0].commit, workflow: artifacts[0].workflow, artifacts };
fs.writeFileSync(outFile, `${JSON.stringify(payload, null, 2)}\n`, { flag: "wx" });
'@ -ScriptArgs @($HostRefFile, $PluginRefFile, $AttestRefFileArg)
        if ($LASTEXITCODE -ne 0) { throw 'Could not assemble verified attestation reference.' }
    }
    & node $TxHelper commit --state $TxState --statefile $StateFile --plugin $PluginTarget --bin $NodeBin --bin $RelayBin --tx $TxId --tag $TagArg --channel $Channel --digest $DigestArg --commit $CommitArg --platform $Platform --arch 'x86_64' --attestation-ref-file $AttestRefFileArg | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not commit durable install transaction.' }
    $TransactionActive = $false
    $Committed = $true
    Write-Host "External release state saved: $StateFile"

    if ($env:PEERPACT_NO_PATH_UPDATE -ne '1') {
        $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $PathParts = if ($UserPath) { $UserPath -split ";" } else { @() }
        if ($PathParts -notcontains $BinDir) {
            $NewPath = if ($UserPath) { "$UserPath;$BinDir" } else { $BinDir }
            [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
            $env:Path = "$BinDir;$env:Path"
            Write-Host "Added $BinDir to the user PATH; restart terminals to pick it up."
        }
    }
    Write-Host 'PeerPact installed. Drain and restart running processes to use the new binaries.'
} catch {
    $Failure = $_
    if ($TransactionActive -and -not $Committed) {
        try {
            $RollbackArgs = @($TxHelper, 'rollback', '--state', $TxState, '--plugin', $PluginTarget, '--bin', $NodeBin, '--bin', $RelayBin, '--statefile', $StateFile, '--tx', $TxId)
            & node @RollbackArgs | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'transaction rollback failed' }
            foreach ($Old in $script:CreatedOld) { if (Test-Path -LiteralPath $Old) { Remove-Item -LiteralPath $Old -Force -ErrorAction SilentlyContinue } }
            Write-Host 'Install failed; restored the previous binaries and plugin.'
        } catch { throw "Installation failed: $Failure`nRollback failed: $_" }
    }
    throw $Failure
} finally {
    if ($Committed) {
        foreach ($Old in $script:CreatedOld) { if (Test-Path -LiteralPath $Old) { Remove-Item -LiteralPath $Old -Force -ErrorAction SilentlyContinue } }
    }
    if ($Staging) { Remove-Item -LiteralPath $Staging -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
}
}
