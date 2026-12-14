# Install and upgrade PeerPact

PeerPact installs two user-local executables (`peerpact-node` and `peerpact-relay`) and the Antigravity plugin. It does not require administrator/root access.

## One-line install

**Windows — 64-bit PowerShell 5.1+ or PowerShell 7+**

```powershell
irm https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.ps1 | iex
```

**Linux or macOS**

```sh
curl -fsSL https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.sh | bash
```

Use **Node.js 22+** on `windows-x86_64`, `linux-x86_64`, `linux-aarch64`, `darwin-arm64`, or `darwin-x86_64`. Windows needs `tar.exe` and `Expand-Archive`. Linux/macOS need `curl`, `tar`, `sha256sum` or `shasum`, and standard shell tools. The Linux builds target glibc, not musl.

These commands execute the installer from `main`. Review a downloaded copy first if you need to audit it. The installer resolves GitHub's latest public release **once**, then downloads the platform archive, the shared plugin archive and `SHA256SUMS` from that tag. Both archives must have one matching SHA-256 entry before either is unpacked. The checksum file is from the same release, not an independent signature or a checksum of the one-liner.

**Source fallback:** only an HTTP 404 from the unpinned GitHub API `releases/latest` lookup selects a source build automatically. Until the first GitHub Release (`v0.1.0`) is published, `releases/latest` returns 404, so quick-install triggers this source fallback automatically. GitHub also excludes drafts and prereleases from `releases/latest`, so a repository with only prereleases may also return 404. Pin a published prerelease to install it explicitly. A failed pinned download, network or TLS error, rate limit, missing asset, or invalid checksum stops installation; it does not trigger fallback. A source build clones the default branch (or the requested ref in explicit source mode) and runs Cargo with the lockfile. It requires **Git, Rust/Cargo 1.88+ and a native build toolchain**, in addition to Node.js 22+. Source builds trust the checkout rather than release digests.

Binaries are installed in:

- Windows: `%LOCALAPPDATA%\PeerPact\bin` (also added to the user `PATH`).
- Linux/macOS: `~/.local/bin` (add it to `PATH` if the installer reports that it is absent).

The plugin is copied to `~/.gemini/config/plugins/peerpact`. Open PeerPact in Antigravity after installation. PeerPact does not automatically start the node as a background service.

### Install options

Pass these options to a downloaded local script, or set the corresponding environment variable before using a one-liner:

| Local option | Environment variable | Purpose |
| --- | --- | --- |
| `--version vX.Y.Z` / `-Version vX.Y.Z` | `PEERPACT_VERSION` | Install a specific tag instead of the latest release. |
| `--clean` / `-Clean` | `PEERPACT_CLEAN=1` | Remove managed plugin files before installing the release. |
| `--source` / `-Source` | `PEERPACT_SOURCE=1` | Skip release downloads and build from source. |
| `--bin-dir PATH` / `-BinDir PATH` | `PEERPACT_BIN_DIR` | Override the binary directory with an absolute local path. |

Examples for a downloaded script:

```sh
sh get.sh --clean
sh get.sh --version v0.2.0
```

```powershell
.\get.ps1 -Clean
.\get.ps1 -Version v0.2.0
```

The installer checks both executables, the plugin manifest and installer, then runs the plugin updater in dry-run mode before replacing binaries. It installs a managed **copy**; an existing symlink or an unrecognized non-empty plugin directory (one that lacks `.peerpact-install.json` and is not a valid `peerpact` plugin directory) can block the update. Existing manual `cp -r plugin ~/.gemini/config/plugins/peerpact` installs matching `plugin.json` (`name: "PeerPact"`) are upgraded and given `.peerpact-install.json` when `--update-mode incremental|clean` is passed. Back up customizations first. **Incremental** replaces changed files, including local edits to managed files, without pruning older assets. **Clean** removes managed files and entire managed subdirectories (including custom files there) before reinstalling.

## Update now

To update both binaries and the plugin, rerun the one-liner (`get.ps1` / `get.sh`). For a plugin-only change, open PeerUI → **Updates** → **Check for Updates**. Use **Quick Update** / **Update now** if offered, or **Apply Update** on the `Plugin Update Mode` card. Preview with **Dry run** first. When running from an installed plugin copy without `PEERPACT_PLUGIN_SOURCE_DIR`, the sidecar automatically resolves the latest SHA-256-verified GitHub Release `peerpact-plugin.tar.gz` (or falls back to the `main` branch plugin tree on 404 unless `PEERPACT_UPDATE_OFFLINE=1`) via `resolveRemotePluginSource()` in `plugin/scripts/updater.mjs`. A successful plugin update does not change the running `peerpact-node` or `peerpact-relay` binary; native daemon updates must still be installed with `get.ps1` / `get.sh` (and swapped/restarted after draining active work).

### Three tiers of hot reload

1. **UI assets:** refresh or reopen PeerUI to load the new HTML, JavaScript and CSS. This does not require a node restart.
2. **Sidecar and plugin code:** let the host relaunch the sidecar if supported. Otherwise restart the sidecar or reload Antigravity after work drains, especially after hook or MCP changes.
3. **Native executables:** a running node or relay keeps using its old binary. If PeerUI shows **Update queued until task finishes**, wait for the work to finish. Drain active work and restart the process through its normal launcher or supervisor; the installer does not drain or restart it.

## Rolling-upgrade guarantees

- **Windows:** the installer does not terminate processes. It stages each new executable in the destination directory, renames the previous executable to `.old` (or `.old.<unique-id>` if a backup exists), then moves the replacement into place. If the last move fails, it attempts to restore the old name. A lock that prevents renaming can still block installation; drain and stop that process before retrying. Remove obsolete backups only after verifying the restart.
- **Running Unix nodes are preserved:** a mode-`755` temporary executable is atomically renamed over the previous executable. Existing processes keep their old executable until they exit.
- **No automatic failover or session migration:** back up persistent state, drain one node, install, restart, verify its version and peer connectivity, then proceed to the next. Keep compatible peers available. Do not run installers concurrently. Replacement is per file, not a transaction across both executables and the plugin; after a partial failure, resolve the error and rerun the same tag before restarting.
- **Rollback:** preserve the previous release archive and plugin source. Reinstall that known-good tag with `PEERPACT_VERSION`/`--version`; do not copy an `.old` file over a running executable. Configuration/database rollback requires a backup from before the upgrade.

> [!IMPORTANT]
> A binary being present on disk does **not** mean the currently running node has switched versions. The running version changes only after a controlled drain and restart. Across mixed-version nodes, use protocol-compatible releases and check the release notes before starting a rolling upgrade.

## Release publishing

Push a `v*` tag matching the workspace Cargo version, for example:

```sh
git tag v0.1.0
git push origin v0.1.0
```

The **Release** workflow builds five platform archives containing `bin/` and a shared `peerpact-plugin.tar.gz` containing `plugin/`. It checks all six `SHA256SUMS` entries again after downloading the assembled artifacts, then publishes the GitHub Release. A version with a prerelease suffix is marked as a prerelease. Maintainers can also use **Run workflow** with an existing matching tag. The attached installer scripts are convenience downloads, not part of the six archive checksums.
