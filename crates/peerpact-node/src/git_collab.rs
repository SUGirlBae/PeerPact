//! Local Git collaboration engine (spec §3.4).
//!
//! All repository operations run `git` directly (`Command::new("git")`,
//! `shell = false`) with `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=""`, and
//! `-c credential.helper=` so background daemons and tests never block on
//! interactive credential prompts.
//!
//! Every user- or peer-supplied relative path is validated via
//! [`peerpact_sync::validate_rel_path`], branch names and revision expressions are
//! strictly validated before reaching `git`, `.git/config` and secret patterns
//! are never staged or exported without explicit policy/consent, and inbound
//! peer patches are verified by BLAKE3 digest and applied inside an isolated
//! temporary `git worktree` so a dirty working tree or current `HEAD` is never
//! clobbered.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use peerpact_proto::{ErrorCode, ProtoError, MAX_CONTROL_FRAME_BYTES};
use peerpact_store::{AuditResult, Store};
use peerpact_sync::{
    is_git_internal_path, is_secret_path, load_config, normalize_rel_path, validate_rel_path,
    SyncConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use blake3;
use hex;

use crate::peer::frame::PeerFrame;
use crate::tools::Node;

/// Default byte cap for [`git_diff`] (256 KiB, safely under [`MAX_CONTROL_FRAME_BYTES`]).
pub const DEFAULT_DIFF_MAX_BYTES: usize = 256 * 1024;

/// Maximum patch size carried inline inside [`PeerFrame::GitSync`] (64 KiB).
pub const INLINE_PATCH_LIMIT: usize = 64 * 1024;

/// Relative directory inside the workspace where inbound peer patches are staged.
pub const GIT_INBOX_DIR: &str = ".peerpact/git-inbox";

/// Characters forbidden in branch names (shell metacharacters and git-illegal tokens).
const BRANCH_FORBIDDEN_CHARS: [char; 20] = [
    ';', '&', '|', '$', '`', '(', ')', '<', '>', '"', '\'', '\\', '*', '?', '[', ']', '~', '^',
    ':', '!',
];

/// Characters forbidden in revision expressions (`base_ref`, `head_ref`, `start_point`).
const REV_FORBIDDEN_CHARS: [char; 15] = [
    ';', '&', '|', '$', '`', '(', ')', '<', '>', '"', '\'', '\\', '*', '?', '!',
];

/// Captured output from a `git` subprocess.
#[derive(Debug, Clone)]
pub(crate) struct GitOutput {
    /// Whether the subprocess exited successfully.
    pub(crate) status_ok: bool,
    /// Captured stdout bytes.
    pub(crate) stdout: Vec<u8>,
    /// Captured stderr text.
    pub(crate) stderr: String,
}

const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const GIT_STDOUT_CAP: usize = 16 * 1024 * 1024;
const GIT_STDERR_CAP: usize = 64 * 1024;
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Construct a subprocess without opening a console window on Windows.
pub(crate) fn no_window_command<S: AsRef<OsStr>>(program: S) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command
}

/// Counters and occupancy for the process-wide Git read caches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GitReadCacheStats {
    /// Canonical workspace-root cache hits.
    pub root_hits: u64,
    /// Canonical workspace-root cache misses.
    pub root_misses: u64,
    /// Worktree-list cache hits.
    pub worktree_hits: u64,
    /// Worktree-list cache misses.
    pub worktree_misses: u64,
    /// Current number of cached workspace roots.
    pub root_entries: usize,
    /// Current number of cached worktree lists.
    pub worktree_entries: usize,
    /// Workspace-root entries evicted to enforce the capacity bound.
    pub root_evictions: u64,
    /// Worktree-list entries evicted to enforce the capacity bound.
    pub worktree_evictions: u64,
}

const ROOT_CACHE_CAPACITY: usize = 64;
const ROOT_CACHE_TTL: Duration = Duration::from_secs(15);
const WORKTREE_CACHE_CAPACITY: usize = 32;
const WORKTREE_CACHE_TTL: Duration = Duration::from_secs(10);

/// Bounded semaphore for synchronous Git/fs operations offloaded to blocking pool.
const GIT_BLOCKING_SEM_PERMITS: usize = 8;

static GIT_BLOCKING_SEM: LazyLock<tokio::sync::Semaphore> =
    LazyLock::new(|| tokio::sync::Semaphore::new(GIT_BLOCKING_SEM_PERMITS));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    exists: bool,
    is_dir: bool,
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorktreeFingerprint {
    head: FileFingerprint,
    metadata: Vec<(PathBuf, FileFingerprint)>,
}

#[derive(Debug)]
struct RootCacheEntry {
    fingerprint: FileFingerprint,
    value: Option<PathBuf>,
    created: Instant,
    last_used: u64,
}

#[derive(Debug)]
struct WorktreeCacheEntry {
    fingerprint: WorktreeFingerprint,
    value: Vec<GitHarnessWorktreeInfo>,
    created: Instant,
    last_used: u64,
}

#[derive(Debug, Default)]
struct GitReadCaches {
    roots: HashMap<PathBuf, RootCacheEntry>,
    worktrees: HashMap<PathBuf, WorktreeCacheEntry>,
    clock: u64,
    root_hits: u64,
    root_misses: u64,
    worktree_hits: u64,
    worktree_misses: u64,
    root_evictions: u64,
    worktree_evictions: u64,
}

impl GitReadCaches {
    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    fn root_lookup(
        &mut self,
        key: &Path,
        fingerprint: FileFingerprint,
        now: Instant,
    ) -> Option<Option<PathBuf>> {
        let hit = self.roots.get(key).is_some_and(|entry| {
            entry.fingerprint == fingerprint
                && now.saturating_duration_since(entry.created) < ROOT_CACHE_TTL
        });
        if !hit {
            self.root_misses = self.root_misses.saturating_add(1);
            return None;
        }
        self.root_hits = self.root_hits.saturating_add(1);
        let tick = self.next_tick();
        self.roots.get_mut(key).map(|entry| {
            entry.last_used = tick;
            entry.value.clone()
        })
    }

    fn root_insert(
        &mut self,
        key: PathBuf,
        fingerprint: FileFingerprint,
        value: Option<PathBuf>,
        now: Instant,
    ) {
        if !self.roots.contains_key(&key) && self.roots.len() >= ROOT_CACHE_CAPACITY {
            let oldest = self
                .roots
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(path, _)| path.clone());
            if let Some(oldest) = oldest {
                if self.roots.remove(&oldest).is_some() {
                    self.root_evictions = self.root_evictions.saturating_add(1);
                }
            }
        }
        let tick = self.next_tick();
        self.roots.insert(
            key,
            RootCacheEntry {
                fingerprint,
                value,
                created: now,
                last_used: tick,
            },
        );
    }

    fn worktree_lookup(
        &mut self,
        key: &Path,
        fingerprint: &WorktreeFingerprint,
        now: Instant,
    ) -> Option<Vec<GitHarnessWorktreeInfo>> {
        let hit = self.worktrees.get(key).is_some_and(|entry| {
            entry.fingerprint == *fingerprint
                && now.saturating_duration_since(entry.created) < WORKTREE_CACHE_TTL
        });
        if !hit {
            self.worktree_misses = self.worktree_misses.saturating_add(1);
            return None;
        }
        self.worktree_hits = self.worktree_hits.saturating_add(1);
        let tick = self.next_tick();
        self.worktrees.get_mut(key).map(|entry| {
            entry.last_used = tick;
            entry.value.clone()
        })
    }

    fn worktree_insert(
        &mut self,
        key: PathBuf,
        fingerprint: WorktreeFingerprint,
        value: Vec<GitHarnessWorktreeInfo>,
        now: Instant,
    ) {
        if !self.worktrees.contains_key(&key) && self.worktrees.len() >= WORKTREE_CACHE_CAPACITY {
            let oldest = self
                .worktrees
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(path, _)| path.clone());
            if let Some(oldest) = oldest {
                if self.worktrees.remove(&oldest).is_some() {
                    self.worktree_evictions = self.worktree_evictions.saturating_add(1);
                }
            }
        }
        let tick = self.next_tick();
        self.worktrees.insert(
            key,
            WorktreeCacheEntry {
                fingerprint,
                value,
                created: now,
                last_used: tick,
            },
        );
    }
}

static GIT_READ_CACHES: LazyLock<Mutex<GitReadCaches>> =
    LazyLock::new(|| Mutex::new(GitReadCaches::default()));

fn lock_git_read_caches(lock: &Mutex<GitReadCaches>) -> MutexGuard<'_, GitReadCaches> {
    lock.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn git_read_caches() -> MutexGuard<'static, GitReadCaches> {
    lock_git_read_caches(&GIT_READ_CACHES)
}

/// Invalidate cached Git reads for one workspace root, or all roots when `root` is `None`.
pub fn invalidate_git_read_cache(root: Option<&Path>) {
    // Canonicalize outside the lock to avoid holding the mutex during fs operations.
    let key = root.map(|r| r.canonicalize().unwrap_or_else(|_| r.to_path_buf()));
    let mut caches = git_read_caches();
    if let Some(key) = key {
        drop(caches.roots.remove(&key));
        drop(caches.worktrees.remove(&key));
    } else {
        caches.roots.clear();
        caches.worktrees.clear();
    }
}

/// Return a snapshot of Git read-cache counters and occupancy.
#[must_use]
pub fn git_read_cache_stats() -> GitReadCacheStats {
    let caches = git_read_caches();
    GitReadCacheStats {
        root_hits: caches.root_hits,
        root_misses: caches.root_misses,
        worktree_hits: caches.worktree_hits,
        worktree_misses: caches.worktree_misses,
        root_entries: caches.roots.len(),
        worktree_entries: caches.worktrees.len(),
        root_evictions: caches.root_evictions,
        worktree_evictions: caches.worktree_evictions,
    }
}

fn file_fingerprint(path: &Path) -> FileFingerprint {
    std::fs::metadata(path).map_or_else(
        |_| FileFingerprint {
            exists: false,
            is_dir: false,
            len: 0,
            modified: None,
        },
        |metadata| FileFingerprint {
            exists: true,
            is_dir: metadata.is_dir(),
            len: metadata.len(),
            modified: metadata.modified().ok(),
        },
    )
}

fn refresh_cached_root_fingerprint(root: &Path) {
    let Ok(key) = root.canonicalize() else {
        return;
    };
    let fingerprint = file_fingerprint(&key.join(".git"));
    let mut caches = git_read_caches();
    let verdict_matches = caches.roots.get(&key).is_some_and(|entry| {
        entry.value.is_some() == fingerprint.exists
            && entry.fingerprint.is_dir == fingerprint.is_dir
    });
    if verdict_matches {
        if let Some(entry) = caches.roots.get_mut(&key) {
            entry.fingerprint = fingerprint;
        }
    } else {
        drop(caches.roots.remove(&key));
    }
}

fn workspace_git_dir(root: &Path) -> Result<PathBuf, ProtoError> {
    let dot_git = root.join(".git");
    if dot_git.is_dir() {
        return Ok(dot_git);
    }
    let contents = std::fs::read_to_string(&dot_git).map_err(|err| {
        git_process_error(format!(
            "cannot read Git directory marker {}: {err}",
            dot_git.display()
        ))
    })?;
    let raw = contents
        .trim()
        .strip_prefix("gitdir:")
        .map(str::trim)
        .ok_or_else(|| {
            git_process_error(format!(
                "invalid Git directory marker {}",
                dot_git.display()
            ))
        })?;
    if raw.is_empty() {
        return Err(git_process_error("Git directory marker is empty"));
    }
    let path = PathBuf::from(raw);
    let git_dir = if path.is_absolute() {
        path
    } else {
        root.join(path)
    };
    let commondir = git_dir.join("commondir");
    if let Ok(common) = std::fs::read_to_string(&commondir) {
        let common = PathBuf::from(common.trim());
        return Ok(if common.is_absolute() {
            common
        } else {
            git_dir.join(common)
        });
    }
    Ok(git_dir)
}

fn worktree_fingerprint(root: &Path) -> Result<WorktreeFingerprint, ProtoError> {
    let git_dir = workspace_git_dir(root)?;
    let head = file_fingerprint(&git_dir.join("HEAD"));
    let worktrees_dir = git_dir.join("worktrees");
    let mut metadata = vec![(worktrees_dir.clone(), file_fingerprint(&worktrees_dir))];
    metadata.push((
        git_dir.join("packed-refs"),
        file_fingerprint(&git_dir.join("packed-refs")),
    ));
    let heads_dir = git_dir.join("refs").join("heads");
    metadata.push((heads_dir.clone(), file_fingerprint(&heads_dir)));
    let mut refs_to_visit = vec![heads_dir];
    while let Some(dir) = refs_to_visit.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                metadata.push((path.clone(), file_fingerprint(&path)));
                if path.is_dir() {
                    refs_to_visit.push(path);
                }
            }
        }
    }
    match std::fs::read_dir(&worktrees_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|err| {
                    git_process_error(format!(
                        "cannot inspect Git worktree metadata {}: {err}",
                        worktrees_dir.display()
                    ))
                })?;
                let path = entry.path();
                metadata.push((path.clone(), file_fingerprint(&path)));
                if path.is_dir() {
                    let children = std::fs::read_dir(&path).map_err(|err| {
                        git_process_error(format!(
                            "cannot inspect Git worktree metadata {}: {err}",
                            path.display()
                        ))
                    })?;
                    for child in children {
                        let child = child.map_err(|err| {
                            git_process_error(format!(
                                "cannot inspect Git worktree metadata {}: {err}",
                                path.display()
                            ))
                        })?;
                        let child_path = child.path();
                        metadata.push((child_path.clone(), file_fingerprint(&child_path)));
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(git_process_error(format!(
                "cannot inspect Git worktree metadata {}: {err}",
                worktrees_dir.display()
            )));
        }
    }
    metadata.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(WorktreeFingerprint { head, metadata })
}

#[derive(Debug, Clone, Copy)]
enum GitStream {
    Stdout,
    Stderr,
}

impl GitStream {
    fn label(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

#[derive(Debug)]
struct GitReadResult {
    bytes: Vec<u8>,
    total_bytes: usize,
    truncated: bool,
}

/// Summary of the local Git repository at a workspace root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStatus {
    /// Whether the workspace root is inside a Git working tree.
    pub is_repo: bool,
    /// Current branch name, or `None` when detached or not a repo.
    pub branch: Option<String>,
    /// Current `HEAD` commit OID, or `None` on an unborn branch or non-repo.
    pub head_oid: Option<String>,
    /// Commits ahead of the configured upstream, if any.
    pub ahead: u32,
    /// Commits behind the configured upstream, if any.
    pub behind: u32,
    /// Paths with staged index changes.
    pub staged: Vec<String>,
    /// Tracked paths with unstaged working-tree changes.
    pub unstaged: Vec<String>,
    /// Untracked paths.
    pub untracked: Vec<String>,
}

/// Options for [`git_diff`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiffOpts {
    /// Inspect staged (`--cached`) changes instead of working-tree changes.
    #[serde(default)]
    pub staged: bool,
    /// Optional base revision.
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Optional head revision (paired with `base_ref`).
    #[serde(default)]
    pub head_ref: Option<String>,
    /// Optional relative paths to restrict the diff.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Maximum returned diff bytes (clamped to [`MAX_CONTROL_FRAME_BYTES`]).
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Bounded unified diff result from [`git_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiff {
    /// Unified diff text (possibly truncated to `max_bytes`).
    pub diff: String,
    /// Whether the diff exceeded `max_bytes` and was truncated.
    pub truncated: bool,
    /// Full byte length of the diff before truncation.
    pub total_bytes: usize,
}

/// Branch sub-action for [`git_branch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitBranchAction {
    /// List local branches.
    List,
    /// Create a new branch.
    Create,
    /// Switch to an existing branch.
    Switch,
    /// Delete a branch.
    Delete,
}

/// Options for [`git_branch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranchOpts {
    /// Action to perform.
    pub action: GitBranchAction,
    /// Branch name (required for `create`, `switch`, and `delete`).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional start point for `create`.
    #[serde(default)]
    pub start_point: Option<String>,
    /// Allow deleting an unmerged branch (`git branch -D`).
    #[serde(default)]
    pub force: bool,
}

/// One local branch entry returned by [`git_branch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranchInfo {
    /// Short branch name.
    pub name: String,
    /// Whether this branch is currently checked out.
    pub current: bool,
    /// Short commit OID at the branch tip, if available.
    pub oid: Option<String>,
}

/// Result of [`git_branch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBranchResult {
    /// Action that ran.
    pub action: GitBranchAction,
    /// Currently checked-out branch after the operation.
    pub current_branch: Option<String>,
    /// Local branches after the operation.
    pub branches: Vec<GitBranchInfo>,
}

/// Options for [`git_commit`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitOpts {
    /// Commit message (must be non-empty).
    pub message: String,
    /// Explicit relative paths to stage. When empty, stages tracked changes (`-u`).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Optional author name override (`-c user.name=...`).
    #[serde(default)]
    pub author_name: Option<String>,
    /// Optional author email override (`-c user.email=...`).
    #[serde(default)]
    pub author_email: Option<String>,
    /// Explicit operator consent to commit files matching secret patterns.
    #[serde(default)]
    pub allow_secret_consent: bool,
}

/// Result of [`git_commit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitResult {
    /// Full OID of the created commit.
    pub commit_oid: String,
    /// Current branch name, if on a branch.
    pub branch: Option<String>,
    /// Relative paths included in the commit.
    pub committed_paths: Vec<String>,
}

/// Sync mode for [`git_sync`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitSyncMode {
    /// Package local commits into a deterministic patch and broadcast to peers.
    #[default]
    Push,
    /// List staged patches in `.peerpact/git-inbox/` and received sync metadata.
    Inbox,
    /// Apply a received sync bundle by `bundle_hash` into `peerpact/peer-*`.
    Apply,
}

/// Options for [`git_sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSyncOpts {
    /// Exact project id (omission selects a sole binding or legacy default).
    #[serde(default)]
    pub project_id: Option<String>,
    /// Operation mode (`push`, `inbox`, or `apply`).
    #[serde(default)]
    pub mode: GitSyncMode,
    /// Target branch name for `push`.
    #[serde(default)]
    pub target_branch: Option<String>,
    /// Base revision for `push` (`base_ref..head`).
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Optional peer fingerprint hint.
    #[serde(default)]
    pub to: Option<String>,
    /// Whether `apply` should attempt peer-branch application via temporary worktree.
    #[serde(default = "default_true")]
    pub apply_patch: bool,
    /// Bundle hash to apply when `mode` is `apply`.
    #[serde(default)]
    pub bundle_hash: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Fields carried by an inbound [`PeerFrame::GitSync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundGitSync {
    /// Project identifier.
    pub project_id: String,
    /// Source repository name.
    pub repo_name: String,
    /// Source branch name.
    pub branch: String,
    /// Head commit OID.
    pub head_commit: String,
    /// Optional base commit OID.
    #[serde(default)]
    pub base_commit: Option<String>,
    /// BLAKE3 hex digest of the patch bytes.
    pub bundle_hash: String,
    /// Summary of the commits in the bundle.
    #[serde(default)]
    pub patch_summary: String,
    /// Inline patch text when `<= INLINE_PATCH_LIMIT`.
    #[serde(default)]
    pub inline_patch: Option<String>,
}

/// Outcome of staging or applying an inbound peer Git bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSyncApplyResult {
    /// Verified BLAKE3 digest of the patch.
    pub bundle_hash: String,
    /// Relative path inside `.peerpact/git-inbox/` where the patch was staged.
    pub staged_patch_path: Option<String>,
    /// Target peer branch (`peerpact/peer-<fp>-<branch>`), when applicable.
    pub peer_branch: Option<String>,
    /// Whether the patch was applied cleanly to `peer_branch`.
    pub applied: bool,
    /// Reason or conflict summary when not applied to `peer_branch`.
    pub conflict: Option<String>,
}

/// Result of [`git_sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSyncResult {
    /// Mode executed.
    pub mode: GitSyncMode,
    /// Project identifier.
    pub project_id: String,
    /// Branch synced, if applicable.
    pub branch: Option<String>,
    /// Head commit OID, if applicable.
    pub head_commit: Option<String>,
    /// Base commit OID, if applicable.
    pub base_commit: Option<String>,
    /// BLAKE3 digest of the patch bundle, if applicable.
    pub bundle_hash: Option<String>,
    /// Byte length of the patch bundle.
    pub patch_bytes: usize,
    /// Whether the patch fit inline inside `PeerFrame::GitSync`.
    pub inline_patch: bool,
    /// Number of peer outbox frames queued (`push`).
    pub frames_queued: usize,
    /// Staged patch files visible in `.peerpact/git-inbox/` (`inbox`).
    pub staged_patches: Vec<String>,
    /// Application outcome (`apply`).
    pub applied: Option<GitSyncApplyResult>,
}

/// Read one Git output stream without ever retaining more than `cap` bytes.
fn read_git_stream<R: Read>(mut reader: R, cap: usize) -> std::io::Result<GitReadResult> {
    let mut bytes = Vec::with_capacity(cap.min(8192));
    let mut total_bytes = 0usize;
    let mut chunk = [0u8; 8192];
    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(count);
        let remaining = cap.saturating_sub(bytes.len());
        let retained = count.min(remaining);
        bytes.extend_from_slice(&chunk[..retained]);
        if retained < count {
            return Ok(GitReadResult {
                bytes,
                total_bytes,
                truncated: true,
            });
        }
    }
    Ok(GitReadResult {
        bytes,
        total_bytes,
        truncated: false,
    })
}

fn spawn_git_reader<R: Read + Send + 'static>(
    stream: GitStream,
    reader: R,
    cap: usize,
    sender: mpsc::Sender<(GitStream, std::io::Result<GitReadResult>)>,
) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name(format!("peerpact-git-{}", stream.label()))
        .spawn(move || {
            let result = read_git_stream(reader, cap);
            if sender.send((stream, result)).is_err() {
                // The coordinator already terminated the process and dropped the receiver.
                tracing::debug!("git output reader completed after receiver shutdown");
            }
        })
}

/// Kill the Git process tree/group, then reap the direct child when termination succeeds.
fn kill_and_reap(child: &mut Child) -> Result<(), String> {
    match child.try_wait() {
        Ok(Some(_)) => {
            return child
                .wait()
                .map(|_| ())
                .map_err(|err| format!("wait failed after observed exit: {err}"));
        }
        Ok(None) => {}
        Err(err) => return Err(format!("failed to recheck git before termination: {err}")),
    }

    #[cfg(windows)]
    let tree_result = no_window_command("taskkill")
        .args(["/F", "/T", "/PID"])
        .arg(child.id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success());
    #[cfg(unix)]
    let tree_result = no_window_command("kill")
        .arg("-KILL")
        .arg(format!("-{}", child.id()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success());
    #[cfg(not(any(windows, unix)))]
    let tree_result: std::io::Result<bool> = Ok(false);

    let mut errors = Vec::new();
    let termination_signalled = match tree_result {
        Ok(true) => true,
        Ok(false) => {
            errors.push("process-tree terminator exited unsuccessfully".to_owned());
            false
        }
        Err(err) => {
            errors.push(format!("process-tree terminator failed: {err}"));
            false
        }
    };
    let direct_signalled = if termination_signalled {
        false
    } else {
        match child.kill() {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => true,
            Err(err) => {
                errors.push(format!("direct child kill failed: {err}"));
                false
            }
        }
    };
    if termination_signalled || direct_signalled {
        if let Err(err) = child.wait() {
            errors.push(format!("wait failed: {err}"));
        }
    } else {
        errors.push("child was not reaped because every termination attempt failed".to_owned());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn git_process_error(message: impl Into<String>) -> ProtoError {
    ProtoError::new(ErrorCode::PathConflict, message.into())
}

/// Run `git` non-interactively in `dir` with explicit arguments (`shell = false`).
pub(crate) fn run_git(dir: &Path, args: &[&str]) -> Result<GitOutput, ProtoError> {
    run_git_bounded(
        dir,
        args,
        GIT_COMMAND_TIMEOUT,
        GIT_STDOUT_CAP,
        GIT_STDERR_CAP,
        &[],
    )
}

/// Run `git` with additional environment variables (e.g. a scratch `GIT_INDEX_FILE`).
pub(crate) fn run_git_env(
    dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<GitOutput, ProtoError> {
    run_git_bounded(
        dir,
        args,
        GIT_COMMAND_TIMEOUT,
        GIT_STDOUT_CAP,
        GIT_STDERR_CAP,
        extra_env,
    )
}

fn run_git_bounded(
    dir: &Path,
    args: &[&str],
    timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
    extra_env: &[(&str, &str)],
) -> Result<GitOutput, ProtoError> {
    let mut cmd = no_window_command("git");
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("GCM_INTERACTIVE", "never")
        .arg("-c")
        .arg("credential.helper=");
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    for arg in args {
        cmd.arg(arg);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| git_process_error(format!("failed to invoke git: {err}")))?;
    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let cleanup = match kill_and_reap(&mut child) {
                Ok(()) => "cleanup succeeded".to_owned(),
                Err(err) => err,
            };
            return Err(git_process_error(format!(
                "failed to capture git stdout; {cleanup}"
            )));
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            let cleanup = match kill_and_reap(&mut child) {
                Ok(()) => "cleanup succeeded".to_owned(),
                Err(err) => err,
            };
            return Err(git_process_error(format!(
                "failed to capture git stderr; {cleanup}"
            )));
        }
    };

    let (sender, receiver) = mpsc::channel();
    let stdout_reader =
        match spawn_git_reader(GitStream::Stdout, stdout, stdout_cap, sender.clone()) {
            Ok(handle) => handle,
            Err(err) => {
                let cleanup = match kill_and_reap(&mut child) {
                    Ok(()) => "cleanup succeeded".to_owned(),
                    Err(cleanup_err) => cleanup_err,
                };
                return Err(git_process_error(format!(
                    "failed to start git stdout reader: {err}; {cleanup}"
                )));
            }
        };
    let stderr_reader =
        match spawn_git_reader(GitStream::Stderr, stderr, stderr_cap, sender.clone()) {
            Ok(handle) => handle,
            Err(err) => {
                let cleanup = match kill_and_reap(&mut child) {
                    Ok(()) => "cleanup succeeded".to_owned(),
                    Err(cleanup_err) => cleanup_err,
                };
                // Never join a pipe reader while a failed tree cleanup could leave it blocked.
                drop(stdout_reader);
                return Err(git_process_error(format!(
                    "failed to start git stderr reader: {err}; {cleanup}"
                )));
            }
        };
    drop(sender);

    let deadline = Instant::now() + timeout;
    let mut exit_status = None;
    let mut stdout_result = None;
    let mut stderr_result = None;
    let mut terminal_error = None;
    let mut readers_disconnected = false;

    loop {
        if terminal_error.is_none() && Instant::now() >= deadline {
            terminal_error = Some(format!(
                "git exceeded {:.3}s deadline; process killed",
                timeout.as_secs_f64()
            ));
        }
        if terminal_error.is_none() && exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(status),
                Ok(None) => {}
                Err(err) => terminal_error = Some(format!("failed to poll git process: {err}")),
            }
        }
        if terminal_error.is_some()
            || (exit_status.is_some() && stdout_result.is_some() && stderr_result.is_some())
        {
            break;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        let poll = GIT_POLL_INTERVAL.min(remaining);
        if readers_disconnected {
            thread::sleep(poll);
            continue;
        }
        match receiver.recv_timeout(poll) {
            Ok((stream, Ok(result))) => {
                if result.truncated {
                    terminal_error = Some(format!(
                        "git {} exceeded output cap (truncated=true, retained={}, observed={}); process killed",
                        stream.label(),
                        result.bytes.len(),
                        result.total_bytes
                    ));
                }
                match stream {
                    GitStream::Stdout => stdout_result = Some(result),
                    GitStream::Stderr => stderr_result = Some(result),
                }
            }
            Ok((stream, Err(err))) => {
                terminal_error = Some(format!("failed reading git {}: {err}", stream.label()));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                readers_disconnected = true;
                if stdout_result.is_none() || stderr_result.is_none() {
                    terminal_error =
                        Some("git output reader disconnected without a result".to_owned());
                }
            }
        }
    }

    if terminal_error.is_some() {
        if let Err(cleanup) = kill_and_reap(&mut child) {
            if let Some(prior) = terminal_error.take() {
                terminal_error = Some(format!("{prior}; {cleanup}"));
            } else {
                terminal_error = Some(cleanup);
            }
        }
    }
    if terminal_error.is_none() {
        if stdout_reader.join().is_err() {
            terminal_error = Some("git stdout reader panicked".to_owned());
        }
        if stderr_reader.join().is_err() && terminal_error.is_none() {
            terminal_error = Some("git stderr reader panicked".to_owned());
        }
    } else {
        // Process-tree/group termination closes ordinary descendants' inherited pipes.
        // Detaching the handles is the fail-safe for an escaped descendant or failed
        // terminator: the deadline path must never block forever in JoinHandle::join.
        drop(stdout_reader);
        drop(stderr_reader);
    }
    if let Some(error) = terminal_error {
        return Err(git_process_error(error));
    }

    let status = exit_status.ok_or_else(|| git_process_error("git exited without a status"))?;
    let stdout = stdout_result
        .ok_or_else(|| git_process_error("git stdout reader returned no output metadata"))?;
    let stderr = stderr_result
        .ok_or_else(|| git_process_error("git stderr reader returned no output metadata"))?;
    refresh_cached_root_fingerprint(dir);
    Ok(GitOutput {
        status_ok: status.success(),
        stdout: stdout.bytes,
        stderr: String::from_utf8_lossy(&stderr.bytes).trim().to_owned(),
    })
}

/// Validate a Git branch name against injection, traversal, and illegal characters.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when the name contains `..`, or
/// [`ErrorCode::PathConflict`] when it is empty, starts with `-`, contains
/// `@{`, whitespace, control characters, shell metacharacters, or invalid ref
/// segments.
pub fn validate_branch_name(name: &str) -> Result<(), ProtoError> {
    if name.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "branch name must not be empty",
        ));
    }
    if name.contains("..") {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("branch name '{name}' contains '..'"),
        ));
    }
    if name.starts_with('-') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("branch name '{name}' must not start with '-'"),
        ));
    }
    if name.contains("@{") {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("branch name '{name}' contains '@{{'"),
        ));
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("branch name '{name}' contains whitespace or control characters"),
        ));
    }
    if name.chars().any(|c| BRANCH_FORBIDDEN_CHARS.contains(&c)) {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("branch name '{name}' contains a forbidden character"),
        ));
    }
    if name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("/.")
        || name.ends_with(".lock")
        || name == "@"
        || name == "HEAD"
    {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("branch name '{name}' is not a valid git branch name"),
        ));
    }
    Ok(())
}

/// Validate a Git revision expression (`base_ref`, `head_ref`, `start_point`).
pub(crate) fn validate_rev_expr(rev: &str) -> Result<(), ProtoError> {
    if rev.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "revision reference must not be empty",
        ));
    }
    if rev.contains("..") {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("revision '{rev}' contains '..'"),
        ));
    }
    if rev.starts_with('-') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("revision '{rev}' must not start with '-'"),
        ));
    }
    if rev.contains("@{") {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("revision '{rev}' contains '@{{'"),
        ));
    }
    if rev.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("revision '{rev}' contains whitespace or control characters"),
        ));
    }
    if rev.chars().any(|c| REV_FORBIDDEN_CHARS.contains(&c)) {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("revision '{rev}' contains a forbidden character"),
        ));
    }
    Ok(())
}

/// Ensure `root` is an existing directory and the canonical Git working-tree root.
fn canonical_workspace_git_root(root: &Path) -> Result<Option<PathBuf>, ProtoError> {
    if !root.is_dir() {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("workspace root {} is not a directory", root.display()),
        ));
    }
    let bound_root = root.canonicalize().map_err(|err| {
        ProtoError::new(
            ErrorCode::PathEscape,
            format!(
                "cannot canonicalize workspace root {}: {err}",
                root.display()
            ),
        )
    })?;
    let fingerprint = file_fingerprint(&bound_root.join(".git"));
    let now = Instant::now();
    if let Some(cached) = git_read_caches().root_lookup(&bound_root, fingerprint, now) {
        return Ok(cached);
    }

    let probe = run_git(root, &["rev-parse", "--show-toplevel"])?;
    let value = if !probe.status_ok {
        None
    } else {
        let top = std::str::from_utf8(&probe.stdout)
            .map_err(|_| {
                git_process_error("git rev-parse --show-toplevel returned non-UTF-8 output")
            })?
            .trim();
        if top.is_empty() {
            return Err(git_process_error(
                "git rev-parse --show-toplevel returned an empty path",
            ));
        }
        let git_root = Path::new(top).canonicalize().map_err(|err| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("cannot canonicalize Git top-level {top}: {err}"),
            )
        })?;
        if git_root != bound_root {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!(
                    "bound workspace {} does not match Git top-level {}",
                    bound_root.display(),
                    git_root.display()
                ),
            ));
        }
        Some(bound_root.clone())
    };
    let fingerprint = file_fingerprint(&bound_root.join(".git"));
    git_read_caches().root_insert(bound_root, fingerprint, value.clone(), Instant::now());
    Ok(value)
}

fn ensure_git_repo(root: &Path) -> Result<(), ProtoError> {
    if canonical_workspace_git_root(root)?.is_none() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("{} is not a git repository", root.display()),
        ));
    }
    Ok(())
}

/// Validate a resolved relative path before committing.
fn check_commit_path(
    rel_resolved: &Path,
    config: &SyncConfig,
    allow_secret_consent: bool,
) -> Result<(), ProtoError> {
    if is_git_internal_path(rel_resolved) {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!(
                "refusing to stage internal git path '{}'",
                rel_resolved.display()
            ),
        ));
    }
    if !allow_secret_consent && is_secret_path(rel_resolved, config) {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!(
                "refusing to stage secret/excluded path '{}' without allow_secret_consent=true",
                rel_resolved.display()
            ),
        ));
    }
    Ok(())
}

/// Inspect the local Git repository at `root`.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when `root` is not a directory, or
/// [`ErrorCode::PathConflict`] when `git` cannot be executed or returns invalid
/// status output.
pub fn git_status(root: &Path) -> Result<GitStatus, ProtoError> {
    if canonical_workspace_git_root(root)?.is_none() {
        return Ok(GitStatus {
            is_repo: false,
            branch: None,
            head_oid: None,
            ahead: 0,
            behind: 0,
            staged: Vec::new(),
            unstaged: Vec::new(),
            untracked: Vec::new(),
        });
    }

    let out = run_git(root, &["status", "--porcelain=v2", "--branch", "-z"])?;
    if !out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git status failed: {}", out.stderr),
        ));
    }

    let mut status = GitStatus {
        is_repo: true,
        branch: None,
        head_oid: None,
        ahead: 0,
        behind: 0,
        staged: Vec::new(),
        unstaged: Vec::new(),
        untracked: Vec::new(),
    };

    let mut tokens = out.stdout.split(|b| *b == 0);
    while let Some(raw) = tokens.next() {
        if raw.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        if let Some(rest) = line.strip_prefix("# branch.oid ") {
            if rest != "(initial)" {
                status.head_oid = Some(rest.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("# branch.head ") {
            if rest != "(detached)" {
                status.branch = Some(rest.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("# branch.ab ") {
            for part in rest.split_whitespace() {
                if let Some(a) = part.strip_prefix('+') {
                    status.ahead = a.parse::<u32>().unwrap_or(0);
                } else if let Some(b) = part.strip_prefix('-') {
                    status.behind = b.parse::<u32>().unwrap_or(0);
                }
            }
        } else if let Some(path) = line.strip_prefix("? ") {
            status.untracked.push(path.to_owned());
        } else if line.starts_with("1 ") {
            let parts: Vec<&str> = line.splitn(9, ' ').collect();
            if parts.len() == 9 {
                record_xy_status(parts[1], parts[8], &mut status);
            }
        } else if line.starts_with("2 ") {
            let parts: Vec<&str> = line.splitn(10, ' ').collect();
            if parts.len() == 10 {
                record_xy_status(parts[1], parts[9], &mut status);
            }
            // Porcelain v2 `-z` emits the original path as the next NUL token.
            let _orig = tokens.next();
        } else if line.starts_with("u ") {
            let parts: Vec<&str> = line.splitn(11, ' ').collect();
            if parts.len() == 11 {
                status.unstaged.push(parts[10].to_owned());
            }
        }
    }

    Ok(status)
}

fn record_xy_status(xy: &str, path: &str, status: &mut GitStatus) {
    let mut chars = xy.chars();
    let x = chars.next().unwrap_or('.');
    let y = chars.next().unwrap_or('.');
    if x != '.' {
        status.staged.push(path.to_owned());
    }
    if y != '.' {
        status.unstaged.push(path.to_owned());
    }
}

/// Produce a bounded unified diff from the repository at `root`.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] or [`ErrorCode::PathConflict`] on invalid
/// paths/revisions or non-repository workspaces.
pub fn git_diff(root: &Path, opts: GitDiffOpts) -> Result<GitDiff, ProtoError> {
    ensure_git_repo(root)?;

    let mut validated_paths = Vec::with_capacity(opts.paths.len());
    for rel in &opts.paths {
        let abs = validate_rel_path(root, rel)?;
        let rel_resolved = abs.strip_prefix(root).map_err(|_| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("path '{rel}' escapes workspace root"),
            )
        })?;
        if is_git_internal_path(rel_resolved) {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!(
                    "refusing to diff internal git path '{}'",
                    rel_resolved.display()
                ),
            ));
        }
        let clean = rel.trim_start_matches("./").to_owned();
        validated_paths.push(clean);
    }

    if let Some(base) = &opts.base_ref {
        validate_rev_expr(base)?;
    }
    if let Some(head) = &opts.head_ref {
        validate_rev_expr(head)?;
    }

    let mut args: Vec<String> = vec![
        "diff".to_owned(),
        "--no-ext-diff".to_owned(),
        "--no-color".to_owned(),
    ];
    match (&opts.base_ref, &opts.head_ref) {
        (Some(base), Some(head)) => {
            args.push(format!("{base}..{head}"));
        }
        (Some(base), None) => {
            if opts.staged {
                args.push("--cached".to_owned());
            }
            args.push(base.clone());
        }
        (None, Some(head)) => {
            args.push(head.clone());
        }
        (None, None) => {
            if opts.staged {
                args.push("--cached".to_owned());
            }
        }
    }
    if !validated_paths.is_empty() {
        args.push("--".to_owned());
        args.extend(validated_paths);
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_git(root, &arg_refs)?;
    if !out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git diff failed: {}", out.stderr),
        ));
    }

    let max_bytes = opts
        .max_bytes
        .unwrap_or(DEFAULT_DIFF_MAX_BYTES)
        .min(MAX_CONTROL_FRAME_BYTES);
    let full = String::from_utf8_lossy(&out.stdout);
    let total_bytes = full.len();
    let (diff, truncated) = truncate_utf8(&full, max_bytes);

    Ok(GitDiff {
        diff,
        truncated,
        total_bytes,
    })
}

fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_owned(), true)
}

/// List, create, switch, or delete local branches in `root`.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] or [`ErrorCode::PathConflict`] for invalid
/// branch names or revisions, or [`ErrorCode::ConsentRequired`] when a required
/// branch name is missing or an unmerged delete is requested without `force`.
pub fn git_branch(root: &Path, opts: GitBranchOpts) -> Result<GitBranchResult, ProtoError> {
    ensure_git_repo(root)?;

    match opts.action {
        GitBranchAction::List => {}
        GitBranchAction::Create => {
            let name = opts.name.as_deref().ok_or_else(|| {
                ProtoError::new(ErrorCode::ConsentRequired, "branch name is required")
            })?;
            validate_branch_name(name)?;
            if let Some(start) = opts.start_point.as_deref() {
                validate_rev_expr(start)?;
                let out = run_git(root, &["branch", name, start])?;
                if !out.status_ok {
                    return Err(ProtoError::new(
                        ErrorCode::PathConflict,
                        format!("git branch create failed: {}", out.stderr),
                    ));
                }
            } else {
                let out = run_git(root, &["branch", name])?;
                if !out.status_ok {
                    return Err(ProtoError::new(
                        ErrorCode::PathConflict,
                        format!("git branch create failed: {}", out.stderr),
                    ));
                }
            }
        }
        GitBranchAction::Switch => {
            let name = opts.name.as_deref().ok_or_else(|| {
                ProtoError::new(ErrorCode::ConsentRequired, "branch name is required")
            })?;
            validate_branch_name(name)?;
            let out = run_git(root, &["switch", name])?;
            if !out.status_ok {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("git switch failed: {}", out.stderr),
                ));
            }
        }
        GitBranchAction::Delete => {
            let name = opts.name.as_deref().ok_or_else(|| {
                ProtoError::new(ErrorCode::ConsentRequired, "branch name is required")
            })?;
            validate_branch_name(name)?;
            let flag = if opts.force { "-D" } else { "-d" };
            let out = run_git(root, &["branch", flag, name])?;
            if !out.status_ok {
                if !opts.force && out.stderr.contains("not fully merged") {
                    return Err(ProtoError::new(
                        ErrorCode::ConsentRequired,
                        format!(
                            "branch '{name}' is not fully merged; pass force=true to force delete"
                        ),
                    ));
                }
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("git branch delete failed: {}", out.stderr),
                ));
            }
        }
    }

    if opts.action != GitBranchAction::List {
        invalidate_git_read_cache(Some(root));
    }
    let list_out = run_git(
        root,
        &[
            "for-each-ref",
            "--format=%(HEAD)\t%(refname:short)\t%(objectname:short)",
            "refs/heads",
        ],
    )?;
    if !list_out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git branch listing failed: {}", list_out.stderr),
        ));
    }

    let mut branches = Vec::new();
    let mut current_branch = None;
    for line in String::from_utf8_lossy(&list_out.stdout).lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let head_mark = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("").to_owned();
        let oid = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
        let current = head_mark == "*";
        if current {
            current_branch = Some(name.clone());
        }
        if !name.is_empty() {
            branches.push(GitBranchInfo { name, current, oid });
        }
    }
    if current_branch.is_none() {
        let head_name = run_git(root, &["branch", "--show-current"])?;
        if head_name.status_ok {
            let trimmed = String::from_utf8_lossy(&head_name.stdout).trim().to_owned();
            if !trimmed.is_empty() {
                current_branch = Some(trimmed);
            }
        }
    }

    Ok(GitBranchResult {
        action: opts.action,
        current_branch,
        branches,
    })
}

/// Stage changes (enforcing `.peerpact-sync.toml` / secret exclusions) and create
/// a local Git commit.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] when the commit message is empty,
/// `user.name`/`user.email` are unset, or a staged/requested file matches secret
/// exclusions without `allow_secret_consent = true`; returns
/// [`ErrorCode::PathEscape`] or [`ErrorCode::PathConflict`] on path or `git`
/// failures.
pub fn git_commit(root: &Path, opts: GitCommitOpts) -> Result<GitCommitResult, ProtoError> {
    ensure_git_repo(root)?;

    let message = opts.message.trim();
    if message.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            "commit message must not be empty",
        ));
    }

    let (author_name, author_email) = resolve_author_identity(
        root,
        opts.author_name.as_deref(),
        opts.author_email.as_deref(),
    )?;

    let config = load_config(root)?;

    if opts.paths.is_empty() {
        // Check tracked modified files and already-staged files before mutating the index.
        let tracked_mod = list_nul_paths(root, &["diff", "--name-only", "-z"])?;
        for path in &tracked_mod {
            let rel_resolved = normalize_rel_path(path)?;
            check_commit_path(&rel_resolved, &config, opts.allow_secret_consent)?;
        }
        let already_staged = list_nul_paths(root, &["diff", "--cached", "--name-only", "-z"])?;
        for path in &already_staged {
            let rel_resolved = normalize_rel_path(path)?;
            check_commit_path(&rel_resolved, &config, opts.allow_secret_consent)?;
        }

        let stage_out = run_git(root, &["add", "-u"])?;
        if !stage_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git add -u failed: {}", stage_out.stderr),
            ));
        }
    } else {
        let mut clean_paths = Vec::with_capacity(opts.paths.len());
        for rel in &opts.paths {
            let abs = validate_rel_path(root, rel)?;
            let rel_resolved = abs.strip_prefix(root).map_err(|_| {
                ProtoError::new(
                    ErrorCode::PathEscape,
                    format!("path '{rel}' escapes workspace root"),
                )
            })?;
            check_commit_path(rel_resolved, &config, opts.allow_secret_consent)?;
            let clean = rel.trim_start_matches("./").to_owned();
            clean_paths.push(clean);
        }
        let mut args: Vec<&str> = Vec::with_capacity(3 + clean_paths.len());
        // The caller authorized literal paths, not Git wildcard/pathspec expansion.
        args.push("--literal-pathspecs");
        args.push("add");
        args.push("--");
        for p in &clean_paths {
            args.push(p);
        }
        let stage_out = run_git(root, &args)?;
        if !stage_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git add failed: {}", stage_out.stderr),
            ));
        }
    }

    let committed_paths = list_nul_paths(root, &["diff", "--cached", "--name-only", "-z"])?;
    for path in &committed_paths {
        let rel_resolved = normalize_rel_path(path)?;
        check_commit_path(&rel_resolved, &config, opts.allow_secret_consent)?;
    }
    if committed_paths.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "nothing staged to commit",
        ));
    }

    let name_cfg = format!("user.name={author_name}");
    let email_cfg = format!("user.email={author_email}");
    let commit_out = run_git(
        root,
        &["-c", &name_cfg, "-c", &email_cfg, "commit", "-m", message],
    )?;
    if !commit_out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git commit failed: {}", commit_out.stderr),
        ));
    }
    invalidate_git_read_cache(Some(root));

    let oid_out = run_git(root, &["rev-parse", "HEAD"])?;
    if !oid_out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git rev-parse HEAD failed: {}", oid_out.stderr),
        ));
    }
    let commit_oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_owned();
    let branch_out = run_git(root, &["branch", "--show-current"])?;
    let branch = if branch_out.status_ok {
        let name = String::from_utf8_lossy(&branch_out.stdout)
            .trim()
            .to_owned();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    } else {
        None
    };

    Ok(GitCommitResult {
        commit_oid,
        branch,
        committed_paths,
    })
}

fn resolve_author_identity(
    root: &Path,
    explicit_name: Option<&str>,
    explicit_email: Option<&str>,
) -> Result<(String, String), ProtoError> {
    let name = match explicit_name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "author_name must be non-empty without control characters",
                ));
            }
            trimmed.to_owned()
        }
        None => read_git_config_nonempty(root, "user.name")?,
    };
    let email = match explicit_email {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(ProtoError::new(
                    ErrorCode::ConsentRequired,
                    "author_email must be non-empty without control characters",
                ));
            }
            trimmed.to_owned()
        }
        None => read_git_config_nonempty(root, "user.email")?,
    };
    Ok((name, email))
}

fn read_git_config_nonempty(root: &Path, key: &str) -> Result<String, ProtoError> {
    let out = run_git(root, &["config", "--get", key])?;
    let value = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status_ok || value.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!(
                "git {key} is not configured; set it with `git config {key} ...` or pass author_name and author_email"
            ),
        ));
    }
    Ok(value)
}

fn list_nul_paths(root: &Path, args: &[&str]) -> Result<Vec<String>, ProtoError> {
    let out = run_git(root, args)?;
    if !out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git {:?} failed: {}", args, out.stderr),
        ));
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect())
}

/// Synchronize local Git changes with paired peers (`push`, `inbox`, or `apply`).
///
/// Outbound `push` enforces `node.kill_switch.guard()` before any DB/outbox
/// writes or peer dispatch, excludes `.git/config` and secret patterns, stores
/// the patch in `node.blobs` under its BLAKE3 `bundle_hash`, and sends
/// [`PeerFrame::GitSync`] (inline if `<= 64 KiB`, else blob-backed).
///
/// # Errors
///
/// Returns [`ErrorCode::Killed`] when the kill switch is engaged on `push`,
/// [`ErrorCode::NotPaired`] when no workspace is bound, or protocol errors for
/// invalid branch/revision names, secret exclusions, or hash mismatches.
pub async fn git_sync(node: &Node, opts: GitSyncOpts) -> Result<GitSyncResult, ProtoError> {
    if opts.mode == GitSyncMode::Push {
        node.kill_switch
            .guard()
            .map_err(|code| ProtoError::new(code, "kill switch is engaged"))?;
    }
    let scope = match node.git_scope(opts.project_id.as_deref()).await {
        Ok(scope) => scope,
        Err(err)
            if opts.mode == GitSyncMode::Inbox
                && opts.project_id.is_none()
                && err.code == ErrorCode::NotPaired =>
        {
            // Read-only compatibility: an unbound default inbox is empty.
            return Ok(GitSyncResult {
                mode: GitSyncMode::Inbox,
                project_id: "default".to_owned(),
                branch: None,
                head_commit: None,
                base_commit: None,
                bundle_hash: None,
                patch_bytes: 0,
                inline_patch: false,
                frames_queued: 0,
                staged_patches: Vec::new(),
                applied: None,
            });
        }
        Err(err) => return Err(err),
    };
    let _workspace_guard = node.git_workspace_lock(&scope.root).lock_owned().await;
    if opts.mode != GitSyncMode::Inbox {
        if opts.mode == GitSyncMode::Apply && opts.apply_patch {
            crate::task_status::deny_generic(node, &scope.project_id).await?;
        }
        crate::team_scope::deny_generic_mutation(node, &scope.root, None).await?;
        if opts.mode == GitSyncMode::Apply
            && opts.apply_patch
            && node.harness_git_permission_mode(&scope.project_id).await? == "strict_lease"
        {
            return Err(ProtoError::new(ErrorCode::ConsentRequired, "strict_lease_required: git_sync apply is disabled because affected patch paths cannot be proven"));
        }
        node.enforce_git_permissions_at(&scope.project_id, Some(&scope.root), &[])
            .await?;
    }
    match opts.mode {
        GitSyncMode::Push => git_sync_push(node, &scope.project_id, &scope.root, &opts).await,
        GitSyncMode::Inbox => git_sync_inbox(&scope.project_id, &scope.root),
        GitSyncMode::Apply => {
            git_sync_apply_stored(node, &scope.project_id, &scope.root, &opts).await
        }
    }
}

async fn git_sync_push(
    node: &Node,
    project_id: &str,
    root: &Path,
    opts: &GitSyncOpts,
) -> Result<GitSyncResult, ProtoError> {
    if let Err(code) = node.kill_switch.guard() {
        return Err(ProtoError::new(code, "kill switch is engaged"));
    }
    let root = root.to_path_buf();
    struct PreparedGitSyncPush {
        branch: String,
        head_commit: String,
        base_commit: Option<String>,
        patch_text: String,
        patch_summary: String,
        repo_name: String,
    }

    let prepared = {
        let root_owned = root.clone();
        let target_branch = opts.target_branch.clone();
        let base_ref = opts.base_ref.clone();
        let _permit = GIT_BLOCKING_SEM.acquire().await.map_err(|err| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("git worker semaphore closed: {err}"),
            )
        })?;
        tokio::task::spawn_blocking(move || -> Result<PreparedGitSyncPush, ProtoError> {
            ensure_git_repo(&root_owned)?;
            let config = load_config(&root_owned)?;

            let branch = match target_branch.as_deref() {
                Some(b) => {
                    validate_branch_name(b)?;
                    b.to_owned()
                }
                None => {
                    let out = run_git(&root_owned, &["branch", "--show-current"])?;
                    let current = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                    if current.is_empty() {
                        "head".to_owned()
                    } else {
                        current
                    }
                }
            };
            let head_target = target_branch.as_deref().unwrap_or("HEAD");
            let head_out = run_git(&root_owned, &["rev-parse", "--verify", head_target])?;
            if !head_out.status_ok {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("cannot resolve {head_target}: {}", head_out.stderr),
                ));
            }
            let head_commit = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();
            let base_commit = if let Some(base) = base_ref.as_deref() {
                validate_rev_expr(base)?;
                let base_out = run_git(&root_owned, &["rev-parse", "--verify", base])?;
                if !base_out.status_ok {
                    return Err(ProtoError::new(
                        ErrorCode::PathConflict,
                        format!("cannot resolve base_ref '{base}': {}", base_out.stderr),
                    ));
                }
                Some(String::from_utf8_lossy(&base_out.stdout).trim().to_owned())
            } else {
                upstream_merge_base(&root_owned, head_target, &head_commit)?
            };
            let range = match base_commit.as_deref() {
                Some(base) => format!("{base}..{head_commit}"),
                None => head_commit.clone(),
            };
            let mut pathspecs: Vec<String> = vec!["--".to_owned(), ".".to_owned()];
            pathspecs.push(":(exclude).git".to_owned());
            pathspecs.push(":(exclude).git/config".to_owned());
            for pat in peerpact_sync::config::DEFAULT_SECRET_PATTERNS {
                pathspecs.push(format!(":(exclude){pat}"));
            }
            for pat in &config.secrets.patterns {
                let trimmed = pat.trim();
                if !trimmed.is_empty() {
                    pathspecs.push(format!(":(exclude){trimmed}"));
                }
            }
            let mut patch_args: Vec<String> = vec![
                "format-patch".to_owned(),
                "--stdout".to_owned(),
                "--no-signature".to_owned(),
            ];
            if base_commit.is_some() {
                patch_args.push(range);
            } else {
                patch_args.push("--root".to_owned());
                patch_args.push(head_commit.clone());
            }
            patch_args.extend(pathspecs);
            let patch_arg_refs: Vec<&str> = patch_args.iter().map(String::as_str).collect();
            let patch_out = run_git(&root_owned, &patch_arg_refs)?;
            if !patch_out.status_ok {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("git format-patch failed: {}", patch_out.stderr),
                ));
            }
            let patch_text = String::from_utf8_lossy(&patch_out.stdout).into_owned();
            if patch_text.trim().is_empty() {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    "no non-excluded commits or changes to sync",
                ));
            }
            validate_patch_paths(&root_owned, &patch_text, &config)?;
            let patch_summary =
                summarize_commits(&root_owned, base_commit.as_deref(), &head_commit);
            let repo_name = root_owned
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("repo")
                .to_owned();
            Ok(PreparedGitSyncPush {
                branch,
                head_commit,
                base_commit,
                patch_text,
                patch_summary,
                repo_name,
            })
        })
        .await
        .map_err(|err| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("blocking task failed: {err}"),
            )
        })??
    };
    let PreparedGitSyncPush {
        branch,
        head_commit,
        base_commit,
        patch_text,
        patch_summary,
        repo_name,
    } = prepared;
    let patch_bytes = patch_text.as_bytes();
    let bundle_hash = node.blobs.put(patch_bytes)?;

    let fits_inline = patch_bytes.len() <= INLINE_PATCH_LIMIT;
    let frame = PeerFrame::GitSync {
        project_id: project_id.to_owned(),
        repo_name,
        branch: branch.clone(),
        head_commit: head_commit.clone(),
        base_commit: base_commit.clone(),
        bundle_hash: bundle_hash.clone(),
        patch_summary,
        inline_patch: if fits_inline {
            Some(patch_text.clone())
        } else {
            None
        },
    };

    let target_peer = opts.to.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let frames_queued = if let Some(target) = target_peer {
        let sent = node
            .send_frame_to(project_id, target, &frame)
            .await
            .map_err(ProtoError::from)?;
        usize::from(sent)
    } else {
        node.send_frame(project_id, &frame)
            .await
            .map_err(ProtoError::from)?
    };

    if let Err(err) = node
        .store
        .audit(
            "user",
            "git.sync.push",
            Some(&bundle_hash),
            AuditResult::Ok,
            Some(
                &serde_json::json!({
                    "project_id": project_id,
                    "branch": branch,
                    "head_commit": head_commit,
                    "frames_queued": frames_queued,
                    "to": opts.to,
                })
                .to_string(),
            ),
        )
        .await
    {
        tracing::warn!(error = %err, "git sync push audit failed");
    }

    Ok(GitSyncResult {
        mode: GitSyncMode::Push,
        project_id: project_id.to_owned(),
        branch: Some(branch),
        head_commit: Some(head_commit),
        base_commit,
        bundle_hash: Some(bundle_hash),
        patch_bytes: patch_bytes.len(),
        inline_patch: fits_inline,
        frames_queued,
        staged_patches: Vec::new(),
        applied: None,
    })
}

fn upstream_merge_base(
    root: &Path,
    target: &str,
    head_commit: &str,
) -> Result<Option<String>, ProtoError> {
    let upstream_spec = format!("{target}@{{upstream}}");
    let upstream = run_git(root, &["rev-parse", "--verify", &upstream_spec])?;
    if !upstream.status_ok {
        return Ok(parent_oid(root, head_commit));
    }
    let upstream_oid = String::from_utf8_lossy(&upstream.stdout).trim().to_owned();
    if upstream_oid.is_empty() {
        return Err(git_process_error(format!(
            "git resolved {upstream_spec} to an empty commit"
        )));
    }
    let merge_base = run_git(root, &["merge-base", head_commit, &upstream_oid])?;
    if !merge_base.status_ok {
        return Err(git_process_error(format!(
            "git merge-base {head_commit} {upstream_oid} failed: {}",
            merge_base.stderr
        )));
    }
    let base = String::from_utf8_lossy(&merge_base.stdout)
        .trim()
        .to_owned();
    if base.is_empty() {
        return Err(git_process_error(format!(
            "git merge-base returned no common ancestor for {head_commit} and {upstream_oid}"
        )));
    }
    Ok(Some(base))
}

fn parent_oid(root: &Path, commit: &str) -> Option<String> {
    let spec = format!("{commit}^");
    let out = run_git(root, &["rev-parse", "--verify", &spec]).ok()?;
    if out.status_ok {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        None
    }
}

fn summarize_commits(root: &Path, base_commit: Option<&str>, head_commit: &str) -> String {
    let range = match base_commit {
        Some(base) => format!("{base}..{head_commit}"),
        None => head_commit.to_owned(),
    };
    let out = run_git(root, &["log", "--oneline", "-n", "5", &range]);
    match out {
        Ok(o) if o.status_ok => {
            let summary = String::from_utf8_lossy(&o.stdout).trim().to_owned();
            if summary.is_empty() {
                format!("commit {head_commit}")
            } else {
                summary
            }
        }
        _ => format!("commit {head_commit}"),
    }
}

fn git_sync_inbox(project_id: &str, root: &Path) -> Result<GitSyncResult, ProtoError> {
    let mut staged_patches = Vec::new();
    {
        let inbox_dir = root.join(GIT_INBOX_DIR);
        if inbox_dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&inbox_dir) {
                for entry in entries.flatten() {
                    if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                        if let Some(name) = entry.file_name().to_str() {
                            staged_patches.push(format!("{GIT_INBOX_DIR}/{name}"));
                        }
                    }
                }
            }
        }
    }
    staged_patches.sort();

    Ok(GitSyncResult {
        mode: GitSyncMode::Inbox,
        project_id: project_id.to_owned(),
        branch: None,
        head_commit: None,
        base_commit: None,
        bundle_hash: None,
        patch_bytes: 0,
        inline_patch: false,
        frames_queued: 0,
        staged_patches,
        applied: None,
    })
}

async fn git_sync_apply_stored(
    node: &Node,
    project_id: &str,
    root: &Path,
    opts: &GitSyncOpts,
) -> Result<GitSyncResult, ProtoError> {
    let bundle_hash = opts.bundle_hash.as_deref().ok_or_else(|| {
        ProtoError::new(
            ErrorCode::ConsentRequired,
            "bundle_hash is required for git_sync apply mode",
        )
    })?;
    let meta_key = format!("git_sync.{project_id}.{bundle_hash}");
    let raw_meta = node
        .store
        .get_local(&meta_key)
        .await
        .map_err(|err| err.code().unwrap_or(ErrorCode::HashMismatch))?
        .ok_or_else(|| {
            ProtoError::new(
                ErrorCode::NotPaired,
                format!("no received git_sync bundle {bundle_hash} for project {project_id}"),
            )
        })?;
    let meta: serde_json::Value = serde_json::from_str(&raw_meta)
        .map_err(|_| ProtoError::new(ErrorCode::HashMismatch, "corrupt git_sync metadata"))?;
    let author_fp = meta
        .get("author_fp")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("peer");
    let frame = InboundGitSync {
        project_id: project_id.to_owned(),
        repo_name: meta
            .get("repo_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("repo")
            .to_owned(),
        branch: meta
            .get("branch")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("main")
            .to_owned(),
        head_commit: meta
            .get("head_commit")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("head")
            .to_owned(),
        base_commit: meta
            .get("base_commit")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        bundle_hash: bundle_hash.to_owned(),
        patch_summary: meta
            .get("patch_summary")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned(),
        inline_patch: None,
    };

    let apply_res =
        apply_inbound_git_sync_at(node, root, author_fp, &frame, opts.apply_patch).await?;
    let patch_bytes = node.blobs.get(bundle_hash).map(|b| b.len()).unwrap_or(0);

    Ok(GitSyncResult {
        mode: GitSyncMode::Apply,
        project_id: project_id.to_owned(),
        branch: apply_res.peer_branch.clone(),
        head_commit: Some(frame.head_commit),
        base_commit: frame.base_commit,
        bundle_hash: Some(bundle_hash.to_owned()),
        patch_bytes,
        inline_patch: false,
        frames_queued: 0,
        staged_patches: apply_res.staged_patch_path.iter().cloned().collect(),
        applied: Some(apply_res),
    })
}

/// Verify and stage an inbound [`InboundGitSync`] patch, and when
/// `apply_to_branch` is `true`, safely apply it to
/// `peerpact/peer-<sender_fp>-<branch>` via an isolated temporary `git worktree`.
///
/// If the local working tree is dirty or the patch conflicts, the patch remains
/// staged in `.peerpact/git-inbox/` and `applied` is `false` with `conflict`
/// details; the user's working tree and current `HEAD` are never touched.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] when the patch bytes do not match
/// `bundle_hash`, [`ErrorCode::PathEscape`] or [`ErrorCode::ConsentRequired`]
/// when the patch touches forbidden/secret paths, or [`ErrorCode::NotPaired`]
/// when no workspace is bound.
pub async fn apply_inbound_git_sync(
    node: &Node,
    sender_fp: &str,
    frame: &InboundGitSync,
    apply_to_branch: bool,
) -> Result<GitSyncApplyResult, ProtoError> {
    let scope = node.git_scope(Some(&frame.project_id)).await?;
    let _workspace_guard = node.git_workspace_lock(&scope.root).lock_owned().await;
    if apply_to_branch {
        crate::task_status::deny_generic(node, &scope.project_id).await?;
        crate::team_scope::deny_generic_mutation(node, &scope.root, None).await?;
    }
    apply_inbound_git_sync_at(node, &scope.root, sender_fp, frame, apply_to_branch).await
}

async fn apply_inbound_git_sync_at(
    node: &Node,
    root: &Path,
    sender_fp: &str,
    frame: &InboundGitSync,
    apply_to_branch: bool,
) -> Result<GitSyncApplyResult, ProtoError> {
    let patch_bytes = match frame.inline_patch.as_deref() {
        Some(inline) => {
            let bytes = inline.as_bytes();
            let actual = blake3::hash(bytes).to_hex().to_string();
            if !actual.eq_ignore_ascii_case(&frame.bundle_hash) {
                return Err(ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!(
                        "git sync bundle hash mismatch: expected {}, got {actual}",
                        frame.bundle_hash
                    ),
                ));
            }
            let stored = node.blobs.put(bytes)?;
            debug_assert_eq!(stored, actual);
            bytes.to_vec()
        }
        None => node.blobs.get(&frame.bundle_hash)?,
    };

    let patch_text = String::from_utf8(patch_bytes).map_err(|_| {
        ProtoError::new(
            ErrorCode::HashMismatch,
            "inbound git sync patch is not valid UTF-8",
        )
    })?;

    let root = root.to_path_buf();

    enum InboundSyncBlocking {
        Early(GitSyncApplyResult),
        Applied {
            inbox_rel: String,
            peer_branch: String,
            outcome: WorktreeOutcome,
        },
    }
    let blocking = {
        let root_owned = root.clone();
        let sender_fp_owned = sender_fp.to_owned();
        let bundle_hash_owned = frame.bundle_hash.clone();
        let branch_owned = frame.branch.clone();
        let base_commit_owned = frame.base_commit.clone();
        let head_commit_owned = frame.head_commit.clone();
        let _permit = GIT_BLOCKING_SEM.acquire().await.map_err(|err| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("git worker semaphore closed: {err}"),
            )
        })?;
        tokio::task::spawn_blocking(move || -> Result<InboundSyncBlocking, ProtoError> {
            let config = load_config(&root_owned)?;
            validate_patch_paths(&root_owned, &patch_text, &config)?;
            let safe_sender = sanitize_ref_token(&sender_fp_owned);
            let safe_commit = sanitize_ref_token(&head_commit_owned);
            let commit_short: String = safe_commit.chars().take(12).collect();
            let inbox_rel = format!("{GIT_INBOX_DIR}/{safe_sender}-{}.patch", if commit_short.is_empty() { "patch" } else { &commit_short });
            let inbox_abs = validate_rel_path(&root_owned, &inbox_rel)?;
            if let Some(parent) = inbox_abs.parent() {
                std::fs::create_dir_all(parent).map_err(|err| ProtoError::new(ErrorCode::PathEscape, format!("cannot create {}: {err}", parent.display())))?;
            }
            std::fs::write(&inbox_abs, patch_text.as_bytes()).map_err(|err| ProtoError::new(ErrorCode::PathEscape, format!("cannot write {}: {err}", inbox_abs.display())))?;
            invalidate_git_read_cache(Some(&root_owned));
            if !apply_to_branch {
                return Ok(InboundSyncBlocking::Early(GitSyncApplyResult { bundle_hash: bundle_hash_owned, staged_patch_path: Some(inbox_rel), peer_branch: None, applied: false, conflict: None }));
            }
            let status = git_status(&root_owned)?;
            if !status.is_repo {
                return Ok(InboundSyncBlocking::Early(GitSyncApplyResult { bundle_hash: bundle_hash_owned, staged_patch_path: Some(inbox_rel), peer_branch: None, applied: false, conflict: Some("workspace is not a git repository; staged in .peerpact/git-inbox/".into()) }));
            }
            let safe_branch = sanitize_branch_suffix(&branch_owned);
            let peer_branch = format!("peerpact/peer-{safe_sender}-{safe_branch}");
            validate_branch_name(&peer_branch)?;
            let dirty_staged = status.staged.iter().any(|p| !p.starts_with(".peerpact/"));
            let dirty_unstaged = status.unstaged.iter().any(|p| !p.starts_with(".peerpact/"));
            if dirty_staged || dirty_unstaged {
                return Ok(InboundSyncBlocking::Early(GitSyncApplyResult { bundle_hash: bundle_hash_owned, staged_patch_path: Some(inbox_rel), peer_branch: Some(peer_branch), applied: false, conflict: Some("dirty working tree; left HEAD and working tree untouched and staged patch in .peerpact/git-inbox/".into()) }));
            }
            let apply_res = apply_in_temp_worktree(&root_owned, &peer_branch, base_commit_owned.as_deref(), &head_commit_owned, &inbox_abs);
            invalidate_git_read_cache(Some(&root_owned));
            let outcome = apply_res?;
            Ok(InboundSyncBlocking::Applied { inbox_rel, peer_branch, outcome })
        })
        .await
        .map_err(|err| ProtoError::new(ErrorCode::PathConflict, format!("blocking task failed: {err}")))??
    };
    let (inbox_rel, peer_branch, outcome) = match blocking {
        InboundSyncBlocking::Early(result) => return Ok(result),
        InboundSyncBlocking::Applied {
            inbox_rel,
            peer_branch,
            outcome,
        } => (inbox_rel, peer_branch, outcome),
    };

    if let Err(err) = node
        .store
        .audit(
            "peer",
            "git.sync.apply",
            Some(&peer_branch),
            if outcome.applied {
                AuditResult::Ok
            } else {
                AuditResult::Denied
            },
            Some(
                &serde_json::json!({
                    "bundle_hash": frame.bundle_hash,
                    "applied": outcome.applied,
                    "conflict": outcome.conflict,
                })
                .to_string(),
            ),
        )
        .await
    {
        tracing::warn!(error = %err, "git sync apply audit failed");
    }

    Ok(GitSyncApplyResult {
        bundle_hash: frame.bundle_hash.clone(),
        staged_patch_path: Some(inbox_rel),
        peer_branch: Some(peer_branch),
        applied: outcome.applied,
        conflict: outcome.conflict,
    })
}

struct WorktreeOutcome {
    applied: bool,
    conflict: Option<String>,
}

struct TempWorktreeHolder(PathBuf);

impl TempWorktreeHolder {
    fn new() -> Result<Self, ProtoError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "peerpact-git-wt-{}-{}-{seq}",
            std::process::id(),
            peerpact_store::now_ms()
        ));
        std::fs::create_dir_all(&dir).map_err(|err| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("cannot create temporary worktree dir: {err}"),
            )
        })?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorktreeHolder {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0) {
            if err.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(error = %err, "peerpact temporary directory cleanup failed");
            }
        }
    }
}

struct TempWorktreeRegistration {
    root: PathBuf,
    path: String,
    branch: String,
    delete_branch: bool,
    active: bool,
}

impl TempWorktreeRegistration {
    fn new(root: &Path, path: &str, branch: &str, delete_branch: bool) -> Self {
        Self {
            root: root.to_path_buf(),
            path: path.to_owned(),
            branch: branch.to_owned(),
            delete_branch,
            active: true,
        }
    }

    fn finish(mut self, preserve_branch: bool) -> Result<(), ProtoError> {
        if preserve_branch {
            self.delete_branch = false;
        }
        self.cleanup()
    }

    fn cleanup(&mut self) -> Result<(), ProtoError> {
        if !self.active {
            return Ok(());
        }
        let mut errors = Vec::new();
        match run_git(&self.root, &["worktree", "remove", "--force", &self.path]) {
            Ok(out) if !out.status_ok => {
                errors.push(format!("temporary worktree removal failed: {}", out.stderr))
            }
            Err(err) => errors.push(format!("temporary worktree removal failed: {err}")),
            Ok(_) => {}
        }
        match run_git(&self.root, &["worktree", "prune"]) {
            Ok(out) if !out.status_ok => {
                errors.push(format!("temporary worktree prune failed: {}", out.stderr));
            }
            Err(err) => errors.push(format!("temporary worktree prune failed: {err}")),
            Ok(_) => {}
        }
        if self.delete_branch {
            match run_git(&self.root, &["branch", "-D", &self.branch]) {
                Ok(out) if !out.status_ok => errors.push(format!(
                    "temporary branch cleanup failed for '{}': {}",
                    self.branch, out.stderr
                )),
                Err(err) => errors.push(format!(
                    "temporary branch cleanup failed for '{}': {err}",
                    self.branch
                )),
                Ok(_) => {}
            }
        }
        if errors.is_empty() {
            self.active = false;
            Ok(())
        } else {
            Err(git_process_error(errors.join("; ")))
        }
    }
}

impl Drop for TempWorktreeRegistration {
    fn drop(&mut self) {
        if let Err(err) = self.cleanup() {
            tracing::warn!(error = %err, "peerpact temporary Git cleanup failed");
        }
    }
}

fn apply_in_temp_worktree(
    root: &Path,
    peer_branch: &str,
    base_commit: Option<&str>,
    head_commit: &str,
    patch_abs: &Path,
) -> Result<WorktreeOutcome, ProtoError> {
    let branch_ref = format!("refs/heads/{peer_branch}");
    let branch_exists = run_git(root, &["show-ref", "--verify", "--quiet", &branch_ref])?.status_ok;

    if branch_exists {
        if let Ok(tip) = run_git(root, &["rev-parse", "--verify", &branch_ref]) {
            if tip.status_ok && String::from_utf8_lossy(&tip.stdout).trim() == head_commit {
                return Ok(WorktreeOutcome {
                    applied: true,
                    conflict: None,
                });
            }
        }
    }

    let wt_holder = TempWorktreeHolder::new()?;
    let wt_path = wt_holder.path().join("wt");
    let wt_str = git_cli_path_str(&wt_path)?;
    let patch_str = git_cli_path_str(patch_abs)?;

    let add_out = if branch_exists {
        run_git(root, &["worktree", "add", &wt_str, peer_branch])?
    } else if let Some(base) = base_commit {
        validate_rev_expr(base)?;
        let base_spec = format!("{base}^{{commit}}");
        let has_base = run_git(root, &["cat-file", "-e", &base_spec])?.status_ok;
        if has_base {
            run_git(root, &["worktree", "add", "-b", peer_branch, &wt_str, base])?
        } else if run_git(root, &["rev-parse", "--verify", "HEAD"])?.status_ok {
            run_git(
                root,
                &["worktree", "add", "-b", peer_branch, &wt_str, "HEAD"],
            )?
        } else {
            run_git(
                root,
                &["worktree", "add", "--orphan", "-b", peer_branch, &wt_str],
            )?
        }
    } else if run_git(root, &["rev-parse", "--verify", "HEAD"])?.status_ok {
        run_git(
            root,
            &["worktree", "add", "-b", peer_branch, &wt_str, "HEAD"],
        )?
    } else {
        run_git(
            root,
            &["worktree", "add", "--orphan", "-b", peer_branch, &wt_str],
        )?
    };

    if !add_out.status_ok {
        let mut cleanup_errors = Vec::new();
        match run_git(root, &["worktree", "prune"]) {
            Ok(prune) if !prune.status_ok => {
                cleanup_errors.push(format!("worktree prune failed: {}", prune.stderr));
            }
            Err(err) => cleanup_errors.push(format!("worktree prune failed: {err}")),
            Ok(_) => {}
        }
        if !branch_exists {
            match run_git(root, &["branch", "-D", peer_branch]) {
                Ok(delete) if !delete.status_ok => cleanup_errors.push(format!(
                    "temporary branch cleanup failed: {}",
                    delete.stderr
                )),
                Err(err) => cleanup_errors.push(format!("temporary branch cleanup failed: {err}")),
                Ok(_) => {}
            }
        }
        if !cleanup_errors.is_empty() {
            return Err(git_process_error(format!(
                "could not create isolated worktree: {}; {}",
                add_out.stderr,
                cleanup_errors.join("; ")
            )));
        }
        return Ok(WorktreeOutcome {
            applied: false,
            conflict: Some(format!(
                "could not create isolated worktree: {}",
                add_out.stderr
            )),
        });
    }

    let registration = TempWorktreeRegistration::new(root, &wt_str, peer_branch, !branch_exists);
    let am_result = run_git(
        &wt_path,
        &[
            "-c",
            "user.name=peerpact-sync",
            "-c",
            "user.email=peerpact-sync@local",
            "am",
            &patch_str,
        ],
    );

    let mut operation_error = None;
    let outcome = match am_result {
        Ok(am_out) if am_out.status_ok => WorktreeOutcome {
            applied: true,
            conflict: None,
        },
        Ok(am_out) => {
            let mut conflict = format!(
                "patch did not apply cleanly to {peer_branch}; staged in .peerpact/git-inbox/: {}",
                am_out.stderr
            );
            match run_git(&wt_path, &["am", "--abort"]) {
                Ok(abort) if !abort.status_ok => {
                    conflict.push_str(&format!("; git am --abort failed: {}", abort.stderr));
                }
                Err(err) => conflict.push_str(&format!("; git am --abort failed: {err}")),
                Ok(_) => {}
            }
            // Invalidate cache on apply failure (inbound apply error)
            invalidate_git_read_cache(Some(root));
            WorktreeOutcome {
                applied: false,
                conflict: Some(conflict),
            }
        }
        Err(err) => {
            operation_error = Some(err);
            // Invalidate cache on operation error
            invalidate_git_read_cache(Some(root));
            WorktreeOutcome {
                applied: false,
                conflict: None,
            }
        }
    };

    let cleanup = registration.finish(outcome.applied);
    match (operation_error, cleanup) {
        (Some(err), Ok(())) => Err(err),
        (Some(err), Err(cleanup_err)) => Err(git_process_error(format!(
            "{err}; temporary Git cleanup also failed: {cleanup_err}"
        ))),
        (None, Err(err)) => Err(err),
        (None, Ok(())) => Ok(outcome),
    }
}

/// Validate every path and file mode referenced in a unified diff / `format-patch` payload.
fn validate_patch_paths(root: &Path, patch: &str, config: &SyncConfig) -> Result<(), ProtoError> {
    for line in patch.lines() {
        if line == "new file mode 120000"
            || line == "deleted file mode 120000"
            || line == "old mode 120000"
            || line == "new mode 120000"
            || (line.starts_with("index ") && line.split_whitespace().last() == Some("120000"))
        {
            return Err(ProtoError::new(
                ErrorCode::SymlinkRefused,
                "patch attempts to create or modify a symlink (mode 120000)",
            ));
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            let unquoted = unquote_git_path(rest.trim())?;
            if unquoted == "/dev/null" {
                continue;
            }
            let rel = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
            check_patch_rel_path(root, rel, config)?;
        } else if let Some(rest) = line.strip_prefix("--- ") {
            let unquoted = unquote_git_path(rest.trim())?;
            if unquoted == "/dev/null" {
                continue;
            }
            let rel = unquoted.strip_prefix("a/").unwrap_or(&unquoted);
            check_patch_rel_path(root, rel, config)?;
        } else if let Some(rest) = line.strip_prefix("rename from ") {
            let unquoted = unquote_git_path(rest.trim())?;
            check_patch_rel_path(root, &unquoted, config)?;
        } else if let Some(rest) = line.strip_prefix("rename to ") {
            let unquoted = unquote_git_path(rest.trim())?;
            check_patch_rel_path(root, &unquoted, config)?;
        } else if let Some(rest) = line.strip_prefix("copy from ") {
            let unquoted = unquote_git_path(rest.trim())?;
            check_patch_rel_path(root, &unquoted, config)?;
        } else if let Some(rest) = line.strip_prefix("copy to ") {
            let unquoted = unquote_git_path(rest.trim())?;
            check_patch_rel_path(root, &unquoted, config)?;
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some((a_tok, b_tok)) = split_diff_git_paths(rest)? {
                let a_rel = a_tok.strip_prefix("a/").unwrap_or(&a_tok);
                let b_rel = b_tok.strip_prefix("b/").unwrap_or(&b_tok);
                check_patch_rel_path(root, a_rel, config)?;
                check_patch_rel_path(root, b_rel, config)?;
            }
        }
    }
    Ok(())
}

/// Split the two path arguments of a `diff --git <a_path> <b_path>` line,
/// supporting C-quoted and unquoted paths.
fn split_diff_git_paths(rest: &str) -> Result<Option<(String, String)>, ProtoError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('"') {
        let (first_raw, after) = take_quoted_token(trimmed)?;
        let second_raw = after.trim();
        if second_raw.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "malformed diff --git header",
            ));
        }
        let first = unquote_git_path(first_raw)?;
        let second = unquote_git_path(second_raw)?;
        return Ok(Some((first, second)));
    }
    if let Some((a_part, rest_after_quote)) = trimmed.split_once(" \"") {
        let first = unquote_git_path(a_part.trim())?;
        let quoted_b = format!("\"{rest_after_quote}");
        let second = unquote_git_path(quoted_b.trim())?;
        return Ok(Some((first, second)));
    }
    if let Some((a_part, b_part)) = trimmed.split_once(" b/") {
        let first = unquote_git_path(a_part.trim())?;
        let second = unquote_git_path(&format!("b/{}", b_part.trim()))?;
        return Ok(Some((first, second)));
    }
    Ok(None)
}

fn take_quoted_token(input: &str) -> Result<(&str, &str), ProtoError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "expected quoted git path",
        ));
    }
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
            }
            b'"' => {
                let token = &input[..=i];
                let rest = &input[i + 1..];
                return Ok((token, rest));
            }
            _ => {
                i += 1;
            }
        }
    }
    Err(ProtoError::new(
        ErrorCode::PathConflict,
        "unterminated quoted path in patch header",
    ))
}

/// Unquote a Git C-escaped path (e.g., `"b/.env"` or `"b/dir/my\040file"`).
fn unquote_git_path(raw: &str) -> Result<String, ProtoError> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return Ok(trimmed.to_owned());
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "trailing backslash in quoted patch path",
            ));
        }
        match bytes[i] {
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'a' => {
                out.push(0x07);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'v' => {
                out.push(0x0b);
                i += 1;
            }
            b'0'..=b'7' => {
                let mut val: u16 = 0;
                let mut count = 0usize;
                while i < bytes.len() && count < 3 && (b'0'..=b'7').contains(&bytes[i]) {
                    val = (val << 3) | u16::from(bytes[i] - b'0');
                    i += 1;
                    count += 1;
                }
                let byte = u8::try_from(val).map_err(|_| {
                    ProtoError::new(
                        ErrorCode::PathConflict,
                        "octal escape out of byte range in patch path",
                    )
                })?;
                out.push(byte);
            }
            _ => {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    "unsupported escape sequence in quoted patch path",
                ));
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        ProtoError::new(
            ErrorCode::PathConflict,
            "quoted patch path is not valid UTF-8",
        )
    })
}

fn check_patch_rel_path(root: &Path, rel: &str, config: &SyncConfig) -> Result<(), ProtoError> {
    if rel == "/dev/null" {
        return Ok(());
    }
    let abs = validate_rel_path(root, rel)?;
    let rel_resolved = abs.strip_prefix(root).map_err(|_| {
        ProtoError::new(
            ErrorCode::PathEscape,
            format!("path '{rel}' escapes workspace root"),
        )
    })?;
    if is_git_internal_path(rel_resolved) || is_secret_path(rel_resolved, config) {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("patch references excluded/secret path '{rel}'"),
        ));
    }
    Ok(())
}

fn sanitize_ref_token(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        "peer".to_owned()
    } else {
        clean
    }
}

fn sanitize_branch_suffix(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else if ch == '/' || ch == '.' {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "main".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Summary of a Git worktree attached to the bound workspace repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHarnessWorktreeInfo {
    /// Workspace-relative POSIX path when inside the workspace root, or display path.
    pub path: String,
    /// Absolute filesystem path reported by Git.
    pub abs_path: String,
    /// Short branch name (`refs/heads/` stripped), if attached to a branch.
    pub branch: Option<String>,
    /// Commit OID at the worktree `HEAD`, if any.
    pub head: Option<String>,
    /// Whether the worktree is in detached-HEAD state.
    pub detached: bool,
    /// Whether the worktree is locked.
    pub locked: bool,
    /// Whether the worktree is prunable.
    pub prunable: bool,
    /// Human-readable status label (`"active"`, `"detached"`, `"locked"`, `"prunable"`).
    pub status: String,
}

/// Result of reviewing or integrating an isolated Git worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHarnessIntegrateResult {
    /// Action executed (`"review"` or `"integrate"`).
    pub action: String,
    /// Workspace-relative worktree path.
    pub worktree_path: String,
    /// Attached branch name, if any.
    pub branch: Option<String>,
    /// Worktree `HEAD` commit OID, if any.
    pub head: Option<String>,
    /// Whether the worktree is clean and eligible for integration.
    pub can_integrate: bool,
    /// Whether integration into the workspace branch was completed.
    pub integrated: bool,
    /// Bounded unified diff against workspace `HEAD`.
    pub diff: String,
    /// Short human-readable summary.
    pub summary: String,
    /// Status or outcome message for UI display.
    pub message: String,
}

/// Validate a harness worktree relative path strictly inside `root` (no symlinks,
/// no traversal, no `.git` or `.peerpact` internal directories, no trailing dots).
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`], [`ErrorCode::PathConflict`], or
/// [`ErrorCode::SymlinkRefused`] on invalid or escaping paths.
pub fn validate_harness_worktree_path(
    root: &Path,
    raw_rel: &str,
) -> Result<(String, PathBuf), ProtoError> {
    let trimmed = raw_rel.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "worktree path must be a non-empty relative path (<= 4096 chars)",
        ));
    }
    if trimmed.contains('%') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "worktree path must not contain '%'",
        ));
    }
    let policy = peerpact_sync::PathPolicy {
        refuse_symlinks: true,
        trim_trailing: false,
    };
    let abs = peerpact_sync::validate_rel_path_with(root, trimmed, &policy)?;
    let rel_resolved = abs.strip_prefix(root).map_err(|_| {
        ProtoError::new(
            ErrorCode::PathEscape,
            format!("worktree path '{trimmed}' escapes workspace root"),
        )
    })?;
    if is_git_internal_path(rel_resolved)
        || rel_resolved.components().next().is_some_and(|c| {
            c.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(".peerpact")
        })
    {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "worktree path cannot target .git or .peerpact",
        ));
    }
    let norm_posix = rel_resolved
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    Ok((norm_posix, abs))
}

fn parse_porcelain_worktrees(root: &Path, raw: &[u8]) -> Vec<GitHarnessWorktreeInfo> {
    let text = String::from_utf8_lossy(raw);
    let root_canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut records = Vec::new();
    let mut current_abs: Option<String> = None;
    let mut head: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut detached = false;
    let mut locked = false;
    let mut prunable = false;

    let flush = |records: &mut Vec<GitHarnessWorktreeInfo>,
                 abs_opt: &mut Option<String>,
                 head: &mut Option<String>,
                 branch: &mut Option<String>,
                 detached: &mut bool,
                 locked: &mut bool,
                 prunable: &mut bool| {
        if let Some(abs_path) = abs_opt.take() {
            let abs_pb = PathBuf::from(&abs_path);
            let abs_canon = abs_pb.canonicalize().unwrap_or_else(|_| abs_pb.clone());
            let rel_display = if abs_canon == root_canon {
                ".".to_owned()
            } else if let Ok(rel) = abs_canon.strip_prefix(&root_canon) {
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            } else {
                abs_path.replace('\\', "/")
            };
            let status = if *locked {
                "locked"
            } else if *prunable {
                "prunable"
            } else if *detached {
                "detached"
            } else {
                "active"
            };
            records.push(GitHarnessWorktreeInfo {
                path: rel_display,
                abs_path,
                branch: branch.take(),
                head: head.take(),
                detached: *detached,
                locked: *locked,
                prunable: *prunable,
                status: status.to_owned(),
            });
            *detached = false;
            *locked = false;
            *prunable = false;
        }
    };

    let entries: Vec<&str> = if text.contains('\0') {
        text.split('\0').collect()
    } else {
        text.lines().collect()
    };

    for line in entries {
        if line.is_empty() {
            flush(
                &mut records,
                &mut current_abs,
                &mut head,
                &mut branch,
                &mut detached,
                &mut locked,
                &mut prunable,
            );
            continue;
        }
        let (key, val) = match line.split_once(' ') {
            Some((k, v)) => (k, v),
            None => (line, ""),
        };
        match key {
            "worktree" => {
                flush(
                    &mut records,
                    &mut current_abs,
                    &mut head,
                    &mut branch,
                    &mut detached,
                    &mut locked,
                    &mut prunable,
                );
                current_abs = Some(val.to_owned());
            }
            "HEAD" if current_abs.is_some() => {
                head = Some(val.to_owned());
            }
            "branch" if current_abs.is_some() => {
                let short = val.strip_prefix("refs/heads/").unwrap_or(val);
                branch = Some(short.to_owned());
            }
            "detached" if current_abs.is_some() => detached = true,
            "locked" if current_abs.is_some() => locked = true,
            "prunable" if current_abs.is_some() => prunable = true,
            _ => {}
        }
    }
    flush(
        &mut records,
        &mut current_abs,
        &mut head,
        &mut branch,
        &mut detached,
        &mut locked,
        &mut prunable,
    );
    records
}

/// List registered Git worktrees for the workspace repository (`shell = false`).
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] or [`ErrorCode::PathConflict`] when `root`
/// is not a valid Git repository or `git worktree list` fails.
pub fn git_harness_list_worktrees(root: &Path) -> Result<Vec<GitHarnessWorktreeInfo>, ProtoError> {
    let canonical_root = canonical_workspace_git_root(root)?.ok_or_else(|| {
        ProtoError::new(
            ErrorCode::PathConflict,
            format!("{} is not a git repository", root.display()),
        )
    })?;
    let fingerprint = worktree_fingerprint(&canonical_root)?;
    if let Some(cached) =
        git_read_caches().worktree_lookup(&canonical_root, &fingerprint, Instant::now())
    {
        return Ok(cached);
    }

    let out = run_git(&canonical_root, &["worktree", "list", "--porcelain", "-z"])?;
    if !out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git worktree list failed: {}", out.stderr),
        ));
    }
    let worktrees = parse_porcelain_worktrees(&canonical_root, &out.stdout);
    let fingerprint = worktree_fingerprint(&canonical_root)?;
    git_read_caches().worktree_insert(
        canonical_root,
        fingerprint,
        worktrees.clone(),
        Instant::now(),
    );
    Ok(worktrees)
}

/// Strip the Windows verbatim disk prefix (`\\?\C:\...` -> `C:\...`) when
/// passing canonicalized paths to `git.exe`, which otherwise rewrites it to
/// `//?/C:/...` and fails with `Invalid argument`.
/// Non-disk verbatim paths (e.g. `\\?\UNC\...`) and non-Windows paths are kept
/// unchanged; callers still perform containment checks on the canonical path.
pub(crate) fn git_cli_path_str(path: &Path) -> Result<String, ProtoError> {
    let raw = path.to_str().ok_or_else(|| {
        ProtoError::new(ErrorCode::PathConflict, "worktree path is not valid UTF-8")
    })?;
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            let bytes = rest.as_bytes();
            if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
            {
                return Ok(rest.to_owned());
            }
        }
    }
    Ok(raw.to_owned())
}

/// Create an isolated Git worktree inside `root` (`shell = false`).
///
/// # Errors
///
/// Returns [`ProtoError`] on path escape/symlink/conflict, invalid branch or base
/// reference, or Git execution failure.
pub fn git_harness_create_worktree(
    root: &Path,
    rel_path: &str,
    branch: Option<&str>,
    base: Option<&str>,
) -> Result<GitHarnessWorktreeInfo, ProtoError> {
    ensure_git_repo(root)?;
    let (norm_rel, abs_path) = validate_harness_worktree_path(root, rel_path)?;
    if abs_path.exists() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("worktree path '{norm_rel}' already exists"),
        ));
    }
    let clean_branch = match branch.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => {
            validate_branch_name(b)?;
            Some(b)
        }
        None => None,
    };
    let clean_base = match base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => {
            validate_rev_expr(r)?;
            r
        }
        None => "HEAD",
    };
    if let Some(parent) = abs_path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("failed to create worktree parent directory: {err}"),
            )
        })?;
    }
    let abs_str = abs_path.to_str().map(str::to_owned).ok_or_else(|| {
        ProtoError::new(ErrorCode::PathConflict, "worktree path is not valid UTF-8")
    })?;
    let abs_git_str = git_cli_path_str(&abs_path)?;

    let out = if let Some(b) = clean_branch {
        let ref_name = format!("refs/heads/{b}");
        let exists = run_git(root, &["show-ref", "--verify", "--quiet", &ref_name])?.status_ok;
        if exists {
            run_git(root, &["worktree", "add", "--", &abs_git_str, b])?
        } else {
            run_git(
                root,
                &["worktree", "add", "-b", b, "--", &abs_git_str, clean_base],
            )?
        }
    } else {
        run_git(
            root,
            &[
                "worktree",
                "add",
                "--detach",
                "--",
                &abs_git_str,
                clean_base,
            ],
        )?
    };

    if !out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git worktree add failed: {}", out.stderr),
        ));
    }
    invalidate_git_read_cache(Some(root));

    let abs_canon = abs_path.canonicalize().unwrap_or(abs_path);
    let list = git_harness_list_worktrees(root)?;
    if let Some(found) = list.into_iter().find(|wt| {
        let p = PathBuf::from(&wt.abs_path);
        p.canonicalize().unwrap_or(p) == abs_canon || wt.path == norm_rel
    }) {
        return Ok(found);
    }

    Ok(GitHarnessWorktreeInfo {
        path: norm_rel,
        abs_path: abs_str,
        branch: clean_branch.map(str::to_owned),
        head: None,
        detached: clean_branch.is_none(),
        locked: false,
        prunable: false,
        status: if clean_branch.is_some() {
            "active".to_owned()
        } else {
            "detached".to_owned()
        },
    })
}

fn path_is_inside_registered_worktree(path: &str, worktree: &str) -> bool {
    path == worktree
        || path
            .strip_prefix(worktree)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Parse `git status --porcelain=v1 -uall -z` without collapsing untracked directories.
fn porcelain_v1_dirty(raw: &[u8], excluded_worktree: Option<&str>) -> Result<bool, ProtoError> {
    let mut records = raw.split(|byte| *byte == 0);
    let mut dirty = false;
    while let Some(record) = records.next() {
        if record.is_empty() {
            continue;
        }
        if record.len() < 4 || record[2] != b' ' {
            return Err(git_process_error(
                "git status returned a malformed porcelain=v1 record",
            ));
        }
        let xy = std::str::from_utf8(&record[..2])
            .map_err(|_| git_process_error("git status returned a non-UTF-8 status code"))?;
        let path = std::str::from_utf8(&record[3..])
            .map_err(|_| git_process_error("git status returned a non-UTF-8 path"))?;
        if path.is_empty() {
            return Err(git_process_error(
                "git status returned an empty porcelain=v1 path",
            ));
        }
        let rename = xy.contains('R') || xy.contains('C');
        if rename {
            let original = records.next().ok_or_else(|| {
                git_process_error("git status omitted the original path for a rename/copy")
            })?;
            if original.is_empty() {
                return Err(git_process_error(
                    "git status returned an empty original rename/copy path",
                ));
            }
        }
        let excluded = excluded_worktree.is_some_and(|worktree| {
            xy == "??" && path_is_inside_registered_worktree(path, worktree)
        });
        if !excluded {
            dirty = true;
        }
    }
    Ok(dirty)
}

/// Review or integrate a registered isolated Git worktree back into `root` (`shell = false`).
///
/// # Errors
///
/// Returns [`ProtoError`] on path/branch validation failure, unregistered worktree,
/// dirty repository state during `integrate`, or Git command failure.
pub fn git_harness_review_or_integrate(
    root: &Path,
    action: &str,
    rel_path: &str,
    branch: Option<&str>,
    strategy: Option<&str>,
) -> Result<GitHarnessIntegrateResult, ProtoError> {
    invalidate_git_read_cache(Some(root));
    ensure_git_repo(root)?;
    let action_clean = action.trim();
    if action_clean != "review" && action_clean != "integrate" {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            "harness integrate action must be 'review' or 'integrate'",
        ));
    }
    let (norm_rel, abs_path) = validate_harness_worktree_path(root, rel_path)?;
    let clean_branch = match branch.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => {
            validate_branch_name(b)?;
            Some(b)
        }
        None => None,
    };
    let abs_canon = abs_path.canonicalize().unwrap_or_else(|_| abs_path.clone());
    let worktrees = git_harness_list_worktrees(root)?;
    let entry = worktrees
        .into_iter()
        .find(|wt| {
            let p = PathBuf::from(&wt.abs_path);
            p.canonicalize().unwrap_or(p) == abs_canon || wt.path == norm_rel
        })
        .ok_or_else(|| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("path '{norm_rel}' is not a registered git worktree"),
            )
        })?;
    if let Some(expected_branch) = clean_branch {
        if entry.branch.as_deref() != Some(expected_branch) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "registered worktree branch does not match requested branch",
            ));
        }
    }
    let head = entry
        .head
        .clone()
        .filter(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| {
            ProtoError::new(
                ErrorCode::PathConflict,
                "worktree does not have a valid commit head",
            )
        })?;

    let dest_status = run_git(root, &["status", "--porcelain=v1", "-uall", "-z"])?;
    if !dest_status.status_ok {
        return Err(git_process_error(format!(
            "destination git status failed: {}",
            dest_status.stderr
        )));
    }
    let dest_dirty = porcelain_v1_dirty(&dest_status.stdout, Some(&norm_rel))?;

    let wt_status = run_git(&abs_path, &["status", "--porcelain=v1", "-uall", "-z"])?;
    if !wt_status.status_ok {
        return Err(git_process_error(format!(
            "isolated worktree git status failed: {}",
            wt_status.stderr
        )));
    }
    let wt_dirty = porcelain_v1_dirty(&wt_status.stdout, None)?;

    let range = format!("HEAD..{head}");
    let ahead_out = run_git(root, &["rev-list", "--count", &range])?;
    if !ahead_out.status_ok {
        return Err(git_process_error(format!(
            "git rev-list --count {range} failed: {}",
            ahead_out.stderr
        )));
    }
    let ahead_text = std::str::from_utf8(&ahead_out.stdout)
        .map_err(|_| git_process_error("git rev-list returned non-UTF-8 output"))?
        .trim();
    let ahead_commits = ahead_text.parse::<usize>().map_err(|err| {
        git_process_error(format!(
            "git rev-list returned invalid count '{ahead_text}': {err}"
        ))
    })?;
    let diff_out = run_git(root, &["diff", "--no-ext-diff", "HEAD", &head])?;
    if !diff_out.status_ok {
        return Err(git_process_error(format!(
            "git diff HEAD {head} failed: {}",
            diff_out.stderr
        )));
    }
    let raw_diff = String::from_utf8_lossy(&diff_out.stdout);
    let (diff, truncated) = truncate_utf8(&raw_diff, DEFAULT_DIFF_MAX_BYTES);
    let diff_text = if truncated {
        format!("{diff}\n... [diff truncated]")
    } else {
        diff
    };
    let can_integrate = !dest_dirty && !wt_dirty && ahead_commits > 0;

    let mut notes = Vec::new();
    notes.push(format!("{ahead_commits} commit(s) ahead of HEAD"));
    if wt_dirty {
        notes.push("worktree has uncommitted changes".to_owned());
    }
    if dest_dirty {
        notes.push("destination workspace has uncommitted changes".to_owned());
    }
    let summary = notes.join(" · ");

    if action_clean == "review" {
        let message = if diff_text.is_empty() {
            summary.clone()
        } else {
            format!("{summary}\n\n{diff_text}")
        };
        return Ok(GitHarnessIntegrateResult {
            action: "review".to_owned(),
            worktree_path: norm_rel,
            branch: entry.branch,
            head: Some(head),
            can_integrate,
            integrated: false,
            diff: diff_text,
            summary,
            message,
        });
    }

    if !can_integrate {
        let message = format!("No integration performed: {summary}");
        return Ok(GitHarnessIntegrateResult {
            action: "integrate".to_owned(),
            worktree_path: norm_rel,
            branch: entry.branch,
            head: Some(head),
            can_integrate,
            integrated: false,
            diff: diff_text,
            summary: message.clone(),
            message,
        });
    }

    let strat = strategy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("merge");
    if strat != "merge" && strat != "ff-only" {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            "strategy must be 'merge' or 'ff-only'",
        ));
    }
    let merge_flag = if strat == "ff-only" {
        "--ff-only"
    } else {
        "--no-ff"
    };
    let merge_res = run_git(root, &["merge", merge_flag, "--no-edit", "--", &head]);
    invalidate_git_read_cache(Some(root));
    let merge_out = merge_res?;
    if !merge_out.status_ok {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("git merge failed: {}", merge_out.stderr),
        ));
    }
    let short_head = &head[..head.len().min(8)];
    let branch_label = entry.branch.as_deref().unwrap_or(short_head);
    let message = format!("Integrated {branch_label} ({short_head}) via {strat}");
    Ok(GitHarnessIntegrateResult {
        action: "integrate".to_owned(),
        worktree_path: norm_rel,
        branch: entry.branch,
        head: Some(head),
        can_integrate,
        integrated: true,
        diff: diff_text,
        summary: message.clone(),
        message,
    })
}

/// Structured review proposal for integrating an isolated worktree (M2).
///
/// The `committed` side reflects the worktree's committed delta against the
/// destination `HEAD`; `working_tree` reflects uncommitted worktree changes and
/// is strictly separated. `can_integrate` is true only when the destination is
/// clean, the worktree is clean, and there is at least one commit ahead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewProposal {
    /// Action executed (`"review"`).
    pub action: String,
    /// Workspace-relative worktree path.
    pub worktree_path: String,
    /// Attached branch name, if any.
    pub branch: Option<String>,
    /// Worktree `HEAD` commit OID, if any.
    pub head: Option<String>,
    /// Whether the worktree is clean and eligible for integration.
    pub can_integrate: bool,
    /// Whether integration into the workspace branch was completed.
    pub integrated: bool,
    /// Bounded unified diff against workspace `HEAD`.
    pub diff: String,
    /// Short human-readable summary.
    pub summary: String,
    /// Status or outcome message for UI display.
    pub message: String,
    /// Unique review identifier.
    pub review_id: String,
    /// Base reference the worktree was created from.
    pub base_ref: String,
    /// Base HEAD commit OID at provision time.
    pub base_head: String,
    /// Destination workspace HEAD commit OID.
    pub destination_head: String,
    /// Whether the destination workspace has uncommitted changes.
    pub destination_dirty: bool,
    /// Worktree `HEAD` commit OID.
    pub worktree_head: String,
    /// Whether the worktree has uncommitted changes.
    pub worktree_dirty: bool,
    /// Number of commits the worktree is ahead of the destination.
    pub ahead_commits: usize,
    /// Number of commits the worktree is behind the destination.
    pub behind_commits: usize,
    /// BLAKE3 digest of the committed diff.
    pub committed_diff_sha256: String,
    /// Committed (ahead) side of the review, strictly separated from working_tree.
    pub committed: CommittedDiff,
    /// Working-tree (uncommitted) side of the review, strictly separated from committed.
    pub working_tree: WorkingTreeDiff,
    /// Checkpoints associated with the review.
    pub checkpoints: Vec<CheckpointSummary>,
    /// Integrity evidence (R8: `verifier_fp != assignee_fp`).
    pub evidence: Evidence,
}

/// The committed (ahead) side of a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedDiff {
    /// Number of commits ahead of the destination.
    pub ahead_commits: usize,
    /// BLAKE3 digest of the committed diff.
    pub diff_sha256: String,
    /// Total number of changed files.
    pub total_files: usize,
    /// Total number of changed bytes.
    pub total_bytes: usize,
    /// Whether the diff was truncated.
    pub truncated: bool,
    /// Current page (1-based).
    pub page: usize,
    /// Page size requested.
    pub page_size: usize,
    /// Whether more entries remain after this page.
    pub has_more: bool,
    /// Changed files with status and hunks.
    pub files: Vec<CommittedFile>,
}

/// One committed file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedFile {
    /// File path.
    pub path: String,
    /// Change status (`A`, `M`, `D`, `R`, `C`, `??`).
    pub status: String,
    /// Additions.
    pub additions: u64,
    /// Deletions.
    pub deletions: u64,
    /// Whether the file is binary.
    pub binary: bool,
    /// Whether the file entry was truncated.
    pub truncated: bool,
    /// Structured diff hunks for this file.
    pub hunks: Vec<ReviewHunk>,
}

/// One structured diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewHunk {
    /// Unified diff hunk header.
    pub header: String,
    /// Old file start line.
    pub old_start: u64,
    /// Old file line count.
    pub old_lines: u64,
    /// New file start line.
    pub new_start: u64,
    /// New file line count.
    pub new_lines: u64,
    /// Hunk lines.
    pub lines: Vec<ReviewLine>,
}

/// One diff line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewLine {
    /// Line kind: ` ` context, `+` addition, `-` deletion.
    pub kind: String,
    /// Old file line number.
    pub old_line: u64,
    /// New file line number.
    pub new_line: u64,
    /// Line text.
    pub text: String,
}

/// The working-tree (uncommitted) side of a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingTreeDiff {
    /// Number of uncommitted changes ahead (0 for a clean worktree).
    pub ahead_commits: usize,
    /// BLAKE3 digest of the working-tree diff.
    pub diff_sha256: String,
    /// Total number of changed files.
    pub total_files: usize,
    /// Total number of changed bytes.
    pub total_bytes: usize,
    /// Whether the diff was truncated.
    pub truncated: bool,
    /// Current page (1-based).
    pub page: usize,
    /// Page size requested.
    pub page_size: usize,
    /// Whether more entries remain after this page.
    pub has_more: bool,
    /// Changed files.
    pub files: Vec<WorkingTreeFile>,
}

/// One working-tree file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingTreeFile {
    /// File path.
    pub path: String,
    /// Change status.
    pub status: String,
    /// Additions.
    pub additions: u64,
    /// Deletions.
    pub deletions: u64,
    /// Whether the file is binary.
    pub binary: bool,
    /// Whether the file entry was truncated.
    pub truncated: bool,
}

/// One checkpoint summary referenced by a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSummary {
    /// Checkpoint identifier.
    pub checkpoint_id: String,
    /// Scope identifier.
    pub scope_id: String,
    /// Monotonic ordinal within the scope.
    pub ordinal: u64,
    /// Capture phase.
    pub phase: String,
    /// Lifecycle status.
    pub status: String,
    /// Private ref holding the checkpoint commit.
    pub ref_name: String,
}

/// Integrity evidence for a review (R8: `verifier_fp != assignee_fp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Verifier device fingerprint.
    pub verifier_fp: String,
    /// Assignee device fingerprint.
    pub assignee_fp: String,
    /// Whether verification was satisfied.
    pub verified: bool,
}

/// Error returned when integrate preconditions fail validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrateError {
    /// Protocol error code (`PathConflict`).
    pub code: ErrorCode,
    /// Structured conflict details returned to the caller.
    pub conflict: serde_json::Value,
}

impl From<ProtoError> for IntegrateError {
    fn from(err: ProtoError) -> Self {
        Self {
            code: err.code,
            conflict: json!({
                "error": err.detail,
                "zero_mutation": true,
            }),
        }
    }
}

/// Compute a structured review proposal for a registered worktree.
///
/// # Errors
///
/// Returns [`ProtoError`] on path/branch validation failure, unregistered
/// worktree, or Git command failure.
pub fn git_harness_review_proposal(
    root: &Path,
    rel_path: &str,
    branch: Option<&str>,
    assignee_fp: &str,
    verifier_fp: &str,
) -> Result<ReviewProposal, ProtoError> {
    invalidate_git_read_cache(Some(root));
    ensure_git_repo(root)?;
    let (norm_rel, abs_path) = validate_harness_worktree_path(root, rel_path)?;
    let clean_branch = match branch.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => {
            validate_branch_name(b)?;
            Some(b)
        }
        None => None,
    };
    let abs_canon = abs_path.canonicalize().unwrap_or_else(|_| abs_path.clone());
    let worktrees = git_harness_list_worktrees(root)?;
    let entry = worktrees
        .into_iter()
        .find(|wt| {
            let p = PathBuf::from(&wt.abs_path);
            p.canonicalize().unwrap_or(p) == abs_canon || wt.path == norm_rel
        })
        .ok_or_else(|| {
            ProtoError::new(
                ErrorCode::PathConflict,
                format!("path '{norm_rel}' is not a registered git worktree"),
            )
        })?;
    if let Some(expected_branch) = clean_branch {
        if entry.branch.as_deref() != Some(expected_branch) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "registered worktree branch does not match requested branch",
            ));
        }
    }
    let worktree_head = entry
        .head
        .clone()
        .filter(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| {
            ProtoError::new(
                ErrorCode::PathConflict,
                "worktree does not have a valid commit head",
            )
        })?;

    let dest_status = run_git(root, &["status", "--porcelain=v1", "-uall", "-z"])?;
    if !dest_status.status_ok {
        return Err(git_process_error(format!(
            "destination git status failed: {}",
            dest_status.stderr
        )));
    }
    let dest_dirty = porcelain_v1_dirty(&dest_status.stdout, Some(&norm_rel))?;

    let wt_status = run_git(&abs_path, &["status", "--porcelain=v1", "-uall", "-z"])?;
    if !wt_status.status_ok {
        return Err(git_process_error(format!(
            "isolated worktree git status failed: {}",
            wt_status.stderr
        )));
    }
    let wt_dirty = porcelain_v1_dirty(&wt_status.stdout, None)?;

    let destination_head = {
        let out = run_git(root, &["rev-parse", "HEAD"])?;
        if !out.status_ok {
            return Err(git_process_error(format!(
                "destination rev-parse HEAD failed: {}",
                out.stderr
            )));
        }
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    let ahead_range = format!("HEAD..{worktree_head}");
    let ahead_out = run_git(root, &["rev-list", "--count", &ahead_range])?;
    let ahead_commits = if !ahead_out.status_ok {
        0
    } else {
        std::str::from_utf8(&ahead_out.stdout)
            .map(|s| s.trim().parse::<usize>().unwrap_or(0))
            .unwrap_or(0)
    };
    let behind_range = format!("{worktree_head}..HEAD");
    let behind_out = run_git(root, &["rev-list", "--count", &behind_range])?;
    let behind_commits = if !behind_out.status_ok {
        0
    } else {
        std::str::from_utf8(&behind_out.stdout)
            .map(|s| s.trim().parse::<usize>().unwrap_or(0))
            .unwrap_or(0)
    };

    let diff_out = run_git(root, &["diff", "--no-ext-diff", "HEAD", &worktree_head])?;
    let committed_diff = if !diff_out.status_ok {
        String::new()
    } else {
        String::from_utf8_lossy(&diff_out.stdout).to_string()
    };
    let committed_diff_sha256 = hex::encode(blake3::hash(committed_diff.as_bytes()).as_bytes());
    let (committed_diff, _committed_truncated) =
        truncate_utf8(&committed_diff, DEFAULT_DIFF_MAX_BYTES);

    let base_ref = entry
        .branch
        .as_deref()
        .map(str::to_owned)
        .unwrap_or_else(|| "HEAD".to_owned());
    let base_head = destination_head.clone();

    let mut committed = build_committed_files(root, &worktree_head, &destination_head)?;
    committed.ahead_commits = ahead_commits;
    committed.diff_sha256 = committed_diff_sha256.clone();
    let working_tree = build_working_tree_diff(&abs_path)?;

    let can_integrate = !dest_dirty && !wt_dirty && ahead_commits > 0;
    let summary = if can_integrate {
        format!("{ahead_commits} commit(s) ahead; ready to integrate")
    } else {
        let mut notes = Vec::new();
        notes.push(format!("{ahead_commits} commit(s) ahead of HEAD"));
        if wt_dirty {
            notes.push("worktree has uncommitted changes".to_owned());
        }
        if dest_dirty {
            notes.push("destination workspace has uncommitted changes".to_owned());
        }
        if ahead_commits == 0 {
            notes.push("no commits ahead of HEAD".to_owned());
        }
        notes.join(" · ")
    };

    let review_id = {
        let hash = blake3::hash(format!("{norm_rel}{worktree_head}").as_bytes());
        hex::encode(&hash.as_bytes()[..12])
    };

    let message = if committed_diff.is_empty() {
        summary.clone()
    } else {
        format!("{summary}\n\n{committed_diff}")
    };

    Ok(ReviewProposal {
        action: "review".to_owned(),
        worktree_path: norm_rel,
        branch: entry.branch,
        head: Some(worktree_head.clone()),
        can_integrate,
        integrated: false,
        diff: committed_diff.clone(),
        summary: summary.clone(),
        message,
        review_id,
        base_ref,
        base_head,
        destination_head,
        destination_dirty: dest_dirty,
        worktree_head,
        worktree_dirty: wt_dirty,
        ahead_commits,
        behind_commits,
        committed_diff_sha256,
        committed,
        working_tree,
        checkpoints: Vec::new(),
        evidence: Evidence {
            verifier_fp: verifier_fp.to_owned(),
            assignee_fp: assignee_fp.to_owned(),
            verified: verifier_fp != assignee_fp && !verifier_fp.is_empty(),
        },
    })
}

/// Build the structured committed side of a review from `git diff --numstat`.
fn build_committed_files(
    root: &Path,
    worktree_head: &str,
    destination_head: &str,
) -> Result<CommittedDiff, ProtoError> {
    let range = format!("{destination_head}..{worktree_head}");
    let ns_out = run_git(root, &["diff", "--numstat", "-z", &range])?;
    if !ns_out.status_ok {
        return Err(git_process_error(format!(
            "git diff --numstat {range} failed: {}",
            ns_out.stderr
        )));
    }
    let ns_text = String::from_utf8_lossy(&ns_out.stdout);

    let status_out = run_git(root, &["diff", "--name-status", "-z", &range])?;
    if !status_out.status_ok {
        return Err(git_process_error(format!(
            "git diff --name-status {range} failed: {}",
            status_out.stderr
        )));
    }
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    let mut status_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for record in status_text.split('\0') {
        if record.is_empty() {
            continue;
        }
        let mut parts = record.splitn(2, '\t');
        let status = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        if !path.is_empty() {
            status_map.insert(path, status);
        }
    }

    const MAX_FILES: usize = 50;
    const MAX_BYTES: usize = 64 * 1024;
    let mut files = Vec::new();
    let mut total_files: usize = 0;
    let mut total_bytes: usize = 0;
    let mut truncated = false;
    for record in ns_text.split('\0') {
        if record.is_empty() {
            continue;
        }
        if total_files >= MAX_FILES {
            truncated = true;
            break;
        }
        let mut parts = record.split('\t');
        let adds = parts.next().unwrap_or("-");
        let dels = parts.next().unwrap_or("-");
        let path = parts.next().unwrap_or("");
        if path.is_empty() {
            continue;
        }
        let binary = adds == "-" && dels == "-";
        let (additions, deletions) = if binary {
            (0, 0)
        } else {
            (
                adds.parse::<u64>().unwrap_or(0),
                dels.parse::<u64>().unwrap_or(0),
            )
        };
        total_bytes = total_bytes
            .saturating_add(additions as usize)
            .saturating_add(deletions as usize);
        if total_bytes > MAX_BYTES {
            truncated = true;
            break;
        }
        let status = status_map
            .get(path)
            .cloned()
            .unwrap_or_else(|| "M".to_owned());
        let hunks = build_committed_hunks(root, &range, path)?;
        total_files += 1;
        files.push(CommittedFile {
            path: path.to_owned(),
            status,
            additions,
            deletions,
            binary,
            truncated: false,
            hunks,
        });
    }
    Ok(CommittedDiff {
        ahead_commits: 0,
        diff_sha256: String::new(),
        total_files,
        total_bytes,
        truncated,
        page: 1,
        page_size: MAX_FILES,
        has_more: truncated || files.len() >= MAX_FILES,
        files,
    })
}

/// Build structured hunks for one committed file (bounded).
fn build_committed_hunks(
    root: &Path,
    range: &str,
    path: &str,
) -> Result<Vec<ReviewHunk>, ProtoError> {
    let out = run_git(root, &["diff", "-U0", range, "--", path])?;
    if !out.status_ok {
        return Ok(Vec::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut hunks = Vec::new();
    let mut current: Option<ReviewHunk> = None;
    for line in text.lines() {
        if line.starts_with("@@") {
            if let Some(h) = current.take() {
                hunks.push(h);
            }
            // Parse `@@ -old_start,old_lines +new_start,new_lines @@`.
            let header = line.to_owned();
            let (old_start, old_lines, new_start, new_lines) = parse_hunk_header(&header);
            current = Some(ReviewHunk {
                header,
                old_start,
                old_lines,
                new_start,
                new_lines,
                lines: Vec::new(),
            });
        } else if let Some(h) = current.as_mut() {
            let (kind, rest) = parse_diff_line(line);
            h.lines.push(ReviewLine {
                kind,
                old_line: 0,
                new_line: 0,
                text: rest,
            });
        }
    }
    if let Some(h) = current {
        hunks.push(h);
    }
    Ok(hunks)
}

/// Parse a unified diff hunk header.
fn parse_hunk_header(header: &str) -> (u64, u64, u64, u64) {
    let mut old_start = 0u64;
    let mut old_lines = 0u64;
    let mut new_start = 0u64;
    let mut new_lines = 0u64;
    if let Some(rest) = header.strip_prefix("@@ ") {
        let parts: Vec<&str> = rest.split(' ').collect();
        for part in parts {
            if let Some(rest) = part.strip_prefix('-') {
                let nums: Vec<&str> = rest.split(',').collect();
                old_start = nums
                    .first()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                old_lines = nums.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
            } else if let Some(rest) = part.strip_prefix('+') {
                let nums: Vec<&str> = rest.split(',').collect();
                new_start = nums
                    .first()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                new_lines = nums.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
            }
        }
    }
    (old_start, old_lines, new_start, new_lines)
}

/// Parse a unified diff line.
fn parse_diff_line(line: &str) -> (String, String) {
    let kind = line
        .chars()
        .next()
        .map_or(" ".to_owned(), |c| c.to_string());
    let rest = line.get(1..).unwrap_or("").to_owned();
    (kind, rest)
}

/// Build the working-tree (uncommitted) side of a review.
fn build_working_tree_diff(abs_path: &Path) -> Result<WorkingTreeDiff, ProtoError> {
    let out = run_git(abs_path, &["diff", "--numstat", "-z"])?;
    if !out.status_ok {
        return Err(git_process_error(format!(
            "working tree git diff --numstat failed: {}",
            out.stderr
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut files = Vec::new();
    let mut total_files: usize = 0;
    let mut total_bytes: usize = 0;
    for record in text.split('\0') {
        if record.is_empty() {
            continue;
        }
        let mut parts = record.split('\t');
        let adds = parts.next().unwrap_or("-");
        let dels = parts.next().unwrap_or("-");
        let path = parts.next().unwrap_or("");
        if path.is_empty() {
            continue;
        }
        let binary = adds == "-" && dels == "-";
        let (additions, deletions) = if binary {
            (0, 0)
        } else {
            (
                adds.parse::<u64>().unwrap_or(0),
                dels.parse::<u64>().unwrap_or(0),
            )
        };
        total_bytes = total_bytes
            .saturating_add(additions as usize)
            .saturating_add(deletions as usize);
        total_files += 1;
        files.push(WorkingTreeFile {
            path: path.to_owned(),
            status: "M".to_owned(),
            additions,
            deletions,
            binary,
            truncated: false,
        });
    }
    let diff_sha256 = hex::encode(blake3::hash(text.as_bytes()).as_bytes());
    Ok(WorkingTreeDiff {
        ahead_commits: 0,
        diff_sha256,
        total_files,
        total_bytes,
        truncated: false,
        page: 1,
        page_size: files.len().max(1),
        has_more: false,
        files,
    })
}

/// Validate integrate preconditions right before `git merge`, then merge.
///
/// Returns an [`IntegrateError`] (mapped to HTTP `409` by the server) when any
/// precondition is stale or dirty, with **zero Git mutation**.
/// # Errors
///
/// Returns [`IntegrateError`] when any precondition is stale or dirty, or
/// when Git fails, with `zero_mutation` set appropriately.
#[allow(clippy::too_many_arguments)]
pub async fn git_harness_integrate_validated(
    root: &Path,
    rel_path: &str,
    expected_head_sha: &str,
    expected_diff_sha256: &str,
    expected_destination_head: &str,
    expected_review_id: &str,
    expected_lease_epoch: u64,
    store: &Store,
    strategy: Option<&str>,
) -> Result<GitHarnessIntegrateResult, IntegrateError> {
    ensure_git_repo(root)?;
    let (norm_rel, abs_path) = match validate_harness_worktree_path(root, rel_path) {
        Ok(v) => v,
        Err(err) => {
            return Err(IntegrateError {
                code: err.code,
                conflict: json!({
                    "error": err.detail,
                    "zero_mutation": true,
                }),
            })
        }
    };
    let abs_canon = abs_path.canonicalize().unwrap_or_else(|_| abs_path.clone());
    let worktrees = match git_harness_list_worktrees(root) {
        Ok(w) => w,
        Err(err) => {
            return Err(IntegrateError {
                code: err.code,
                conflict: json!({
                    "error": err.detail,
                    "zero_mutation": true,
                }),
            })
        }
    };
    let entry = worktrees
        .into_iter()
        .find(|wt| {
            let p = PathBuf::from(&wt.abs_path);
            p.canonicalize().unwrap_or(p) == abs_canon || wt.path == norm_rel
        })
        .ok_or_else(|| IntegrateError {
            code: ErrorCode::PathConflict,
            conflict: json!({
                "error": format!("path '{norm_rel}' is not a registered git worktree"),
                "zero_mutation": true,
            }),
        })?;
    let worktree_head = entry
        .head
        .clone()
        .filter(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| IntegrateError {
            code: ErrorCode::PathConflict,
            conflict: json!({
                "error": "worktree does not have a valid commit head",
                "zero_mutation": true,
            }),
        })?;

    let destination_head = {
        let out = match run_git(root, &["rev-parse", "HEAD"]) {
            Ok(o) => o,
            Err(err) => {
                return Err(IntegrateError {
                    code: err.code,
                    conflict: json!({
                        "error": err.detail,
                        "zero_mutation": true,
                    }),
                })
            }
        };
        if !out.status_ok {
            return Err(IntegrateError {
                code: ErrorCode::PathConflict,
                conflict: json!({
                    "error": "destination rev-parse HEAD failed",
                    "zero_mutation": true,
                }),
            });
        }
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    // Compute current diff digest for staleness comparison.
    let _range = format!("HEAD..{worktree_head}");
    let diff_out = match run_git(root, &["diff", "--no-ext-diff", "HEAD", &worktree_head]) {
        Ok(o) => o,
        Err(err) => {
            return Err(IntegrateError {
                code: err.code,
                conflict: json!({
                    "error": err.detail,
                    "zero_mutation": true,
                }),
            })
        }
    };
    if !diff_out.status_ok {
        return Err(IntegrateError {
            code: ErrorCode::PathConflict,
            conflict: json!({"error": "cannot verify committed diff", "zero_mutation": true}),
        });
    }
    let current_diff = String::from_utf8_lossy(&diff_out.stdout).to_string();
    let current_diff_sha256 = hex::encode(blake3::hash(current_diff.as_bytes()).as_bytes());

    let mut conflict = serde_json::Map::new();
    conflict.insert("zero_mutation".to_owned(), json!(true));
    conflict.insert("worktree_path".to_owned(), json!(norm_rel));
    conflict.insert("expected_head_sha".to_owned(), json!(expected_head_sha));
    conflict.insert("actual_head_sha".to_owned(), json!(worktree_head));
    conflict.insert(
        "expected_diff_sha256".to_owned(),
        json!(expected_diff_sha256),
    );
    conflict.insert("actual_diff_sha256".to_owned(), json!(current_diff_sha256));
    conflict.insert(
        "expected_destination_head".to_owned(),
        json!(expected_destination_head),
    );
    conflict.insert(
        "actual_destination_head".to_owned(),
        json!(destination_head),
    );

    let mut stale = false;
    if !expected_head_sha.is_empty() && expected_head_sha != worktree_head {
        conflict.insert("head_stale".to_owned(), json!(true));
        stale = true;
    }
    if !expected_diff_sha256.is_empty() && expected_diff_sha256 != current_diff_sha256 {
        conflict.insert("diff_stale".to_owned(), json!(true));
        stale = true;
    }
    if !expected_destination_head.is_empty() && expected_destination_head != destination_head {
        conflict.insert("destination_stale".to_owned(), json!(true));
        stale = true;
    }

    // Dirty check (no git mutation yet).
    let dest_status = match run_git(root, &["status", "--porcelain=v1", "-uall", "-z"]) {
        Ok(o) => o,
        Err(err) => {
            return Err(IntegrateError {
                code: err.code,
                conflict: json!({
                    "error": err.detail,
                    "zero_mutation": true,
                }),
            })
        }
    };
    let dest_dirty = if dest_status.status_ok {
        porcelain_v1_dirty(&dest_status.stdout, Some(&norm_rel)).unwrap_or(true)
    } else {
        true
    };
    if dest_dirty {
        conflict.insert("destination_dirty".to_owned(), json!(true));
        stale = true;
    }

    let source_dirty = match run_git(&abs_path, &["status", "--porcelain=v1", "-uall", "-z"]) {
        Ok(status) if status.status_ok => porcelain_v1_dirty(&status.stdout, None).unwrap_or(true),
        _ => true,
    };
    if source_dirty {
        conflict.insert("worktree_dirty".to_owned(), json!(true));
        stale = true;
    }

    // Re-verify the review identity immediately before the merge: the review id
    // is bound to (worktree path, worktree head). A stale review id means the
    // worktree moved since review; abort with zero Git mutation.
    let review_id = hex::encode(
        &blake3::hash(format!("{norm_rel}{worktree_head}").as_bytes()).as_bytes()[..12],
    );
    if !expected_review_id.is_empty() && expected_review_id != review_id {
        conflict.insert("review_stale".to_owned(), json!(true));
        conflict.insert("expected_review_id".to_owned(), json!(expected_review_id));
        conflict.insert("actual_review_id".to_owned(), json!(review_id));
        stale = true;
    }

    // Re-verify the lease epoch immediately before the merge (R2 fencing). A
    // stale epoch means the lease was renewed or released since review; abort
    // with zero Git mutation.
    if expected_lease_epoch != 0 {
        let canon_id =
            hex::encode(&blake3::hash(abs_canon.to_string_lossy().as_bytes()).as_bytes()[..8]);
        let raw_id =
            hex::encode(&blake3::hash(abs_path.to_string_lossy().as_bytes()).as_bytes()[..8]);
        let stored = match store.get_local(&format!("worktree.lease.{canon_id}")).await {
            Ok(Some(raw)) => Ok(Some(raw)),
            Ok(None) if raw_id != canon_id => {
                store.get_local(&format!("worktree.lease.{raw_id}")).await
            }
            other => other,
        };
        let current_epoch = match stored {
            Ok(Some(raw)) => serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v["lease_epoch"].as_u64())
                .unwrap_or(0),
            Ok(None) | Err(_) => 0,
        };
        if current_epoch != expected_lease_epoch {
            conflict.insert("lease_epoch_stale".to_owned(), json!(true));
            conflict.insert(
                "expected_lease_epoch".to_owned(),
                json!(expected_lease_epoch),
            );
            conflict.insert("actual_lease_epoch".to_owned(), json!(current_epoch));
            stale = true;
        }
    }

    if stale {
        return Err(IntegrateError {
            code: ErrorCode::PathConflict,
            conflict: serde_json::Value::Object(conflict),
        });
    }

    let strat = strategy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("merge");
    if strat != "merge" && strat != "ff-only" {
        return Err(IntegrateError {
            code: ErrorCode::ConsentRequired,
            conflict: json!({
                "error": "strategy must be 'merge' or 'ff-only'",
                "zero_mutation": true,
            }),
        });
    }
    let merge_flag = if strat == "ff-only" {
        "--ff-only"
    } else {
        "--no-ff"
    };
    let merge_res = run_git(
        root,
        &["merge", merge_flag, "--no-edit", "--", &worktree_head],
    );
    let merge_out = match merge_res {
        Ok(o) => o,
        Err(err) => {
            return Err(IntegrateError {
                code: err.code,
                conflict: json!({
                    "error": err.detail,
                    "zero_mutation": false,
                }),
            })
        }
    };
    if !merge_out.status_ok {
        return Err(IntegrateError {
            code: ErrorCode::PathConflict,
            conflict: json!({
                "error": format!("git merge failed: {}", merge_out.stderr),
                "zero_mutation": false,
            }),
        });
    }
    invalidate_git_read_cache(Some(root));
    let short_head = &worktree_head[..worktree_head.len().min(8)];
    let branch_label = entry.branch.as_deref().unwrap_or(short_head);
    let message = format!("Integrated {branch_label} ({short_head}) via {strat}");
    Ok(GitHarnessIntegrateResult {
        action: "integrate".to_owned(),
        worktree_path: norm_rel,
        branch: entry.branch,
        head: Some(worktree_head),
        can_integrate: true,
        integrated: true,
        diff: current_diff,
        summary: message.clone(),
        message,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn empty_fingerprint() -> FileFingerprint {
        FileFingerprint {
            exists: false,
            is_dir: false,
            len: 0,
            modified: None,
        }
    }

    #[test]
    fn git_read_cache_expires_and_evicts_worktrees_lru() {
        let mut caches = GitReadCaches::default();
        let now = Instant::now();
        let fp = empty_fingerprint();
        let key = PathBuf::from("root-0");
        caches.root_insert(key.clone(), fp, None, now);
        assert_eq!(caches.root_lookup(&key, fp, now + ROOT_CACHE_TTL), None);
        for i in 0..WORKTREE_CACHE_CAPACITY {
            caches.worktree_insert(
                PathBuf::from(format!("wt-{i}")),
                WorktreeFingerprint {
                    head: fp,
                    metadata: vec![],
                },
                vec![],
                now,
            );
        }
        let first = PathBuf::from("wt-0");
        assert!(caches
            .worktree_lookup(
                &first,
                &WorktreeFingerprint {
                    head: fp,
                    metadata: vec![]
                },
                now
            )
            .is_some());
        caches.worktree_insert(
            PathBuf::from("wt-new"),
            WorktreeFingerprint {
                head: fp,
                metadata: vec![],
            },
            vec![],
            now,
        );
        assert!(!caches.worktrees.contains_key(&PathBuf::from("wt-1")));
        assert_eq!(caches.worktree_evictions, 1);
        assert!(caches
            .worktree_lookup(
                &first,
                &WorktreeFingerprint {
                    head: fp,
                    metadata: vec![]
                },
                now + WORKTREE_CACHE_TTL,
            )
            .is_none());
    }

    #[test]
    #[allow(clippy::panic)]
    fn poisoned_git_cache_mutex_is_recovered() {
        let lock = Mutex::new(GitReadCaches::default());
        let poisoned = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                let _guard = lock.lock().expect("unpoisoned test mutex");
                std::panic::panic_any("poison test mutex");
            });
            handle.join()
        });
        assert!(poisoned.is_err());
        assert!(lock_git_read_caches(&lock).roots.is_empty());
    }

    fn raw_git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(dir)
            .stdin(Stdio::null())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "")
            .arg("-c")
            .arg("credential.helper=")
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    fn init_repo() -> tempfile::TempDir {
        let repo = tempfile::tempdir().expect("temporary repository");
        raw_git(repo.path(), &["init", "-b", "main"]);
        raw_git(repo.path(), &["config", "user.name", "Git Core Test"]);
        raw_git(
            repo.path(),
            &["config", "user.email", "git-core@example.local"],
        );
        std::fs::write(repo.path().join("README.md"), "initial\n").expect("write initial file");
        raw_git(repo.path(), &["add", "README.md"]);
        raw_git(repo.path(), &["commit", "-m", "initial"]);
        repo
    }

    #[test]
    fn workspace_subdirectory_is_rejected() {
        let repo = init_repo();
        let subdir = repo.path().join("nested");
        std::fs::create_dir(&subdir).expect("create repository subdirectory");

        let error =
            git_status(&subdir).expect_err("repository subdirectory must not be a workspace");
        assert_eq!(error.code, ErrorCode::PathEscape);
    }

    #[test]
    fn integrate_same_head_is_an_explicit_noop() {
        let repo = init_repo();
        git_harness_create_worktree(repo.path(), "wt-noop", Some("peer/noop"), None)
            .expect("create same-head worktree");

        let result = git_harness_review_or_integrate(
            repo.path(),
            "integrate",
            "wt-noop",
            Some("peer/noop"),
            None,
        )
        .expect("same-head integration should be a no-op");

        assert!(!result.can_integrate);
        assert!(!result.integrated);
        assert!(result.message.contains("No integration performed"));
    }

    #[test]
    fn ancestor_worktree_is_not_reported_as_integrated() {
        let repo = init_repo();
        git_harness_create_worktree(repo.path(), "wt-ancestor", Some("peer/ancestor"), None)
            .expect("create ancestor worktree");
        std::fs::write(repo.path().join("destination.txt"), "destination\n")
            .expect("write destination commit");
        raw_git(repo.path(), &["add", "destination.txt"]);
        raw_git(repo.path(), &["commit", "-m", "advance destination"]);
        let destination_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);

        let result = git_harness_review_or_integrate(
            repo.path(),
            "integrate",
            "wt-ancestor",
            Some("peer/ancestor"),
            None,
        )
        .expect("ancestor integration should be a no-op");

        assert!(!result.diff.is_empty());
        assert!(!result.can_integrate);
        assert!(!result.integrated);
        assert_eq!(
            raw_git(repo.path(), &["rev-parse", "HEAD"]),
            destination_head
        );
    }

    #[test]
    fn harness_does_not_hide_unrelated_files_beside_worktree() {
        let repo = init_repo();
        let worktree =
            git_harness_create_worktree(repo.path(), "harness/wt", Some("peer/dirty-check"), None)
                .expect("create nested worktree");
        let worktree_path = PathBuf::from(&worktree.abs_path);
        std::fs::write(worktree_path.join("feature.txt"), "feature\n").expect("write feature");
        raw_git(&worktree_path, &["add", "feature.txt"]);
        raw_git(&worktree_path, &["commit", "-m", "feature"]);
        std::fs::write(repo.path().join("harness/unrelated.txt"), "unrelated\n")
            .expect("write unrelated destination file");

        let review = git_harness_review_or_integrate(
            repo.path(),
            "review",
            "harness/wt",
            Some("peer/dirty-check"),
            None,
        )
        .expect("review worktree");

        assert!(!review.can_integrate);
        assert!(review.summary.contains("destination workspace"));

        let destination_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);
        let integrate = git_harness_review_or_integrate(
            repo.path(),
            "integrate",
            "harness/wt",
            Some("peer/dirty-check"),
            None,
        )
        .expect("dirty integration should be a no-op");
        assert!(!integrate.integrated);
        assert!(integrate.message.contains("No integration performed"));
        assert_eq!(
            raw_git(repo.path(), &["rev-parse", "HEAD"]),
            destination_head
        );
    }

    #[test]
    fn output_cap_preserves_truncation_metadata_and_fails_closed() {
        let read = read_git_stream(&b"abcdef"[..], 4).expect("read capped stream");
        assert_eq!(read.bytes, b"abcd");
        assert_eq!(read.total_bytes, 6);
        assert!(read.truncated);

        let repo = init_repo();
        let error = run_git_bounded(
            repo.path(),
            &["rev-parse", "HEAD"],
            GIT_COMMAND_TIMEOUT,
            4,
            1024,
            &[],
        )
        .expect_err("oversized stdout must terminate git");
        assert!(error.to_string().contains("truncated=true"));
        assert!(error.to_string().contains("process killed"));
    }

    #[test]
    fn noncurrent_target_uses_its_upstream_merge_base() {
        let repo = init_repo();
        let base = raw_git(repo.path(), &["rev-parse", "HEAD"]);
        raw_git(repo.path(), &["branch", "release"]);
        std::fs::write(repo.path().join("main.txt"), "main\n").expect("write main change");
        raw_git(repo.path(), &["add", "main.txt"]);
        raw_git(repo.path(), &["commit", "-m", "main change"]);
        raw_git(repo.path(), &["switch", "release"]);
        std::fs::write(repo.path().join("release.txt"), "release\n").expect("write release change");
        raw_git(repo.path(), &["add", "release.txt"]);
        raw_git(repo.path(), &["commit", "-m", "release change"]);
        let release = raw_git(repo.path(), &["rev-parse", "HEAD"]);
        raw_git(
            repo.path(),
            &["branch", "--set-upstream-to=main", "release"],
        );
        raw_git(repo.path(), &["switch", "main"]);

        let merge_base = upstream_merge_base(repo.path(), "release", &release)
            .expect("resolve target-specific merge base")
            .expect("common ancestor");
        assert_eq!(merge_base, base);

        raw_git(repo.path(), &["switch", "release"]);
        let current_merge_base = upstream_merge_base(repo.path(), "HEAD", &release)
            .expect("resolve current target merge base")
            .expect("current common ancestor");
        assert_eq!(current_merge_base, base);
    }

    #[test]
    fn malformed_porcelain_status_is_an_error() {
        let error = porcelain_v1_dirty(b"??\0", None)
            .expect_err("malformed status must not be treated as clean");
        assert!(error.to_string().contains("malformed porcelain=v1"));
    }

    #[test]
    fn failed_patch_cleans_temporary_worktree_and_branch() {
        let repo = init_repo();
        let head = raw_git(repo.path(), &["rev-parse", "HEAD"]);
        let patch_dir = tempfile::tempdir().expect("patch directory");
        let patch = patch_dir.path().join("invalid.patch");
        std::fs::write(&patch, "not a git patch\n").expect("write invalid patch");

        let outcome = apply_in_temp_worktree(
            repo.path(),
            "peerpact/test-cleanup",
            Some(&head),
            &head,
            &patch,
        )
        .expect("patch conflict should be reported");
        assert!(!outcome.applied);
        assert!(
            !run_git(
                repo.path(),
                &[
                    "show-ref",
                    "--verify",
                    "--quiet",
                    "refs/heads/peerpact/test-cleanup",
                ],
            )
            .expect("probe temporary branch")
            .status_ok
        );
        let worktrees = git_harness_list_worktrees(repo.path()).expect("list remaining worktrees");
        assert_eq!(worktrees.len(), 1);
        assert_eq!(worktrees[0].path, ".");
    }
}
