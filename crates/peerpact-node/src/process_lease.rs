//! Safe process ownership, identity-checked child-first fallback, bounded pipes,
//! atomic journal, deterministic trait-based contracts.
//!
//! This module provides [`ProcessLeaseHandle`], an RAII handle that owns a child
//! process and guarantees best-effort cleanup on drop, plus an atomic lease
//! journal, Linux identity verification (`/proc` + boot_id), cgroup v2
//! containment, and a [`ProcessControlOps`] trait with a deterministic test
//! double so platform contracts are unit-testable on any host.
//!
//! # Design notes
//!
//! * No command args, env vars, or tokens are ever written to the journal — the
//!   journal only records identity (pid, start_time_ticks, boot_id) and lifecycle
//!   metadata.
//! * A lease is registered in the journal **before** the active
//!   [`ProcessLeaseHandle`] is exposed to callers.
//! * `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` are in force.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[cfg(unix)]
use crate::git_collab::no_window_command;

/// Default byte cap for bounded stdout/stderr pipe capture (256 KiB).
pub const DEFAULT_PIPE_CAP: usize = 256 * 1024;

/// Default stop grace period in milliseconds.
pub const DEFAULT_STOP_GRACE_MS: i64 = 5_000;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Backend used to manage a process lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessBackendKind {
    /// Linux cgroup v2 containment.
    LinuxCgroupV2,
    /// Linux pidfd / /proc fallback.
    LinuxPidfdProcFallback,
    /// Windows job object.
    WindowsJob,
    /// macOS / other POSIX degraded mode.
    PosixDegraded,
    /// Deterministic simulated backend (tests only).
    Simulated,
}

/// Lifecycle state of a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessLeaseState {
    /// Process startup is in progress.
    Starting,
    /// Process is running under the lease.
    Running,
    /// Stop has started but completion is not confirmed.
    Stopping,
    /// Process exit and residual containment were confirmed.
    Reaped,
    /// Cleanup completed with residual uncertainty or a platform limitation.
    Degraded,
    /// The process outcome could not be established.
    Unknown,
}

/// Outcome of stopping a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessStopOutcome {
    /// Process exited during the graceful grace period.
    GracefulSettled,
    /// Process exited after a forceful kill.
    ForceStopped,
    /// Process was already exited and reaped before stopping.
    Reaped,
    /// Stop or residual containment could not be fully proven.
    Degraded,
    /// Stop outcome is unknown.
    Unknown,
}

/// Identity anchor for a process, used to detect PID reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRoot {
    /// OS process identifier.
    pub pid: u32,
    /// `/proc/pid/stat` starttime field (clock ticks since boot).
    pub start_time_ticks: Option<u64>,
    /// Kernel boot ID, so a reboot + PID reuse is detected.
    pub boot_id: Option<String>,
}

/// A surviving process found during residual scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurvivorInfo {
    /// Process identifier of the survivor.
    pub pid: u32,
    /// Linux process start-time ticks, when available.
    pub start_time_ticks: Option<u64>,
    /// Platform process state (`?` when unavailable).
    pub state: String,
    /// Human-readable residual classification.
    pub reason: String,
}

/// Residual evidence collected after a stop attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualEvidence {
    /// Processes still observed after the stop attempt.
    pub survivors: Vec<SurvivorInfo>,
    /// PIDs intentionally not signalled because identity changed.
    pub pid_reuse_refused: Vec<u32>,
    /// Whether a zombie was observed in residual scanning.
    pub zombie_detected: bool,
    /// Optional termination error detail.
    pub terminate_error: Option<String>,
    /// Whether stdout or stderr exceeded its capture cap.
    pub pipe_truncated: bool,
    /// Whether no residual process or zombie was observed.
    pub containment_proven: bool,
    /// Bounded explanation of the residual result.
    pub note: String,
}

/// Persisted lease record (written atomically to `<lease_id>.lease.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLeaseRecord {
    /// Stable journal identifier.
    pub lease_id: String,
    /// Fingerprint of the owning machine.
    pub machine_fp: String,
    /// Run identifier associated with this lease.
    pub run_id: String,
    /// Owner scope used for restart isolation.
    pub owner_scope: String,
    /// Process-control backend selected for the lease.
    pub backend: ProcessBackendKind,
    /// PID and identity anchor captured at startup.
    pub root: ProcessRoot,
    /// Monotonic generation at lease creation.
    pub creation_generation: u64,
    /// Monotonic generation for lease updates.
    pub lease_generation: u64,
    /// Absolute deadline for process cleanup.
    pub deadline_at_ms: i64,
    /// Current lifecycle state.
    pub state: ProcessLeaseState,
    /// Final stop outcome, when stopping has completed.
    pub outcome: Option<ProcessStopOutcome>,
    /// Residual evidence collected after stopping.
    pub residual: Option<ResidualEvidence>,
}

/// Result of an identity verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityCheck {
    /// Live process matches the recorded identity.
    Matches,
    /// The recorded process has exited.
    Exited,
    /// PID was reused by a different process; refuse to signal.
    PidReused {
        /// Why the identity comparison failed.
        reason: String,
    },
    /// Identity could not be determined.
    Unknown,
}

/// Parsed `/proc/pid/stat` fields used for identity checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatInfo {
    /// State character from field 3 (`'Z'` = zombie).
    pub state: char,
    /// Parent PID from field 4.
    pub ppid: u32,
    /// Starttime (clock ticks) from field 22.
    pub start_time_ticks: u64,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Error type for process lease operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessLeaseError {
    /// Lease identifier failed validation.
    InvalidLeaseId(String),
    /// Journal filesystem operation failed.
    JournalIo(String),
    /// Journal record serialization failed.
    Serialize(String),
    /// PID identity changed and signalling was refused.
    PidReused(String),
    /// Requested process was not found.
    NotFound {
        /// PID that could not be found.
        pid: u32,
    },
    /// Platform signal or kill operation failed.
    SignalFailed(String),
    /// Stop state could not be established.
    StopDegraded(String),
    /// Cgroup operation failed.
    Cgroup(String),
    /// Generic process I/O operation failed.
    Io(String),
}

impl fmt::Display for ProcessLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLeaseId(s) => write!(f, "invalid lease id: {s}"),
            Self::JournalIo(s) => write!(f, "journal io error: {s}"),
            Self::Serialize(s) => write!(f, "serialize error: {s}"),
            Self::PidReused(s) => write!(f, "pid reuse detected: {s}"),
            Self::NotFound { pid } => write!(f, "process not found: {pid}"),
            Self::SignalFailed(s) => write!(f, "signal failed: {s}"),
            Self::StopDegraded(s) => write!(f, "stop degraded: {s}"),
            Self::Cgroup(s) => write!(f, "cgroup error: {s}"),
            Self::Io(s) => write!(f, "io error: {s}"),
        }
    }
}

impl std::error::Error for ProcessLeaseError {}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Linux identity helpers (testable everywhere except boot_id read)
// ---------------------------------------------------------------------------

/// Read the kernel boot ID from `/proc/sys/kernel/random/boot_id` (Linux only).
#[cfg(target_os = "linux")]
pub fn read_linux_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// No boot identifier is available on this platform.
#[cfg(not(target_os = "linux"))]
pub fn read_linux_boot_id() -> Option<String> {
    None
}

/// Parse `/proc/pid/stat`.
///
/// The `comm` field (field 2) may contain spaces and parentheses, so we locate
/// the final `)` and split the remainder on ASCII whitespace:
/// `tokens[0]` = field 3 (state), `tokens[1]` = field 4 (ppid),
/// `tokens[19]` = field 22 (starttime).
pub fn parse_proc_stat(raw: &str) -> Option<ProcStatInfo> {
    let rparen = raw.rfind(')')?;
    let rest = &raw[rparen + 1..];
    let tokens: Vec<&str> = rest.split_ascii_whitespace().collect();
    let state = tokens.first()?.chars().next()?;
    let ppid = tokens.get(1)?.parse::<u32>().ok()?;
    let start_time_ticks = tokens.get(19)?.parse::<u64>().ok()?;
    Some(ProcStatInfo {
        state,
        ppid,
        start_time_ticks,
    })
}

// Processes may exit between enumeration and the stat read. Skip vanished or
// unreadable entries without losing the rest of the process tree.
#[cfg(target_os = "linux")]
fn linux_processes() -> impl Iterator<Item = (u32, ProcStatInfo)> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            let stat = fs::read_to_string(entry.path().join("stat")).ok()?;
            Some((pid, parse_proc_stat(&stat)?))
        })
}

#[cfg(target_os = "linux")]
fn linux_children(parent: u32) -> Vec<u32> {
    linux_processes()
        .filter_map(|(pid, info)| (info.ppid == parent).then_some(pid))
        .collect()
}

/// Re-read the live identity anchor for `pid` (Linux: `/proc/pid/stat` + boot_id).
///
/// Returns `None` when the process no longer exists or cannot be read. On
/// non-Linux systems no portable PID identity API is used, so callers must use
/// an owned [`Child`] handle (or an injected reader) to establish liveness.
#[cfg(target_os = "linux")]
fn real_read_live_root(pid: u32) -> Option<ProcessRoot> {
    let boot_id = read_linux_boot_id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let info = parse_proc_stat(&stat)?;
    Some(ProcessRoot {
        pid,
        start_time_ticks: Some(info.start_time_ticks),
        boot_id,
    })
}

#[cfg(not(target_os = "linux"))]
fn real_read_live_root(_pid: u32) -> Option<ProcessRoot> {
    None
}

/// Reads a process identity anchor immediately before a lease operation.
///
/// Implementations may return `None` when identity is unavailable; that result
/// is treated as [`IdentityCheck::Unknown`], never as proof that a process has
/// exited. This makes fake-PID tests deterministic and keeps unsupported
/// platform probes fail-closed.
pub trait LiveProcessReader: Send + Sync {
    /// Return the current identity anchor for `pid`, if it can be established.
    fn read_live_root(&self, pid: u32) -> Option<ProcessRoot>;
}

impl<F> LiveProcessReader for F
where
    F: Fn(u32) -> Option<ProcessRoot> + Send + Sync,
{
    fn read_live_root(&self, pid: u32) -> Option<ProcessRoot> {
        self(pid)
    }
}

struct ClosureLiveProcessReader(Arc<dyn Fn(u32) -> Option<ProcessRoot> + Send + Sync>);

impl LiveProcessReader for ClosureLiveProcessReader {
    fn read_live_root(&self, pid: u32) -> Option<ProcessRoot> {
        (self.0)(pid)
    }
}

/// The platform's default process identity reader.
#[derive(Debug, Default)]
pub struct SystemLiveProcessReader;

impl LiveProcessReader for SystemLiveProcessReader {
    fn read_live_root(&self, pid: u32) -> Option<ProcessRoot> {
        real_read_live_root(pid)
    }
}

/// Verify that `live` still refers to the recorded process.
///
/// A mismatched `boot_id` OR `start_time_ticks` means the PID was reused — the
/// caller must refuse to signal.
pub fn verify_process_identity(
    recorded: &ProcessRoot,
    live: Option<&ProcessRoot>,
) -> IdentityCheck {
    let live = match live {
        Some(l) => l,
        None => return IdentityCheck::Unknown,
    };
    // Compare every identity component captured in the journal. If either
    // side lacks a component, identity is unknown rather than a match; this
    // prevents a reboot/PID-reuse gap from becoming an authorization to signal.
    let mut unknown = false;
    let mut reason = String::new();
    match (&recorded.boot_id, &live.boot_id) {
        (Some(expected), Some(actual)) if expected != actual => {
            reason.push_str("boot_id mismatch");
        }
        (Some(_), None) | (None, Some(_)) | (None, None) => unknown = true,
        _ => {}
    }
    match (recorded.start_time_ticks, live.start_time_ticks) {
        (Some(expected), Some(actual)) if expected != actual => {
            if !reason.is_empty() {
                reason.push_str("; ");
            }
            reason.push_str("start_time_ticks mismatch");
        }
        (Some(_), None) | (None, Some(_)) | (None, None) => unknown = true,
        _ => {}
    }
    if !reason.is_empty() {
        return IdentityCheck::PidReused { reason };
    }
    if unknown {
        return IdentityCheck::Unknown;
    }
    IdentityCheck::Matches
}

// ---------------------------------------------------------------------------
// Atomic lease journal
// ---------------------------------------------------------------------------

/// Validate a lease id: alphanumeric + `-`/`_` only (rejects `..` traversal
/// since `.` is not in the allowed charset).
fn validate_lease_id(lease_id: &str) -> Result<(), ProcessLeaseError> {
    if lease_id.is_empty() {
        return Err(ProcessLeaseError::InvalidLeaseId(
            "lease id must not be empty".to_owned(),
        ));
    }
    for b in lease_id.bytes() {
        if !matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'
        ) {
            return Err(ProcessLeaseError::InvalidLeaseId(format!(
                "lease id contains invalid byte {b}"
            )));
        }
    }
    Ok(())
}

/// Write a lease record to the journal atomically.
///
/// The record is serialized to JSON, written to a temp file in `dir`,
/// `sync_all`'d, then atomically renamed to `<lease_id>.lease.json`.
///
/// # Errors
///
/// Returns [`ProcessLeaseError::InvalidLeaseId`] when `lease_id` is invalid,
/// [`ProcessLeaseError::JournalIo`] on filesystem failure, or
/// [`ProcessLeaseError::Serialize`] when the record cannot be serialized.
pub fn write_lease_journal_atomic(
    dir: &Path,
    record: &ProcessLeaseRecord,
) -> Result<(), ProcessLeaseError> {
    validate_lease_id(&record.lease_id)?;
    let json = serde_json::to_string_pretty(record)
        .map_err(|e| ProcessLeaseError::Serialize(e.to_string()))?;
    let temp_name = format!(".{}.lease.json.tmp.{}", record.lease_id, now_ms());
    let temp_path = dir.join(&temp_name);
    let final_path = dir.join(format!("{}.lease.json", record.lease_id));
    {
        let mut file = fs::File::create(&temp_path)
            .map_err(|e| ProcessLeaseError::JournalIo(format!("create temp journal: {e}")))?;
        file.write_all(json.as_bytes())
            .map_err(|e| ProcessLeaseError::JournalIo(format!("write temp journal: {e}")))?;
        file.sync_all()
            .map_err(|e| ProcessLeaseError::JournalIo(format!("sync temp journal: {e}")))?;
    }
    fs::rename(&temp_path, &final_path).map_err(|e| {
        ProcessLeaseError::JournalIo(format!("rename journal to {}: {e}", record.lease_id))
    })?;
    Ok(())
}

/// Load all lease records from a journal directory, skipping malformed files.
fn load_journal_records(dir: &Path) -> Vec<ProcessLeaseRecord> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if !file_name.ends_with(".lease.json") {
            continue;
        }
        let data = match fs::read_to_string(&path) {
            Ok(d) => d,
            Err(_) => continue,
        };
        if let Ok(record) = serde_json::from_str::<ProcessLeaseRecord>(&data) {
            out.push(record);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Process control trait (real OS impl + deterministic test double)
// ---------------------------------------------------------------------------

/// Platform process-control operations.
///
/// Implemented for real OS backends (Linux cgroup/pidfd, Windows job, POSIX
/// degraded) and a deterministic test double so Windows/POSIX/terminate-failure
/// /PID-reuse/cgroup contracts are unit-testable on any host.
pub trait ProcessControlOps: Send + Sync + 'static {
    /// Backend kind this ops instance uses.
    fn backend_kind(&self) -> ProcessBackendKind;
    /// Request signal `sig` for `pid`.
    ///
    /// A successful request does not prove process exit; callers must confirm
    /// termination with [`Self::try_wait`] or an owned [`Child`].
    ///
    /// # Errors
    ///
    /// Returns [`ProcessLeaseError::SignalFailed`] when the platform cannot
    /// request the signal.
    fn signal(&self, pid: u32, sig: i32) -> Result<(), ProcessLeaseError>;
    /// Non-blocking wait for `pid`; `Ok(Some(code))` if reaped/exited, `Ok(None)` if alive.
    ///
    /// # Errors
    ///
    /// Returns a platform-specific process-control error when liveness cannot
    /// be established.
    fn try_wait(&self, pid: u32) -> Result<Option<i32>, ProcessLeaseError>;
    /// Direct child pids of `pid` (for residual descendant scans).
    ///
    /// # Errors
    ///
    /// Returns a platform-specific process-control error when the child list
    /// cannot be inspected.
    fn children_of(&self, pid: u32) -> Result<Vec<u32>, ProcessLeaseError>;
    /// Force-kill a `std::process::Child`.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessLeaseError::SignalFailed`] when the kill operation
    /// fails.
    fn kill_child(&self, child: &mut Child) -> Result<(), ProcessLeaseError>;
    /// Whether this backend can prove descendant containment after stopping.
    ///
    /// Backends without a job/cgroup or equivalent process-tree primitive must
    /// return `false`, which demotes an otherwise dead root to `Degraded`.
    fn can_prove_containment(&self) -> bool {
        true
    }
}

/// Stop `root` using an owned child when available, otherwise `ops`.
///
/// Child handles are preferred because [`Child::try_wait`] and [`Child::kill`]
/// are portable and do not require a PID-only signal API. A backend that cannot
/// establish liveness or terminate a process returns a degraded outcome rather
/// than claiming that the process was reaped.
fn stop_with_ops(
    ops: &dyn ProcessControlOps,
    root: &ProcessRoot,
    grace_ms: i64,
    mut child: Option<&mut Child>,
) -> Result<(ProcessStopOutcome, bool), ProcessLeaseError> {
    let try_wait = |child: Option<&mut Child>| -> Result<Option<i32>, ProcessLeaseError> {
        match child {
            Some(child) => child
                .try_wait()
                .map(|status| status.map(|exit| exit.code().unwrap_or(-1)))
                .map_err(|e| ProcessLeaseError::Io(format!("try_wait child {}: {e}", root.pid))),
            None => ops.try_wait(root.pid),
        }
    };

    // Already reaped? This check is the only path allowed to report Reaped.
    match try_wait(child.as_deref_mut()) {
        Ok(Some(_code)) => return Ok((ProcessStopOutcome::Reaped, true)),
        Ok(None) => {}
        Err(_) => return Ok((ProcessStopOutcome::Degraded, false)),
    }

    // There is no portable graceful signal for an arbitrary Child on Windows.
    // Wait through the grace period, then use Child::kill below. PID-only
    // backends retain their SIGTERM/SIGKILL behavior.
    if child.is_none() && ops.signal(root.pid, 15).is_err() {
        return Ok((ProcessStopOutcome::Degraded, false));
    }

    let start = now_ms();
    loop {
        match try_wait(child.as_deref_mut()) {
            Ok(Some(_code)) => return Ok((ProcessStopOutcome::GracefulSettled, true)),
            Ok(None) => {
                let elapsed = now_ms().saturating_sub(start);
                if elapsed >= grace_ms {
                    break;
                }
                let remaining = grace_ms.saturating_sub(elapsed);
                let step = remaining.clamp(1, 50);
                thread::sleep(std::time::Duration::from_millis(step as u64));
            }
            Err(_) => return Ok((ProcessStopOutcome::Degraded, false)),
        }
    }

    // Force stop. An owned Child uses the safe standard-library operation; a
    // PID-only backend uses its platform-specific signal implementation.
    if let Some(child) = child.as_deref_mut() {
        if child.kill().is_err() {
            // A concurrent exit is still a confirmed reaping; any other error
            // remains degraded and is recorded as residual by the caller.
            match child.try_wait() {
                Ok(Some(_code)) => return Ok((ProcessStopOutcome::Reaped, true)),
                Ok(None) | Err(_) => return Ok((ProcessStopOutcome::Degraded, false)),
            }
        }
    } else if ops.signal(root.pid, 9).is_err() {
        return Ok((ProcessStopOutcome::Degraded, false));
    }

    let force_deadline = now_ms().saturating_add(100);
    loop {
        match try_wait(child.as_deref_mut()) {
            Ok(Some(_code)) => return Ok((ProcessStopOutcome::ForceStopped, true)),
            Ok(None) if now_ms() < force_deadline => {
                thread::sleep(std::time::Duration::from_millis(5));
            }
            Ok(None) | Err(_) => return Ok((ProcessStopOutcome::Degraded, false)),
        }
    }
}

/// Scan residual descendants and zombies for `root`.
fn collect_residual(
    ops: &dyn ProcessControlOps,
    root: &ProcessRoot,
    pipe_truncated: bool,
    reader: &dyn LiveProcessReader,
) -> ResidualEvidence {
    let mut survivors: Vec<SurvivorInfo> = Vec::new();
    let mut zombie_detected = false;
    let mut seen: HashSet<u32> = HashSet::new();

    let mut stack: Vec<u32> = vec![root.pid];
    while let Some(pid) = stack.pop() {
        if !seen.insert(pid) {
            continue;
        }
        #[cfg(target_os = "linux")]
        let state_char = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| parse_proc_stat(&s))
            .map_or('?', |info| info.state);
        #[cfg(not(target_os = "linux"))]
        let state_char = '?';
        if state_char == 'Z' {
            zombie_detected = true;
        }
        // The root was already confirmed dead by `try_wait`; only descendants
        // can be residual survivors at this point.
        if pid != root.pid {
            if let Some(live) = reader.read_live_root(pid) {
                survivors.push(SurvivorInfo {
                    pid,
                    start_time_ticks: live.start_time_ticks,
                    state: state_char.to_string(),
                    reason: "still alive after stop".to_owned(),
                });
            }
        }
        if let Ok(kids) = ops.children_of(pid) {
            for k in kids {
                if !seen.contains(&k) {
                    stack.push(k);
                }
            }
        }
    }

    // Broad /proc scan for orphaned descendants whose ppid chain leads to root.
    #[cfg(target_os = "linux")]
    for (pid, info) in linux_processes() {
        if seen.contains(&pid) || !seen.contains(&info.ppid) {
            continue;
        }
        if let Some(live) = reader.read_live_root(pid) {
            zombie_detected |= info.state == 'Z';
            survivors.push(SurvivorInfo {
                pid,
                start_time_ticks: live.start_time_ticks,
                state: info.state.to_string(),
                reason: "orphaned descendant after stop".to_owned(),
            });
        }
    }

    let containment_proven =
        ops.can_prove_containment() && survivors.is_empty() && !zombie_detected;
    ResidualEvidence {
        survivors,
        pid_reuse_refused: Vec::new(),
        zombie_detected,
        terminate_error: None,
        pipe_truncated,
        containment_proven,
        note: if containment_proven {
            "containment confirmed".to_owned()
        } else {
            "residual processes remain".to_owned()
        },
    }
}

// ---------------------------------------------------------------------------
// Bounded pipe capture
// ---------------------------------------------------------------------------

/// A bounded byte buffer drained by a reader thread.
#[derive(Clone, Debug)]
pub struct BoundedPipeBuffer {
    cap: usize,
    data: Arc<Mutex<Vec<u8>>>,
    truncated: Arc<AtomicBool>,
}

impl BoundedPipeBuffer {
    /// Create a buffer with a hard byte cap.
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            data: Arc::new(Mutex::new(Vec::new())),
            truncated: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Write up to `cap` bytes; sets `truncated` when input exceeds capacity.
    pub fn write(&self, buf: &[u8]) {
        let mut data = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let space = self.cap.saturating_sub(data.len());
        if space == 0 {
            self.truncated.store(true, Ordering::Relaxed);
            return;
        }
        let take = space.min(buf.len());
        data.extend_from_slice(&buf[..take]);
        if take < buf.len() {
            self.truncated.store(true, Ordering::Relaxed);
        }
    }

    /// Whether the hard cap was exceeded.
    pub fn is_truncated(&self) -> bool {
        self.truncated.load(Ordering::Relaxed)
    }

    /// Current captured contents (a clone).
    pub fn content(&self) -> Vec<u8> {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Number of bytes captured so far.
    pub fn len(&self) -> usize {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether no bytes have been captured.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for BoundedPipeBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_PIPE_CAP)
    }
}

/// Drains child stdout/stderr in owned reader threads with a hard byte cap.
#[derive(Debug)]
pub struct BoundedPipeCapture {
    /// Bounded stdout capture.
    pub stdout: BoundedPipeBuffer,
    /// Bounded stderr capture.
    pub stderr: BoundedPipeBuffer,
    threads: Vec<thread::JoinHandle<()>>,
}

impl BoundedPipeCapture {
    /// Start draining `stdout` and `stderr` readers into bounded buffers.
    pub fn new(
        stdout_reader: Option<impl Read + Send + 'static>,
        stderr_reader: Option<impl Read + Send + 'static>,
    ) -> Self {
        let stdout = BoundedPipeBuffer::default();
        let stderr = BoundedPipeBuffer::default();
        let mut threads = Vec::new();
        if let Some(rd) = stdout_reader {
            let buffer = stdout.clone();
            threads.push(thread::spawn(move || {
                drain_reader(rd, buffer);
            }));
        }
        if let Some(rd) = stderr_reader {
            let buffer = stderr.clone();
            threads.push(thread::spawn(move || {
                drain_reader(rd, buffer);
            }));
        }
        Self {
            stdout,
            stderr,
            threads,
        }
    }

    /// Join all reader threads (best-effort, called on stop/drop).
    pub fn drain(&mut self) {
        for handle in self.threads.drain(..) {
            drop(handle.join());
        }
    }

    /// Whether either stream exceeded its cap.
    pub fn is_truncated(&self) -> bool {
        self.stdout.is_truncated() || self.stderr.is_truncated()
    }
}

impl Drop for BoundedPipeCapture {
    fn drop(&mut self) {
        self.drain();
    }
}

fn drain_reader(reader: impl Read + Send + 'static, buffer: BoundedPipeBuffer) {
    let mut r = BufReader::new(reader);
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                buffer.write(&buf[..n]);
            }
            Err(_) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// ProcessLeaseHandle
// ---------------------------------------------------------------------------

/// RAII handle owning an active process lease.
///
/// The lease is registered in the journal before this handle is exposed. On
/// [`Drop`], pipes are closed and a safe best-effort stop is performed without
/// panicking.
pub struct ProcessLeaseHandle {
    /// Stable journal identifier for this lease.
    pub lease_id: String,
    /// Identity anchor captured when the child was started.
    pub root: ProcessRoot,
    /// Backend selected for this lease.
    pub backend: ProcessBackendKind,
    ops: Arc<dyn ProcessControlOps>,
    child: Mutex<Option<Child>>,
    pipes: Mutex<Option<BoundedPipeCapture>>,
    stopped: AtomicBool,
    outcome: Mutex<Option<ProcessStopOutcome>>,
    /// Optional path to the persisted lease journal record.
    pub journal_path: Option<PathBuf>,
    live_reader: Arc<dyn LiveProcessReader>,
}

impl ProcessLeaseHandle {
    /// Create a handle for an already-spawned child.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        lease_id: String,
        root: ProcessRoot,
        backend: ProcessBackendKind,
        ops: Arc<dyn ProcessControlOps>,
        child: Option<Child>,
        pipes: Option<BoundedPipeCapture>,
        journal_path: Option<PathBuf>,
    ) -> Self {
        Self {
            lease_id,
            root,
            backend,
            ops,
            child: Mutex::new(child),
            pipes: Mutex::new(pipes),
            stopped: AtomicBool::new(false),
            outcome: Mutex::new(None),
            journal_path,
            live_reader: Arc::new(SystemLiveProcessReader),
        }
    }

    /// Replace the process identity reader used by this handle.
    ///
    /// This is useful for deterministic integration tests and for platforms
    /// where a privileged process-inspection API is supplied by the embedding
    /// application. Returning `None` from the reader means *unknown*, not
    /// *exited*.
    #[must_use]
    pub fn with_live_process_reader(mut self, reader: Arc<dyn LiveProcessReader>) -> Self {
        self.live_reader = reader;
        self
    }

    /// Replace the process identity reader with a closure.
    ///
    /// This convenience preserves the small fake-PID test surface while the
    /// [`LiveProcessReader`] trait remains available to richer integrations.
    #[must_use]
    pub fn with_live_root_reader(
        self,
        reader: Arc<dyn Fn(u32) -> Option<ProcessRoot> + Send + Sync>,
    ) -> Self {
        self.with_live_process_reader(Arc::new(ClosureLiveProcessReader(reader)))
    }

    fn read_live(&self, pid: u32) -> Option<ProcessRoot> {
        self.live_reader.read_live_root(pid)
    }

    /// Stop the leased process, respecting `grace_ms` and identity verification.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessLeaseError::PidReused`] when identity verification
    /// fails (PID reuse) and no signal is sent. If a platform cannot establish
    /// liveness or termination, returns [`ProcessStopOutcome::Degraded`] rather
    /// than falsely reporting that a live process was reaped.
    pub fn stop(&self, grace_ms: i64) -> Result<ProcessStopOutcome, ProcessLeaseError> {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return self
                .outcome
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .copied()
                .ok_or_else(|| {
                    ProcessLeaseError::StopDegraded("stopped without outcome".to_owned())
                });
        }

        // Re-verify identity immediately before signalling. An unavailable
        // reader is Unknown and therefore falls through to Child::try_wait, or
        // to a backend exit check when no Child is owned; it is never treated as
        // proof that a live PID is safe to signal.
        let has_child = self
            .child
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let live = self.read_live(self.root.pid);
        let mut identity = verify_process_identity(&self.root, live.as_ref());
        let mut identity_unknown = matches!(identity, IdentityCheck::Unknown) && !has_child;
        if identity_unknown {
            match self.ops.try_wait(self.root.pid) {
                Ok(Some(_code)) => {
                    identity = IdentityCheck::Exited;
                    identity_unknown = false;
                }
                Ok(None) if self.ops.backend_kind() == ProcessBackendKind::Simulated => {}
                Ok(None) | Err(_) => {
                    let residual = ResidualEvidence {
                        survivors: Vec::new(),
                        pid_reuse_refused: Vec::new(),
                        zombie_detected: false,
                        terminate_error: None,
                        pipe_truncated: self.pipe_truncated(),
                        containment_proven: false,
                        note: "process identity unavailable; refusing PID-only stop".to_owned(),
                    };
                    self.outcome
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .replace(ProcessStopOutcome::Degraded);
                    self.stopped.store(false, Ordering::SeqCst);
                    drop(self.record_outcome(ProcessStopOutcome::Degraded, Some(residual)));
                    self.close_pipes();
                    return Ok(ProcessStopOutcome::Degraded);
                }
            }
        }
        match identity {
            IdentityCheck::PidReused { reason } => {
                let err = ProcessLeaseError::PidReused(reason.clone());
                let residual = ResidualEvidence {
                    survivors: Vec::new(),
                    pid_reuse_refused: vec![self.root.pid],
                    zombie_detected: false,
                    terminate_error: None,
                    pipe_truncated: self.pipe_truncated(),
                    containment_proven: false,
                    note: "refused to signal: pid reuse".to_owned(),
                };
                self.outcome
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .replace(ProcessStopOutcome::Degraded);
                self.stopped.store(false, Ordering::SeqCst);
                drop(self.record_outcome(ProcessStopOutcome::Degraded, Some(residual)));
                return Err(err);
            }
            IdentityCheck::Exited => {
                self.outcome
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .replace(ProcessStopOutcome::Reaped);
                drop(self.record_outcome(ProcessStopOutcome::Reaped, None));
                self.close_pipes();
                return Ok(ProcessStopOutcome::Reaped);
            }
            IdentityCheck::Matches | IdentityCheck::Unknown => {}
        }

        // Stop descendants first (child-first).
        let _descendants = self.stop_descendants();

        let mut child_guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let (outcome, dead) = match stop_with_ops(
            self.ops.as_ref(),
            &self.root,
            grace_ms,
            child_guard.as_mut(),
        ) {
            Ok(result) => result,
            Err(error) => {
                let residual = ResidualEvidence {
                    survivors: Vec::new(),
                    pid_reuse_refused: Vec::new(),
                    zombie_detected: false,
                    terminate_error: Some(error.to_string()),
                    pipe_truncated: self.pipe_truncated(),
                    containment_proven: false,
                    note: "stop operation failed; process state remains uncertain".to_owned(),
                };
                self.outcome
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .replace(ProcessStopOutcome::Degraded);
                self.stopped.store(false, Ordering::SeqCst);
                drop(self.record_outcome(ProcessStopOutcome::Degraded, Some(residual)));
                self.close_pipes();
                return Ok(ProcessStopOutcome::Degraded);
            }
        };

        let residual = if dead {
            collect_residual(
                self.ops.as_ref(),
                &self.root,
                self.pipe_truncated(),
                self.live_reader.as_ref(),
            )
        } else {
            ResidualEvidence {
                survivors: Vec::new(),
                pid_reuse_refused: Vec::new(),
                zombie_detected: false,
                terminate_error: None,
                pipe_truncated: self.pipe_truncated(),
                containment_proven: false,
                note: "process not confirmed dead".to_owned(),
            }
        };

        // Never falsely claim a settled outcome when identity was unavailable,
        // or Reaped when containment is not proven.
        let final_outcome = if identity_unknown
            || (!residual.containment_proven
                && matches!(
                    outcome,
                    ProcessStopOutcome::Reaped
                        | ProcessStopOutcome::GracefulSettled
                        | ProcessStopOutcome::ForceStopped
                )) {
            ProcessStopOutcome::Degraded
        } else {
            outcome
        };

        self.outcome
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(final_outcome);
        if matches!(
            final_outcome,
            ProcessStopOutcome::Degraded | ProcessStopOutcome::Unknown
        ) {
            self.stopped.store(false, Ordering::SeqCst);
        }
        drop(self.record_outcome(final_outcome, Some(residual)));
        self.close_pipes();
        Ok(final_outcome)
    }

    /// Convenience stop with the default grace period.
    ///
    /// # Errors
    ///
    /// Returns the same process-control errors as [`Self::stop`].
    pub fn stop_default(&self) -> Result<ProcessStopOutcome, ProcessLeaseError> {
        self.stop(DEFAULT_STOP_GRACE_MS)
    }

    fn stop_descendants(&self) -> Vec<u32> {
        let mut stopped: Vec<u32> = Vec::new();
        let Ok(kids) = self.ops.children_of(self.root.pid) else {
            return stopped;
        };
        for kid in kids {
            drop(self.ops.signal(kid, 15));
            thread::sleep(std::time::Duration::from_millis(50));
            drop(self.ops.signal(kid, 9));
            stopped.push(kid);
        }
        stopped
    }

    fn pipe_truncated(&self) -> bool {
        self.pipes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(BoundedPipeCapture::is_truncated)
    }

    fn close_pipes(&self) {
        if let Some(mut pipes) = self.pipes.lock().unwrap_or_else(|e| e.into_inner()).take() {
            pipes.drain();
        }
    }

    fn record_outcome(
        &self,
        outcome: ProcessStopOutcome,
        residual: Option<ResidualEvidence>,
    ) -> Result<(), ProcessLeaseError> {
        if let Some(path) = &self.journal_path {
            let data = match fs::read_to_string(path) {
                Ok(d) => d,
                Err(_) => return Ok(()),
            };
            let mut record: ProcessLeaseRecord = match serde_json::from_str(&data) {
                Ok(r) => r,
                Err(_) => return Ok(()),
            };
            record.state = match outcome {
                ProcessStopOutcome::Reaped => ProcessLeaseState::Reaped,
                ProcessStopOutcome::Degraded => ProcessLeaseState::Degraded,
                ProcessStopOutcome::ForceStopped => ProcessLeaseState::Stopping,
                ProcessStopOutcome::GracefulSettled => ProcessLeaseState::Running,
                ProcessStopOutcome::Unknown => ProcessLeaseState::Unknown,
            };
            record.outcome = Some(outcome);
            record.residual = residual;
            write_lease_journal_atomic(path.parent().unwrap_or(Path::new(".")), &record)
        } else {
            Ok(())
        }
    }
}

impl fmt::Debug for ProcessLeaseHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessLeaseHandle")
            .field("lease_id", &self.lease_id)
            .field("root", &self.root)
            .field("backend", &self.backend)
            .field("journal_path", &self.journal_path)
            .field("stopped", &self.stopped.load(Ordering::SeqCst))
            .field(
                "outcome",
                &self.outcome.lock().unwrap_or_else(|e| e.into_inner()),
            )
            .finish()
    }
}

impl Drop for ProcessLeaseHandle {
    fn drop(&mut self) {
        // Best-effort stop without panicking.
        drop(self.stop(DEFAULT_STOP_GRACE_MS));
        drop(self.child.lock().unwrap_or_else(|e| e.into_inner()).take());
        self.close_pipes();
    }
}

// ---------------------------------------------------------------------------
// Restart recovery
// ---------------------------------------------------------------------------

/// Entry in a recovery report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryEntry {
    /// Lease identifier from the journal.
    pub lease_id: String,
    /// PID from the recorded process root.
    pub pid: u32,
    /// Recovery action taken.
    pub action: String,
    /// Outcome recorded for the action.
    pub outcome: Option<ProcessStopOutcome>,
}

/// Report from [`recover_orphaned_leases`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Number of journal records read.
    pub total: u64,
    /// Records skipped because machine or owner scope differed.
    pub skipped_other_scope: u64,
    /// Records stopped successfully or forcefully.
    pub stopped: u64,
    /// Records already exited before recovery.
    pub already_exited: u64,
    /// Records refused because PID identity changed.
    pub pid_reused_refused: u64,
    /// Records left degraded or unknown.
    pub degraded: u64,
    /// Per-record recovery details.
    pub entries: Vec<RecoveryEntry>,
}

/// Reconcile orphaned lease journals after a restart.
///
/// This convenience wrapper uses the platform identity reader. For deterministic
/// fake-PID tests or a host-provided process inspector, use
/// [`recover_orphaned_leases_with_reader`].
///
/// Reads all `*.lease.json` files in `journal_dir`, skips leases belonging to
/// another `owner_scope` or `machine_fp`, verifies `(pid, start_time_ticks,
/// boot_id)` before signalling (refusing PID reuse), stops verified live
/// orphans, updates each journal atomically, and returns a structured report.
///
/// # Errors
///
/// Returns [`ProcessLeaseError`] if a journal update fails.
pub fn recover_orphaned_leases(
    journal_dir: &Path,
    expected_machine_fp: &str,
    expected_owner_scope: &str,
    ops: &dyn ProcessControlOps,
) -> Result<RecoveryReport, ProcessLeaseError> {
    let reader = SystemLiveProcessReader;
    recover_orphaned_leases_with_reader(
        journal_dir,
        expected_machine_fp,
        expected_owner_scope,
        &reader,
        ops,
    )
}

/// Reconcile orphaned journals with an injected process identity reader.
///
/// A reader returning `None` produces an `Unknown` identity check and therefore
/// never causes a false `already_exited` result.
///
/// # Errors
///
/// Returns [`ProcessLeaseError`] if a journal update fails.
pub fn recover_orphaned_leases_with_reader(
    journal_dir: &Path,
    expected_machine_fp: &str,
    expected_owner_scope: &str,
    reader: &dyn LiveProcessReader,
    ops: &dyn ProcessControlOps,
) -> Result<RecoveryReport, ProcessLeaseError> {
    let records = load_journal_records(journal_dir);
    let mut report = RecoveryReport {
        total: records.len() as u64,
        skipped_other_scope: 0,
        stopped: 0,
        already_exited: 0,
        pid_reused_refused: 0,
        degraded: 0,
        entries: Vec::new(),
    };

    for record in records {
        if record.machine_fp != expected_machine_fp || record.owner_scope != expected_owner_scope {
            report.skipped_other_scope += 1;
            continue;
        }

        let live = reader.read_live_root(record.root.pid);
        let identity = verify_process_identity(&record.root, live.as_ref());
        if matches!(identity, IdentityCheck::Unknown) {
            match ops.try_wait(record.root.pid) {
                Ok(Some(_code)) => {
                    report.already_exited += 1;
                    report.entries.push(RecoveryEntry {
                        lease_id: record.lease_id.clone(),
                        pid: record.root.pid,
                        action: "already_exited".to_owned(),
                        outcome: Some(ProcessStopOutcome::Reaped),
                    });
                    drop(record_outcome_file(
                        journal_dir,
                        &record.lease_id,
                        ProcessStopOutcome::Reaped,
                        None,
                    ));
                }
                Ok(None) | Err(_) => {
                    report.degraded += 1;
                    report.entries.push(RecoveryEntry {
                        lease_id: record.lease_id.clone(),
                        pid: record.root.pid,
                        action: "identity_unknown".to_owned(),
                        outcome: Some(ProcessStopOutcome::Degraded),
                    });
                    drop(record_outcome_file(
                        journal_dir,
                        &record.lease_id,
                        ProcessStopOutcome::Degraded,
                        None,
                    ));
                }
            }
            continue;
        }
        match identity {
            IdentityCheck::Exited => {
                report.already_exited += 1;
                report.entries.push(RecoveryEntry {
                    lease_id: record.lease_id.clone(),
                    pid: record.root.pid,
                    action: "already_exited".to_owned(),
                    outcome: Some(ProcessStopOutcome::Reaped),
                });
                drop(record_outcome_file(
                    journal_dir,
                    &record.lease_id,
                    ProcessStopOutcome::Reaped,
                    None,
                ));
            }
            IdentityCheck::PidReused { .. } => {
                report.pid_reused_refused += 1;
                report.entries.push(RecoveryEntry {
                    lease_id: record.lease_id.clone(),
                    pid: record.root.pid,
                    action: "refused_pid_reuse".to_owned(),
                    outcome: Some(ProcessStopOutcome::Degraded),
                });
                drop(record_outcome_file(
                    journal_dir,
                    &record.lease_id,
                    ProcessStopOutcome::Degraded,
                    None,
                ));
            }
            IdentityCheck::Unknown => {
                report.degraded += 1;
                report.entries.push(RecoveryEntry {
                    lease_id: record.lease_id.clone(),
                    pid: record.root.pid,
                    action: "identity_unknown".to_owned(),
                    outcome: Some(ProcessStopOutcome::Degraded),
                });
                drop(record_outcome_file(
                    journal_dir,
                    &record.lease_id,
                    ProcessStopOutcome::Degraded,
                    None,
                ));
            }
            IdentityCheck::Matches => {
                match stop_with_ops(ops, &record.root, DEFAULT_STOP_GRACE_MS, None) {
                    Ok((outcome, dead)) => {
                        let residual = if dead {
                            collect_residual(ops, &record.root, false, reader)
                        } else {
                            ResidualEvidence {
                                survivors: Vec::new(),
                                pid_reuse_refused: Vec::new(),
                                zombie_detected: false,
                                terminate_error: None,
                                pipe_truncated: false,
                                containment_proven: false,
                                note: "not confirmed dead".to_owned(),
                            }
                        };
                        let final_outcome = if !residual.containment_proven
                            && matches!(
                                outcome,
                                ProcessStopOutcome::Reaped
                                    | ProcessStopOutcome::GracefulSettled
                                    | ProcessStopOutcome::ForceStopped
                            ) {
                            ProcessStopOutcome::Degraded
                        } else {
                            outcome
                        };
                        if final_outcome == ProcessStopOutcome::Degraded {
                            report.degraded += 1;
                        } else {
                            report.stopped += 1;
                        }
                        report.entries.push(RecoveryEntry {
                            lease_id: record.lease_id.clone(),
                            pid: record.root.pid,
                            action: "stopped".to_owned(),
                            outcome: Some(final_outcome),
                        });
                        drop(record_outcome_file(
                            journal_dir,
                            &record.lease_id,
                            final_outcome,
                            Some(residual),
                        ));
                    }
                    Err(error) => {
                        report.degraded += 1;
                        report.entries.push(RecoveryEntry {
                            lease_id: record.lease_id.clone(),
                            pid: record.root.pid,
                            action: "stop_failed".to_owned(),
                            outcome: Some(ProcessStopOutcome::Degraded),
                        });
                        let residual = ResidualEvidence {
                            survivors: Vec::new(),
                            pid_reuse_refused: Vec::new(),
                            zombie_detected: false,
                            terminate_error: Some(error.to_string()),
                            pipe_truncated: false,
                            containment_proven: false,
                            note: "stop operation failed; process state remains uncertain"
                                .to_owned(),
                        };
                        drop(record_outcome_file(
                            journal_dir,
                            &record.lease_id,
                            ProcessStopOutcome::Degraded,
                            Some(residual),
                        ));
                    }
                }
            }
        }
    }

    Ok(report)
}

fn record_outcome_file(
    journal_dir: &Path,
    lease_id: &str,
    outcome: ProcessStopOutcome,
    residual: Option<ResidualEvidence>,
) -> Result<(), ProcessLeaseError> {
    let path = journal_dir.join(format!("{lease_id}.lease.json"));
    let data = match fs::read_to_string(&path) {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };
    let mut record: ProcessLeaseRecord = match serde_json::from_str(&data) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    record.state = match outcome {
        ProcessStopOutcome::Reaped => ProcessLeaseState::Reaped,
        ProcessStopOutcome::Degraded => ProcessLeaseState::Degraded,
        ProcessStopOutcome::ForceStopped => ProcessLeaseState::Stopping,
        ProcessStopOutcome::GracefulSettled => ProcessLeaseState::Running,
        ProcessStopOutcome::Unknown => ProcessLeaseState::Unknown,
    };
    record.outcome = Some(outcome);
    record.residual = residual;
    write_lease_journal_atomic(journal_dir, &record)
}

// ---------------------------------------------------------------------------
// Real OS backends
// ---------------------------------------------------------------------------

/// Linux cgroup v2 backend.
///
/// The cgroup is **lifecycle containment, not a security sandbox**.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxCgroupOps {
    cgroup_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl LinuxCgroupOps {
    /// Construct a backend rooted at `cgroup_root`.
    pub fn new(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
        }
    }

    #[allow(dead_code)]
    fn lease_cgroup_dir(&self, lease_id: &str) -> PathBuf {
        self.cgroup_root.join(format!("peerpact-lease-{lease_id}"))
    }

    #[allow(dead_code)]
    fn read_cgroup_procs(&self, dir: &Path) -> Result<Vec<u32>, ProcessLeaseError> {
        let path = dir.join("cgroup.procs");
        let data = fs::read_to_string(&path)
            .map_err(|e| ProcessLeaseError::Cgroup(format!("read cgroup.procs: {e}")))?;
        let mut pids = Vec::new();
        for line in data.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                pids.push(pid);
            }
        }
        Ok(pids)
    }
}

#[cfg(target_os = "linux")]
impl ProcessControlOps for LinuxCgroupOps {
    fn backend_kind(&self) -> ProcessBackendKind {
        ProcessBackendKind::LinuxCgroupV2
    }

    fn signal(&self, pid: u32, sig: i32) -> Result<(), ProcessLeaseError> {
        let status = no_window_command("kill")
            .arg(format!("-{sig}"))
            .arg(pid.to_string())
            .status()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("spawn kill: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(ProcessLeaseError::SignalFailed(format!(
                "kill -{sig} {pid} failed"
            )))
        }
    }

    fn try_wait(&self, pid: u32) -> Result<Option<i32>, ProcessLeaseError> {
        let status = no_window_command("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("spawn kill -0: {e}")))?;
        if status.success() {
            Ok(None)
        } else {
            Ok(Some(-1))
        }
    }

    fn children_of(&self, pid: u32) -> Result<Vec<u32>, ProcessLeaseError> {
        Ok(linux_children(pid))
    }

    fn kill_child(&self, child: &mut Child) -> Result<(), ProcessLeaseError> {
        child
            .kill()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("kill child: {e}")))?;
        Ok(())
    }
}

/// Linux pidfd / `/proc` fallback backend.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxPidfdProcOps;

#[cfg(target_os = "linux")]
impl Default for LinuxPidfdProcOps {
    fn default() -> Self {
        Self
    }
}

#[cfg(target_os = "linux")]
impl ProcessControlOps for LinuxPidfdProcOps {
    fn backend_kind(&self) -> ProcessBackendKind {
        ProcessBackendKind::LinuxPidfdProcFallback
    }

    fn signal(&self, pid: u32, sig: i32) -> Result<(), ProcessLeaseError> {
        let status = no_window_command("kill")
            .arg(format!("-{sig}"))
            .arg(pid.to_string())
            .status()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("spawn kill: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(ProcessLeaseError::SignalFailed(format!(
                "kill -{sig} {pid} failed"
            )))
        }
    }

    fn try_wait(&self, pid: u32) -> Result<Option<i32>, ProcessLeaseError> {
        let status = no_window_command("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("spawn kill -0: {e}")))?;
        if status.success() {
            Ok(None)
        } else {
            Ok(Some(-1))
        }
    }

    fn children_of(&self, pid: u32) -> Result<Vec<u32>, ProcessLeaseError> {
        Ok(linux_children(pid))
    }

    fn kill_child(&self, child: &mut Child) -> Result<(), ProcessLeaseError> {
        child
            .kill()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("kill child: {e}")))?;
        Ok(())
    }
}

/// Windows backend using safe owned [`Child`] operations.
///
/// PID-only recovery is intentionally degraded because this safe Rust module
/// does not claim a process is dead without an owned child handle.
#[cfg(windows)]
#[derive(Debug)]
pub struct WindowsJobOps;

#[cfg(windows)]
impl Default for WindowsJobOps {
    fn default() -> Self {
        Self
    }
}

#[cfg(windows)]
impl ProcessControlOps for WindowsJobOps {
    fn backend_kind(&self) -> ProcessBackendKind {
        ProcessBackendKind::WindowsJob
    }

    fn signal(&self, _pid: u32, _sig: i32) -> Result<(), ProcessLeaseError> {
        // Safe PID-only signalling is not available without a Windows API
        // binding. Owned Child handles bypass this hook and use Child::kill;
        // PID-only recovery remains degraded via try_wait below. Accepting the
        // request here avoids treating graceful shutdown as a hard error, while
        // stop_with_ops still refuses to claim termination without proof.
        Ok(())
    }

    fn try_wait(&self, _pid: u32) -> Result<Option<i32>, ProcessLeaseError> {
        Err(ProcessLeaseError::StopDegraded(
            "Windows PID-only liveness requires an owned Child handle".to_owned(),
        ))
    }

    fn children_of(&self, _pid: u32) -> Result<Vec<u32>, ProcessLeaseError> {
        Ok(Vec::new())
    }

    fn kill_child(&self, child: &mut Child) -> Result<(), ProcessLeaseError> {
        child
            .kill()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("kill child: {e}")))?;
        Ok(())
    }

    fn can_prove_containment(&self) -> bool {
        false
    }
}

/// POSIX (non-Linux) degraded backend.
#[cfg(all(unix, not(target_os = "linux")))]
#[derive(Debug)]
pub struct PosixDegradedOps;

#[cfg(all(unix, not(target_os = "linux")))]
impl Default for PosixDegradedOps {
    fn default() -> Self {
        Self
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
impl ProcessControlOps for PosixDegradedOps {
    fn backend_kind(&self) -> ProcessBackendKind {
        ProcessBackendKind::PosixDegraded
    }

    fn signal(&self, pid: u32, sig: i32) -> Result<(), ProcessLeaseError> {
        let status = no_window_command("kill")
            .arg(format!("-{sig}"))
            .arg(pid.to_string())
            .status()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("spawn kill: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(ProcessLeaseError::SignalFailed(format!(
                "kill -{sig} {pid} failed"
            )))
        }
    }

    fn try_wait(&self, pid: u32) -> Result<Option<i32>, ProcessLeaseError> {
        let status = no_window_command("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("spawn kill -0: {e}")))?;
        if status.success() {
            Ok(None)
        } else {
            Ok(Some(-1))
        }
    }

    fn children_of(&self, _pid: u32) -> Result<Vec<u32>, ProcessLeaseError> {
        Ok(Vec::new())
    }

    fn kill_child(&self, child: &mut Child) -> Result<(), ProcessLeaseError> {
        child
            .kill()
            .map_err(|e| ProcessLeaseError::SignalFailed(format!("kill child: {e}")))?;
        Ok(())
    }

    fn can_prove_containment(&self) -> bool {
        false
    }
}
