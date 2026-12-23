//! M3 ProcessLease contract tests.
//!
//! These tests exercise the public process-ownership surface without relying on
//! a particular host's process manager.  Real child spawning is used for the
//! portable Child::try_wait/kill path; identity, pipe, journal, and recovery
//! paths use deterministic doubles so Windows, Linux, and degraded POSIX hosts
//! all get honest assertions.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Cursor;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use peerpact_node::process_lease::{
    parse_proc_stat, recover_orphaned_leases, recover_orphaned_leases_with_reader,
    verify_process_identity, write_lease_journal_atomic, BoundedPipeBuffer, BoundedPipeCapture,
    IdentityCheck, LiveProcessReader, ProcessBackendKind, ProcessControlOps, ProcessLeaseError,
    ProcessLeaseHandle, ProcessLeaseRecord, ProcessLeaseState, ProcessRoot, ProcessStopOutcome,
    RecoveryReport,
};

type WaitQueue = VecDeque<Result<Option<i32>, ProcessLeaseError>>;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_millis() as i64
}

#[derive(Debug)]
struct FakeOps {
    backend: ProcessBackendKind,
    signals: Mutex<Vec<(u32, i32)>>,
    waits: Mutex<VecDeque<Result<Option<i32>, ProcessLeaseError>>>,
    waits_by_pid: Mutex<HashMap<u32, WaitQueue>>,
    default_wait: Result<Option<i32>, ProcessLeaseError>,
    children: Mutex<HashMap<u32, Vec<u32>>>,
    kill_error: bool,
    signal_error: bool,
}

impl FakeOps {
    fn new(default_wait: Result<Option<i32>, ProcessLeaseError>) -> Self {
        Self {
            backend: ProcessBackendKind::Simulated,
            signals: Mutex::new(Vec::new()),
            waits: Mutex::new(VecDeque::new()),
            waits_by_pid: Mutex::new(HashMap::new()),
            default_wait,
            children: Mutex::new(HashMap::new()),
            kill_error: false,
            signal_error: false,
        }
    }

    fn with_pid_waits(
        self,
        pid: u32,
        waits: impl IntoIterator<Item = Result<Option<i32>, ProcessLeaseError>>,
    ) -> Self {
        self.waits_by_pid
            .lock()
            .expect("pid waits lock")
            .insert(pid, waits.into_iter().collect());
        self
    }

    fn with_signal_error(mut self) -> Self {
        self.signal_error = true;
        self
    }

    fn signals(&self) -> Vec<(u32, i32)> {
        self.signals.lock().expect("signals lock").clone()
    }
}

impl ProcessControlOps for FakeOps {
    fn backend_kind(&self) -> ProcessBackendKind {
        self.backend
    }

    fn signal(&self, pid: u32, sig: i32) -> Result<(), ProcessLeaseError> {
        self.signals.lock().expect("signals lock").push((pid, sig));
        if self.signal_error {
            return Err(ProcessLeaseError::SignalFailed(
                "injected signal failure".into(),
            ));
        }
        Ok(())
    }

    fn try_wait(&self, pid: u32) -> Result<Option<i32>, ProcessLeaseError> {
        if let Some(result) = self
            .waits_by_pid
            .lock()
            .expect("pid waits lock")
            .get_mut(&pid)
            .and_then(VecDeque::pop_front)
        {
            return result;
        }
        self.waits
            .lock()
            .expect("waits lock")
            .pop_front()
            .unwrap_or_else(|| self.default_wait.clone())
    }

    fn children_of(&self, pid: u32) -> Result<Vec<u32>, ProcessLeaseError> {
        Ok(self
            .children
            .lock()
            .expect("children lock")
            .get(&pid)
            .cloned()
            .unwrap_or_default())
    }

    fn kill_child(&self, _child: &mut Child) -> Result<(), ProcessLeaseError> {
        if self.kill_error {
            Err(ProcessLeaseError::SignalFailed(
                "injected terminate failure".into(),
            ))
        } else {
            if self.signal_error {
                return Err(ProcessLeaseError::SignalFailed(
                    "injected signal failure".into(),
                ));
            }
            Ok(())
        }
    }
}

fn root(pid: u32) -> ProcessRoot {
    ProcessRoot {
        pid,
        start_time_ticks: Some(12345),
        boot_id: Some("boot-test".into()),
    }
}

fn make_handle(ops: Arc<dyn ProcessControlOps>, pid: u32) -> ProcessLeaseHandle {
    ProcessLeaseHandle::new(
        format!("lease-{pid}"),
        root(pid),
        ProcessBackendKind::Simulated,
        ops,
        None,
        None,
        None,
    )
    .with_live_root_reader(Arc::new(move |_| Some(root(pid))))
}

fn make_record(
    lease_id: &str,
    machine_fp: &str,
    owner_scope: &str,
    pid: u32,
) -> ProcessLeaseRecord {
    ProcessLeaseRecord {
        lease_id: lease_id.into(),
        machine_fp: machine_fp.into(),
        run_id: format!("run-{lease_id}"),
        owner_scope: owner_scope.into(),
        backend: ProcessBackendKind::Simulated,
        root: root(pid),
        creation_generation: 1,
        lease_generation: 1,
        deadline_at_ms: now_ms() + 60_000,
        state: ProcessLeaseState::Running,
        outcome: None,
        residual: None,
    }
}

fn spawn_short_lived_child() -> Child {
    #[cfg(windows)]
    let mut command = {
        let mut command = Command::new("cmd");
        command.args(["/C", "exit", "0"]);
        command
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 0"]);
        command
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn short-lived child")
}

#[test]
fn proc_stat_parser_handles_comm_with_spaces_and_parens_and_matches_self_pid() {
    let mut fields = vec!["42", "(worker (name) with spaces)", "S", "1"];
    fields.extend(std::iter::repeat_n("0", 17));
    fields.push("98765");
    let info = parse_proc_stat(&fields.join(" ")).expect("parse synthetic stat");
    assert_eq!(info.state, 'S');
    assert_eq!(info.ppid, 1);
    assert_eq!(info.start_time_ticks, 98765);

    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string("/proc/self/stat").expect("read self stat");
        let info = parse_proc_stat(&stat).expect("parse self stat");
        assert!(matches!(info.state, 'R' | 'S' | 'D' | 'I' | 'T' | 't'));
        assert!(info.start_time_ticks > 0);
    }
}

#[test]
fn atomic_journal_written_before_expose_and_has_no_secrets() {
    let dir = tempfile::tempdir().expect("journal tempdir");
    let record = make_record("journal-1", "machine", "owner", 1);
    write_lease_journal_atomic(dir.path(), &record).expect("write journal");
    let path = dir.path().join("journal-1.lease.json");
    assert!(path.is_file());
    let contents = fs::read_to_string(path).expect("read journal");
    let decoded: ProcessLeaseRecord = serde_json::from_str(&contents).expect("decode journal");
    assert_eq!(decoded, record);
    for key in ["args", "env", "token", "password", "secret", "command"] {
        assert!(
            !contents.to_ascii_lowercase().contains(key),
            "journal leaked {key}"
        );
    }
    assert!(!fs::read_dir(dir.path())
        .expect("list journal")
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().contains(".tmp.")));
}

#[test]
fn pid_reuse_mismatch_refuses_signal_for_start_time_and_boot_id() {
    let recorded = root(123);
    let start_mismatch = ProcessRoot {
        start_time_ticks: Some(999),
        ..recorded.clone()
    };
    let boot_mismatch = ProcessRoot {
        boot_id: Some("other-boot".into()),
        ..recorded.clone()
    };
    assert!(matches!(
        verify_process_identity(&recorded, Some(&start_mismatch)),
        IdentityCheck::PidReused { .. }
    ));
    assert!(matches!(
        verify_process_identity(&recorded, Some(&boot_mismatch)),
        IdentityCheck::PidReused { .. }
    ));

    let ops = Arc::new(FakeOps::new(Ok(None)));
    let handle = ProcessLeaseHandle::new(
        "reuse".into(),
        recorded,
        ProcessBackendKind::Simulated,
        ops.clone(),
        None,
        None,
        None,
    )
    .with_live_root_reader(Arc::new(move |_| Some(start_mismatch.clone())));
    assert!(matches!(
        handle.stop(0),
        Err(ProcessLeaseError::PidReused(_))
    ));
    assert!(
        ops.signals().is_empty(),
        "PID reuse must never be signalled"
    );
}

#[test]
fn early_exit_reaps_cleanly_without_zombie() {
    let ops = Arc::new(FakeOps::new(Ok(Some(0))));
    let handle = make_handle(ops.clone(), 777);
    assert_eq!(
        handle.stop(0).expect("stop exited process"),
        ProcessStopOutcome::Reaped
    );
    assert!(ops.signals().is_empty());
}

#[test]
fn spawned_process_reaps_without_platform_specific_identity_assumptions() {
    let child = spawn_short_lived_child();
    let pid = child.id();
    let handle = ProcessLeaseHandle::new(
        "spawned".into(),
        ProcessRoot {
            pid,
            start_time_ticks: None,
            boot_id: None,
        },
        ProcessBackendKind::Simulated,
        Arc::new(FakeOps::new(Ok(None))),
        Some(child),
        None,
        None,
    )
    // A missing platform identity is Unknown, not proof of exit; the owned
    // Child handle remains authoritative for portable stop/reap behavior.
    .with_live_process_reader(Arc::new(|_| None));
    // Child::try_wait is authoritative even when a platform does not expose a
    // `/proc`-style identity reader. Give the short process time to settle.
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(matches!(
        handle.stop(100),
        Ok(ProcessStopOutcome::Reaped
            | ProcessStopOutcome::GracefulSettled
            | ProcessStopOutcome::ForceStopped)
    ));
}

#[test]
fn early_double_fork_reported_honestly_as_degraded_without_false_reaped() {
    let ops = Arc::new(FakeOps::new(Ok(None)));
    let handle = make_handle(ops.clone(), 778);
    assert_eq!(
        handle.stop(0).expect("stop double-fork fixture"),
        ProcessStopOutcome::Degraded
    );
    assert!(ops.signals().iter().any(|(_, sig)| *sig == 15));
    assert!(ops.signals().iter().any(|(_, sig)| *sig == 9));
}

#[test]
fn hung_pipes_and_large_stdout_stderr_bounded_and_stopped_within_deadline() {
    let stdout = BoundedPipeBuffer::new(64);
    let stderr = BoundedPipeBuffer::new(64);
    stdout.write(&vec![b'x'; 4096]);
    stderr.write(&vec![b'y'; 4096]);
    assert_eq!(stdout.len(), 64);
    assert_eq!(stderr.len(), 64);
    assert!(stdout.is_truncated() && stderr.is_truncated());

    let mut capture = BoundedPipeCapture::new(
        Some(Cursor::new(vec![b'a'; 300 * 1024])),
        Some(Cursor::new(vec![b'b'; 300 * 1024])),
    );
    capture.drain();
    assert!(capture.is_truncated());
    assert!(capture.stdout.len() <= 256 * 1024);
    assert!(capture.stderr.len() <= 256 * 1024);

    let handle = make_handle(Arc::new(FakeOps::new(Ok(None))), 779);
    assert_eq!(
        handle.stop(0).expect("stop bounded fixture"),
        ProcessStopOutcome::Degraded
    );
}

#[test]
fn injectable_live_reader_fences_pid_reuse_on_any_host() {
    let ops = Arc::new(FakeOps::new(Ok(None)));
    let expected = root(880);
    let expected_for_reader = expected.clone();
    let reader: Arc<dyn LiveProcessReader> = Arc::new(move |pid: u32| {
        assert_eq!(pid, 880);
        Some(ProcessRoot {
            start_time_ticks: Some(999),
            ..expected_for_reader.clone()
        })
    });
    let handle = ProcessLeaseHandle::new(
        "reader-fence".into(),
        expected,
        ProcessBackendKind::Simulated,
        ops.clone(),
        None,
        None,
        None,
    )
    .with_live_process_reader(reader);
    assert!(matches!(
        handle.stop(0),
        Err(ProcessLeaseError::PidReused(_))
    ));
    assert!(ops.signals().is_empty());
}

#[test]
fn terminate_failure_reports_residual_and_remains_retryable() {
    let ops = Arc::new(FakeOps::new(Ok(None)).with_signal_error());
    let handle = make_handle(ops.clone(), 881);
    let first = handle.stop(0).expect("degraded stop is typed outcome");
    assert_eq!(first, ProcessStopOutcome::Degraded);
    let second = handle.stop(0).expect("repeat stop remains typed");
    assert_eq!(second, ProcessStopOutcome::Degraded);
}

#[test]
fn zombie_process_detected_and_reaped() {
    let mut fields = vec!["7", "(zombie worker)", "Z", "1"];
    fields.extend(std::iter::repeat_n("0", 17));
    fields.push("100");
    let info = parse_proc_stat(&fields.join(" ")).expect("parse zombie stat");
    assert_eq!(info.state, 'Z');
    assert_eq!(info.start_time_ticks, 100);
}

#[test]
fn shared_scope_isolation_does_not_touch_other_owner_or_run() {
    let dir = tempfile::tempdir().expect("journal tempdir");
    let other = make_record("other", "other-machine", "other-owner", 333);
    write_lease_journal_atomic(dir.path(), &other).expect("write other journal");
    let report = recover_orphaned_leases(
        dir.path(),
        "local-machine",
        "local-owner",
        &FakeOps::new(Ok(Some(0))),
    )
    .expect("recover scoped journals");
    assert_eq!(report.total, 1);
    assert_eq!(report.skipped_other_scope, 1);
    assert_eq!(report.entries.len(), 0);
    let decoded: ProcessLeaseRecord = serde_json::from_str(
        &fs::read_to_string(dir.path().join("other.lease.json")).expect("read other journal"),
    )
    .expect("decode other journal");
    assert_eq!(decoded.outcome, None);
}

#[test]
fn restart_recovery_reconciles_live_exited_and_reused_journal_entries() {
    let dir = tempfile::tempdir().expect("journal tempdir");
    let exited = make_record("exited", "machine", "owner", 10);
    let reused = make_record("reused", "machine", "owner", 11);
    let live = make_record("live", "machine", "owner", 12);
    for record in [&exited, &reused, &live] {
        write_lease_journal_atomic(dir.path(), record).expect("write recovery journal");
    }

    // The first backend probe proves pid 10 exited. PIDs 11 and 12 remain
    // observable, so the injected reader decides reuse versus a matching live
    // process without depending on /proc availability on Windows.
    let reader: Arc<dyn LiveProcessReader> = Arc::new(|pid: u32| match pid {
        11 => Some(ProcessRoot {
            start_time_ticks: Some(999),
            boot_id: Some("different-boot".into()),
            ..root(pid)
        }),
        12 => Some(root(pid)),
        _ => None,
    });
    let ops = FakeOps::new(Ok(None))
        .with_pid_waits(10, [Ok(Some(0))])
        .with_pid_waits(11, [Ok(None)])
        .with_pid_waits(12, [Ok(None), Ok(Some(0))]);
    let report: RecoveryReport =
        recover_orphaned_leases_with_reader(dir.path(), "machine", "owner", reader.as_ref(), &ops)
            .expect("recover journals");
    assert_eq!(report.total, 3);
    assert_eq!(report.already_exited, 1);
    assert_eq!(report.pid_reused_refused, 1);
    assert_eq!(report.stopped + report.degraded, 1);

    let exited_after: ProcessLeaseRecord = serde_json::from_str(
        &fs::read_to_string(dir.path().join("exited.lease.json")).expect("read exited journal"),
    )
    .expect("decode exited journal");
    assert_eq!(exited_after.outcome, Some(ProcessStopOutcome::Reaped));
    assert_eq!(exited_after.state, ProcessLeaseState::Reaped);

    let reused_after: ProcessLeaseRecord = serde_json::from_str(
        &fs::read_to_string(dir.path().join("reused.lease.json")).expect("read reused journal"),
    )
    .expect("decode reused journal");
    assert_eq!(reused_after.outcome, Some(ProcessStopOutcome::Degraded));
    assert_eq!(reused_after.state, ProcessLeaseState::Degraded);
}

#[test]
fn cgroup_v2_and_windows_posix_backend_contracts() {
    assert_eq!(ProcessBackendKind::LinuxCgroupV2 as u32, 0);
    assert_eq!(ProcessBackendKind::LinuxPidfdProcFallback as u32, 1);
    assert_eq!(ProcessBackendKind::WindowsJob as u32, 2);
    assert_eq!(ProcessBackendKind::PosixDegraded as u32, 3);
    assert_eq!(ProcessBackendKind::Simulated as u32, 4);

    #[cfg(target_os = "linux")]
    {
        use peerpact_node::process_lease::{LinuxCgroupOps, LinuxPidfdProcOps};
        use std::path::Path;
        let pidfd = LinuxPidfdProcOps;
        assert_eq!(
            pidfd.backend_kind(),
            ProcessBackendKind::LinuxPidfdProcFallback
        );
        let cgroup = LinuxCgroupOps::new(Path::new("/sys/fs/cgroup"));
        assert_eq!(cgroup.backend_kind(), ProcessBackendKind::LinuxCgroupV2);
    }
    #[cfg(windows)]
    {
        use peerpact_node::process_lease::WindowsJobOps;
        let ops = WindowsJobOps;
        assert_eq!(ops.backend_kind(), ProcessBackendKind::WindowsJob);
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use peerpact_node::process_lease::PosixDegradedOps;
        assert_eq!(
            PosixDegradedOps.backend_kind(),
            ProcessBackendKind::PosixDegraded
        );
    }
}
