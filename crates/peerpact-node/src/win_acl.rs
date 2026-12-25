//! Windows private-directory and private-file ACL hardening.
//!
//! This module deliberately uses only validated `%SystemRoot%` system tools
//! (`whoami.exe`, `icacls.exe`, `fsutil.exe`, and PowerShell 5.1). It never
//! invokes a shell or searches `PATH`, and its read-only verification entry
//! points never mutate ACLs or create temporary files.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const MAX_OUTPUT: usize = 128 * 1024;
const MAX_DPAPI_HEX: usize = 65_536;
const MAX_DPAPI_STDERR: usize = 8_192;
const MAX_PATH_HEX: usize = 65_536;
const DPAPI_TIMEOUT: Duration = Duration::from_secs(15);
const ACL_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_millis(1_500);
const WORKER_REAP_POLL: Duration = Duration::from_millis(500);
const WORKER_EXIT_WAIT: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_millis(15);
const POST_KILL_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const POST_EXIT_DRAIN_MIN: Duration = Duration::from_millis(250);
const POST_EXIT_DRAIN_MAX: Duration = Duration::from_secs(2);

/// Fixed DPAPI entropy domain dedicated exclusively to hosted renewal state.
///
/// Do NOT reuse this constant or the `dpapi_*_hosted_renewal` helpers for any
/// repair vault, identity key, control token, or other secret domain.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const HOSTED_RENEWAL_DPAPI_ENTROPY: &str = "peerpact-hosted-renewal-v1";

const DPAPI_PROTECT_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$PSModuleAutoLoadingPreference='None';\
[void][System.Reflection.Assembly]::Load('System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a');\
$h=[Console]::In.ReadToEnd().Trim();\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){exit 2};\
$b=[byte[]]::new($h.Length/2);\
for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$e=[System.Text.Encoding]::ASCII.GetBytes('peerpact-hosted-renewal-v1');\
$o=[System.Security.Cryptography.ProtectedData]::Protect($b,$e,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);\
[Console]::Out.Write([BitConverter]::ToString($o).Replace('-','').ToLowerInvariant())";

const DPAPI_UNPROTECT_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$PSModuleAutoLoadingPreference='None';\
[void][System.Reflection.Assembly]::Load('System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a');\
$h=[Console]::In.ReadToEnd().Trim();\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){exit 2};\
$b=[byte[]]::new($h.Length/2);\
for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$e=[System.Text.Encoding]::ASCII.GetBytes('peerpact-hosted-renewal-v1');\
$o=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$e,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);\
[Console]::Out.Write([BitConverter]::ToString($o).Replace('-','').ToLowerInvariant())";

#[cfg(test)]
const ACL_QUERY_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$PSModuleAutoLoadingPreference='None';\
$h=[Console]::In.ReadToEnd().Trim();\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){exit 2};\
$b=[byte[]]::new($h.Length/2);\
for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$p=[System.Text.Encoding]::UTF8.GetString($b);\
if([System.IO.Directory]::Exists($p)){$acl=[System.IO.Directory]::GetAccessControl($p)}elseif([System.IO.File]::Exists($p)){$acl=[System.IO.File]::GetAccessControl($p)}else{exit 4};\
$owner=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;\
$dacl=$acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access);\
[Console]::Out.Write($owner + [char]10 + $dacl)";

#[cfg(test)]
const ACL_HARDEN_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$PSModuleAutoLoadingPreference='None';\
$lines=[Console]::In.ReadToEnd().Trim().Split([char]10);\
if($lines.Length -ne 3){exit 2};\
$h=$lines[0].Trim();$sid=$lines[1].Trim();$kind=$lines[2].Trim();\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){exit 2};\
if($sid -cnotmatch '\\AS-1-[0-9]+-[0-9]+(?:-[0-9]+)+\\z'){exit 2};\
if($kind -cne '0' -and $kind -cne '1'){exit 2};\
$b=[byte[]]::new($h.Length/2);\
for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$p=[System.Text.Encoding]::UTF8.GetString($b);\
if(($kind -eq '1' -and -not [System.IO.Directory]::Exists($p)) -or ($kind -eq '0' -and -not [System.IO.File]::Exists($p))){exit 4};\
if($kind -eq '1'){$cur=[System.IO.Directory]::GetAccessControl($p)}else{$cur=[System.IO.File]::GetAccessControl($p)};\
foreach($r in $cur.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){if(-not $r.IsInherited -and ($r.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or $r.IdentityReference.Value -cne $sid)){exit 3}};\
if($kind -eq '1'){$sec=[System.Security.AccessControl.DirectorySecurity]::new();$inh=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit}else{$sec=[System.Security.AccessControl.FileSecurity]::new();$inh=[System.Security.AccessControl.InheritanceFlags]::None};\
$sec.SetAccessRuleProtection($true,$false);\
$id=[System.Security.Principal.SecurityIdentifier]::new($sid);\
$rule=[System.Security.AccessControl.FileSystemAccessRule]::new($id,[System.Security.AccessControl.FileSystemRights]::FullControl,$inh,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow);\
$sec.AddAccessRule($rule);\
if($kind -eq '1'){[System.IO.Directory]::SetAccessControl($p,$sec)}else{[System.IO.File]::SetAccessControl($p,$sec)}";

const ACL_WORKER_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$PSModuleAutoLoadingPreference='None';\
while(($raw=[Console]::In.ReadLine()) -ne $null){\
$raw=$raw.Trim();if($raw.Length -eq 0){continue};\
$parts=$raw.Split(' ');\
try{\
$op=$parts[0];\
if($op -ceq 'Q' -and $parts.Length -eq 2){\
$h=$parts[1];\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){[Console]::Out.WriteLine('ERR 2');[Console]::Out.Flush();continue};\
$b=[byte[]]::new($h.Length/2);for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$p=[System.Text.Encoding]::UTF8.GetString($b);\
if([System.IO.Directory]::Exists($p)){$acl=[System.IO.Directory]::GetAccessControl($p)}elseif([System.IO.File]::Exists($p)){$acl=[System.IO.File]::GetAccessControl($p)}else{[Console]::Out.WriteLine('ERR 4');[Console]::Out.Flush();continue};\
$o=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;\
$d=$acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access);\
[Console]::Out.WriteLine(('OKQ' + [char]9 + $o + [char]9 + $d));[Console]::Out.Flush()\
}elseif($op -ceq 'A' -and $parts.Length -eq 4){\
$h=$parts[1];$sid=$parts[2];$kind=$parts[3];\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z' -or $sid -cnotmatch '\\AS-1-[0-9]+-[0-9]+(?:-[0-9]+)+\\z' -or ($kind -cne '0' -and $kind -cne '1')){[Console]::Out.WriteLine('ERR 2');[Console]::Out.Flush();continue};\
$b=[byte[]]::new($h.Length/2);for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$p=[System.Text.Encoding]::UTF8.GetString($b);\
if(($kind -eq '1' -and -not [System.IO.Directory]::Exists($p)) -or ($kind -eq '0' -and -not [System.IO.File]::Exists($p))){[Console]::Out.WriteLine('ERR 4');[Console]::Out.Flush();continue};\
if($kind -eq '1'){$cur=[System.IO.Directory]::GetAccessControl($p)}else{$cur=[System.IO.File]::GetAccessControl($p)};\
$ob=$cur.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;\
$db=$cur.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access);\
$ok=$true;\
if($db -cnotmatch '\\AD:(P|AI|AR|PAI|PAR|ARAI|PARAI)?(\\(|\\z)'){$ok=$false};\
if($ok){foreach($r in $cur.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){if(-not $r.IsInherited -and ($r.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or $r.IdentityReference.Value -cne $sid)){$ok=$false;break}}};\
if(-not $ok){[Console]::Out.WriteLine(('SKIP' + [char]9 + $ob + [char]9 + $db));[Console]::Out.Flush();continue};\
if($kind -eq '1'){$sec=[System.Security.AccessControl.DirectorySecurity]::new();$inh=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit}else{$sec=[System.Security.AccessControl.FileSecurity]::new();$inh=[System.Security.AccessControl.InheritanceFlags]::None};\
$sec.SetAccessRuleProtection($true,$false);\
$id=[System.Security.Principal.SecurityIdentifier]::new($sid);\
$rule=[System.Security.AccessControl.FileSystemAccessRule]::new($id,[System.Security.AccessControl.FileSystemRights]::FullControl,$inh,[System.Security.AccessControl.PropagationFlags]::None,[System.Security.AccessControl.AccessControlType]::Allow);\
$sec.AddAccessRule($rule);\
if($kind -eq '1'){[System.IO.Directory]::SetAccessControl($p,$sec);$aft=[System.IO.Directory]::GetAccessControl($p)}else{[System.IO.File]::SetAccessControl($p,$sec);$aft=[System.IO.File]::GetAccessControl($p)};\
$oa=$aft.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;\
$da=$aft.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access);\
[Console]::Out.WriteLine(('APPLY' + [char]9 + $ob + [char]9 + $db + [char]9 + $oa + [char]9 + $da));[Console]::Out.Flush()\
}else{[Console]::Out.WriteLine('ERR 2');[Console]::Out.Flush()}\
}catch{[Console]::Out.WriteLine('ERR 1');[Console]::Out.Flush()}\
}";

struct PsWorker {
    child: Child,
    stdin: ChildStdin,
    stdout_rx: mpsc::Receiver<io::Result<String>>,
    last_used: Instant,
}

#[derive(Default)]
struct PsWorkerSlot {
    worker: Option<PsWorker>,
    reaper_running: bool,
}

static ACL_WORKER: OnceLock<Arc<Mutex<PsWorkerSlot>>> = OnceLock::new();

static CURRENT_SID: OnceLock<String> = OnceLock::new();

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reject symlinks and NTFS reparse points; returns file metadata when safe.
///
/// # Errors
/// Returns an error if metadata lookup fails or `path` is a symlink or reparse point.
pub fn reject_reparse_point(path: &Path) -> io::Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(invalid("reparse point refused"));
    }
    Ok(metadata)
}

/// Verify that every existing ancestor component (and the target itself, if it
/// exists) is neither a symlink nor an NTFS reparse point.
///
/// # Errors
/// Returns an error if any ancestor is a symlink/reparse point or metadata lookup fails.
pub fn verify_no_reparse_ancestors(path: &Path) -> io::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        if current.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                {
                    return Err(invalid("reparse ancestor refused"));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn validate_system_root_path(root: &Path) -> io::Result<PathBuf> {
    if root.as_os_str().is_empty() {
        return Err(invalid("SystemRoot empty"));
    }
    let raw = root
        .to_str()
        .ok_or_else(|| invalid("SystemRoot is not valid UTF-8"))?;
    let bytes = raw.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Err(invalid(
            "SystemRoot must start with a local disk drive root",
        ));
    }
    if raw[3..]
        .split(['\\', '/'])
        .any(|seg| seg == "." || seg == "..")
    {
        return Err(invalid("SystemRoot must not contain relative segments"));
    }
    let mut components = root.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(invalid("SystemRoot must start with a disk drive prefix"));
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) {
        return Err(invalid("SystemRoot must use a local disk drive prefix"));
    }
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(invalid("SystemRoot must be rooted"));
    }
    let mut normalized = PathBuf::new();
    normalized.push(Component::Prefix(prefix).as_os_str());
    normalized.push(Component::RootDir.as_os_str());
    let mut normal_count = 0usize;
    for component in components {
        match component {
            Component::Normal(part) => {
                normalized.push(part);
                normal_count += 1;
            }
            Component::ParentDir | Component::CurDir => {
                return Err(invalid("SystemRoot must not contain relative segments"));
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(invalid("SystemRoot has invalid path components"));
            }
        }
    }
    if normal_count == 0 {
        return Err(invalid("SystemRoot must not be a bare drive root"));
    }
    verify_no_reparse_ancestors(&normalized)?;
    let metadata = reject_reparse_point(&normalized)?;
    if !metadata.is_dir() {
        return Err(invalid("SystemRoot is not a real directory"));
    }
    Ok(normalized)
}

fn validated_system_root() -> io::Result<PathBuf> {
    let root = std::env::var_os("SystemRoot").ok_or_else(|| invalid("SystemRoot missing"))?;
    if root.is_empty() {
        return Err(invalid("SystemRoot empty"));
    }
    validate_system_root_path(Path::new(&root))
}

fn resolve_system_path(segments: &[&str]) -> io::Result<PathBuf> {
    if segments.is_empty() {
        return Err(invalid("system tool path empty"));
    }
    let mut path = validated_system_root()?;
    let last_idx = segments.len() - 1;
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.contains(['\\', '/']) {
            return Err(invalid("invalid system tool segment"));
        }
        path.push(seg);
        let metadata = reject_reparse_point(&path)?;
        if idx < last_idx {
            if !metadata.is_dir() {
                return Err(invalid("system tool directory is not a real directory"));
            }
        } else if !metadata.is_file() {
            return Err(invalid("system tool is not a regular file"));
        }
    }
    Ok(path)
}

fn system_tool(name: &str) -> io::Result<PathBuf> {
    resolve_system_path(&["System32", name])
}

fn powershell_exe() -> io::Result<PathBuf> {
    resolve_system_path(&["System32", "WindowsPowerShell", "v1.0", "powershell.exe"])
}

fn apply_powershell_env_isolation(cmd: &mut Command) {
    // Set PSModulePath to an explicit empty string (NOT env_remove, which
    // causes Windows PowerShell 5.1 to synthesize default module paths).
    // Empty PSModulePath blocks pwsh 7 / external modules and avoids the ~22s
    // module-analysis scan triggered on stripped environments that omit
    // PSMODULEANALYSISCACHEPATH. Also drop any untrusted caller cache path.
    cmd.env("PSModulePath", "");
    cmd.env_remove("PSMODULEANALYSISCACHEPATH");
}

fn powershell_command() -> io::Result<Command> {
    let ps = powershell_exe()?;
    let modules_dir = ps
        .parent()
        .ok_or_else(|| invalid("powershell.exe has no parent directory"))?
        .join("Modules");
    if !reject_reparse_point(&modules_dir)?.is_dir() {
        return Err(invalid("WindowsPowerShell Modules is not a real directory"));
    }
    let mut cmd = crate::git_collab::no_window_command(ps);
    apply_powershell_env_isolation(&mut cmd);
    Ok(cmd)
}

fn read_bounded_stream<R: Read>(
    mut reader: R,
    limit: usize,
    oversize: &AtomicBool,
    label: &'static str,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if oversize.load(Ordering::Acquire) {
            return Err(invalid("helper output exceeded limit"));
        }
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().checked_add(n).is_none_or(|total| total > limit) {
            oversize.store(true, Ordering::Release);
            drop(reader);
            return Err(invalid(label));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn run_bounded_process(
    mut cmd: Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> io::Result<Vec<u8>> {
    let mut child = cmd
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("helper stdin unavailable"));
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("helper stdout unavailable"));
    };
    let Some(stderr) = child.stderr.take() else {
        drop(stdin);
        drop(stdout);
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("helper stderr unavailable"));
    };

    let oversize = Arc::new(AtomicBool::new(false));
    let (write_tx, write_rx) = mpsc::channel();
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();

    let stdin_owned = stdin_bytes.map(<[u8]>::to_vec);
    thread::spawn(move || {
        let res = match stdin_owned {
            Some(bytes) => stdin.write_all(&bytes),
            None => Ok(()),
        };
        drop(stdin);
        let _sent = write_tx.send(res);
    });

    let stdout_oversize = Arc::clone(&oversize);
    thread::spawn(move || {
        let res = read_bounded_stream(
            stdout,
            max_stdout,
            &stdout_oversize,
            "helper stdout exceeded limit",
        );
        let _sent = stdout_tx.send(res);
    });

    let stderr_oversize = Arc::clone(&oversize);
    thread::spawn(move || {
        let res = read_bounded_stream(
            stderr,
            max_stderr,
            &stderr_oversize,
            "helper stderr exceeded limit",
        );
        let _sent = stderr_tx.send(res);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if oversize.load(Ordering::Acquire) {
            let _killed = child.kill();
            let _waited = child.wait();
            let stdout_res = stdout_rx.recv_timeout(POST_KILL_DRAIN_TIMEOUT);
            let stderr_res = stderr_rx.recv_timeout(POST_KILL_DRAIN_TIMEOUT);
            let _write_res = write_rx.recv_timeout(POST_KILL_DRAIN_TIMEOUT);
            if let Ok(Err(err)) = stdout_res {
                return Err(err);
            }
            if let Ok(Err(err)) = stderr_res {
                return Err(err);
            }
            return Err(invalid("helper output exceeded limit"));
        }
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let _killed = child.kill();
                    let _waited = child.wait();
                    let _stdout_res = stdout_rx.recv_timeout(POST_KILL_DRAIN_TIMEOUT);
                    let _stderr_res = stderr_rx.recv_timeout(POST_KILL_DRAIN_TIMEOUT);
                    let _write_res = write_rx.recv_timeout(POST_KILL_DRAIN_TIMEOUT);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "helper process timed out",
                    ));
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
    };

    let drain_wait = deadline
        .saturating_duration_since(Instant::now())
        .clamp(POST_EXIT_DRAIN_MIN, POST_EXIT_DRAIN_MAX);
    let stdout_res = stdout_rx
        .recv_timeout(drain_wait)
        .map_err(|_| invalid("helper stdout reader timed out"))?;
    let stderr_res = stderr_rx
        .recv_timeout(drain_wait)
        .map_err(|_| invalid("helper stderr reader timed out"))?;
    let write_res = write_rx
        .recv_timeout(drain_wait)
        .map_err(|_| invalid("helper stdin writer timed out"))?;

    let stdout_bytes = stdout_res?;
    let _stderr_bytes = stderr_res?;
    if oversize.load(Ordering::Acquire) {
        return Err(invalid("helper output exceeded limit"));
    }
    if !status.success() {
        return Err(invalid("helper process failed"));
    }
    write_res.map_err(|_| invalid("helper stdin write failed"))?;
    Ok(stdout_bytes)
}

fn run_tool(name: &str, args: &[OsString]) -> io::Result<Vec<u8>> {
    let tool = system_tool(name)?;
    let mut cmd = crate::git_collab::no_window_command(tool);
    cmd.args(args);
    run_bounded_process(cmd, None, ACL_TIMEOUT, MAX_OUTPUT, MAX_OUTPUT)
}

fn parse_csv_fields(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                let _ = chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(current.trim().to_owned());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if quoted {
        return None;
    }
    fields.push(current.trim().to_owned());
    Some(fields)
}

fn valid_sid(sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    parts.len() >= 5
        && parts[0] == "S"
        && parts[1] == "1"
        && parts[2..]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn current_user_sid() -> io::Result<&'static str> {
    if let Some(sid) = CURRENT_SID.get() {
        return Ok(sid.as_str());
    }
    let stdout = run_tool(
        "whoami.exe",
        &[
            OsString::from("/user"),
            OsString::from("/fo"),
            OsString::from("csv"),
            OsString::from("/nh"),
        ],
    )?;
    let text = String::from_utf8(stdout).map_err(|_| invalid("whoami output is not UTF-8"))?;
    let line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| invalid("whoami returned no identity"))?;
    let fields = parse_csv_fields(line).ok_or_else(|| invalid("invalid whoami CSV"))?;
    let sid = fields
        .get(1)
        .ok_or_else(|| invalid("whoami CSV missing SID"))?
        .trim();
    if !valid_sid(sid) {
        return Err(invalid("invalid current user SID"));
    }
    let _first = CURRENT_SID.set(sid.to_owned());
    CURRENT_SID
        .get()
        .map(String::as_str)
        .ok_or_else(|| invalid("current user SID cache unavailable"))
}

fn alias_matches(alias: &str, sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    match alias {
        "SY" => sid == "S-1-5-18",
        "LS" => sid == "S-1-5-19",
        "NS" => sid == "S-1-5-20",
        "LA" | "LG" => {
            parts.len() == 8
                && parts[0] == "S"
                && parts[1] == "1"
                && parts[2] == "5"
                && parts[3] == "21"
                && parts[4..7]
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                && parts[7] == if alias == "LA" { "500" } else { "501" }
        }
        _ => false,
    }
}

fn dacl_allows_harden(dacl_sddl: &str, expected_sid: &str) -> bool {
    if !valid_sid(expected_sid) {
        return false;
    }
    let sddl = dacl_sddl.trim_matches(['\u{feff}', '\0', '\r', '\n', ' ']);
    let Some(rest) = sddl.strip_prefix("D:") else {
        return false;
    };
    let (dacl_flags, aces_rest) = match rest.find('(') {
        Some(open) => (&rest[..open], &rest[open..]),
        None => (rest, ""),
    };
    if !matches!(
        dacl_flags,
        "" | "P" | "AI" | "AR" | "PAI" | "PAR" | "ARAI" | "PARAI"
    ) {
        return false;
    }
    if aces_rest.is_empty() {
        return true;
    }
    let mut cursor = aces_rest;
    while let Some(after_open) = cursor.strip_prefix('(') {
        let Some(end) = after_open.find(')') else {
            return false;
        };
        let ace = &after_open[..end];
        if ace.contains('(') {
            return false;
        }
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() != 6 {
            return false;
        }
        let ace_flags = fields[1];
        let is_inherited = ace_flags.len().is_multiple_of(2)
            && ace_flags
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .any(|c| c == b"ID");
        if !is_inherited
            && (fields[0] != "A"
                || !fields[3].is_empty()
                || !fields[4].is_empty()
                || !(fields[5] == expected_sid || alias_matches(fields[5], expected_sid)))
        {
            return false;
        }
        cursor = &after_open[end + 1..];
    }
    cursor.is_empty()
}

fn verify_sddl_owner_only(sddl: &str, sid: &str, is_dir: bool) -> bool {
    let sddl = sddl.trim_matches(['\u{feff}', '\0', '\r', '\n', ' ']);
    let Some(rest) = sddl.strip_prefix("D:") else {
        return false;
    };
    let Some(open) = rest.find('(') else {
        return false;
    };
    let dacl_flags = &rest[..open];
    if dacl_flags != "PAI" {
        return false;
    }
    let rest = &rest[open..];
    let mut aces = Vec::new();
    let mut cursor = rest;
    while let Some(after_open) = cursor.strip_prefix('(') {
        let Some(end) = after_open.find(')') else {
            return false;
        };
        aces.push(&after_open[..end]);
        cursor = &after_open[end + 1..];
    }
    if !cursor.is_empty() || aces.len() != 1 {
        return false;
    }
    let fields: Vec<&str> = aces[0].split(';').collect();
    if fields.len() != 6 || fields[0] != "A" || !fields[3].is_empty() || !fields[4].is_empty() {
        return false;
    }
    let flags = fields[1];
    let flags_ok = if is_dir {
        flags == "OICI" || flags == "CIOI"
    } else {
        flags.is_empty()
    };
    if !flags_ok {
        return false;
    }
    if fields[2] != "FA" && !fields[2].eq_ignore_ascii_case("0x1f01ff") {
        return false;
    }
    fields[5] == sid || alias_matches(fields[5], sid)
}

/// Verify that the owner SID matches `expected_sid` exactly and that the DACL
/// SDDL grants protected full control exclusively to `expected_sid`.
pub fn verify_owner_and_sddl(
    owner_sid: &str,
    dacl_sddl: &str,
    expected_sid: &str,
    is_dir: bool,
) -> bool {
    valid_sid(expected_sid)
        && valid_sid(owner_sid)
        && owner_sid == expected_sid
        && verify_sddl_owner_only(dacl_sddl, expected_sid, is_dir)
}

/// Verify (read-only) that a regular file has exactly one NTFS hardlink.
///
/// # Errors
/// Returns an error if `path` is not a regular file, is a reparse point, or has multiple hardlinks.
pub fn verify_single_hardlink(path: &Path) -> io::Result<()> {
    let metadata = reject_reparse_point(path)?;
    if !metadata.is_file() {
        return Err(invalid("hardlink check target is not a regular file"));
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let stdout = run_tool(
        "fsutil.exe",
        &[
            OsString::from("hardlink"),
            OsString::from("list"),
            absolute.into_os_string(),
        ],
    )?;
    let text = String::from_utf8(stdout).map_err(|_| invalid("fsutil output is not UTF-8"))?;
    if text.contains('\0') {
        return Err(invalid("fsutil output contained NUL byte"));
    }
    let count = text.lines().filter(|line| !line.trim().is_empty()).count();
    if count != 1 {
        return Err(invalid("private file must have exactly one hardlink"));
    }
    Ok(())
}

fn read_bounded_line<R: Read>(mut reader: R, limit: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() >= limit {
            return Err(invalid("helper stdout line exceeded limit"));
        }
        if byte[0] != b'\r' {
            buf.push(byte[0]);
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| invalid("helper stdout line is not UTF-8"))
}

fn spawn_acl_worker() -> io::Result<PsWorker> {
    let mut cmd = powershell_command()?;
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        ACL_WORKER_SCRIPT,
    ]);
    let mut child = cmd
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(stdin) = child.stdin.take() else {
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("ACL worker stdin unavailable"));
    };
    let Some(mut stdout) = child.stdout.take() else {
        drop(stdin);
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("ACL worker stdout unavailable"));
    };
    let Some(stderr) = child.stderr.take() else {
        drop(stdin);
        drop(stdout);
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("ACL worker stderr unavailable"));
    };

    let (stdout_tx, stdout_rx) = mpsc::sync_channel(1);
    thread::spawn(move || loop {
        match read_bounded_line(&mut stdout, MAX_OUTPUT) {
            Ok(Some(line)) => {
                if stdout_tx.send(Ok(line)).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let _sent = stdout_tx.send(Err(err));
                break;
            }
        }
    });

    let stderr_oversize = Arc::new(AtomicBool::new(false));
    thread::spawn(move || {
        let _ignored = read_bounded_stream(
            stderr,
            MAX_OUTPUT,
            &stderr_oversize,
            "ACL worker stderr exceeded limit",
        );
    });

    Ok(PsWorker {
        child,
        stdin,
        stdout_rx,
        last_used: Instant::now(),
    })
}

fn shutdown_acl_worker(mut worker: PsWorker) {
    drop(worker.stdin);
    let deadline = Instant::now() + WORKER_EXIT_WAIT;
    loop {
        match worker.child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
            _ => break,
        }
    }
    let _killed = worker.child.kill();
    let _waited = worker.child.wait();
}

fn spawn_acl_reaper(slot: Arc<Mutex<PsWorkerSlot>>) {
    thread::spawn(move || loop {
        thread::sleep(WORKER_REAP_POLL);
        let reaped = {
            let Ok(mut guard) = slot.lock() else {
                return;
            };
            match guard.worker.as_ref() {
                Some(worker) if worker.last_used.elapsed() >= WORKER_IDLE_TIMEOUT => {
                    guard.worker.take()
                }
                Some(_) => continue,
                None => {
                    guard.reaper_running = false;
                    return;
                }
            }
        };
        if let Some(worker) = reaped {
            shutdown_acl_worker(worker);
            let Ok(mut guard) = slot.lock() else {
                return;
            };
            if guard.worker.is_none() {
                guard.reaper_running = false;
                return;
            }
        }
    });
}

fn acl_worker_request(req_line: &str) -> io::Result<String> {
    let slot = Arc::clone(ACL_WORKER.get_or_init(|| Arc::new(Mutex::new(PsWorkerSlot::default()))));
    let mut guard = slot
        .lock()
        .map_err(|_| invalid("ACL worker mutex poisoned"))?;

    for attempt in 0..2 {
        let had_worker = guard.worker.is_some();
        if !had_worker {
            guard.worker = Some(spawn_acl_worker()?);
            if !guard.reaper_running {
                guard.reaper_running = true;
                spawn_acl_reaper(Arc::clone(&slot));
            }
        }

        let worker = guard
            .worker
            .as_mut()
            .ok_or_else(|| invalid("ACL worker missing"))?;
        let write_ok = worker
            .stdin
            .write_all(req_line.as_bytes())
            .and_then(|()| worker.stdin.write_all(b"\n"))
            .and_then(|()| worker.stdin.flush());
        if let Err(err) = write_ok {
            if let Some(dead) = guard.worker.take() {
                shutdown_acl_worker(dead);
            }
            if had_worker && attempt == 0 {
                continue;
            }
            return Err(err);
        }

        match worker.stdout_rx.recv_timeout(ACL_TIMEOUT) {
            Ok(Ok(line)) => {
                worker.last_used = Instant::now();
                let trimmed = line
                    .trim_matches(['\u{feff}', '\0', '\r', '\n', ' '])
                    .to_owned();
                if trimmed.starts_with("ERR ") {
                    return Err(invalid("ACL worker operation failed"));
                }
                return Ok(trimmed);
            }
            Ok(Err(err)) => {
                if let Some(dead) = guard.worker.take() {
                    shutdown_acl_worker(dead);
                }
                return Err(err);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(dead) = guard.worker.take() {
                    shutdown_acl_worker(dead);
                }
                if had_worker && attempt == 0 {
                    continue;
                }
                return Err(invalid("ACL worker exited unexpectedly"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(dead) = guard.worker.take() {
                    shutdown_acl_worker(dead);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ACL worker request timed out",
                ));
            }
        }
    }
    Err(invalid("ACL worker retry exhausted"))
}

fn owner_and_dacl_sddl(path: &Path) -> io::Result<(String, String)> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let path_str = absolute
        .to_str()
        .ok_or_else(|| invalid("ACL path is not valid UTF-8"))?;
    let path_hex = hex::encode(path_str.as_bytes());
    if path_hex.is_empty() || path_hex.len() > MAX_PATH_HEX {
        return Err(invalid("ACL path length out of bounds"));
    }
    let req = format!("Q {path_hex}");
    let line = acl_worker_request(&req)?;
    let mut parts = line.split('\t');
    let tag = parts
        .next()
        .ok_or_else(|| invalid("ACL query missing tag"))?
        .trim();
    if tag != "OKQ" {
        return Err(invalid("ACL query returned unexpected tag"));
    }
    let owner = parts
        .next()
        .ok_or_else(|| invalid("ACL query missing owner SID"))?
        .trim();
    let dacl = parts
        .next()
        .ok_or_else(|| invalid("ACL query missing DACL SDDL"))?
        .trim();
    if parts.next().is_some() {
        return Err(invalid("ACL query returned unexpected extra fields"));
    }
    if !valid_sid(owner) {
        return Err(invalid("ACL query returned invalid owner SID"));
    }
    Ok((owner.to_owned(), dacl.to_owned()))
}

fn remediation_error(path: &Path, sid: &str, is_dir: bool, prefix: &str) -> io::Error {
    let perm = if is_dir { "(OI)(CI)F" } else { "F" };
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{prefix} for '{}'; remove non-owner explicit ACEs (e.g. icacls \"{}\" /remove <principal>), restore owner with: icacls \"{}\" /setowner \"*{sid}\", and restrict it with: icacls \"{}\" /inheritance:r /grant:r \"*{sid}:{perm}\"",
            path.display(),
            path.display(),
            path.display(),
            path.display()
        ),
    )
}

fn apply(path: &Path, is_dir: bool) -> io::Result<()> {
    let sid = current_user_sid()?.to_owned();
    verify_no_reparse_ancestors(path)?;
    let metadata = reject_reparse_point(path)?;
    if (is_dir && !metadata.is_dir()) || (!is_dir && !metadata.is_file()) {
        return Err(invalid("private ACL target has wrong type"));
    }
    if !is_dir {
        verify_single_hardlink(path)?;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let path_str = absolute
        .to_str()
        .ok_or_else(|| invalid("ACL path is not valid UTF-8"))?;
    let path_hex = hex::encode(path_str.as_bytes());
    if path_hex.is_empty() || path_hex.len() > MAX_PATH_HEX {
        return Err(invalid("ACL path length out of bounds"));
    }
    let kind = if is_dir { "1" } else { "0" };
    let req = format!("A {path_hex} {sid} {kind}");
    // Inspect and atomically replace the DACL with a protected owner-only DACL
    // BEFORE changing owner: avoids both `icacls /inheritance:r /grant:r`
    // converting inherited non-AI ACEs into explicit ACEs and `icacls /setowner`
    // converting inherited ACEs into explicit ACEs.
    let line = acl_worker_request(&req)?;
    let mut parts = line.split('\t');
    let mode = parts
        .next()
        .ok_or_else(|| invalid("ACL apply missing mode"))?
        .trim();
    let owner_sid = parts
        .next()
        .ok_or_else(|| invalid("ACL apply missing owner SID"))?
        .trim();
    let dacl_sddl = parts
        .next()
        .ok_or_else(|| invalid("ACL apply missing DACL SDDL"))?
        .trim();
    if !valid_sid(owner_sid) {
        return Err(invalid("ACL apply returned invalid owner SID"));
    }
    if mode == "SKIP" {
        if parts.next().is_some() {
            return Err(invalid("ACL apply returned unexpected extra fields"));
        }
        return Err(remediation_error(
            path,
            &sid,
            is_dir,
            "private ACL verification failed",
        ));
    }
    if mode != "APPLY" {
        return Err(invalid("ACL apply returned unexpected mode"));
    }
    let after_owner = parts
        .next()
        .ok_or_else(|| invalid("ACL apply missing post-apply owner SID"))?
        .trim();
    let after_dacl = parts
        .next()
        .ok_or_else(|| invalid("ACL apply missing post-apply DACL SDDL"))?
        .trim();
    if parts.next().is_some() {
        return Err(invalid("ACL apply returned unexpected extra fields"));
    }
    if !valid_sid(after_owner) {
        return Err(invalid("ACL apply returned invalid post-apply owner SID"));
    }
    if !dacl_allows_harden(dacl_sddl, &sid) {
        return Err(remediation_error(
            path,
            &sid,
            is_dir,
            "private ACL verification failed",
        ));
    }
    let (verified_owner, verified_dacl) = if owner_sid != sid {
        let _output = run_tool(
            "icacls.exe",
            &[
                absolute.as_os_str().to_owned(),
                OsString::from("/setowner"),
                OsString::from(format!("*{sid}")),
            ],
        )?;
        owner_and_dacl_sddl(&absolute)?
    } else {
        (after_owner.to_owned(), after_dacl.to_owned())
    };
    if !verify_owner_and_sddl(&verified_owner, &verified_dacl, &sid, is_dir) {
        return Err(remediation_error(
            path,
            &sid,
            is_dir,
            "private ACL verification failed",
        ));
    }
    Ok(())
}

/// Harden a private directory with owner-only ownership, protected inheritance,
/// and owner-only full control.
///
/// # Errors
/// Returns an error if directory creation, reparse checks, or ACL hardening fails.
pub fn harden_private_dir(dir: &Path) -> io::Result<()> {
    verify_no_reparse_ancestors(dir)?;
    fs::create_dir_all(dir)?;
    let metadata = reject_reparse_point(dir)?;
    if !metadata.is_dir() {
        return Err(invalid("private directory is not a directory"));
    }
    apply(dir, true)
}

/// Harden a newly created private regular file with owner-only ownership and
/// protected owner-only ACL.
///
/// # Errors
/// Returns an error if reparse/hardlink checks or ACL hardening fails.
pub fn harden_private_file(path: &Path) -> io::Result<()> {
    apply(path, false)
}

/// Verify (read-only) that `dir` and its existing ancestors are not reparse
/// points and that `dir` already has exact current-user ownership and a
/// protected owner-only ACL. Never mutates ACLs or creates temp files.
///
/// # Errors
/// Returns an error if reparse checks, ACL inspection, or owner-only verification fails.
pub fn verify_private_dir(dir: &Path) -> io::Result<()> {
    verify_no_reparse_ancestors(dir)?;
    let metadata = reject_reparse_point(dir)?;
    if !metadata.is_dir() {
        return Err(invalid("private directory is not a directory"));
    }
    let (owner_sid, dacl_sddl) = owner_and_dacl_sddl(dir)?;
    let sid = current_user_sid()?;
    if !verify_owner_and_sddl(&owner_sid, &dacl_sddl, sid, true) {
        return Err(remediation_error(
            dir,
            sid,
            true,
            "private directory owner or ACL is not owner-only",
        ));
    }
    Ok(())
}

/// Verify (read-only) that `path` and its existing ancestors are not reparse
/// points, that `path` is a regular file with exactly one hardlink, and that it
/// already has exact current-user ownership and a protected owner-only ACL.
/// Never mutates ACLs or creates temp files.
///
/// # Errors
/// Returns an error if reparse/hardlink checks, ACL inspection, or owner-only verification fails.
pub fn verify_private_file(path: &Path) -> io::Result<()> {
    verify_no_reparse_ancestors(path)?;
    let metadata = reject_reparse_point(path)?;
    if !metadata.is_file() {
        return Err(invalid("private file is not a regular file"));
    }
    verify_single_hardlink(path)?;
    let (owner_sid, dacl_sddl) = owner_and_dacl_sddl(path)?;
    let sid = current_user_sid()?;
    if !verify_owner_and_sddl(&owner_sid, &dacl_sddl, sid, false) {
        return Err(remediation_error(
            path,
            sid,
            false,
            "private file owner or ACL is not owner-only",
        ));
    }
    Ok(())
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len().is_multiple_of(2)
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn run_dpapi(script: &'static str, input: &[u8]) -> io::Result<Vec<u8>> {
    if input.is_empty() || input.len().saturating_mul(2) > MAX_DPAPI_HEX {
        return Err(invalid("DPAPI input size out of bounds"));
    }
    let input_hex = hex::encode(input);
    let mut cmd = powershell_command()?;
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let stdout_bytes = run_bounded_process(
        cmd,
        Some(input_hex.as_bytes()),
        DPAPI_TIMEOUT,
        MAX_DPAPI_HEX,
        MAX_DPAPI_STDERR,
    )?;
    let trimmed = stdout_bytes
        .strip_suffix(b"\r\n")
        .or_else(|| stdout_bytes.strip_suffix(b"\n"))
        .unwrap_or(&stdout_bytes);
    if !is_lower_hex(trimmed) {
        return Err(invalid("DPAPI helper returned invalid hex"));
    }
    hex::decode(trimmed).map_err(|_| invalid("DPAPI helper hex decode failed"))
}

/// Protect hosted-renewal state bytes using Windows DPAPI (`CurrentUser` scope)
/// with [`HOSTED_RENEWAL_DPAPI_ENTROPY`] via PowerShell 5.1 stdin/stdout hex.
///
/// Dedicated exclusively to `hosted_renewal`; do NOT reuse for repair vault or
/// any other secret domain.
pub(crate) fn dpapi_protect_hosted_renewal(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    run_dpapi(DPAPI_PROTECT_SCRIPT, plaintext)
}

/// Unprotect hosted-renewal state bytes using Windows DPAPI (`CurrentUser`
/// scope) with [`HOSTED_RENEWAL_DPAPI_ENTROPY`] via PowerShell 5.1
/// stdin/stdout hex.
///
/// Dedicated exclusively to `hosted_renewal`; do NOT reuse for repair vault or
/// any other secret domain.
pub(crate) fn dpapi_unprotect_hosted_renewal(ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    run_dpapi(DPAPI_UNPROTECT_SCRIPT, ciphertext)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]
mod tests {
    use super::*;

    fn icacls_raw(args: &[&std::ffi::OsStr]) -> std::process::ExitStatus {
        let icacls = system_tool("icacls.exe").expect("icacls.exe");
        Command::new(icacls)
            .creation_flags(CREATE_NO_WINDOW)
            .args(args)
            .status()
            .expect("run icacls")
    }

    fn assert_no_acl_temp_files(dir: &Path) {
        for entry in fs::read_dir(dir).expect("read dir") {
            let name = entry.expect("dir entry").file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.starts_with(".peerpact-acl-") && !name.ends_with(".tmp"),
                "unexpected ACL temp file left behind: {name}"
            );
        }
    }

    struct JunctionGuard(PathBuf);
    impl Drop for JunctionGuard {
        fn drop(&mut self) {
            let _removed = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn aliases_are_strict() {
        assert!(alias_matches("SY", "S-1-5-18"));
        assert!(alias_matches("LA", "S-1-5-21-1-2-3-500"));
        assert!(!alias_matches("LA", "S-1-5-21-1-2-3-501"));
        assert!(!alias_matches("WD", "S-1-1-0"));
    }

    #[test]
    fn sddl_requires_exact_protected_owner_ace() {
        let sid = "S-1-5-21-1-2-3-500";
        assert!(verify_sddl_owner_only("D:PAI(A;OICI;FA;;;LA)", sid, true));
        assert!(verify_sddl_owner_only("D:PAI(A;CIOI;FA;;;LA)", sid, true));
        assert!(!verify_sddl_owner_only("D:(A;OICI;FA;;;LA)", sid, true));
        assert!(!verify_sddl_owner_only(
            "D:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;WD)",
            sid,
            true
        ));
        assert!(!verify_sddl_owner_only(
            "D:PAI(A;OICIIO;FA;;;LA)",
            sid,
            true
        ));
        assert!(!verify_sddl_owner_only(
            "D:PAI(A;OICINP;FA;;;LA)",
            sid,
            true
        ));
        assert!(!verify_sddl_owner_only(
            "D:PAI(A;OICIOI;FA;;;LA)",
            sid,
            true
        ));
        assert!(!verify_sddl_owner_only(
            "D:PAI(A;OICIID;FA;;;LA)",
            sid,
            true
        ));
        assert!(!verify_sddl_owner_only("D:PAI(A;OI;FA;;;LA)", sid, false));
        assert!(!verify_sddl_owner_only("D:P(A;ID;FA;;;LA)", sid, true));
        assert!(!verify_sddl_owner_only("D:P(A;;FA;;;LA)", sid, true));
        assert!(verify_owner_and_sddl(sid, "D:PAI(A;;FA;;;LA)", sid, false));
        assert!(!verify_owner_and_sddl(
            "S-1-5-32-544",
            "D:PAI(A;;FA;;;LA)",
            sid,
            false
        ));
    }

    #[test]
    fn dpapi_hosted_renewal_entropy_and_roundtrip() {
        assert!(DPAPI_PROTECT_SCRIPT.contains(HOSTED_RENEWAL_DPAPI_ENTROPY));
        assert!(DPAPI_UNPROTECT_SCRIPT.contains(HOSTED_RENEWAL_DPAPI_ENTROPY));
        assert_ne!(DPAPI_PROTECT_SCRIPT, DPAPI_UNPROTECT_SCRIPT);
        let secret = b"peerpact-dpapi-roundtrip-check";
        let sealed = dpapi_protect_hosted_renewal(secret).expect("dpapi protect");
        assert!(!sealed.windows(secret.len()).any(|w| w == secret));
        let opened = dpapi_unprotect_hosted_renewal(&sealed).expect("dpapi unprotect");
        assert_eq!(opened.as_slice(), secret);
    }

    #[test]
    fn system_root_validation_rejects_unsafe_paths() {
        let valid = validated_system_root().expect("host SystemRoot valid");
        assert!(validate_system_root_path(&valid).is_ok());
        let temp = tempfile::tempdir().expect("temp dir");
        let missing = temp.path().join("does-not-exist");
        let target = temp.path().join("real-target");
        let link = temp.path().join("junction-root");
        fs::create_dir(&target).expect("create target");

        let link_hex = hex::encode(link.to_str().unwrap().as_bytes());
        let target_hex = hex::encode(target.to_str().unwrap().as_bytes());
        let payload = format!("{link_hex}\n{target_hex}");
        let mut mk_cmd = powershell_command().expect("powershell.exe");
        mk_cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference='Stop';\
             $lines=[Console]::In.ReadToEnd().Trim().Split([char]10);\
             $dec={param($h) $b=New-Object byte[] ($h.Length/2); for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)}; [System.Text.Encoding]::UTF8.GetString($b)};\
             New-Item -ItemType Junction -Path (& $dec $lines[0].Trim()) -Target (& $dec $lines[1].Trim()) | Out-Null",
        ]);
        run_bounded_process(
            mk_cmd,
            Some(payload.as_bytes()),
            ACL_TIMEOUT,
            MAX_OUTPUT,
            MAX_OUTPUT,
        )
        .expect("create junction");
        let _guard = JunctionGuard(link.clone());

        for bad in [
            Path::new(""),
            Path::new("Windows"),
            Path::new(r"..\Windows"),
            Path::new(r"C:\"),
            Path::new(r"C:Windows"),
            Path::new(r"C:\Windows\..\Windows"),
            Path::new(r"C:\Windows\."),
            Path::new(r"C:\Windows\.\System32"),
            Path::new(r"\\server\share\Windows"),
            Path::new(r"\\?\C:\Windows"),
            Path::new(r"\\.\C:\Windows"),
            missing.as_path(),
            link.as_path(),
        ] {
            assert!(
                validate_system_root_path(bad).is_err(),
                "expected SystemRoot validation failure for {}",
                bad.display()
            );
        }
    }

    #[test]
    fn run_bounded_process_times_out_and_kills_hanging_child() {
        let mut cmd = powershell_command().expect("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 30",
        ]);
        let start = Instant::now();
        let err = run_bounded_process(cmd, None, Duration::from_millis(400), 4096, 4096)
            .expect_err("hanging child must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "err: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "timeout took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_bounded_process_aborts_oversized_stdout_and_stderr_without_leaking() {
        let mut stdout_cmd = powershell_command().expect("powershell.exe");
        stdout_cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Out.Write(('S' * 4096)); Start-Sleep -Seconds 10",
        ]);
        let start = Instant::now();
        let err = run_bounded_process(stdout_cmd, None, Duration::from_secs(10), 256, 256)
            .expect_err("oversized stdout must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "err: {err}");
        assert!(!err.to_string().contains("SSSS"), "stdout leaked: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "stdout overflow abort took too long: {:?}",
            start.elapsed()
        );

        let mut stderr_cmd = powershell_command().expect("powershell.exe");
        stderr_cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Error.Write(('E' * 4096)); Start-Sleep -Seconds 10",
        ]);
        let start = Instant::now();
        let err = run_bounded_process(stderr_cmd, None, Duration::from_secs(10), 256, 256)
            .expect_err("oversized stderr must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "err: {err}");
        assert!(!err.to_string().contains("EEEE"), "stderr leaked: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "stderr overflow abort took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn harden_private_dir_and_file_are_owner_only() {
        let temp = tempfile::tempdir().expect("temp dir");
        harden_private_dir(temp.path()).expect("harden dir");
        let file = temp.path().join("secret");
        fs::write(&file, b"test").expect("write file");
        harden_private_file(&file).expect("harden file");
        let sid = current_user_sid().expect("current user SID");
        let (dir_owner, dir_sddl) = owner_and_dacl_sddl(temp.path()).expect("read dir ACL");
        assert!(
            verify_owner_and_sddl(&dir_owner, &dir_sddl, sid, true),
            "directory owner={dir_owner} sddl={dir_sddl}"
        );
        let (file_owner, file_sddl) = owner_and_dacl_sddl(&file).expect("read file ACL");
        assert!(
            verify_owner_and_sddl(&file_owner, &file_sddl, sid, false),
            "file owner={file_owner} sddl={file_sddl}"
        );
        let child = temp.path().join("inherited_child");
        fs::write(&child, b"test").expect("write child");
        let (_raw_owner, raw_child_sddl) = owner_and_dacl_sddl(&child).expect("read raw child ACL");
        let raw_child_sddl = raw_child_sddl.trim_matches(['\u{feff}', '\0', '\r', '\n', ' ']);
        let raw_trustee = raw_child_sddl
            .strip_prefix("D:AI(A;ID;FA;;;")
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("raw child must have single inherited owner FA ACE");
        assert!(
            raw_trustee == sid || alias_matches(raw_trustee, sid),
            "unexpected raw inherited child trustee: {raw_child_sddl}"
        );
        harden_private_file(&child).expect("harden child");
        verify_private_file(&child).expect("verify child");
        assert_no_acl_temp_files(temp.path());
    }

    #[test]
    fn hardlink_rejected_by_verify_private_file_and_passes_when_removed() {
        let temp = tempfile::tempdir().expect("temp dir");
        harden_private_dir(temp.path()).expect("harden dir");
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        fs::write(&a, b"secret").expect("write file");
        harden_private_file(&a).expect("harden file");
        verify_single_hardlink(&a).expect("single hardlink ok");
        verify_private_file(&a).expect("verify single link ok");
        fs::hard_link(&a, &b).expect("create hardlink");
        assert!(verify_single_hardlink(&a).is_err());
        assert!(verify_private_file(&a).is_err());
        fs::remove_file(&b).expect("remove hardlink");
        verify_single_hardlink(&a).expect("single hardlink restored");
        verify_private_file(&a).expect("verify restored ok");
    }

    #[test]
    fn verify_private_dir_and_file_never_mutate_acl_or_owner_and_write_no_temp_files() {
        let temp = tempfile::tempdir().expect("temp dir");
        harden_private_dir(temp.path()).expect("harden root");
        let sub = temp.path().join("sub");
        harden_private_dir(&sub).expect("harden sub");
        let file = sub.join("secret");
        fs::write(&file, b"secret").expect("write file");
        harden_private_file(&file).expect("harden file");
        let sid = current_user_sid().expect("current user SID");

        // Widened ACL on file fails closed without removing Everyone ACE or creating temp files.
        assert!(icacls_raw(&[
            file.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-1-0:R"),
        ])
        .success());
        let err = verify_private_file(&file).expect_err("widened file ACL must fail");
        let msg = err.to_string();
        assert!(msg.contains("/setowner"), "missing /setowner hint: {msg}");
        assert!(
            msg.contains("/inheritance:r /grant:r"),
            "missing /inheritance:r hint: {msg}"
        );
        let (_owner, sddl_after) = owner_and_dacl_sddl(&file).expect("read file sddl after");
        assert!(
            sddl_after.contains("WD"),
            "verify_private_file mutated widened ACL: {sddl_after}"
        );
        assert_no_acl_temp_files(&sub);

        // Widened ACL on directory fails closed without removing Everyone ACE or creating temp files.
        assert!(icacls_raw(&[
            sub.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-1-0:R"),
        ])
        .success());
        let err = verify_private_dir(&sub).expect_err("widened dir ACL must fail");
        let msg = err.to_string();
        assert!(msg.contains("/setowner"), "missing /setowner hint: {msg}");
        assert!(
            msg.contains("/inheritance:r /grant:r"),
            "missing /inheritance:r hint: {msg}"
        );
        let (_dir_owner, dir_sddl_after) = owner_and_dacl_sddl(&sub).expect("read dir sddl after");
        assert!(
            dir_sddl_after.contains("WD"),
            "verify_private_dir mutated widened ACL: {dir_sddl_after}"
        );
        assert_no_acl_temp_files(temp.path());

        // Remove explicit Everyone grants, restore ACLs, then test wrong owner (S-1-5-32-544) non-mutation and apply() repair.
        assert!(icacls_raw(&[
            sub.as_os_str(),
            std::ffi::OsStr::new("/remove"),
            std::ffi::OsStr::new("*S-1-1-0"),
        ])
        .success());
        assert!(icacls_raw(&[
            file.as_os_str(),
            std::ffi::OsStr::new("/remove"),
            std::ffi::OsStr::new("*S-1-1-0"),
        ])
        .success());
        harden_private_dir(&sub).expect("restore sub");
        harden_private_file(&file).expect("restore file");
        assert_ne!(sid, "S-1-5-32-544");
        assert!(icacls_raw(&[
            file.as_os_str(),
            std::ffi::OsStr::new("/setowner"),
            std::ffi::OsStr::new("*S-1-5-32-544"),
        ])
        .success());
        let err = verify_private_file(&file).expect_err("wrong owner must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("/setowner"), "missing /setowner hint: {msg}");
        let (owner_after_verify, _dacl) = owner_and_dacl_sddl(&file).expect("re-read owner");
        assert_eq!(
            owner_after_verify, "S-1-5-32-544",
            "verify_private_file mutated file owner"
        );
        assert_no_acl_temp_files(&sub);
        harden_private_file(&file).expect("apply restores exact owner");
        let (owner_repaired, dacl_repaired) = owner_and_dacl_sddl(&file).expect("re-read repaired");
        assert!(verify_owner_and_sddl(
            &owner_repaired,
            &dacl_repaired,
            sid,
            false
        ));
    }

    #[test]
    fn harden_strips_inherited_admin_system_aces_before_setowner_and_rejects_explicit_everyone() {
        let temp = tempfile::tempdir().expect("temp dir");
        let parent = temp.path().join("parent");
        fs::create_dir(&parent).expect("create parent");
        let sid = current_user_sid().expect("current user SID");
        assert_ne!(sid, "S-1-5-32-544");

        // Reproduce Python 3.13 `os.mkdir(..., 0o700)` under elevated Windows Admin:
        // parent has explicit SYSTEM, Administrators, and OWNER RIGHTS (OI)(CI)F ACEs.
        assert!(icacls_raw(&[
            parent.as_os_str(),
            std::ffi::OsStr::new("/inheritance:r"),
            std::ffi::OsStr::new("/grant:r"),
            std::ffi::OsStr::new("*S-1-5-18:(OI)(CI)F"),
            std::ffi::OsStr::new("*S-1-5-32-544:(OI)(CI)F"),
            std::ffi::OsStr::new("*S-1-3-4:(OI)(CI)F"),
        ])
        .success());

        // (a) Child owned by Administrators with strictly inherited SYSTEM/Admin/OWNER RIGHTS ACEs.
        let child = parent.join("child");
        fs::create_dir(&child).expect("create child");
        assert!(icacls_raw(&[
            child.as_os_str(),
            std::ffi::OsStr::new("/setowner"),
            std::ffi::OsStr::new("*S-1-5-32-544"),
        ])
        .success());
        // `/reset` restores strictly inherited ACEs from `parent` without changing owner.
        assert!(icacls_raw(&[child.as_os_str(), std::ffi::OsStr::new("/reset")]).success());
        let (raw_owner, raw_sddl) = owner_and_dacl_sddl(&child).expect("read raw child ACL");
        assert_eq!(
            raw_owner, "S-1-5-32-544",
            "expected Admin-owned child: {raw_owner}"
        );
        assert!(
            raw_sddl.starts_with("D:AI("),
            "expected inherited DACL before harden: {raw_sddl}"
        );

        harden_private_dir(&child).expect("harden inherited Admin-owned child");
        verify_private_dir(&child).expect("verify hardened child");
        let (owner_after, dacl_after) =
            owner_and_dacl_sddl(&child).expect("read hardened child ACL");
        assert_eq!(owner_after, sid);
        assert!(
            dacl_after.starts_with("D:PAI("),
            "expected protected DACL after harden: {dacl_after}"
        );
        assert!(verify_owner_and_sddl(&owner_after, &dacl_after, sid, true));

        // (b) Explicit Everyone:(OI)(CI)RX ACE still fails closed on harden and verify.
        let explicit_child = parent.join("explicit_child");
        fs::create_dir(&explicit_child).expect("create explicit child");
        assert!(icacls_raw(&[
            explicit_child.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-1-0:(OI)(CI)RX"),
        ])
        .success());
        assert!(
            harden_private_dir(&explicit_child).is_err(),
            "explicit Everyone ACE must fail closed on harden_private_dir"
        );
        assert!(
            verify_private_dir(&explicit_child).is_err(),
            "explicit Everyone ACE must fail closed on verify_private_dir"
        );
    }

    #[test]
    fn dacl_allows_harden_accepts_inherited_and_rejects_explicit_non_owner() {
        let la = "S-1-5-21-1-2-3-500";
        let user = "S-1-5-21-1-2-3-1001";
        for allowed in [
            "D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;LA)",
            "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;LA)",
            "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;LA)",
            "D:AI(A;OICI;FA;;;LA)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)",
            "D:PAI(A;OICI;FA;;;LA)",
            "D:PAI(A;OICI;FA;;;S-1-5-21-1-2-3-500)",
            "D:P(A;;FA;;;LA)",
            "D:PAI",
            "D:",
            "D:PAR",
            "D:AR",
            "D:ARAI",
            "D:PARAI",
            "\u{feff}D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;LA)\r\n",
        ] {
            assert!(
                dacl_allows_harden(allowed, la),
                "expected allowed for {allowed:?}"
            );
        }
        assert!(dacl_allows_harden(
            "D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;LA)",
            user
        ));
        assert!(!dacl_allows_harden("D:PAI(A;OICI;FA;;;LA)", user));
        for rejected in [
            "D:AI(A;OICI;FA;;;LA)(A;OICI;FA;;;WD)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)",
            "D:PAI(A;OICI;FA;;;SY)",
            "D:PAI(A;OICI;FA;;;BA)",
            "D:PAI(A;OICI;FA;;;CO)",
            "D:PAI(A;OICI;FA;;;OW)",
            "D:PAI(A;OICI;FA;;;AU)",
            "D:PAI(A;OICI;FA;;;BU)",
            "D:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;S-1-5-5-0-12345)",
            "D:PAI(D;OICI;FA;;;LA)(A;OICI;FA;;;LA)",
            "D:PAI(XA;OICI;FA;;;LA)",
            "D:PAI(XD;OICI;FA;;;LA)",
            "D:(A;OICIOI;FA;;;WD)",
            "D:(A;CID;FA;;;WD)",
            "D:(A;XIDA;FA;;;WD)",
            "",
            "O:SY",
            "D:(A;;FA;;;LA",
            "D:(A;;FA;;;LA)junk",
            "D:(A;;FA;;;WD;extra)",
            "D:BAD(A;ID;FA;;;SY)",
            "D:((A;ID;FA;;;SY))",
        ] {
            assert!(
                !dacl_allows_harden(rejected, la),
                "expected rejected for {rejected:?}"
            );
        }
    }

    #[test]
    fn harden_rejects_explicit_everyone_and_admin_without_mutating_acl() {
        let temp = tempfile::tempdir().expect("temp dir");
        let dir = temp.path().join("target_dir");
        fs::create_dir(&dir).expect("create target dir");
        let file = temp.path().join("target_file");
        fs::write(&file, b"secret").expect("write target file");

        // Directory: explicit Everyone then explicit Administrators.
        assert!(icacls_raw(&[
            dir.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-1-0:(OI)(CI)RX"),
        ])
        .success());
        let (dir_owner_wd, dir_sddl_wd) = owner_and_dacl_sddl(&dir).expect("read dir WD ACL");
        assert!(dir_sddl_wd.contains("WD"), "expected WD in {dir_sddl_wd}");
        assert!(
            harden_private_dir(&dir).is_err(),
            "explicit Everyone ACE must fail harden_private_dir"
        );
        let (dir_owner_wd_after, dir_sddl_wd_after) =
            owner_and_dacl_sddl(&dir).expect("re-read dir WD ACL");
        assert_eq!(dir_owner_wd_after, dir_owner_wd);
        assert_eq!(dir_sddl_wd_after, dir_sddl_wd);
        assert!(dir_sddl_wd_after.contains("WD"));

        assert!(icacls_raw(&[
            dir.as_os_str(),
            std::ffi::OsStr::new("/remove"),
            std::ffi::OsStr::new("*S-1-1-0"),
        ])
        .success());
        assert!(icacls_raw(&[
            dir.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-5-32-544:(OI)(CI)F"),
        ])
        .success());
        let (dir_owner_ba, dir_sddl_ba) = owner_and_dacl_sddl(&dir).expect("read dir BA ACL");
        assert!(dir_sddl_ba.contains("BA"), "expected BA in {dir_sddl_ba}");
        assert!(
            harden_private_dir(&dir).is_err(),
            "explicit Administrators ACE must fail harden_private_dir"
        );
        let (dir_owner_ba_after, dir_sddl_ba_after) =
            owner_and_dacl_sddl(&dir).expect("re-read dir BA ACL");
        assert_eq!(dir_owner_ba_after, dir_owner_ba);
        assert_eq!(dir_sddl_ba_after, dir_sddl_ba);
        assert!(dir_sddl_ba_after.contains("BA"));

        // File: explicit Everyone then explicit Administrators.
        assert!(icacls_raw(&[
            file.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-1-0:RX"),
        ])
        .success());
        let (file_owner_wd, file_sddl_wd) = owner_and_dacl_sddl(&file).expect("read file WD ACL");
        assert!(file_sddl_wd.contains("WD"), "expected WD in {file_sddl_wd}");
        assert!(
            harden_private_file(&file).is_err(),
            "explicit Everyone ACE must fail harden_private_file"
        );
        let (file_owner_wd_after, file_sddl_wd_after) =
            owner_and_dacl_sddl(&file).expect("re-read file WD ACL");
        assert_eq!(file_owner_wd_after, file_owner_wd);
        assert_eq!(file_sddl_wd_after, file_sddl_wd);
        assert!(file_sddl_wd_after.contains("WD"));

        assert!(icacls_raw(&[
            file.as_os_str(),
            std::ffi::OsStr::new("/remove"),
            std::ffi::OsStr::new("*S-1-1-0"),
        ])
        .success());
        assert!(icacls_raw(&[
            file.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new("*S-1-5-32-544:F"),
        ])
        .success());
        let (file_owner_ba, file_sddl_ba) = owner_and_dacl_sddl(&file).expect("read file BA ACL");
        assert!(file_sddl_ba.contains("BA"), "expected BA in {file_sddl_ba}");
        assert!(
            harden_private_file(&file).is_err(),
            "explicit Administrators ACE must fail harden_private_file"
        );
        let (file_owner_ba_after, file_sddl_ba_after) =
            owner_and_dacl_sddl(&file).expect("re-read file BA ACL");
        assert_eq!(file_owner_ba_after, file_owner_ba);
        assert_eq!(file_sddl_ba_after, file_sddl_ba);
        assert!(file_sddl_ba_after.contains("BA"));
    }

    #[test]
    fn powershell_command_clears_module_path_and_works_on_stripped_qa03_env() {
        let cmd = powershell_command().expect("powershell command");
        let envs: Vec<_> = cmd.get_envs().collect();
        let ps_mod = envs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PSModulePath"))
            .map(|(_, v)| v.map(|s| s.to_os_string()));
        assert_eq!(
            ps_mod,
            Some(Some(OsString::new())),
            "PSModulePath must be explicitly empty string"
        );
        let cache_entry = envs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PSMODULEANALYSISCACHEPATH"))
            .map(|(_, v)| *v);
        assert_eq!(
            cache_entry,
            Some(None),
            "PSMODULEANALYSISCACHEPATH must be explicitly removed"
        );

        let temp = tempfile::tempdir().expect("temp dir");
        let dir = temp.path().join("stripped_dir");
        fs::create_dir(&dir).expect("create dir");
        let file = dir.join("stripped_file");
        fs::write(&file, b"ok").expect("write file");
        let sid = current_user_sid().expect("current user SID");

        let make_stripped_ps = |script: &'static str| {
            let ps = powershell_exe().expect("powershell.exe");
            let mut c = crate::git_collab::no_window_command(ps);
            c.env_clear();
            for key in [
                "SYSTEMROOT",
                "WINDIR",
                "PATH",
                "PATHEXT",
                "COMSPEC",
                "LANG",
                "LC_ALL",
                "NUMBER_OF_PROCESSORS",
                "PROCESSOR_ARCHITECTURE",
                "USER",
                "USERNAME",
            ] {
                if let Some(val) = std::env::var_os(key) {
                    c.env(key, val);
                }
            }
            for key in [
                "HOME",
                "USERPROFILE",
                "TEMP",
                "TMP",
                "TMPDIR",
                "APPDATA",
                "LOCALAPPDATA",
                "XDG_CONFIG_HOME",
            ] {
                c.env(key, temp.path());
            }
            c.env("PEERPACT_DATA_DIR", &dir)
                .env("PEERPACT_PEER_BIND", "127.0.0.1")
                .env("PEERPACT_COLDSTART", "off")
                .env("PEERPACT_PROBE_INTERVAL_S", "0")
                .env("PEERPACT_TUNNEL_AUTO_RESTORE", "0")
                .env("PEERPACT_AUTO_MESH", "0")
                .env("PEERPACT_DIRECT_WAKE_ENABLED", "0")
                .env("PEERPACT_AUTO_START", "0")
                .env("NO_PROXY", "127.0.0.1,localhost,::1")
                .env("RUST_LOG", "error");
            apply_powershell_env_isolation(&mut c);
            c.args(["-NoProfile", "-NonInteractive", "-Command", script]);
            c
        };

        let parse_acl = |out: Vec<u8>| {
            let text = String::from_utf8(out).expect("utf8");
            let mut lines = text
                .trim_matches(['\u{feff}', '\0', '\r', '\n', ' '])
                .lines()
                .filter(|l| !l.trim().is_empty());
            (
                lines.next().expect("owner").trim().to_owned(),
                lines.next().expect("dacl").trim().to_owned(),
            )
        };

        let dir_hex = hex::encode(dir.to_str().unwrap().as_bytes());
        let file_hex = hex::encode(file.to_str().unwrap().as_bytes());
        let missing_hex = hex::encode(temp.path().join("nonexistent").to_str().unwrap().as_bytes());

        // Missing target and mismatched $kind must fail closed.
        assert!(run_bounded_process(
            make_stripped_ps(ACL_QUERY_SCRIPT),
            Some(missing_hex.as_bytes()),
            ACL_TIMEOUT,
            MAX_OUTPUT,
            MAX_OUTPUT,
        )
        .is_err());
        for bad_harden in [
            format!("{missing_hex}\n{sid}\n1"),
            format!("{dir_hex}\n{sid}\n0"),
            format!("{file_hex}\n{sid}\n1"),
        ] {
            assert!(run_bounded_process(
                make_stripped_ps(ACL_HARDEN_SCRIPT),
                Some(bad_harden.as_bytes()),
                ACL_TIMEOUT,
                MAX_OUTPUT,
                MAX_OUTPUT,
            )
            .is_err());
        }

        // Harden dir + file and verify owner-only SDDL parity well below ACL_TIMEOUT.
        let t_harden_dir = Instant::now();
        run_bounded_process(
            make_stripped_ps(ACL_HARDEN_SCRIPT),
            Some(format!("{dir_hex}\n{sid}\n1").as_bytes()),
            ACL_TIMEOUT,
            MAX_OUTPUT,
            MAX_OUTPUT,
        )
        .expect("stripped harden dir");
        let harden_dir_elapsed = t_harden_dir.elapsed();
        assert!(
            harden_dir_elapsed < Duration::from_secs(5),
            "stripped harden dir too slow: {harden_dir_elapsed:?}"
        );

        let t_query_dir = Instant::now();
        let (d_owner, d_sddl) = parse_acl(
            run_bounded_process(
                make_stripped_ps(ACL_QUERY_SCRIPT),
                Some(dir_hex.as_bytes()),
                ACL_TIMEOUT,
                MAX_OUTPUT,
                MAX_OUTPUT,
            )
            .expect("stripped query dir"),
        );
        let query_dir_elapsed = t_query_dir.elapsed();
        assert!(
            query_dir_elapsed < Duration::from_secs(5),
            "stripped query dir too slow: {query_dir_elapsed:?}"
        );
        assert!(
            verify_sddl_owner_only(&d_sddl, sid, true),
            "stripped dir owner={d_owner} sddl={d_sddl}"
        );
        if d_owner != sid {
            run_tool(
                "icacls.exe",
                &[
                    dir.as_os_str().to_owned(),
                    OsString::from("/setowner"),
                    OsString::from(format!("*{sid}")),
                ],
            )
            .expect("setowner dir");
            let (d_owner2, d_sddl2) = parse_acl(
                run_bounded_process(
                    make_stripped_ps(ACL_QUERY_SCRIPT),
                    Some(dir_hex.as_bytes()),
                    ACL_TIMEOUT,
                    MAX_OUTPUT,
                    MAX_OUTPUT,
                )
                .expect("stripped re-query dir"),
            );
            assert!(
                verify_owner_and_sddl(&d_owner2, &d_sddl2, sid, true),
                "stripped dir after setowner owner={d_owner2} sddl={d_sddl2}"
            );
        }

        let t_harden_file = Instant::now();
        run_bounded_process(
            make_stripped_ps(ACL_HARDEN_SCRIPT),
            Some(format!("{file_hex}\n{sid}\n0").as_bytes()),
            ACL_TIMEOUT,
            MAX_OUTPUT,
            MAX_OUTPUT,
        )
        .expect("stripped harden file");
        let harden_file_elapsed = t_harden_file.elapsed();
        assert!(
            harden_file_elapsed < Duration::from_secs(5),
            "stripped harden file too slow: {harden_file_elapsed:?}"
        );

        let t_query_file = Instant::now();
        let (f_owner, f_sddl) = parse_acl(
            run_bounded_process(
                make_stripped_ps(ACL_QUERY_SCRIPT),
                Some(file_hex.as_bytes()),
                ACL_TIMEOUT,
                MAX_OUTPUT,
                MAX_OUTPUT,
            )
            .expect("stripped query file"),
        );
        let query_file_elapsed = t_query_file.elapsed();
        assert!(
            query_file_elapsed < Duration::from_secs(5),
            "stripped query file too slow: {query_file_elapsed:?}"
        );
        assert!(
            verify_sddl_owner_only(&f_sddl, sid, false),
            "stripped file owner={f_owner} sddl={f_sddl}"
        );
        if f_owner != sid {
            run_tool(
                "icacls.exe",
                &[
                    file.as_os_str().to_owned(),
                    OsString::from("/setowner"),
                    OsString::from(format!("*{sid}")),
                ],
            )
            .expect("setowner file");
            let (f_owner2, f_sddl2) = parse_acl(
                run_bounded_process(
                    make_stripped_ps(ACL_QUERY_SCRIPT),
                    Some(file_hex.as_bytes()),
                    ACL_TIMEOUT,
                    MAX_OUTPUT,
                    MAX_OUTPUT,
                )
                .expect("stripped re-query file"),
            );
            assert!(
                verify_owner_and_sddl(&f_owner2, &f_sddl2, sid, false),
                "stripped file after setowner owner={f_owner2} sddl={f_sddl2}"
            );
        }

        // DPAPI roundtrip under stripped env (without PSMODULEANALYSISCACHEPATH).
        let secret = b"stripped-env-dpapi-roundtrip";
        let secret_hex = hex::encode(secret);
        let t_prot = Instant::now();
        let sealed_hex = run_bounded_process(
            make_stripped_ps(DPAPI_PROTECT_SCRIPT),
            Some(secret_hex.as_bytes()),
            DPAPI_TIMEOUT,
            MAX_DPAPI_HEX,
            MAX_DPAPI_STDERR,
        )
        .expect("stripped dpapi protect");
        let prot_elapsed = t_prot.elapsed();
        assert!(
            prot_elapsed < Duration::from_secs(5),
            "stripped dpapi protect too slow: {prot_elapsed:?}"
        );
        let t_unprot = Instant::now();
        let opened_hex = run_bounded_process(
            make_stripped_ps(DPAPI_UNPROTECT_SCRIPT),
            Some(sealed_hex.as_slice()),
            DPAPI_TIMEOUT,
            MAX_DPAPI_HEX,
            MAX_DPAPI_STDERR,
        )
        .expect("stripped dpapi unprotect");
        let unprot_elapsed = t_unprot.elapsed();
        assert!(
            unprot_elapsed < Duration::from_secs(5),
            "stripped dpapi unprotect too slow: {unprot_elapsed:?}"
        );
        let opened = hex::decode(opened_hex).expect("decode opened hex");
        assert_eq!(opened.as_slice(), secret);
        eprintln!(
            "stripped_timings_ms harden_dir={} query_dir={} harden_file={} query_file={} dpapi_protect={} dpapi_unprotect={}",
            harden_dir_elapsed.as_millis(),
            query_dir_elapsed.as_millis(),
            harden_file_elapsed.as_millis(),
            query_file_elapsed.as_millis(),
            prot_elapsed.as_millis(),
            unprot_elapsed.as_millis()
        );
    }
}
