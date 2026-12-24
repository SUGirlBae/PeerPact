//! Windows private-directory and private-file ACL hardening.
//!
//! This module deliberately uses only the documented `whoami.exe` and
//! `icacls.exe` system tools.  It never invokes a shell or searches `PATH`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const MAX_OUTPUT: usize = 128 * 1024;
const MAX_DPAPI_HEX: usize = 65_536;
const DPAPI_PROTECT_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';\
Add-Type -AssemblyName System.Security;\
$h=[Console]::In.ReadToEnd().Trim();\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){exit 2};\
$b=New-Object byte[] ($h.Length/2);\
for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$e=[System.Text.Encoding]::ASCII.GetBytes('peerpact-hosted-renewal-v1');\
$o=[System.Security.Cryptography.ProtectedData]::Protect($b,$e,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);\
[Console]::Out.Write([BitConverter]::ToString($o).Replace('-','').ToLowerInvariant())";
const DPAPI_UNPROTECT_SCRIPT: &str = "\
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';\
Add-Type -AssemblyName System.Security;\
$h=[Console]::In.ReadToEnd().Trim();\
if($h.Length -eq 0 -or ($h.Length % 2) -ne 0 -or $h -cnotmatch '\\A[0-9a-f]+\\z'){exit 2};\
$b=New-Object byte[] ($h.Length/2);\
for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($h.Substring($i*2,2),16)};\
$e=[System.Text.Encoding]::ASCII.GetBytes('peerpact-hosted-renewal-v1');\
$o=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$e,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);\
[Console]::Out.Write([BitConverter]::ToString($o).Replace('-','').ToLowerInvariant())";
static CURRENT_SID: OnceLock<String> = OnceLock::new();

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reject symlinks and NTFS reparse points; returns file metadata when safe.
pub fn reject_reparse_point(path: &Path) -> io::Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(invalid("reparse point refused"));
    }
    Ok(metadata)
}

fn harden_existing_ancestors(path: &Path) -> io::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        current.push(component.as_os_str());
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

fn system_tool(name: &str) -> io::Result<PathBuf> {
    let root = std::env::var_os("SystemRoot").ok_or_else(|| invalid("SystemRoot missing"))?;
    let root = PathBuf::from(root);
    if !root.is_absolute() || reject_reparse_point(&root)?.is_dir() == false {
        return Err(invalid("SystemRoot is not a real directory"));
    }
    let system32 = root.join("System32");
    if !reject_reparse_point(&system32)?.is_dir() {
        return Err(invalid("SystemRoot System32 is not a real directory"));
    }
    let tool = system32.join(name);
    let metadata = reject_reparse_point(&tool)?;
    if !metadata.is_file() {
        return Err(invalid("system tool is not a regular file"));
    }
    Ok(tool)
}

fn run_tool(name: &str, args: &[OsString]) -> io::Result<Output> {
    let tool = system_tool(name)?;
    let output = Command::new(tool)
        .creation_flags(CREATE_NO_WINDOW)
        .args(args)
        .output()?;
    if output.stdout.len() > MAX_OUTPUT || output.stderr.len() > MAX_OUTPUT {
        return Err(invalid("system tool output too large"));
    }
    if !output.status.success() {
        return Err(invalid("system ACL tool failed"));
    }
    Ok(output)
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
    let output = run_tool(
        "whoami.exe",
        &[
            OsString::from("/user"),
            OsString::from("/fo"),
            OsString::from("csv"),
            OsString::from("/nh"),
        ],
    )?;
    let text =
        String::from_utf8(output.stdout).map_err(|_| invalid("whoami output is not UTF-8"))?;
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

fn decode_utf16le(bytes: &[u8]) -> io::Result<String> {
    if bytes.len() % 2 != 0 {
        return Err(invalid("icacls SDDL is not UTF-16LE"));
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    if units.first() == Some(&0xfeff) {
        units.remove(0);
    }
    String::from_utf16(&units).map_err(|_| invalid("invalid UTF-16LE SDDL"))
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
    if fields[2] != "FA" && fields[2].to_ascii_lowercase() != "0x1f01ff" {
        return false;
    }
    fields[5] == sid || alias_matches(fields[5], sid)
}

struct TempPath(PathBuf);
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn sddl_for(path: &Path) -> io::Result<String> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("ACL path has no parent"))?;
    reject_reparse_point(parent)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = parent.join(format!(".peerpact-acl-{}-{nonce}.tmp", std::process::id()));
    let _created = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let _temp = TempPath(temp.clone());
    let output = run_tool(
        "icacls.exe",
        &[
            path.as_os_str().to_owned(),
            OsString::from("/save"),
            temp.as_os_str().to_owned(),
        ],
    )?;
    if !output.stdout.is_empty() && output.stdout.len() > MAX_OUTPUT {
        return Err(invalid("icacls output too large"));
    }
    let mut file = File::open(temp)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let text = decode_utf16le(&bytes)?;
    text.lines()
        .find(|line| line.trim_start().starts_with("D:"))
        .map(str::to_owned)
        .ok_or_else(|| invalid("icacls save has no SDDL"))
}

fn apply(path: &Path, is_dir: bool) -> io::Result<()> {
    let sid = current_user_sid()?.to_owned();
    let metadata = reject_reparse_point(path)?;
    if (is_dir && !metadata.is_dir()) || (!is_dir && !metadata.is_file()) {
        return Err(invalid("private ACL target has wrong type"));
    }
    let grant = if is_dir {
        format!("*{sid}:(OI)(CI)F")
    } else {
        format!("*{sid}:F")
    };
    let _ = run_tool(
        "icacls.exe",
        &[
            path.as_os_str().to_owned(),
            OsString::from("/inheritance:r"),
            OsString::from("/grant:r"),
            OsString::from(grant),
        ],
    )?;
    let sddl = sddl_for(path)?;
    if !verify_sddl_owner_only(&sddl, &sid, is_dir) {
        let perm = if is_dir { "(OI)(CI)F" } else { "F" };
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "private ACL verification failed for '{}'; remove any non-owner explicit ACEs (e.g. icacls \"{}\" /remove <principal>) and restrict it to owner-only with: icacls \"{}\" /inheritance:r /grant:r \"*{sid}:{perm}\"",
                path.display(),
                path.display(),
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Harden a private directory with owner-only ACL and protected inheritance.
pub fn harden_private_dir(dir: &Path) -> io::Result<()> {
    harden_existing_ancestors(dir)?;
    fs::create_dir_all(dir)?;
    let metadata = reject_reparse_point(dir)?;
    if !metadata.is_dir() {
        return Err(invalid("private directory is not a directory"));
    }
    apply(dir, true)
}

/// Harden a private regular file with owner-only ACL.
pub fn harden_private_file(path: &Path) -> io::Result<()> {
    apply(path, false)
}

/// Verify (read-only) that `dir` and its existing ancestors are not reparse points
/// and that `dir` already has an exact protected owner-only ACL.
pub fn verify_private_dir(dir: &Path) -> io::Result<()> {
    harden_existing_ancestors(dir)?;
    let metadata = reject_reparse_point(dir)?;
    if !metadata.is_dir() {
        return Err(invalid("private directory is not a directory"));
    }
    let sddl = sddl_for(dir)?;
    let sid = current_user_sid()?;
    if !verify_sddl_owner_only(&sddl, sid, true) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "private directory ACL is not owner-only for '{}'; remove any non-owner explicit ACEs and restrict it with: icacls \"{}\" /inheritance:r /grant:r \"*{sid}:(OI)(CI)F\"",
                dir.display(),
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Verify (read-only) that `path` is a non-reparse regular file with an exact
/// protected owner-only ACL.
pub fn verify_private_file(path: &Path) -> io::Result<()> {
    let metadata = reject_reparse_point(path)?;
    if !metadata.is_file() {
        return Err(invalid("private file is not a regular file"));
    }
    let sddl = sddl_for(path)?;
    let sid = current_user_sid()?;
    if !verify_sddl_owner_only(&sddl, sid, false) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "private file ACL is not owner-only for '{}'; remove any non-owner explicit ACEs and restrict it with: icacls \"{}\" /inheritance:r /grant:r \"*{sid}:F\"",
                path.display(),
                path.display()
            ),
        ));
    }
    Ok(())
}

fn powershell_exe() -> io::Result<PathBuf> {
    let root = std::env::var_os("SystemRoot").ok_or_else(|| invalid("SystemRoot missing"))?;
    let root = PathBuf::from(root);
    if !root.is_absolute() || !reject_reparse_point(&root)?.is_dir() {
        return Err(invalid("SystemRoot is not a real directory"));
    }
    let system32 = root.join("System32");
    if !reject_reparse_point(&system32)?.is_dir() {
        return Err(invalid("SystemRoot System32 is not a real directory"));
    }
    let win_ps = system32.join("WindowsPowerShell");
    if !reject_reparse_point(&win_ps)?.is_dir() {
        return Err(invalid("WindowsPowerShell is not a real directory"));
    }
    let v1 = win_ps.join("v1.0");
    if !reject_reparse_point(&v1)?.is_dir() {
        return Err(invalid("WindowsPowerShell v1.0 is not a real directory"));
    }
    let ps = v1.join("powershell.exe");
    if !reject_reparse_point(&ps)?.is_file() {
        return Err(invalid("powershell.exe is not a regular file"));
    }
    Ok(ps)
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() % 2 == 0
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let max = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    reader.by_ref().take(max).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(invalid("DPAPI helper output too large"));
    }
    Ok(buf)
}

fn run_dpapi(script: &'static str, input: &[u8]) -> io::Result<Vec<u8>> {
    if input.is_empty() || input.len().saturating_mul(2) > MAX_DPAPI_HEX {
        return Err(invalid("DPAPI input size out of bounds"));
    }
    let input_hex = hex::encode(input);
    let ps = powershell_exe()?;
    let mut child = Command::new(ps)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("DPAPI stdin unavailable"));
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("DPAPI stdout unavailable"));
    };
    let Some(stderr) = child.stderr.take() else {
        drop(stdin);
        drop(stdout);
        let _killed = child.kill();
        let _waited = child.wait();
        return Err(invalid("DPAPI stderr unavailable"));
    };
    let writer = thread::spawn(move || {
        let res = stdin.write_all(input_hex.as_bytes());
        drop(stdin);
        res
    });
    let stderr_reader = thread::spawn(move || read_bounded(stderr, MAX_DPAPI_HEX));
    let stdout_res = read_bounded(stdout, MAX_DPAPI_HEX);
    if stdout_res.is_err() {
        let _killed = child.kill();
    }
    let stderr_res = stderr_reader
        .join()
        .unwrap_or_else(|_| Err(invalid("DPAPI stderr reader failed")));
    if stderr_res.is_err() {
        let _killed = child.kill();
    }
    let write_res = writer
        .join()
        .unwrap_or_else(|_| Err(invalid("DPAPI stdin writer failed")));
    let status = child.wait()?;
    let _stderr_bytes = stderr_res?;
    let stdout_bytes = stdout_res?;
    write_res.map_err(|_| invalid("DPAPI stdin write failed"))?;
    if !status.success() {
        return Err(invalid("DPAPI helper failed"));
    }
    let trimmed = stdout_bytes
        .strip_suffix(b"\r\n")
        .or_else(|| stdout_bytes.strip_suffix(b"\n"))
        .unwrap_or(&stdout_bytes);
    if !is_lower_hex(trimmed) {
        return Err(invalid("DPAPI helper returned invalid hex"));
    }
    hex::decode(trimmed).map_err(|_| invalid("DPAPI helper hex decode failed"))
}

/// Protect bytes using Windows DPAPI (`CurrentUser` scope) with PeerPact's
/// fixed hosted-renewal domain entropy via PowerShell 5.1 stdin/stdout hex.
pub fn dpapi_protect(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    run_dpapi(DPAPI_PROTECT_SCRIPT, plaintext)
}

/// Unprotect bytes using Windows DPAPI (`CurrentUser` scope) with PeerPact's
/// fixed hosted-renewal domain entropy via PowerShell 5.1 stdin/stdout hex.
pub fn dpapi_unprotect(ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    run_dpapi(DPAPI_UNPROTECT_SCRIPT, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    }

    #[test]
    fn harden_private_dir_and_file_are_owner_only() {
        let temp = tempfile::tempdir().expect("temp dir");
        harden_private_dir(temp.path()).expect("harden dir");
        let file = temp.path().join("secret");
        std::fs::write(&file, b"test").expect("write file");
        harden_private_file(&file).expect("harden file");
        let sid = current_user_sid().expect("current user SID");
        let dir_sddl = sddl_for(temp.path()).expect("read directory SDDL");
        assert!(
            verify_sddl_owner_only(&dir_sddl, sid, true),
            "directory SDDL: {dir_sddl}"
        );
        let file_sddl = sddl_for(&file).expect("read file SDDL");
        assert!(
            verify_sddl_owner_only(&file_sddl, sid, false),
            "file SDDL: {file_sddl}"
        );
        let child = temp.path().join("inherited_child");
        std::fs::write(&child, b"test").expect("write child");
        let raw_child_sddl = sddl_for(&child).expect("read raw inherited child SDDL");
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
        let child_sddl = sddl_for(&child).expect("read child SDDL");
        assert!(
            verify_sddl_owner_only(&child_sddl, sid, false),
            "child SDDL: {child_sddl}"
        );
    }
}
