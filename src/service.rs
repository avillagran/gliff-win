//! Elevated Windows Service (`GliffWin`) modeled after RustDesk's session
//! launcher: the service runs as `NT AUTHORITY\SYSTEM`, watches the active
//! console session (`WTSGetActiveConsoleSessionId`), duplicates `winlogon.exe`'s
//! `SYSTEM` token for that session, and launches `gliff-win.exe` inside the
//! interactive desktop session with zero visible console window.
//!
//! Running inside the console session with `SYSTEM` integrity solves Windows
//! UIPI (User Interface Privilege Isolation): `SendInput` keeps full control
//! over Task Manager, elevated Administrator windows, installers, UAC prompts,
//! and the Windows Lock Screen, while consuming ~0% CPU when idle.

use std::path::Path;
#[cfg(not(windows))]
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Atomically replace `target` with a pre-staged `staged` binary using a
/// rename-swap (`target` -> `backup`, `staged` -> `target`) with retries so
/// transient Windows file locks (closing process handles / Defender scan)
/// never abort an upgrade. Restores `backup` -> `target` on failure.
#[cfg_attr(not(windows), allow(dead_code))]
fn replace_binary_atomically(
    staged: &Path,
    target: &Path,
    backup: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let _ = std::fs::remove_file(backup);
        let moved_old = if target.exists() {
            match std::fs::rename(target, backup) {
                Ok(()) => true,
                Err(e) => {
                    if Instant::now() >= deadline {
                        let _ = std::fs::remove_file(staged);
                        return Err(e).with_context(|| {
                            format!("replace {} with {}", target.display(), staged.display())
                        });
                    }
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            }
        } else {
            false
        };

        match std::fs::rename(staged, target) {
            Ok(()) => {
                let _ = std::fs::remove_file(backup);
                return Ok(());
            }
            Err(e) => {
                if moved_old {
                    let _ = std::fs::rename(backup, target);
                }
                if Instant::now() >= deadline {
                    let _ = std::fs::remove_file(staged);
                    return Err(e).with_context(|| {
                        format!("replace {} with {}", target.display(), staged.display())
                    });
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

/// Quote `arg` as one argument for the Windows command-line parser
/// (`CommandLineToArgvW` / the MSVC CRT): backslashes are literal except
/// before a double quote, so the run before an embedded quote and the
/// trailing run before the closing quote are doubled. Without this,
/// `--data-dir "C:\data\"` would swallow the closing quote and every
/// argument after it.
#[cfg_attr(not(windows), allow(dead_code))]
fn quote_win_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Validate an `--add-key` value before forwarding it across UAC elevation.
/// Rejects empty values, embedded quotes, and control characters so the
/// forwarded Windows command line stays unambiguous.
#[cfg_attr(not(windows), allow(dead_code))]
fn validate_forwarded_key(key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--add-key must not be empty");
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '"' | '\r' | '\n' | '\0'))
    {
        anyhow::bail!(
            "--add-key must be a single-line OpenSSH public key without quotes or newlines"
        );
    }
    let _: russh::keys::PublicKey = trimmed
        .parse()
        .context("invalid OpenSSH public key (expected e.g. 'ssh-ed25519 AAAA...')")?;
    Ok(())
}

/// Where the service's data directory may live and what it may hold. Pure
/// path and name rules, so they are tested on every platform.
#[cfg_attr(not(windows), allow(dead_code))]
mod data_dir_policy {
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result};

    /// What a data directory entry must be, judged by its name.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum EntryKind {
        File,
        Dir,
    }

    /// Files gliff-win and gliff-cua keep at the top of the data directory.
    const DATA_DIR_FILES: [&str; 4] = [
        "authorized_keys",
        "ssh_host_ed25519_key",
        "cua.json",
        ".cua-endpoint",
    ];
    /// The managed `cua-driver` directory inside the data directory.
    const DATA_DIR_BIN: &str = "bin";

    /// A temp file of an atomic write (`.cua.json.tmp-<pid>-<n>`).
    fn is_temp_name(name: &str) -> bool {
        name.contains(".tmp-")
    }

    /// What `name` must be to belong at the top of the data directory, or
    /// `None` for an entry gliff-win never creates there.
    pub(super) fn data_dir_entry_kind(name: &str) -> Option<EntryKind> {
        let lower = name.to_ascii_lowercase();
        if lower == DATA_DIR_BIN {
            Some(EntryKind::Dir)
        } else if DATA_DIR_FILES.contains(&lower.as_str())
            || lower.ends_with(".log")
            || is_temp_name(&lower)
        {
            Some(EntryKind::File)
        } else {
            None
        }
    }

    /// What `name` must be to belong in `bin\`: the driver, its companions
    /// (`cua-driver-uia.exe`), the `cua-driver.sha256` manifest, and the temp
    /// files of their atomic writes. Never a subdirectory.
    pub(super) fn bin_entry_kind(name: &str) -> Option<EntryKind> {
        let lower = name.to_ascii_lowercase();
        (lower.starts_with("cua-") || is_temp_name(&lower)).then_some(EntryKind::File)
    }

    /// Return whether `sid` is a domain-level administrator group SID:
    /// `Domain Admins` (`S-1-5-21-<d1>-<d2>-<d3>-512`) or `Enterprise Admins`
    /// (`S-1-5-21-<d1>-<d2>-<d3>-519`).
    fn is_domain_admin_sid(sid: &str) -> bool {
        const PREFIX: &str = "S-1-5-21-";
        if sid.len() <= PREFIX.len() || !sid[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            return false;
        }
        let mut parts = sid[PREFIX.len()..].split('-');
        let (Some(d1), Some(d2), Some(d3), Some(rid), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let valid_u32 = |s: &str| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u32>().is_ok()
        };
        valid_u32(d1) && valid_u32(d2) && valid_u32(d3) && matches!(rid, "512" | "519")
    }

    /// The owners trusted for the data directory and what is in it: `SYSTEM`,
    /// the built-in Administrators, `TrustedInstaller`, `Domain Admins`, and
    /// `Enterprise Admins`. A standard user can never make any of them the
    /// owner of an object they create.
    pub(super) fn is_trusted_owner_sid(sid: &str) -> bool {
        const TRUSTED: [&str; 3] = [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        ];
        TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(sid)) || is_domain_admin_sid(sid)
    }

    fn is_trusted_dacl_trustee(trustee: &str) -> bool {
        matches!(
            trustee.to_ascii_uppercase().as_str(),
            "SY" | "BA" | "DA" | "EA"
        ) || is_trusted_owner_sid(trustee)
    }

    /// Return `true` only when a DACL SDDL string (`D:...`) has protection
    /// enabled (`P`, blocking inherited parent ACEs) and every allow ACE grants
    /// access exclusively to trusted administrative principals (`SYSTEM`,
    /// `Administrators`, `Domain Admins`, `Enterprise Admins`, or
    /// `TrustedInstaller`). Any unrecognized ACE type, conditional ACE, or
    /// malformed input returns `false` (conservative fallback).
    pub(super) fn is_dacl_sddl_restricted_to_trusted(sddl: &str) -> bool {
        let Some(rest) = sddl.strip_prefix("D:") else {
            return false;
        };
        let Some(first_ace) = rest.find('(') else {
            return false;
        };
        let flags = &rest[..first_ace];
        if !flags.contains('P')
            || !flags
                .bytes()
                .all(|b| matches!(b, b'P' | b'A' | b'I' | b'R'))
        {
            return false;
        }
        let mut cursor = &rest[first_ace..];
        let mut allow_count = 0usize;
        while !cursor.is_empty() {
            let Some(after_open) = cursor.strip_prefix('(') else {
                return false;
            };
            let Some(close_idx) = after_open.find(')') else {
                return false;
            };
            let ace = &after_open[..close_idx];
            cursor = &after_open[close_idx + 1..];

            let mut fields = ace.split(';');
            let (
                Some(ace_type),
                Some(_ace_flags),
                Some(_rights),
                Some(_obj_guid),
                Some(_inh_guid),
                Some(trustee),
                None,
            ) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            )
            else {
                return false;
            };

            match ace_type {
                "A" => {
                    if !is_trusted_dacl_trustee(trustee) {
                        return false;
                    }
                    allow_count += 1;
                }
                "D" => {}
                _ => return false,
            }
        }
        allow_count > 0
    }

    /// A path reduced for comparison the way Windows resolves it: `/` read as
    /// `\`, verbatim (`\\?\`) prefixes dropped, ASCII lower-cased, and the
    /// trailing dots and spaces Win32 strips from each component removed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct NormPath {
        /// `c:` for a drive path, `\\` for a UNC path, empty for a Unix path.
        prefix: String,
        comps: Vec<String>,
    }

    impl NormPath {
        /// `None` for a relative, drive-relative (`C:foo`), or device path, or
        /// one with a `.` or `..` component.
        pub(super) fn parse(raw: &str) -> Option<Self> {
            let s = raw.replace('/', "\\");
            let s = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                format!(r"\\{rest}")
            } else if let Some(rest) = s.strip_prefix(r"\\?\") {
                rest.to_owned()
            } else {
                s
            };
            if s.starts_with(r"\\.\") || s.starts_with(r"\??\") {
                return None;
            }
            let bytes = s.as_bytes();
            let (prefix, rest) = if let Some(rest) = s.strip_prefix(r"\\") {
                (r"\\".to_owned(), rest)
            } else if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\'
            {
                (s[..2].to_ascii_lowercase(), &s[2..])
            } else if !cfg!(windows) && s.starts_with('\\') {
                (String::new(), s.as_str())
            } else {
                return None;
            };
            let mut comps = Vec::new();
            for comp in rest.split('\\').filter(|c| !c.is_empty()) {
                if comp == "." || comp == ".." {
                    return None;
                }
                let trimmed = comp.trim_end_matches(['.', ' ']);
                if trimmed.is_empty() {
                    return None;
                }
                comps.push(trimmed.to_ascii_lowercase());
            }
            Some(Self { prefix, comps })
        }

        /// A drive root, a UNC share root, or `/`.
        fn is_root(&self) -> bool {
            if self.prefix == r"\\" {
                self.comps.len() <= 2
            } else {
                self.comps.is_empty()
            }
        }

        /// `self` is `other` or below it.
        fn is_within(&self, other: &Self) -> bool {
            self.prefix == other.prefix && self.comps.starts_with(&other.comps)
        }
    }

    /// System locations a data directory must never be (or contain), and
    /// those it must never be inside.
    #[derive(Debug, Default)]
    pub(super) struct ProtectedRoots {
        /// The data directory may be below these, never one of them or above.
        pub(super) exact_or_above: Vec<(String, NormPath)>,
        /// The data directory may not be anywhere at or below these.
        pub(super) at_or_below: Vec<(String, NormPath)>,
    }

    impl ProtectedRoots {
        fn from_env() -> Self {
            let get = |var: &str| {
                std::env::var(var)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .and_then(|v| NormPath::parse(&v))
            };
            let mut roots = Self::default();
            for var in [
                "ProgramData",
                "ALLUSERSPROFILE",
                "SystemRoot",
                "windir",
                "USERPROFILE",
                "LOCALAPPDATA",
                "APPDATA",
                "PUBLIC",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "ProgramW6432",
                "HOME",
            ] {
                if let Some(p) = get(var) {
                    roots.exact_or_above.push((format!("%{var}%"), p));
                }
            }
            if let Some(drive) = std::env::var("SystemDrive")
                .ok()
                .filter(|d| !d.trim().is_empty())
            {
                if let Some(users) = NormPath::parse(&format!(r"{}\Users", drive.trim())) {
                    roots
                        .exact_or_above
                        .push((r"%SystemDrive%\Users".to_owned(), users));
                }
            }
            for var in ["SystemRoot", "windir"] {
                if let Some(p) = get(var) {
                    roots.at_or_below.push((format!("%{var}%"), p));
                }
            }
            roots
        }
    }

    /// Refuse a `--data-dir` that is a filesystem root, a system or profile
    /// directory (or an ancestor of one), or inside `%SystemRoot%`: hardening
    /// replaces its owner and DACL, so it has to be a dedicated directory such
    /// as `%ProgramData%\gliff-win`.
    pub(super) fn validate_data_dir_location(dir: &Path, roots: &ProtectedRoots) -> Result<()> {
        let hint = r"use a dedicated subdirectory such as %ProgramData%\gliff-win";
        let raw = dir
            .to_str()
            .with_context(|| format!("{} is not a valid Unicode path", dir.display()))?;
        let Some(norm) = NormPath::parse(raw) else {
            anyhow::bail!(
                "the data directory {raw} must be an absolute path without `.` or `..` ({hint})"
            );
        };
        if norm.is_root() {
            anyhow::bail!("the data directory {raw} is a drive or filesystem root ({hint})");
        }
        for (label, root) in &roots.exact_or_above {
            if root.is_within(&norm) {
                anyhow::bail!("the data directory {raw} is or contains {label} ({hint})");
            }
        }
        for (label, root) in &roots.at_or_below {
            if norm.is_within(root) {
                anyhow::bail!("the data directory {raw} is inside {label} ({hint})");
            }
        }
        Ok(())
    }

    /// Refuse an existing directory holding anything gliff-win does not create
    /// there, so hardening never takes over (and locks the owner out of) an
    /// unrelated folder. A missing directory passes. A data directory that is
    /// itself a link passes too and is quarantined by the hardening, which
    /// inspects links (and their owners) through no-follow handles; an entry
    /// that is a link passes when its name is allowed, for the same reason.
    pub(super) fn validate_data_dir_entries(dir: &Path) -> Result<()> {
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("stat {}", dir.display())),
        };
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if !meta.is_dir() {
            anyhow::bail!("the data directory {} is not a directory", dir.display());
        }
        let mut unknown = Vec::new();
        collect_unknown_entries(dir, false, &mut unknown)?;
        if !unknown.is_empty() {
            let shown: Vec<_> = unknown
                .iter()
                .take(5)
                .map(|p| p.display().to_string())
                .collect();
            let more = unknown.len().saturating_sub(shown.len());
            anyhow::bail!(
                "the data directory {} holds entries gliff-win does not create ({}{}); refusing to \
                 take it over. Use a dedicated directory such as %ProgramData%\\gliff-win, or remove \
                 them and run --install again",
                dir.display(),
                shown.join(", "),
                if more > 0 {
                    format!(", and {more} more")
                } else {
                    String::new()
                }
            );
        }
        Ok(())
    }

    /// Push every entry of `dir` that does not match the allowlist onto `out`,
    /// descending into a real `bin` directory (never into a link).
    fn collect_unknown_entries(dir: &Path, in_bin: bool, out: &mut Vec<PathBuf>) -> Result<()> {
        let entries = std::fs::read_dir(dir).with_context(|| format!("list {}", dir.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| format!("list {}", dir.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("stat {}", path.display()))?;
            let expected = entry.file_name().to_str().and_then(|name| {
                if in_bin {
                    bin_entry_kind(name)
                } else {
                    data_dir_entry_kind(name)
                }
            });
            let matches = match expected {
                None => false,
                Some(_) if file_type.is_symlink() => true,
                Some(EntryKind::File) => file_type.is_file(),
                Some(EntryKind::Dir) => file_type.is_dir(),
            };
            if !matches {
                out.push(path);
            } else if expected == Some(EntryKind::Dir) && file_type.is_dir() {
                collect_unknown_entries(&path, true, out)?;
            }
        }
        Ok(())
    }

    /// Check that `dir` may be hardened as the service's data directory: a
    /// dedicated directory (never a root, system, or profile directory) that
    /// is missing or holds only what gliff-win creates (`authorized_keys`,
    /// `ssh_host_ed25519_key`, `cua.json`, `.cua-endpoint`, `bin\`, `*.log`,
    /// and `*.tmp-*` files).
    pub(super) fn validate_hardenable_data_dir(dir: &Path) -> Result<()> {
        validate_data_dir_location(dir, &ProtectedRoots::from_env())?;
        validate_data_dir_entries(dir)
    }
}

#[cfg(not(windows))]
pub fn install(
    _ssh_addr: &str,
    _data_dir: Option<&Path>,
    _prompt_new_keys: bool,
    _cua: &crate::cua::CuaSettings,
    _add_key: Option<&str>,
) -> Result<()> {
    anyhow::bail!("--install is only supported on Windows")
}

#[cfg(not(windows))]
pub fn apply_cua(data_dir: Option<&Path>, cua: &crate::cua::CuaSettings) -> Result<()> {
    crate::cua::apply_blocking(&crate::cua::data_dir(data_dir), cua)
}

#[cfg(not(windows))]
pub fn uninstall() -> Result<()> {
    anyhow::bail!("--uninstall is only supported on Windows")
}

#[cfg(not(windows))]
pub fn run_service(_ssh_addr: String, _data_dir: PathBuf, _prompt_new_keys: bool) -> Result<()> {
    anyhow::bail!("--service is only supported on Windows")
}

#[cfg(windows)]
pub use win::{apply_cua, install, run_service, uninstall};

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_DOES_NOT_EXIST, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_EVENT,
        WAIT_OBJECT_0,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetKernelObjectSecurity, SetTokenInformation,
        TokenPrimary, TokenSessionId, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ALL_ACCESS,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_BASIC_LIMIT_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
    };
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
        CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS,
        SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
        SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, OpenProcess,
        OpenProcessToken, ResumeThread, SetEvent, TerminateProcess, WaitForMultipleObjects,
        WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, DETACHED_PROCESS,
        PROCESS_ALL_ACCESS, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    use super::data_dir_policy::{
        bin_entry_kind, data_dir_entry_kind, is_dacl_sddl_restricted_to_trusted,
        is_trusted_owner_sid, validate_hardenable_data_dir, EntryKind,
    };
    use super::{quote_win_arg, validate_forwarded_key};
    use crate::cua::CuaSettings;
    use crate::platform::{data_dir as user_data_dir, is_elevated, system_data_dir};

    const SERVICE_NAME: &str = "GliffWin";
    const SERVICE_DISPLAY_NAME: &str = "Gliff Windows Remote Desktop";
    const SERVICE_DESCRIPTION: &str =
        "Native Windows remote desktop server for Gliff (elevated session launcher for Task Manager, UAC, and unattended access).";
    const FIREWALL_RULE_NAME: &str = "Gliff Windows Remote Desktop";

    fn program_files_exe() -> PathBuf {
        let base = std::env::var("ProgramFiles")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| r"C:\Program Files".to_string());
        PathBuf::from(base).join("gliff-win").join("gliff-win.exe")
    }

    /// Re-launch the current executable with UAC elevation (`runas`) when
    /// `--install` or `--uninstall` is invoked from a non-elevated shell.
    fn relaunch_elevated(args: &str) -> Result<()> {
        let exe = std::env::current_exe().context("resolve current executable path")?;
        let verb_w = to_wide("runas");
        let exe_w = to_wide(&exe.to_string_lossy());
        let args_w = to_wide(args);
        // SAFETY: All wide strings are NUL-terminated and live through ShellExecuteW.
        let res = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb_w.as_ptr()),
                PCWSTR(exe_w.as_ptr()),
                PCWSTR(args_w.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res.0 as isize) <= 32 {
            bail!(
                "UAC elevation failed or was cancelled (code {}). Re-run from an Administrator terminal.",
                res.0 as isize
            );
        }
        eprintln!("Requested Administrator elevation via UAC...");
        Ok(())
    }

    fn parse_tcp_port(addr: &str) -> u16 {
        addr.rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(2222)
    }

    fn ensure_firewall_rule(port: u16, exe: &Path) {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={FIREWALL_RULE_NAME}"),
            ])
            .output();
        let status = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={FIREWALL_RULE_NAME}"),
                "dir=in",
                "action=allow",
                "protocol=TCP",
                &format!("localport={port}"),
                &format!("program={}", exe.display()),
            ])
            .output();
        if status.as_ref().is_ok_and(|o| o.status.success()) {
            eprintln!("Configured Windows Firewall rule for TCP port {port}.");
        }
    }

    fn remove_firewall_rule() {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={FIREWALL_RULE_NAME}"),
            ])
            .output();
    }

    struct ServiceConfig {
        ssh_addr: String,
        data_dir: PathBuf,
        prompt_new_keys: bool,
    }

    static CONFIG: OnceLock<ServiceConfig> = OnceLock::new();
    static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
    static SESSION_EVENT: AtomicIsize = AtomicIsize::new(0);

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: Owned Win32 kernel handle closed exactly once on drop.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct OwnedScHandle(SC_HANDLE);
    impl Drop for OwnedScHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: Owned Service Control Manager handle closed once on drop.
                let _ = unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    /// Protected DACL for the data directory: Full Access for `SYSTEM` and the
    /// built-in Administrators only, inherited by every file and folder below
    /// it; `P` stops `%ProgramData%`'s inheritable "Users may create files"
    /// ACEs from reaching it. The owner is Administrators.
    const DATA_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    /// What a file in the data directory inherits from [`DATA_DIR_SDDL`].
    /// Written explicitly (instead of letting `SetSecurityInfo` propagate
    /// inheritance) so no system walk ever follows a link planted below.
    const DATA_FILE_SDDL: &str = "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)";
    /// What `bin\` inherits from [`DATA_DIR_SDDL`], passed on to its files.
    const DATA_SUBDIR_SDDL: &str = "O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)";
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;

    /// A security descriptor allocated by
    /// `ConvertStringSecurityDescriptorToSecurityDescriptorW` or
    /// `GetSecurityInfo`, freed with `LocalFree`.
    struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                // SAFETY: The descriptor was allocated with LocalAlloc by
                // ConvertStringSecurityDescriptorToSecurityDescriptorW or
                // GetSecurityInfo and is freed once.
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
            }
        }
    }

    impl LocalSecurityDescriptor {
        fn from_sddl(sddl: &str) -> Result<Self> {
            let sddl_w = to_wide(sddl);
            let mut raw_sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `raw_sd` is a live out slot;
            // the returned descriptor is owned (and LocalFree'd) by the returned value.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl_w.as_ptr()),
                    SDDL_REVISION_1,
                    &mut raw_sd,
                    None,
                )
            }
            .with_context(|| {
                format!("ConvertStringSecurityDescriptorToSecurityDescriptorW({sddl}) failed")
            })?;
            Ok(Self(raw_sd))
        }
    }

    /// The descriptors given to the data directory, its files, and `bin\`.
    struct DataDirDescriptors {
        root: LocalSecurityDescriptor,
        file: LocalSecurityDescriptor,
        subdir: LocalSecurityDescriptor,
    }

    impl DataDirDescriptors {
        fn new() -> Result<Self> {
            Ok(Self {
                root: LocalSecurityDescriptor::from_sddl(DATA_DIR_SDDL)?,
                file: LocalSecurityDescriptor::from_sddl(DATA_FILE_SDDL)?,
                subdir: LocalSecurityDescriptor::from_sddl(DATA_SUBDIR_SDDL)?,
            })
        }
    }

    /// What hardening the data directory did.
    enum Hardened {
        /// The directory did not exist and was created protected.
        Created,
        /// The directory and everything in it were trusted and are now protected.
        Secured,
        /// The directory was not trusted: it was moved to `moved_to` and a
        /// new, empty, protected one was created in its place.
        Quarantined { moved_to: PathBuf, reason: String },
    }

    impl Hardened {
        /// A warning for the logs when the directory was quarantined.
        fn warning(&self, dir: &Path) -> Option<String> {
            let Self::Quarantined { moved_to, reason } = self else {
                return None;
            };
            Some(format!(
                "the existing data directory {} was not safe to use ({reason}); moved it to {} \
                 and created a new, empty one. Nothing from the old folder is used: re-add any \
                 missing SSH keys with --add-key from an Administrator terminal and run \
                 --install-cua again for computer use. If a new SSH host key is generated, \
                 clients will report a changed host key.",
                dir.display(),
                moved_to.display()
            ))
        }
    }

    /// Open `path` itself, never a link's target, for reading its owner and
    /// attributes and replacing its owner and DACL.
    fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// The owner of the object behind `file`, as a string SID (`S-1-5-18`).
    fn owner_sid(file: &std::fs::File, path: &Path) -> Result<String> {
        let mut owner = PSID::default();
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `file` is an open handle with READ_CONTROL; the out pointers are live.
        // `owner` points into the returned descriptor, which `_sd` frees after its last use.
        let err = unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(std::ptr::from_mut(&mut owner)),
                None,
                None,
                None,
                Some(std::ptr::from_mut(&mut raw_sd)),
            )
        };
        let _sd = LocalSecurityDescriptor(raw_sd);
        err.ok()
            .with_context(|| format!("GetSecurityInfo({}) failed", path.display()))?;
        if owner.0.is_null() {
            bail!("{} has no owner", path.display());
        }
        let mut text = PWSTR::null();
        // SAFETY: `owner` is a valid SID inside `_sd`; `text` is a live out slot whose
        // LocalAlloc'd string is freed below.
        unsafe { ConvertSidToStringSidW(owner, &mut text) }
            .with_context(|| format!("ConvertSidToStringSidW({}) failed", path.display()))?;
        // SAFETY: On success `text` is a NUL-terminated UTF-16 string.
        let sid = unsafe { text.to_string() };
        // SAFETY: `text` was allocated with LocalAlloc by ConvertSidToStringSidW and is
        // freed exactly once.
        let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
        sid.with_context(|| format!("the owner SID of {} is not valid UTF-16", path.display()))
    }

    /// The DACL of the object behind `file`, serialized as an SDDL string (`D:...`).
    fn dacl_sddl(file: &std::fs::File, path: &Path) -> Result<String> {
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `file` is an open handle with READ_CONTROL and `raw_sd` is a live out slot;
        // `_sd` frees the returned security descriptor after its last use.
        let err = unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(std::ptr::from_mut(&mut raw_sd)),
            )
        };
        let _sd = LocalSecurityDescriptor(raw_sd);
        err.ok()
            .with_context(|| format!("GetSecurityInfo(DACL, {}) failed", path.display()))?;
        let mut text = PWSTR::null();
        // SAFETY: `raw_sd` is a valid security descriptor owned by `_sd`; `text` is a live
        // out slot whose LocalAlloc'd string is freed below.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                raw_sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
        }
        .with_context(|| {
            format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW({}) failed",
                path.display()
            )
        })?;
        // SAFETY: On success `text` is a NUL-terminated UTF-16 string.
        let sddl = unsafe { text.to_string() };
        // SAFETY: `text` was allocated with LocalAlloc and is freed exactly once.
        let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
        sddl.with_context(|| format!("the DACL SDDL of {} is not valid UTF-16", path.display()))
    }

    /// Return `true` only when `file`'s existing DACL is already protected
    /// (`SE_DACL_PROTECTED`) and grants access solely to trusted administrative
    /// principals. Any read or parse failure returns `false`.
    fn is_protected_dacl(file: &std::fs::File, path: &Path) -> bool {
        dacl_sddl(file, path).is_ok_and(|sddl| is_dacl_sddl_restricted_to_trusted(&sddl))
    }

    /// Replace the owner and DACL of the object behind `file` with those of
    /// `sd`. `SetKernelObjectSecurity` changes only this object, so nothing
    /// walks (or follows a link among) the entries below it.
    fn set_security(file: &std::fs::File, sd: &LocalSecurityDescriptor, path: &Path) -> Result<()> {
        // SAFETY: `file` is an open handle with WRITE_DAC | WRITE_OWNER and `sd.0` is a
        // valid self-relative descriptor that outlives the call.
        unsafe {
            SetKernelObjectSecurity(
                HANDLE(file.as_raw_handle()),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd.0,
            )
        }
        .with_context(|| format!("SetKernelObjectSecurity({}) failed", path.display()))
    }

    /// An object opened by [`open_trusted`].
    enum Opened {
        /// Of the expected type, no link, one hard link, and a trusted owner.
        Trusted(std::fs::File),
        /// It no longer exists.
        Gone,
        /// It must not be trusted, for the reason given.
        Untrusted(String),
    }

    /// Open `path` through a no-follow handle and check that it is a
    /// directory (`want_dir`) or a regular file with a single hard link, not
    /// a symbolic link, junction, or other reparse point, and — when
    /// `require_trusted_owner` is set — owned by `SYSTEM`, Administrators,
    /// `Domain Admins`, `Enterprise Admins`, or `TrustedInstaller`.
    fn open_trusted(path: &Path, want_dir: bool, require_trusted_owner: bool) -> Result<Opened> {
        let file = match open_no_follow(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Opened::Gone),
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED.0 as i32) => {
                return Ok(Opened::Untrusted(format!(
                    "{} denies Administrators access to its permissions",
                    path.display()
                )));
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("open {} to check its owner", path.display()))
            }
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` is an open handle with FILE_READ_ATTRIBUTES and `info` is writable.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .with_context(|| format!("GetFileInformationByHandle({}) failed", path.display()))?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(Opened::Untrusted(format!(
                "{} is a symbolic link, junction, or other reparse point",
                path.display()
            )));
        }
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if is_dir != want_dir {
            return Ok(Opened::Untrusted(format!(
                "{} is not a {}",
                path.display(),
                if want_dir {
                    "directory"
                } else {
                    "regular file"
                }
            )));
        }
        if !is_dir && info.nNumberOfLinks > 1 {
            return Ok(Opened::Untrusted(format!(
                "{} has {} hard links",
                path.display(),
                info.nNumberOfLinks
            )));
        }
        if require_trusted_owner {
            let owner = owner_sid(&file, path)?;
            if !is_trusted_owner_sid(&owner) {
                return Ok(Opened::Untrusted(format!(
                    "{} is owned by {owner}, not SYSTEM, Administrators, Domain/Enterprise Admins, \
                     or TrustedInstaller",
                    path.display()
                )));
            }
        }
        Ok(Opened::Trusted(file))
    }

    /// Create `dir` (which must not exist) already carrying `sd`, so it is
    /// never reachable by a standard user, not even for a moment. Missing
    /// parents are created normally.
    fn create_protected_dir(dir: &Path, sd: &LocalSecurityDescriptor) -> Result<()> {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let path_w: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0 .0,
            bInheritHandle: windows::core::BOOL(0),
        };
        // SAFETY: `path_w` is NUL-terminated UTF-16; `sa` and the descriptor it points
        // to outlive the call.
        unsafe { CreateDirectoryW(PCWSTR(path_w.as_ptr()), Some(std::ptr::from_ref(&sa))) }
            .with_context(|| {
                format!(
                    "create {} for SYSTEM and Administrators only (it must not exist yet)",
                    dir.display()
                )
            })
    }

    /// Check every entry of `dir` against the allowlist and [`open_trusted`],
    /// and give each the inherited owner and DACL, depth first into `bin\`.
    /// When `parent_was_protected` is `true`, the enclosing directory already
    /// had a protected administrative-only DACL so no standard user could have
    /// created or moved entries inside it; single-link non-reparse allowlisted
    /// children therefore have their owner and DACL normalized instead of
    /// triggering quarantine (avoiding lockout after an Administrator edits a
    /// config file via same-volume `MoveFile` or `takeown`).
    /// Returns why the directory is untrusted, if it is.
    fn secure_entries(
        dir: &Path,
        in_bin: bool,
        parent_was_protected: bool,
        sds: &DataDirDescriptors,
    ) -> Result<Option<String>> {
        let entries = std::fs::read_dir(dir).with_context(|| format!("list {}", dir.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| format!("list {}", dir.display()))?;
            let path = entry.path();
            let name = entry.file_name();
            let kind = name.to_str().and_then(|name| {
                if in_bin {
                    bin_entry_kind(name)
                } else {
                    data_dir_entry_kind(name)
                }
            });
            let want_dir = match kind {
                Some(EntryKind::Dir) => true,
                Some(EntryKind::File) => false,
                None => {
                    return Ok(Some(format!(
                        "{} appeared, and gliff-win never creates it",
                        path.display()
                    )))
                }
            };
            let file = match open_trusted(&path, want_dir, !parent_was_protected)? {
                Opened::Trusted(f) => f,
                // A temp file of an atomic write that finished meanwhile.
                Opened::Gone => continue,
                Opened::Untrusted(why) => return Ok(Some(why)),
            };
            // Only relax child owner checks inside `bin\` if `bin\` itself also
            // already had a protected administrative-only DACL before we reset it.
            let subdir_was_protected =
                want_dir && parent_was_protected && is_protected_dacl(&file, &path);
            set_security(&file, if want_dir { &sds.subdir } else { &sds.file }, &path)?;
            drop(file);
            if want_dir {
                if let Some(why) = secure_entries(&path, true, subdir_was_protected, sds)? {
                    return Ok(Some(why));
                }
            }
        }
        Ok(None)
    }

    /// Protect an existing, trusted data directory and the allowlisted
    /// entries in it. Returns why it is untrusted instead, if it is.
    fn secure_existing_data_dir(dir: &Path, sds: &DataDirDescriptors) -> Result<Option<String>> {
        let root = match open_trusted(dir, true, true)? {
            Opened::Trusted(f) => f,
            Opened::Gone => bail!("{} disappeared while it was being secured", dir.display()),
            Opened::Untrusted(why) => return Ok(Some(why)),
        };
        let root_was_protected = is_protected_dacl(&root, dir);
        // Lock the directory first, so no standard user can add an entry while
        // the ones already in it are checked.
        set_security(&root, &sds.root, dir)?;
        drop(root);
        secure_entries(dir, false, root_was_protected, sds)
    }

    /// Move the untrusted `dir` aside (`<name>.untrusted-<pid>-<unix secs>`
    /// next to it) and create a new, protected, empty one in its place.
    fn quarantine_data_dir(dir: &Path, sd: &LocalSecurityDescriptor) -> Result<PathBuf> {
        let parent = dir
            .parent()
            .with_context(|| format!("{} has no parent directory", dir.display()))?;
        let name = dir
            .file_name()
            .with_context(|| format!("{} has no name", dir.display()))?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let moved_to = parent.join(format!(
            "{}.untrusted-{}-{secs}",
            name.to_string_lossy(),
            std::process::id()
        ));
        // Renames the link itself when `dir` is a symbolic link or junction.
        std::fs::rename(dir, &moved_to).with_context(|| {
            format!(
                "move the untrusted {} aside to {} (stop the GliffWin service and anything \
                 else using it, then run --install again)",
                dir.display(),
                moved_to.display()
            )
        })?;
        create_protected_dir(dir, sd)?;
        Ok(moved_to)
    }

    /// Make `dir` the service's data directory, reachable only by `SYSTEM`
    /// and Administrators. The service runs as `SYSTEM` and trusts the SSH
    /// keys, `cua.json`, and `bin\cua-driver.exe` it finds there, so:
    ///
    /// - `dir` must be a dedicated directory holding only what gliff-win
    ///   creates ([`validate_hardenable_data_dir`]);
    /// - a missing `dir` is created already protected (`CreateDirectoryW`
    ///   with [`DATA_DIR_SDDL`]), with no window in which a standard user
    ///   could open it;
    /// - an existing `dir` is used only when it and every entry in it are
    ///   owned by `SYSTEM`, Administrators, or `TrustedInstaller`, with no
    ///   reparse point and no hard-linked file. Then the directory and those
    ///   entries (only those) get the protected owner and DACL, each through
    ///   a no-follow handle on the object itself;
    /// - otherwise its contents may have been planted, so it is moved aside
    ///   and replaced by a new, empty, protected directory.
    fn harden_data_dir_acl(dir: &Path) -> Result<Hardened> {
        validate_hardenable_data_dir(dir)?;
        let sds = DataDirDescriptors::new()?;
        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                create_protected_dir(dir, &sds.root)?;
                return Ok(Hardened::Created);
            }
            Err(e) => return Err(e).with_context(|| format!("stat {}", dir.display())),
            Ok(_) => {}
        }
        match secure_existing_data_dir(dir, &sds)? {
            None => Ok(Hardened::Secured),
            Some(reason) => {
                let moved_to = quarantine_data_dir(dir, &sds.root)?;
                Ok(Hardened::Quarantined { moved_to, reason })
            }
        }
    }

    /// Copy existing SSH host key & authorized_keys from the installing user's
    /// profile into `target_dir` (`C:\ProgramData\gliff-win`) so Linux clients
    /// keep authenticating seamlessly without a host-key mismatch.
    fn migrate_keys_to_system_dir(target_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(target_dir)
            .with_context(|| format!("create {}", target_dir.display()))?;

        if let Ok(user_dir) = user_data_dir() {
            let src_key = user_dir.join("ssh_host_ed25519_key");
            let dst_key = target_dir.join("ssh_host_ed25519_key");
            if src_key.exists() && !dst_key.exists() {
                std::fs::copy(&src_key, &dst_key).with_context(|| {
                    format!("copy {} to {}", src_key.display(), dst_key.display())
                })?;
                eprintln!("Copied SSH host key to {}", dst_key.display());
            }
        }

        // Merge any existing authorized_keys from user data dir and ~/.ssh/authorized_keys.
        let mut sources = Vec::new();
        if let Ok(user_dir) = user_data_dir() {
            sources.push(user_dir.join("authorized_keys"));
        }
        if let Some(home) = dirs::home_dir() {
            sources.push(home.join(".ssh").join("authorized_keys"));
        }
        let dst_auth = target_dir.join("authorized_keys");
        let mut merged = std::fs::read_to_string(&dst_auth).unwrap_or_default();
        let mut existing: Vec<String> = merged
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect();
        let mut added = 0usize;
        for src in sources {
            let Ok(content) = std::fs::read_to_string(&src) else {
                continue;
            };
            for line in content.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if !existing.iter().any(|e| e == line) {
                    if !merged.is_empty() && !merged.ends_with('\n') {
                        merged.push('\n');
                    }
                    merged.push_str(line);
                    merged.push('\n');
                    existing.push(line.to_owned());
                    added += 1;
                }
            }
        }
        if added > 0 {
            std::fs::write(&dst_auth, merged)
                .with_context(|| format!("write {}", dst_auth.display()))?;
            eprintln!(
                "Migrated {added} authorized SSH key(s) into {}",
                dst_auth.display()
            );
        }
        Ok(())
    }

    fn append_install_log(data_dir: &Path, msg: &str) {
        use std::io::Write;
        let _ = std::fs::create_dir_all(data_dir);
        let path = data_dir.join("install.log");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{msg}");
        }
    }

    /// Ensures that if an upgrade fails after stopping an existing `GliffWin`
    /// service, we restore any backup binary and restart the previous service
    /// so remote access is never left down.
    struct ServiceRollbackGuard {
        armed: bool,
        can_log: bool,
        target_exe: PathBuf,
        backup_exe: PathBuf,
        data_dir: PathBuf,
    }

    impl ServiceRollbackGuard {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for ServiceRollbackGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            if !self.target_exe.exists() && self.backup_exe.exists() {
                let _ = std::fs::rename(&self.backup_exe, &self.target_exe);
            }
            let svc_name_w = to_wide(SERVICE_NAME);
            // SAFETY: Valid SCM + Service open request to restart the existing service on rollback.
            let restarted = unsafe {
                OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
                    .ok()
                    .map(OwnedScHandle)
                    .and_then(|scm| {
                        OpenServiceW(scm.0, PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS)
                            .ok()
                            .map(OwnedScHandle)
                    })
                    .is_some_and(|svc| match StartServiceW(svc.0, None) {
                        Ok(()) => true,
                        Err(e) if e.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => true,
                        Err(_) => false,
                    })
            };
            if self.can_log {
                append_install_log(
                    &self.data_dir,
                    &format!(
                        "upgrade failed; rolled back and restarted previous service: {restarted}"
                    ),
                );
            }
        }
    }

    /// Install (or upgrade) `gliff-win.exe` into `C:\Program Files\gliff-win\`,
    /// configure Windows Firewall, migrate SSH keys to `C:\ProgramData\gliff-win\`,
    /// register + start the elevated `GliffWin` Windows Service (`AUTO_START`),
    /// and apply any requested CUA settings (`cua.json`, `bin\cua-driver.exe`)
    /// in the same data directory.
    pub fn install(
        ssh_addr: &str,
        data_dir: Option<&Path>,
        prompt_new_keys: bool,
        cua: &CuaSettings,
        add_key: Option<&str>,
    ) -> Result<()> {
        if let Some(key) = add_key {
            validate_forwarded_key(key)?;
        }
        if !is_elevated() {
            // Refuse an unsafe --data-dir before the UAC prompt; the elevated
            // process checks again against its own profile.
            if let Some(d) = data_dir {
                validate_hardenable_data_dir(d)?;
            }
            let mut args = format!("--install --ssh {}", quote_win_arg(ssh_addr));
            if let Some(d) = data_dir {
                args.push_str(" --data-dir ");
                args.push_str(&quote_win_arg(&d.to_string_lossy()));
            }
            if !prompt_new_keys {
                args.push_str(" --no-prompt-new-keys");
            }
            if let Some(key) = add_key {
                args.push_str(" --add-key ");
                args.push_str(&quote_win_arg(key.trim()));
            }
            if cua.is_requested() {
                args.push(' ');
                args.push_str(&cua.to_args());
            }
            return relaunch_elevated(&args);
        }

        let data_dir = data_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(system_data_dir);
        // Validate the data directory read-only before stopping any running
        // service, so an unsafe `--data-dir` fails fast without downtime.
        validate_hardenable_data_dir(&data_dir)?;

        let mut data_dir_hardened = false;
        // The server re-reads `cua.json` on every CUA request, so applying the
        // CUA settings after the service starts takes effect immediately.
        let res = install_elevated(
            ssh_addr,
            &data_dir,
            prompt_new_keys,
            add_key,
            &mut data_dir_hardened,
        )
        .and_then(|()| install_cua(&data_dir, cua));
        if data_dir_hardened {
            match &res {
                Ok(()) => append_install_log(
                    &data_dir,
                    &format!(
                        "completed --install v{} successfully",
                        env!("CARGO_PKG_VERSION")
                    ),
                ),
                Err(e) => append_install_log(&data_dir, &format!("--install failed: {e:#}")),
            }
        }
        res
    }

    /// Apply standalone CUA flags (`--install-cua`, `--allow-cua`,
    /// `--disable-cua`, `--cua-permission-mode`), automatically requesting UAC
    /// elevation when not already elevated so writing to `C:\ProgramData\gliff-win`
    /// works from a normal PowerShell window.
    pub fn apply_cua(data_dir: Option<&Path>, cua: &CuaSettings) -> Result<()> {
        if !is_elevated() {
            let mut args = cua.to_args();
            if let Some(d) = data_dir {
                args.push_str(" --data-dir ");
                args.push_str(&quote_win_arg(&d.to_string_lossy()));
            }
            return relaunch_elevated(&args);
        }
        if cua.install_driver {
            let _ = terminate_processes_named(&["cua-driver.exe", "cua-driver-uia.exe"]);
        }
        crate::cua::apply_blocking(&crate::cua::data_dir(data_dir), cua)
    }

    /// Apply `--allow-cua` / `--disable-cua` / `--cua-permission-mode` /
    /// `--install-cua` to the service's data directory, and automatically
    /// install/refresh `cua-driver.exe` + its `.sha256` manifest during
    /// `--install` whenever CUA is enabled and the driver is missing or stale.
    fn install_cua(data_dir: &Path, cua: &CuaSettings) -> Result<()> {
        if cua.is_requested() {
            append_install_log(
                data_dir,
                &format!("applying CUA settings: {}", cua.to_args()),
            );
            crate::cua::apply_blocking(data_dir, cua).context(
                "the GliffWin service is installed, but applying the CUA settings failed",
            )?;
        }
        if !cua.disable && !cua.install_driver {
            match crate::cua::ensure_driver_blocking(data_dir) {
                Ok(Some(msg)) => {
                    eprintln!("{msg}");
                    append_install_log(data_dir, &format!("installed cua-driver: {msg}"));
                }
                Ok(None) => {}
                Err(e) => {
                    // Best-effort during plain `--install` so offline installs
                    // still complete cleanly; explicit `--install-cua` above
                    // remains fatal on failure.
                    eprintln!("Warning: could not pre-install cua-driver: {e:#}");
                    append_install_log(
                        data_dir,
                        &format!("warning: could not pre-install cua-driver: {e:#}"),
                    );
                }
            }
        }
        Ok(())
    }

    fn install_elevated(
        ssh_addr: &str,
        data_dir: &Path,
        prompt_new_keys: bool,
        add_key: Option<&str>,
        data_dir_hardened: &mut bool,
    ) -> Result<()> {
        let current_exe = std::env::current_exe().context("resolve current executable path")?;
        let target_exe = program_files_exe();
        let staged_exe = target_exe.with_extension("exe.new");
        let backup_exe = target_exe.with_extension("exe.old");

        // 1. Stage the new binary to `gliff-win.exe.new` BEFORE stopping the
        //    existing service so any I/O failure leaves the live service untouched.
        let need_replace = !same_path(&current_exe, &target_exe);
        if need_replace {
            if let Some(parent) = target_exe.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            let _ = std::fs::remove_file(&staged_exe);
            std::fs::copy(&current_exe, &staged_exe).with_context(|| {
                format!(
                    "stage {} to {}",
                    current_exe.display(),
                    staged_exe.display()
                )
            })?;
        }

        let svc_name_w = to_wide(SERVICE_NAME);
        let display_name_w = to_wide(SERVICE_DISPLAY_NAME);
        let mut desc_w = to_wide(SERVICE_DESCRIPTION);

        // SAFETY: Valid SCM open request; returned handle is owned by OwnedScHandle.
        let scm = match unsafe {
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
        } {
            Ok(h) => OwnedScHandle(h),
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                let _ = std::fs::remove_file(&staged_exe);
                bail!("Administrator privileges are required to install the GliffWin service. Re-run from an elevated PowerShell/Terminal.");
            }
            Err(e) => {
                let _ = std::fs::remove_file(&staged_exe);
                return Err(e).context("OpenSCManagerW failed");
            }
        };

        // 2. Stop any existing GliffWin service and any standalone gliff-win.exe,
        //    arming a rollback guard so any later failure restarts the previous service.
        // SAFETY: `scm.0` is valid and `svc_name_w` is NUL-terminated UTF-16.
        let existing_svc =
            unsafe { OpenServiceW(scm.0, PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS) }
                .ok()
                .map(OwnedScHandle);
        let mut rollback = ServiceRollbackGuard {
            armed: false,
            can_log: false,
            target_exe: target_exe.clone(),
            backup_exe: backup_exe.clone(),
            data_dir: data_dir.to_path_buf(),
        };
        let stopped_existing = existing_svc.is_some();
        if let Some(svc) = &existing_svc {
            stop_service_and_wait(svc.0);
            rollback.armed = true;
        }
        let killed = terminate_other_gliff_instances();
        if killed > 0 {
            eprintln!("Stopped {killed} existing gliff-win.exe process(es).");
        }
        let killed_cua = terminate_processes_named(&["cua-driver.exe", "cua-driver-uia.exe"]);
        if killed_cua > 0 {
            eprintln!("Stopped {killed_cua} existing cua-driver process(es).");
        }
        if stopped_existing || killed > 0 || killed_cua > 0 {
            // Brief settle time so Windows releases executable image mappings
            // and open file handles inside `data_dir` before hardening/quarantine.
            std::thread::sleep(Duration::from_millis(250));
        }

        // 3. Lock the data directory down now that no running gliff-win
        //    process holds open handles in it, and before anything (even the
        //    install log or SSH keys) is written into it.
        let hardened = harden_data_dir_acl(data_dir).with_context(|| {
            format!(
                "securing {} (Administrators and SYSTEM only)",
                data_dir.display()
            )
        })?;
        *data_dir_hardened = true;
        rollback.can_log = true;
        if let Some(warning) = hardened.warning(data_dir) {
            eprintln!("warning: {warning}");
            append_install_log(data_dir, &format!("warning: {warning}"));
        }
        append_install_log(
            data_dir,
            &format!(
                "starting --install v{} (ssh={ssh_addr}, prompt_new_keys={prompt_new_keys})",
                env!("CARGO_PKG_VERSION")
            ),
        );

        migrate_keys_to_system_dir(data_dir)?;
        if let Some(key) = add_key {
            let path = crate::ssh_server::add_authorized_key(key, Some(data_dir))?;
            eprintln!("Authorized key saved to {}", path.display());
        }

        // 4. Atomically swap `gliff-win.exe.new` -> `gliff-win.exe` (rename-swap
        //    with retries handles Defender scans / closing image handles).
        let installed_exe = if need_replace {
            super::replace_binary_atomically(
                &staged_exe,
                &target_exe,
                &backup_exe,
                Duration::from_secs(6),
            )?;
            eprintln!("Installed binary to {}", target_exe.display());
            target_exe
        } else {
            current_exe
        };

        // 4. Configure Windows Firewall inbound rule for the SSH port.
        ensure_firewall_rule(parse_tcp_port(ssh_addr), &installed_exe);

        // 5. Register or update the GliffWin Windows Service (`SERVICE_AUTO_START`).
        let mut bin_path = format!(
            "\"{}\" --service --ssh {} --data-dir {}",
            installed_exe.display(),
            quote_win_arg(ssh_addr),
            quote_win_arg(&data_dir.to_string_lossy())
        );
        if !prompt_new_keys {
            bin_path.push_str(" --no-prompt-new-keys");
        }
        let bin_path_w = to_wide(&bin_path);

        let svc = match existing_svc {
            Some(svc) => {
                // SAFETY: All wide pointers are NUL-terminated and live through the call.
                unsafe {
                    ChangeServiceConfigW(
                        svc.0,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(bin_path_w.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR(display_name_w.as_ptr()),
                    )
                }
                .context("ChangeServiceConfigW failed")?;
                svc
            }
            None => {
                // SAFETY: All wide pointers are NUL-terminated and live through CreateServiceW.
                let created = unsafe {
                    CreateServiceW(
                        scm.0,
                        PCWSTR(svc_name_w.as_ptr()),
                        PCWSTR(display_name_w.as_ptr()),
                        SERVICE_ALL_ACCESS,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(bin_path_w.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                    )
                }
                .context("CreateServiceW failed")?;
                OwnedScHandle(created)
            }
        };

        // Description and automatic restart on failure.
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: PWSTR(desc_w.as_mut_ptr()),
        };
        // SAFETY: `desc` points to live `desc_w` for the duration of the call.
        let _ = unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_DESCRIPTION,
                Some(std::ptr::from_ref(&desc).cast()),
            )
        };

        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 3_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 10_000,
            },
        ];
        let failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 60,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        // SAFETY: `failure` points to live `actions` for the duration of the call.
        let _ = unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                Some(std::ptr::from_ref(&failure).cast()),
            )
        };

        // SAFETY: `svc.0` is a valid service handle with SERVICE_ALL_ACCESS.
        match unsafe { StartServiceW(svc.0, None) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {}
            Err(e) => return Err(e).context("StartServiceW failed"),
        }
        rollback.disarm();

        eprintln!(
            "Installed and started service '{SERVICE_NAME}' (exe: {}, data dir: {}, ssh: {ssh_addr}).",
            installed_exe.display(),
            data_dir.display()
        );
        eprintln!("gliff-win now runs as a Windows SYSTEM service (auto-starts on reboot, full Task Manager & UAC control).");
        Ok(())
    }

    fn same_path(a: &Path, b: &Path) -> bool {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => a
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy()),
        }
    }

    /// Stop and remove the `GliffWin` Windows Service, firewall rule, and installed binary.
    pub fn uninstall() -> Result<()> {
        if !is_elevated() {
            return relaunch_elevated("--uninstall");
        }
        // Best effort: cut CUA sessions and stop the driver daemons this
        // process can reach before the service goes away. The worker's own
        // daemon also dies with the worker's Job Object when the service stops.
        match crate::cua::stop_blocking(&system_data_dir()) {
            Ok(r) if r.stopped_daemon || r.disconnected_clients > 0 => eprintln!(
                "Stopped computer use ({} session(s) cut).",
                r.disconnected_clients
            ),
            Ok(_) => {}
            Err(e) => eprintln!("warning: stopping computer use failed: {e:#}"),
        }
        let svc_name_w = to_wide(SERVICE_NAME);
        // SAFETY: Valid SCM open request.
        let scm = match unsafe {
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
        } {
            Ok(h) => OwnedScHandle(h),
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                bail!("Administrator privileges are required to uninstall the GliffWin service.");
            }
            Err(e) => return Err(e).context("OpenSCManagerW failed"),
        };

        // SAFETY: `scm.0` is valid and `svc_name_w` is NUL-terminated.
        let svc =
            match unsafe { OpenServiceW(scm.0, PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS) } {
                Ok(h) => Some(OwnedScHandle(h)),
                Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => None,
                Err(e) => return Err(e).context("OpenServiceW failed"),
            };

        if let Some(svc) = svc {
            stop_service_and_wait(svc.0);
            // SAFETY: `svc.0` is a valid handle opened with DELETE access (SERVICE_ALL_ACCESS).
            unsafe { DeleteService(svc.0) }.context("DeleteService failed")?;
            eprintln!("Stopped and uninstalled service '{SERVICE_NAME}'.");
        } else {
            eprintln!("Service '{SERVICE_NAME}' is not installed.");
        }
        let _ = terminate_other_gliff_instances();
        remove_firewall_rule();
        let target_exe = program_files_exe();
        if target_exe.exists() {
            let _ = std::fs::remove_file(&target_exe);
        }
        Ok(())
    }

    fn stop_service_and_wait(svc: SC_HANDLE) {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: `svc` is valid and `status` is writable.
        let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            // SAFETY: `svc` is valid and `status` is writable.
            if unsafe { QueryServiceStatus(svc, &mut status) }.is_err()
                || status.dwCurrentState == SERVICE_STOPPED
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    /// Entry point invoked by Windows SCM when started with `--service`.
    pub fn run_service(ssh_addr: String, data_dir: PathBuf, prompt_new_keys: bool) -> Result<()> {
        let _ = CONFIG.set(ServiceConfig {
            ssh_addr,
            data_dir,
            prompt_new_keys,
        });
        let mut name_w = to_wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name_w.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        // SAFETY: `table` is NUL-terminated and `name_w` lives until dispatcher returns.
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
            .context("StartServiceCtrlDispatcherW failed (use `--install` to register the service)")
    }

    fn set_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32) {
        let raw = STATUS_HANDLE.load(Ordering::Acquire);
        if raw == 0 {
            return;
        }
        let handle = SERVICE_STATUS_HANDLE(raw as *mut c_void);
        let controls = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
                5_000
            } else {
                0
            },
        };
        // SAFETY: `handle` came from RegisterServiceCtrlHandlerExW and `status` is initialized.
        let _ = unsafe { SetServiceStatus(handle, &status) };
    }

    unsafe extern "system" fn service_control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                set_status(SERVICE_STOP_PENDING, NO_ERROR.0);
                let ev = STOP_EVENT.load(Ordering::Acquire);
                if ev != 0 {
                    // SAFETY: Valid manual-reset event created before registering handler.
                    let _ = unsafe { SetEvent(HANDLE(ev as *mut c_void)) };
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_SESSIONCHANGE => {
                let ev = SESSION_EVENT.load(Ordering::Acquire);
                if ev != 0 {
                    // SAFETY: Valid auto-reset event created before registering handler.
                    let _ = unsafe { SetEvent(HANDLE(ev as *mut c_void)) };
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => NO_ERROR.0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        // SAFETY: Unnamed events with default security attributes.
        let Ok(stop_h) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
            return;
        };
        // SAFETY: Unnamed auto-reset event with default security attributes.
        let Ok(sess_h) = (unsafe { CreateEventW(None, false, false, PCWSTR::null()) }) else {
            // SAFETY: Close already-created stop event on failure.
            let _ = unsafe { CloseHandle(stop_h) };
            return;
        };
        let _stop_guard = OwnedHandle(stop_h);
        let _sess_guard = OwnedHandle(sess_h);
        STOP_EVENT.store(stop_h.0 as isize, Ordering::Release);
        SESSION_EVENT.store(sess_h.0 as isize, Ordering::Release);

        let name_w = to_wide(SERVICE_NAME);
        // SAFETY: `name_w` is NUL-terminated and `service_control_handler` has the exact ABI.
        let Ok(status_h) = (unsafe {
            RegisterServiceCtrlHandlerExW(
                PCWSTR(name_w.as_ptr()),
                Some(service_control_handler),
                None,
            )
        }) else {
            return;
        };
        STATUS_HANDLE.store(status_h.0 as isize, Ordering::Release);
        set_status(SERVICE_START_PENDING, NO_ERROR.0);

        let Some(cfg) = CONFIG.get() else {
            set_status(SERVICE_STOPPED, 1);
            return;
        };
        // Re-check and re-apply the SYSTEM + Administrators-only DACL on every
        // start, before the worker reads keys or launches cua-driver from the
        // data directory; an untrusted directory is quarantined and replaced.
        // A failure is logged rather than fatal so remote access stays up; the
        // install already refused an unsafe directory.
        let hardened = harden_data_dir_acl(&cfg.data_dir);
        set_status(SERVICE_RUNNING, NO_ERROR.0);
        match hardened {
            Ok(h) => {
                if let Some(warning) = h.warning(&cfg.data_dir) {
                    append_service_log(&cfg.data_dir, &format!("warning: {warning}"));
                }
            }
            Err(e) => append_service_log(
                &cfg.data_dir,
                &format!("warning: securing the data directory failed: {e:#}"),
            ),
        }

        supervise_console_worker(cfg, stop_h, sess_h);

        STOP_EVENT.store(0, Ordering::Release);
        SESSION_EVENT.store(0, Ordering::Release);
        set_status(SERVICE_STOPPED, NO_ERROR.0);
    }

    fn append_service_log(data_dir: &Path, msg: &str) {
        use std::io::Write;
        let path = data_dir.join("service.log");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{msg}");
        }
    }

    /// Terminate any other `gliff-win.exe` process (e.g. a non-elevated instance
    /// started manually from PowerShell) so the elevated service can bind port 2222.
    fn terminate_other_gliff_instances() -> usize {
        terminate_processes_named(&["gliff-win.exe"])
    }

    fn terminate_processes_named(exe_names: &[&str]) -> usize {
        // SAFETY: GetCurrentProcessId has no preconditions.
        let my_pid = unsafe { GetCurrentProcessId() };
        // SAFETY: Standard Toolhelp process snapshot.
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return 0;
        };
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let _snap = OwnedHandle(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
        if unsafe { Process32FirstW(snap, &mut entry) }.is_err() {
            return 0;
        }
        let mut count = 0usize;
        loop {
            if entry.th32ProcessID != my_pid {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if exe_names
                    .iter()
                    .any(|target| name.eq_ignore_ascii_case(target))
                {
                    // SAFETY: Opening and terminating another gliff-win.exe instance during --install.
                    let opened = unsafe {
                        OpenProcess(
                            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                            false,
                            entry.th32ProcessID,
                        )
                    };
                    if let Ok(h) = opened {
                        let _g = OwnedHandle(h);
                        // SAFETY: Valid handle opened with PROCESS_TERMINATE | PROCESS_SYNCHRONIZE.
                        if unsafe { TerminateProcess(h, 0) }.is_ok() {
                            // SAFETY: `h` has PROCESS_SYNCHRONIZE; wait up to 2s for exit.
                            let _ = unsafe { WaitForSingleObject(h, 2000) };
                            count += 1;
                        }
                    }
                }
            }
            // SAFETY: `snap` is valid and `entry` was initialized by Process32FirstW.
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
        count
    }

    /// The console worker and the Job Object holding it and everything it
    /// starts (`cua-driver.exe`, key-approval prompts). The job is created
    /// with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so dropping the worker (on a
    /// session switch, a service stop, or the service process dying) kills the
    /// whole tree and leaves no orphan holding the desktop or input.
    struct Worker {
        process: OwnedHandle,
        /// `None` only if the job could not be set up (logged at launch).
        _job: Option<OwnedHandle>,
        session: u32,
    }

    impl Worker {
        /// Terminate the worker and wait briefly for it to release its image
        /// and log handles; dropping `self` then closes the job, which kills
        /// every remaining process in it.
        fn terminate(self) {
            // SAFETY: `process` is our live child process handle from CreateProcessAsUserW.
            let _ = unsafe { TerminateProcess(self.process.0, 0) };
            // SAFETY: Same handle; it has SYNCHRONIZE access.
            let _ = unsafe { WaitForSingleObject(self.process.0, 2000) };
        }
    }

    /// An anonymous Job Object that kills every process in it when its last
    /// handle closes.
    fn create_kill_on_close_job() -> Result<OwnedHandle> {
        // SAFETY: Anonymous job with default security; the handle is owned by OwnedHandle.
        let job =
            unsafe { CreateJobObjectW(None, PCWSTR::null()) }.context("CreateJobObjectW failed")?;
        let job = OwnedHandle(job);
        let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: `job.0` is a valid job handle and `limits` is a live, initialized
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION of the size passed.
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .context("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed")?;
        Ok(job)
    }

    fn supervise_console_worker(cfg: &ServiceConfig, stop_h: HANDLE, sess_h: HANDLE) {
        let mut child: Option<Worker> = None;
        append_service_log(
            &cfg.data_dir,
            &format!("service started (ssh={})", cfg.ssh_addr),
        );

        loop {
            // SAFETY: WTSGetActiveConsoleSessionId has no preconditions.
            let active_session = unsafe { WTSGetActiveConsoleSessionId() };

            // Terminate the worker tree if the active console session switched.
            if let Some(launched_session) = child.as_ref().map(|w| w.session) {
                if launched_session != active_session {
                    append_service_log(
                        &cfg.data_dir,
                        &format!("console session changed {launched_session} -> {active_session}"),
                    );
                    if let Some(worker) = child.take() {
                        worker.terminate();
                    }
                }
            }

            // Spawn child inside the active console session if not running.
            if child.is_none() && active_session != 0xFFFF_FFFF {
                match launch_in_session(cfg, active_session) {
                    Ok(worker) => {
                        append_service_log(
                            &cfg.data_dir,
                            &format!(
                                "launched elevated worker in console session {active_session}"
                            ),
                        );
                        child = Some(worker);
                    }
                    Err(e) => {
                        append_service_log(
                            &cfg.data_dir,
                            &format!("launch_in_session({active_session}) failed: {e:#}"),
                        );
                        // Retry shortly (e.g. session still starting at boot).
                        // SAFETY: Both event handles are valid for the duration of the wait.
                        let wait =
                            unsafe { WaitForMultipleObjects(&[stop_h, sess_h], false, 1500) };
                        if wait == WAIT_OBJECT_0 {
                            break;
                        }
                        continue;
                    }
                }
            }

            if let Some(worker) = &child {
                let handles = [stop_h, sess_h, worker.process.0];
                // SAFETY: All three handles are valid kernel handles.
                let wait = unsafe { WaitForMultipleObjects(&handles, false, 2000) };
                if wait == WAIT_OBJECT_0 {
                    // Stop requested: terminate the worker tree and wait for it to
                    // release image handles before reporting SERVICE_STOPPED to SCM.
                    if let Some(worker) = child.take() {
                        worker.terminate();
                    }
                    break;
                } else if wait == WAIT_EVENT(WAIT_OBJECT_0.0 + 2) {
                    // Worker exited unexpectedly; dropping it closes the job and
                    // kills anything it left behind. Wait briefly before restarting.
                    append_service_log(&cfg.data_dir, "worker process exited; restarting in 1.5s");
                    child = None;
                    // SAFETY: `stop_h` is valid.
                    let w = unsafe { WaitForMultipleObjects(&[stop_h], false, 1500) };
                    if w == WAIT_OBJECT_0 {
                        break;
                    }
                }
            } else {
                // No active console session yet; sleep at 0% CPU.
                // SAFETY: Both handles are valid.
                let wait = unsafe { WaitForMultipleObjects(&[stop_h, sess_h], false, 1500) };
                if wait == WAIT_OBJECT_0 {
                    break;
                }
            }
        }
    }

    fn find_winlogon_pid(session_id: u32) -> Option<u32> {
        // SAFETY: Standard Toolhelp process snapshot.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let _snap = OwnedHandle(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
        if unsafe { Process32FirstW(snap, &mut entry) }.is_err() {
            return None;
        }
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if name.eq_ignore_ascii_case("winlogon.exe") {
                let mut proc_session = 0u32;
                // SAFETY: `proc_session` is a live writable u32.
                if unsafe { ProcessIdToSessionId(entry.th32ProcessID, &mut proc_session) }.is_ok()
                    && proc_session == session_id
                {
                    return Some(entry.th32ProcessID);
                }
            }
            // SAFETY: `snap` is valid and `entry` was initialized by Process32FirstW.
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
        None
    }

    fn duplicate_system_token_for_session(session_id: u32) -> Result<OwnedHandle> {
        // Primary path (Windows 10/11 safe even with PPL): duplicate this
        // LocalSystem service's own token and retarget its TokenSessionId to
        // the active interactive console session.
        let mut self_token = HANDLE::default();
        // SAFETY: GetCurrentProcess is a pseudo-handle; `self_token` is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut self_token) }
            .is_ok()
        {
            let _self_guard = OwnedHandle(self_token);
            let mut primary = HANDLE::default();
            // SAFETY: Duplicating our own LocalSystem token into a primary token.
            if unsafe {
                DuplicateTokenEx(
                    self_token,
                    TOKEN_ALL_ACCESS,
                    None,
                    SecurityImpersonation,
                    TokenPrimary,
                    &mut primary,
                )
            }
            .is_ok()
            {
                let primary_guard = OwnedHandle(primary);
                // SAFETY: `primary` is a fresh primary SYSTEM token; retarget to `session_id`.
                if unsafe {
                    SetTokenInformation(
                        primary_guard.0,
                        TokenSessionId,
                        std::ptr::from_ref(&session_id).cast(),
                        std::mem::size_of::<u32>() as u32,
                    )
                }
                .is_ok()
                {
                    return Ok(primary_guard);
                }
            }
        }

        // Fallback path (RustDesk style): duplicate `winlogon.exe`'s token in `session_id`.
        let pid = find_winlogon_pid(session_id)
            .ok_or_else(|| anyhow!("winlogon.exe not found in console session {session_id}"))?;
        // SAFETY: Running as LocalSystem with access to winlogon.
        let proc_h = unsafe {
            OpenProcess(PROCESS_ALL_ACCESS, false, pid)
                .or_else(|_| OpenProcess(PROCESS_QUERY_INFORMATION, false, pid))
        }
        .context("OpenProcess(winlogon.exe) failed")?;
        let _proc_guard = OwnedHandle(proc_h);

        let mut raw_token = HANDLE::default();
        // SAFETY: `proc_h` is valid and `raw_token` is a live out slot.
        unsafe { OpenProcessToken(proc_h, TOKEN_ALL_ACCESS, &mut raw_token) }
            .context("OpenProcessToken(winlogon.exe) failed")?;
        let _raw_token_guard = OwnedHandle(raw_token);

        let mut primary_token = HANDLE::default();
        // SAFETY: `raw_token` is valid; duplicating as a primary token for CreateProcessAsUserW.
        unsafe {
            DuplicateTokenEx(
                raw_token,
                TOKEN_ALL_ACCESS,
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut primary_token,
            )
        }
        .context("DuplicateTokenEx(winlogon) failed")?;
        let primary_guard = OwnedHandle(primary_token);

        // SAFETY: Ensure the primary token explicitly targets `session_id`.
        let _ = unsafe {
            SetTokenInformation(
                primary_guard.0,
                TokenSessionId,
                std::ptr::from_ref(&session_id).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        Ok(primary_guard)
    }

    fn launch_in_session(cfg: &ServiceConfig, session_id: u32) -> Result<Worker> {
        let primary_token_guard = duplicate_system_token_for_session(session_id)?;

        let exe = std::env::current_exe().context("resolve current executable path")?;
        let log_file = cfg.data_dir.join("gliff-win.log");
        let mut cmdline = format!(
            "\"{}\" --ssh {} --data-dir {} --log-file {}",
            exe.display(),
            quote_win_arg(&cfg.ssh_addr),
            quote_win_arg(&cfg.data_dir.to_string_lossy()),
            quote_win_arg(&log_file.to_string_lossy())
        );
        if !cfg.prompt_new_keys {
            cmdline.push_str(" --no-prompt-new-keys");
        }
        let mut cmdline_w = to_wide(&cmdline);
        let mut desktop_w = to_wide(r"winsta0\default");

        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
            dwFlags: STARTF_USESHOWWINDOW,
            wShowWindow: SW_HIDE.0 as u16,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // Start suspended so the worker joins its Job Object before it can
        // start any child process of its own.
        // SAFETY: `primary_token`, `cmdline_w`, `desktop_w`, `si`, and `pi` are all valid.
        unsafe {
            CreateProcessAsUserW(
                Some(primary_token_guard.0),
                PCWSTR::null(),
                Some(PWSTR(cmdline_w.as_mut_ptr())),
                None,
                None,
                false,
                DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_SUSPENDED,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        }
        .context("CreateProcessAsUserW failed")?;
        let process = OwnedHandle(pi.hProcess);
        let thread = OwnedHandle(pi.hThread);

        let job = match create_kill_on_close_job().and_then(|job| {
            // SAFETY: `job.0` is a valid job handle and `process.0` our suspended child,
            // opened with PROCESS_ALL_ACCESS by CreateProcessAsUserW.
            unsafe { AssignProcessToJobObject(job.0, process.0) }
                .context("AssignProcessToJobObject failed")?;
            Ok(job)
        }) {
            Ok(job) => Some(job),
            Err(e) => {
                append_service_log(
                    &cfg.data_dir,
                    &format!(
                        "warning: running the worker without a kill-on-close Job Object: {e:#}"
                    ),
                );
                None
            }
        };

        // SAFETY: `thread.0` is the suspended initial thread of our child.
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            let err = windows::core::Error::from_win32();
            // SAFETY: Terminating our own child that never started running.
            let _ = unsafe { TerminateProcess(process.0, 1) };
            return Err(err).context("ResumeThread failed");
        }
        Ok(Worker {
            process,
            _job: job,
            session: session_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::data_dir_policy::{
        bin_entry_kind, data_dir_entry_kind, is_dacl_sddl_restricted_to_trusted,
        is_trusted_owner_sid, validate_data_dir_entries, validate_data_dir_location,
        validate_hardenable_data_dir, EntryKind, NormPath, ProtectedRoots,
    };
    use super::*;

    /// Roots as a Windows host with user `bob` reports them.
    fn windows_roots() -> ProtectedRoots {
        let p = |s: &str| NormPath::parse(s).unwrap();
        ProtectedRoots {
            exact_or_above: vec![
                ("%ProgramData%".into(), p(r"C:\ProgramData")),
                ("%SystemRoot%".into(), p(r"C:\Windows")),
                ("%USERPROFILE%".into(), p(r"C:\Users\bob")),
                ("%LOCALAPPDATA%".into(), p(r"C:\Users\bob\AppData\Local")),
                ("%ProgramFiles%".into(), p(r"C:\Program Files")),
                (r"%SystemDrive%\Users".into(), p(r"C:\Users")),
            ],
            at_or_below: vec![("%SystemRoot%".into(), p(r"C:\Windows"))],
        }
    }

    #[test]
    fn data_dir_location_refuses_roots_and_system_dirs() {
        let roots = windows_roots();
        for bad in [
            r"C:\",
            "c:/",
            r"D:\",
            r"\\?\C:\",
            r"\\server\share",
            r"\\server\share\",
            r"C:\ProgramData",
            r"C:\ProgramData\",
            r"c:\programdata",
            r"C:\PROGRAMDATA.",
            r"C:\ProgramData. .",
            r"\\?\C:\ProgramData",
            r"C:\Users",
            r"C:\Users\bob",
            r"C:\Users\bob\AppData",
            r"C:\Users\bob\AppData\Local",
            r"C:\Windows",
            r"C:\Windows\System32\gliff-win",
            r"C:\Program Files",
            // Relative, drive-relative, device, and dot-dot paths.
            "gliff-win",
            r"C:gliff-win",
            r"..\gliff-win",
            r"C:\ProgramData\..\Windows",
            r"C:\ProgramData\.\gliff-win",
            r"\\.\C:\gliff-win",
        ] {
            assert!(
                validate_data_dir_location(Path::new(bad), &roots).is_err(),
                "{bad} must be refused"
            );
        }
        for good in [
            r"C:\ProgramData\gliff-win",
            r"c:/programdata/gliff-win/",
            r"\\?\C:\ProgramData\gliff-win",
            r"D:\gliff",
            r"C:\Users\bob\AppData\Local\gliff-win",
            r"\\server\share\gliff-win",
        ] {
            validate_data_dir_location(Path::new(good), &roots)
                .unwrap_or_else(|e| panic!("{good} must be accepted: {e:#}"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn data_dir_location_refuses_unix_root_and_home() {
        let roots = ProtectedRoots {
            exact_or_above: vec![("%HOME%".into(), NormPath::parse("/home/bob").unwrap())],
            at_or_below: Vec::new(),
        };
        for bad in [
            "/",
            "//",
            "/home",
            "/home/bob",
            "/home/bob/",
            "relative/dir",
        ] {
            assert!(
                validate_data_dir_location(Path::new(bad), &roots).is_err(),
                "{bad} must be refused"
            );
        }
        validate_data_dir_location(Path::new("/var/lib/gliff-win"), &roots).unwrap();
        validate_data_dir_location(Path::new("/home/bob/gliff-win"), &roots).unwrap();
        // The real environment refuses `/` too.
        assert!(validate_hardenable_data_dir(Path::new("/")).is_err());
    }

    #[test]
    fn data_dir_entries_are_classified_by_allowlist() {
        for name in [
            "authorized_keys",
            "ssh_host_ed25519_key",
            "cua.json",
            ".cua-endpoint",
            "install.log",
            "service.log",
            "gliff-win.log",
            ".cua.json.tmp-1234-0",
            ".cua-endpoint.tmp-1234-7",
            "AUTHORIZED_KEYS",
        ] {
            assert_eq!(data_dir_entry_kind(name), Some(EntryKind::File), "{name}");
        }
        assert_eq!(data_dir_entry_kind("bin"), Some(EntryKind::Dir));
        for name in [
            "notes.txt",
            "authorized_keys2",
            "ssh_host_ed25519_key.pub",
            "cua.sock",
            "desktop.ini",
            "gliff-win.exe",
            "logs",
            "",
        ] {
            assert_eq!(data_dir_entry_kind(name), None, "{name}");
        }
        for name in [
            "cua-driver.exe",
            "cua-driver-uia.exe",
            "cua-driver.sha256",
            ".cua-driver.exe.tmp-99-1",
        ] {
            assert_eq!(bin_entry_kind(name), Some(EntryKind::File), "{name}");
        }
        for name in ["evil.dll", "version.dll", "bin", "driver.exe", ""] {
            assert_eq!(bin_entry_kind(name), None, "{name}");
        }
    }

    #[test]
    fn trusted_owner_sids_include_domain_and_enterprise_admins() {
        assert!(is_trusted_owner_sid("S-1-5-18"));
        assert!(is_trusted_owner_sid("S-1-5-32-544"));
        assert!(is_trusted_owner_sid(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        ));
        assert!(is_trusted_owner_sid(
            "S-1-5-21-1004336348-1177238915-682003330-512"
        ));
        assert!(is_trusted_owner_sid(
            "S-1-5-21-1004336348-1177238915-682003330-519"
        ));
        assert!(is_trusted_owner_sid(
            "s-1-5-21-1004336348-1177238915-682003330-512"
        ));
        for sid in [
            "S-1-5-32-545",
            "S-1-5-11",
            "S-1-1-0",
            "S-1-5-21-1004336348-1177238915-682003330-1001",
            "S-1-5-21-1004336348-1177238915-682003330-513",
            "S-1-5-21-1004336348-1177238915-682003330-500",
            "S-1-5-21-1004336348-1177238915-512",
            "S-1-5-21-1004336348-1177238915-682003330-1-512",
            "S-1-5-21-abc-1177238915-682003330-512",
            "S-1-5-19",
            "S-1-5-20",
            "",
        ] {
            assert!(!is_trusted_owner_sid(sid), "{sid}");
        }
    }

    #[test]
    fn dacl_sddl_check_requires_protected_admin_only_aces() {
        for good in [
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;DA)(A;OICI;FA;;;EA)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1004336348-1177238915-682003330-512)",
            "D:P(D;;FA;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        ] {
            assert!(
                is_dacl_sddl_restricted_to_trusted(good),
                "{good} must be accepted as protected"
            );
        }
        for bad in [
            // Missing P (inherits from %ProgramData% -> Users can create files).
            "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            // Non-admin trustee granted access.
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;AU)",
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1004336348-1177238915-682003330-1001)",
            // Conditional/object/malformed ACEs or empty DACLs.
            "D:P",
            "D:P(D;;FA;;;WD)",
            "D:P(XA;OICI;FA;;;BA;true)",
            "D:P(A;OICI;FA;;;SY)trailing",
            "",
        ] {
            assert!(
                !is_dacl_sddl_restricted_to_trusted(bad),
                "{bad} must NOT be accepted as protected"
            );
        }
    }

    #[test]
    fn forwarded_key_validation_rejects_quotes_newlines_and_invalid_keys() {
        let valid =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap()
                .public_key()
                .to_openssh()
                .unwrap();
        validate_forwarded_key(&valid).unwrap();
        // Benign trailing whitespace/CRLF from reading a `.pub` file is trimmed before forwarding.
        validate_forwarded_key(&format!("{valid}\r\n")).unwrap();
        assert!(validate_forwarded_key("").is_err());
        assert!(validate_forwarded_key("   ").is_err());
        assert!(validate_forwarded_key("not-a-valid-key").is_err());
        assert!(validate_forwarded_key(&format!("{valid} \"bad\"")).is_err());
        assert!(validate_forwarded_key(&format!("{valid}\n{valid}")).is_err());
        assert!(validate_forwarded_key(&format!("{valid}\rfoo")).is_err());
        assert!(validate_forwarded_key(&format!("{valid}\0")).is_err());
    }

    #[test]
    fn data_dir_entries_accept_only_gliff_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gliff-win");

        // A missing directory is created later, protected from the start.
        validate_data_dir_entries(&dir).unwrap();

        std::fs::create_dir(&dir).unwrap();
        validate_data_dir_entries(&dir).unwrap();
        for name in [
            "authorized_keys",
            "ssh_host_ed25519_key",
            "cua.json",
            ".cua-endpoint",
            "install.log",
            "gliff-win.log",
            ".cua.json.tmp-1-0",
        ] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        std::fs::create_dir(dir.join("bin")).unwrap();
        for name in ["cua-driver.exe", "cua-driver-uia.exe", "cua-driver.sha256"] {
            std::fs::write(dir.join("bin").join(name), b"x").unwrap();
        }
        validate_data_dir_entries(&dir).unwrap();
        // A dedicated directory under the temp dir passes the location rules too.
        validate_hardenable_data_dir(&dir).unwrap();

        // An unknown file at the top is refused and named in the error.
        std::fs::write(dir.join("notes.txt"), b"x").unwrap();
        let err = format!("{:#}", validate_data_dir_entries(&dir).unwrap_err());
        assert!(err.contains("notes.txt"), "{err}");
        std::fs::remove_file(dir.join("notes.txt")).unwrap();

        // So is an unknown file or a subdirectory in bin.
        std::fs::write(dir.join("bin").join("version.dll"), b"x").unwrap();
        assert!(validate_data_dir_entries(&dir).is_err());
        std::fs::remove_file(dir.join("bin").join("version.dll")).unwrap();
        std::fs::create_dir(dir.join("bin").join("cua-nested")).unwrap();
        assert!(validate_data_dir_entries(&dir).is_err());
        std::fs::remove_dir(dir.join("bin").join("cua-nested")).unwrap();

        // A known name of the wrong type is refused.
        std::fs::remove_file(dir.join("cua.json")).unwrap();
        std::fs::create_dir(dir.join("cua.json")).unwrap();
        assert!(validate_data_dir_entries(&dir).is_err());
        std::fs::remove_dir(dir.join("cua.json")).unwrap();
        validate_data_dir_entries(&dir).unwrap();

        // A data directory that is a regular file is refused.
        let file = tmp.path().join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        assert!(validate_data_dir_entries(&file).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn data_dir_links_are_left_to_the_quarantine() {
        // Every link points inside the temp dir, never at a real host path.
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("unrelated.txt"), b"x").unwrap();

        // A data directory that is a link is not listed through the link;
        // the hardening quarantines it after checking it with no-follow handles.
        let link_dir = tmp.path().join("linked-gliff-win");
        std::os::unix::fs::symlink(&target, &link_dir).unwrap();
        validate_data_dir_entries(&link_dir).unwrap();

        // A link under an allowed name passes the name check (and is then
        // quarantined); one under an unknown name is refused outright.
        let dir = tmp.path().join("gliff-win");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(target.join("unrelated.txt"), dir.join("cua.json")).unwrap();
        validate_data_dir_entries(&dir).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("elsewhere")).unwrap();
        assert!(validate_data_dir_entries(&dir).is_err());
        // `bin` as a link is never descended into.
        std::fs::remove_file(dir.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("bin")).unwrap();
        validate_data_dir_entries(&dir).unwrap();
    }

    #[test]
    fn quote_win_arg_survives_backslashes_and_quotes() {
        assert_eq!(quote_win_arg(""), r#""""#);
        assert_eq!(quote_win_arg("0.0.0.0:2222"), r#""0.0.0.0:2222""#);
        assert_eq!(
            quote_win_arg(r"C:\Program Files\gliff"),
            r#""C:\Program Files\gliff""#
        );
        // A trailing backslash is doubled so it does not escape the closing quote.
        assert_eq!(quote_win_arg(r"C:\data\"), r#""C:\data\\""#);
        assert_eq!(quote_win_arg(r"C:\data\\"), r#""C:\data\\\\""#);
        // Embedded quotes are escaped, with the backslashes before them doubled.
        assert_eq!(quote_win_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_win_arg(r#"a\"b"#), r#""a\\\"b""#);
        // Backslashes elsewhere stay literal.
        assert_eq!(quote_win_arg(r"\\server\share"), r#""\\server\share""#);
    }

    #[test]
    fn atomic_replace_handles_fresh_upgrade_and_rollback() {
        let dir = std::env::temp_dir().join(format!("gliff-win-svc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let staged = dir.join("gliff-win.exe.new");
        let target = dir.join("gliff-win.exe");
        let backup = dir.join("gliff-win.exe.old");

        // Fresh install (no existing target).
        std::fs::write(&staged, b"v1").unwrap();
        replace_binary_atomically(&staged, &target, &backup, Duration::from_secs(1)).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v1");
        assert!(!staged.exists());
        assert!(!backup.exists());

        // Upgrade over existing binary (cleans up backup).
        std::fs::write(&staged, b"v2").unwrap();
        replace_binary_atomically(&staged, &target, &backup, Duration::from_secs(1)).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v2");
        assert!(!staged.exists());
        assert!(!backup.exists());

        // Failure with missing staged binary preserves existing target via rollback.
        let err = replace_binary_atomically(&staged, &target, &backup, Duration::from_millis(50));
        assert!(err.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"v2");
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
