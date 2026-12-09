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

#[cfg(not(windows))]
pub fn install(
    _ssh_addr: &str,
    _data_dir: Option<&Path>,
    _prompt_new_keys: bool,
    _cua: &crate::cua::CuaSettings,
) -> Result<()> {
    anyhow::bail!("--install is only supported on Windows")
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
pub use win::{install, run_service, uninstall};

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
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
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        DuplicateTokenEx, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, InitializeAcl,
        SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, ACL,
        ACL_REVISION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_ALL_ACCESS,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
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

    use super::quote_win_arg;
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
    /// ACEs from reaching it. The owner becomes Administrators, so a standard
    /// user who pre-created the directory loses the owner's implicit right to
    /// rewrite the DACL.
    const DATA_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;

    /// A security descriptor allocated by
    /// `ConvertStringSecurityDescriptorToSecurityDescriptorW`, freed with `LocalFree`.
    struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                // SAFETY: The descriptor was allocated with LocalAlloc by
                // ConvertStringSecurityDescriptorToSecurityDescriptorW and is freed once.
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
            }
        }
    }

    /// Open `path` itself (never a reparse point's target) for changing its
    /// owner and DACL, and return it with its attributes.
    fn open_for_acl(path: &Path) -> Result<(std::fs::File, std::fs::Metadata)> {
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .with_context(|| format!("open {} to change its permissions", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!(
                "{} is a symbolic link, junction, or other reparse point; refusing to trust it \
                 (remove it and run --install again)",
                path.display()
            );
        }
        Ok((file, meta))
    }

    /// Restrict `dir` (created if missing) to `SYSTEM` and Administrators.
    ///
    /// The directory and everything below it get Administrators as owner;
    /// the directory gets the protected [`DATA_DIR_SDDL`] DACL and every
    /// entry below it loses its explicit ACEs and inherits that DACL, so no
    /// file a standard user planted earlier (an `authorized_keys`, a
    /// `bin\cua-driver.exe`) stays writable by them. Each object is changed
    /// through a handle opened on the object itself, and the walk refuses
    /// any symbolic link, junction, or other reparse point instead of
    /// following it.
    fn harden_data_dir_acl(dir: &Path) -> Result<()> {
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                bail!(
                    "{} is a symbolic link, junction, or other reparse point; refusing to use it \
                     as the data directory",
                    dir.display()
                );
            }
        }
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        // Refuse a planted link anywhere below before setting the DACL, whose
        // inheritance propagation walks the existing children.
        ensure_no_reparse_points(dir)?;

        let sddl_w = to_wide(DATA_DIR_SDDL);
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `raw_sd` is a live out slot; the
        // returned descriptor is owned (and LocalFree'd) by `LocalSecurityDescriptor`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut raw_sd,
                None,
            )
        }
        .context("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")?;
        let sd = LocalSecurityDescriptor(raw_sd);

        let mut owner = PSID::default();
        let mut owner_defaulted = windows::core::BOOL::default();
        // SAFETY: `sd.0` is a valid self-relative descriptor; the out pointers are live.
        unsafe { GetSecurityDescriptorOwner(sd.0, &mut owner, &mut owner_defaulted) }
            .context("GetSecurityDescriptorOwner failed")?;
        let mut dacl_present = windows::core::BOOL::default();
        let mut dacl_defaulted = windows::core::BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: `sd.0` is a valid self-relative descriptor; the out pointers are live.
        unsafe {
            GetSecurityDescriptorDacl(sd.0, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        }
        .context("GetSecurityDescriptorDacl failed")?;
        if !dacl_present.as_bool() || dacl.is_null() || owner.0.is_null() {
            bail!("the data directory security descriptor has no owner or DACL");
        }

        let (root, meta) = open_for_acl(dir)?;
        if !meta.is_dir() {
            bail!("{} is not a directory", dir.display());
        }
        // SAFETY: `root` is an open handle with WRITE_DAC | WRITE_OWNER; `owner` and `dacl`
        // point into `sd`, which outlives the call. Setting the DACL propagates its
        // inheritable ACEs to the existing children.
        unsafe {
            SetSecurityInfo(
                HANDLE(root.as_raw_handle()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(owner),
                None,
                Some(dacl.cast_const()),
                None,
            )
        }
        .ok()
        .with_context(|| format!("SetSecurityInfo({}) failed", dir.display()))?;
        drop(root);

        // An empty explicit DACL: with UNPROTECTED_DACL_SECURITY_INFORMATION each
        // child keeps only the ACEs it inherits from the directory above.
        // `InitializeAcl` needs a DWORD-aligned buffer.
        let mut empty_acl = [0u32; 2];
        let empty_acl_ptr = empty_acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: `empty_acl` is 8 bytes (`size_of::<ACL>()`), DWORD-aligned, and writable.
        unsafe {
            InitializeAcl(
                empty_acl_ptr,
                std::mem::size_of::<ACL>() as u32,
                ACL_REVISION,
            )
        }
        .context("InitializeAcl failed")?;
        reset_children_acl(dir, owner, empty_acl_ptr.cast_const())
    }

    /// Fail if any entry below `dir` is a symbolic link, junction, or other
    /// reparse point; never descends into one.
    fn ensure_no_reparse_points(dir: &Path) -> Result<()> {
        let entries = std::fs::read_dir(dir).with_context(|| format!("list {}", dir.display()))?;
        for entry in entries {
            let path = entry
                .with_context(|| format!("list {}", dir.display()))?
                .path();
            let meta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("stat {}", path.display()))?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                bail!(
                    "{} is a symbolic link, junction, or other reparse point; refusing to trust \
                     the data directory (remove it and run --install again)",
                    path.display()
                );
            }
            if meta.is_dir() {
                ensure_no_reparse_points(&path)?;
            }
        }
        Ok(())
    }

    /// Give every entry below `dir` the owner `owner` and only inherited ACEs,
    /// depth first, without following reparse points.
    fn reset_children_acl(dir: &Path, owner: PSID, empty_acl: *const ACL) -> Result<()> {
        let entries = std::fs::read_dir(dir).with_context(|| format!("list {}", dir.display()))?;
        for entry in entries {
            let path = entry
                .with_context(|| format!("list {}", dir.display()))?
                .path();
            let (file, meta) = open_for_acl(&path)?;
            // SAFETY: `file` is an open handle with WRITE_DAC | WRITE_OWNER; `owner` points
            // into the caller's live security descriptor and `empty_acl` to its live,
            // initialized empty ACL.
            unsafe {
                SetSecurityInfo(
                    HANDLE(file.as_raw_handle()),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                        | UNPROTECTED_DACL_SECURITY_INFORMATION,
                    Some(owner),
                    None,
                    Some(empty_acl),
                    None,
                )
            }
            .ok()
            .with_context(|| format!("SetSecurityInfo({}) failed", path.display()))?;
            drop(file);
            if meta.is_dir() {
                reset_children_acl(&path, owner, empty_acl)?;
            }
        }
        Ok(())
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
            append_install_log(
                &self.data_dir,
                &format!("upgrade failed; rolled back and restarted previous service: {restarted}"),
            );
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
    ) -> Result<()> {
        if !is_elevated() {
            let mut args = format!("--install --ssh {}", quote_win_arg(ssh_addr));
            if let Some(d) = data_dir {
                args.push_str(" --data-dir ");
                args.push_str(&quote_win_arg(&d.to_string_lossy()));
            }
            if !prompt_new_keys {
                args.push_str(" --no-prompt-new-keys");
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
        // Lock the data directory down before anything (even the install log)
        // is written into it: the service runs as SYSTEM and trusts the SSH
        // keys, `cua.json`, and `bin\cua-driver.exe` it finds there.
        harden_data_dir_acl(&data_dir).with_context(|| {
            format!(
                "securing {} (Administrators and SYSTEM only)",
                data_dir.display()
            )
        })?;
        append_install_log(
            &data_dir,
            &format!(
                "starting --install v{} (ssh={ssh_addr}, prompt_new_keys={prompt_new_keys})",
                env!("CARGO_PKG_VERSION")
            ),
        );
        // The server re-reads `cua.json` on every CUA request, so applying the
        // CUA settings after the service starts takes effect immediately.
        let res = install_elevated(ssh_addr, &data_dir, prompt_new_keys)
            .and_then(|()| install_cua(&data_dir, cua));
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
        res
    }

    /// Apply `--allow-cua` / `--disable-cua` / `--cua-permission-mode` /
    /// `--install-cua` to the service's data directory.
    fn install_cua(data_dir: &Path, cua: &CuaSettings) -> Result<()> {
        if !cua.is_requested() {
            return Ok(());
        }
        append_install_log(
            data_dir,
            &format!("applying CUA settings: {}", cua.to_args()),
        );
        crate::cua::apply_blocking(data_dir, cua)
            .context("the GliffWin service is installed, but applying the CUA settings failed")
    }

    fn install_elevated(ssh_addr: &str, data_dir: &Path, prompt_new_keys: bool) -> Result<()> {
        let current_exe = std::env::current_exe().context("resolve current executable path")?;
        let target_exe = program_files_exe();
        let staged_exe = target_exe.with_extension("exe.new");
        let backup_exe = target_exe.with_extension("exe.old");
        migrate_keys_to_system_dir(data_dir)?;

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
        if stopped_existing || killed > 0 {
            // Brief settle time so Windows releases executable image mappings.
            std::thread::sleep(Duration::from_millis(250));
        }

        // 3. Atomically swap `gliff-win.exe.new` -> `gliff-win.exe` (rename-swap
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
        // Re-apply the SYSTEM + Administrators-only DACL on every start, before
        // the worker reads keys or launches cua-driver from the data directory.
        // A failure is logged rather than fatal so remote access stays up; the
        // install already refused an unsafe directory.
        let harden_err = harden_data_dir_acl(&cfg.data_dir).err();
        set_status(SERVICE_RUNNING, NO_ERROR.0);
        if let Some(e) = harden_err {
            append_service_log(
                &cfg.data_dir,
                &format!("warning: securing the data directory failed: {e:#}"),
            );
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
                if name.eq_ignore_ascii_case("gliff-win.exe") {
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
    use super::*;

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
