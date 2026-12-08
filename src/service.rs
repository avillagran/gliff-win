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
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_DOES_NOT_EXIST, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_EVENT,
        WAIT_OBJECT_0,
    };
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
        TOKEN_ALL_ACCESS,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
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
        OpenProcessToken, SetEvent, TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
        CREATE_NO_WINDOW, DETACHED_PROCESS, PROCESS_ALL_ACCESS, PROCESS_INFORMATION,
        PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, STARTF_USESHOWWINDOW,
        STARTUPINFOW,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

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
            let mut args = format!("--install --ssh \"{ssh_addr}\"");
            if let Some(d) = data_dir {
                args.push_str(&format!(" --data-dir \"{}\"", d.display()));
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
            "\"{}\" --service --ssh \"{}\" --data-dir \"{}\"",
            installed_exe.display(),
            ssh_addr,
            data_dir.display()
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
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        set_status(SERVICE_RUNNING, NO_ERROR.0);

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

    fn supervise_console_worker(cfg: &ServiceConfig, stop_h: HANDLE, sess_h: HANDLE) {
        let mut child: Option<(OwnedHandle, u32)> = None;
        append_service_log(
            &cfg.data_dir,
            &format!("service started (ssh={})", cfg.ssh_addr),
        );

        loop {
            // SAFETY: WTSGetActiveConsoleSessionId has no preconditions.
            let active_session = unsafe { WTSGetActiveConsoleSessionId() };

            // Terminate child if the active console session switched.
            if let Some((proc_h, launched_session)) = &child {
                if *launched_session != active_session {
                    append_service_log(
                        &cfg.data_dir,
                        &format!("console session changed {launched_session} -> {active_session}"),
                    );
                    // SAFETY: Terminating our own child worker process on session switch.
                    let _ = unsafe { TerminateProcess(proc_h.0, 0) };
                    child = None;
                }
            }

            // Spawn child inside the active console session if not running.
            if child.is_none() && active_session != 0xFFFF_FFFF {
                match launch_in_session(cfg, active_session) {
                    Ok(proc_h) => {
                        append_service_log(
                            &cfg.data_dir,
                            &format!(
                                "launched elevated worker in console session {active_session}"
                            ),
                        );
                        child = Some((proc_h, active_session));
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

            if let Some((proc_h, _)) = &child {
                let handles = [stop_h, sess_h, proc_h.0];
                // SAFETY: All three handles are valid kernel handles.
                let wait = unsafe { WaitForMultipleObjects(&handles, false, 2000) };
                if wait == WAIT_OBJECT_0 {
                    // Stop requested: terminate worker and wait for it to release
                    // image handles before reporting SERVICE_STOPPED to SCM.
                    // SAFETY: Terminating and awaiting our own child worker on service stop.
                    let _ = unsafe { TerminateProcess(proc_h.0, 0) };
                    // SAFETY: `proc_h.0` is our live child process handle from CreateProcessAsUserW.
                    let _ = unsafe { WaitForSingleObject(proc_h.0, 2000) };
                    break;
                } else if wait == WAIT_EVENT(WAIT_OBJECT_0.0 + 2) {
                    // Child exited unexpectedly; wait briefly before restarting.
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

    fn launch_in_session(cfg: &ServiceConfig, session_id: u32) -> Result<OwnedHandle> {
        let primary_token_guard = duplicate_system_token_for_session(session_id)?;

        let exe = std::env::current_exe().context("resolve current executable path")?;
        let log_file = cfg.data_dir.join("gliff-win.log");
        let mut cmdline = format!(
            "\"{}\" --ssh \"{}\" --data-dir \"{}\" --log-file \"{}\"",
            exe.display(),
            cfg.ssh_addr,
            cfg.data_dir.display(),
            log_file.display()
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
        // SAFETY: `primary_token`, `cmdline_w`, `desktop_w`, `si`, and `pi` are all valid.
        unsafe {
            CreateProcessAsUserW(
                Some(primary_token_guard.0),
                PCWSTR::null(),
                Some(PWSTR(cmdline_w.as_mut_ptr())),
                None,
                None,
                false,
                DETACHED_PROCESS | CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        }
        .context("CreateProcessAsUserW failed")?;

        if !pi.hThread.is_invalid() && !pi.hThread.0.is_null() {
            // SAFETY: Close unused initial thread handle returned by CreateProcessAsUserW.
            let _ = unsafe { CloseHandle(pi.hThread) };
        }
        Ok(OwnedHandle(pi.hProcess))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
