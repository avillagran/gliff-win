//! Computer-use agent (CUA) integration on top of the shared `gliff-cua` crate.
//!
//! The host opt-in lives in `cua.json` next to the SSH keys (by default
//! `C:\ProgramData\gliff-win\cua.json`) and the managed driver in
//! `bin\cua-driver.exe` under the same directory. The SSH server hands
//! `--cua-status`, `--cua-install`, `--cua-stop`, and `--cua-mcp` exec requests
//! to one shared [`CuaManager`]; the CLI flags below only edit the config and
//! install the driver.
//!
//! Because the `GliffWin` service launches the server inside the interactive
//! console session (Session 1+), the driver daemon it spawns sees the real
//! desktop, unlike a process started by Windows OpenSSH in Session 0.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use gliff_cua::{CuaManager, CuaPaths, CuaStatus, HostOptions, PermissionMode};

use crate::platform::system_data_dir;

/// CUA settings requested on the command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CuaSettings {
    /// `--allow-cua`: persist `enabled = true`.
    pub allow: bool,
    /// `--disable-cua`: persist `enabled = false` and stop any running daemon.
    pub disable: bool,
    /// `--cua-permission-mode`: persist the driver permission mode.
    pub mode: Option<PermissionMode>,
    /// `--install-cua`: download and verify the official `cua-driver`.
    pub install_driver: bool,
}

impl CuaSettings {
    /// Whether any CUA flag was given.
    pub fn is_requested(&self) -> bool {
        self.allow || self.disable || self.mode.is_some() || self.install_driver
    }

    /// The flags again, for re-launching `gliff-win.exe --install` elevated.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn to_args(&self) -> String {
        let mut args = Vec::new();
        if self.allow {
            args.push("--allow-cua".to_owned());
        }
        if self.disable {
            args.push("--disable-cua".to_owned());
        }
        if let Some(mode) = self.mode {
            args.push(format!("--cua-permission-mode {mode}"));
        }
        if self.install_driver {
            args.push("--install-cua".to_owned());
        }
        args.join(" ")
    }
}

/// The directory holding `cua.json` and `bin\cua-driver.exe`: `--data-dir`
/// when given, else the machine-wide `%ProgramData%\gliff-win` the service uses.
pub fn data_dir(override_dir: Option<&Path>) -> PathBuf {
    override_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(system_data_dir)
}

/// The shared manager for a server or CLI run rooted at `data_dir`.
///
/// The `GliffWin` service runs the server as `SYSTEM`, so it is a privileged
/// host: `cua-driver.exe` is only taken from the managed install under
/// `data_dir` or from next to `gliff-win.exe`, never from `PATH` or from a
/// `driver_bin` that points anywhere else.
pub fn manager(data_dir: &Path) -> CuaManager {
    CuaManager::new(host_options(data_dir))
}

fn host_options(data_dir: &Path) -> HostOptions {
    let mut opts = HostOptions::new(CuaPaths::default_for_host(Some(data_dir)));
    opts.privileged_host = true;
    opts
}

/// Apply `settings` through `manager` and return one line per change made.
///
/// Config changes come first (so a disable takes effect even if the download
/// below fails); the driver install comes last.
pub async fn apply(manager: &CuaManager, settings: &CuaSettings) -> Result<Vec<String>> {
    let mut report = Vec::new();
    let config_file = manager.paths().config_file.display().to_string();
    if let Some(mode) = settings.mode {
        // `set_permission_mode` stops any running daemon when the mode changes
        // so the next session starts one in the new mode.
        manager
            .set_permission_mode(mode)
            .await
            .context("saving the CUA permission mode")?;
        report.push(format!("CUA permission mode set to {mode} ({config_file})"));
    }
    if settings.allow {
        manager
            .set_enabled(true)
            .await
            .context("enabling computer use")?;
        report.push(format!("CUA agent control enabled ({config_file})"));
    }
    if settings.disable {
        let before = manager.active_clients();
        manager
            .set_enabled(false)
            .await
            .context("disabling computer use")?;
        report.push(format!(
            "CUA agent control disabled and stopped ({config_file}, {before} local session(s) cut)"
        ));
    }
    if settings.install_driver {
        let result = manager
            .install(None)
            .await
            .context("installing cua-driver")?;
        report.push(format!(
            "{} at {} (sha256 {})",
            result.message, result.path, result.sha256
        ));
    }
    Ok(report)
}

/// Run [`apply`] for a CLI invocation on a private runtime, printing each change.
pub fn apply_blocking(data_dir: &Path, settings: &CuaSettings) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let manager = manager(data_dir);
    let report = rt.block_on(apply(&manager, settings)).with_context(|| {
        format!(
            "applying CUA settings in {} (an Administrator terminal is needed for the service's \
             data directory)",
            data_dir.display()
        )
    })?;
    for line in report {
        eprintln!("{line}");
    }
    Ok(())
}

/// Ensure `cua-driver.exe` + its `.sha256` manifest are installed during
/// `--install` when CUA is enabled and the driver is missing or lacks a valid
/// integrity manifest (e.g. upgrading from v0.2.4). Returns `Ok(Some(msg))`
/// when installed, `Ok(None)` when already valid or CUA is disabled.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn ensure_driver_blocking(data_dir: &Path) -> Result<Option<String>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let manager = manager(data_dir);
    rt.block_on(async {
        let status = manager.status().await;
        if !status.enabled || (status.installed && status.driver_version.is_some()) {
            return Ok(None);
        }
        let result = manager
            .install(None)
            .await
            .context("installing cua-driver")?;
        Ok(Some(format!(
            "{} at {} (sha256 {})",
            result.message, result.path, result.sha256
        )))
    })
}

/// Best-effort kill switch for `--uninstall`: cut every CUA session and stop
/// the driver daemons this process can reach.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn stop_blocking(data_dir: &Path) -> Result<gliff_cua::CuaStopResult> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(rt.block_on(manager(data_dir).stop()))
}

/// One-line CUA summary for `ssh winpc status`.
pub fn status_summary(status: &CuaStatus) -> String {
    let state = if status.enabled {
        "enabled"
    } else {
        "disabled"
    };
    let driver = match (&status.driver_version, status.installed) {
        (Some(v), _) => format!("driver={v}"),
        (None, true) => "driver=installed".to_owned(),
        (None, false) => "driver=missing".to_owned(),
    };
    format!(
        "cua={state} (mode={}, active={}, running={}, {driver})",
        status.permission_mode, status.active_clients, status.running
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use gliff_cua::CuaConfig;

    /// A manager confined to `dir`, including the daemon endpoint, so a test
    /// can never reach a real driver daemon on this machine.
    fn isolated_manager(dir: &Path) -> CuaManager {
        CuaManager::new(HostOptions::new(CuaPaths {
            config_file: dir.join("cua.json"),
            managed_bin: dir.join("bin").join(gliff_cua::DRIVER_BIN_NAME),
            socket_path: dir.join("cua.sock"),
        }))
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn settings_round_trip_to_args() {
        assert!(!CuaSettings::default().is_requested());
        assert_eq!(CuaSettings::default().to_args(), "");
        let s = CuaSettings {
            allow: true,
            disable: false,
            mode: Some(PermissionMode::Unrestricted),
            install_driver: true,
        };
        assert!(s.is_requested());
        assert_eq!(
            s.to_args(),
            "--allow-cua --cua-permission-mode unrestricted --install-cua"
        );
        let d = CuaSettings {
            disable: true,
            ..Default::default()
        };
        assert!(d.is_requested());
        assert_eq!(d.to_args(), "--disable-cua");
    }

    #[test]
    fn data_dir_layout_matches_the_service() {
        let dir = Path::new("/srv/gliff-win");
        assert_eq!(data_dir(Some(dir)), dir);
        assert_eq!(data_dir(None), system_data_dir());
        let m = manager(dir);
        assert!(m.options().privileged_host);
        assert_eq!(m.paths().config_file, dir.join("cua.json"));
        assert_eq!(
            m.paths().managed_bin,
            dir.join("bin").join(gliff_cua::DRIVER_BIN_NAME)
        );
    }

    #[test]
    fn apply_persists_enable_mode_and_disable() {
        let tmp = tempfile::tempdir().unwrap();
        let m = isolated_manager(tmp.path());
        let cfg_path = tmp.path().join("cua.json");

        let report = rt()
            .block_on(apply(
                &m,
                &CuaSettings {
                    allow: true,
                    mode: Some(PermissionMode::Unrestricted),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(report.len(), 2);
        let cfg = CuaConfig::load(&cfg_path).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.permission_mode, PermissionMode::Unrestricted);

        let report = rt()
            .block_on(apply(
                &m,
                &CuaSettings {
                    disable: true,
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(report.len(), 1);
        let cfg = CuaConfig::load(&cfg_path).unwrap();
        assert!(!cfg.enabled);
        // The mode survives a disable.
        assert_eq!(cfg.permission_mode, PermissionMode::Unrestricted);
    }

    #[test]
    fn apply_with_nothing_requested_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let m = isolated_manager(tmp.path());
        let report = rt().block_on(apply(&m, &CuaSettings::default())).unwrap();
        assert!(report.is_empty());
        assert!(!tmp.path().join("cua.json").exists());
    }

    #[test]
    fn exec_stop_answers_without_a_daemon() {
        let tmp = tempfile::tempdir().unwrap();
        let m = isolated_manager(tmp.path());
        let cmd = gliff_cua::parse_exec_command("gliff-server --cua-stop").unwrap();
        let mut out = Vec::new();
        let code = rt()
            .block_on(m.handle_exec_command(cmd, tokio::io::empty(), &mut out))
            .unwrap();
        assert_eq!(code, gliff_cua::EXIT_OK);
        let stop: gliff_cua::CuaStopResult = json_line(&out);
        assert!(stop.ok);
        assert!(!stop.stopped_daemon);
        assert_eq!(stop.disconnected_clients, 0);
    }

    #[test]
    fn exec_mcp_refuses_while_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let m = isolated_manager(tmp.path());
        rt().block_on(m.set_enabled(false)).unwrap();
        let cmd = gliff_cua::parse_exec_command(
            r#""C:\Program Files\gliff-win\gliff-win.exe" --cua-mcp"#,
        )
        .unwrap();
        let err = rt()
            .block_on(m.handle_exec_command(cmd, tokio::io::empty(), tokio::io::sink()))
            .unwrap_err();
        assert_eq!(gliff_cua::exit_code_for(&err), gliff_cua::EXIT_DISABLED);
    }

    #[test]
    fn exec_install_refuses_while_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let m = isolated_manager(tmp.path());
        rt().block_on(m.set_enabled(false)).unwrap();
        let cmd = gliff_cua::parse_exec_command("--cua-install").unwrap();
        let mut out = Vec::new();
        let code = rt()
            .block_on(m.handle_exec_command(cmd, tokio::io::empty(), &mut out))
            .unwrap();
        assert_eq!(code, gliff_cua::EXIT_DISABLED);
        let resp: gliff_cua::CuaErrorResponse = json_line(&out);
        assert!(!resp.ok);
        assert_eq!(resp.code, "disabled");
    }

    fn json_line<T: serde::de::DeserializeOwned>(out: &[u8]) -> T {
        let text = std::str::from_utf8(out).unwrap();
        assert!(text.ends_with('\n') && text.trim_end().lines().count() == 1);
        serde_json::from_str(text.trim_end()).unwrap()
    }

    #[test]
    fn status_summary_shows_mode_and_clients() {
        let status = CuaStatus {
            enabled: true,
            installed: true,
            driver_path: Some(r"C:\ProgramData\gliff-win\bin\cua-driver.exe".into()),
            driver_version: Some("0.73.7".into()),
            running: true,
            permission_mode: PermissionMode::Unrestricted,
            active_clients: 2,
            os: "windows".into(),
            arch: "x86_64".into(),
            socket_path: r"\\.\pipe\gliff-cua".into(),
            notes: Vec::new(),
        };
        assert_eq!(
            status_summary(&status),
            "cua=enabled (mode=unrestricted, active=2, running=true, driver=0.73.7)"
        );
        let off = CuaStatus {
            enabled: false,
            installed: false,
            driver_path: None,
            driver_version: None,
            running: false,
            permission_mode: PermissionMode::Standard,
            active_clients: 0,
            ..status
        };
        assert_eq!(
            status_summary(&off),
            "cua=disabled (mode=standard, active=0, running=false, driver=missing)"
        );
    }
}
