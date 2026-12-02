//! Embedded SSH server (`russh`) so `gliff` on Linux connects directly to any
//! Windows machine with zero WSL, zero Windows OpenSSH Server, and zero
//! Session 0 isolation issues.
//!
//! Authentication is strictly SSH public-key (`authorized_keys`). Only `exec`
//! channels running `gliff-server` are accepted; interactive shells and port
//! forwarding are refused.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Config as SshConfig, Handler, Msg, Server, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, SshId};
use tokio::net::TcpListener;

use crate::capture::{list_monitors, parse_monitor_index};
use crate::platform::{data_dir, system_data_dir};
use crate::session;

/// Options for running the embedded SSH server.
#[derive(Debug, Clone)]
pub struct SshOptions {
    pub listen_addr: String,
    pub host_key_path: PathBuf,
    pub authorized_keys_paths: Vec<PathBuf>,
    pub base_session_cfg: session::Config,
}

impl SshOptions {
    pub fn default_host_key_path(override_dir: Option<&Path>) -> Result<PathBuf> {
        let dir = match override_dir {
            Some(d) => d.to_path_buf(),
            None => data_dir()?,
        };
        Ok(dir.join("ssh_host_ed25519_key"))
    }

    pub fn default_authorized_keys_paths(override_dir: Option<&Path>) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(d) = override_dir {
            paths.push(d.join("authorized_keys"));
        }
        let sys_auth = system_data_dir().join("authorized_keys");
        if !paths.contains(&sys_auth) {
            paths.push(sys_auth);
        }
        if let Ok(dir) = data_dir() {
            let p = dir.join("authorized_keys");
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        if let Some(home) = dirs::home_dir() {
            let p = home.join(".ssh").join("authorized_keys");
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        paths
    }
}

/// Append a public key line to `authorized_keys` (in `override_dir` or the
/// user data directory, and also `%ProgramData%\gliff-win` if writable).
pub fn add_authorized_key(line: &str, override_dir: Option<&Path>) -> Result<PathBuf> {
    let trimmed = line.trim();
    // Validate the key parses cleanly before saving it.
    let parsed: PublicKey = trimmed
        .parse()
        .context("invalid OpenSSH public key (expected e.g. 'ssh-ed25519 AAAA...')")?;
    let primary_dir = match override_dir {
        Some(d) => d.to_path_buf(),
        None => data_dir()?,
    };
    let primary_path = append_key_to_file(&primary_dir.join("authorized_keys"), trimmed, &parsed)?;
    // If the Windows service data dir already exists and we can write to it, keep it in sync.
    let sys_dir = system_data_dir();
    if sys_dir != primary_dir && sys_dir.exists() {
        let _ = append_key_to_file(&sys_dir.join("authorized_keys"), trimmed, &parsed);
    }
    Ok(primary_path)
}

fn append_key_to_file(path: &Path, trimmed: &str, parsed: &PublicKey) -> Result<PathBuf> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let already_present = existing
        .lines()
        .filter_map(|l| l.trim().parse::<PublicKey>().ok())
        .any(|k| k.key_data() == parsed.key_data());
    if !already_present {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        writeln!(f, "{trimmed}")?;
    }
    Ok(path.to_path_buf())
}

/// Load or generate the server's Ed25519 host key.
pub fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read host key {}", path.display()))?;
        return PrivateKey::from_openssh(&text)
            .with_context(|| format!("parse host key {}", path.display()));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .context("generate Ed25519 host key")?;
    let pem = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .context("encode host key")?;
    std::fs::write(path, pem.as_bytes())
        .with_context(|| format!("write host key {}", path.display()))?;
    tracing::info!(path = %path.display(), "generated new Ed25519 SSH host key");
    Ok(key)
}

/// Load all valid OpenSSH public keys from the configured `authorized_keys` files.
pub fn load_authorized_keys(paths: &[PathBuf]) -> Vec<PublicKey> {
    let mut keys = Vec::new();
    for path in paths {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.parse::<PublicKey>() {
                Ok(pk) => keys.push(pk),
                Err(e) => {
                    tracing::debug!(path = %path.display(), error = %e, "skipping unparseable authorized_keys line");
                }
            }
        }
    }
    keys
}

/// Run the embedded SSH server indefinitely, serving Gliff sessions over SSH `exec`.
pub async fn run(opts: SshOptions) -> Result<()> {
    let host_key = load_or_generate_host_key(&opts.host_key_path)?;
    let initial_keys = load_authorized_keys(&opts.authorized_keys_paths);
    if initial_keys.is_empty() {
        tracing::warn!(
            paths = ?opts.authorized_keys_paths,
            "no authorized SSH public keys found yet! Add your Linux ~/.ssh/id_ed25519.pub with `gliff-win --add-key \"...\"` (keys are reloaded on every connection)."
        );
    } else {
        tracing::info!(
            count = initial_keys.len(),
            "loaded authorized SSH public keys"
        );
    }

    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);

    let config = Arc::new(SshConfig {
        server_id: SshId::Standard("SSH-2.0-gliff_win".into()),
        methods,
        auth_rejection_time: Duration::from_millis(200),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        // Flow-control window sized for 60 fps 4:4:4 H.264 without wasting RAM.
        window_size: 2 * 1024 * 1024,
        maximum_packet_size: 32768,
        channel_buffer_size: 128,
        nodelay: true,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 4,
        ..Default::default()
    });

    let listener = TcpListener::bind(&opts.listen_addr)
        .await
        .with_context(|| format!("bind SSH listener on {}", opts.listen_addr))?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        %local_addr,
        "gliff-win embedded SSH server listening (connect from Linux with `gliff <host>`)"
    );

    let mut srv = GliffSshServer {
        authorized_keys_paths: Arc::new(opts.authorized_keys_paths),
        base_session_cfg: Arc::new(opts.base_session_cfg),
    };
    srv.run_on_socket(config, &listener).await?;
    Ok(())
}

struct GliffSshServer {
    authorized_keys_paths: Arc<Vec<PathBuf>>,
    base_session_cfg: Arc<session::Config>,
}

impl Server for GliffSshServer {
    type Handler = ClientHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        tracing::info!(?peer_addr, "incoming SSH connection");
        // Reload authorized_keys per connection so adding a key takes effect immediately.
        let authorized_keys = load_authorized_keys(&self.authorized_keys_paths);
        ClientHandler {
            peer_addr,
            auth_user: None,
            authorized_keys,
            base_session_cfg: self.base_session_cfg.clone(),
            channels: HashMap::new(),
        }
    }

    fn handle_session_error(&mut self, error: anyhow::Error) {
        tracing::debug!(error = %error, "SSH connection closed");
    }
}

struct ClientHandler {
    peer_addr: Option<SocketAddr>,
    auth_user: Option<String>,
    authorized_keys: Vec<PublicKey>,
    base_session_cfg: Arc<session::Config>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl ClientHandler {
    fn is_authorized(&self, key: &PublicKey) -> bool {
        self.authorized_keys
            .iter()
            .any(|k| k.key_data() == key.key_data())
    }
}

impl Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.is_authorized(public_key) {
            tracing::debug!(%user, peer = ?self.peer_addr, "offered key matched");
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if self.is_authorized(public_key) {
            tracing::info!(%user, peer = ?self.peer_addr, "SSH public key authenticated");
            self.auth_user = Some(user.to_owned());
            Ok(Auth::Accept)
        } else {
            tracing::warn!(%user, peer = ?self.peer_addr, "SSH public key rejected");
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.extended_data(
            channel,
            1,
            "gliff-win only serves Gliff sessions (connect with `gliff <host>`)\r\n",
        );
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmdline = String::from_utf8_lossy(data).to_string();
        tracing::info!(peer = ?self.peer_addr, user = ?self.auth_user, %cmdline, "SSH exec request");

        let Some(channel) = self.channels.remove(&channel_id) else {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        };

        // Convenience utilities:
        // - `ssh winpc status` prints PID, elevation (for Task Manager/UAC), and displays
        // - `ssh winpc displays` prints attached Windows displays
        let trimmed = cmdline.trim();
        if matches!(
            trimmed,
            "displays" | "monitors" | "--list-outputs" | "status"
        ) {
            session.channel_success(channel_id)?;
            let handle = session.handle();
            drop(channel);
            let mut text = String::new();
            if trimmed == "status" {
                let user = std::env::var("USERNAME").unwrap_or_else(|_| "unknown".into());
                text.push_str(&format!(
                    "gliff-win {} (pid={}, elevated={}, user={})\n",
                    env!("CARGO_PKG_VERSION"),
                    std::process::id(),
                    crate::platform::is_elevated(),
                    user,
                ));
            }
            let (out, code) = match list_monitors() {
                Ok(monitors) => {
                    for (idx, m) in monitors.iter().enumerate() {
                        let primary = if m.primary { " (primary)" } else { "" };
                        text.push_str(&format!(
                            "{} [{}]: {}x{} @ {:.0}% (origin {},{}){}\n",
                            m.name,
                            idx + 1,
                            m.width,
                            m.height,
                            m.scale * 100.0,
                            m.origin_x,
                            m.origin_y,
                            primary
                        ));
                    }
                    (text, 0)
                }
                Err(e) => {
                    text.push_str(&format!("gliff-win: {e:#}\n"));
                    (text, 1)
                }
            };
            let _ = handle.data(channel_id, out).await;
            let _ = handle.exit_status_request(channel_id, code).await;
            let _ = handle.eof(channel_id).await;
            let _ = handle.close(channel_id).await;
            return Ok(());
        }

        let mut cfg = (*self.base_session_cfg).clone();
        apply_exec_flags(&cmdline, &mut cfg);
        // When the client leaves `--output` unset or `auto` (the Gliff GUI `+`
        // tab default), allow selecting any monitor via SSH username: e.g.
        // `2@winpc`, `display2@winpc`, `3@winpc`, or `alice+2@winpc`.
        let output_is_auto = cfg
            .output
            .as_deref()
            .map(str::trim)
            .is_none_or(|o| o.is_empty() || o.eq_ignore_ascii_case("auto"));
        if output_is_auto {
            if let Some(user_output) = self.auth_user.as_deref().and_then(parse_user_output) {
                tracing::info!(user = ?self.auth_user, output = %user_output, "selecting monitor from SSH username");
                cfg.output = Some(user_output);
            }
        }

        session.channel_success(channel_id)?;

        let handle = session.handle();
        let stream = channel.into_stream();
        let (rd, wr) = tokio::io::split(stream);

        // Run each Gliff session on its own dedicated OS thread with a single-threaded
        // LocalSet runtime so D3D11/COM/Media Foundation stay cleanly thread-local.
        std::thread::Builder::new()
            .name("gliff-win-session".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!(error = %e, "failed to create session runtime");
                        return;
                    }
                };
                let _guard = rt.enter();
                let local = tokio::task::LocalSet::new();
                let res = local.block_on(&rt, async move {
                    let res = session::run(rd, wr, cfg).await;
                    // Drop the russh ChannelStream halves while still inside the Tokio runtime.
                    res
                });
                let exit_code = match res {
                    Ok(()) => 0,
                    Err(e) => {
                        tracing::error!(error = %format!("{e:#}"), "Gliff session ended with error");
                        let msg = format!("gliff-win: {e:#}\n");
                        let _ = rt.block_on(handle.extended_data(channel_id, 1, msg));
                        1
                    }
                };
                let _ = rt.block_on(handle.exit_status_request(channel_id, exit_code));
                let _ = rt.block_on(handle.eof(channel_id));
                let _ = rt.block_on(handle.close(channel_id));
            })
            .context("spawn session thread")?;

        Ok(())
    }
}

/// Parse optional `gliff-server` flags from the SSH `exec` command line
/// (e.g. `gliff-server --stdio --output DISPLAY2 --low-bandwidth`).
pub fn apply_exec_flags(cmdline: &str, cfg: &mut session::Config) {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "--low-bandwidth" => cfg.low_bandwidth = true,
            "--full-chroma" => cfg.full_chroma = true,
            "--output" => {
                if let Some(&val) = tokens.get(i + 1) {
                    cfg.output = Some(val.to_owned());
                    i += 1;
                }
            }
            "--video" => {
                if let Some(&val) = tokens.get(i + 1) {
                    cfg.video = gliff_sw::VideoMode::resolve(Some(val));
                    i += 1;
                }
            }
            "--bitrate" => {
                if let Some(&val) = tokens.get(i + 1) {
                    if let Ok(bps) = val.parse::<u32>() {
                        cfg.bitrate = Some(bps);
                    }
                    i += 1;
                }
            }
            arg if arg.starts_with("--output=") => {
                cfg.output = Some(arg["--output=".len()..].to_owned());
            }
            arg if arg.starts_with("--video=") => {
                cfg.video = gliff_sw::VideoMode::resolve(Some(&arg["--video=".len()..]));
            }
            arg if arg.starts_with("--bitrate=") => {
                if let Ok(bps) = arg["--bitrate=".len()..].parse::<u32>() {
                    cfg.bitrate = Some(bps);
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// Extract a monitor selector from an SSH username so users can connect to any
/// monitor directly from Gliff's `+` tab bar (e.g. `2@winpc`, `display2@winpc`,
/// `m3@winpc`, `monitor4@winpc`, or `alice+2@winpc`).
///
/// Regular usernames such as `alice` or `admin` return `None` (primary monitor).
pub fn parse_user_output(user: &str) -> Option<String> {
    let candidate = user
        .trim()
        .rsplit_once('+')
        .map(|(_, suffix)| suffix)
        .unwrap_or(user.trim());
    let upper = candidate.trim().to_ascii_uppercase();
    if upper == "PRIMARY" {
        return Some("primary".into());
    }
    if matches!(upper.as_str(), "ALL" | "BOTH" | "COMBINED") {
        return Some("all".into());
    }
    let idx = parse_monitor_index(&upper)?;
    Some(idx.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gliff_sw::VideoMode;

    #[test]
    fn parses_gliff_exec_flags() {
        let mut cfg = session::Config {
            output: None,
            low_bandwidth: false,
            bitrate: None,
            video: VideoMode::Gpu,
            full_chroma: false,
        };
        apply_exec_flags(
            "gliff-server --stdio --output DISPLAY2 --low-bandwidth --video cpu --bitrate 12000000",
            &mut cfg,
        );
        assert_eq!(cfg.output.as_deref(), Some("DISPLAY2"));
        assert!(cfg.low_bandwidth);
        assert_eq!(cfg.video, VideoMode::Cpu);
        assert_eq!(cfg.bitrate, Some(12_000_000));
    }

    #[test]
    fn parses_monitor_selector_from_ssh_username() {
        assert_eq!(parse_user_output("2").as_deref(), Some("2"));
        assert_eq!(parse_user_output("display2").as_deref(), Some("2"));
        assert_eq!(parse_user_output("DISPLAY3").as_deref(), Some("3"));
        assert_eq!(parse_user_output("m4").as_deref(), Some("4"));
        assert_eq!(parse_user_output("monitor2").as_deref(), Some("2"));
        assert_eq!(parse_user_output("alice+2").as_deref(), Some("2"));
        assert_eq!(parse_user_output("alice+display3").as_deref(), Some("3"));
        assert_eq!(parse_user_output("primary").as_deref(), Some("primary"));
        assert_eq!(parse_user_output("all").as_deref(), Some("all"));
        assert_eq!(parse_user_output("ALL").as_deref(), Some("all"));
        assert_eq!(parse_user_output("both").as_deref(), Some("all"));
        assert_eq!(parse_user_output("alice+all").as_deref(), Some("all"));
        assert_eq!(parse_user_output("alice"), None);
        assert_eq!(parse_user_output("admin"), None);
        assert_eq!(parse_user_output("0"), None);
    }
}
