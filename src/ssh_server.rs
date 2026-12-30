//! Embedded SSH server (`russh`) so `gliff` on Linux connects directly to any
//! Windows machine with zero WSL, zero Windows OpenSSH Server, and zero
//! Session 0 isolation issues.
//!
//! Authentication is strictly SSH public-key (`authorized_keys`). Only `exec`
//! channels running `gliff-server`, the CUA commands (`--cua-status`,
//! `--cua-install`, `--cua-stop`, `--cua-mcp`), and the `status`/`displays`
//! utilities are accepted; interactive shells and port forwarding are refused.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use gliff_cua::{CuaCommand, CuaManager};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as SshConfig, Handler, Msg, PublicKeyOffer, Server, Session,
    VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet, SshId};
use tokio::net::TcpListener;

use crate::capture::{list_monitors, parse_monitor_index};
use crate::platform::{self, data_dir, system_data_dir, PromptOutcome};
use crate::session;

/// How long the interactive Windows approval dialog stays open before auto-denying.
const KEY_PROMPT_TIMEOUT_SECS: u32 = 45;
/// Cooldown after a key is denied or times out so retries do not spam popups.
const KEY_DENY_COOLDOWN: Duration = Duration::from_secs(60);

/// Options for running the embedded SSH server.
#[derive(Clone)]
pub struct SshOptions {
    pub listen_addr: String,
    pub host_key_path: PathBuf,
    pub authorized_keys_paths: Vec<PathBuf>,
    pub prompt_new_keys: bool,
    pub base_session_cfg: session::Config,
    /// Shared computer-use agent state for the `--cua-*` exec commands.
    pub cua: CuaManager,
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
        if opts.prompt_new_keys {
            tracing::info!(
                paths = ?opts.authorized_keys_paths,
                "no authorized SSH public keys yet; incoming new keys will prompt for desktop approval (or pre-add with `gliff-win --add-key \"...\"`)."
            );
        } else {
            tracing::warn!(
                paths = ?opts.authorized_keys_paths,
                "no authorized SSH public keys found and --no-prompt-new-keys is set! Add your Linux ~/.ssh/id_ed25519.pub with `gliff-win --add-key \"...\"`."
            );
        }
    } else {
        tracing::info!(
            count = initial_keys.len(),
            prompt_new_keys = opts.prompt_new_keys,
            "loaded authorized SSH public keys"
        );
    }

    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);

    // `Config` is non-exhaustive, so it is filled in field by field.
    let mut config = SshConfig::default();
    config.server_id = SshId::Standard("SSH-2.0-gliff_win".into());
    config.methods = methods;
    config.auth_rejection_time = Duration::from_millis(200);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    config.keys = vec![host_key];
    // Flow-control window sized for 60 fps 4:4:4 H.264 without wasting RAM.
    config.window_size = 2 * 1024 * 1024;
    config.maximum_packet_size = 32768;
    config.channel_buffer_size = 128;
    config.nodelay = true;
    config.keepalive_interval = Some(Duration::from_secs(15));
    config.keepalive_max = 4;
    let config = Arc::new(config);

    let listener = TcpListener::bind(&opts.listen_addr)
        .await
        .with_context(|| format!("bind SSH listener on {}", opts.listen_addr))?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        %local_addr,
        "gliff-win embedded SSH server listening (connect from Linux with `gliff <host>`)"
    );

    let authorized_keys_paths = Arc::new(opts.authorized_keys_paths);
    let approval = Arc::new(KeyApprovalGate::new(
        opts.prompt_new_keys,
        authorized_keys_paths.clone(),
    ));
    match opts.cua.config() {
        Ok(cfg) => tracing::info!(
            enabled = cfg.enabled,
            mode = %cfg.permission_mode,
            config = %opts.cua.paths().config_file.display(),
            "CUA agent control"
        ),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "unreadable CUA config (CUA stays off)")
        }
    }
    let mut srv = GliffSshServer {
        authorized_keys_paths,
        approval,
        base_session_cfg: Arc::new(opts.base_session_cfg),
        cua: opts.cua,
    };
    srv.run_on_socket(config, &listener).await?;
    Ok(())
}

/// Coordinates interactive Windows desktop prompts for unknown SSH keys:
/// - Serializes prompts so concurrent connections never stack multiple dialogs.
/// - Re-checks `authorized_keys` after acquiring the prompt lock so parallel
///   tabs using the same newly-approved key succeed immediately.
/// - Caches denied/timed-out fingerprints for `KEY_DENY_COOLDOWN` to prevent
///   reconnect loops from spamming dialogs.
struct KeyApprovalGate {
    enabled: bool,
    authorized_keys_paths: Arc<Vec<PathBuf>>,
    prompt_lock: tokio::sync::Mutex<()>,
    denied: Mutex<HashMap<String, Instant>>,
}

impl KeyApprovalGate {
    fn new(enabled: bool, authorized_keys_paths: Arc<Vec<PathBuf>>) -> Self {
        Self {
            enabled,
            authorized_keys_paths,
            prompt_lock: tokio::sync::Mutex::new(()),
            denied: Mutex::new(HashMap::new()),
        }
    }

    fn fingerprint(key: &PublicKey) -> String {
        key.fingerprint(HashAlg::Sha256).to_string()
    }

    fn is_recently_denied(&self, key: &PublicKey) -> bool {
        let fp = Self::fingerprint(key);
        let mut map = self.denied.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, until| *until > now);
        map.contains_key(&fp)
    }

    fn mark_denied(&self, key: &PublicKey) {
        let fp = Self::fingerprint(key);
        let mut map = self.denied.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, until| *until > now);
        map.insert(fp, now + KEY_DENY_COOLDOWN);
    }

    fn can_prompt(&self, key: &PublicKey) -> bool {
        self.enabled && !self.is_recently_denied(key)
    }

    async fn prompt_and_maybe_save(
        &self,
        user: &str,
        peer_addr: Option<SocketAddr>,
        public_key: &PublicKey,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        // Only one confirmation dialog at a time across the entire server.
        let _guard = self.prompt_lock.lock().await;

        // Re-check disk & deny cache in case a parallel connection already resolved this key.
        if load_authorized_keys(&self.authorized_keys_paths)
            .iter()
            .any(|k| k.key_data() == public_key.key_data())
        {
            return true;
        }
        if self.is_recently_denied(public_key) {
            return false;
        }

        let fp = Self::fingerprint(public_key);
        let alg = public_key.algorithm().to_string();
        let peer = peer_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".into());
        let title = "Gliff — New SSH Key Request".to_string();
        let message = format!(
            "A remote device wants to connect to this PC via Gliff:\n\n\
             From:        {peer}\n\
             User:        {user}\n\
             Key type:    {alg}\n\
             Fingerprint: {fp}\n\n\
             Allow this key and save it to authorized_keys?\n\
             (Automatically denied in {KEY_PROMPT_TIMEOUT_SECS} seconds)"
        );

        tracing::info!(
            %user,
            %peer,
            %alg,
            %fp,
            "prompting local Windows desktop to approve new SSH key"
        );

        // Run the blocking Win32 WTSSendMessageW call off the single-threaded Tokio runtime.
        let (tx, rx) = tokio::sync::oneshot::channel();
        if std::thread::Builder::new()
            .name("gliff-key-prompt".into())
            .spawn(move || {
                let outcome = platform::prompt_yes_no(&title, &message, KEY_PROMPT_TIMEOUT_SECS);
                let _ = tx.send(outcome);
            })
            .is_err()
        {
            self.mark_denied(public_key);
            return false;
        }

        let outcome = rx.await.unwrap_or(PromptOutcome::Unavailable);
        match outcome {
            PromptOutcome::Approved => {
                let comment = format!("gliff-approved@{peer}");
                match save_approved_key(&self.authorized_keys_paths, public_key, &comment) {
                    Ok(path) => {
                        tracing::info!(
                            %user,
                            %peer,
                            %fp,
                            path = %path.display(),
                            "new SSH public key approved by user and saved"
                        );
                        true
                    }
                    Err(e) => {
                        tracing::error!(
                            %user,
                            %peer,
                            %fp,
                            error = %format!("{e:#}"),
                            "user approved key, but failed to persist authorized_keys (allowing this session anyway)"
                        );
                        true
                    }
                }
            }
            PromptOutcome::Denied => {
                tracing::warn!(%user, %peer, %fp, "new SSH public key denied by user");
                self.mark_denied(public_key);
                false
            }
            PromptOutcome::TimedOut => {
                tracing::warn!(%user, %peer, %fp, "new SSH public key approval timed out");
                self.mark_denied(public_key);
                false
            }
            PromptOutcome::Unavailable => {
                tracing::warn!(
                    %user,
                    %peer,
                    %fp,
                    "new SSH public key rejected (no interactive desktop available for prompt)"
                );
                self.mark_denied(public_key);
                false
            }
        }
    }
}

/// Format an authenticated `PublicKey` as an OpenSSH `authorized_keys` line
/// with a sanitized comment (e.g. `ssh-ed25519 AAAA... gliff-approved@192.168.1.10`).
fn format_authorized_key_line(key: &PublicKey, comment: &str) -> Result<String> {
    let base = key
        .to_openssh()
        .context("encode public key in OpenSSH format")?;
    let trimmed = base.trim();
    let clean_comment: String = comment
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if clean_comment.is_empty() || trimmed.split_whitespace().count() >= 3 {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed} {clean_comment}"))
    }
}

/// Persist an approved key to the first writable `authorized_keys` path.
fn save_approved_key(paths: &[PathBuf], key: &PublicKey, comment: &str) -> Result<PathBuf> {
    let line = format_authorized_key_line(key, comment)?;
    let mut last_err = None;
    for path in paths {
        match append_key_to_file(path, &line, key) {
            Ok(saved) => return Ok(saved),
            Err(e) => last_err = Some(e),
        }
    }
    if let Ok(dir) = data_dir() {
        return append_key_to_file(&dir.join("authorized_keys"), &line, key);
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no writable authorized_keys path")))
}

struct GliffSshServer {
    authorized_keys_paths: Arc<Vec<PathBuf>>,
    approval: Arc<KeyApprovalGate>,
    base_session_cfg: Arc<session::Config>,
    cua: CuaManager,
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
            authorized_keys_paths: self.authorized_keys_paths.clone(),
            approval: self.approval.clone(),
            prompted_this_conn: false,
            base_session_cfg: self.base_session_cfg.clone(),
            cua: self.cua.clone(),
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
    authorized_keys_paths: Arc<Vec<PathBuf>>,
    approval: Arc<KeyApprovalGate>,
    prompted_this_conn: bool,
    base_session_cfg: Arc<session::Config>,
    cua: CuaManager,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl ClientHandler {
    fn is_authorized(&self, key: &PublicKey) -> bool {
        self.authorized_keys
            .iter()
            .any(|k| k.key_data() == key.key_data())
    }

    /// Serve one `--cua-*` exec request on its own task: JSON commands answer
    /// with one line, `--cua-mcp` bridges the channel to the private
    /// cua-driver daemon until either side closes or the host stops CUA.
    async fn spawn_cua_exec(
        &mut self,
        channel_id: ChannelId,
        channel: Channel<Msg>,
        session: &mut Session,
        cmd: CuaCommand,
    ) -> Result<()> {
        tracing::info!(peer = ?self.peer_addr, user = ?self.auth_user, ?cmd, "CUA exec request");
        session.channel_success(channel_id)?;
        let handle = session.handle();
        let (rd, wr) = tokio::io::split(channel.into_stream());
        let cua = self.cua.clone();
        tokio::spawn(async move {
            let exit_code = match cua.handle_exec_command(cmd, rd, wr).await {
                Ok(code) => code,
                Err(err) => {
                    tracing::warn!(error = %format!("{err:#}"), "CUA exec request failed");
                    let _ = handle
                        .extended_data(channel_id, 1, format!("{err:#}\n"))
                        .await;
                    gliff_cua::exit_code_for(&err)
                }
            };
            let _ = handle.exit_status_request(channel_id, exit_code).await;
            let _ = handle.eof(channel_id).await;
            let _ = handle.close(channel_id).await;
        });
        Ok(())
    }
}

impl Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let public_key = offer.public_key;
        if self.is_authorized(public_key) {
            tracing::debug!(%user, peer = ?self.peer_addr, "offered key matched");
            return Ok(Auth::Accept);
        }
        // When interactive key approval is enabled, accept the offer so the client
        // proves private-key ownership via signature in `auth_publickey` before
        // any desktop prompt is shown.
        if !self.prompted_this_conn && self.approval.can_prompt(public_key) {
            tracing::debug!(
                %user,
                peer = ?self.peer_addr,
                "accepting unknown key offer to verify signature before desktop approval"
            );
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let public_key = key.public_key;
        if self.is_authorized(public_key) {
            tracing::info!(%user, peer = ?self.peer_addr, "SSH public key authenticated");
            self.auth_user = Some(user.to_owned());
            return Ok(Auth::Accept);
        }

        // Reload in case another connection or `--add-key` authorized this key
        // since the TCP handshake completed.
        self.authorized_keys = load_authorized_keys(&self.authorized_keys_paths);
        if self.is_authorized(public_key) {
            tracing::info!(%user, peer = ?self.peer_addr, "SSH public key authenticated");
            self.auth_user = Some(user.to_owned());
            return Ok(Auth::Accept);
        }

        if !self.prompted_this_conn && self.approval.can_prompt(public_key) {
            self.prompted_this_conn = true;
            if self
                .approval
                .prompt_and_maybe_save(user, self.peer_addr, public_key)
                .await
            {
                self.authorized_keys = load_authorized_keys(&self.authorized_keys_paths);
                self.auth_user = Some(user.to_owned());
                return Ok(Auth::Accept);
            }
        }

        tracing::warn!(%user, peer = ?self.peer_addr, "SSH public key rejected");
        Ok(Auth::reject())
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

        let trimmed = cmdline.trim();

        // Listen-only audio commands (`gliff-server --audio-devices` and
        // `gliff-server --audio [--audio-device ID]`): list active Windows
        // outputs or capture one via WASAPI loopback without muting speakers.
        if let Some(audio_cmd) = parse_audio_command(trimmed) {
            session.channel_success(channel_id)?;
            let handle = session.handle();
            match audio_cmd {
                AudioCommand::ListDevices => {
                    drop(channel);
                    tokio::spawn(async move {
                        let listed = tokio::task::spawn_blocking(crate::audio::list_output_devices)
                            .await
                            .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
                        let exit_code = match listed {
                            Ok(devices) => {
                                let json =
                                    serde_json::to_string(&devices).unwrap_or_else(|_| "[]".into());
                                let _ = handle.data(channel_id, format!("{json}\n")).await;
                                0
                            }
                            Err(err) => {
                                let _ = handle
                                    .extended_data(channel_id, 1, format!("gliff-win: {err:#}\n"))
                                    .await;
                                1
                            }
                        };
                        let _ = handle.exit_status_request(channel_id, exit_code).await;
                        let _ = handle.eof(channel_id).await;
                        let _ = handle.close(channel_id).await;
                    });
                }
                AudioCommand::Stream { device } => {
                    let stream = channel.into_stream();
                    tokio::spawn(async move {
                        use tokio::io::AsyncWriteExt;

                        let mut wr = stream;
                        let mut loopback = crate::audio::start_loopback(device);
                        let mut exit_code = 0u32;

                        while let Some(item) = loopback.rx.recv().await {
                            match item {
                                Ok(pcm) => {
                                    if wr.write_all(&pcm).await.is_err() {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(%err, "audio loopback failed");
                                    let _ = handle
                                        .extended_data(channel_id, 1, format!("gliff-win: {err}\n"))
                                        .await;
                                    exit_code = 1;
                                    break;
                                }
                            }
                        }
                        drop(loopback);
                        let _ = wr.shutdown().await;
                        let _ = handle.exit_status_request(channel_id, exit_code).await;
                        let _ = handle.eof(channel_id).await;
                        let _ = handle.close(channel_id).await;
                    });
                }
            }
            return Ok(());
        }

        // Computer-use agent commands (`gliff mcp winpc` and friends) never
        // touch the video pipeline.
        if let Some(cua_cmd) = gliff_cua::parse_exec_command(trimmed) {
            return self
                .spawn_cua_exec(channel_id, channel, session, cua_cmd)
                .await;
        }

        // A malformed CUA line (`--cua-mcp --bogus`, `--cua-statu`) is an
        // error, never a video session request that would start capturing
        // the desktop.
        if is_malformed_cua_command(trimmed) {
            session.channel_success(channel_id)?;
            let handle = session.handle();
            drop(channel);
            let msg = format!("gliff-win: invalid CUA command: {trimmed}\n");
            let _ = handle.extended_data(channel_id, 1, msg).await;
            let _ = handle
                .exit_status_request(channel_id, gliff_cua::EXIT_ERROR)
                .await;
            let _ = handle.eof(channel_id).await;
            let _ = handle.close(channel_id).await;
            return Ok(());
        }

        // Convenience utilities:
        // - `ssh winpc status` prints PID, elevation (for Task Manager/UAC), CUA, and displays
        // - `ssh winpc displays` prints attached Windows displays
        if matches!(
            trimmed,
            "displays" | "monitors" | "--list-outputs" | "status"
        ) {
            session.channel_success(channel_id)?;
            let handle = session.handle();
            drop(channel);
            let mut text = String::new();
            if trimmed == "status" {
                let cua_status = self.cua.status().await;
                let user = std::env::var("USERNAME").unwrap_or_else(|_| "unknown".into());
                let hub = crate::stream_hub::stats();
                text.push_str(&format!(
                    "gliff-win {} (pid={}, elevated={}, user={}, streams={}, clients={}, hw_encoders={}/{})\n",
                    env!("CARGO_PKG_VERSION"),
                    std::process::id(),
                    crate::platform::is_elevated(),
                    user,
                    hub.streams,
                    hub.subscribers,
                    hub.hw_encoders,
                    hub.max_hw_encoders,
                ));
                text.push_str(&crate::cua::status_summary(&cua_status));
                text.push('\n');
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

#[derive(Debug, PartialEq, Eq)]
enum AudioCommand {
    ListDevices,
    Stream { device: Option<String> },
}

fn is_gliff_prog(prog: &str) -> bool {
    let prog = prog.trim().trim_matches('"').trim_matches('\'');
    if prog.is_empty() {
        return false;
    }
    let base = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    matches!(
        base.to_ascii_lowercase().as_str(),
        "gliff-server" | "gliff-server.exe" | "gliff-win" | "gliff-win.exe"
    )
}

/// Parse listen-only desktop audio commands:
/// - `[gliff-server] --audio-devices`
/// - `[gliff-server] --audio [--audio-device <ID>]`
fn parse_audio_command(cmdline: &str) -> Option<AudioCommand> {
    let trimmed = cmdline.trim();
    if trimmed.contains([';', '|', '&', '`', '$', '\n', '\r']) {
        return None;
    }
    if trimmed == "--audio-devices" {
        return Some(AudioCommand::ListDevices);
    }
    if let Some(prog) = trimmed.strip_suffix("--audio-devices") {
        let prog = prog.trim();
        if is_gliff_prog(prog) {
            return Some(AudioCommand::ListDevices);
        }
        return None;
    }
    let (prefix, rest) = if let Some(rest) = trimmed.strip_prefix("--audio") {
        ("", rest)
    } else {
        let idx = trimmed.find(" --audio")?;
        let prog = &trimmed[..idx];
        if !is_gliff_prog(prog) {
            return None;
        }
        (prog, &trimmed[idx + " --audio".len()..])
    };
    let _ = prefix;
    if rest.is_empty() {
        return Some(AudioCommand::Stream { device: None });
    }
    // Must be whitespace followed by `--audio-device <ID>` or `--audio-device=<ID>`.
    let rest = rest.strip_prefix(char::is_whitespace)?.trim();
    let raw_id = if let Some(val) = rest.strip_prefix("--audio-device=") {
        val.trim()
    } else {
        let val = rest.strip_prefix("--audio-device")?;
        val.strip_prefix(char::is_whitespace)?.trim()
    };
    let id = raw_id.trim_matches('\'').trim_matches('"').trim();
    if id.is_empty() || id.contains(char::is_whitespace) {
        return None;
    }
    Some(AudioCommand::Stream {
        device: Some(id.to_owned()),
    })
}

/// Whether `cmdline` tries to be a CUA command but is not a valid one, so it
/// must be refused instead of falling through to the video pipeline.
fn is_malformed_cua_command(cmdline: &str) -> bool {
    gliff_cua::parse_exec_command(cmdline).is_none() && gliff_cua::looks_like_cua_command(cmdline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gliff_sw::VideoMode;

    #[test]
    fn recognizes_audio_exec_commands_only() {
        assert_eq!(
            parse_audio_command("--audio"),
            Some(AudioCommand::Stream { device: None })
        );
        assert_eq!(
            parse_audio_command("gliff-server --audio"),
            Some(AudioCommand::Stream { device: None })
        );
        assert_eq!(
            parse_audio_command("gliff-win.exe --audio"),
            Some(AudioCommand::Stream { device: None })
        );
        assert_eq!(
            parse_audio_command("C:\\Program Files\\gliff-win\\gliff-win.exe --audio"),
            Some(AudioCommand::Stream { device: None })
        );
        assert_eq!(
            parse_audio_command("gliff-server --audio-devices"),
            Some(AudioCommand::ListDevices)
        );
        assert_eq!(
            parse_audio_command("--audio-devices"),
            Some(AudioCommand::ListDevices)
        );
        assert_eq!(
            parse_audio_command(
                "gliff-server --audio --audio-device '{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}'"
            ),
            Some(AudioCommand::Stream {
                device: Some("{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}".into())
            })
        );
        assert_eq!(
            parse_audio_command("gliff-server --audio --audio-device=dev-1"),
            Some(AudioCommand::Stream {
                device: Some("dev-1".into())
            })
        );
        assert_eq!(parse_audio_command("gliff-server --stdio"), None);
        assert_eq!(parse_audio_command("gliff-server --audio --extra"), None);
        assert_eq!(parse_audio_command("gliff-server --audio; calc.exe"), None);
        assert_eq!(parse_audio_command("other-bin --audio"), None);
        assert_eq!(parse_audio_command("other-bin --audio-devices"), None);
    }

    #[test]
    fn malformed_cua_commands_never_fall_through_to_video() {
        for bad in [
            "gliff-server --cua-mcp --bogus",
            "--cua-statu",
            "gliff-win.exe --cua-install --cua-version",
            "--cua-install --cua-version=not a version",
            "cua-mcp extra",
            "gliff-server --stdio; --cua-stop",
            "--bogus --cua-status",
            "--cua-mcp; rm -rf ~",
            "--cua-install --cua-version ../bad",
        ] {
            assert!(gliff_cua::looks_like_cua_command(bad), "{bad}");
            assert!(gliff_cua::parse_exec_command(bad).is_none(), "{bad}");
            assert!(is_malformed_cua_command(bad), "{bad}");
        }
        // Valid CUA commands take the CUA path, and video requests stay video.
        for good in ["gliff-server --cua-mcp", "--cua-status", "--cua-stop"] {
            assert!(gliff_cua::parse_exec_command(good).is_some(), "{good}");
            assert!(!is_malformed_cua_command(good), "{good}");
        }
        // Benign Gliff session flags a client may prepend are skipped, so the
        // command parses instead of being rejected as malformed.
        assert_eq!(
            gliff_cua::parse_exec_command("--low-bandwidth --cua-status"),
            Some(CuaCommand::Status)
        );
        assert!(!is_malformed_cua_command("--low-bandwidth --cua-status"));
        for video in [
            "",
            "gliff-server --stdio",
            "gliff-server --stdio --output DISPLAY2 --video cpu",
            "status",
            "displays",
        ] {
            assert!(!is_malformed_cua_command(video), "{video:?}");
        }
    }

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

    #[test]
    fn formats_and_persists_approved_key_with_dedup() {
        let priv_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pub_key = priv_key.public_key().clone();

        let line = format_authorized_key_line(&pub_key, "gliff-approved@10.0.0.5\r\n").unwrap();
        assert!(line.ends_with(" gliff-approved@10.0.0.5"));
        let reparsed: PublicKey = line.parse().unwrap();
        assert_eq!(reparsed.key_data(), pub_key.key_data());

        let tmp =
            std::env::temp_dir().join(format!("gliff-win-test-authkeys-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);

        let saved1 = save_approved_key(
            std::slice::from_ref(&tmp),
            &pub_key,
            "gliff-approved@10.0.0.5",
        )
        .unwrap();
        assert_eq!(saved1, tmp);
        let saved2 = save_approved_key(
            std::slice::from_ref(&tmp),
            &pub_key,
            "gliff-approved@10.0.0.5",
        )
        .unwrap();
        assert_eq!(saved2, tmp);

        let content = std::fs::read_to_string(&tmp).unwrap();
        assert_eq!(content.lines().count(), 1);
        let loaded = load_authorized_keys(std::slice::from_ref(&tmp));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].key_data(), pub_key.key_data());

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn approval_gate_respects_enabled_flag_and_deny_cooldown() {
        let priv_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pub_key = priv_key.public_key().clone();

        let disabled = KeyApprovalGate::new(false, Arc::new(Vec::new()));
        assert!(!disabled.can_prompt(&pub_key));

        let enabled = KeyApprovalGate::new(true, Arc::new(Vec::new()));
        assert!(enabled.can_prompt(&pub_key));
        enabled.mark_denied(&pub_key);
        assert!(enabled.is_recently_denied(&pub_key));
        assert!(!enabled.can_prompt(&pub_key));
    }
}
