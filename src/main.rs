//! `gliff-win`: native Windows server speaking the Gliff remote desktop
//! protocol (4:4:4 AVC444 over GPU D3D11 + Media Foundation with automatic CPU
//! fallback via OpenH264, and an embedded SSH server requiring zero WSL or
//! Windows OpenSSH setup).

mod capture;
mod clipboard;
mod gpu;
mod input;
mod keymap;
mod platform;
mod rate;
mod service;
mod session;
mod ssh_server;
mod stream_hub;
mod writer;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "gliff-win",
    version,
    about = "Serve a Windows desktop over the Gliff remote desktop protocol"
)]
struct Cli {
    /// Run the embedded SSH server on this address (default when no other mode
    /// is specified). Connect from Linux with `gliff <host>` via ~/.ssh/config.
    #[arg(long, default_value = "0.0.0.0:2222")]
    ssh: String,

    /// Override the data directory holding the SSH host key and authorized_keys.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Write server logs to a file instead of stderr (used by the Windows service).
    #[arg(long)]
    log_file: Option<PathBuf>,

    /// Path to the server's Ed25519 SSH host key (auto-generated if absent).
    #[arg(long)]
    host_key: Option<PathBuf>,

    /// Path to an OpenSSH `authorized_keys` file (may be repeated).
    /// Defaults to `%ProgramData%\gliff-win\authorized_keys`,
    /// `%LOCALAPPDATA%\gliff-win\authorized_keys`, and
    /// `%USERPROFILE%\.ssh\authorized_keys`.
    #[arg(long)]
    authorized_keys: Vec<PathBuf>,

    /// Add an OpenSSH public key string to gliff-win's authorized_keys and exit.
    #[arg(long)]
    add_key: Option<String>,

    /// Disable the interactive Windows desktop prompt for unknown SSH keys
    /// (require every client key to be pre-added to authorized_keys).
    #[arg(long)]
    no_prompt_new_keys: bool,

    /// Install and start the elevated `GliffWin` Windows Service (run once as
    /// Administrator so Task Manager, elevated apps, UAC, and boot start work).
    #[arg(long)]
    install: bool,

    /// Stop and remove the `GliffWin` Windows Service (run as Administrator).
    #[arg(long)]
    uninstall: bool,

    /// Internal: run as the Windows Service Control Manager entry point.
    #[arg(long, hide = true)]
    service: bool,

    /// List available Windows displays and exit.
    #[arg(long)]
    list_outputs: bool,

    /// Serve one session over stdin/stdout (for external OpenSSH Server).
    #[arg(long, conflicts_with = "listen")]
    stdio: bool,

    /// Dev/LAN mode: listen on a raw TCP address (no auth; requires
    /// `--allow-remote` for non-loopback addresses).
    #[arg(long)]
    listen: Option<String>,

    /// Allow an unauthenticated `--listen` socket on non-loopback addresses.
    #[arg(long, requires = "listen")]
    allow_remote: bool,

    /// Mirror a named Windows display (e.g. `DISPLAY1` or `2`), or `auto` for primary.
    #[arg(long)]
    output: Option<String>,

    /// Single 4:2:0 stream instead of 4:4:4 (lower bandwidth).
    #[arg(long)]
    low_bandwidth: bool,

    /// Maximum bitrate in bits per second (default: derived from size).
    #[arg(long)]
    bitrate: Option<u32>,

    /// Video pipeline: `gpu` (D3D11 + Media Foundation hardware H.264, falling
    /// back to CPU when unavailable) or `cpu` (force OpenH264 on CPU).
    #[arg(long, value_parser = ["gpu", "cpu"])]
    video: Option<String>,

    /// Keep dual-stream 4:4:4 colour on the CPU pipeline too.
    #[arg(long)]
    full_chroma: bool,
}

fn init_logging(log_file: Option<&std::path::Path>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if let Some(path) = log_file {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(file) = std::fs::File::create(path) {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(file))
                .init();
            return;
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn main() -> Result<()> {
    enable_per_monitor_dpi();

    let cli = Cli::parse();

    let prompt_new_keys = !cli.no_prompt_new_keys;

    if cli.service {
        let dir = cli.data_dir.unwrap_or_else(platform::system_data_dir);
        return service::run_service(cli.ssh, dir, prompt_new_keys);
    }

    init_logging(cli.log_file.as_deref());

    if let Some(key) = &cli.add_key {
        let path = ssh_server::add_authorized_key(key, cli.data_dir.as_deref())?;
        eprintln!("Authorized key saved to {}", path.display());
        if !cli.install {
            return Ok(());
        }
    }

    if cli.install {
        return service::install(&cli.ssh, cli.data_dir.as_deref(), prompt_new_keys);
    }
    if cli.uninstall {
        return service::uninstall();
    }

    if cli.list_outputs {
        let monitors = capture::list_monitors()?;
        for (idx, m) in monitors.iter().enumerate() {
            let primary = if m.primary { " (primary)" } else { "" };
            println!(
                "{} [{}]: {}x{} @ {:.0}% (origin {},{} adapter {} output {}){}",
                m.name,
                idx + 1,
                m.width,
                m.height,
                m.scale * 100.0,
                m.origin_x,
                m.origin_y,
                m.adapter_index,
                m.output_index,
                primary
            );
        }
        return Ok(());
    }

    let cfg = session::Config {
        output: cli.output.clone(),
        low_bandwidth: cli.low_bandwidth,
        bitrate: cli.bitrate,
        video: gliff_sw::VideoMode::resolve(cli.video.as_deref()),
        full_chroma: cli.full_chroma,
    };

    if cli.stdio {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let local = tokio::task::LocalSet::new();
        return local.block_on(&rt, async move {
            let rd = tokio::io::stdin();
            let wr = tokio::io::stdout();
            serve(rd, wr, cfg).await
        });
    }

    if let Some(addr) = cli.listen {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let local = tokio::task::LocalSet::new();
        return local.block_on(&rt, async move {
            let addresses: Vec<_> = tokio::net::lookup_host(&addr).await?.collect();
            validate_listen_addresses(&addresses, cli.allow_remote)?;
            let listener = TcpListener::bind(addresses.as_slice())
                .await
                .with_context(|| format!("bind {addr}"))?;
            tracing::info!(%addr, "listening in raw TCP mode (no auth)");
            loop {
                let (stream, peer) = listener.accept().await?;
                tracing::info!(%peer, "client connected");
                stream.set_nodelay(true)?;
                let (rd, wr) = tokio::io::split(stream);
                if let Err(e) = serve(rd, wr, cfg.clone()).await {
                    tracing::error!(error = %format!("{e:#}"), "session ended with error");
                }
            }
        });
    }

    // Default mode: embedded SSH server (`russh`) on a lightweight single-threaded
    // runtime (each active Gliff session spawns its own dedicated thread).
    let host_key_path = match cli.host_key {
        Some(p) => p,
        None => ssh_server::SshOptions::default_host_key_path(cli.data_dir.as_deref())?,
    };
    let authorized_keys_paths = if cli.authorized_keys.is_empty() {
        ssh_server::SshOptions::default_authorized_keys_paths(cli.data_dir.as_deref())
    } else {
        cli.authorized_keys
    };
    let opts = ssh_server::SshOptions {
        listen_addr: cli.ssh,
        host_key_path,
        authorized_keys_paths,
        prompt_new_keys,
        base_session_cfg: cfg,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(ssh_server::run(opts))
}

async fn serve<R, W>(rd: R, wr: W, cfg: session::Config) -> Result<()>
where
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
{
    match session::run(rd, wr, cfg).await {
        Ok(()) => Ok(()),
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "session ended with error");
            Err(e)
        }
    }
}

fn validate_listen_addresses(addresses: &[std::net::SocketAddr], allow_remote: bool) -> Result<()> {
    anyhow::ensure!(
        !addresses.is_empty(),
        "listen address resolved to no addresses"
    );
    anyhow::ensure!(
        allow_remote || addresses.iter().all(|a| a.ip().is_loopback()),
        "unauthenticated --listen requires a loopback address; pass --allow-remote to expose it on the network"
    );
    Ok(())
}

/// Opt into Per-Monitor V2 DPI awareness on Windows so DXGI, `GetDpiForMonitor`,
/// and `GetSystemMetrics` all report true physical coordinates.
fn enable_per_monitor_dpi() {
    #[cfg(windows)]
    {
        use windows::Win32::UI::HiDpi::{
            SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        // SAFETY: Process-wide DPI awareness configuration before creating any windows.
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
    }
}
