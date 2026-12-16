//! One client session: handshake, shared capture+encode stream subscription,
//! per-link congestion control, Win32 input, and bidirectional clipboard.

use std::ops::ControlFlow;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{self, UnboundedReceiver};

use gliff_proto::clipboard::CHUNK;
use gliff_proto::{
    version_mismatch, ChromaMode, ClientCaps, ClientMsg, ClipboardMsg, Codec, Greeting,
    OutputInfo as ProtoOutput, Rect, ServerMsg, SessionInfo, ERROR_NO_CHROMA, ERROR_NO_CODEC,
    ERROR_SETUP, ERROR_VERSION, FEATURE_STREAM_PAUSE, PROTOCOL_VERSION,
};
use gliff_sw::VideoMode;
use gliff_transport::clipboard::progress::Jobs;
use gliff_transport::clipboard::{outbound_channel, Side, Transfers};
use gliff_transport::Framed;

use crate::capture::{select_monitor, SharedDevice};
use crate::clipboard::{Bridge, WinClipboard};
use crate::input::Input;
use crate::platform::{HighResTimer, InputCmd, LocalClipboardEvent, MonitorInfo};
use crate::rate::{Ladder, LinkEstimator, RateController, LAN_RTT};
use crate::stream_hub::{
    self, StreamBudget, StreamConfigSnapshot, StreamEvent, StreamSubscription, MAX_FPS,
};
use crate::writer::Writer;

#[derive(Debug, Clone)]
pub struct Config {
    pub output: Option<String>,
    pub low_bandwidth: bool,
    pub bitrate: Option<u32>,
    pub video: VideoMode,
    /// Dual-stream 4:4:4 on the CPU tier too (it defaults to Single420).
    pub full_chroma: bool,
}

const START_LEVEL: usize = 1;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub async fn run<R, W>(rd: R, wr: W, cfg: Config) -> Result<()>
where
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
{
    let _ = crate::platform::ensure_input_desktop();
    let _timer_guard = HighResTimer::enable();
    let mut reader = Framed::new(rd);
    let mut writer = Framed::new(wr);

    let (_keymap, caps) = handshake(&mut reader, &mut writer).await?;
    if !caps.codecs.contains(&Codec::H264) {
        writer
            .write_msg(&ServerMsg::error(
                ERROR_NO_CODEC,
                "No video codec in common",
            ))
            .await?;
        anyhow::bail!("client advertises no codec this server speaks");
    }
    if !caps.chroma.contains(&ChromaMode::Dual420) && !caps.chroma.contains(&ChromaMode::Single420)
    {
        writer
            .write_msg(&ServerMsg::error(
                ERROR_NO_CHROMA,
                "No chroma mode in common",
            ))
            .await?;
        anyhow::bail!("client advertises no chroma mode this server speaks");
    }

    let (monitor, all_monitors) =
        report_setup(&mut writer, select_monitor(cfg.output.as_deref())).await?;
    tracing::info!(
        output = %monitor.name,
        monitor.width,
        monitor.height,
        monitor.scale,
        adapter = monitor.adapter_index,
        "session monitor ready"
    );

    let device = report_setup(
        &mut writer,
        SharedDevice::new(monitor.adapter_index).context("create D3D11 device"),
    )
    .await?;
    tracing::info!(gpu = %device.adapter_name(), "D3D11 device opened");

    let proto_outputs: Vec<ProtoOutput> = all_monitors
        .iter()
        .map(|m| ProtoOutput {
            name: m.name.clone(),
            width: m.width,
            height: m.height,
            scale_milli: (m.scale * 1000.0).round() as u32,
        })
        .collect();

    writer
        .write_msg(&ServerMsg::HelloAck {
            version: PROTOCOL_VERSION,
            session: SessionInfo {
                headless: false,
                output: monitor.name.clone(),
            },
            outputs: proto_outputs,
            features: vec![FEATURE_STREAM_PAUSE.to_string()],
        })
        .await?;

    let ladder = Ladder::new(START_LEVEL);
    let start_fps = ladder.level().fps_cap.min(MAX_FPS);
    let init_streams = if !cfg.low_bandwidth && caps.chroma.contains(&ChromaMode::Dual420) {
        2
    } else {
        1
    };
    let mut ctl = RateController::new(
        monitor.width as u64 * monitor.height as u64,
        init_streams,
        MAX_FPS,
        cfg.bitrate,
    );

    let (stream_tx, mut stream_rx) = mpsc::unbounded_channel::<StreamEvent>();
    let (stream_sub, initial_cfg) = report_setup(
        &mut writer,
        stream_hub::subscribe(
            device,
            monitor.clone(),
            &cfg,
            &caps,
            stream_tx,
            StreamBudget {
                bitrate: ctl.target(),
                fps_cap: start_fps,
                vbv_ms: ctl.vbv_ms(start_fps),
            },
        )
        .context("subscribe to shared display stream"),
    )
    .await?;

    let actual_streams = if initial_cfg.chroma == ChromaMode::Dual420 {
        2
    } else {
        1
    };
    ctl.reconfigure(
        initial_cfg.stream.0 as u64 * initial_cfg.stream.1 as u64,
        actual_streams,
        MAX_FPS,
    );

    // Pipelined Ping seeds RTT before the first frame ack arrives. Wait up to
    // LAN_RTT right after StreamConfig so a LAN client starts sharp on frame 0.
    let ping_sent = Instant::now();
    writer.write_msg(&ServerMsg::Ping { t: now_ms() }).await?;
    writer.write_msg(&stream_config(&initial_cfg)).await?;
    let (handshake_rtt, first_msg) = await_pong(&mut reader, ping_sent).await?;

    let input = report_setup(
        &mut writer,
        Input::start(initial_cfg.monitor.clone()).context("start Win32 input"),
    )
    .await?;

    let (clip_ev_tx, mut clip_ev_rx) = mpsc::unbounded_channel::<LocalClipboardEvent>();
    let win_clipboard = WinClipboard::start(clip_ev_tx)
        .map_err(|e| tracing::warn!(error = %e, "clipboard bridge unavailable"))
        .ok();
    let (clip_out_tx, mut clip_out_rx) = outbound_channel();
    let jobs = Jobs::new(|_id, _progress| {});
    let clipboard = Bridge::new(
        Transfers::new(clip_out_tx, Side::Server),
        jobs,
        win_clipboard,
    );

    let mut msg_rx = spawn_reader(reader, first_msg);
    let (writer, mut write_reports) = Writer::spawn(writer);
    let mut clip_open = true;

    let mut session = Session {
        writer,
        monitor: initial_cfg.monitor.clone(),
        stream_sub: Some(stream_sub),
        input: Some(input),
        stream_cfg: initial_cfg,
        caps,
        link: LinkEstimator::new(),
        ctl,
        ladder,
        frame_id: 0,
        blocked_noted: false,
        ready_reported: true,
        paused: false,
        cursor_shape_id: 0,
    };

    if let Some(rtt) = handshake_rtt {
        session
            .link
            .seed_rtt(Instant::now(), rtt.as_secs_f64() * 1000.0);
        if session.ctl.on_handshake_rtt(rtt) {
            session.push_budget();
        }
    }

    loop {
        let flow = tokio::select! {
            msg = msg_rx.recv() => match msg {
                Some(Inbound::Msg(msg)) => session.on_client_msg(msg)?,
                Some(Inbound::Clipboard(msg, payload)) => {
                    clipboard.on_peer_msg(msg, payload);
                    ControlFlow::Continue(())
                }
                None => {
                    tracing::info!("client disconnected");
                    ControlFlow::Break(())
                }
            },
            out = clip_out_rx.recv() => {
                if let Some((msg, payload)) = out {
                    session.writer.send(ServerMsg::from(msg), vec![payload]);
                }
                ControlFlow::Continue(())
            }
            ev = clip_ev_rx.recv(), if clip_open => {
                match ev {
                    Some(ev) => clipboard.on_local_event(ev),
                    None => clip_open = false,
                }
                ControlFlow::Continue(())
            }
            ev = stream_rx.recv() => session.on_stream_event(ev),
            report = write_reports.recv() => {
                let elapsed = report.context("writer task ended")??;
                if elapsed > session.frame_interval() {
                    session.ctl.note_writer_blocked();
                }
                ControlFlow::Continue(())
            }
        };
        if flow.is_break() {
            break;
        }
        session.sync_readiness();
    }

    drop(session);
    Ok(())
}

async fn handshake<R, W>(
    reader: &mut Framed<R>,
    writer: &mut Framed<W>,
) -> Result<(String, ClientCaps)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match reader.read_msg::<Greeting>().await.context("read Hello")? {
        Greeting::Hello { keymap, caps } => {
            tracing::debug!(features = ?caps.features, "client features");
            Ok((keymap, caps))
        }
        Greeting::OtherVersion(version) => {
            let message = version_mismatch(version, PROTOCOL_VERSION);
            writer
                .write_msg(&ServerMsg::error(ERROR_VERSION, message))
                .await?;
            anyhow::bail!("{message}: client protocol {version}, server {PROTOCOL_VERSION}");
        }
    }
}

async fn report_setup<T, W>(writer: &mut Framed<W>, step: Result<T>) -> Result<T>
where
    W: AsyncWrite + Unpin,
{
    if let Err(e) = &step {
        let _ = writer
            .write_msg(&ServerMsg::error(ERROR_SETUP, format!("{e:#}")))
            .await;
    }
    step
}

enum Inbound {
    Msg(ClientMsg),
    Clipboard(ClipboardMsg, Bytes),
}

async fn await_pong<R>(
    reader: &mut Framed<R>,
    sent: Instant,
) -> Result<(Option<Duration>, Option<ClientMsg>)>
where
    R: AsyncRead + Unpin,
{
    let msg = match tokio::time::timeout(LAN_RTT, reader.read_msg::<ClientMsg>()).await {
        Err(_) => return Ok((None, None)),
        Ok(msg) => msg.context("read Pong")?,
    };
    if let ClientMsg::Pong { .. } = msg {
        return Ok((Some(sent.elapsed()), None));
    }
    Ok((None, Some(msg)))
}

fn spawn_reader<R>(
    mut reader: Framed<R>,
    mut first: Option<ClientMsg>,
) -> UnboundedReceiver<Inbound>
where
    R: AsyncRead + Unpin + 'static,
{
    let (msg_tx, msg_rx) = mpsc::unbounded_channel();
    tokio::task::spawn_local(async move {
        loop {
            let msg = match first.take() {
                Some(m) => m,
                None => match reader.read_msg::<ClientMsg>().await {
                    Ok(m) => m,
                    Err(gliff_transport::Error::Closed) => break,
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot read from client");
                        break;
                    }
                },
            };
            let inbound = match msg.into_clipboard() {
                Err(msg) => Inbound::Msg(msg),
                Ok(clip) => {
                    let payload = match &clip {
                        ClipboardMsg::Data { data_len, .. } if *data_len as usize <= CHUNK => {
                            match reader.read_payload(*data_len).await {
                                Ok(b) => b,
                                Err(_) => break,
                            }
                        }
                        ClipboardMsg::Data { .. } => break,
                        _ => Bytes::new(),
                    };
                    Inbound::Clipboard(clip, payload)
                }
            };
            if msg_tx.send(inbound).is_err() {
                break;
            }
        }
    });
    msg_rx
}

struct Session {
    writer: Writer,
    monitor: MonitorInfo,
    stream_sub: Option<StreamSubscription>,
    input: Option<Input>,
    stream_cfg: StreamConfigSnapshot,
    caps: ClientCaps,
    link: LinkEstimator,
    ctl: RateController,
    ladder: Ladder,
    frame_id: u64,
    blocked_noted: bool,
    ready_reported: bool,
    paused: bool,
    cursor_shape_id: u32,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.inject(InputCmd::ReleaseAll);
        self.stream_sub = None;
        self.input = None;
    }
}

impl Session {
    fn inject(&self, cmd: InputCmd) {
        if let Some(input) = &self.input {
            let _ = input.send(cmd);
        }
        if let Some(sub) = &self.stream_sub {
            sub.notify_activity();
        }
    }

    fn stream_sub(&self) -> &StreamSubscription {
        self.stream_sub
            .as_ref()
            .expect("stream subscription lives until session drop")
    }

    fn fps_cap(&self) -> u32 {
        self.ladder.level().fps_cap.min(MAX_FPS)
    }

    fn frame_interval(&self) -> Duration {
        Duration::from_secs_f64(1.0 / self.fps_cap().max(1) as f64)
    }

    fn byte_cap_has_room(&self, now: Instant) -> bool {
        self.link.inflight_bytes() == 0
            || self.link.inflight_bytes() + self.link.est_frame_bytes()
                <= self.link.cap_bytes(now, self.ctl.is_slow_start())
    }

    fn push_budget(&self) {
        let fps = self.fps_cap();
        self.stream_sub()
            .update_budget(self.ctl.target(), fps, self.ctl.vbv_ms(fps));
    }

    fn sync_readiness(&mut self) {
        if self.ready_reported || self.paused {
            return;
        }
        let now = Instant::now();
        if self.writer.video_ready() && self.byte_cap_has_room(now) {
            self.ready_reported = true;
            self.blocked_noted = false;
            self.stream_sub().mark_ready();
        } else if !self.blocked_noted && self.writer.video_ready() && !self.byte_cap_has_room(now) {
            self.ctl.note_blocked_at_cap();
            self.blocked_noted = true;
        }
    }

    fn on_client_msg(&mut self, msg: ClientMsg) -> Result<ControlFlow<()>> {
        match msg {
            ClientMsg::Bye => return Ok(ControlFlow::Break(())),
            ClientMsg::FrameAck { frame_id, .. } => {
                let now = Instant::now();
                self.link.on_ack(now, frame_id);
                let mut budget_changed = false;
                if let Some(reason) = self.ctl.on_ack(now, &mut self.link) {
                    tracing::debug!(
                        ?reason,
                        target = self.ctl.target(),
                        fps_cap = self.fps_cap(),
                        "rate changed"
                    );
                    budget_changed = true;
                }
                if self.link.inflight_bytes() == 0 {
                    self.ctl.note_idle(now);
                }
                let dual = self.stream_cfg.chroma == ChromaMode::Dual420;
                let can_drop_aux = self.caps.chroma.contains(&ChromaMode::Single420);
                let pixels = self.stream_cfg.stream.0 as u64 * self.stream_cfg.stream.1 as u64;
                if let Some(level) = self.ladder.consider(
                    now,
                    &self.link,
                    self.ctl.is_slow_start(),
                    self.ctl.congested_recently(now),
                    pixels,
                    dual,
                    can_drop_aux,
                    MAX_FPS,
                ) {
                    tracing::info!(level, fps_cap = self.fps_cap(), "ladder step");
                    budget_changed = true;
                    let mut cfg = self.stream_cfg.clone();
                    cfg.fps_cap = self.fps_cap();
                    self.stream_cfg.fps_cap = cfg.fps_cap;
                    self.writer.send(stream_config(&cfg), Vec::new());
                }
                if budget_changed {
                    self.push_budget();
                }
            }
            ClientMsg::RequestKeyframe => {
                if !self.paused {
                    self.stream_sub().request_keyframe();
                }
            }
            ClientMsg::SetStreaming { paused } => {
                if paused != self.paused {
                    self.paused = paused;
                    if paused {
                        self.stream_sub().set_paused(true);
                        tracing::debug!("pausing Windows video stream for hidden client");
                        self.ctl.note_idle(Instant::now());
                    } else {
                        tracing::debug!("resuming Windows video stream");
                        self.ready_reported = false;
                        self.sync_readiness();
                        self.stream_sub().set_paused(false);
                    }
                }
            }
            ClientMsg::Key { keycode, pressed } => {
                self.inject(InputCmd::Key {
                    code: keycode,
                    pressed,
                });
            }
            ClientMsg::PointerMotion { x, y } => self.inject(InputCmd::Motion { x, y }),
            ClientMsg::PointerButton { button, pressed } => {
                self.inject(InputCmd::Button { button, pressed });
            }
            ClientMsg::PointerAxis {
                axis,
                value,
                discrete,
                stop,
            } => {
                self.inject(InputCmd::Axis {
                    axis,
                    value,
                    discrete,
                    stop,
                });
            }
            ClientMsg::Resize { .. } => {
                // Keep the shared native-resolution stream intact so multiple
                // clients with different window sizes share one GPU encoder
                // without tearing down and rebuilding hardware MFTs.
            }
            ClientMsg::Ping { t } => self.writer.send(
                ServerMsg::Pong {
                    t,
                    server_now_ms: now_ms(),
                },
                Vec::new(),
            ),
            ClientMsg::Pong { t } => {
                let rtt_ms = now_ms().saturating_sub(t) as f64;
                self.link.seed_rtt(Instant::now(), rtt_ms);
            }
            ClientMsg::ClipboardData { .. }
            | ClientMsg::ClipboardOffer { .. }
            | ClientMsg::ClipboardRequest { .. }
            | ClientMsg::ClipboardAck { .. }
            | ClientMsg::ClipboardAbort { .. }
            | ClientMsg::Keymap { .. }
            | ClientMsg::Locks { .. }
            | ClientMsg::KeyboardLocks { .. } => {}
            ClientMsg::Hello { .. } => anyhow::bail!("unexpected second Hello"),
        }
        Ok(ControlFlow::Continue(()))
    }

    fn on_stream_event(&mut self, ev: Option<StreamEvent>) -> ControlFlow<()> {
        match ev {
            Some(StreamEvent::Frame(frame)) => {
                // `fan_out_frame` always cleared `sub.ready` before queueing
                // this frame, so clear `ready_reported` even if we paused in
                // between; otherwise resuming never calls `mark_ready()` again.
                self.ready_reported = false;
                if self.paused {
                    return ControlFlow::Continue(());
                }
                let aux = if self.stream_sub().strip_aux() {
                    Bytes::new()
                } else {
                    frame.aux.clone()
                };
                let total = frame.main.len() + aux.len();
                let now = Instant::now();
                let cap = self.link.cap_bytes(now, self.ctl.is_slow_start());
                let app_limited = !self.blocked_noted
                    && self.link.inflight_bytes() + total as u64 + self.link.est_frame_bytes()
                        <= cap;
                let msg = ServerMsg::VideoFrame {
                    frame_id: self.frame_id,
                    pts_us: now_ms() * 1000,
                    keyframe: frame.keyframe,
                    damage: vec![Rect {
                        x: 0,
                        y: 0,
                        width: frame.width as i32,
                        height: frame.height as i32,
                    }],
                    data_len: frame.main.len() as u32,
                    aux_len: aux.len() as u32,
                };
                tracing::debug!(
                    frame_id = self.frame_id,
                    shared_seq = frame.seq,
                    key = frame.keyframe,
                    main = frame.main.len(),
                    aux = aux.len(),
                    enc_us = frame.encode_us,
                    "queued shared frame"
                );
                self.writer.send(msg, vec![frame.main.clone(), aux]);
                self.ctl.note_frame_sent(now);
                self.link.on_sent(now, self.frame_id, total, app_limited);
                self.blocked_noted = false;
                self.frame_id += 1;
            }
            Some(StreamEvent::Config(mut cfg)) => {
                cfg.fps_cap = self.fps_cap();
                let streams = if cfg.chroma == ChromaMode::Dual420 {
                    2
                } else {
                    1
                };
                self.ctl
                    .reconfigure(cfg.stream.0 as u64 * cfg.stream.1 as u64, streams, MAX_FPS);
                self.monitor = cfg.monitor.clone();
                self.stream_cfg = cfg.clone();
                self.writer.send(stream_config(&cfg), Vec::new());
            }
            Some(StreamEvent::MonitorChanged(m)) => {
                self.monitor = m.clone();
                self.inject(InputCmd::SetMonitor(m));
            }
            Some(StreamEvent::CursorShape {
                width,
                height,
                hot_x,
                hot_y,
                argb,
            }) => {
                self.cursor_shape_id += 1;
                let msg = ServerMsg::CursorShape {
                    id: self.cursor_shape_id,
                    width,
                    height,
                    hot_x,
                    hot_y,
                    argb_len: argb.len() as u32,
                };
                self.writer.send(msg, vec![argb]);
            }
            Some(StreamEvent::CursorPos { x, y, visible }) => {
                self.writer.send(
                    ServerMsg::CursorPos {
                        x,
                        y,
                        shape_id: self.cursor_shape_id,
                        visible,
                    },
                    Vec::new(),
                );
            }
            Some(StreamEvent::Stopped) => {
                tracing::warn!("shared stream stopped");
                return ControlFlow::Break(());
            }
            Some(StreamEvent::Error(e)) => {
                tracing::error!(error = %e, "shared stream error");
                return ControlFlow::Break(());
            }
            None => return ControlFlow::Break(()),
        }
        ControlFlow::Continue(())
    }
}

fn stream_config(cfg: &StreamConfigSnapshot) -> ServerMsg {
    let effective_scale = cfg.monitor.scale * cfg.stream.0 as f32 / cfg.monitor.width.max(1) as f32;
    ServerMsg::StreamConfig {
        codec: cfg.codec,
        chroma: cfg.chroma,
        pipeline: Some(cfg.pipeline),
        width: cfg.stream.0,
        height: cfg.stream.1,
        scale_milli: (effective_scale * 1000.0).round() as u32,
        extradata: Vec::new(),
        aux_extradata: None,
        view_width: cfg.view.0,
        view_height: cfg.view.1,
        fps_cap: cfg.fps_cap,
    }
}
