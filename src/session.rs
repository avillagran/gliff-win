//! One client session: handshake, GPU-first video (with automatic CPU
//! fallback), rate control, quality ladder, DXGI capture, Win32 input, and
//! bidirectional clipboard.

use std::ops::ControlFlow;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{self, UnboundedReceiver};

use gliff_proto::clipboard::CHUNK;
use gliff_proto::{
    features, version_mismatch, ChromaMode, ClientCaps, ClientMsg, ClipboardMsg, Codec, Greeting,
    OutputInfo as ProtoOutput, Rect, ServerMsg, SessionInfo, VideoPipeline, ERROR_NO_CHROMA,
    ERROR_NO_CODEC, ERROR_SETUP, ERROR_VERSION, PROTOCOL_VERSION,
};
use gliff_sw::VideoMode;
use gliff_transport::clipboard::progress::Jobs;
use gliff_transport::clipboard::{outbound_channel, Side, Transfers};
use gliff_transport::Framed;

use crate::capture::{select_monitor, CapturedFrame, Capturer, SharedDevice};
use crate::clipboard::{Bridge, WinClipboard};
use crate::gpu::GpuEncoder;
use crate::input::Input;
use crate::platform::{
    CaptureEvent, EncodedFrame, EncoderSettings, HighResTimer, InputCmd, LocalClipboardEvent,
    MonitorInfo,
};
use crate::rate::{cpu_rebuild_due, Ladder, LinkEstimator, RateController};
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

const MAX_FPS: u32 = 60;
const MAX_REFINES_CPU: u8 = 8;
const MAX_REFINES_GPU: u8 = 0;
const REFINE_EVERY: Duration = Duration::from_millis(200);
const FIRST_FRAME_DEADLINE: Duration = Duration::from_millis(700);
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

    let video = VideoTier::open(cfg.video, device.clone());
    let codec = Codec::H264;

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
            features: features(),
        })
        .await?;

    let ladder = Ladder::new(START_LEVEL);
    let start_fps = ladder.level().fps_cap.min(MAX_FPS);
    let on_gpu = matches!(video, VideoTier::Gpu(_));
    let started = match VideoStart::open(video, &cfg, &caps, &monitor, start_fps) {
        Ok(start) => Ok(start),
        Err(e) if on_gpu => {
            tracing::warn!(
                error = %format!("{e:#}"),
                "cannot start the GPU video pipeline; falling back to the CPU pipeline"
            );
            VideoStart::open(VideoTier::Cpu, &cfg, &caps, &monitor, start_fps)
        }
        Err(e) => Err(e),
    };

    let VideoStart {
        video,
        chroma,
        stream,
        encoder_max,
        ctl,
        settings,
        encoder,
    } = report_setup(&mut writer, started).await?;

    // Pipelined Ping seeds RTT before the first frame ack arrives.
    writer.write_msg(&ServerMsg::Ping { t: now_ms() }).await?;
    writer
        .write_msg(&stream_config(
            codec,
            chroma,
            video.pipeline(),
            &monitor,
            stream,
            stream,
            start_fps,
        ))
        .await?;

    let (cap_tx, mut cap_rx) = mpsc::unbounded_channel::<CaptureEvent>();
    let capturer = report_setup(
        &mut writer,
        Capturer::start(device, monitor.clone(), cap_tx).context("start DXGI capture"),
    )
    .await?;

    let input = report_setup(
        &mut writer,
        Input::start(monitor.clone()).context("start Win32 input"),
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

    let mut msg_rx = spawn_reader(reader);
    let (writer, mut write_reports) = Writer::spawn(writer);

    capturer.request_frame().ok();
    let first_frame_deadline =
        tokio::time::Instant::from_std(Instant::now() + FIRST_FRAME_DEADLINE);
    let mut clip_open = true;

    let mut session = Session {
        writer,
        video,
        monitor,
        capturer: Some(capturer),
        input: Some(input),
        stream,
        encoder_max,
        gpu_encoded: false,
        client_extent: (caps.max_width, caps.max_height),
        caps,
        link: LinkEstimator::new(),
        ctl,
        codec,
        chroma,
        settings,
        encoder,
        pending: None,
        capture_asked: true,
        blocked_noted: false,
        frame_id: 0,
        want_keyframe: true,
        fps_cmd: start_fps,
        encode_us: 0.0,
        next_send_at: Instant::now(),
        last_frame: None,
        refines: MAX_REFINES_CPU,
        next_refine_at: Instant::now(),
        recaptured: false,
        ladder,
        base_stream: stream,
        base_chroma: chroma,
        sent_fps_cap: start_fps,
        cursor_shape_id: 0,
    };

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
                    session.writer.send(ServerMsg::from(msg), vec![payload.to_vec()]);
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
            ev = cap_rx.recv() => session.on_capture(ev)?,
            report = write_reports.recv() => {
                let elapsed = report.context("writer task ended")??;
                if elapsed > session.frame_interval() {
                    session.ctl.note_writer_blocked();
                }
                ControlFlow::Continue(())
            }
            _ = tokio::time::sleep_until(first_frame_deadline),
                if session.frame_id == 0 && !session.recaptured =>
            {
                tracing::info!("no first frame yet; requesting recapture");
                session.recaptured = true;
                session.capturer().recapture().ok();
                ControlFlow::Continue(())
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(session.refine_wake())),
                if session.can_refine() =>
            {
                ControlFlow::Continue(())
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(session.next_send_at)),
                if session.pending.is_some() && session.link_has_room() =>
            {
                ControlFlow::Continue(())
            }
        };
        if flow.is_break() {
            break;
        }
        session.pump_encoder()?;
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

fn spawn_reader<R>(mut reader: Framed<R>) -> UnboundedReceiver<Inbound>
where
    R: AsyncRead + Unpin + 'static,
{
    let (msg_tx, msg_rx) = mpsc::unbounded_channel();
    tokio::task::spawn_local(async move {
        loop {
            let msg = match reader.read_msg::<ClientMsg>().await {
                Ok(m) => m,
                Err(gliff_transport::Error::Closed) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "cannot read from client");
                    break;
                }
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
    video: VideoTier,
    monitor: MonitorInfo,
    capturer: Option<Capturer>,
    input: Option<Input>,
    stream: (u32, u32),
    encoder_max: (u32, u32),
    gpu_encoded: bool,
    caps: ClientCaps,
    client_extent: (u32, u32),
    link: LinkEstimator,
    ctl: RateController,
    codec: Codec,
    chroma: ChromaMode,
    settings: EncoderSettings,
    encoder: VideoEncoder,
    pending: Option<CapturedFrame>,
    capture_asked: bool,
    blocked_noted: bool,
    frame_id: u64,
    want_keyframe: bool,
    fps_cmd: u32,
    encode_us: f64,
    next_send_at: Instant,
    last_frame: Option<CapturedFrame>,
    refines: u8,
    next_refine_at: Instant,
    recaptured: bool,
    ladder: Ladder,
    base_stream: (u32, u32),
    base_chroma: ChromaMode,
    sent_fps_cap: u32,
    cursor_shape_id: u32,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.inject(InputCmd::ReleaseAll);
        drop(self.capturer.take());
        drop(self.input.take());
    }
}

impl Session {
    fn inject(&self, cmd: InputCmd) {
        if let Some(input) = &self.input {
            let _ = input.send(cmd);
        }
        if let Some(capturer) = &self.capturer {
            capturer.notify_activity();
        }
    }

    fn max_refines(&self) -> u8 {
        match self.video.pipeline() {
            VideoPipeline::Gpu => MAX_REFINES_GPU,
            VideoPipeline::Cpu => MAX_REFINES_CPU,
        }
    }

    fn capturer(&self) -> &Capturer {
        self.capturer
            .as_ref()
            .expect("capturer lives until session drop")
    }

    fn on_client_msg(&mut self, msg: ClientMsg) -> Result<ControlFlow<()>> {
        match msg {
            ClientMsg::Bye => return Ok(ControlFlow::Break(())),
            ClientMsg::FrameAck { frame_id, .. } => {
                let now = Instant::now();
                self.link.on_ack(now, frame_id);
                if let Some(reason) = self.ctl.on_ack(now, &mut self.link) {
                    tracing::debug!(
                        ?reason,
                        target = self.ctl.target(),
                        fps_cmd = self.fps_cmd,
                        "rate changed"
                    );
                    self.apply_rate();
                }
                if self.pending.is_none() && self.link.inflight_bytes() == 0 {
                    self.ctl.note_idle(now);
                }
                let dual = self.base_chroma == ChromaMode::Dual420;
                let can_drop_aux = self.can_drop_aux();
                let pixels = self.base_stream.0 as u64 * self.base_stream.1 as u64;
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
                    if self.apply_stream_params()? {
                        self.send_config();
                    }
                }
            }
            ClientMsg::RequestKeyframe => {
                self.want_keyframe = true;
                if self.pending.is_none() && self.last_frame.is_some() {
                    self.refines = 0;
                    self.next_refine_at = Instant::now();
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
            ClientMsg::Resize { width, height, .. } => {
                let width = width.min(self.caps.max_width) & !1;
                let height = height.min(self.caps.max_height) & !1;
                if width >= 320 && height >= 240 {
                    self.client_extent = (width, height);
                    self.fit_mirror(width, height)?;
                }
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
            | ClientMsg::Keymap { .. } => {}
            ClientMsg::Hello { .. } => anyhow::bail!("unexpected second Hello"),
        }
        Ok(ControlFlow::Continue(()))
    }

    fn fit_mirror(&mut self, win_w: u32, win_h: u32) -> Result<()> {
        let (ow, oh) = (self.monitor.width as f64, self.monitor.height as f64);
        let fit = (win_w as f64 / ow).min(win_h as f64 / oh).min(1.0);
        let base = EncoderSettings::fit_extent(
            ((ow * fit).round() as u32).max(2) & !1,
            ((oh * fit).round() as u32).max(2) & !1,
            self.encoder_max,
        );
        if base == self.base_stream {
            return Ok(());
        }
        tracing::info!(
            width = base.0,
            height = base.1,
            "scaling mirrored screen to client window"
        );
        let old_base = self.base_stream;
        self.base_stream = base;
        if self.apply_stream_params()? {
            self.send_config();
        } else {
            self.base_stream = old_base;
        }
        Ok(())
    }

    fn on_capture(&mut self, ev: Option<CaptureEvent>) -> Result<ControlFlow<()>> {
        match ev {
            Some(CaptureEvent::Frame(frame)) => {
                let size = frame.extent();
                if size != (self.monitor.width, self.monitor.height) {
                    self.monitor.width = size.0;
                    self.monitor.height = size.1;
                    self.inject(InputCmd::SetMonitor(self.monitor.clone()));
                    let previous_stream = self.stream;
                    self.fit_mirror(self.client_extent.0, self.client_extent.1)?;
                    if self.stream == previous_stream {
                        self.send_config();
                        self.want_keyframe = true;
                    }
                    tracing::info!(width = size.0, height = size.1, "monitor resized");
                }
                self.pending = Some(frame);
                self.capture_asked = false;
                self.blocked_noted = false;
            }
            Some(CaptureEvent::MonitorChanged(m)) => {
                self.monitor = m.clone();
                self.inject(InputCmd::SetMonitor(m));
                let previous_stream = self.stream;
                self.fit_mirror(self.client_extent.0, self.client_extent.1)?;
                if self.stream == previous_stream {
                    self.send_config();
                    self.want_keyframe = true;
                }
            }
            Some(CaptureEvent::CursorShape {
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
            Some(CaptureEvent::CursorPos { x, y, visible }) => {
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
            Some(CaptureEvent::Stopped) => {
                tracing::warn!("capture stopped");
                return Ok(ControlFlow::Break(()));
            }
            Some(CaptureEvent::Error(e)) => {
                tracing::error!(error = %e, "capture error");
                return Ok(ControlFlow::Break(()));
            }
            None => return Ok(ControlFlow::Break(())),
        }
        Ok(ControlFlow::Continue(()))
    }

    fn pump_encoder(&mut self) -> Result<()> {
        let now = Instant::now();
        if self.pending.is_some()
            && !self.blocked_noted
            && self.writer.video_ready()
            && !self.byte_cap_has_room(now)
        {
            self.ctl.note_blocked_at_cap();
            self.blocked_noted = true;
        }
        if self.link_has_room() && now >= self.next_send_at {
            if let Some(frame) = self.pending.take() {
                if self.matches_output(&frame) {
                    if self.encode_and_send(&frame, false)?.is_none() {
                        return Ok(());
                    }
                    self.last_frame = Some(frame);
                    self.refines = 0;
                    self.next_refine_at = now + REFINE_EVERY;
                }
            } else if self.want_keyframe
                || (now >= self.next_refine_at && self.refines < self.max_refines())
            {
                if let Some(frame) = self.last_frame.take() {
                    if self.matches_output(&frame) {
                        let forced_keyframe = self.want_keyframe;
                        let Some(bytes) = self.encode_and_send(&frame, true)? else {
                            return Ok(());
                        };
                        if !forced_keyframe {
                            self.refines += 1;
                            self.next_refine_at = now + REFINE_EVERY;
                            if (bytes as f64) < self.refined_done_bytes() {
                                self.refines = self.max_refines();
                            }
                        }
                        self.last_frame = Some(frame);
                    }
                }
            }
        }
        if !self.capture_asked {
            self.capturer()
                .request_frame()
                .context("request next desktop frame")?;
            self.capture_asked = true;
        }
        Ok(())
    }

    fn link_has_room(&self) -> bool {
        self.writer.video_ready() && self.byte_cap_has_room(Instant::now())
    }

    fn byte_cap_has_room(&self, now: Instant) -> bool {
        self.link.inflight_bytes() == 0
            || self.link.inflight_bytes() + self.link.est_frame_bytes()
                <= self.link.cap_bytes(now, self.ctl.is_slow_start())
    }

    fn frame_interval(&self) -> Duration {
        Duration::from_secs_f64(1.0 / self.fps_cmd.max(1) as f64)
    }

    fn matches_output(&self, frame: &CapturedFrame) -> bool {
        frame.extent() == (self.monitor.width, self.monitor.height)
    }

    fn refined_done_bytes(&self) -> f64 {
        let streams = if self.chroma == ChromaMode::Dual420 {
            2.0
        } else {
            1.0
        };
        0.2 * self.ctl.budget_per_frame(self.fps_cmd) as f64 * streams / 8.0
    }

    fn refine_wake(&self) -> Instant {
        if self.want_keyframe {
            self.next_send_at
        } else {
            self.next_refine_at.max(self.next_send_at)
        }
    }

    fn can_refine(&self) -> bool {
        self.pending.is_none()
            && self.last_frame.is_some()
            && (self.want_keyframe || self.refines < self.max_refines())
            && self.link_has_room()
    }

    fn fps_cap(&self) -> u32 {
        self.ladder.level().fps_cap.min(MAX_FPS)
    }

    fn can_drop_aux(&self) -> bool {
        self.caps.chroma.contains(&ChromaMode::Single420)
    }

    fn active_chroma(&self) -> ChromaMode {
        if self.ladder.level().aux || !self.can_drop_aux() {
            self.base_chroma
        } else {
            ChromaMode::Single420
        }
    }

    fn update_fps_cmd(&mut self) {
        let sustainable = if self.encode_us > 0.0 {
            (1e6 / (self.encode_us * 1.1)).clamp(5.0, MAX_FPS as f64) as u32
        } else {
            MAX_FPS
        };
        self.fps_cmd = self.fps_cap().min(sustainable).max(1);
    }

    fn send_config(&mut self) {
        self.sent_fps_cap = self.fps_cap();
        self.writer.send(
            stream_config(
                self.codec,
                self.chroma,
                self.video.pipeline(),
                &self.monitor,
                self.stream,
                self.base_stream,
                self.sent_fps_cap,
            ),
            Vec::new(),
        );
    }

    fn apply_stream_params(&mut self) -> Result<bool> {
        self.update_fps_cmd();
        let level = self.ladder.level();
        let chroma = self.active_chroma();
        let want = EncoderSettings::fit_extent(
            ((self.base_stream.0 as f32 * level.scale) as u32).max(2) & !1,
            ((self.base_stream.1 as f32 * level.scale) as u32).max(2) & !1,
            self.encoder_max,
        );
        if want == self.stream && chroma == self.chroma {
            self.apply_rate();
            return Ok(true);
        }
        let streams = if chroma == ChromaMode::Dual420 { 2 } else { 1 };
        self.ctl
            .reconfigure(want.0 as u64 * want.1 as u64, streams, MAX_FPS);
        let settings = EncoderSettings {
            width: want.0,
            height: want.1,
            bitrate: self.ctl.stream_bitrate(),
            framerate: self.fps_cmd,
            vbv_ms: self.ctl.vbv_ms(self.fps_cmd),
        };
        match VideoEncoder::new(&self.video, &settings, chroma == ChromaMode::Dual420) {
            Ok(encoder) => {
                tracing::info!(
                    width = want.0,
                    height = want.1,
                    ?chroma,
                    fps_cap = self.fps_cap(),
                    level = self.ladder.index(),
                    "stream reconfigured"
                );
                self.encoder = encoder;
                self.settings = settings;
                self.stream = want;
                self.chroma = chroma;
                self.want_keyframe = true;
                self.encode_us = 0.0;
                self.refines = 0;
                self.next_refine_at = Instant::now();
                Ok(true)
            }
            Err(e) => {
                tracing::warn!(error = %e, width = want.0, height = want.1, "encoder rejected size; keeping current");
                Ok(false)
            }
        }
    }

    fn note_encode_time(&mut self, enc_us: f64) {
        self.encode_us = if self.encode_us == 0.0 {
            enc_us
        } else {
            0.8 * self.encode_us + 0.2 * enc_us
        };
        let before = self.fps_cmd;
        self.update_fps_cmd();
        let moved = (self.fps_cmd as f64 - before as f64).abs() / before.max(1) as f64;
        if moved > 0.15 {
            self.apply_rate();
        } else {
            self.fps_cmd = before;
        }
    }

    fn apply_rate(&mut self) {
        let bitrate = self.ctl.stream_bitrate();
        let vbv = self.ctl.vbv_ms(self.fps_cmd);
        self.settings.bitrate = bitrate;
        self.settings.framerate = self.fps_cmd;
        self.settings.vbv_ms = vbv;
        self.encoder.set_rate(bitrate, self.fps_cmd, vbv);
    }

    fn fall_back_to_cpu(&mut self) -> Result<()> {
        self.video = VideoTier::Cpu;
        self.encoder_max = stream_limit(gliff_sw::Encoder::MAX_SIZE, &self.caps)?;
        self.base_stream =
            EncoderSettings::fit_extent(self.base_stream.0, self.base_stream.1, self.encoder_max);
        let level = self.ladder.level();
        self.stream = EncoderSettings::fit_extent(
            ((self.base_stream.0 as f32 * level.scale) as u32).max(2) & !1,
            ((self.base_stream.1 as f32 * level.scale) as u32).max(2) & !1,
            self.encoder_max,
        );
        let streams = if self.chroma == ChromaMode::Dual420 {
            2
        } else {
            1
        };
        self.ctl.reconfigure(
            self.stream.0 as u64 * self.stream.1 as u64,
            streams,
            MAX_FPS,
        );
        self.settings = EncoderSettings {
            width: self.stream.0,
            height: self.stream.1,
            bitrate: self.ctl.stream_bitrate(),
            framerate: self.fps_cmd,
            vbv_ms: self.ctl.vbv_ms(self.fps_cmd),
        };
        self.encoder = VideoEncoder::new(
            &self.video,
            &self.settings,
            self.chroma == ChromaMode::Dual420,
        )?;
        self.encode_us = 0.0;
        self.want_keyframe = true;
        self.refines = 0;
        self.next_refine_at = Instant::now();
        self.send_config();
        Ok(())
    }

    fn encode_and_send(
        &mut self,
        frame: &CapturedFrame,
        app_limited: bool,
    ) -> Result<Option<usize>> {
        let (width, height) = self.stream;
        let key = std::mem::take(&mut self.want_keyframe);
        let t0 = Instant::now();
        let encoded = match self.encoder.encode(frame, self.stream, key) {
            Ok(e) => e,
            Err(e) if matches!(self.video, VideoTier::Gpu(_)) && !self.gpu_encoded => {
                tracing::warn!(
                    error = %format!("{e:#}"),
                    "first GPU encode failed; falling back to the CPU pipeline"
                );
                self.fall_back_to_cpu()?;
                // Re-encode the exact same captured frame on CPU right away.
                self.encoder.encode(frame, self.stream, true)?
            }
            Err(e) => return Err(e),
        };
        self.gpu_encoded = true;
        let enc_us = t0.elapsed().as_micros();
        let aux = encoded.aux.unwrap_or_default();
        tracing::debug!(
            frame_id = self.frame_id,
            key = encoded.keyframe,
            main = encoded.main.len(),
            aux = aux.len(),
            enc_us,
            "queued frame"
        );
        let msg = ServerMsg::VideoFrame {
            frame_id: self.frame_id,
            pts_us: now_ms() * 1000,
            keyframe: encoded.keyframe,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: width as i32,
                height: height as i32,
            }],
            data_len: encoded.main.len() as u32,
            aux_len: aux.len() as u32,
        };
        let total = encoded.main.len() + aux.len();
        let now = Instant::now();
        let cap = self.link.cap_bytes(now, self.ctl.is_slow_start());
        let app_limited = app_limited
            || (!self.blocked_noted
                && self.link.inflight_bytes() + total as u64 + self.link.est_frame_bytes() <= cap);
        self.writer.send(msg, vec![encoded.main, aux]);
        self.ctl.note_frame_sent(now);
        self.link.on_sent(t0, self.frame_id, total, app_limited);
        self.note_encode_time(enc_us as f64);
        let interval = self.frame_interval();
        self.next_send_at = (self.next_send_at + interval).max(t0 + interval);
        self.blocked_noted = false;
        self.frame_id += 1;
        Ok(Some(total))
    }
}

enum VideoTier {
    Gpu(SharedDevice),
    Cpu,
}

impl VideoTier {
    fn open(mode: VideoMode, device: SharedDevice) -> Self {
        if mode == VideoMode::Cpu {
            tracing::info!("using the CPU video pipeline as requested");
            return Self::Cpu;
        }
        match GpuEncoder::probe(&device) {
            Ok(name) => {
                tracing::info!(
                    gpu = %device.adapter_name(),
                    encoder = %name,
                    "using the GPU video pipeline (D3D11 + Media Foundation)"
                );
                Self::Gpu(device)
            }
            Err(e) => {
                tracing::warn!(
                    error = %format!("{e:#}"),
                    "no usable hardware H.264 encoder; falling back to the CPU pipeline"
                );
                Self::Cpu
            }
        }
    }

    fn encoder_max(&self) -> (u32, u32) {
        match self {
            Self::Gpu(_) => GpuEncoder::MAX_SIZE,
            Self::Cpu => gliff_sw::Encoder::MAX_SIZE,
        }
    }

    fn pipeline(&self) -> VideoPipeline {
        match self {
            Self::Gpu(_) => VideoPipeline::Gpu,
            Self::Cpu => VideoPipeline::Cpu,
        }
    }
}

struct VideoStart {
    video: VideoTier,
    chroma: ChromaMode,
    stream: (u32, u32),
    encoder_max: (u32, u32),
    ctl: RateController,
    settings: EncoderSettings,
    encoder: VideoEncoder,
}

impl VideoStart {
    fn open(
        video: VideoTier,
        cfg: &Config,
        caps: &ClientCaps,
        monitor: &MonitorInfo,
        fps: u32,
    ) -> Result<Self> {
        let prefer_single =
            cfg.low_bandwidth || (matches!(video, VideoTier::Cpu) && !cfg.full_chroma);
        let chroma = if !caps.chroma.contains(&ChromaMode::Dual420)
            || (prefer_single && caps.chroma.contains(&ChromaMode::Single420))
        {
            ChromaMode::Single420
        } else {
            ChromaMode::Dual420
        };
        let encoder_max = stream_limit(video.encoder_max(), caps)?;
        let stream = EncoderSettings::fit_extent(monitor.width, monitor.height, encoder_max);
        let streams = if chroma == ChromaMode::Dual420 { 2 } else { 1 };
        let ctl = RateController::new(
            stream.0 as u64 * stream.1 as u64,
            streams,
            MAX_FPS,
            cfg.bitrate,
        );
        let settings = EncoderSettings {
            width: stream.0,
            height: stream.1,
            bitrate: ctl.stream_bitrate(),
            framerate: fps,
            vbv_ms: ctl.vbv_ms(fps),
        };
        let encoder = VideoEncoder::new(&video, &settings, chroma == ChromaMode::Dual420)
            .context("create encoder")?;
        Ok(Self {
            video,
            chroma,
            stream,
            encoder_max,
            ctl,
            settings,
            encoder,
        })
    }
}

enum VideoEncoder {
    Gpu(Box<GpuEncoder>),
    Cpu(Box<gliff_sw::Encoder>),
}

impl VideoEncoder {
    fn new(tier: &VideoTier, settings: &EncoderSettings, dual: bool) -> Result<Self> {
        match tier {
            VideoTier::Gpu(device) => Ok(Self::Gpu(Box::new(GpuEncoder::new(
                device.clone(),
                settings.clone(),
                dual,
            )?))),
            VideoTier::Cpu => Ok(Self::Cpu(Box::new(gliff_sw::Encoder::new(
                gliff_sw::EncoderSettings {
                    width: settings.width,
                    height: settings.height,
                    bitrate: settings.bitrate,
                    framerate: settings.framerate,
                },
                dual,
            )?))),
        }
    }

    fn set_rate(&mut self, bitrate: u32, framerate: u32, vbv_ms: u32) {
        match self {
            Self::Gpu(enc) => enc.set_rate(bitrate, framerate, vbv_ms),
            Self::Cpu(enc) => {
                let s = enc.settings();
                if cpu_rebuild_due(
                    (s.bitrate, s.framerate),
                    (bitrate, framerate),
                    enc.rebuilt_at().elapsed(),
                ) {
                    enc.set_rate(bitrate, framerate);
                }
            }
        }
    }

    fn encode(
        &mut self,
        frame: &CapturedFrame,
        stream: (u32, u32),
        force_keyframe: bool,
    ) -> Result<EncodedFrame> {
        match self {
            Self::Gpu(enc) => enc.encode(frame, force_keyframe),
            Self::Cpu(enc) => {
                let image = frame.read_bgra()?;
                let (w, h) = (stream.0 as usize, stream.1 as usize);
                let pixels = if (image.width, image.height) == (w, h) {
                    image.pixels
                } else {
                    gliff_proto::color::downscale_bgra(
                        &image.pixels,
                        image.width,
                        image.height,
                        w,
                        h,
                    )
                };
                let f = enc.encode_bgra(&pixels, force_keyframe)?;
                Ok(EncodedFrame {
                    main: f.main,
                    aux: f.aux,
                    keyframe: f.keyframe,
                })
            }
        }
    }
}

fn stream_limit(encoder_max: (u32, u32), caps: &ClientCaps) -> Result<(u32, u32)> {
    let w = encoder_max.0.min(caps.max_width) & !1;
    let h = encoder_max.1.min(caps.max_height) & !1;
    anyhow::ensure!(w >= 2 && h >= 2, "no usable stream size in common");
    Ok((w, h))
}

fn stream_config(
    codec: Codec,
    chroma: ChromaMode,
    pipeline: VideoPipeline,
    monitor: &MonitorInfo,
    stream: (u32, u32),
    view: (u32, u32),
    fps_cap: u32,
) -> ServerMsg {
    let effective_scale = monitor.scale * stream.0 as f32 / monitor.width.max(1) as f32;
    ServerMsg::StreamConfig {
        codec,
        chroma,
        pipeline: Some(pipeline),
        width: stream.0,
        height: stream.1,
        scale_milli: (effective_scale * 1000.0).round() as u32,
        extradata: Vec::new(),
        aux_extradata: None,
        view_width: view.0,
        view_height: view.1,
        fps_cap,
    }
}
