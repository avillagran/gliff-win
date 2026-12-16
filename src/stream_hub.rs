//! Shared per-monitor capture and encode hub.
//!
//! Multiple client sessions watching the same Windows monitor (for example
//! `winpc` open on two Linux machines, or two tabs targeting the same output)
//! share **one** DXGI capture feed, **one** D3D11 compute color-conversion
//! pipeline, and **one** hardware H.264 encoder pipeline. Encoded access units
//! are fanned out zero-copy via [`bytes::Bytes`] inside [`Arc<SharedEncodedFrame>`].
//!
//! This keeps GPU usage and concurrent NVENC/AMF/QSV sessions bounded so local
//! GPU-heavy applications (such as OBS or games) are never starved.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use gliff_proto::{ChromaMode, ClientCaps, Codec, VideoPipeline};
use gliff_sw::VideoMode;
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::Notify;

use crate::capture::{CapturedFrame, Capturer, SharedDevice};
use crate::gpu::{self, GpuEncoder};
use crate::platform::{CaptureEvent, EncodedFrame, EncoderSettings, MonitorInfo};
use crate::rate::{cpu_rate_update_due, RateController};

pub const MAX_FPS: u32 = 60;
const MAX_REFINES_CPU: u8 = 8;
const MAX_REFINES_GPU: u8 = 0;
const REFINE_EVERY: Duration = Duration::from_millis(200);
const FIRST_FRAME_DEADLINE: Duration = Duration::from_millis(700);
/// Release idle CPU encoder buffers after this much silence (including when
/// every subscriber is paused via `stream-pause`).
const CPU_HIBERNATE_AFTER: Duration = Duration::from_secs(30);
/// Minimum spacing between backpressure-triggered recovery keyframes so a
/// single slow client cannot force constant IDRs on fast LAN subscribers.
const BACKPRESSURE_KF_COOLDOWN: Duration = Duration::from_millis(500);
/// Target encoder duty-cycle divisor (`1 / 2.2 ~= 45%`): lets an uncontended
/// GPU run at full 60 fps (`encode_us` <= ~7.5 ms) while gracefully stepping
/// down when OBS or another app shares the GPU encoder.
const ENCODE_HEADROOM_FACTOR: f64 = 2.2;

/// Compute a sustainable encode FPS that leaves GPU headroom for local apps
/// like OBS instead of chasing 90-100% encoder utilization.
pub fn sustainable_fps(encode_us: f64, fps_cap: u32, max_fps: u32) -> u32 {
    let cap = fps_cap.min(max_fps).max(1);
    if encode_us <= 0.0 {
        return cap;
    }
    let sustainable = (1e6 / (encode_us * ENCODE_HEADROOM_FACTOR)).clamp(5.0, max_fps as f64);
    cap.min(sustainable as u32).max(1)
}

/// Snapshot of the active stream configuration broadcast to subscribers.
#[derive(Debug, Clone)]
pub struct StreamConfigSnapshot {
    pub codec: Codec,
    pub chroma: ChromaMode,
    pub pipeline: VideoPipeline,
    pub monitor: MonitorInfo,
    pub stream: (u32, u32),
    pub view: (u32, u32),
    pub fps_cap: u32,
}

/// One encoded H.264 access unit (main + optional 4:4:4 aux) shared zero-copy
/// across every subscriber watching a monitor.
#[derive(Debug)]
pub struct SharedEncodedFrame {
    pub seq: u64,
    pub main: Bytes,
    pub aux: Bytes,
    pub keyframe: bool,
    pub width: u32,
    pub height: u32,
    pub encode_us: u64,
}

/// Events delivered from a [`SharedStream`] to each subscribed client session.
pub enum StreamEvent {
    Config(StreamConfigSnapshot),
    Frame(Arc<SharedEncodedFrame>),
    CursorShape {
        width: u32,
        height: u32,
        hot_x: i32,
        hot_y: i32,
        argb: Bytes,
    },
    CursorPos {
        x: f64,
        y: f64,
        visible: bool,
    },
    MonitorChanged(MonitorInfo),
    Error(String),
    Stopped,
}

/// Summary of currently live shared streams for `ssh <host> status`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HubStats {
    pub streams: usize,
    pub subscribers: usize,
    pub hw_encoders: usize,
    pub max_hw_encoders: usize,
}

/// Return live shared stream, subscriber, and hardware encoder counts.
pub fn stats() -> HubStats {
    let (hw_encoders, max_hw_encoders) = gpu::hw_encoder_usage();
    let Some(registry) = SHARED_STREAMS.get() else {
        return HubStats {
            streams: 0,
            subscribers: 0,
            hw_encoders,
            max_hw_encoders,
        };
    };
    let mut map = registry.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    let mut streams = 0usize;
    let mut subscribers = 0usize;
    for weak in map.values() {
        if let Some(stream) = weak.upgrade() {
            if stream.is_running() {
                streams += 1;
                subscribers += stream.subscriber_count();
            }
        }
    }
    HubStats {
        streams,
        subscribers,
        hw_encoders,
        max_hw_encoders,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StreamKey {
    output_name: String,
    adapter_index: u32,
    dual: bool,
    cpu_only: bool,
}

struct Subscriber {
    id: u64,
    tx: UnboundedSender<StreamEvent>,
    strip_aux: bool,
    awaiting_keyframe: bool,
    ready: bool,
    paused: bool,
    target_bitrate: u32,
    fps_cap: u32,
    vbv_ms: u32,
}

struct HubState {
    subs: Vec<Subscriber>,
    config: StreamConfigSnapshot,
    last_cursor_shape: Option<(u32, u32, i32, i32, Bytes)>,
    want_keyframe: bool,
    backpressure_kf_at: Option<Instant>,
    rate_dirty: bool,
    stop: bool,
}

impl HubState {
    fn has_ready_subscriber(&self) -> bool {
        self.subs.iter().any(|s| s.ready && !s.paused)
    }

    fn effective_budget(&self) -> Option<(u32, u32, u32)> {
        if self.subs.is_empty() {
            return None;
        }
        let active_count = self.subs.iter().filter(|s| !s.paused).count();
        let active_only = active_count > 0;
        let considered = if active_only {
            active_count
        } else {
            self.subs.len()
        };
        // Use the lowest fps_cap / bitrate requested by active subscribers,
        // keeping a sensible floor when multiple clients share the stream so
        // one congested client does not collapse quality for LAN peers.
        let multi = considered > 1;
        let mut min_bitrate = u32::MAX;
        let mut min_fps = MAX_FPS;
        let mut min_vbv = u32::MAX;
        for s in self.subs.iter().filter(|s| !active_only || !s.paused) {
            min_bitrate = min_bitrate.min(s.target_bitrate);
            min_fps = min_fps.min(s.fps_cap);
            min_vbv = min_vbv.min(s.vbv_ms);
        }
        if multi {
            min_bitrate = min_bitrate.max(3_000_000);
            min_fps = min_fps.max(15);
        }
        Some((
            min_bitrate.max(100_000),
            min_fps.clamp(1, MAX_FPS),
            min_vbv.clamp(100, 2_000),
        ))
    }
}

struct SharedStreamInner {
    state: Mutex<HubState>,
    wake: Notify,
    capturer_wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl SharedStreamInner {
    fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wake_worker(&self) {
        self.wake.notify_one();
    }

    fn notify_activity(&self) {
        if let Some(cb) = self
            .capturer_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            cb();
        }
    }
}

struct SharedStream {
    inner: Arc<SharedStreamInner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl SharedStream {
    fn is_running(&self) -> bool {
        self.thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|t| !t.is_finished())
    }

    fn subscriber_count(&self) -> usize {
        self.inner.lock().subs.len()
    }
}

impl Drop for SharedStream {
    fn drop(&mut self) {
        self.inner.lock().stop = true;
        self.inner.wake_worker();
        if let Some(thread) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = thread.join();
        }
    }
}

/// Subscription handle held by one client [`crate::session`] into a shared
/// per-monitor capture+encode pipeline. Automatically unsubscribes on drop,
/// tearing down the encoder and DXGI capture when the last client leaves.
pub struct StreamSubscription {
    stream: Arc<SharedStream>,
    sub_id: u64,
    strip_aux: bool,
}

impl StreamSubscription {
    /// Mark this subscriber ready to accept the next encoded frame.
    pub fn mark_ready(&self) {
        let mut st = self.stream.inner.lock();
        if let Some(sub) = st.subs.iter_mut().find(|s| s.id == self.sub_id) {
            if !sub.ready {
                sub.ready = true;
                drop(st);
                self.stream.inner.wake_worker();
            }
        }
    }

    /// Pause or resume video/cursor delivery for this subscriber. When every
    /// subscriber on a monitor is paused, capture and encoding stop until one
    /// resumes.
    pub fn set_paused(&self, paused: bool) {
        let mut cursor_replay = None;
        let mut changed = false;
        {
            let mut st = self.stream.inner.lock();
            if let Some(idx) = st.subs.iter().position(|s| s.id == self.sub_id) {
                if st.subs[idx].paused != paused {
                    st.subs[idx].paused = paused;
                    st.rate_dirty = true;
                    changed = true;
                    if !paused {
                        st.subs[idx].awaiting_keyframe = true;
                        st.want_keyframe = true;
                        if let Some(shape) = st.last_cursor_shape.clone() {
                            cursor_replay = Some((st.subs[idx].tx.clone(), shape));
                        }
                    }
                }
            }
        }
        if let Some((tx, (width, height, hot_x, hot_y, argb))) = cursor_replay {
            let _ = tx.send(StreamEvent::CursorShape {
                width,
                height,
                hot_x,
                hot_y,
                argb,
            });
        }
        if changed {
            if !paused {
                self.stream.inner.notify_activity();
            }
            self.stream.inner.wake_worker();
        }
    }

    /// Ask the shared encoder to emit an IDR keyframe as soon as possible.
    pub fn request_keyframe(&self) {
        let mut st = self.stream.inner.lock();
        if let Some(sub) = st.subs.iter_mut().find(|s| s.id == self.sub_id) {
            sub.awaiting_keyframe = true;
        }
        st.want_keyframe = true;
        drop(st);
        self.stream.inner.wake_worker();
    }

    /// Report this subscriber's latest rate-controller budget to the shared encoder.
    pub fn update_budget(&self, bitrate: u32, fps_cap: u32, vbv_ms: u32) {
        let mut st = self.stream.inner.lock();
        if let Some(sub) = st.subs.iter_mut().find(|s| s.id == self.sub_id) {
            if sub.target_bitrate != bitrate || sub.fps_cap != fps_cap || sub.vbv_ms != vbv_ms {
                sub.target_bitrate = bitrate;
                sub.fps_cap = fps_cap;
                sub.vbv_ms = vbv_ms;
                st.rate_dirty = true;
                drop(st);
                self.stream.inner.wake_worker();
            }
        }
    }

    /// Wake the underlying DXGI capture feed immediately on client input.
    pub fn notify_activity(&self) {
        self.stream.inner.notify_activity();
    }

    /// Whether this subscriber strips the auxiliary 4:4:4 stream (e.g. a
    /// `Single420` client piggybacking on an existing `Dual420` encoder).
    pub fn strip_aux(&self) -> bool {
        self.strip_aux
    }
}

impl Drop for StreamSubscription {
    fn drop(&mut self) {
        let mut st = self.stream.inner.lock();
        st.subs.retain(|s| s.id != self.sub_id);
        st.rate_dirty = true;
        drop(st);
        self.stream.inner.wake_worker();
    }
}

static NEXT_STREAM_SUB_ID: AtomicU64 = AtomicU64::new(1);
static SHARED_STREAMS: OnceLock<Mutex<HashMap<StreamKey, Weak<SharedStream>>>> = OnceLock::new();

/// Initial rate-control budget supplied by a subscribing session.
#[derive(Debug, Clone, Copy)]
pub struct StreamBudget {
    pub bitrate: u32,
    pub fps_cap: u32,
    pub vbv_ms: u32,
}

/// Subscribe a client session to the shared capture+encode stream for `monitor`,
/// starting a new pipeline only if no compatible stream is already running.
pub fn subscribe(
    device: SharedDevice,
    monitor: MonitorInfo,
    cfg: &crate::session::Config,
    caps: &ClientCaps,
    tx: UnboundedSender<StreamEvent>,
    budget: StreamBudget,
) -> Result<(StreamSubscription, StreamConfigSnapshot)> {
    let want_dual = !cfg.low_bandwidth
        && caps.chroma.contains(&ChromaMode::Dual420)
        && (cfg.video != VideoMode::Cpu || cfg.full_chroma);
    let requested_chroma = if want_dual {
        ChromaMode::Dual420
    } else if caps.chroma.contains(&ChromaMode::Single420) {
        ChromaMode::Single420
    } else {
        ChromaMode::Dual420
    };
    let can_single = caps.chroma.contains(&ChromaMode::Single420);
    let output_name = monitor.name.to_ascii_uppercase();

    let registry = SHARED_STREAMS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = registry.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);

    // 1. Exact match on (output, adapter, dual, cpu_only).
    let exact_key = StreamKey {
        output_name: output_name.clone(),
        adapter_index: monitor.adapter_index,
        dual: requested_chroma == ChromaMode::Dual420,
        cpu_only: cfg.video == VideoMode::Cpu,
    };
    let reused = map
        .get(&exact_key)
        .and_then(Weak::upgrade)
        .filter(|s| s.is_running())
        .map(|s| (s, false))
        .or_else(|| {
            // 2. A Single420 client can piggyback zero-cost on an already-running
            // Dual420 stream for the same output by simply omitting `aux`.
            if requested_chroma == ChromaMode::Single420 {
                let dual_key = StreamKey {
                    dual: true,
                    ..exact_key.clone()
                };
                if let Some(s) = map
                    .get(&dual_key)
                    .and_then(Weak::upgrade)
                    .filter(|s| s.is_running())
                {
                    return Some((s, true));
                }
            }
            // 3. Conversely, if a Single420 stream is already live (for example
            // because the hardware encoder cap degraded a second monitor to 4:2:0)
            // and this client supports Single420, reuse it instead of opening
            // duplicate encoders for the same display.
            if requested_chroma == ChromaMode::Dual420 && can_single {
                let single_key = StreamKey {
                    dual: false,
                    ..exact_key.clone()
                };
                if let Some(s) = map
                    .get(&single_key)
                    .and_then(Weak::upgrade)
                    .filter(|s| s.is_running())
                {
                    return Some((s, false));
                }
            }
            None
        });

    let (stream, strip_aux) = if let Some((existing, strip_aux)) = reused {
        tracing::info!(
            display = %monitor.name,
            subscribers = existing.subscriber_count() + 1,
            strip_aux,
            "attaching client to existing shared capture+encode stream"
        );
        (existing, strip_aux)
    } else {
        let (stream, actual_chroma) = start_shared_stream(
            device,
            monitor,
            cfg,
            caps,
            requested_chroma,
            can_single,
            budget.fps_cap,
        )?;
        let actual_key = StreamKey {
            dual: actual_chroma == ChromaMode::Dual420,
            ..exact_key
        };
        map.insert(actual_key, Arc::downgrade(&stream));
        (stream, false)
    };
    drop(map);

    let sub_id = NEXT_STREAM_SUB_ID.fetch_add(1, Ordering::Relaxed);
    let (mut snapshot, cursor_shape) = {
        let mut st = stream.inner.lock();
        st.subs.push(Subscriber {
            id: sub_id,
            tx: tx.clone(),
            strip_aux,
            awaiting_keyframe: true,
            ready: true,
            paused: false,
            target_bitrate: budget.bitrate,
            fps_cap: budget.fps_cap,
            vbv_ms: budget.vbv_ms,
        });
        st.want_keyframe = true;
        st.rate_dirty = true;
        (st.config.clone(), st.last_cursor_shape.clone())
    };
    if strip_aux {
        snapshot.chroma = ChromaMode::Single420;
    }
    if let Some((width, height, hot_x, hot_y, argb)) = cursor_shape {
        let _ = tx.send(StreamEvent::CursorShape {
            width,
            height,
            hot_x,
            hot_y,
            argb,
        });
    }
    stream.inner.wake_worker();

    Ok((
        StreamSubscription {
            stream,
            sub_id,
            strip_aux,
        },
        snapshot,
    ))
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
        if gpu::available_hw_encoders() == 0 {
            let (active, max) = gpu::hw_encoder_usage();
            tracing::warn!(
                active,
                max,
                "hardware encoder cap reached; using the CPU pipeline to preserve GPU headroom"
            );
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
                if cpu_rate_update_due((s.bitrate, s.framerate), (bitrate, framerate)) {
                    enc.set_rate(bitrate, framerate);
                }
            }
        }
    }

    fn hibernate(&mut self) -> bool {
        match self {
            Self::Gpu(_) => false,
            Self::Cpu(enc) => enc.hibernate(),
        }
    }

    fn is_hibernated(&self) -> bool {
        match self {
            Self::Gpu(_) => false,
            Self::Cpu(enc) => enc.is_hibernated(),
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

struct OpenedPipeline {
    tier: VideoTier,
    chroma: ChromaMode,
    stream: (u32, u32),
    encoder_max: (u32, u32),
    settings: EncoderSettings,
    encoder: VideoEncoder,
}

fn open_pipeline(
    device: SharedDevice,
    monitor: &MonitorInfo,
    cfg: &crate::session::Config,
    caps: &ClientCaps,
    requested_chroma: ChromaMode,
    can_single: bool,
    start_fps: u32,
) -> Result<OpenedPipeline> {
    let tier = VideoTier::open(cfg.video, device);
    let try_open = |tier: VideoTier, chroma: ChromaMode| -> Result<OpenedPipeline> {
        let encoder_max = stream_limit(tier.encoder_max(), caps)?;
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
            framerate: start_fps,
            vbv_ms: ctl.vbv_ms(start_fps),
        };
        let encoder = VideoEncoder::new(&tier, &settings, chroma == ChromaMode::Dual420)
            .context("create encoder")?;
        Ok(OpenedPipeline {
            tier,
            chroma,
            stream,
            encoder_max,
            settings,
            encoder,
        })
    };

    if let VideoTier::Gpu(dev) = tier {
        let avail = gpu::available_hw_encoders();
        let want_dual = requested_chroma == ChromaMode::Dual420;
        if want_dual && avail >= 2 {
            match try_open(VideoTier::Gpu(dev.clone()), ChromaMode::Dual420) {
                Ok(p) => return Ok(p),
                Err(e) => {
                    tracing::warn!(
                        error = %format!("{e:#}"),
                        "GPU Dual420 encoder failed; trying Single420/CPU fallback"
                    );
                }
            }
        }
        if (!want_dual || can_single) && gpu::available_hw_encoders() >= 1 {
            match try_open(VideoTier::Gpu(dev), ChromaMode::Single420) {
                Ok(p) => {
                    if want_dual {
                        tracing::info!(
                            display = %monitor.name,
                            "opened shared GPU stream in 4:2:0 to stay within hardware encoder budget"
                        );
                    }
                    return Ok(p);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %format!("{e:#}"),
                        "GPU Single420 encoder failed; falling back to CPU pipeline"
                    );
                }
            }
        }
        let cpu_chroma = if cfg.full_chroma && !can_single {
            ChromaMode::Dual420
        } else if can_single && !cfg.full_chroma {
            ChromaMode::Single420
        } else {
            requested_chroma
        };
        return try_open(VideoTier::Cpu, cpu_chroma);
    }

    let cpu_chroma = if can_single && !cfg.full_chroma {
        ChromaMode::Single420
    } else {
        requested_chroma
    };
    try_open(VideoTier::Cpu, cpu_chroma)
}

fn start_shared_stream(
    device: SharedDevice,
    monitor: MonitorInfo,
    cfg: &crate::session::Config,
    caps: &ClientCaps,
    requested_chroma: ChromaMode,
    can_single: bool,
    start_fps: u32,
) -> Result<(Arc<SharedStream>, ChromaMode)> {
    let opened = open_pipeline(
        device.clone(),
        &monitor,
        cfg,
        caps,
        requested_chroma,
        can_single,
        start_fps,
    )?;
    let actual_chroma = opened.chroma;
    let initial_config = StreamConfigSnapshot {
        codec: Codec::H264,
        chroma: opened.chroma,
        pipeline: opened.tier.pipeline(),
        monitor: monitor.clone(),
        stream: opened.stream,
        view: opened.stream,
        fps_cap: start_fps,
    };

    let inner = Arc::new(SharedStreamInner {
        state: Mutex::new(HubState {
            subs: Vec::new(),
            config: initial_config,
            last_cursor_shape: None,
            want_keyframe: true,
            backpressure_kf_at: None,
            rate_dirty: false,
            stop: false,
        }),
        wake: Notify::new(),
        capturer_wake: Mutex::new(None),
    });

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    let worker_inner = Arc::clone(&inner);
    let caps_clone = caps.clone();
    let cfg_clone = cfg.clone();
    let thread_name = format!("gliff-stream-{}", monitor.name);
    let thread = std::thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(anyhow::Error::from(e)));
                    return;
                }
            };
            rt.block_on(run_stream_worker(
                device,
                monitor,
                cfg_clone,
                caps_clone,
                opened,
                worker_inner,
                ready_tx,
            ));
        })
        .context("spawn shared stream worker thread")?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok((
            Arc::new(SharedStream {
                inner,
                thread: Mutex::new(Some(thread)),
            }),
            actual_chroma,
        )),
        Ok(Err(e)) => {
            let _ = thread.join();
            Err(e)
        }
        Err(_) => {
            let _ = thread.join();
            bail!("shared stream worker exited during startup")
        }
    }
}

async fn run_stream_worker(
    device: SharedDevice,
    mut monitor: MonitorInfo,
    cfg: crate::session::Config,
    caps: ClientCaps,
    mut pipe: OpenedPipeline,
    inner: Arc<SharedStreamInner>,
    ready_tx: std::sync::mpsc::SyncSender<Result<()>>,
) {
    let (cap_tx, mut cap_rx) = mpsc::unbounded_channel::<CaptureEvent>();
    let capturer = match Capturer::start(device, monitor.clone(), cap_tx)
        .context("start DXGI capture for shared stream")
    {
        Ok(c) => Arc::new(c),
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    {
        let cap_wake = Arc::clone(&capturer);
        *inner
            .capturer_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner()) =
            Some(Arc::new(move || cap_wake.notify_activity()));
    }
    let _ = ready_tx.send(Ok(()));

    let mut pending: Option<CapturedFrame> = None;
    let mut last_frame: Option<CapturedFrame> = None;
    let mut capture_asked = false;
    let mut gpu_encoded = false;
    let mut seq: u64 = 0;
    let mut fps_cap: u32 = pipe.settings.framerate.clamp(1, MAX_FPS);
    let mut fps_cmd: u32 = fps_cap;
    let mut encode_us: f64 = 0.0;
    let mut next_encode_at = Instant::now();
    let mut last_encode_at = Instant::now();
    let mut refines: u8 = MAX_REFINES_CPU;
    let mut next_refine_at = Instant::now();
    let mut recaptured = false;
    let first_frame_deadline =
        tokio::time::Instant::from_std(Instant::now() + FIRST_FRAME_DEADLINE);

    loop {
        // 1. Check stop, subscriber readiness, rate changes, and keyframe flags.
        let (stop, has_ready, want_kf_now, bp_kf_at, rate_update) = {
            let mut st = inner.lock();
            if st.stop {
                (true, false, false, None, None)
            } else {
                let now = Instant::now();
                let has_ready = st.has_ready_subscriber();
                let bp_due = st.backpressure_kf_at.is_some_and(|t| now >= t);
                let want_kf = st.want_keyframe || bp_due;
                let bp_at = if bp_due { None } else { st.backpressure_kf_at };
                let rate_update = if st.rate_dirty {
                    st.rate_dirty = false;
                    st.effective_budget()
                } else {
                    None
                };
                (false, has_ready, want_kf, bp_at, rate_update)
            }
        };
        if stop {
            break;
        }

        if let Some((bitrate, sub_fps_cap, vbv_ms)) = rate_update {
            fps_cap = sub_fps_cap;
            fps_cmd = sustainable_fps(encode_us, fps_cap, MAX_FPS);
            let streams = if pipe.chroma == ChromaMode::Dual420 {
                2
            } else {
                1
            };
            let per_stream = (bitrate / streams).max(100_000);
            pipe.settings.bitrate = per_stream;
            pipe.settings.framerate = fps_cmd;
            pipe.settings.vbv_ms = vbv_ms;
            pipe.encoder.set_rate(per_stream, fps_cmd, vbv_ms);
            let mut st = inner.lock();
            st.config.fps_cap = fps_cap;
        }

        let max_refines = match pipe.tier.pipeline() {
            VideoPipeline::Gpu => MAX_REFINES_GPU,
            VideoPipeline::Cpu => MAX_REFINES_CPU,
        };

        // 2. Encode when at least one subscriber is ready and pacing allows it.
        let now = Instant::now();
        if has_ready && now >= next_encode_at {
            let frame_to_encode = if let Some(frame) = pending.take() {
                if frame.extent() == (monitor.width, monitor.height) {
                    Some((frame, false))
                } else {
                    None
                }
            } else if want_kf_now || (now >= next_refine_at && refines < max_refines) {
                last_frame
                    .take()
                    .filter(|f| f.extent() == (monitor.width, monitor.height))
                    .map(|f| (f, true))
            } else {
                None
            };

            if let Some((frame, is_reuse)) = frame_to_encode {
                let force_kf = want_kf_now || seq == 0;
                let t0 = Instant::now();
                let encoded = match pipe.encoder.encode(&frame, pipe.stream, force_kf) {
                    Ok(e) => Ok(e),
                    Err(e) if matches!(pipe.tier, VideoTier::Gpu(_)) && !gpu_encoded => {
                        tracing::warn!(
                            error = %format!("{e:#}"),
                            "first shared GPU encode failed; falling back to CPU pipeline"
                        );
                        match fallback_to_cpu(&monitor, &cfg, &caps, fps_cmd, pipe.chroma) {
                            Ok(new_pipe) => {
                                pipe = new_pipe;
                                broadcast_config(&inner, &monitor, &pipe, fps_cap);
                                pipe.encoder.encode(&frame, pipe.stream, true)
                            }
                            Err(fb_err) => Err(fb_err),
                        }
                    }
                    Err(e) => Err(e),
                };

                match encoded {
                    Ok(enc) => {
                        gpu_encoded = true;
                        let dt_us = t0.elapsed().as_micros() as u64;
                        encode_us = if encode_us == 0.0 {
                            dt_us as f64
                        } else {
                            0.8 * encode_us + 0.2 * dt_us as f64
                        };
                        let before_fps = fps_cmd;
                        fps_cmd = sustainable_fps(encode_us, fps_cap, MAX_FPS);
                        if (fps_cmd as f64 - before_fps as f64).abs() / before_fps.max(1) as f64
                            > 0.15
                        {
                            pipe.settings.framerate = fps_cmd;
                            pipe.encoder.set_rate(
                                pipe.settings.bitrate,
                                fps_cmd,
                                pipe.settings.vbv_ms,
                            );
                        } else {
                            fps_cmd = before_fps;
                        }

                        let interval = Duration::from_secs_f64(1.0 / fps_cmd.max(1) as f64);
                        next_encode_at = (next_encode_at + interval).max(t0 + interval);
                        last_encode_at = Instant::now();

                        let shared_frame = Arc::new(SharedEncodedFrame {
                            seq,
                            main: Bytes::from(enc.main),
                            aux: Bytes::from(enc.aux.unwrap_or_default()),
                            keyframe: enc.keyframe,
                            width: pipe.stream.0,
                            height: pipe.stream.1,
                            encode_us: dt_us,
                        });
                        seq += 1;
                        fan_out_frame(&inner, shared_frame);

                        if !is_reuse {
                            refines = 0;
                            next_refine_at = Instant::now() + REFINE_EVERY;
                        } else if !force_kf {
                            refines = refines.saturating_add(1);
                            next_refine_at = Instant::now() + REFINE_EVERY;
                        }
                        last_frame = Some(frame);
                    }
                    Err(e) => {
                        tracing::error!(error = %format!("{e:#}"), "shared encoder failed");
                        broadcast_event(&inner, StreamEvent::Error(format!("{e:#}")));
                        break;
                    }
                }
            }
        }

        // 3. Demand-driven capture pacing: NEVER ask DXGI for another frame while
        // we already have a pending frame or before `next_encode_at`. DXGI
        // accumulates desktop updates for us, so waiting until `next_encode_at`
        // eliminates wasted 144/240 Hz CopyResource + Flush work completely.
        let now = Instant::now();
        let has_ready_now = inner.lock().has_ready_subscriber();
        if has_ready_now && pending.is_none() && !capture_asked && now >= next_encode_at {
            if let Err(e) = capturer.request_frame() {
                tracing::error!(error = %format!("{e:#}"), "request_frame failed");
                broadcast_event(&inner, StreamEvent::Error(format!("{e:#}")));
                break;
            }
            capture_asked = true;
        }

        let need_pace_timer = has_ready_now
            && (pending.is_some() || !capture_asked || (want_kf_now && last_frame.is_some()))
            && now < next_encode_at;
        let need_refine_timer =
            has_ready_now && pending.is_none() && last_frame.is_some() && refines < max_refines;
        let refine_wake = next_refine_at.max(next_encode_at);
        let need_first_frame_timer = has_ready_now && seq == 0 && !recaptured;
        let cpu_hibernate_at = last_encode_at + CPU_HIBERNATE_AFTER;
        let need_hibernate_timer =
            matches!(pipe.tier, VideoTier::Cpu) && !pipe.encoder.is_hibernated();

        tokio::select! {
            ev = cap_rx.recv() => {
                match ev {
                    Some(CaptureEvent::Frame(frame)) => {
                        capture_asked = false;
                        let size = frame.extent();
                        if size != (monitor.width, monitor.height) {
                            monitor.width = size.0;
                            monitor.height = size.1;
                            if let Err(e) = reconfigure_for_monitor(&mut pipe, &monitor, &cfg, &caps, fps_cmd) {
                                tracing::error!(error = %format!("{e:#}"), "monitor resize reconfigure failed");
                                broadcast_event(&inner, StreamEvent::Error(format!("{e:#}")));
                                break;
                            }
                            broadcast_config(&inner, &monitor, &pipe, fps_cap);
                            inner.lock().want_keyframe = true;
                        }
                        pending = Some(frame);
                    }
                    Some(CaptureEvent::MonitorChanged(m)) => {
                        monitor = m.clone();
                        broadcast_event(&inner, StreamEvent::MonitorChanged(m));
                        if let Err(e) = reconfigure_for_monitor(&mut pipe, &monitor, &cfg, &caps, fps_cmd) {
                            tracing::error!(error = %format!("{e:#}"), "MonitorChanged reconfigure failed");
                            broadcast_event(&inner, StreamEvent::Error(format!("{e:#}")));
                            break;
                        }
                        broadcast_config(&inner, &monitor, &pipe, fps_cap);
                        inner.lock().want_keyframe = true;
                    }
                    Some(CaptureEvent::CursorShape { width, height, hot_x, hot_y, argb }) => {
                        let argb = Bytes::from(argb);
                        inner.lock().last_cursor_shape = Some((width, height, hot_x, hot_y, argb.clone()));
                        broadcast_cursor_shape(&inner, width, height, hot_x, hot_y, argb);
                    }
                    Some(CaptureEvent::CursorPos { x, y, visible }) => {
                        broadcast_cursor_pos(&inner, x, y, visible);
                    }
                    Some(CaptureEvent::Stopped) | None => {
                        tracing::warn!(display = %monitor.name, "shared capture stopped");
                        broadcast_event(&inner, StreamEvent::Stopped);
                        break;
                    }
                    Some(CaptureEvent::Error(e)) => {
                        tracing::error!(display = %monitor.name, error = %e, "shared capture error");
                        broadcast_event(&inner, StreamEvent::Error(e));
                        break;
                    }
                }
            }
            _ = inner.wake.notified() => {}
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_encode_at)),
                if need_pace_timer => {}
            _ = tokio::time::sleep_until(first_frame_deadline),
                if need_first_frame_timer =>
            {
                tracing::info!(display = %monitor.name, "no first frame yet; requesting recapture");
                recaptured = true;
                let _ = capturer.recapture();
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(refine_wake)),
                if need_refine_timer => {}
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(cpu_hibernate_at)),
                if need_hibernate_timer =>
            {
                if pipe.encoder.hibernate() {
                    tracing::info!(display = %monitor.name, "hibernated idle CPU encoder");
                }
            }
            _ = async {
                if let Some(at) = bp_kf_at {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
                }
            }, if bp_kf_at.is_some() && has_ready_now => {}
        }
    }

    *inner
        .capturer_wake
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

fn fallback_to_cpu(
    monitor: &MonitorInfo,
    cfg: &crate::session::Config,
    caps: &ClientCaps,
    fps_cmd: u32,
    current_chroma: ChromaMode,
) -> Result<OpenedPipeline> {
    let tier = VideoTier::Cpu;
    let chroma = if cfg.full_chroma && current_chroma == ChromaMode::Dual420 {
        ChromaMode::Dual420
    } else if caps.chroma.contains(&ChromaMode::Single420) {
        ChromaMode::Single420
    } else {
        current_chroma
    };
    let encoder_max = stream_limit(tier.encoder_max(), caps)?;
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
        framerate: fps_cmd,
        vbv_ms: ctl.vbv_ms(fps_cmd),
    };
    let encoder = VideoEncoder::new(&tier, &settings, chroma == ChromaMode::Dual420)?;
    Ok(OpenedPipeline {
        tier,
        chroma,
        stream,
        encoder_max,
        settings,
        encoder,
    })
}

fn reconfigure_for_monitor(
    pipe: &mut OpenedPipeline,
    monitor: &MonitorInfo,
    cfg: &crate::session::Config,
    _caps: &ClientCaps,
    fps_cmd: u32,
) -> Result<()> {
    let want = EncoderSettings::fit_extent(monitor.width, monitor.height, pipe.encoder_max);
    if want == pipe.stream {
        return Ok(());
    }
    let streams = if pipe.chroma == ChromaMode::Dual420 {
        2
    } else {
        1
    };
    let ctl = RateController::new(want.0 as u64 * want.1 as u64, streams, MAX_FPS, cfg.bitrate);
    let settings = EncoderSettings {
        width: want.0,
        height: want.1,
        bitrate: ctl.stream_bitrate(),
        framerate: fps_cmd,
        vbv_ms: ctl.vbv_ms(fps_cmd),
    };
    pipe.encoder = VideoEncoder::new(&pipe.tier, &settings, pipe.chroma == ChromaMode::Dual420)?;
    pipe.settings = settings;
    pipe.stream = want;
    Ok(())
}

fn fan_out_frame(inner: &SharedStreamInner, frame: Arc<SharedEncodedFrame>) {
    let now = Instant::now();
    let targets: Vec<(u64, UnboundedSender<StreamEvent>)> = {
        let mut st = inner.lock();
        if frame.keyframe {
            st.want_keyframe = false;
            st.backpressure_kf_at = None;
        }
        let mut out = Vec::with_capacity(st.subs.len());
        let mut skipped_any = false;
        for sub in &mut st.subs {
            if sub.paused {
                continue;
            }
            if sub.awaiting_keyframe {
                if frame.keyframe && sub.ready {
                    sub.awaiting_keyframe = false;
                    sub.ready = false;
                    out.push((sub.id, sub.tx.clone()));
                } else if frame.keyframe && !sub.ready {
                    // Still backed up when keyframe arrived; schedule another recovery KF.
                    skipped_any = true;
                }
            } else if sub.ready {
                sub.ready = false;
                out.push((sub.id, sub.tx.clone()));
            } else {
                // Subscriber is backed up on network/writer: skip this P-frame
                // instead of buffering unboundedly, and require a clean IDR once
                // it catches up.
                sub.awaiting_keyframe = true;
                skipped_any = true;
            }
        }
        if skipped_any && st.backpressure_kf_at.is_none() {
            st.backpressure_kf_at = Some(now + BACKPRESSURE_KF_COOLDOWN);
        }
        out
    };

    let mut dead = Vec::new();
    for (id, tx) in targets {
        if tx.send(StreamEvent::Frame(Arc::clone(&frame))).is_err() {
            dead.push(id);
        }
    }
    if !dead.is_empty() {
        inner.lock().subs.retain(|s| !dead.contains(&s.id));
    }
}

fn broadcast_config(
    inner: &SharedStreamInner,
    monitor: &MonitorInfo,
    pipe: &OpenedPipeline,
    fps_cap: u32,
) {
    let snapshot = StreamConfigSnapshot {
        codec: Codec::H264,
        chroma: pipe.chroma,
        pipeline: pipe.tier.pipeline(),
        monitor: monitor.clone(),
        stream: pipe.stream,
        view: pipe.stream,
        fps_cap,
    };
    let targets: Vec<(u64, UnboundedSender<StreamEvent>, bool)> = {
        let mut st = inner.lock();
        st.config = snapshot.clone();
        st.subs
            .iter()
            .map(|s| (s.id, s.tx.clone(), s.strip_aux))
            .collect()
    };
    let mut dead = Vec::new();
    for (id, tx, strip_aux) in targets {
        let mut cfg = snapshot.clone();
        if strip_aux {
            cfg.chroma = ChromaMode::Single420;
        }
        if tx.send(StreamEvent::Config(cfg)).is_err() {
            dead.push(id);
        }
    }
    if !dead.is_empty() {
        inner.lock().subs.retain(|s| !dead.contains(&s.id));
    }
}

fn broadcast_cursor_shape(
    inner: &SharedStreamInner,
    width: u32,
    height: u32,
    hot_x: i32,
    hot_y: i32,
    argb: Bytes,
) {
    let targets: Vec<(u64, UnboundedSender<StreamEvent>)> = {
        let st = inner.lock();
        st.subs
            .iter()
            .filter(|s| !s.paused)
            .map(|s| (s.id, s.tx.clone()))
            .collect()
    };
    let mut dead = Vec::new();
    for (id, tx) in targets {
        if tx
            .send(StreamEvent::CursorShape {
                width,
                height,
                hot_x,
                hot_y,
                argb: argb.clone(),
            })
            .is_err()
        {
            dead.push(id);
        }
    }
    if !dead.is_empty() {
        inner.lock().subs.retain(|s| !dead.contains(&s.id));
    }
}

fn broadcast_cursor_pos(inner: &SharedStreamInner, x: f64, y: f64, visible: bool) {
    let targets: Vec<(u64, UnboundedSender<StreamEvent>)> = {
        let st = inner.lock();
        st.subs
            .iter()
            .filter(|s| !s.paused)
            .map(|s| (s.id, s.tx.clone()))
            .collect()
    };
    let mut dead = Vec::new();
    for (id, tx) in targets {
        if tx.send(StreamEvent::CursorPos { x, y, visible }).is_err() {
            dead.push(id);
        }
    }
    if !dead.is_empty() {
        inner.lock().subs.retain(|s| !dead.contains(&s.id));
    }
}

fn broadcast_event(inner: &SharedStreamInner, ev: StreamEvent) {
    let targets: Vec<(u64, UnboundedSender<StreamEvent>)> = {
        let st = inner.lock();
        st.subs.iter().map(|s| (s.id, s.tx.clone())).collect()
    };
    let mut dead = Vec::new();
    for (id, tx) in targets {
        let copy = match &ev {
            StreamEvent::MonitorChanged(m) => StreamEvent::MonitorChanged(m.clone()),
            StreamEvent::Error(e) => StreamEvent::Error(e.clone()),
            StreamEvent::Stopped => StreamEvent::Stopped,
            _ => continue,
        };
        if tx.send(copy).is_err() {
            dead.push(id);
        }
    }
    if !dead.is_empty() {
        inner.lock().subs.retain(|s| !dead.contains(&s.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_inner() -> SharedStreamInner {
        SharedStreamInner {
            state: Mutex::new(HubState {
                subs: Vec::new(),
                config: StreamConfigSnapshot {
                    codec: Codec::H264,
                    chroma: ChromaMode::Dual420,
                    pipeline: VideoPipeline::Gpu,
                    monitor: MonitorInfo {
                        name: "DISPLAY1".into(),
                        width: 1920,
                        height: 1080,
                        scale: 1.0,
                        origin_x: 0,
                        origin_y: 0,
                        primary: true,
                        adapter_index: 0,
                        output_index: 0,
                    },
                    stream: (1920, 1080),
                    view: (1920, 1080),
                    fps_cap: 60,
                },
                last_cursor_shape: None,
                want_keyframe: false,
                backpressure_kf_at: None,
                rate_dirty: false,
                stop: false,
            }),
            wake: Notify::new(),
            capturer_wake: Mutex::new(None),
        }
    }

    fn frame(seq: u64, keyframe: bool) -> Arc<SharedEncodedFrame> {
        Arc::new(SharedEncodedFrame {
            seq,
            main: Bytes::from_static(b"main-nal"),
            aux: Bytes::from_static(b"aux-nal"),
            keyframe,
            width: 1920,
            height: 1080,
            encode_us: 3000,
        })
    }

    #[test]
    fn sustainable_fps_allows_full_60_when_fast_and_yields_under_load() {
        // Fast uncontended RTX 3080 encode (3 ms): full 60 fps.
        assert_eq!(sustainable_fps(3_000.0, 60, 60), 60);
        // Slightly warm (7 ms): still 60 fps.
        assert_eq!(sustainable_fps(7_000.0, 60, 60), 60);
        // Contended with OBS (15 ms): yields to ~30 fps, leaving >50% GPU free.
        assert_eq!(sustainable_fps(15_000.0, 60, 60), 30);
        // Heavily contended (30 ms): yields to 15 fps instead of pegging at 100%.
        assert_eq!(sustainable_fps(30_000.0, 60, 60), 15);
        // Never exceeds subscriber fps_cap.
        assert_eq!(sustainable_fps(2_000.0, 30, 60), 30);
    }

    #[test]
    fn late_joiner_waits_for_keyframe_and_slow_sub_recovers_without_blocking_fast_peer() {
        let inner = test_inner();
        let (tx_fast, mut rx_fast) = mpsc::unbounded_channel();
        let (tx_slow, mut rx_slow) = mpsc::unbounded_channel();

        {
            let mut st = inner.lock();
            st.subs.push(Subscriber {
                id: 1,
                tx: tx_fast,
                strip_aux: false,
                awaiting_keyframe: false,
                ready: true,
                paused: false,
                target_bitrate: 12_000_000,
                fps_cap: 60,
                vbv_ms: 500,
            });
            st.subs.push(Subscriber {
                id: 2,
                tx: tx_slow,
                strip_aux: false,
                awaiting_keyframe: true,
                ready: true,
                paused: false,
                target_bitrate: 12_000_000,
                fps_cap: 60,
                vbv_ms: 500,
            });
        }

        // Delta P-frame: delivered to fast peer, skipped for late-joining slow peer.
        fan_out_frame(&inner, frame(1, false));
        assert!(matches!(rx_fast.try_recv(), Ok(StreamEvent::Frame(f)) if f.seq == 1));
        assert!(rx_slow.try_recv().is_err());

        // Keyframe arrives: fast peer marked ready again, both receive IDR cleanly.
        inner.lock().subs[0].ready = true;
        fan_out_frame(&inner, frame(2, true));
        assert!(matches!(rx_fast.try_recv(), Ok(StreamEvent::Frame(f)) if f.seq == 2));
        assert!(matches!(rx_slow.try_recv(), Ok(StreamEvent::Frame(f)) if f.seq == 2));

        // Next P-frame while slow peer is still busy (ready == false):
        // fast peer gets frame 3, slow peer skips it and schedules recovery KF.
        inner.lock().subs[0].ready = true;
        fan_out_frame(&inner, frame(3, false));
        assert!(matches!(rx_fast.try_recv(), Ok(StreamEvent::Frame(f)) if f.seq == 3));
        assert!(rx_slow.try_recv().is_err());
        assert!(inner.lock().subs[1].awaiting_keyframe);
        assert!(inner.lock().backpressure_kf_at.is_some());
    }

    #[test]
    fn paused_subscribers_skip_frames_and_do_not_keep_stream_ready() {
        let inner = test_inner();
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();

        {
            let mut st = inner.lock();
            st.subs.push(Subscriber {
                id: 1,
                tx: tx_a,
                strip_aux: false,
                awaiting_keyframe: false,
                ready: true,
                paused: true,
                target_bitrate: 12_000_000,
                fps_cap: 60,
                vbv_ms: 500,
            });
            st.subs.push(Subscriber {
                id: 2,
                tx: tx_b,
                strip_aux: false,
                awaiting_keyframe: false,
                ready: true,
                paused: false,
                target_bitrate: 24_000_000,
                fps_cap: 60,
                vbv_ms: 500,
            });
            assert!(st.has_ready_subscriber());
            // Paused subscriber's lower bitrate does not cap the active subscriber.
            assert_eq!(st.effective_budget(), Some((24_000_000, 60, 500)));
        }

        fan_out_frame(&inner, frame(1, false));
        assert!(rx_a.try_recv().is_err());
        assert!(matches!(rx_b.try_recv(), Ok(StreamEvent::Frame(f)) if f.seq == 1));
        assert!(inner.lock().backpressure_kf_at.is_none());

        // When every subscriber is paused, capture/encode stops.
        {
            let mut st = inner.lock();
            st.subs[1].paused = true;
            st.subs[1].ready = true;
            assert!(!st.has_ready_subscriber());
        }
    }

    #[test]
    fn hw_encoder_slot_cap_enforces_limit_and_releases_on_drop() {
        let mut guards = Vec::new();
        while let Some(g) = gpu::HwEncoderSlot::try_acquire() {
            guards.push(g);
        }
        assert_eq!(guards.len(), gpu::MAX_HW_ENCODERS);
        assert_eq!(gpu::available_hw_encoders(), 0);
        assert!(gpu::HwEncoderSlot::try_acquire().is_none());

        guards.pop();
        assert_eq!(gpu::available_hw_encoders(), 1);
        let one = gpu::HwEncoderSlot::try_acquire().expect("freed slot reacquirable");
        assert_eq!(gpu::available_hw_encoders(), 0);
        drop(one);
        drop(guards);
        assert_eq!(gpu::available_hw_encoders(), gpu::MAX_HW_ENCODERS);
    }
}
