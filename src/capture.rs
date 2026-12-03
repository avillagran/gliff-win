//! Display capture through DXGI Desktop Duplication.
//!
//! The capture thread is demand driven: it only acquires desktop frames while
//! the session loop has asked for one ([`Capturer::request_frame`]) or wants
//! the last image again ([`Capturer::recapture`]). Captured frames are copied
//! into textures owned by the shared D3D11 device so the duplication frame can
//! be released right away and the encoder can read the copy at its own pace.
//!
//! Cursor shape and position updates arrive with the duplication frames and
//! are forwarded as [`CaptureEvent::CursorShape`] / [`CaptureEvent::CursorPos`].
//!
//! On non-Windows targets every entry point fails with "Windows only"; the
//! platform-independent helpers (cursor conversion, monitor selection) are
//! still compiled and unit tested there.

use anyhow::{bail, Result};

use crate::platform::MonitorInfo;

#[cfg(not(windows))]
pub use stub::{list_monitors, CapturedFrame, Capturer, SharedDevice};
#[cfg(windows)]
pub use win::{list_monitors, CapturedFrame, Capturer, SharedDevice};

/// Pick the monitor to capture by name and return it with the full list.
///
/// `None`, an empty name, or `"auto"` select the primary monitor (or the
/// first one when none is flagged primary). Any other name matches the output
/// name case-insensitively, with or without the `\\.\` prefix
/// (`DISPLAY1`, `display1`, `\\.\DISPLAY1`).
pub fn select_monitor(name: Option<&str>) -> Result<(MonitorInfo, Vec<MonitorInfo>)> {
    let monitors = list_monitors()?;
    let chosen = pick_monitor(&monitors, name)?;
    Ok((chosen, monitors))
}

/// Selection logic behind [`select_monitor`], separated for testing.
///
/// Accepts:
/// - `None`, `""`, `"auto"`, or `"primary"` -> primary monitor (or first)
/// - `"all"`, `"both"`, or `"combined"` -> synthetic bounding-box monitor spanning
///   every attached display on the primary adapter (combined continuous desktop)
/// - Output name with or without `\\.\` prefix (`DISPLAY1`, `display2`, `\\.\DISPLAY2`)
/// - Shorthand 1-based monitor index or prefix (`1`, `2`, `m2`, `monitor2`)
fn pick_monitor(monitors: &[MonitorInfo], name: Option<&str>) -> Result<MonitorInfo> {
    if monitors.is_empty() {
        bail!("no displays attached to the desktop");
    }
    let wanted = name.map(str::trim).filter(|n| {
        !n.is_empty() && !n.eq_ignore_ascii_case("auto") && !n.eq_ignore_ascii_case("primary")
    });
    match wanted {
        None => Ok(monitors
            .iter()
            .find(|m| m.primary)
            .unwrap_or(&monitors[0])
            .clone()),
        Some(wanted)
            if wanted.eq_ignore_ascii_case("all")
                || wanted.eq_ignore_ascii_case("both")
                || wanted.eq_ignore_ascii_case("combined") =>
        {
            if monitors.len() == 1 {
                Ok(monitors[0].clone())
            } else {
                Ok(composite_monitor(monitors)?.0)
            }
        }
        Some(wanted) => {
            let key = normalize_output_name(wanted);
            if let Some(m) = monitors
                .iter()
                .find(|m| normalize_output_name(&m.name) == key)
            {
                return Ok(m.clone());
            }
            // Accept shorthand like "2", "m2", "monitor2", "display2": first try
            // matching `DISPLAY<n>`, then fall back to 1-based index into the list.
            if let Some(idx) = parse_monitor_index(&key) {
                let display_name = format!("DISPLAY{idx}");
                if let Some(m) = monitors
                    .iter()
                    .find(|m| normalize_output_name(&m.name) == display_name)
                {
                    return Ok(m.clone());
                }
                if let Some(m) = idx.checked_sub(1).and_then(|i| monitors.get(i)) {
                    return Ok(m.clone());
                }
            }
            let names: Vec<&str> = monitors.iter().map(|m| m.name.as_str()).collect();
            anyhow::bail!(
                "display {wanted:?} not found (available: {}, or `all`)",
                names.join(", ")
            )
        }
    }
}

/// Build a synthetic bounding-box [`MonitorInfo`] (`name = "ALL"`) spanning all
/// displays attached to the primary adapter, returning `(bounds, outputs)`.
pub(crate) fn composite_monitor(
    monitors: &[MonitorInfo],
) -> Result<(MonitorInfo, Vec<MonitorInfo>)> {
    if monitors.is_empty() {
        bail!("no displays attached to the desktop");
    }
    let primary_adapter = monitors
        .iter()
        .find(|m| m.primary)
        .unwrap_or(&monitors[0])
        .adapter_index;
    let outputs: Vec<MonitorInfo> = monitors
        .iter()
        .filter(|m| m.adapter_index == primary_adapter)
        .cloned()
        .collect();
    if outputs.is_empty() {
        bail!("no displays attached to adapter {primary_adapter}");
    }
    let min_x = outputs.iter().map(|m| m.origin_x).min().unwrap_or(0);
    let min_y = outputs.iter().map(|m| m.origin_y).min().unwrap_or(0);
    let max_x = outputs
        .iter()
        .map(|m| m.origin_x + m.width as i32)
        .max()
        .unwrap_or(0);
    let max_y = outputs
        .iter()
        .map(|m| m.origin_y + m.height as i32)
        .max()
        .unwrap_or(0);
    let width = ((max_x - min_x).max(2) as u32 + 1) & !1;
    let height = ((max_y - min_y).max(2) as u32 + 1) & !1;
    let bounds = MonitorInfo {
        name: "ALL".to_string(),
        width,
        height,
        scale: 1.0,
        origin_x: min_x,
        origin_y: min_y,
        primary: false,
        adapter_index: primary_adapter,
        output_index: 0,
    };
    Ok((bounds, outputs))
}

/// Parse a 1-based monitor number from normalized forms like `"2"`, `"M2"`,
/// `"MONITOR2"`, or `"DISPLAY2"`.
pub(crate) fn parse_monitor_index(normalized: &str) -> Option<usize> {
    let digits = normalized
        .strip_prefix("DISPLAY")
        .or_else(|| normalized.strip_prefix("MONITOR"))
        .or_else(|| normalized.strip_prefix('M'))
        .unwrap_or(normalized);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok().filter(|&n| n >= 1)
}

/// Strip the `\\.\` device prefix and upper-case an output name.
fn normalize_output_name(name: &str) -> String {
    name.trim().trim_start_matches(r"\\.\").to_ascii_uppercase()
}

/// `DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME`.
#[cfg_attr(not(windows), allow(dead_code))]
const POINTER_SHAPE_MONOCHROME: u32 = 1;
/// `DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR`.
#[cfg_attr(not(windows), allow(dead_code))]
const POINTER_SHAPE_COLOR: u32 = 2;
/// `DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR`.
#[cfg_attr(not(windows), allow(dead_code))]
const POINTER_SHAPE_MASKED_COLOR: u32 = 4;

/// A cursor image converted to straight B8G8R8A8.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct CursorImage {
    width: u32,
    height: u32,
    hot_x: i32,
    hot_y: i32,
    /// `width * height * 4` bytes, B, G, R, A order, straight alpha.
    bgra: Vec<u8>,
}

/// Convert a DXGI pointer shape buffer into straight B8G8R8A8.
///
/// `height` and `pitch` are the raw `DXGI_OUTDUPL_POINTER_SHAPE_INFO` values:
/// for monochrome cursors `height` covers both the AND and the XOR mask, so
/// the image is `height / 2` rows tall.
///
/// Pixels that invert the screen (monochrome AND=1/XOR=1, masked-color XOR
/// pixels with a non-zero color) cannot be expressed with alpha; they are
/// drawn opaque black, which keeps I-beam style cursors visible on the light
/// backgrounds they are designed for.
///
/// Returns `None` for unknown shape types, empty shapes, or a buffer that is
/// too small for the advertised geometry.
#[cfg_attr(not(windows), allow(dead_code))]
fn convert_pointer_shape(
    shape_type: u32,
    width: u32,
    height: u32,
    pitch: u32,
    hot_x: i32,
    hot_y: i32,
    buf: &[u8],
) -> Option<CursorImage> {
    let w = width as usize;
    let pitch = pitch as usize;
    let (rows, bgra) = match shape_type {
        POINTER_SHAPE_COLOR | POINTER_SHAPE_MASKED_COLOR => {
            let h = height as usize;
            if w == 0 || h == 0 || pitch < w * 4 || buf.len() < pitch * (h - 1) + w * 4 {
                return None;
            }
            let mut out = Vec::with_capacity(w * h * 4);
            for y in 0..h {
                let row = &buf[y * pitch..y * pitch + w * 4];
                for px in row.as_chunks::<4>().0 {
                    let (b, g, r, a) = (px[0], px[1], px[2], px[3]);
                    if shape_type == POINTER_SHAPE_COLOR {
                        out.extend_from_slice(&[b, g, r, a]);
                    } else if a == 0 {
                        // Mask 0: the color replaces the screen pixel.
                        out.extend_from_slice(&[b, g, r, 0xFF]);
                    } else if b == 0 && g == 0 && r == 0 {
                        // XOR with black leaves the screen unchanged.
                        out.extend_from_slice(&[0, 0, 0, 0]);
                    } else {
                        // XOR with a color: approximate as opaque black.
                        out.extend_from_slice(&[0, 0, 0, 0xFF]);
                    }
                }
            }
            (h, out)
        }
        POINTER_SHAPE_MONOCHROME => {
            let h = height as usize / 2;
            let row_bytes = w.div_ceil(8);
            if w == 0 || h == 0 || pitch < row_bytes || buf.len() < pitch * (2 * h - 1) + row_bytes
            {
                return None;
            }
            let bit = |row: usize, x: usize| buf[row * pitch + x / 8] & (0x80 >> (x % 8)) != 0;
            let mut out = Vec::with_capacity(w * h * 4);
            for y in 0..h {
                for x in 0..w {
                    let and = bit(y, x);
                    let xor = bit(y + h, x);
                    let px: [u8; 4] = match (and, xor) {
                        (false, false) => [0, 0, 0, 0xFF],         // black
                        (false, true) => [0xFF, 0xFF, 0xFF, 0xFF], // white
                        (true, false) => [0, 0, 0, 0],             // transparent
                        (true, true) => [0, 0, 0, 0xFF],           // invert -> black
                    };
                    out.extend_from_slice(&px);
                }
            }
            (h, out)
        }
        _ => return None,
    };
    Some(CursorImage {
        width,
        height: rows as u32,
        hot_x: hot_x.clamp(0, width as i32 - 1),
        hot_y: hot_y.clamp(0, rows as i32 - 1),
        bgra,
    })
}

#[cfg(windows)]
mod win {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use tokio::sync::mpsc::UnboundedSender;
    use windows::core::Interface;
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::{
        D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
    };
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
        ID3D11ShaderResourceView, ID3D11Texture2D, D3D11_BIND_SHADER_RESOURCE, D3D11_BOX,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_SUBRESOURCE_DATA,
        D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_B8G8R8A8_UNORM_SRGB, DXGI_SAMPLE_DESC,
    };
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIDevice, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication,
        IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND, DXGI_ERROR_WAIT_TIMEOUT,
        DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTPUT_DESC,
    };
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};

    use crate::platform::{ensure_input_desktop, BgraImage, CaptureEvent, MonitorInfo};

    /// Non-blocking `AcquireNextFrame` timeout (0 ms) so the capture thread
    /// never holds the shared D3D11 multithread lock while waiting for VSync,
    /// which would otherwise stall `Split::dispatch` and Media Foundation MFTs.
    const ACQUIRE_TIMEOUT_MS: u32 = 0;
    /// Adaptive poll intervals outside D3D11 when `AcquireNextFrame(0)` reports
    /// no desktop change: fast (2 ms) right after activity/frames, backing off
    /// to 33 ms when the desktop is completely still (woken instantly on input).
    const POLL_ACTIVE: Duration = Duration::from_millis(2);
    const POLL_WARM: Duration = Duration::from_millis(8);
    const POLL_COOL: Duration = Duration::from_millis(16);
    const POLL_IDLE: Duration = Duration::from_millis(33);
    /// First delay before recreating a lost duplication.
    const REOPEN_BACKOFF: Duration = Duration::from_millis(100);
    /// Longest delay between duplication recreation attempts.
    const REOPEN_BACKOFF_MAX: Duration = Duration::from_secs(1);
    /// Free textures kept per pool.
    const POOL_MAX_FREE: usize = 4;

    fn idle_poll_interval(idle_streak: u32) -> Duration {
        if idle_streak < 75 {
            POLL_ACTIVE
        } else if idle_streak < 120 {
            POLL_WARM
        } else if idle_streak < 180 {
            POLL_COOL
        } else {
            POLL_IDLE
        }
    }

    fn wide_to_string(wide: &[u16]) -> String {
        let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        String::from_utf16_lossy(&wide[..end])
    }

    fn dxgi_factory() -> Result<IDXGIFactory1> {
        // SAFETY: CreateDXGIFactory1 has no preconditions; the returned
        // interface is reference counted and owned by the caller.
        unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }.context("CreateDXGIFactory1 failed")
    }

    struct DeviceInner {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        adapter_name: String,
        adapter_index: u32,
    }

    /// A D3D11 device shared by capture, conversion and encoding.
    ///
    /// Multithread protection is enabled, so the immediate context may be
    /// used from several threads.
    #[derive(Clone)]
    pub struct SharedDevice {
        inner: Arc<DeviceInner>,
    }

    static SHARED_DEVICES: OnceLock<Mutex<HashMap<u32, Weak<DeviceInner>>>> = OnceLock::new();

    impl SharedDevice {
        /// Open or reuse the process-wide D3D11 device on DXGI adapter `adapter_index`.
        /// Sharing one D3D11 device per adapter allows multiple Gliff tabs
        /// (including `winpc` + `2@winpc` + `all@winpc` simultaneously) to share
        /// DXGI Desktop Duplication textures zero-copy without `E_INVALIDARG`.
        pub fn new(adapter_index: u32) -> Result<Self> {
            let cache = SHARED_DEVICES.get_or_init(|| Mutex::new(HashMap::new()));
            let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&adapter_index).and_then(Weak::upgrade) {
                return Ok(Self { inner: existing });
            }

            let factory = dxgi_factory()?;
            // SAFETY: `factory` is a valid IDXGIFactory1; EnumAdapters1 only
            // reads the index and returns an owned interface.
            let adapter = unsafe { factory.EnumAdapters1(adapter_index) }
                .with_context(|| format!("DXGI adapter {adapter_index} not found"))?;
            // SAFETY: `adapter` is a valid IDXGIAdapter1.
            let desc = unsafe { adapter.GetDesc1() }.context("IDXGIAdapter1::GetDesc1 failed")?;
            let adapter_name = wide_to_string(&desc.Description);

            let levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            // SAFETY: the adapter is valid, the driver type is UNKNOWN as
            // required when an adapter is given, `levels` outlives the call
            // and the out pointers reference live locals.
            unsafe {
                D3D11CreateDevice(
                    &adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                    Some(levels.as_slice()),
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )
            }
            .with_context(|| format!("D3D11CreateDevice failed on {adapter_name}"))?;
            let device = device.ok_or_else(|| anyhow!("D3D11CreateDevice returned no device"))?;
            let context =
                context.ok_or_else(|| anyhow!("D3D11CreateDevice returned no context"))?;

            // ID3D11Multithread toggles the same device-wide lock as
            // ID3D10Multithread (the Direct3D10 bindings are not enabled).
            match context.cast::<ID3D11Multithread>() {
                Ok(mt) => {
                    // SAFETY: `mt` is a valid interface of the live context.
                    unsafe {
                        let _ = mt.SetMultithreadProtected(true);
                    }
                }
                Err(e) => tracing::warn!("ID3D11Multithread unavailable: {e}"),
            }

            // Lower WDDM GPU scheduling priority so foreground 3D apps and OBS
            // always preempt gliff-win's capture copy and compute shader work.
            if let Ok(dxgi_dev) = device.cast::<IDXGIDevice>() {
                // SAFETY: `dxgi_dev` is a valid interface of the live D3D11 device;
                // negative priority values (-7..=-1) lower scheduling priority.
                if let Err(e) = unsafe { dxgi_dev.SetGPUThreadPriority(-4) } {
                    tracing::debug!("SetGPUThreadPriority(-4) ignored: {e}");
                }
            }

            tracing::info!(adapter = %adapter_name, adapter_index, "created shared D3D11 device");
            let inner = Arc::new(DeviceInner {
                device,
                context,
                adapter_name,
                adapter_index,
            });
            map.insert(adapter_index, Arc::downgrade(&inner));
            Ok(Self { inner })
        }

        pub fn device(&self) -> &ID3D11Device {
            &self.inner.device
        }

        pub fn context(&self) -> &ID3D11DeviceContext {
            &self.inner.context
        }

        pub fn adapter_name(&self) -> &str {
            &self.inner.adapter_name
        }
    }

    /// Recycles capture textures of one size and format.
    /// Treat `B8G8R8A8_UNORM_SRGB` as raw `B8G8R8A8_UNORM` so D3D11 shader
    /// sampling never applies an unintended sRGB->linear gamma curve on top of
    /// our BT.709 matrix. Both formats share the same typeless family so
    /// `CopyResource` is a lossless byte copy.
    fn normalize_capture_format(fmt: DXGI_FORMAT) -> DXGI_FORMAT {
        if fmt == DXGI_FORMAT_B8G8R8A8_UNORM_SRGB {
            DXGI_FORMAT_B8G8R8A8_UNORM
        } else {
            fmt
        }
    }

    struct TextureSlot {
        texture: ID3D11Texture2D,
        srv: ID3D11ShaderResourceView,
    }

    struct TexturePool {
        width: u32,
        height: u32,
        format: DXGI_FORMAT,
        free: Mutex<Vec<TextureSlot>>,
    }

    impl TexturePool {
        fn new(width: u32, height: u32, format: DXGI_FORMAT) -> Self {
            Self {
                width,
                height,
                format,
                free: Mutex::new(Vec::new()),
            }
        }

        fn matches(&self, desc: &D3D11_TEXTURE2D_DESC) -> bool {
            self.width == desc.Width
                && self.height == desc.Height
                && self.format == normalize_capture_format(desc.Format)
        }

        fn take(&self, device: &ID3D11Device) -> Result<TextureSlot> {
            if let Some(slot) = self.free.lock().unwrap_or_else(|e| e.into_inner()).pop() {
                return Ok(slot);
            }
            let desc = D3D11_TEXTURE2D_DESC {
                Width: self.width,
                Height: self.height,
                MipLevels: 1,
                ArraySize: 1,
                Format: self.format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut tex = None;
            // SAFETY: `desc` is a fully initialized texture description and
            // `tex` is a live out slot.
            unsafe { device.CreateTexture2D(&desc, None, Some(&mut tex)) }
                .context("CreateTexture2D (capture texture) failed")?;
            let texture = tex.ok_or_else(|| anyhow!("CreateTexture2D returned no texture"))?;
            let mut srv = None;
            // SAFETY: `texture` belongs to `device` and has `D3D11_BIND_SHADER_RESOURCE`.
            unsafe { device.CreateShaderResourceView(&texture, None, Some(&mut srv)) }
                .context("CreateShaderResourceView (capture texture) failed")?;
            let srv = srv.ok_or_else(|| anyhow!("CreateShaderResourceView returned no SRV"))?;
            Ok(TextureSlot { texture, srv })
        }

        fn give(&self, slot: TextureSlot) {
            let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
            if free.len() < POOL_MAX_FREE {
                free.push(slot);
            }
        }
    }

    /// A capture texture (plus its cached SRV) that returns to its pool once
    /// every user has dropped it.
    struct PooledTexture {
        texture: ID3D11Texture2D,
        srv: ID3D11ShaderResourceView,
        width: u32,
        height: u32,
        pool: Weak<TexturePool>,
    }

    impl Drop for PooledTexture {
        fn drop(&mut self) {
            if let Some(pool) = self.pool.upgrade() {
                pool.give(TextureSlot {
                    texture: self.texture.clone(),
                    srv: self.srv.clone(),
                });
            }
        }
    }

    /// One captured desktop image living in a GPU texture of the shared device.
    pub struct CapturedFrame {
        tex: Arc<PooledTexture>,
        device: SharedDevice,
    }

    impl CapturedFrame {
        pub fn extent(&self) -> (u32, u32) {
            (self.tex.width, self.tex.height)
        }

        pub fn texture(&self) -> &ID3D11Texture2D {
            &self.tex.texture
        }

        pub fn srv(&self) -> &ID3D11ShaderResourceView {
            &self.tex.srv
        }

        /// Read the frame back into tightly packed BGRA bytes.
        pub fn read_bgra(&self) -> Result<BgraImage> {
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            // SAFETY: the texture is valid and `desc` is a live out struct.
            unsafe { self.texture().GetDesc(&mut desc) };
            if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
                && desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM_SRGB
            {
                bail!("unsupported capture format {:?}", desc.Format);
            }
            desc.MipLevels = 1;
            desc.ArraySize = 1;
            desc.SampleDesc = DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            };
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            desc.MiscFlags = 0;

            let device = self.device.device();
            let ctx = self.device.context();
            let mut staging = None;
            // SAFETY: `desc` describes a valid staging texture and `staging`
            // is a live out slot.
            unsafe { device.CreateTexture2D(&desc, None, Some(&mut staging)) }
                .context("CreateTexture2D (staging) failed")?;
            let staging: ID3D11Texture2D =
                staging.ok_or_else(|| anyhow!("CreateTexture2D returned no staging texture"))?;

            // SAFETY: both textures belong to this device and share size and
            // format; the context is multithread protected.
            unsafe { ctx.CopyResource(&staging, self.texture()) };

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            // SAFETY: `staging` is a CPU-readable staging texture with one
            // subresource; `mapped` is a live out struct.
            unsafe { ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) }
                .context("ID3D11DeviceContext::Map failed")?;

            let width = desc.Width as usize;
            let height = desc.Height as usize;
            let row = width * 4;
            let pitch = mapped.RowPitch as usize;
            let result = if mapped.pData.is_null() || pitch < row {
                Err(anyhow!("invalid mapping (pitch {pitch}, row {row})"))
            } else if height == 0 {
                Ok(Vec::new())
            } else {
                // SAFETY: while mapped, `pData` points to `height` rows of
                // `RowPitch` bytes; the last row holds at least `row` bytes.
                let src = unsafe {
                    std::slice::from_raw_parts(
                        mapped.pData as *const u8,
                        pitch * (height - 1) + row,
                    )
                };
                let mut pixels = Vec::with_capacity(row * height);
                for y in 0..height {
                    pixels.extend_from_slice(&src[y * pitch..y * pitch + row]);
                }
                Ok(pixels)
            };
            // SAFETY: subresource 0 of `staging` was mapped above and `src`
            // is no longer used.
            unsafe { ctx.Unmap(&staging, 0) };

            Ok(BgraImage {
                width,
                height,
                pixels: result?,
            })
        }
    }

    /// Enumerate every output attached to the desktop on every adapter.
    pub fn list_monitors() -> Result<Vec<MonitorInfo>> {
        let factory = dxgi_factory()?;
        let mut monitors = Vec::new();
        for adapter_index in 0.. {
            // SAFETY: `factory` is valid; out-of-range indices return
            // DXGI_ERROR_NOT_FOUND.
            let adapter = match unsafe { factory.EnumAdapters1(adapter_index) } {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(e).context("IDXGIFactory1::EnumAdapters1 failed"),
            };
            for output_index in 0.. {
                // SAFETY: `adapter` is valid; out-of-range indices return
                // DXGI_ERROR_NOT_FOUND.
                let output = match unsafe { adapter.EnumOutputs(output_index) } {
                    Ok(o) => o,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(e) => return Err(e).context("IDXGIAdapter::EnumOutputs failed"),
                };
                // SAFETY: `output` is a valid IDXGIOutput.
                let desc = unsafe { output.GetDesc() }.context("IDXGIOutput::GetDesc failed")?;
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                monitors.push(monitor_from_desc(&desc, adapter_index, output_index));
            }
        }
        Ok(monitors)
    }

    fn monitor_from_desc(
        desc: &DXGI_OUTPUT_DESC,
        adapter_index: u32,
        output_index: u32,
    ) -> MonitorInfo {
        let full = wide_to_string(&desc.DeviceName);
        let name = full.trim_start_matches(r"\\.\").to_string();
        let r = desc.DesktopCoordinates;
        let (mut dpi_x, mut dpi_y) = (0u32, 0u32);
        // SAFETY: `desc.Monitor` is the HMONITOR DXGI reported for this
        // output; the out pointers reference live locals.
        let dpi =
            unsafe { GetDpiForMonitor(desc.Monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
        let scale = match dpi {
            Ok(()) if dpi_x > 0 => dpi_x as f32 / 96.0,
            _ => 1.0,
        };
        MonitorInfo {
            name,
            width: (r.right - r.left).max(0) as u32,
            height: (r.bottom - r.top).max(0) as u32,
            scale,
            origin_x: r.left,
            origin_y: r.top,
            primary: r.left == 0 && r.top == 0,
            adapter_index,
            output_index,
        }
    }

    fn open_duplication(
        device: &SharedDevice,
        monitor: &MonitorInfo,
    ) -> Result<IDXGIOutputDuplication> {
        let _ = ensure_input_desktop();
        if monitor.adapter_index != device.inner.adapter_index {
            bail!(
                "display {} is on adapter {} but the capture device uses adapter {} ({})",
                monitor.name,
                monitor.adapter_index,
                device.inner.adapter_index,
                device.adapter_name()
            );
        }
        let factory = dxgi_factory()?;
        // SAFETY: `factory` is valid; EnumAdapters1 returns an owned interface.
        let adapter = unsafe { factory.EnumAdapters1(monitor.adapter_index) }
            .with_context(|| format!("DXGI adapter {} not found", monitor.adapter_index))?;
        // SAFETY: `adapter` is valid; EnumOutputs returns an owned interface.
        let output = unsafe { adapter.EnumOutputs(monitor.output_index) }
            .with_context(|| format!("DXGI output {} not found", monitor.output_index))?;
        let output1: IDXGIOutput1 = output.cast().context("IDXGIOutput1 unavailable")?;
        // SAFETY: the device was created on the adapter owning this output.
        unsafe { output1.DuplicateOutput(device.device()) }
            .with_context(|| format!("DuplicateOutput failed for {}", monitor.name))
    }

    enum FeedEvent {
        Frame(Arc<PooledTexture>),
        CursorShape {
            width: u32,
            height: u32,
            hot_x: i32,
            hot_y: i32,
            argb: Vec<u8>,
        },
        CursorPos {
            x: f64,
            y: f64,
            visible: bool,
        },
        MonitorChanged(MonitorInfo),
        Stopped,
        Error(String),
    }

    #[derive(Clone)]
    enum SubSink {
        Direct {
            tx: UnboundedSender<CaptureEvent>,
            device: SharedDevice,
        },
        Composite {
            output_idx: usize,
            tx: std::sync::mpsc::Sender<CompositeMsg>,
        },
    }

    enum CompositeMsg {
        RequestFrame,
        Recapture,
        Feed { output_idx: usize, ev: FeedEvent },
        Stop,
    }

    impl SubSink {
        fn send_frame(&self, tex: Arc<PooledTexture>) -> bool {
            match self {
                SubSink::Direct { tx, device } => tx
                    .send(CaptureEvent::Frame(CapturedFrame {
                        tex,
                        device: device.clone(),
                    }))
                    .is_ok(),
                SubSink::Composite { output_idx, tx } => tx
                    .send(CompositeMsg::Feed {
                        output_idx: *output_idx,
                        ev: FeedEvent::Frame(tex),
                    })
                    .is_ok(),
            }
        }

        fn send_event(&self, ev: &FeedEvent) -> bool {
            match (self, ev) {
                (
                    SubSink::Direct { tx, .. },
                    FeedEvent::CursorShape {
                        width,
                        height,
                        hot_x,
                        hot_y,
                        argb,
                    },
                ) => tx
                    .send(CaptureEvent::CursorShape {
                        width: *width,
                        height: *height,
                        hot_x: *hot_x,
                        hot_y: *hot_y,
                        argb: argb.clone(),
                    })
                    .is_ok(),
                (SubSink::Direct { tx, .. }, FeedEvent::CursorPos { x, y, visible }) => tx
                    .send(CaptureEvent::CursorPos {
                        x: *x,
                        y: *y,
                        visible: *visible,
                    })
                    .is_ok(),
                (SubSink::Direct { tx, .. }, FeedEvent::MonitorChanged(m)) => {
                    tx.send(CaptureEvent::MonitorChanged(m.clone())).is_ok()
                }
                (SubSink::Direct { tx, .. }, FeedEvent::Stopped) => {
                    tx.send(CaptureEvent::Stopped).is_ok()
                }
                (SubSink::Direct { tx, .. }, FeedEvent::Error(e)) => {
                    tx.send(CaptureEvent::Error(e.clone())).is_ok()
                }
                (SubSink::Direct { .. }, FeedEvent::Frame(_)) => true,
                (
                    SubSink::Composite { output_idx, tx },
                    FeedEvent::CursorShape {
                        width,
                        height,
                        hot_x,
                        hot_y,
                        argb,
                    },
                ) => tx
                    .send(CompositeMsg::Feed {
                        output_idx: *output_idx,
                        ev: FeedEvent::CursorShape {
                            width: *width,
                            height: *height,
                            hot_x: *hot_x,
                            hot_y: *hot_y,
                            argb: argb.clone(),
                        },
                    })
                    .is_ok(),
                (SubSink::Composite { output_idx, tx }, FeedEvent::CursorPos { x, y, visible }) => {
                    tx.send(CompositeMsg::Feed {
                        output_idx: *output_idx,
                        ev: FeedEvent::CursorPos {
                            x: *x,
                            y: *y,
                            visible: *visible,
                        },
                    })
                    .is_ok()
                }
                (SubSink::Composite { output_idx, tx }, FeedEvent::MonitorChanged(m)) => tx
                    .send(CompositeMsg::Feed {
                        output_idx: *output_idx,
                        ev: FeedEvent::MonitorChanged(m.clone()),
                    })
                    .is_ok(),
                (SubSink::Composite { output_idx, tx }, FeedEvent::Stopped) => tx
                    .send(CompositeMsg::Feed {
                        output_idx: *output_idx,
                        ev: FeedEvent::Stopped,
                    })
                    .is_ok(),
                (SubSink::Composite { output_idx, tx }, FeedEvent::Error(e)) => tx
                    .send(CompositeMsg::Feed {
                        output_idx: *output_idx,
                        ev: FeedEvent::Error(e.clone()),
                    })
                    .is_ok(),
                (SubSink::Composite { .. }, FeedEvent::Frame(_)) => true,
            }
        }
    }

    struct Subscriber {
        id: u64,
        sink: SubSink,
        wants_frame: bool,
        seen_frame: bool,
    }

    #[derive(Default)]
    struct FeedState {
        subs: Vec<Subscriber>,
        last: Option<Arc<PooledTexture>>,
        recapture: bool,
        wake_active: bool,
        stop: bool,
    }

    impl FeedState {
        fn has_demand(&self) -> bool {
            self.recapture || self.subs.iter().any(|s| s.wants_frame)
        }
    }

    /// Single-lock demand + subscriber state for a shared capture feed.
    /// Keeping `subs`, `last`, and control flags under one mutex prevents any
    /// lost-wakeup race between `broadcast_frame` and `request_frame`.
    #[derive(Default)]
    struct FeedShared {
        state: Mutex<FeedState>,
        cv: Condvar,
    }

    impl FeedShared {
        fn lock(&self) -> MutexGuard<'_, FeedState> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// Block until at least one subscriber wants a frame (or recapture/stop);
        /// returns `Some(recapture)` or `None` on stop.
        fn wait_for_demand(&self) -> Option<bool> {
            let guard = self.lock();
            let st = self
                .cv
                .wait_while(guard, |s| !s.stop && !s.has_demand())
                .unwrap_or_else(|e| e.into_inner());
            (!st.stop).then_some(st.recapture)
        }

        /// Sleep up to `d`; returns `(stopped, woken_by_activity)`.
        fn sleep_idle(&self, d: Duration) -> (bool, bool) {
            let guard = self.lock();
            let (mut st, _) = self
                .cv
                .wait_timeout_while(guard, d, |s| !s.stop && !s.recapture && !s.wake_active)
                .unwrap_or_else(|e| e.into_inner());
            let active = st.wake_active || st.recapture;
            st.wake_active = false;
            (st.stop, active)
        }

        /// Sleep up to `d`; returns `true` when stop was requested.
        fn sleep(&self, d: Duration) -> bool {
            let guard = self.lock();
            let (st, _) = self
                .cv
                .wait_timeout_while(guard, d, |s| !s.stop)
                .unwrap_or_else(|e| e.into_inner());
            st.stop
        }

        fn clear_recapture(&self) {
            self.lock().recapture = false;
        }
    }

    type FeedMap = HashMap<(u32, u32), Weak<SharedFeed>>;
    static NEXT_SUB_ID: AtomicU64 = AtomicU64::new(1);
    static SHARED_FEEDS: OnceLock<Mutex<FeedMap>> = OnceLock::new();

    /// One shared DXGI Desktop Duplication producer per physical monitor
    /// `(adapter_index, output_index)`. Fanning out GPU textures via `Arc`
    /// allows any number of concurrent sessions (e.g. `winpc` + `2@winpc` +
    /// `all@winpc`, or two Linux clients at once) without hitting Windows'
    /// one-duplication-per-output-per-process limit (`E_INVALIDARG`).
    struct SharedFeed {
        shared: Arc<FeedShared>,
        thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl SharedFeed {
        fn get_or_start(device: SharedDevice, monitor: MonitorInfo) -> Result<Arc<Self>> {
            let key = (monitor.adapter_index, monitor.output_index);
            let registry = SHARED_FEEDS.get_or_init(|| Mutex::new(HashMap::new()));
            let mut map = registry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                if existing.is_running() {
                    tracing::info!(
                        display = %monitor.name,
                        "attaching session to existing shared DXGI capture feed"
                    );
                    return Ok(existing);
                }
            }

            let shared = Arc::new(FeedShared::default());
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
            let thread_shared = Arc::clone(&shared);
            let thread = std::thread::Builder::new()
                .name(format!("gliff-cap-{}", monitor.name))
                .spawn(move || feed_thread(device, monitor, thread_shared, ready_tx))
                .context("failed to spawn shared capture thread")?;
            match ready_rx.recv() {
                Ok(Ok(())) => {
                    let feed = Arc::new(Self {
                        shared,
                        thread: Mutex::new(Some(thread)),
                    });
                    map.insert(key, Arc::downgrade(&feed));
                    Ok(feed)
                }
                Ok(Err(e)) => {
                    let _ = thread.join();
                    Err(e)
                }
                Err(_) => {
                    let _ = thread.join();
                    bail!("capture thread exited during startup")
                }
            }
        }

        fn is_running(&self) -> bool {
            self.thread
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|t| !t.is_finished())
        }

        fn last_frame(&self) -> Option<Arc<PooledTexture>> {
            self.shared.lock().last.clone()
        }

        fn subscribe(&self, sink: SubSink) -> u64 {
            let id = NEXT_SUB_ID.fetch_add(1, Ordering::Relaxed);
            self.shared.lock().subs.push(Subscriber {
                id,
                sink,
                wants_frame: false,
                seen_frame: false,
            });
            id
        }

        fn unsubscribe(&self, id: u64) {
            self.shared.lock().subs.retain(|s| s.id != id);
        }

        fn request_frame(&self, id: u64) -> Result<()> {
            if !self.is_running() {
                bail!("capture thread has stopped");
            }
            let immediate = {
                let mut st = self.shared.lock();
                let cached = st.last.clone();
                if let Some(sub) = st.subs.iter_mut().find(|s| s.id == id) {
                    if !sub.seen_frame {
                        if let Some(tex) = cached {
                            sub.seen_frame = true;
                            sub.wants_frame = false;
                            Some((sub.sink.clone(), tex))
                        } else {
                            sub.wants_frame = true;
                            self.shared.cv.notify_all();
                            None
                        }
                    } else {
                        sub.wants_frame = true;
                        self.shared.cv.notify_all();
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((sink, tex)) = immediate {
                let _ = sink.send_frame(tex);
            }
            Ok(())
        }

        fn recapture(&self, id: u64) -> Result<()> {
            if !self.is_running() {
                bail!("capture thread has stopped");
            }
            let immediate = {
                let mut st = self.shared.lock();
                let cached = st.last.clone();
                if let Some(sub) = st.subs.iter_mut().find(|s| s.id == id) {
                    if let Some(tex) = cached {
                        sub.seen_frame = true;
                        sub.wants_frame = false;
                        Some((sub.sink.clone(), tex))
                    } else {
                        sub.wants_frame = true;
                        st.recapture = true;
                        self.shared.cv.notify_all();
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((sink, tex)) = immediate {
                let _ = sink.send_frame(tex);
            }
            Ok(())
        }

        fn notify_activity(&self) {
            let mut st = self.shared.lock();
            if !st.wake_active {
                st.wake_active = true;
                self.shared.cv.notify_all();
            }
        }
    }

    impl Drop for SharedFeed {
        fn drop(&mut self) {
            self.shared.lock().stop = true;
            self.shared.cv.notify_all();
            if let Some(thread) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = thread.join();
            }
        }
    }

    struct CompositeHandle {
        feeds: Vec<(Arc<SharedFeed>, u64)>,
        msg_tx: std::sync::mpsc::Sender<CompositeMsg>,
        thread: Option<JoinHandle<()>>,
    }

    impl Drop for CompositeHandle {
        fn drop(&mut self) {
            let _ = self.msg_tx.send(CompositeMsg::Stop);
            for (feed, id) in &self.feeds {
                feed.unsubscribe(*id);
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    enum CapturerInner {
        Single { feed: Arc<SharedFeed>, sub_id: u64 },
        Composite(CompositeHandle),
    }

    /// Demand-driven Desktop Duplication handle for one session (backed by
    /// shared per-output DXGI feeds so multiple sessions never conflict).
    pub struct Capturer {
        inner: CapturerInner,
    }

    impl Capturer {
        pub fn start(
            device: SharedDevice,
            monitor: MonitorInfo,
            tx: UnboundedSender<CaptureEvent>,
        ) -> Result<Self> {
            if monitor.name.eq_ignore_ascii_case("ALL") {
                return Self::start_composite(device, tx);
            }
            let feed = SharedFeed::get_or_start(device.clone(), monitor)?;
            let sub_id = feed.subscribe(SubSink::Direct { tx, device });
            // If this shared feed already has a frame cached (e.g. second tab on
            // the same display), deliver it right away on the first request.
            Ok(Self {
                inner: CapturerInner::Single { feed, sub_id },
            })
        }

        fn start_composite(
            device: SharedDevice,
            tx: UnboundedSender<CaptureEvent>,
        ) -> Result<Self> {
            let monitors = list_monitors()?;
            let (bounds, outputs) = super::composite_monitor(&monitors)?;
            let (msg_tx, msg_rx) = std::sync::mpsc::channel::<CompositeMsg>();
            let mut feeds = Vec::with_capacity(outputs.len());
            for (idx, m) in outputs.iter().enumerate() {
                let feed = SharedFeed::get_or_start(device.clone(), m.clone())?;
                let sub_id = feed.subscribe(SubSink::Composite {
                    output_idx: idx,
                    tx: msg_tx.clone(),
                });
                feeds.push((feed, sub_id));
            }

            let canvas = create_black_canvas(device.device(), bounds.width, bounds.height)?;
            let worker_feeds: Vec<(Arc<SharedFeed>, u64, MonitorInfo)> = feeds
                .iter()
                .zip(outputs)
                .map(|((f, id), m)| (Arc::clone(f), *id, m))
                .collect();
            tracing::info!(
                display = "ALL",
                outputs = worker_feeds.len(),
                width = bounds.width,
                height = bounds.height,
                "combined multi-monitor compositor started (sharing per-output DXGI feeds)"
            );
            let thread = std::thread::Builder::new()
                .name("gliff-composite".into())
                .spawn(move || composite_thread(device, bounds, canvas, worker_feeds, msg_rx, tx))
                .context("failed to spawn composite thread")?;

            Ok(Self {
                inner: CapturerInner::Composite(CompositeHandle {
                    feeds,
                    msg_tx,
                    thread: Some(thread),
                }),
            })
        }

        /// Ask for the next updated desktop frame.
        pub fn request_frame(&self) -> Result<()> {
            match &self.inner {
                CapturerInner::Single { feed, sub_id } => feed.request_frame(*sub_id),
                CapturerInner::Composite(c) => c
                    .msg_tx
                    .send(CompositeMsg::RequestFrame)
                    .map_err(|_| anyhow!("composite thread has stopped")),
            }
        }

        /// Ask for a frame right away, re-sending the last image if the
        /// desktop has not changed.
        pub fn recapture(&self) -> Result<()> {
            match &self.inner {
                CapturerInner::Single { feed, sub_id } => feed.recapture(*sub_id),
                CapturerInner::Composite(c) => c
                    .msg_tx
                    .send(CompositeMsg::Recapture)
                    .map_err(|_| anyhow!("composite thread has stopped")),
            }
        }

        /// Wake the capture thread(s) from idle backoff immediately when client
        /// input arrives, keeping idle CPU near 0% with zero extra latency.
        pub fn notify_activity(&self) {
            match &self.inner {
                CapturerInner::Single { feed, .. } => feed.notify_activity(),
                CapturerInner::Composite(c) => {
                    for (feed, _) in &c.feeds {
                        feed.notify_activity();
                    }
                }
            }
        }
    }

    impl Drop for Capturer {
        fn drop(&mut self) {
            if let CapturerInner::Single { feed, sub_id } = &self.inner {
                feed.unsubscribe(*sub_id);
            }
        }
    }

    fn composite_thread(
        device: SharedDevice,
        bounds: MonitorInfo,
        canvas: ID3D11Texture2D,
        feeds: Vec<(Arc<SharedFeed>, u64, MonitorInfo)>,
        msg_rx: std::sync::mpsc::Receiver<CompositeMsg>,
        tx: UnboundedSender<CaptureEvent>,
    ) {
        let mut pool = Arc::new(TexturePool::new(
            bounds.width,
            bounds.height,
            DXGI_FORMAT_B8G8R8A8_UNORM,
        ));
        let mut has_output_frame = vec![false; feeds.len()];
        let mut last_composite: Option<Arc<PooledTexture>> = None;
        let mut wants_frame = false;
        let mut canvas_dirty = false;
        let mut seeded_initial = false;

        let blit_to_canvas = |src: &ID3D11Texture2D, mon: &MonitorInfo| {
            let dst_x = (mon.origin_x - bounds.origin_x).max(0) as u32;
            let dst_y = (mon.origin_y - bounds.origin_y).max(0) as u32;
            let ctx = device.context();
            // SAFETY: Both textures live on the shared D3D11 device and fit in `canvas`.
            unsafe {
                ctx.CopySubresourceRegion(&canvas, 0, dst_x, dst_y, 0, src, 0, None);
            }
        };

        let snapshot_missing = |has_frame: &mut [bool]| -> bool {
            let mut any = false;
            let ctx = device.context();
            for (idx, (_, _, mon)) in feeds.iter().enumerate() {
                if has_frame[idx] {
                    continue;
                }
                if let Ok(pixels) = capture_gdi_bgra(mon) {
                    let dst_x = (mon.origin_x - bounds.origin_x).max(0) as u32;
                    let dst_y = (mon.origin_y - bounds.origin_y).max(0) as u32;
                    let dst_box = D3D11_BOX {
                        left: dst_x,
                        top: dst_y,
                        front: 0,
                        right: (dst_x + mon.width).min(bounds.width),
                        bottom: (dst_y + mon.height).min(bounds.height),
                        back: 1,
                    };
                    // SAFETY: `pixels` matches mon.width*mon.height*4 and dst_box fits in `canvas`.
                    unsafe {
                        ctx.UpdateSubresource(
                            &canvas,
                            0,
                            Some(&dst_box),
                            pixels.as_ptr().cast(),
                            mon.width * 4,
                            0,
                        );
                    }
                    has_frame[idx] = true;
                    any = true;
                }
            }
            any
        };

        let emit_canvas = |pool: &mut Arc<TexturePool>,
                           last: &mut Option<Arc<PooledTexture>>,
                           wants: &mut bool,
                           dirty: &mut bool|
         -> bool {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: bounds.width,
                Height: bounds.height,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                ..Default::default()
            };
            if !pool.matches(&desc) {
                *pool = Arc::new(TexturePool::new(
                    bounds.width,
                    bounds.height,
                    DXGI_FORMAT_B8G8R8A8_UNORM,
                ));
            }
            let Ok(slot) = pool.take(device.device()) else {
                return true;
            };
            let ctx = device.context();
            // SAFETY: Both textures belong to this device and have identical size & format.
            unsafe {
                ctx.CopyResource(&slot.texture, &canvas);
                ctx.Flush();
            }
            let tex = Arc::new(PooledTexture {
                texture: slot.texture,
                srv: slot.srv,
                width: bounds.width,
                height: bounds.height,
                pool: Arc::downgrade(pool),
            });
            *last = Some(Arc::clone(&tex));
            *wants = false;
            *dirty = false;
            tx.send(CaptureEvent::Frame(CapturedFrame {
                tex,
                device: device.clone(),
            }))
            .is_ok()
        };

        let request_all_feeds = || -> bool {
            let mut any_ok = false;
            for (feed, id, _) in &feeds {
                if feed.request_frame(*id).is_ok() {
                    any_ok = true;
                }
            }
            any_ok
        };

        // Block on one unified message channel (commands + feed events): 0% CPU
        // when idle, 0 ms wakeup latency, and zero command/event ordering races.
        while let Ok(first) = msg_rx.recv() {
            let mut stop = false;
            let mut recapture_now = false;
            let mut process = |msg: CompositeMsg| -> bool {
                match msg {
                    CompositeMsg::Stop => {
                        stop = true;
                        false
                    }
                    CompositeMsg::RequestFrame => {
                        wants_frame = true;
                        if !seeded_initial {
                            seeded_initial = true;
                            for (idx, (feed, _, mon)) in feeds.iter().enumerate() {
                                if let Some(cached) = feed.last_frame() {
                                    blit_to_canvas(&cached.texture, mon);
                                    has_output_frame[idx] = true;
                                    canvas_dirty = true;
                                }
                            }
                            if snapshot_missing(&mut has_output_frame) {
                                canvas_dirty = true;
                            }
                        }
                        true
                    }
                    CompositeMsg::Recapture => {
                        wants_frame = true;
                        recapture_now = true;
                        if snapshot_missing(&mut has_output_frame) {
                            canvas_dirty = true;
                        }
                        true
                    }
                    CompositeMsg::Feed { output_idx, ev } => {
                        let mon = &feeds[output_idx].2;
                        match ev {
                            FeedEvent::Frame(tex) => {
                                blit_to_canvas(&tex.texture, mon);
                                has_output_frame[output_idx] = true;
                                canvas_dirty = true;
                                true
                            }
                            FeedEvent::CursorShape {
                                width,
                                height,
                                hot_x,
                                hot_y,
                                argb,
                            } => tx
                                .send(CaptureEvent::CursorShape {
                                    width,
                                    height,
                                    hot_x,
                                    hot_y,
                                    argb,
                                })
                                .is_ok(),
                            FeedEvent::CursorPos { x, y, visible } => {
                                if visible {
                                    let scale = f64::from(mon.scale.max(0.5));
                                    let gx = f64::from(mon.origin_x - bounds.origin_x) + x * scale;
                                    let gy = f64::from(mon.origin_y - bounds.origin_y) + y * scale;
                                    tx.send(CaptureEvent::CursorPos {
                                        x: gx,
                                        y: gy,
                                        visible: true,
                                    })
                                    .is_ok()
                                } else {
                                    true
                                }
                            }
                            FeedEvent::MonitorChanged(_) => true,
                            FeedEvent::Error(e) => {
                                let _ = tx.send(CaptureEvent::Error(e));
                                false
                            }
                            FeedEvent::Stopped => false,
                        }
                    }
                }
            };

            if !process(first) {
                break;
            }
            while let Ok(msg) = msg_rx.try_recv() {
                if !process(msg) {
                    stop = true;
                    break;
                }
            }
            if stop || tx.is_closed() {
                break;
            }

            if wants_frame {
                if canvas_dirty {
                    if !emit_canvas(
                        &mut pool,
                        &mut last_composite,
                        &mut wants_frame,
                        &mut canvas_dirty,
                    ) {
                        break;
                    }
                } else if recapture_now {
                    if let Some(last) = last_composite.clone() {
                        wants_frame = false;
                        if tx
                            .send(CaptureEvent::Frame(CapturedFrame {
                                tex: last,
                                device: device.clone(),
                            }))
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        for (feed, id, _) in &feeds {
                            let _ = feed.recapture(*id);
                        }
                    }
                } else if !request_all_feeds() {
                    break;
                }
            }
        }
        let _ = tx.send(CaptureEvent::Stopped);
    }

    fn create_black_canvas(
        device: &ID3D11Device,
        width: u32,
        height: u32,
    ) -> Result<ID3D11Texture2D> {
        let zeros = vec![0u8; (width as usize) * (height as usize) * 4];
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let init = D3D11_SUBRESOURCE_DATA {
            pSysMem: zeros.as_ptr().cast(),
            SysMemPitch: width * 4,
            SysMemSlicePitch: 0,
        };
        let mut tex = None;
        // SAFETY: `desc` and `init` describe a live zero-filled BGRA buffer matching width*height.
        unsafe { device.CreateTexture2D(&desc, Some(&init), Some(&mut tex)) }
            .context("CreateTexture2D (composite canvas) failed")?;
        tex.ok_or_else(|| anyhow!("CreateTexture2D returned no composite canvas"))
    }

    fn feed_thread(
        device: SharedDevice,
        monitor: MonitorInfo,
        shared: Arc<FeedShared>,
        ready_tx: std::sync::mpsc::SyncSender<Result<()>>,
    ) {
        // SAFETY: called once at the start of this thread; balanced by
        // CoUninitialize below only when it succeeded.
        let com_initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok();

        match FeedWorker::new(device, monitor, shared) {
            Ok(mut worker) => {
                let _ = ready_tx.send(Ok(()));
                drop(ready_tx);
                if let Err(e) = worker.run() {
                    tracing::error!("capture failed: {e:#}");
                    worker.broadcast_event(&FeedEvent::Error(format!("{e:#}")));
                }
                worker.broadcast_event(&FeedEvent::Stopped);
                drop(worker);
            }
            Err(e) => {
                let _ = ready_tx.send(Err(e));
            }
        }

        if com_initialized {
            // SAFETY: balances the successful CoInitializeEx on this thread;
            // all COM objects created here have been dropped.
            unsafe { CoUninitialize() };
        }
    }

    struct FeedWorker {
        device: SharedDevice,
        monitor: MonitorInfo,
        shared: Arc<FeedShared>,
        dupl: Option<IDXGIOutputDuplication>,
        pool: Arc<TexturePool>,
        last: Option<Arc<PooledTexture>>,
        need_full_frame: bool,
    }

    impl FeedWorker {
        fn new(
            device: SharedDevice,
            monitor: MonitorInfo,
            shared: Arc<FeedShared>,
        ) -> Result<Self> {
            let dupl = open_duplication(&device, &monitor)?;
            tracing::info!(
                display = %monitor.name,
                width = monitor.width,
                height = monitor.height,
                scale = monitor.scale,
                "shared desktop duplication started"
            );
            let pool = Arc::new(TexturePool::new(
                monitor.width,
                monitor.height,
                DXGI_FORMAT_B8G8R8A8_UNORM,
            ));
            Ok(Self {
                device,
                monitor,
                shared,
                dupl: Some(dupl),
                pool,
                last: None,
                need_full_frame: true,
            })
        }

        fn broadcast_event(&self, ev: &FeedEvent) {
            let targets: Vec<(u64, SubSink)> = {
                let st = self.shared.lock();
                st.subs.iter().map(|s| (s.id, s.sink.clone())).collect()
            };
            let mut dead = Vec::new();
            for (id, sink) in targets {
                if !sink.send_event(ev) {
                    dead.push(id);
                }
            }
            if !dead.is_empty() {
                self.shared.lock().subs.retain(|s| !dead.contains(&s.id));
            }
        }

        fn broadcast_frame(&mut self, tex: Arc<PooledTexture>) {
            self.last = Some(Arc::clone(&tex));
            // Atomically snapshot waiting subscribers, clear their demand flag,
            // update `last`, and drop the single shared lock BEFORE sending so
            // any immediate `request_frame()` from a waking session thread is
            // guaranteed to be seen by the next `wait_for_demand()`.
            let targets: Vec<(u64, SubSink)> = {
                let mut st = self.shared.lock();
                st.last = Some(Arc::clone(&tex));
                st.recapture = false;
                let mut out = Vec::new();
                for s in &mut st.subs {
                    if s.wants_frame {
                        s.wants_frame = false;
                        s.seen_frame = true;
                        out.push((s.id, s.sink.clone()));
                    }
                }
                out
            };
            let mut dead = Vec::new();
            for (id, sink) in targets {
                if !sink.send_frame(Arc::clone(&tex)) {
                    dead.push(id);
                }
            }
            if !dead.is_empty() {
                self.shared.lock().subs.retain(|s| !dead.contains(&s.id));
            }
        }

        fn run(&mut self) -> Result<()> {
            let mut idle_streak: u32 = 0;
            let mut first_frame_wait_start = Instant::now();
            loop {
                let Some(recapture) = self.shared.wait_for_demand() else {
                    return Ok(());
                };
                let Some(dupl) = self.dupl.clone() else {
                    if !self.reopen() {
                        return Ok(());
                    }
                    idle_streak = 0;
                    first_frame_wait_start = Instant::now();
                    continue;
                };

                let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut resource: Option<IDXGIResource> = None;
                // SAFETY: `dupl` is valid, the previous frame was released and
                // both out pointers reference live locals.
                let acquired =
                    unsafe { dupl.AcquireNextFrame(ACQUIRE_TIMEOUT_MS, &mut info, &mut resource) };
                match acquired {
                    Ok(()) => {
                        idle_streak = 0;
                    }
                    Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                        if recapture {
                            if let Some(last) = self.last.clone() {
                                self.broadcast_frame(last);
                                continue;
                            }
                        }
                        if self.last.is_none()
                            && (recapture
                                || first_frame_wait_start.elapsed() >= Duration::from_millis(120))
                        {
                            if let Some(tex) = self.try_initial_gdi_snapshot() {
                                self.broadcast_frame(tex);
                                idle_streak = 0;
                                continue;
                            }
                        }
                        self.shared.clear_recapture();
                        let interval = idle_poll_interval(idle_streak);
                        idle_streak = idle_streak.saturating_add(1);
                        let (stopped, active) = self.shared.sleep_idle(interval);
                        if stopped {
                            return Ok(());
                        }
                        if active {
                            idle_streak = 0;
                        }
                        continue;
                    }
                    Err(e) => {
                        if e.code() == DXGI_ERROR_ACCESS_LOST {
                            tracing::info!("desktop duplication access lost; recreating");
                        } else {
                            tracing::warn!("AcquireNextFrame failed: {e}; recreating duplication");
                        }
                        drop(resource);
                        drop(dupl);
                        if !self.reopen() {
                            return Ok(());
                        }
                        idle_streak = 0;
                        first_frame_wait_start = Instant::now();
                        continue;
                    }
                }

                let mut events: Vec<FeedEvent> = Vec::with_capacity(3);
                let mut frame: Option<Arc<PooledTexture>> = None;

                if info.PointerShapeBufferSize > 0 {
                    match read_pointer_shape(&dupl, info.PointerShapeBufferSize) {
                        Ok(Some(c)) => events.push(FeedEvent::CursorShape {
                            width: c.width,
                            height: c.height,
                            hot_x: c.hot_x,
                            hot_y: c.hot_y,
                            argb: c.bgra,
                        }),
                        Ok(None) => tracing::debug!("unsupported pointer shape ignored"),
                        Err(e) => tracing::warn!("GetFramePointerShape failed: {e:#}"),
                    }
                }

                if info.LastMouseUpdateTime != 0 {
                    let scale = f64::from(self.monitor.scale.max(0.5));
                    let pos = info.PointerPosition;
                    events.push(FeedEvent::CursorPos {
                        x: f64::from(pos.Position.x) / scale,
                        y: f64::from(pos.Position.y) / scale,
                        visible: pos.Visible.as_bool(),
                    });
                }

                let mut copy_error = None;
                // Do NOT require `TotalMetadataBufferSize > 0`: Windows 11 DWM
                // flip-model / MPO surfaces (browsers, terminals, Electron apps)
                // can deliver updated frames with `AccumulatedFrames > 0` and
                // `TotalMetadataBufferSize == 0`. Cursor-only updates always
                // have `LastPresentTime == 0` and `AccumulatedFrames == 0`.
                let desktop_changed = info.LastPresentTime != 0
                    && (self.need_full_frame || info.AccumulatedFrames > 0);
                if desktop_changed {
                    if let Some(res) = resource.as_ref() {
                        match self.copy_desktop(res) {
                            Ok(tex) => frame = Some(tex),
                            Err(e) => copy_error = Some(e),
                        }
                    }
                }
                drop(resource);

                // SAFETY: a frame was acquired above and every use of its
                // resource (including the GPU copy, already flushed) is done.
                let released = unsafe { dupl.ReleaseFrame() };

                for event in &events {
                    self.broadcast_event(event);
                }
                if let Some(tex) = frame {
                    self.need_full_frame = false;
                    self.broadcast_frame(tex);
                } else if recapture {
                    if let Some(last) = self.last.clone() {
                        self.broadcast_frame(last);
                    } else if let Some(tex) = self.try_initial_gdi_snapshot() {
                        self.broadcast_frame(tex);
                    }
                } else if self.last.is_none()
                    && first_frame_wait_start.elapsed() >= Duration::from_millis(120)
                {
                    if let Some(tex) = self.try_initial_gdi_snapshot() {
                        self.broadcast_frame(tex);
                    }
                }
                if let Some(e) = copy_error {
                    tracing::warn!("desktop copy failed: {e:#}");
                }

                if let Err(e) = released {
                    tracing::info!("ReleaseFrame failed: {e}; recreating duplication");
                    drop(dupl);
                    if !self.reopen() {
                        return Ok(());
                    }
                    continue;
                }

                // When AcquireNextFrame(0) delivered only cursor metadata (no
                // desktop image change), pause briefly before polling again so
                // continuous mouse motion cannot spin DXGI in a tight 0 ms loop.
                if !desktop_changed {
                    let (stopped, _) = self.shared.sleep_idle(POLL_ACTIVE);
                    if stopped {
                        return Ok(());
                    }
                }
            }
        }

        fn try_initial_gdi_snapshot(&mut self) -> Option<Arc<PooledTexture>> {
            match self.snapshot_gdi() {
                Ok(tex) => {
                    tracing::info!(
                        display = %self.monitor.name,
                        "captured initial static frame via GDI snapshot"
                    );
                    self.need_full_frame = false;
                    Some(tex)
                }
                Err(err) => {
                    tracing::debug!(error = %err, "initial GDI snapshot failed");
                    None
                }
            }
        }

        fn snapshot_gdi(&mut self) -> Result<Arc<PooledTexture>> {
            let w = self.monitor.width;
            let h = self.monitor.height;
            let pixels = capture_gdi_bgra(&self.monitor)?;
            let desc = D3D11_TEXTURE2D_DESC {
                Width: w,
                Height: h,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                ..Default::default()
            };
            if !self.pool.matches(&desc) {
                self.pool = Arc::new(TexturePool::new(w, h, DXGI_FORMAT_B8G8R8A8_UNORM));
            }
            let slot = self.pool.take(self.device.device())?;
            let ctx = self.device.context();
            // SAFETY: `pixels` holds `w * h * 4` tightly packed BGRA bytes matching
            // `slot.texture` (`w` x `h`, `B8G8R8A8_UNORM`).
            unsafe {
                ctx.UpdateSubresource(&slot.texture, 0, None, pixels.as_ptr().cast(), w * 4, 0);
                ctx.Flush();
            }
            Ok(Arc::new(PooledTexture {
                texture: slot.texture,
                srv: slot.srv,
                width: w,
                height: h,
                pool: Arc::downgrade(&self.pool),
            }))
        }

        fn copy_desktop(&mut self, resource: &IDXGIResource) -> Result<Arc<PooledTexture>> {
            let src: ID3D11Texture2D = resource
                .cast()
                .context("desktop resource is not a texture")?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            // SAFETY: `src` is the valid desktop texture; `desc` is a live out struct.
            unsafe { src.GetDesc(&mut desc) };
            if !self.pool.matches(&desc) {
                let norm = normalize_capture_format(desc.Format);
                tracing::info!(raw = ?desc.Format, normalized = ?norm, width = desc.Width, height = desc.Height, "capture texture pool initialized");
                self.pool = Arc::new(TexturePool::new(desc.Width, desc.Height, norm));
            }
            let slot = self.pool.take(self.device.device())?;
            let ctx = self.device.context();
            // SAFETY: `slot.texture` and `src` belong to the same device and share
            // size and format; the context is multithread protected.
            unsafe {
                ctx.CopyResource(&slot.texture, &src);
                ctx.Flush();
            }
            Ok(Arc::new(PooledTexture {
                texture: slot.texture,
                srv: slot.srv,
                width: desc.Width,
                height: desc.Height,
                pool: Arc::downgrade(&self.pool),
            }))
        }

        fn reopen(&mut self) -> bool {
            self.dupl = None;
            let mut backoff = REOPEN_BACKOFF;
            let mut warned = false;
            loop {
                if self.shared.sleep(backoff) {
                    return false;
                }
                let attempt = list_monitors().and_then(|monitors| {
                    let m = super::pick_monitor(&monitors, Some(&self.monitor.name))?;
                    let d = open_duplication(&self.device, &m)?;
                    Ok((m, d))
                });
                match attempt {
                    Ok((m, d)) => {
                        let old = &self.monitor;
                        let changed = m.width != old.width
                            || m.height != old.height
                            || m.origin_x != old.origin_x
                            || m.origin_y != old.origin_y
                            || (m.scale - old.scale).abs() > f32::EPSILON;
                        if changed {
                            tracing::info!(
                                display = %m.name,
                                width = m.width,
                                height = m.height,
                                scale = m.scale,
                                "display geometry changed"
                            );
                            self.last = None;
                            self.shared.lock().last = None;
                            self.broadcast_event(&FeedEvent::MonitorChanged(m.clone()));
                        }
                        self.monitor = m;
                        self.dupl = Some(d);
                        self.need_full_frame = true;
                        return true;
                    }
                    Err(e) => {
                        if !warned {
                            tracing::warn!("cannot recreate desktop duplication yet: {e:#}");
                            warned = true;
                        }
                        backoff = (backoff * 2).min(REOPEN_BACKOFF_MAX);
                    }
                }
            }
        }
    }

    fn capture_gdi_bgra(mon: &MonitorInfo) -> Result<Vec<u8>> {
        let w = mon.width;
        let h = mon.height;
        if w == 0 || h == 0 {
            bail!("empty monitor extent");
        }
        // SAFETY: Win32 GDI desktop DC, compatible DC, and bitmap handles
        // are strictly paired with ReleaseDC / DeleteDC / DeleteObject below.
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                bail!("GetDC(NULL) failed");
            }
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            if mem_dc.is_invalid() {
                ReleaseDC(None, screen_dc);
                bail!("CreateCompatibleDC failed");
            }
            let bmp = CreateCompatibleBitmap(screen_dc, w as i32, h as i32);
            if bmp.is_invalid() {
                let _ = DeleteDC(mem_dc);
                ReleaseDC(None, screen_dc);
                bail!("CreateCompatibleBitmap failed");
            }
            let old = SelectObject(mem_dc, bmp.into());
            let blt = BitBlt(
                mem_dc,
                0,
                0,
                w as i32,
                h as i32,
                Some(screen_dc),
                mon.origin_x,
                mon.origin_y,
                SRCCOPY,
            );
            let mut bi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w as i32,
                    biHeight: -(h as i32), // top-down BGRA
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
            let rows = if blt.is_ok() {
                GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    h,
                    Some(pixels.as_mut_ptr().cast()),
                    &mut bi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };
            let _ = SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem_dc);
            ReleaseDC(None, screen_dc);
            blt.context("BitBlt failed")?;
            if rows == 0 {
                bail!("GetDIBits returned 0 scanlines");
            }
            // Force opaque alpha (GDI leaves alpha byte 0 on some surfaces).
            for px in pixels.as_chunks_mut::<4>().0 {
                px[3] = 0xFF;
            }
            Ok(pixels)
        }
    }

    fn read_pointer_shape(
        dupl: &IDXGIOutputDuplication,
        size: u32,
    ) -> Result<Option<super::CursorImage>> {
        let mut buf = vec![0u8; size as usize];
        let mut required = 0u32;
        let mut info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
        // SAFETY: a frame is currently acquired; `buf` holds `size` writable
        // bytes and the other out pointers reference live locals.
        unsafe {
            dupl.GetFramePointerShape(size, buf.as_mut_ptr().cast(), &mut required, &mut info)
        }?;
        buf.truncate((required as usize).min(buf.len()));
        Ok(super::convert_pointer_shape(
            info.Type,
            info.Width,
            info.Height,
            info.Pitch,
            info.HotSpot.x,
            info.HotSpot.y,
            &buf,
        ))
    }

    #[allow(dead_code)]
    fn assert_thread_safety() {
        fn send_sync<T: Send + Sync>() {}
        fn send<T: Send>() {}
        send_sync::<SharedDevice>();
        send::<CapturedFrame>();
    }
}

#[cfg(not(windows))]
mod stub {
    #![allow(dead_code)]

    use anyhow::{bail, Result};
    use tokio::sync::mpsc::UnboundedSender;

    use crate::platform::{BgraImage, CaptureEvent, MonitorInfo};

    /// Placeholder; D3D11 devices exist only on Windows.
    #[derive(Clone)]
    pub struct SharedDevice {
        adapter_name: String,
    }

    impl SharedDevice {
        pub fn new(_adapter_index: u32) -> Result<Self> {
            bail!("Windows only")
        }

        pub fn adapter_name(&self) -> &str {
            &self.adapter_name
        }
    }

    /// Placeholder; captured frames exist only on Windows.
    pub struct CapturedFrame {
        width: u32,
        height: u32,
    }

    impl CapturedFrame {
        pub fn extent(&self) -> (u32, u32) {
            (self.width, self.height)
        }

        pub fn read_bgra(&self) -> Result<BgraImage> {
            bail!("Windows only")
        }
    }

    pub fn list_monitors() -> Result<Vec<MonitorInfo>> {
        bail!("Windows only")
    }

    /// Placeholder; Desktop Duplication exists only on Windows.
    pub struct Capturer {
        _private: (),
    }

    impl Capturer {
        pub fn start(
            _device: SharedDevice,
            _monitor: MonitorInfo,
            _tx: UnboundedSender<CaptureEvent>,
        ) -> Result<Self> {
            bail!("Windows only")
        }

        pub fn request_frame(&self) -> Result<()> {
            bail!("Windows only")
        }

        pub fn recapture(&self) -> Result<()> {
            bail!("Windows only")
        }

        pub fn notify_activity(&self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(name: &str, origin_x: i32, origin_y: i32) -> MonitorInfo {
        MonitorInfo {
            name: name.to_string(),
            width: 1920,
            height: 1080,
            scale: 1.0,
            origin_x,
            origin_y,
            primary: origin_x == 0 && origin_y == 0,
            adapter_index: 0,
            output_index: 0,
        }
    }

    #[test]
    fn auto_selects_primary_monitor() {
        let monitors = [monitor("DISPLAY2", -1920, 0), monitor("DISPLAY1", 0, 0)];
        assert_eq!(pick_monitor(&monitors, None).unwrap().name, "DISPLAY1");
        assert_eq!(
            pick_monitor(&monitors, Some("auto")).unwrap().name,
            "DISPLAY1"
        );
        assert_eq!(
            pick_monitor(&monitors, Some("AUTO")).unwrap().name,
            "DISPLAY1"
        );
        assert_eq!(pick_monitor(&monitors, Some("")).unwrap().name, "DISPLAY1");
    }

    #[test]
    fn auto_falls_back_to_first_without_primary() {
        let monitors = [monitor("DISPLAY3", 100, 0), monitor("DISPLAY4", 2020, 0)];
        assert_eq!(pick_monitor(&monitors, None).unwrap().name, "DISPLAY3");
    }

    #[test]
    fn selects_by_name_case_insensitively_with_prefix() {
        let monitors = [monitor("DISPLAY1", 0, 0), monitor("DISPLAY2", 1920, 0)];
        assert_eq!(
            pick_monitor(&monitors, Some("DISPLAY2")).unwrap().name,
            "DISPLAY2"
        );
        assert_eq!(
            pick_monitor(&monitors, Some("display2")).unwrap().name,
            "DISPLAY2"
        );
        assert_eq!(
            pick_monitor(&monitors, Some(r"\\.\DISPLAY2")).unwrap().name,
            "DISPLAY2"
        );
        assert_eq!(
            pick_monitor(&monitors, Some(r"\\.\display1")).unwrap().name,
            "DISPLAY1"
        );
        assert_eq!(pick_monitor(&monitors, Some("2")).unwrap().name, "DISPLAY2");
        assert_eq!(
            pick_monitor(&monitors, Some("m2")).unwrap().name,
            "DISPLAY2"
        );
        assert_eq!(
            pick_monitor(&monitors, Some("monitor2")).unwrap().name,
            "DISPLAY2"
        );
        assert_eq!(
            pick_monitor(&monitors, Some("primary")).unwrap().name,
            "DISPLAY1"
        );
    }

    #[test]
    fn selects_all_monitors_as_combined_bounding_box() {
        let mut m2 = monitor("DISPLAY2", 1920, 0);
        m2.width = 1366;
        m2.height = 768;
        let monitors = [monitor("DISPLAY1", 0, 0), m2];
        let all = pick_monitor(&monitors, Some("all")).unwrap();
        assert_eq!(all.name, "ALL");
        assert_eq!((all.origin_x, all.origin_y), (0, 0));
        assert_eq!((all.width, all.height), (3286, 1080));
        assert_eq!(all.scale, 1.0);

        // Negative origin monitor on the left: bounding box shifts origin left.
        let left_and_right = [monitor("DISPLAY2", -1920, -100), monitor("DISPLAY1", 0, 0)];
        let all2 = pick_monitor(&left_and_right, Some("combined")).unwrap();
        assert_eq!((all2.origin_x, all2.origin_y), (-1920, -100));
        assert_eq!((all2.width, all2.height), (3840, 1180));

        // Single monitor passes through without synthetic composite.
        let single = [monitor("DISPLAY1", 0, 0)];
        assert_eq!(pick_monitor(&single, Some("all")).unwrap().name, "DISPLAY1");
    }

    #[test]
    fn unknown_or_empty_list_is_an_error() {
        let monitors = [monitor("DISPLAY1", 0, 0)];
        let err = pick_monitor(&monitors, Some("DISPLAY9"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("DISPLAY9") && err.contains("DISPLAY1"),
            "{err}"
        );
        assert!(pick_monitor(&[], None).is_err());
    }

    #[test]
    fn monochrome_cursor_converts_to_bgra() {
        // 2x2 cursor, pitch 1 byte: rows 0-1 AND mask, rows 2-3 XOR mask.
        // Pixel (0,0): AND 0 XOR 0 -> black; (1,0): AND 0 XOR 1 -> white;
        // (0,1): AND 1 XOR 0 -> transparent; (1,1): AND 1 XOR 1 -> invert.
        let buf = [0b0000_0000, 0b1100_0000, 0b0100_0000, 0b0100_0000];
        let c = convert_pointer_shape(POINTER_SHAPE_MONOCHROME, 2, 4, 1, 5, -3, &buf).unwrap();
        assert_eq!((c.width, c.height), (2, 2));
        assert_eq!((c.hot_x, c.hot_y), (1, 0));
        assert_eq!(
            c.bgra,
            [
                0, 0, 0, 255, 255, 255, 255, 255, //
                0, 0, 0, 0, 0, 0, 0, 255,
            ]
        );
    }

    #[test]
    fn monochrome_cursor_respects_pitch() {
        // 9 pixels wide -> 2 bytes per row, pitch 4 with padding.
        let mut buf = [0u8; 4 * 2];
        buf[0] = 0xFF; // AND row: first 8 transparent...
        buf[1] = 0x00; // ...pixel 8 opaque
        buf[4 + 1] = 0x80; // XOR row: pixel 8 white
        let c = convert_pointer_shape(POINTER_SHAPE_MONOCHROME, 9, 2, 4, 0, 0, &buf).unwrap();
        assert_eq!((c.width, c.height), (9, 1));
        assert!(c.bgra[..8 * 4].chunks(4).all(|p| p == [0, 0, 0, 0]));
        assert_eq!(&c.bgra[8 * 4..], &[255, 255, 255, 255]);
    }

    #[test]
    fn masked_color_cursor_converts_to_bgra() {
        // 3x1, pitch 16 (one padding pixel).
        let buf = [
            10, 20, 30, 0x00, // mask 0: opaque color
            0, 0, 0, 0xFF, // XOR black: transparent
            1, 2, 3, 0xFF, // XOR color: opaque black
            9, 9, 9, 9, // padding
        ];
        let c = convert_pointer_shape(POINTER_SHAPE_MASKED_COLOR, 3, 1, 16, 1, 7, &buf).unwrap();
        assert_eq!((c.width, c.height, c.hot_x, c.hot_y), (3, 1, 1, 0));
        assert_eq!(c.bgra, [10, 20, 30, 255, 0, 0, 0, 0, 0, 0, 0, 255]);
    }

    #[test]
    fn color_cursor_strips_pitch() {
        let buf = [1, 2, 3, 4, 0, 0, 0, 0, 5, 6, 7, 8, 0, 0, 0, 0];
        let c = convert_pointer_shape(POINTER_SHAPE_COLOR, 1, 2, 8, 0, 0, &buf).unwrap();
        assert_eq!(c.bgra, [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn invalid_cursor_shapes_are_rejected() {
        assert!(convert_pointer_shape(POINTER_SHAPE_COLOR, 2, 2, 8, 0, 0, &[0; 8]).is_none());
        assert!(convert_pointer_shape(POINTER_SHAPE_MONOCHROME, 8, 1, 1, 0, 0, &[0; 1]).is_none());
        assert!(convert_pointer_shape(POINTER_SHAPE_COLOR, 0, 0, 0, 0, 0, &[]).is_none());
        assert!(convert_pointer_shape(99, 1, 1, 4, 0, 0, &[0; 4]).is_none());
    }

    /// Regression test for the two-lock lost-wakeup deadlock between
    /// `broadcast_frame` and `request_frame`: with subscribers and demand state
    /// under a single mutex+condvar, concurrent consumers immediately
    /// re-requesting frames after delivery must never stall the producer.
    #[test]
    fn single_lock_feed_demand_never_loses_wakeups() {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};

        struct Sub {
            tx: std::sync::mpsc::Sender<u64>,
            wants: bool,
        }
        #[derive(Default)]
        struct State {
            subs: Vec<Sub>,
            stop: bool,
        }

        let shared = Arc::new((Mutex::new(State::default()), Condvar::new()));
        let mut rxs = Vec::new();
        for _ in 0..2 {
            let (tx, rx) = std::sync::mpsc::channel();
            shared.0.lock().unwrap().subs.push(Sub { tx, wants: true });
            rxs.push(rx);
        }

        let prod_shared = Arc::clone(&shared);
        let producer = std::thread::spawn(move || {
            let mut seq = 0u64;
            loop {
                let (lock, cv) = &*prod_shared;
                let guard = lock.lock().unwrap();
                let mut st = cv
                    .wait_while(guard, |s| !s.stop && !s.subs.iter().any(|sub| sub.wants))
                    .unwrap();
                if st.stop {
                    return;
                }
                seq += 1;
                let mut targets = Vec::new();
                for sub in &mut st.subs {
                    if sub.wants {
                        sub.wants = false;
                        targets.push(sub.tx.clone());
                    }
                }
                drop(st);
                for tx in targets {
                    let _ = tx.send(seq);
                }
            }
        });

        const FRAMES: usize = 2_000;
        let consumers: Vec<_> = rxs
            .into_iter()
            .enumerate()
            .map(|(idx, rx)| {
                let c_shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    for _ in 0..FRAMES {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        rx.recv_timeout(rem)
                            .expect("consumer stalled due to lost wakeup");
                        let (lock, cv) = &*c_shared;
                        lock.lock().unwrap().subs[idx].wants = true;
                        cv.notify_all();
                    }
                })
            })
            .collect();

        for c in consumers {
            c.join().unwrap();
        }
        shared.0.lock().unwrap().stop = true;
        shared.1.notify_all();
        producer.join().unwrap();
    }
}
