#![cfg_attr(not(windows), allow(dead_code))]

//! Listen-only Windows desktop audio capture via WASAPI loopback.
//!
//! Invoked over SSH exec (`gliff-server --audio`), this captures whatever plays
//! through Windows' default render endpoint (`AUDCLNT_STREAMFLAGS_LOOPBACK`)
//! **without** muting or modifying local speakers, converts and resamples it to
//! raw 48 kHz 16-bit signed little-endian stereo PCM, and streams it over stdout
//! until the client disconnects.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// One active Windows audio output device that can be listened to via loopback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDevice {
    pub id: String,
    pub name: String,
    pub default: bool,
}

/// Wire PCM format expected by `gliff`'s `sound.rs` (`pw-play` / PipeWire).
pub const TARGET_SAMPLE_RATE: u32 = 48_000;
#[cfg_attr(not(windows), allow(dead_code))]
pub const TARGET_CHANNELS: usize = 2;
/// 10 ms of 48 kHz 16-bit stereo PCM = 480 frames * 4 bytes = 1920 bytes.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SILENCE_CHUNK_BYTES: usize = (TARGET_SAMPLE_RATE as usize / 100) * TARGET_CHANNELS * 2;

/// Input sample encoding reported by WASAPI `GetMixFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleFormat {
    Float32,
    Int16,
    Int24,
    Int32,
}

impl SampleFormat {
    pub fn bytes_per_sample(self) -> usize {
        match self {
            Self::Int16 => 2,
            Self::Int24 => 3,
            Self::Float32 | Self::Int32 => 4,
        }
    }
}

/// Converts interleaved WASAPI loopback packets into 48 kHz 16-bit stereo PCM.
pub struct PcmResampler {
    in_rate: u32,
    channels: usize,
    format: SampleFormat,
    /// Fractional input-frame position carried across packets so linear
    /// resampling stays phase-continuous without clicks.
    pos: f64,
    prev_frame: [f32; 2],
    has_prev: bool,
}

impl PcmResampler {
    pub fn new(in_rate: u32, channels: usize, format: SampleFormat) -> Self {
        Self {
            in_rate: in_rate.max(1),
            channels: channels.max(1),
            format,
            pos: 0.0,
            prev_frame: [0.0, 0.0],
            has_prev: false,
        }
    }

    /// Convert raw interleaved input bytes into packed 48 kHz `s16le` stereo.
    pub fn process(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let frame_bytes = self.channels * self.format.bytes_per_sample();
        if frame_bytes == 0 || input.len() < frame_bytes {
            return;
        }
        let n_frames = input.len() / frame_bytes;
        if n_frames == 0 {
            return;
        }

        // Fast path: already 48 kHz, no interpolation needed.
        if self.in_rate == TARGET_SAMPLE_RATE {
            out.reserve(n_frames * 4);
            for i in 0..n_frames {
                let frame = self.decode_stereo_frame(input, i * frame_bytes);
                push_s16_stereo(out, frame);
                self.prev_frame = frame;
            }
            self.has_prev = true;
            return;
        }

        let step = f64::from(self.in_rate) / f64::from(TARGET_SAMPLE_RATE);
        let est_out = ((n_frames as f64 / step).ceil() as usize + 2) * 4;
        out.reserve(est_out);

        let mut frames = Vec::with_capacity(n_frames);
        for i in 0..n_frames {
            frames.push(self.decode_stereo_frame(input, i * frame_bytes));
        }

        if !self.has_prev {
            self.prev_frame = frames[0];
            self.has_prev = true;
            self.pos = 0.0;
        }

        let limit = n_frames as f64;
        while self.pos < limit {
            let idx = self.pos.floor() as isize;
            let frac = (self.pos - self.pos.floor()) as f32;
            let a = if idx <= 0 {
                if idx < 0 {
                    self.prev_frame
                } else {
                    frames[0]
                }
            } else {
                frames[idx as usize]
            };
            let next_idx = idx + 1;
            let b = if next_idx >= n_frames as isize {
                frames[n_frames - 1]
            } else if next_idx <= 0 {
                frames[0]
            } else {
                frames[next_idx as usize]
            };
            let sample = [a[0] + (b[0] - a[0]) * frac, a[1] + (b[1] - a[1]) * frac];
            push_s16_stereo(out, sample);
            self.pos += step;
        }
        self.pos -= limit;
        self.prev_frame = frames[n_frames - 1];
    }

    /// Number of target-rate bytes corresponding to `in_frames` silent input
    /// frames, keeping timing aligned when WASAPI sets `BUFFERFLAGS_SILENT`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn silence_bytes_for(&self, in_frames: u32) -> usize {
        let out_frames = ((u64::from(in_frames) * u64::from(TARGET_SAMPLE_RATE))
            + u64::from(self.in_rate) / 2)
            / u64::from(self.in_rate);
        (out_frames as usize) * TARGET_CHANNELS * 2
    }

    fn decode_stereo_frame(&self, buf: &[u8], offset: usize) -> [f32; 2] {
        let bps = self.format.bytes_per_sample();
        let left = decode_sample(&buf[offset..offset + bps], self.format);
        let right = if self.channels >= 2 {
            decode_sample(&buf[offset + bps..offset + 2 * bps], self.format)
        } else {
            left
        };
        [left, right]
    }
}

fn decode_sample(bytes: &[u8], format: SampleFormat) -> f32 {
    match format {
        SampleFormat::Float32 => {
            let v = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if v.is_finite() {
                v
            } else {
                0.0
            }
        }
        SampleFormat::Int16 => {
            let v = i16::from_le_bytes([bytes[0], bytes[1]]);
            f32::from(v) / 32768.0
        }
        SampleFormat::Int24 => {
            // Sign-extend 24-bit signed little-endian to i32.
            let raw = (i32::from(bytes[0]) << 8)
                | (i32::from(bytes[1]) << 16)
                | (i32::from(bytes[2]) << 24);
            (raw as f32) / 2_147_483_648.0
        }
        SampleFormat::Int32 => {
            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            (v as f32) / 2_147_483_648.0
        }
    }
}

fn push_s16_stereo(out: &mut Vec<u8>, frame: [f32; 2]) {
    for ch in frame {
        let clamped = ch.clamp(-1.0, 1.0);
        let sample = (clamped * 32767.0).round() as i16;
        out.extend_from_slice(&sample.to_le_bytes());
    }
}

/// Handle to a running loopback capture; dropping it stops capture cleanly.
pub struct LoopbackStream {
    pub rx: mpsc::Receiver<Result<Bytes, String>>,
    stop: Arc<AtomicBool>,
}

impl Drop for LoopbackStream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// List active Windows audio output devices (default first, then by name).
#[cfg(windows)]
pub fn list_output_devices() -> anyhow::Result<Vec<AudioDevice>> {
    win_impl::list_output_devices()
}

#[cfg(not(windows))]
pub fn list_output_devices() -> anyhow::Result<Vec<AudioDevice>> {
    Ok(Vec::new())
}

/// Start capturing a Windows audio output device (`None` = default output) in
/// WASAPI loopback mode without muting local speakers.
#[cfg(windows)]
pub fn start_loopback(device_id: Option<String>) -> LoopbackStream {
    let (tx, rx) = mpsc::channel(32);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();

    std::thread::Builder::new()
        .name("gliff-audio-loopback".into())
        .spawn(move || {
            if let Err(err) = win_impl::capture_loop(device_id.as_deref(), &tx, &stop_flag) {
                if !stop_flag.load(Ordering::Relaxed) {
                    let _ = tx.blocking_send(Err(format!("{err:#}")));
                }
            }
        })
        .expect("spawn audio loopback thread");

    LoopbackStream { rx, stop }
}

#[cfg(not(windows))]
pub fn start_loopback(_device_id: Option<String>) -> LoopbackStream {
    let (tx, rx) = mpsc::channel(1);
    let _ = tx.try_send(Err(
        "WASAPI loopback audio is only supported on Windows".into()
    ));
    LoopbackStream {
        rx,
        stop: Arc::new(AtomicBool::new(true)),
    }
}

#[cfg(windows)]
mod win_impl {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Context, Result};
    use bytes::Bytes;
    use tokio::sync::mpsc;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Devices::FunctionDiscovery::PKEY_Device_FriendlyName;
    use windows::Win32::Media::Audio::{
        eConsole, eRender, IAudioCaptureClient, IAudioClient, IMMDevice, IMMDeviceEnumerator,
        MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_E_DEVICE_INVALIDATED,
        AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, DEVICE_STATE_ACTIVE, WAVEFORMATEX,
        WAVEFORMATEXTENSIBLE,
    };
    use windows::Win32::Media::KernelStreaming::{
        KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE,
    };
    use windows::Win32::Media::Multimedia::{
        KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT,
    };
    use windows::Win32::System::Com::StructuredStorage::{
        PropVariantClear, PropVariantToStringAlloc,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
        COINIT_MULTITHREADED, STGM_READ,
    };

    use super::{AudioDevice, PcmResampler, SampleFormat, SILENCE_CHUNK_BYTES};

    const WAVE_FORMAT_PCM: u16 = 1;
    /// 20 ms WASAPI buffer duration in 100-nanosecond units.
    const BUFFER_DURATION_100NS: i64 = 200_000;

    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            // SAFETY: Paired with a successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }

    struct MixFormatGuard(*mut WAVEFORMATEX);
    impl Drop for MixFormatGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer came from `IAudioClient::GetMixFormat`.
                unsafe { CoTaskMemFree(Some(self.0.cast())) };
            }
        }
    }

    struct PwstrGuard(PWSTR);
    impl Drop for PwstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer came from a COM task-allocated string API.
                unsafe { CoTaskMemFree(Some(self.0 .0.cast())) };
            }
        }
    }

    fn device_id_string(device: &IMMDevice) -> Result<String> {
        // SAFETY: Valid `IMMDevice`; returned PWSTR freed by `PwstrGuard`.
        let raw = unsafe { device.GetId() }.context("IMMDevice::GetId")?;
        let _guard = PwstrGuard(raw);
        // SAFETY: `GetId` returns a NUL-terminated UTF-16 string.
        let s = unsafe { raw.to_string() }.context("decode device ID")?;
        Ok(s)
    }

    fn device_friendly_name(device: &IMMDevice) -> Option<String> {
        // SAFETY: Opens read-only property store on a valid `IMMDevice`.
        let store = unsafe { device.OpenPropertyStore(STGM_READ) }.ok()?;
        // SAFETY: Queries standard friendly-name property key.
        let mut prop = unsafe { store.GetValue(&PKEY_Device_FriendlyName) }.ok()?;
        // SAFETY: Converts valid `PROPVARIANT` to a COM-allocated wide string.
        let raw = unsafe { PropVariantToStringAlloc(&prop) };
        // SAFETY: Releases any resources owned by `prop`.
        let _ = unsafe { PropVariantClear(&mut prop) };
        let raw = raw.ok()?;
        let _guard = PwstrGuard(raw);
        // SAFETY: `PropVariantToStringAlloc` returns a NUL-terminated UTF-16 string.
        let name = unsafe { raw.to_string() }.ok()?;
        let trimmed = name.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    pub fn list_output_devices() -> Result<Vec<AudioDevice>> {
        // SAFETY: Initialize COM for this worker thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        hr.ok().context("CoInitializeEx for audio device listing")?;
        let _com = ComGuard;

        // SAFETY: COM is initialized on this thread.
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .context("create MMDeviceEnumerator")?;

        // SAFETY: Queries default render endpoint; OK if none exists.
        let default_id = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
            .ok()
            .and_then(|d| device_id_string(&d).ok());

        // SAFETY: Enumerates active render endpoints.
        let collection = unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
            .context("EnumAudioEndpoints")?;
        // SAFETY: Valid `IMMDeviceCollection`.
        let count = unsafe { collection.GetCount() }.context("IMMDeviceCollection::GetCount")?;

        let mut devices = Vec::with_capacity(count as usize);
        for i in 0..count {
            // SAFETY: `i < count`.
            let item = unsafe { collection.Item(i) };
            let Ok(device) = item else {
                continue;
            };
            let Ok(id) = device_id_string(&device) else {
                continue;
            };
            let name = device_friendly_name(&device).unwrap_or_else(|| id.clone());
            let default = default_id.as_deref() == Some(id.as_str());
            devices.push(AudioDevice { id, name, default });
        }
        devices.sort_by(|a, b| {
            b.default
                .cmp(&a.default)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(devices)
    }

    fn parse_mix_format(ptr: *const WAVEFORMATEX) -> Result<(u32, usize, SampleFormat)> {
        if ptr.is_null() {
            return Err(anyhow!("WASAPI GetMixFormat returned null"));
        }
        // SAFETY: `ptr` is a valid `WAVEFORMATEX` allocated by `GetMixFormat`.
        let wf = unsafe { *ptr };
        let rate = wf.nSamplesPerSec;
        let channels = usize::from(wf.nChannels);
        let bits = wf.wBitsPerSample;
        let tag = wf.wFormatTag;

        let format = if tag == WAVE_FORMAT_IEEE_FLOAT as u16 {
            SampleFormat::Float32
        } else if tag == WAVE_FORMAT_PCM {
            match bits {
                16 => SampleFormat::Int16,
                24 => SampleFormat::Int24,
                32 => SampleFormat::Int32,
                _ => return Err(anyhow!("unsupported WASAPI PCM bit depth: {bits}")),
            }
        } else if tag == WAVE_FORMAT_EXTENSIBLE as u16 {
            // SAFETY: `wFormatTag == WAVE_FORMAT_EXTENSIBLE` guarantees a
            // `WAVEFORMATEXTENSIBLE` layout with `cbSize >= 22`.
            let ext = unsafe { *ptr.cast::<WAVEFORMATEXTENSIBLE>() };
            let sub = ext.SubFormat;
            if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT {
                SampleFormat::Float32
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM {
                match bits {
                    16 => SampleFormat::Int16,
                    24 => SampleFormat::Int24,
                    32 => SampleFormat::Int32,
                    _ => {
                        return Err(anyhow!(
                            "unsupported WASAPI extensible PCM bit depth: {bits}"
                        ));
                    }
                }
            } else {
                return Err(anyhow!("unsupported WASAPI extensible subformat: {sub:?}"));
            }
        } else {
            return Err(anyhow!("unsupported WASAPI format tag: {tag:#x}"));
        };

        Ok((rate, channels, format))
    }

    pub fn capture_loop(
        device_id: Option<&str>,
        tx: &mpsc::Sender<Result<Bytes, String>>,
        stop: &AtomicBool,
    ) -> Result<()> {
        // SAFETY: Initialize COM for this dedicated capture thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        hr.ok().context("CoInitializeEx for audio capture")?;
        let _com = ComGuard;

        loop {
            if stop.load(Ordering::Relaxed) || tx.is_closed() {
                return Ok(());
            }
            match run_device(device_id, tx, stop) {
                Ok(()) => return Ok(()),
                Err(e) if is_device_invalidated(&e) && device_id.is_none() => {
                    tracing::info!("default Windows audio device changed; reopening loopback");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn is_device_invalidated(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause
                .downcast_ref::<windows::core::Error>()
                .is_some_and(|we| we.code() == AUDCLNT_E_DEVICE_INVALIDATED)
        })
    }

    fn run_device(
        device_id: Option<&str>,
        tx: &mpsc::Sender<Result<Bytes, String>>,
        stop: &AtomicBool,
    ) -> Result<()> {
        // SAFETY: COM is initialized on this thread.
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .context("create MMDeviceEnumerator")?;

        let device = if let Some(id) = device_id {
            let wide: Vec<u16> = id.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is NUL-terminated and outlives the `GetDevice` call.
            let dev = unsafe { enumerator.GetDevice(PCWSTR::from_raw(wide.as_ptr())) };
            dev.with_context(|| format!("open Windows audio output device {id}"))?
        } else {
            // SAFETY: Standard WASAPI call for the default render endpoint.
            unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
                .context("open default Windows audio output device")?
        };

        // SAFETY: Activates `IAudioClient` on the default render endpoint.
        let client: IAudioClient =
            unsafe { device.Activate(CLSCTX_ALL, None) }.context("activate IAudioClient")?;

        // SAFETY: Allocates mix format via COM task allocator; freed by guard.
        let mix_ptr = unsafe { client.GetMixFormat() }.context("GetMixFormat")?;
        let _mix_guard = MixFormatGuard(mix_ptr);
        let (in_rate, channels, format) = parse_mix_format(mix_ptr)?;
        let frame_bytes = channels * format.bytes_per_sample();

        tracing::info!(
            in_rate,
            channels,
            ?format,
            "starting WASAPI loopback audio (listen-only, speakers unmuted)"
        );

        // SAFETY: `mix_ptr` is the device's own mix format; shared loopback
        // never alters local volume or mutes speakers.
        unsafe {
            client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK,
                BUFFER_DURATION_100NS,
                0,
                mix_ptr,
                None,
            )
        }
        .context("IAudioClient::Initialize (WASAPI loopback)")?;

        // SAFETY: Client is initialized.
        let capture: IAudioCaptureClient =
            unsafe { client.GetService() }.context("GetService(IAudioCaptureClient)")?;

        // SAFETY: Starts loopback capture without touching endpoint mute state.
        unsafe { client.Start() }.context("IAudioClient::Start")?;

        let mut resampler = PcmResampler::new(in_rate, channels, format);
        let mut pcm_buf = Vec::with_capacity(8192);
        let silence_10ms = Bytes::from(vec![0u8; SILENCE_CHUNK_BYTES]);
        let mut last_sent = Instant::now();

        let result: Result<()> = loop {
            if stop.load(Ordering::Relaxed) || tx.is_closed() {
                break Ok(());
            }

            // SAFETY: Valid active capture client.
            let next_frames = match unsafe { capture.GetNextPacketSize() } {
                Ok(n) => n,
                Err(e) => break Err(e.into()),
            };

            if next_frames == 0 {
                // WASAPI loopback pauses packet delivery when no app is
                // playing audio. Emit paced 10 ms silence packets so the
                // remote `pw-play` buffer stays filled and click-free.
                if last_sent.elapsed() >= Duration::from_millis(10) {
                    if tx.blocking_send(Ok(silence_10ms.clone())).is_err() {
                        break Ok(());
                    }
                    last_sent = Instant::now();
                } else {
                    std::thread::sleep(Duration::from_millis(4));
                }
                continue;
            }

            let mut data_ptr = std::ptr::null_mut();
            let mut frames = 0u32;
            let mut flags = 0u32;
            // SAFETY: Pointers are valid stack locals; buffer released below.
            let got =
                unsafe { capture.GetBuffer(&mut data_ptr, &mut frames, &mut flags, None, None) };
            if let Err(e) = got {
                break Err(e.into());
            }

            pcm_buf.clear();
            let silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32) != 0 || data_ptr.is_null();
            if silent {
                let n_bytes = resampler.silence_bytes_for(frames);
                pcm_buf.resize(n_bytes, 0);
            } else {
                let n_bytes = (frames as usize).saturating_mul(frame_bytes);
                // SAFETY: WASAPI guarantees `frames * frame_bytes` readable
                // bytes until `ReleaseBuffer`.
                let slice = unsafe { std::slice::from_raw_parts(data_ptr, n_bytes) };
                resampler.process(slice, &mut pcm_buf);
            }

            // SAFETY: Releases the exact frame count returned by `GetBuffer`.
            if let Err(e) = unsafe { capture.ReleaseBuffer(frames) } {
                break Err(e.into());
            }

            if !pcm_buf.is_empty() {
                let chunk = Bytes::copy_from_slice(&pcm_buf);
                if tx.blocking_send(Ok(chunk)).is_err() {
                    break Ok(());
                }
                last_sent = Instant::now();
            }
        };

        // SAFETY: Always stop capture cleanly on exit.
        let _ = unsafe { client.Stop() };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_48k_float32_stereo_without_resampling() {
        let mut r = PcmResampler::new(48_000, 2, SampleFormat::Float32);
        let mut input = Vec::new();
        for s in [0.5f32, -0.5, 1.5, -2.0] {
            input.extend_from_slice(&s.to_le_bytes());
        }
        let mut out = Vec::new();
        r.process(&input, &mut out);
        assert_eq!(out.len(), 8);
        let samples: Vec<i16> = out
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect();
        assert_eq!(samples, [16384, -16384, 32767, -32767]);
    }

    #[test]
    fn upmixes_mono_int16_to_stereo() {
        let mut r = PcmResampler::new(48_000, 1, SampleFormat::Int16);
        let input = 16384i16.to_le_bytes();
        let mut out = Vec::new();
        r.process(&input, &mut out);
        let samples: Vec<i16> = out
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect();
        assert_eq!(samples[0], samples[1]);
        assert!((samples[0] - 16384).abs() <= 1);
    }

    #[test]
    fn resamples_44100_to_48000_accurately() {
        let mut r = PcmResampler::new(44_100, 2, SampleFormat::Float32);
        // 100 ms at 44.1 kHz = 4410 frames -> ~4800 frames at 48 kHz.
        let mut input = Vec::with_capacity(4410 * 8);
        for _ in 0..4410 {
            input.extend_from_slice(&0.25f32.to_le_bytes());
            input.extend_from_slice(&(-0.25f32).to_le_bytes());
        }
        let mut out = Vec::new();
        r.process(&input, &mut out);
        let out_frames = out.len() / 4;
        assert!((4798..=4802).contains(&out_frames), "got {out_frames}");
        let first_l = i16::from_le_bytes([out[0], out[1]]);
        let first_r = i16::from_le_bytes([out[2], out[3]]);
        assert!((first_l - 8192).abs() <= 2);
        assert!((first_r + 8192).abs() <= 2);
    }

    #[test]
    fn decodes_int24_and_int32_samples() {
        let mut r24 = PcmResampler::new(48_000, 2, SampleFormat::Int24);
        // +0x400000 (half-scale positive) and -0x400000 (half-scale negative)
        let input24 = [0x00, 0x00, 0x40, 0x00, 0x00, 0xC0];
        let mut out24 = Vec::new();
        r24.process(&input24, &mut out24);
        let s24: Vec<i16> = out24
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect();
        assert!((s24[0] - 16384).abs() <= 1);
        assert!((s24[1] + 16384).abs() <= 1);

        let mut r32 = PcmResampler::new(48_000, 2, SampleFormat::Int32);
        let mut input32 = Vec::new();
        input32.extend_from_slice(&(i32::MAX / 2).to_le_bytes());
        input32.extend_from_slice(&(i32::MIN / 2).to_le_bytes());
        let mut out32 = Vec::new();
        r32.process(&input32, &mut out32);
        let s32: Vec<i16> = out32
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect();
        assert!((s32[0] - 16384).abs() <= 1);
        assert!((s32[1] + 16384).abs() <= 1);
    }
}
