//! D3D11 color conversion and Media Foundation hardware H.264 encoding.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Maximum simultaneous hardware H.264 MFT sessions gliff-win will open
/// process-wide. Consumer GPUs cap concurrent hardware encode sessions (e.g.
/// NVIDIA GeForce caps NVENC sessions and shares one NVENC engine with OBS),
/// so keeping gliff-win within 4 sessions (up to 2 monitors in 4:4:4 or 4 in
/// 4:2:0) guarantees local apps like OBS always keep free hardware encoder
/// capacity.
pub const MAX_HW_ENCODERS: usize = 4;

static ACTIVE_HW_ENCODERS: AtomicUsize = AtomicUsize::new(0);

/// Return `(active, max)` hardware encoder MFT sessions currently reserved.
pub fn hw_encoder_usage() -> (usize, usize) {
    (ACTIVE_HW_ENCODERS.load(Ordering::Acquire), MAX_HW_ENCODERS)
}

/// How many hardware encoder MFT slots are currently available under the cap.
pub fn available_hw_encoders() -> usize {
    MAX_HW_ENCODERS.saturating_sub(ACTIVE_HW_ENCODERS.load(Ordering::Acquire))
}

/// RAII reservation of one hardware encoder MFT session against
/// [`MAX_HW_ENCODERS`].
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct HwEncoderSlot;

impl HwEncoderSlot {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn try_acquire() -> Option<Self> {
        let mut cur = ACTIVE_HW_ENCODERS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_HW_ENCODERS {
                return None;
            }
            match ACTIVE_HW_ENCODERS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for HwEncoderSlot {
    fn drop(&mut self) {
        ACTIVE_HW_ENCODERS.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(not(windows))]
mod unsupported {
    use anyhow::{bail, Result};

    use crate::{
        capture::{CapturedFrame, SharedDevice},
        platform::{EncodedFrame, EncoderSettings},
    };

    pub struct GpuEncoder;

    impl GpuEncoder {
        pub const MAX_SIZE: (u32, u32) = (4096, 4096);

        pub fn probe(_device: &SharedDevice) -> Result<String> {
            bail!("hardware H.264 encoding requires Windows")
        }

        pub fn new(_device: SharedDevice, _settings: EncoderSettings, _dual: bool) -> Result<Self> {
            bail!("hardware H.264 encoding requires Windows")
        }

        pub fn encode(
            &mut self,
            _frame: &CapturedFrame,
            _force_keyframe: bool,
        ) -> Result<EncodedFrame> {
            bail!("hardware H.264 encoding requires Windows")
        }

        pub fn set_rate(&mut self, _bitrate: u32, _framerate: u32, _vbv_ms: u32) {}
    }
}

#[cfg(not(windows))]
pub use unsupported::GpuEncoder;
#[cfg(windows)]
pub use windows_gpu::GpuEncoder;

#[cfg(any(windows, test))]
mod h264 {
    const START_CODE: [u8; 4] = [0, 0, 0, 1];

    fn find_start_code(bytes: &[u8]) -> Option<(usize, usize)> {
        let offset = bytes.windows(3).position(|bytes| bytes == [0, 0, 1])?;
        if offset > 0 && bytes[offset - 1] == 0 {
            Some((offset - 1, 4))
        } else {
            Some((offset, 3))
        }
    }

    fn annexb_nals(mut bytes: &[u8]) -> impl Iterator<Item = (&[u8], usize)> {
        let length = bytes.len();
        std::iter::from_fn(move || loop {
            let (start, prefix_len) = find_start_code(bytes)?;
            let rest = &bytes[start + prefix_len..];
            let end = find_start_code(rest).map_or(rest.len(), |(start, _)| start);
            let mut nal = &rest[..end];
            bytes = &rest[end..];
            while let Some(without_zero) = nal.strip_suffix(&[0]) {
                nal = without_zero;
            }
            if !nal.is_empty() {
                return Some((nal, length - bytes.len()));
            }
        })
    }

    fn append_nal(bytes: &mut Vec<u8>, nal: &[u8]) {
        bytes.extend_from_slice(&START_CODE);
        bytes.extend_from_slice(nal);
    }

    /// The caches hold NAL payloads, including the NAL header byte.
    pub(super) fn ensure_annexb_sps_pps(
        au: Vec<u8>,
        cached_sps: &mut Vec<u8>,
        cached_pps: &mut Vec<u8>,
    ) -> (Vec<u8>, bool) {
        let (mut sps_end, mut has_pps, mut is_idr) = (None, false, false);
        for (nal, end) in annexb_nals(&au) {
            match nal[0] & 0x1f {
                7 => {
                    sps_end = Some(end);
                    *cached_sps = nal.to_vec();
                }
                8 => {
                    has_pps = true;
                    *cached_pps = nal.to_vec();
                }
                5 => is_idr = true,
                _ => {}
            }
        }

        let add_sps = is_idr && sps_end.is_none() && !cached_sps.is_empty();
        let add_pps = is_idr && !has_pps && !cached_pps.is_empty();
        if !add_sps && !add_pps {
            return (au, is_idr);
        }

        let mut prefixed = Vec::with_capacity(au.len() + cached_sps.len() + cached_pps.len() + 8);
        // A PPS references an SPS. Keep any in-band SPS before the injected PPS.
        let (before, after) = au.split_at(sps_end.unwrap_or(0));
        prefixed.extend_from_slice(before);
        if add_sps {
            append_nal(&mut prefixed, cached_sps);
        }
        if add_pps {
            append_nal(&mut prefixed, cached_pps);
        }
        prefixed.extend_from_slice(after);
        (prefixed, is_idr)
    }

    #[derive(Default)]
    pub(super) struct SequenceHeader {
        pub(super) sps: Vec<u8>,
        pub(super) pps: Vec<u8>,
        pub(super) nal_length_size: Option<usize>,
    }

    pub(super) fn parse_sequence_header(bytes: &[u8]) -> Option<SequenceHeader> {
        if starts_with_annexb(bytes) {
            let mut header = SequenceHeader::default();
            for (nal, _) in annexb_nals(bytes) {
                match nal[0] & 0x1f {
                    7 => header.sps = nal.to_vec(),
                    8 => header.pps = nal.to_vec(),
                    _ => {}
                }
            }
            return (!header.sps.is_empty() || !header.pps.is_empty()).then_some(header);
        }

        // AVCDecoderConfigurationRecord: read the NAL length size, then the
        // length-prefixed SPS and PPS arrays. Extensions may follow the PPS.
        if bytes.len() < 6 || bytes[0] != 1 || bytes[4] & 0xfc != 0xfc || bytes[5] & 0xe0 != 0xe0 {
            return None;
        }
        let mut header = SequenceHeader {
            nal_length_size: Some(usize::from(bytes[4] & 3) + 1),
            ..SequenceHeader::default()
        };
        let (sps_count, mut rest) = (bytes[5] & 31, &bytes[6..]);
        for _ in 0..sps_count {
            let nal = take_length_prefixed_nal(&mut rest, 2)?;
            if nal[0] & 0x1f != 7 {
                return None;
            }
            header.sps = nal.to_vec();
        }
        let (&pps_count, mut rest) = rest.split_first()?;
        for _ in 0..pps_count {
            let nal = take_length_prefixed_nal(&mut rest, 2)?;
            if nal[0] & 0x1f != 8 {
                return None;
            }
            header.pps = nal.to_vec();
        }
        Some(header)
    }

    fn starts_with_annexb(bytes: &[u8]) -> bool {
        find_start_code(bytes).is_some_and(|(start, _)| bytes[..start].iter().all(|&b| b == 0))
    }

    fn take_length_prefixed_nal<'a>(bytes: &mut &'a [u8], length_size: usize) -> Option<&'a [u8]> {
        let (length, rest) = bytes.split_at_checked(length_size)?;
        let length = length
            .iter()
            .fold(0usize, |n, &byte| (n << 8) | usize::from(byte));
        if length == 0 {
            return None;
        }
        let (nal, rest) = rest.split_at_checked(length)?;
        *bytes = rest;
        Some(nal)
    }

    pub(super) fn into_annexb(au: Vec<u8>, nal_length_size: Option<usize>) -> Option<Vec<u8>> {
        if let Some(length_size) = nal_length_size {
            if let Some(annexb) = convert_length_prefixed(&au, length_size) {
                return Some(annexb);
            }
        }
        if starts_with_annexb(&au) && annexb_nals(&au).next().is_some() {
            return Some(au);
        }
        nal_length_size
            .is_none()
            .then(|| convert_length_prefixed(&au, 4))
            .flatten()
    }

    fn convert_length_prefixed(mut bytes: &[u8], length_size: usize) -> Option<Vec<u8>> {
        let mut annexb = Vec::new();
        while !bytes.is_empty() {
            let nal = take_length_prefixed_nal(&mut bytes, length_size)?;
            if !(1..=23).contains(&(nal[0] & 0x1f)) || nal[0] & 0x80 != 0 {
                return None;
            }
            append_nal(&mut annexb, nal);
        }
        (!annexb.is_empty()).then_some(annexb)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const SPS: &[u8] = &[0x67, 0x4d, 0x00, 0x20];
        const PPS: &[u8] = &[0x68, 0xee, 0x3c];
        const IDR: &[u8] = &[0x65, 0x88, 0x80];
        const P: &[u8] = &[0x41, 0x9a, 0x20];

        fn au(nals: &[&[u8]]) -> Vec<u8> {
            let mut bytes = Vec::new();
            for nal in nals {
                append_nal(&mut bytes, nal);
            }
            bytes
        }

        #[test]
        fn caches_parameter_sets_and_injects_them_only_for_idr() {
            let (mut sps, mut pps) = (Vec::new(), Vec::new());
            let mixed_prefixes = [&[0, 0, 1][..], SPS, &START_CODE, PPS, &[0, 0, 1], P].concat();
            assert_eq!(
                ensure_annexb_sps_pps(mixed_prefixes.clone(), &mut sps, &mut pps),
                (mixed_prefixes, false)
            );
            assert_eq!((sps.as_slice(), pps.as_slice()), (SPS, PPS));
            assert_eq!(
                ensure_annexb_sps_pps(au(&[P]), &mut sps, &mut pps),
                (au(&[P]), false)
            );
            assert_eq!(
                ensure_annexb_sps_pps(au(&[IDR, IDR]), &mut sps, &mut pps),
                (au(&[SPS, PPS, IDR, IDR]), true)
            );
        }

        #[test]
        fn adds_only_the_missing_set_and_refreshes_the_cache() {
            let (mut sps, mut pps) = (vec![0x67, 0xaa], PPS.to_vec());
            let updated_pps = [0x68, 0xbb];
            assert_eq!(
                ensure_annexb_sps_pps(au(&[SPS, IDR]), &mut sps, &mut pps),
                (au(&[SPS, PPS, IDR]), true)
            );
            assert_eq!(
                ensure_annexb_sps_pps(au(&[&updated_pps, IDR]), &mut sps, &mut pps),
                (au(&[SPS, &updated_pps, IDR]), true)
            );
            assert_eq!(
                ensure_annexb_sps_pps(au(&[SPS, &updated_pps, IDR]), &mut sps, &mut pps),
                (au(&[SPS, &updated_pps, IDR]), true)
            );
            assert_eq!((sps.as_slice(), pps.as_slice()), (SPS, &updated_pps[..]));
        }

        #[test]
        fn handles_empty_nals_padding_and_missing_cache() {
            let (mut sps, mut pps) = (Vec::new(), Vec::new());
            assert_eq!(
                ensure_annexb_sps_pps(Vec::new(), &mut sps, &mut pps),
                (Vec::new(), false)
            );
            let padded = [
                &[0, 0, 0][..],
                au(&[&[], SPS, &[], IDR]).as_slice(),
                &[0, 0, 0],
            ]
            .concat();
            assert_eq!(
                ensure_annexb_sps_pps(padded.clone(), &mut sps, &mut pps),
                (padded, true)
            );
            assert_eq!(sps, SPS);
            assert!(pps.is_empty());
        }

        #[test]
        fn reads_annexb_and_avcc_sequence_headers() {
            let annexb = [&[0, 0, 1][..], SPS, &START_CODE, PPS].concat();
            let parsed = parse_sequence_header(&annexb).unwrap();
            assert_eq!((parsed.sps.as_slice(), parsed.pps.as_slice()), (SPS, PPS));
            assert_eq!(parsed.nal_length_size, None);

            let avcc = [
                &[1, 0x4d, 0, 0x20, 0xff, 0xe1, 0, 4][..],
                SPS,
                &[1, 0, 3],
                PPS,
            ]
            .concat();
            let parsed = parse_sequence_header(&avcc).unwrap();
            assert_eq!((parsed.sps.as_slice(), parsed.pps.as_slice()), (SPS, PPS));
            assert_eq!(parsed.nal_length_size, Some(4));
            for end in 0..avcc.len() {
                assert!(parse_sequence_header(&avcc[..end]).is_none());
            }
            assert!(parse_sequence_header(&au(&[IDR])).is_none());
        }

        #[test]
        fn converts_length_prefixed_samples_and_rejects_invalid_ones() {
            let avcc = [&[0, 4][..], SPS, &[0, 3], IDR].concat();
            assert_eq!(into_annexb(avcc, Some(2)), Some(au(&[SPS, IDR])));
            assert_eq!(into_annexb(au(&[SPS, IDR]), Some(4)), Some(au(&[SPS, IDR])));
            assert_eq!(
                into_annexb([&[0, 0, 0, 3][..], IDR].concat(), None),
                Some(au(&[IDR]))
            );
            assert_eq!(into_annexb(vec![0, 0, 0, 2, 0x65], None), None);
            assert_eq!(into_annexb(vec![0, 0], Some(2)), None);
        }
    }
}

#[cfg(windows)]
mod windows_gpu {
    use std::{
        cell::Cell,
        collections::VecDeque,
        mem::{size_of, ManuallyDrop},
        ptr, slice,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    use anyhow::{anyhow, bail, ensure, Context, Result};
    use windows::{
        core::{implement, s, IUnknown, Interface, Ref, GUID, PCSTR},
        Win32::{
            Foundation::{E_NOTIMPL, E_UNEXPECTED, RPC_E_CHANGED_MODE, VARIANT_TRUE},
            Graphics::{
                Direct3D::{Fxc::D3DCompile, ID3DInclude},
                Direct3D11::*,
                Dxgi::Common::{
                    DXGI_FORMAT, DXGI_FORMAT_NV12, DXGI_FORMAT_R8G8_UNORM, DXGI_FORMAT_R8_UNORM,
                    DXGI_SAMPLE_DESC,
                },
            },
            Media::MediaFoundation::*,
            System::{
                Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_MULTITHREADED},
                Variant::{
                    VARENUM, VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL, VT_UI4,
                },
            },
        },
    };

    use super::h264::{ensure_annexb_sps_pps, into_annexb, parse_sequence_header, SequenceHeader};
    use crate::{
        capture::{CapturedFrame, SharedDevice},
        platform::{EncodedFrame, EncoderSettings},
    };

    /// Number of NV12 surface pairs kept in the ring when the MFT retains
    /// input samples across frames (e.g. NVIDIA `nvEncMFT`). Because we run in
    /// zero-B-frame low-latency mode and await each frame's encoded bitstream
    /// synchronously before returning, a 3-slot ring guarantees a recycled
    /// surface is 3 completed frames old while eliminating per-frame GPU
    /// texture & UAV allocations.
    const NV12_RING_DEPTH: usize = 3;

    pub struct GpuEncoder {
        commands: mpsc::Sender<Command>,
        worker: Option<thread::JoinHandle<()>>,
    }

    enum Command {
        Encode {
            srv: ID3D11ShaderResourceView,
            force_keyframe: bool,
            reply: mpsc::SyncSender<Result<EncodedFrame>>,
        },
        SetRate {
            bitrate: u32,
            framerate: u32,
            vbv_ms: u32,
        },
        Stop,
    }

    impl GpuEncoder {
        pub const MAX_SIZE: (u32, u32) = (4096, 4096);

        pub fn probe(device: &SharedDevice) -> Result<String> {
            let _apartment = ComApartment::enter()?;
            let _mf = MediaFoundation::start()?;
            let encoders = hardware_encoders()?;
            let encoder = encoders.first().with_context(|| {
                format!(
                    "no hardware H.264 Media Foundation encoder for {}",
                    device.adapter_name()
                )
            })?;

            // SAFETY: The activation object is live and both calls keep the string in
            // a caller-owned buffer sized for the returned UTF-16 text and terminator.
            let name = unsafe {
                let key = &MFT_FRIENDLY_NAME_Attribute;
                let length = encoder.GetStringLength(key)? as usize;
                let mut name = vec![0u16; length + 1];
                encoder.GetString(key, &mut name, None)?;
                name.truncate(length);
                name
            };
            Ok(String::from_utf16_lossy(&name))
        }

        pub fn new(device: SharedDevice, settings: EncoderSettings, dual: bool) -> Result<Self> {
            ensure!(
                (2..=Self::MAX_SIZE.0).contains(&settings.width)
                    && (2..=Self::MAX_SIZE.1).contains(&settings.height)
                    && settings.width.is_multiple_of(2)
                    && settings.height.is_multiple_of(2),
                "invalid NV12 encode extent {}x{}",
                settings.width,
                settings.height
            );
            let d3d_device = device.device().clone();
            let context = device.context().clone();
            let (commands, receiver) = mpsc::channel();
            let (ready, initialized) = mpsc::sync_channel(1);

            // Keep all apartment-bound Media Foundation interfaces on one MTA thread.
            let worker = thread::Builder::new()
                .name("gliff-h264-mft".into())
                .spawn(move || {
                    let mut pipeline =
                        match EncoderPipeline::new(d3d_device, context, settings, dual) {
                            Ok(pipeline) => pipeline,
                            Err(error) => {
                                let _ = ready.send(Err(error));
                                return;
                            }
                        };
                    if ready.send(Ok(())).is_err() {
                        return;
                    }
                    while let Ok(command) = receiver.recv() {
                        match command {
                            Command::Encode {
                                srv,
                                force_keyframe,
                                reply,
                            } => {
                                let _ = reply.send(pipeline.encode(&srv, force_keyframe));
                            }
                            Command::SetRate {
                                bitrate,
                                framerate,
                                vbv_ms,
                            } => {
                                pipeline.set_rate(bitrate, framerate, vbv_ms);
                            }
                            Command::Stop => break,
                        }
                    }
                })
                .context("starting the hardware H.264 encoder thread")?;
            initialized
                .recv()
                .context("hardware H.264 encoder thread exited during setup")??;
            Ok(Self {
                commands,
                worker: Some(worker),
            })
        }

        pub fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_keyframe: bool,
        ) -> Result<EncodedFrame> {
            let (width, height) = frame.extent();
            ensure!(
                width >= 2 && height >= 2,
                "invalid capture extent {width}x{height}"
            );
            let (reply, result) = mpsc::sync_channel(1);
            self.commands
                .send(Command::Encode {
                    srv: frame.srv().clone(),
                    force_keyframe,
                    reply,
                })
                .map_err(|_| anyhow!("hardware H.264 encoder thread exited"))?;
            result
                .recv()
                .context("hardware H.264 encoder thread exited during encoding")?
        }

        pub fn set_rate(&mut self, bitrate: u32, framerate: u32, vbv_ms: u32) {
            let _ = self.commands.send(Command::SetRate {
                bitrate,
                framerate,
                vbv_ms,
            });
        }
    }

    impl Drop for GpuEncoder {
        fn drop(&mut self) {
            let _ = self.commands.send(Command::Stop);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    struct ComApartment(bool);

    impl ComApartment {
        fn enter() -> Result<Self> {
            // SAFETY: COM initialization applies to the calling thread, with no reserved data.
            let status = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if status == RPC_E_CHANGED_MODE {
                // Probe can also enumerate from a caller's existing COM apartment.
                return Ok(Self(false));
            }
            status
                .ok()
                .context("initializing COM for Media Foundation")?;
            Ok(Self(true))
        }
    }

    impl Drop for ComApartment {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: This guard remains on the thread that successfully initialized COM.
                unsafe { CoUninitialize() };
            }
        }
    }

    struct MediaFoundation;

    impl MediaFoundation {
        fn start() -> Result<Self> {
            // SAFETY: The caller initialized COM and this is an application-owned thread.
            unsafe { MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) }
                .context("starting Media Foundation")?;
            Ok(Self)
        }
    }

    impl Drop for MediaFoundation {
        fn drop(&mut self) {
            // SAFETY: This guard owns a successful MFStartup and outlives its MF objects.
            let _ = unsafe { MFShutdown() };
        }
    }

    fn hardware_encoders() -> Result<Vec<IMFActivate>> {
        let output = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_H264,
        };
        let mut activations = ptr::null_mut();
        let mut count = 0;
        // SAFETY: The type descriptor and both output pointers are valid for the call.
        unsafe {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                None,
                Some(&output),
                &mut activations,
                &mut count,
            )
        }
        .context("enumerating hardware H.264 Media Foundation encoders")?;

        let mut encoders = Vec::new();
        if !activations.is_null() {
            // SAFETY: MFTEnumEx returned count initialized entries. Taking each entry
            // transfers its COM reference out before freeing the COM-allocated array.
            unsafe {
                for activation in slice::from_raw_parts_mut(activations, count as usize) {
                    encoders.extend(activation.take());
                }
                CoTaskMemFree(Some(activations.cast()));
            }
        }
        Ok(encoders)
    }

    #[repr(C)]
    struct SplitParams {
        width: i32,
        height: i32,
        has_aux: i32,
        _pad: i32,
    }

    struct Split {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        multithread: ID3D11Multithread,
        shader: ID3D11ComputeShader,
        sampler: ID3D11SamplerState,
        constants: ID3D11Buffer,
        verified_uav_bind: Cell<bool>,
        width: u32,
        height: u32,
    }

    struct SplitSurfaces {
        main_nv12: Nv12Surface,
        aux_nv12: Option<Nv12Surface>,
    }

    struct Nv12Surface {
        texture: ID3D11Texture2D,
        y: ID3D11UnorderedAccessView,
        uv: ID3D11UnorderedAccessView,
    }

    impl Split {
        fn new(
            device: ID3D11Device,
            context: ID3D11DeviceContext,
            settings: &EncoderSettings,
            dual: bool,
        ) -> Result<Self> {
            let multithread = context
                .cast::<ID3D11Multithread>()
                .context("D3D11 immediate context does not support multithread protection")?;
            let shader = compile_split_shader(&device)?;
            let params = SplitParams {
                width: settings.width as i32,
                height: settings.height as i32,
                has_aux: i32::from(dual),
                _pad: 0,
            };
            let sampler_desc = D3D11_SAMPLER_DESC {
                Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
                AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
                AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
                AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
                MaxAnisotropy: 1,
                ComparisonFunc: D3D11_COMPARISON_NEVER,
                MaxLOD: f32::MAX,
                ..Default::default()
            };
            let buffer_desc = D3D11_BUFFER_DESC {
                ByteWidth: size_of::<SplitParams>() as u32,
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                ..Default::default()
            };
            let data = D3D11_SUBRESOURCE_DATA {
                pSysMem: ptr::from_ref(&params).cast(),
                ..Default::default()
            };
            let (mut sampler, mut constants) = (None, None);
            // SAFETY: The context and device are live. Both descriptors are initialized
            // and params is a 16-byte C-layout value that lives through CreateBuffer.
            unsafe {
                let _ = multithread.SetMultithreadProtected(true);
                device
                    .CreateSamplerState(&sampler_desc, Some(&mut sampler))
                    .context("creating the AVC444 linear sampler")?;
                device
                    .CreateBuffer(&buffer_desc, Some(&data), Some(&mut constants))
                    .context("creating the AVC444 split constant buffer")?;
            }
            Ok(Self {
                device,
                context,
                multithread,
                shader,
                sampler: sampler.context("D3D11 returned no sampler")?,
                constants: constants.context("D3D11 returned no constant buffer")?,
                verified_uav_bind: Cell::new(false),
                width: settings.width,
                height: settings.height,
            })
        }

        fn allocate(&self, dual: bool) -> Result<SplitSurfaces> {
            Ok(SplitSurfaces {
                main_nv12: Nv12Surface::new(&self.device, self.width, self.height)?,
                aux_nv12: dual
                    .then(|| Nv12Surface::new(&self.device, self.width, self.height))
                    .transpose()?,
            })
        }

        fn dispatch(
            &self,
            capture_srv: &ID3D11ShaderResourceView,
            targets: &SplitSurfaces,
        ) -> Result<()> {
            let srv = [Some(capture_srv.clone())];
            let uavs = [
                Some(targets.main_nv12.y.clone()),
                Some(targets.main_nv12.uv.clone()),
                targets.aux_nv12.as_ref().map(|surface| surface.y.clone()),
                targets.aux_nv12.as_ref().map(|surface| surface.uv.clone()),
            ];
            let check_bind = !self.verified_uav_bind.get();
            let mut bound_ok = true;

            // SAFETY: All resource views belong to the context's device and remain
            // valid until unbound. Enter/Leave serialize the full dispatch against
            // capture and Media Foundation work on the shared immediate context.
            unsafe {
                self.multithread.Enter();
                self.context.CSSetShader(&self.shader, None);
                self.context.CSSetShaderResources(0, Some(&srv));
                self.context
                    .CSSetSamplers(0, Some(&[Some(self.sampler.clone())]));
                self.context
                    .CSSetConstantBuffers(0, Some(&[Some(self.constants.clone())]));
                self.context
                    .CSSetUnorderedAccessViews(0, 4, Some(uavs.as_ptr()), None);
                if check_bind {
                    let mut bound: [Option<ID3D11UnorderedAccessView>; 4] = Default::default();
                    self.context.CSGetUnorderedAccessViews(0, Some(&mut bound));
                    bound_ok = bound == uavs;
                }
                if bound_ok {
                    self.context.Dispatch(
                        (self.width / 2).div_ceil(16),
                        (self.height / 2).div_ceil(16),
                        1,
                    );
                }
                self.context.CSSetShaderResources(0, Some(&[None]));
                self.context.CSSetUnorderedAccessViews(
                    0,
                    4,
                    Some([None, None, None, None].as_ptr()),
                    None,
                );
                self.context.Flush();
                self.multithread.Leave();
            }

            ensure!(bound_ok, "D3D11 driver could not bind both NV12 plane UAVs");
            if check_bind {
                self.verified_uav_bind.set(true);
            }
            Ok(())
        }
    }

    fn compile_split_shader(device: &ID3D11Device) -> Result<ID3D11ComputeShader> {
        let source = include_str!("../shaders/split.hlsl");
        let (mut code, mut messages) = (None, None);
        // SAFETY: Source is passed with its exact length, the strings are NUL-terminated
        // and both blob output slots live through the call.
        let result = unsafe {
            D3DCompile(
                source.as_ptr().cast(),
                source.len(),
                PCSTR::null(),
                None,
                None::<&ID3DInclude>,
                s!("main"),
                s!("cs_5_0"),
                0,
                0,
                &mut code,
                Some(&mut messages),
            )
        };
        if let Err(error) = result {
            let detail = messages
                .map(|blob| {
                    // SAFETY: The compiler-owned message data is valid while the blob is live.
                    let bytes = unsafe {
                        slice::from_raw_parts(
                            blob.GetBufferPointer().cast::<u8>(),
                            blob.GetBufferSize(),
                        )
                    };
                    String::from_utf8_lossy(bytes)
                        .trim_end_matches('\0')
                        .to_owned()
                })
                .unwrap_or_default();
            return Err(error)
                .with_context(|| format!("compiling the AVC444 split shader: {detail}"));
        }
        let code = code.context("D3DCompile returned no shader bytecode")?;
        let mut shader = None;
        // SAFETY: D3DCompile produced a live bytecode blob and the shader slot is writable.
        unsafe {
            let bytes =
                slice::from_raw_parts(code.GetBufferPointer().cast::<u8>(), code.GetBufferSize());
            device.CreateComputeShader(bytes, None::<&ID3D11ClassLinkage>, Some(&mut shader))
        }
        .context("creating the AVC444 split compute shader")?;
        shader.context("D3D11 returned no compute shader")
    }

    impl Nv12Surface {
        fn new(device: &ID3D11Device, width: u32, height: u32) -> Result<Self> {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: (D3D11_BIND_UNORDERED_ACCESS | D3D11_BIND_SHADER_RESOURCE).0 as u32,
                ..Default::default()
            };
            let mut texture = None;
            // SAFETY: desc describes one default-usage 2D texture with no initial data.
            unsafe { device.CreateTexture2D(&desc, None, Some(&mut texture)) }
                .context("creating a GPU NV12 texture with UAV and SRV bindings")?;
            let texture = texture.context("D3D11 returned no NV12 texture")?;
            let y = Self::plane(device, &texture, DXGI_FORMAT_R8_UNORM)
                .context("creating the NV12 Y-plane UAV (R8_UNORM)")?;
            let uv = Self::plane(device, &texture, DXGI_FORMAT_R8G8_UNORM)
                .context("creating the NV12 UV-plane UAV (R8G8_UNORM)")?;
            Ok(Self { texture, y, uv })
        }

        fn plane(
            device: &ID3D11Device,
            texture: &ID3D11Texture2D,
            format: DXGI_FORMAT,
        ) -> Result<ID3D11UnorderedAccessView> {
            let desc = D3D11_UNORDERED_ACCESS_VIEW_DESC {
                Format: format,
                ViewDimension: D3D11_UAV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_UNORDERED_ACCESS_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_UAV { MipSlice: 0 },
                },
            };
            let mut uav = None;
            // SAFETY: The union member matches ViewDimension and the texture is live.
            unsafe { device.CreateUnorderedAccessView(texture, Some(&desc), Some(&mut uav)) }
                .context("D3D11 driver rejected a direct NV12 plane UAV")?;
            uav.context("D3D11 returned no NV12 plane UAV")
        }
    }

    struct EncoderPipeline {
        streams: Option<Streams>,
        splitter: Split,
        surface_ring: VecDeque<SplitSurfaces>,
        manager: IMFDXGIDeviceManager,
        settings: EncoderSettings,
        dual: bool,
        next_timestamp: i64,
        _mf: MediaFoundation,
        _apartment: ComApartment,
    }

    struct Streams {
        main: MftEncoder,
        aux: Option<MftEncoder>,
    }

    impl Streams {
        fn new(
            manager: &IMFDXGIDeviceManager,
            settings: &EncoderSettings,
            dual: bool,
        ) -> Result<Self> {
            Ok(Self {
                main: MftEncoder::new(manager, settings, false)
                    .context("initializing the main H.264 stream")?,
                aux: dual
                    .then(|| {
                        MftEncoder::new(manager, settings, true)
                            .context("initializing the auxiliary H.264 stream")
                    })
                    .transpose()?,
            })
        }

        fn update_rate(&self, bitrate: u32, vbv_ms: u32) -> Result<()> {
            self.main.update_rate(bitrate, vbv_ms)?;
            if let Some(aux) = &self.aux {
                aux.update_rate(bitrate, vbv_ms)?;
            }
            Ok(())
        }

        fn can_reuse_input(&self) -> bool {
            self.main.can_reuse_input && self.aux.as_ref().is_none_or(|aux| aux.can_reuse_input)
        }
    }

    impl EncoderPipeline {
        fn new(
            device: ID3D11Device,
            context: ID3D11DeviceContext,
            mut settings: EncoderSettings,
            dual: bool,
        ) -> Result<Self> {
            settings.bitrate = settings.bitrate.max(1);
            // Fix nominal MFT framerate at 60 fps so level/rate-control headroom
            // covers the top ladder rung without ever rebuilding the MFT.
            let initial_fps = settings.framerate.max(1);
            settings.framerate = initial_fps.max(60);
            settings.bitrate = ((u64::from(settings.bitrate) * u64::from(settings.framerate))
                / u64::from(initial_fps))
            .clamp(1_000_000, u64::from(u32::MAX)) as u32;
            let apartment = ComApartment::enter()?;
            let mf = MediaFoundation::start()?;
            let splitter = Split::new(device, context, &settings, dual)?;
            let mut surface_ring = VecDeque::with_capacity(NV12_RING_DEPTH);
            surface_ring.push_back(splitter.allocate(dual)?);

            let (mut token, mut manager) = (0, None);
            // SAFETY: Media Foundation is initialized and both output slots are valid.
            unsafe { MFCreateDXGIDeviceManager(&mut token, &mut manager) }
                .context("creating the Media Foundation DXGI device manager")?;
            let manager = manager.context("Media Foundation returned no DXGI device manager")?;
            // SAFETY: The token came from this manager and the D3D11 device is live.
            unsafe { manager.ResetDevice(&splitter.device, token) }
                .context("binding the capture device to the DXGI manager")?;
            let streams = Some(Streams::new(&manager, &settings, dual)?);

            Ok(Self {
                streams,
                splitter,
                surface_ring,
                manager,
                settings,
                dual,
                next_timestamp: 0,
                _mf: mf,
                _apartment: apartment,
            })
        }

        fn set_rate(&mut self, bitrate: u32, framerate: u32, vbv_ms: u32) {
            let bitrate = bitrate.max(1);
            let framerate = framerate.max(1);
            // Never tear down and rebuild hardware MFTs on a cadence or bitrate
            // update: rebuilding stalls for tens of milliseconds and triggers a
            // feedback loop with sustainable-fps estimation. Scale the nominal
            // CBR bitrate to match the commanded cadence against the fixed
            // MFT nominal framerate so per-frame bit budgets stay accurate.
            let nominal_fps = self.settings.framerate.max(1);
            let scaled_bitrate = ((u64::from(bitrate) * u64::from(nominal_fps))
                / u64::from(framerate))
            .clamp(100_000, u64::from(u32::MAX)) as u32;
            let delta = (i64::from(scaled_bitrate) - i64::from(self.settings.bitrate)).abs();
            let significant = delta * 10 >= i64::from(self.settings.bitrate.max(1));
            if significant || vbv_ms != self.settings.vbv_ms {
                if let Some(streams) = &self.streams {
                    if let Err(error) = streams.update_rate(scaled_bitrate, vbv_ms) {
                        tracing::debug!(%error, scaled_bitrate, "hardware encoder ignored live rate update");
                    }
                }
                self.settings.bitrate = scaled_bitrate;
                self.settings.vbv_ms = vbv_ms;
            }
        }

        fn encode(
            &mut self,
            srv: &ID3D11ShaderResourceView,
            force_keyframe: bool,
        ) -> Result<EncodedFrame> {
            let t_start = Instant::now();
            let restarted = self.streams.is_none();
            if restarted {
                self.streams = Some(Streams::new(&self.manager, &self.settings, self.dual)?);
            }
            let streams = self.streams.as_mut().expect("streams are initialized");
            let ring_depth = if streams.can_reuse_input() {
                1
            } else {
                NV12_RING_DEPTH
            };
            let targets = if self.surface_ring.len() >= ring_depth {
                self.surface_ring
                    .pop_front()
                    .expect("surface ring non-empty")
            } else {
                self.splitter.allocate(self.dual)?
            };
            let t_alloc = Instant::now();
            self.splitter.dispatch(srv, &targets)?;
            let t_disp = Instant::now();

            let timestamp = self.next_timestamp;
            let duration = (10_000_000 / i64::from(self.settings.framerate)).max(1);
            self.next_timestamp += duration;

            let force_keyframe = force_keyframe || restarted;
            streams.main.submit(
                &targets.main_nv12.texture,
                timestamp,
                duration,
                force_keyframe,
            )?;
            if let (Some(aux), Some(surface)) = (&mut streams.aux, &targets.aux_nv12) {
                aux.submit(&surface.texture, timestamp, duration, force_keyframe)?;
            }
            let t_submit = Instant::now();

            let (main, main_idr) = streams
                .main
                .receive(timestamp)
                .context("reading the main H.264 stream")?;
            let t_rmain = Instant::now();
            let (aux, keyframe) = if let Some(aux) = &mut streams.aux {
                let (bytes, aux_idr) = aux
                    .receive(timestamp)
                    .context("reading the auxiliary H.264 stream")?;
                (Some(bytes), main_idr && aux_idr)
            } else {
                (None, main_idr)
            };
            let t_raux = Instant::now();
            tracing::debug!(
                alloc_us = t_alloc.duration_since(t_start).as_micros(),
                disp_us = t_disp.duration_since(t_alloc).as_micros(),
                sub_us = t_submit.duration_since(t_disp).as_micros(),
                rmain_us = t_rmain.duration_since(t_submit).as_micros(),
                raux_us = t_raux.duration_since(t_rmain).as_micros(),
                "gpu stage"
            );

            self.surface_ring.push_back(targets);
            Ok(EncodedFrame {
                main,
                aux,
                keyframe,
            })
        }
    }

    struct ActivatedTransform {
        transform: IMFTransform,
        activation: IMFActivate,
    }

    impl Drop for ActivatedTransform {
        fn drop(&mut self) {
            // SAFETY: This object owns the activation and is dropped on the MTA worker.
            let _ = unsafe { self.activation.ShutdownObject() };
        }
    }

    struct MftEncoder {
        codec: ICodecAPI,
        events: Option<AsyncEvents>,
        active: ActivatedTransform,
        input_id: u32,
        output_id: u32,
        input_credits: usize,
        can_reuse_input: bool,
        is_aux: bool,
        header: SequenceHeader,
        _slot: super::HwEncoderSlot,
    }

    impl MftEncoder {
        fn new(
            manager: &IMFDXGIDeviceManager,
            settings: &EncoderSettings,
            is_aux: bool,
        ) -> Result<Self> {
            let mut slot = Some(super::HwEncoderSlot::try_acquire().ok_or_else(|| {
                anyhow!(
                    "hardware H.264 encoder limit reached ({}/{} active; reserving GPU headroom for local apps)",
                    super::MAX_HW_ENCODERS,
                    super::MAX_HW_ENCODERS
                )
            })?);
            // Enumerate separately for each stream: IMFActivate can cache one object.
            let candidates = hardware_encoders()?;
            let mut failure = anyhow!("no hardware H.264 Media Foundation encoder was found");
            for candidate in candidates {
                // SAFETY: The activation object is live on the initialized MTA worker.
                let active =
                    unsafe { candidate.ActivateObject::<IMFTransform>() }.map(|transform| {
                        ActivatedTransform {
                            transform,
                            activation: candidate,
                        }
                    });
                match active
                    .context("activating the hardware H.264 MFT")
                    .and_then(|active| {
                        Self::initialize(active, manager, settings, is_aux, &mut slot)
                    }) {
                    Ok(encoder) => return Ok(encoder),
                    Err(error) => {
                        tracing::debug!(%error, "hardware H.264 MFT candidate failed");
                        failure = error;
                    }
                }
            }
            Err(failure)
        }

        fn initialize(
            active: ActivatedTransform,
            manager: &IMFDXGIDeviceManager,
            settings: &EncoderSettings,
            is_aux: bool,
            slot: &mut Option<super::HwEncoderSlot>,
        ) -> Result<Self> {
            let transform = &active.transform;
            let manager_unknown: IUnknown = manager.cast()?;
            let (mut input_id, mut output_id) = ([0], [0]);

            // SAFETY: All COM interfaces are kept alive on this worker. The stream
            // arrays hold one writable ID each after checking the stream counts.
            let events = unsafe {
                let events = match transform.GetAttributes() {
                    Ok(attributes)
                        if attributes.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 =>
                    {
                        attributes
                            .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                            .context("unlocking the asynchronous H.264 MFT")?;
                        Some(transform.cast::<IMFMediaEventGenerator>()?)
                    }
                    Ok(_) => None,
                    Err(error) if error.code() == E_NOTIMPL => None,
                    Err(error) => return Err(error).context("reading H.264 MFT attributes"),
                };

                transform
                    .ProcessMessage(
                        MFT_MESSAGE_SET_D3D_MANAGER,
                        manager_unknown.as_raw() as usize,
                    )
                    .context("sending the DXGI device manager to the H.264 MFT")?;
                let (mut num_inputs, mut num_outputs) = (0, 0);
                transform.GetStreamCount(&mut num_inputs, &mut num_outputs)?;
                ensure!(
                    num_inputs == 1 && num_outputs == 1,
                    "H.264 MFT must have one input and one output stream"
                );
                if let Err(error) = transform.GetStreamIDs(&mut input_id, &mut output_id) {
                    if error.code() != E_NOTIMPL {
                        return Err(error).context("reading H.264 MFT stream IDs");
                    }
                    (input_id, output_id) = ([0], [0]);
                }
                events
            };

            let codec = transform
                .cast::<ICodecAPI>()
                .context("querying the hardware H.264 codec API")?;

            // Helper that applies all rate-control, quality, and low-latency knobs.
            // NVIDIA's nvEncMFT initializes its internal NVENC session during
            // SetOutputType/SetInputType and silently ignores static ICodecAPI
            // properties set only afterwards, while some other MFTs reject certain
            // properties before types are set — so apply BEFORE types and retry any
            // that failed AFTER types.
            let apply_codec_props =
                |codec: &ICodecAPI,
                 init_bitrate: u32|
                 -> (&'static str, bool, bool, bool, bool, bool, bool, bool) {
                    let low_lat = set_codec_value(
                        codec,
                        &CODECAPI_AVLowLatencyMode,
                        VT_BOOL,
                        VARIANT_0_0_0 {
                            boolVal: VARIANT_TRUE,
                        },
                    )
                    .is_ok();
                    let _ = set_codec_u32(codec, &CODECAPI_AVEncMPVDefaultBPictureCount, 0);
                    let cabac = set_codec_value(
                        codec,
                        &CODECAPI_AVEncH264CABACEnable,
                        VT_BOOL,
                        VARIANT_0_0_0 {
                            boolVal: VARIANT_TRUE,
                        },
                    )
                    .is_ok();
                    let rc_mode = if set_codec_u32(
                        codec,
                        &CODECAPI_AVEncCommonRateControlMode,
                        eAVEncCommonRateControlMode_Quality.0 as u32,
                    )
                    .is_ok()
                    {
                        "Quality"
                    } else if set_codec_u32(
                        codec,
                        &CODECAPI_AVEncCommonRateControlMode,
                        eAVEncCommonRateControlMode_PeakConstrainedVBR.0 as u32,
                    )
                    .is_ok()
                    {
                        "PeakVBR"
                    } else if set_codec_u32(
                        codec,
                        &CODECAPI_AVEncCommonRateControlMode,
                        eAVEncCommonRateControlMode_CBR.0 as u32,
                    )
                    .is_ok()
                    {
                        "CBR"
                    } else {
                        "default"
                    };
                    // Use a fast single-pass hardware preset (low QualityVsSpeed)
                    // so NVENC/AMF/QSV never invoke CUDA/3D lookahead or multi-pass
                    // analysis that competes with OBS or games. High profile + CABAC
                    // at QP 10..24 keeps desktop text razor-sharp at a fraction of
                    // the GPU load; aux carries only 4:4:4 chroma residual.
                    let (target_qvs, target_quality, target_min_qp, target_max_qp) = if is_aux {
                        (0, 75, 14, 28)
                    } else {
                        (15, 85, 10, 24)
                    };
                    let qvs = set_codec_u32(codec, &CODECAPI_AVEncCommonQualityVsSpeed, target_qvs)
                        .is_ok();
                    let quality =
                        set_codec_u32(codec, &CODECAPI_AVEncCommonQuality, target_quality).is_ok();
                    let min_qp =
                        set_codec_u32(codec, &CODECAPI_AVEncVideoMinQP, target_min_qp).is_ok();
                    let max_qp =
                        set_codec_u32(codec, &CODECAPI_AVEncVideoMaxQP, target_max_qp).is_ok();
                    let _ = set_codec_u32(codec, &CODECAPI_AVEncCommonMeanBitRate, init_bitrate);
                    let _ = set_codec_u32(
                        codec,
                        &CODECAPI_AVEncCommonMaxBitRate,
                        init_bitrate.saturating_mul(2),
                    );
                    let buf_bytes =
                        (u64::from(init_bitrate) * 2 / 8).clamp(1, u64::from(u32::MAX)) as u32;
                    let _ = set_codec_u32(codec, &CODECAPI_AVEncCommonBufferSize, buf_bytes);
                    let gop = set_codec_u32(codec, &CODECAPI_AVEncMPVGOPSize, 1200).is_ok();
                    (rc_mode, low_lat, cabac, qvs, quality, min_qp, max_qp, gop)
                };

            let init_bitrate = settings.bitrate.clamp(8_000_000, 20_000_000);
            let pre = apply_codec_props(&codec, init_bitrate);

            // Negotiate High profile first (enables 8x8 DCT + CABAC for crisp
            // text and smooth gradients), falling back to Main then Baseline.
            let output = video_type(settings, &MFVideoFormat_H264)?;
            let input = video_type(settings, &MFVideoFormat_NV12)?;
            let mut input_info = MFT_INPUT_STREAM_INFO::default();
            let chosen_profile: &str;
            // SAFETY: These media types and the one input and output stream IDs are
            // valid for the active transform. The output type is negotiated first.
            unsafe {
                output.SetUINT32(&MF_MT_AVG_BITRATE, init_bitrate)?;
                let mut negotiated = None;
                for (label, profile) in [
                    ("High", eAVEncH264VProfile_High.0 as u32),
                    ("Main", eAVEncH264VProfile_Main.0 as u32),
                    ("Baseline", eAVEncH264VProfile_Base.0 as u32),
                ] {
                    output.SetUINT32(&MF_MT_MPEG2_PROFILE, profile)?;
                    if transform.SetOutputType(output_id[0], &output, 0).is_ok() {
                        negotiated = Some(label);
                        break;
                    }
                }
                chosen_profile = negotiated
                    .context("setting the H.264 MFT output media type (High/Main/Baseline)")?;
                transform
                    .SetInputType(input_id[0], &input, 0)
                    .context("setting the NV12 MFT input media type")?;
                transform.GetInputStreamInfo(input_id[0], &mut input_info)?;
            }

            // Re-apply after SetInputType for drivers that only accept certain
            // properties post-negotiation, without downgrading pre-type settings.
            let post = apply_codec_props(&codec, init_bitrate);
            let rc_mode = if pre.0 != "default" { pre.0 } else { post.0 };
            if !pre.1 && !post.1 {
                anyhow::bail!(
                    "enabling H.264 low-latency mode failed both before and after type negotiation"
                );
            }
            tracing::info!(
                profile = chosen_profile,
                rc_mode,
                pre_rc = pre.0,
                post_rc = post.0,
                cabac = pre.2 || post.2,
                qvs = pre.3 || post.3,
                quality = pre.4 || post.4,
                min_qp = pre.5 || post.5,
                max_qp = pre.6 || post.6,
                gop = pre.7 || post.7,
                width = settings.width,
                height = settings.height,
                init_bitrate,
                fps = settings.framerate,
                "H.264 hardware MFT configured"
            );

            // SAFETY: Both media types are configured and the transform remains on the worker.
            unsafe {
                active
                    .transform
                    .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                active
                    .transform
                    .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            }
            let mut events = events.map(AsyncEvents::new);
            if let Some(events) = &mut events {
                events.arm()?;
            }
            let mut encoder = Self {
                codec,
                events,
                active,
                input_id: input_id[0],
                output_id: output_id[0],
                input_credits: 0,
                can_reuse_input: input_info.dwFlags & MFT_INPUT_STREAM_DOES_NOT_ADDREF.0 as u32
                    != 0,
                is_aux,
                header: SequenceHeader::default(),
                _slot: slot.take().expect("slot reserved before initialize"),
            };
            encoder.refresh_header();
            Ok(encoder)
        }

        fn update_rate(&self, bitrate: u32, vbv_ms: u32) -> Result<()> {
            // Give keyframes and smooth gradients at least 1 s of VBV headroom.
            let vbv_ms = vbv_ms.max(1_000);
            let buffer_size = (u64::from(bitrate) * u64::from(vbv_ms) / 8_000)
                .clamp(1, u64::from(u32::MAX)) as u32;
            let peak = bitrate.saturating_mul(2);
            let _ = set_codec_u32(&self.codec, &CODECAPI_AVEncCommonMaxBitRate, peak);
            let _ = set_codec_u32(&self.codec, &CODECAPI_AVEncCommonMeanBitRate, bitrate);
            let _ = set_codec_u32(&self.codec, &CODECAPI_AVEncCommonBufferSize, buffer_size);
            // Scale quality target smoothly with available per-stream bitrate
            // (leaner target on the chroma-residual aux stream).
            let (quality, max_qp) = if self.is_aux {
                match bitrate {
                    b if b >= 6_000_000 => (75, 28),
                    b if b >= 2_500_000 => (70, 30),
                    b if b >= 1_000_000 => (65, 34),
                    _ => (58, 38),
                }
            } else {
                match bitrate {
                    b if b >= 6_000_000 => (85, 24),
                    b if b >= 2_500_000 => (80, 26),
                    b if b >= 1_000_000 => (75, 30),
                    _ => (68, 34),
                }
            };
            let _ = set_codec_u32(&self.codec, &CODECAPI_AVEncCommonQuality, quality);
            let _ = set_codec_u32(&self.codec, &CODECAPI_AVEncVideoMaxQP, max_qp);
            Ok(())
        }

        fn refresh_header(&mut self) {
            // SAFETY: This is the negotiated output stream on the live transform.
            let Ok(media_type) =
                (unsafe { self.active.transform.GetOutputCurrentType(self.output_id) })
            else {
                return;
            };
            // SAFETY: Both blob operations access the same type on the worker and
            // the owned destination is sized using GetBlobSize.
            let header = unsafe {
                media_type
                    .GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER)
                    .and_then(|size| {
                        let mut bytes = vec![0u8; size as usize];
                        let mut length = 0;
                        media_type.GetBlob(
                            &MF_MT_MPEG_SEQUENCE_HEADER,
                            &mut bytes,
                            Some(&mut length),
                        )?;
                        bytes.truncate(length as usize);
                        Ok(bytes)
                    })
            };
            if let Some(header) = header.ok().and_then(|bytes| parse_sequence_header(&bytes)) {
                if !header.sps.is_empty() {
                    self.header.sps = header.sps;
                }
                if !header.pps.is_empty() {
                    self.header.pps = header.pps;
                }
                self.header.nal_length_size = header.nal_length_size;
            }
        }

        fn submit(
            &mut self,
            texture: &ID3D11Texture2D,
            timestamp: i64,
            duration: i64,
            force_keyframe: bool,
        ) -> Result<()> {
            let sample = dxgi_sample(texture, timestamp, duration)?;
            if let Some(events) = &mut self.events {
                if self.input_credits == 0 {
                    let event = events.wait_event(Instant::now() + MFT_TIMEOUT)?;
                    ensure!(
                        event == METransformNeedInput,
                        "H.264 MFT produced unexpected output before accepting input"
                    );
                    self.input_credits = 1;
                }
                self.input_credits -= 1;
            }
            if force_keyframe {
                set_codec_u32(&self.codec, &CODECAPI_AVEncVideoForceKeyFrame, 1)
                    .context("requesting a hardware H.264 keyframe")?;
            }
            // SAFETY: The input sample holds the DXGI texture and both are live.
            // For async transforms, one NeedInput event authorized this submission.
            unsafe {
                self.active
                    .transform
                    .ProcessInput(self.input_id, &sample, 0)
            }
            .context("submitting a DXGI surface to the H.264 MFT")
        }

        fn receive(&mut self, timestamp: i64) -> Result<(Vec<u8>, bool)> {
            let deadline = Instant::now() + MFT_TIMEOUT;
            let mut retry_format_change = false;
            loop {
                ensure!(
                    Instant::now() < deadline,
                    "H.264 MFT did not produce an access unit in time"
                );
                if !retry_format_change {
                    if let Some(events) = &mut self.events {
                        if events.wait_event(deadline)? == METransformNeedInput {
                            self.input_credits += 1;
                            continue;
                        }
                    }
                }
                match self.process_output()? {
                    MftOutput::StreamChange => {
                        self.renegotiate_output()?;
                        retry_format_change = true;
                    }
                    MftOutput::NoSample => retry_format_change = false,
                    MftOutput::NeedInput if self.events.is_some() => retry_format_change = false,
                    MftOutput::NeedInput => {
                        bail!("synchronous H.264 MFT buffered a frame in low-latency mode")
                    }
                    MftOutput::NeedsEvent if retry_format_change && self.events.is_some() => {
                        retry_format_change = false;
                    }
                    MftOutput::NeedsEvent => {
                        bail!("H.264 MFT rejected ProcessOutput after signaling output")
                    }
                    MftOutput::Sample(sample) => {
                        // SAFETY: This is an owned output sample from the active transform.
                        if let Ok(output_timestamp) = unsafe { sample.GetSampleTime() } {
                            ensure!(
                                output_timestamp == timestamp,
                                "hardware H.264 MFT reordered video samples"
                            );
                        }
                        let bytes = read_sample(&sample)?;
                        let annexb = into_annexb(bytes, self.header.nal_length_size)
                            .context("hardware H.264 MFT returned an invalid access unit")?;
                        let (au, idr) = ensure_annexb_sps_pps(
                            annexb,
                            &mut self.header.sps,
                            &mut self.header.pps,
                        );
                        ensure!(
                            !idr || (!self.header.sps.is_empty() && !self.header.pps.is_empty()),
                            "hardware H.264 IDR is missing SPS or PPS"
                        );
                        return Ok((au, idr));
                    }
                }
            }
        }

        fn process_output(&self) -> Result<MftOutput> {
            let transform = &self.active.transform;
            // SAFETY: The stream ID belongs to the configured H.264 output stream.
            let info = unsafe { transform.GetOutputStreamInfo(self.output_id) }?;
            let provides = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
                | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
            let sample = if info.dwFlags & provides != 0 {
                None
            } else {
                // SAFETY: The size and alignment requirements come from GetOutputStreamInfo.
                // MFCreateAlignedMemoryBuffer takes an alignment mask rather than a byte count.
                Some(unsafe {
                    let sample = MFCreateSample()?;
                    let buffer = MFCreateAlignedMemoryBuffer(
                        info.cbSize,
                        info.cbAlignment.saturating_sub(1),
                    )?;
                    sample.AddBuffer(&buffer)?;
                    sample
                })
            };
            let mut output = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: self.output_id,
                pSample: ManuallyDrop::new(sample),
                ..Default::default()
            }];
            let mut status = 0;
            // SAFETY: Exactly one stream is configured, the output slot is
            // initialized, and status is writable.
            let result = unsafe { transform.ProcessOutput(0, &mut output, &mut status) };
            let [output] = output;
            let sample = ManuallyDrop::into_inner(output.pSample);
            let _events = ManuallyDrop::into_inner(output.pEvents);
            match result {
                Err(error) if error.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    Ok(MftOutput::StreamChange)
                }
                Err(error) if error.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                    Ok(MftOutput::NeedInput)
                }
                Err(error) if error.code() == E_UNEXPECTED => Ok(MftOutput::NeedsEvent),
                Err(error) => Err(error).context("processing H.264 MFT output"),
                Ok(()) => {
                    let no_sample = MFT_OUTPUT_DATA_BUFFER_NO_SAMPLE.0 as u32;
                    if output.dwStatus & no_sample == no_sample {
                        Ok(MftOutput::NoSample)
                    } else {
                        Ok(sample.map_or(MftOutput::NoSample, MftOutput::Sample))
                    }
                }
            }
        }

        fn renegotiate_output(&mut self) -> Result<()> {
            // SAFETY: The MFT signaled a format change on the negotiated stream.
            // SetOutputType takes a reference to the live, matching candidate type.
            unsafe {
                let transform = &self.active.transform;
                let mut index = 0;
                loop {
                    let output = transform
                        .GetOutputAvailableType(self.output_id, index)
                        .context("finding an H.264 output type after a stream change")?;
                    if output.GetGUID(&MF_MT_SUBTYPE)? == MFVideoFormat_H264 {
                        transform
                            .SetOutputType(self.output_id, &output, 0)
                            .context("renegotiating the H.264 MFT output type")?;
                        break;
                    }
                    index += 1;
                }
            }
            self.refresh_header();
            Ok(())
        }
    }

    impl Drop for MftEncoder {
        fn drop(&mut self) {
            // SAFETY: The MFT is live and all streaming calls occur on this worker.
            unsafe {
                let transform = &self.active.transform;
                let _ = transform
                    .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, self.input_id as usize);
                let _ = transform.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
                let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            }
        }
    }

    enum MftOutput {
        Sample(IMFSample),
        NoSample,
        StreamChange,
        NeedInput,
        NeedsEvent,
    }

    const MFT_TIMEOUT: Duration = Duration::from_secs(2);

    /// Wrapper allowing an `IMFAsyncResult` produced on Media Foundation's
    /// multithreaded work queue to be handed to our MTA encoder worker thread.
    struct MtaAsyncResult(IMFAsyncResult);

    // SAFETY: Both the Media Foundation work queue (`MFASYNC_CALLBACK_QUEUE_MULTITHREADED`)
    // and the encoder worker thread run in the process MTA (`COINIT_MULTITHREADED`),
    // so COM interface pointers may move between them without marshaling.
    unsafe impl Send for MtaAsyncResult {}

    #[implement(IMFAsyncCallback)]
    struct MftEventCallback {
        tx: mpsc::Sender<Option<MtaAsyncResult>>,
    }

    impl IMFAsyncCallback_Impl for MftEventCallback_Impl {
        fn GetParameters(
            &self,
            pdwflags: *mut u32,
            pdwqueue: *mut u32,
        ) -> windows::core::Result<()> {
            // SAFETY: Media Foundation passes valid writable output pointers.
            unsafe {
                if !pdwflags.is_null() {
                    *pdwflags = 0;
                }
                if !pdwqueue.is_null() {
                    *pdwqueue = MFASYNC_CALLBACK_QUEUE_MULTITHREADED;
                }
            }
            Ok(())
        }

        fn Invoke(&self, pasyncresult: Ref<'_, IMFAsyncResult>) -> windows::core::Result<()> {
            let _ = self.tx.send(pasyncresult.cloned().map(MtaAsyncResult));
            Ok(())
        }
    }

    /// Event-driven wrapper around `IMFMediaEventGenerator::BeginGetEvent` /
    /// `EndGetEvent`. Sleeps in the OS kernel (0% CPU) while hardware NVENC /
    /// QSV / AMF encodes, waking immediately when the MFT signals an event.
    struct AsyncEvents {
        generator: IMFMediaEventGenerator,
        callback: IMFAsyncCallback,
        rx: mpsc::Receiver<Option<MtaAsyncResult>>,
        pending: bool,
    }

    impl AsyncEvents {
        fn new(generator: IMFMediaEventGenerator) -> Self {
            let (tx, rx) = mpsc::channel();
            let callback: IMFAsyncCallback = MftEventCallback { tx }.into();
            Self {
                generator,
                callback,
                rx,
                pending: false,
            }
        }

        fn arm(&mut self) -> Result<()> {
            if !self.pending {
                // SAFETY: The event generator and callback remain valid on the MTA.
                unsafe { self.generator.BeginGetEvent(&self.callback, None) }
                    .context("arming asynchronous H.264 MFT event callback")?;
                self.pending = true;
            }
            Ok(())
        }

        fn wait_event(&mut self, deadline: Instant) -> Result<MF_EVENT_TYPE> {
            loop {
                self.arm()?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    bail!("timed out waiting for a hardware H.264 MFT event");
                }
                let result = match self.rx.recv_timeout(remaining) {
                    Ok(Some(res)) => res,
                    Ok(None) => bail!("hardware H.264 MFT delivered a null async result"),
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        bail!("timed out waiting for a hardware H.264 MFT event")
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        bail!("hardware H.264 MFT event callback disconnected")
                    }
                };
                self.pending = false;
                // SAFETY: `result` came from our matching `BeginGetEvent` on this generator.
                let event = unsafe { self.generator.EndGetEvent(&result.0) }
                    .context("completing asynchronous H.264 MFT event")?;
                // Re-arm immediately so the next MFT event queues while we process this one.
                self.arm()?;
                // SAFETY: `event` is a live IMFMediaEvent on the encoder worker.
                let event_type = unsafe {
                    event
                        .GetStatus()
                        .context("reading asynchronous H.264 MFT event status")?
                        .ok()
                        .context("asynchronous hardware H.264 MFT event failed")?;
                    MF_EVENT_TYPE(event.GetType()? as i32)
                };
                if event_type == METransformNeedInput || event_type == METransformHaveOutput {
                    return Ok(event_type);
                }
            }
        }
    }

    fn set_codec_u32(codec: &ICodecAPI, key: &GUID, value: u32) -> windows::core::Result<()> {
        set_codec_value(codec, key, VT_UI4, VARIANT_0_0_0 { ulVal: value })
    }

    fn set_codec_value(
        codec: &ICodecAPI,
        key: &GUID,
        kind: VARENUM,
        value: VARIANT_0_0_0,
    ) -> windows::core::Result<()> {
        let variant = VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: kind,
                    Anonymous: value,
                    ..Default::default()
                }),
            },
        };
        // SAFETY: The key and VARIANT live through SetValue. Every call sets the
        // matching union member for its scalar VARTYPE, with no owned COM payload.
        unsafe { codec.SetValue(key, &variant) }
    }

    fn video_type(settings: &EncoderSettings, subtype: &GUID) -> Result<IMFMediaType> {
        let pair = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
        // SAFETY: Media Foundation is initialized. The attribute keys and values
        // match their declared types, and the new type is owned by this worker.
        unsafe {
            let media_type = MFCreateMediaType()?;
            media_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
            media_type.SetGUID(&MF_MT_SUBTYPE, subtype)?;
            media_type.SetUINT64(&MF_MT_FRAME_SIZE, pair(settings.width, settings.height))?;
            media_type.SetUINT64(&MF_MT_FRAME_RATE, pair(settings.framerate, 1))?;
            media_type.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pair(1, 1))?;
            media_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
            media_type.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32)?;
            media_type.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32)?;
            media_type.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32)?;
            media_type.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32)?;
            Ok(media_type)
        }
    }

    fn dxgi_sample(texture: &ID3D11Texture2D, timestamp: i64, duration: i64) -> Result<IMFSample> {
        // SAFETY: The live D3D11 texture matches the specified IID and contains
        // subresource 0. The new MF buffer holds a reference to the texture.
        unsafe {
            let buffer = MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, texture, 0, false)
                .context("wrapping the NV12 texture in a Media Foundation DXGI buffer")?;
            let buffer2d: IMF2DBuffer = buffer.cast()?;
            buffer.SetCurrentLength(buffer2d.GetContiguousLength()?)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(timestamp)?;
            sample.SetSampleDuration(duration)?;
            Ok(sample)
        }
    }

    fn read_sample(sample: &IMFSample) -> Result<Vec<u8>> {
        // SAFETY: The output sample is live and owned by the encoder worker.
        let buffer = unsafe { sample.ConvertToContiguousBuffer() }
            .context("getting the H.264 output buffer")?;
        let (mut data, mut current_len) = (ptr::null_mut(), 0);
        // SAFETY: Both output slots are valid and Unlock is paired with a successful
        // Lock. The data is read only within the reported current length.
        let bytes = unsafe {
            buffer.Lock(&mut data, None, Some(&mut current_len))?;
            let bytes = if current_len == 0 || data.is_null() {
                Vec::new()
            } else {
                slice::from_raw_parts(data, current_len as usize).to_vec()
            };
            buffer.Unlock()?;
            bytes
        };
        Ok(bytes)
    }
}
