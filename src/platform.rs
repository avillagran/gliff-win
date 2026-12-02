//! Shared platform-independent types and contracts between the session loop
//! and the Windows capture, GPU video, input, and clipboard backends.

use std::path::PathBuf;

use anyhow::Result;

/// Metadata for a Windows display output.
#[derive(Debug, Clone)]
pub struct MonitorInfo {
    /// Output name advertised to the Gliff client (e.g. `"DISPLAY1"`).
    pub name: String,
    /// Physical width in pixels.
    pub width: u32,
    /// Physical height in pixels.
    pub height: u32,
    /// Display DPI scale factor (e.g. `1.0`, `1.25`, `1.5`, `2.0`).
    pub scale: f32,
    /// Top-left X coordinate in the Windows virtual desktop (physical pixels).
    pub origin_x: i32,
    /// Top-left Y coordinate in the Windows virtual desktop (physical pixels).
    pub origin_y: i32,
    /// True if this is the primary Windows monitor.
    pub primary: bool,
    /// DXGI adapter index used to open Desktop Duplication.
    pub adapter_index: u32,
    /// DXGI output index on `adapter_index`.
    pub output_index: u32,
}

#[allow(dead_code)]
impl MonitorInfo {
    /// Logical extent corresponding to `width / scale` x `height / scale`.
    pub fn logical_size(&self) -> (u32, u32) {
        let s = self.scale.max(0.5);
        (
            (self.width as f32 / s).round().max(1.0) as u32,
            (self.height as f32 / s).round().max(1.0) as u32,
        )
    }
}

/// Video encoder configuration (mirrors `gliff_vk::EncoderSettings`).
#[derive(Debug, Clone)]
pub struct EncoderSettings {
    pub width: u32,
    pub height: u32,
    /// Target bitrate in bits per second (CBR), per stream.
    pub bitrate: u32,
    pub framerate: u32,
    /// Rate-control VBV buffer window in milliseconds.
    pub vbv_ms: u32,
}

impl EncoderSettings {
    /// Fit `(w, h)` inside `max` preserving aspect ratio, rounding down to
    /// even dimensions (required by 4:2:0 chroma).
    pub fn fit_extent(w: u32, h: u32, max: (u32, u32)) -> (u32, u32) {
        let w = w.max(2) & !1;
        let h = h.max(2) & !1;
        if w <= max.0 && h <= max.1 {
            return (w, h);
        }
        let sx = max.0 as f64 / w as f64;
        let sy = max.1 as f64 / h as f64;
        let s = sx.min(sy);
        let fw = ((w as f64 * s).floor() as u32).clamp(2, max.0) & !1;
        let fh = ((h as f64 * s).floor() as u32).clamp(2, max.1) & !1;
        (fw.max(2), fh.max(2))
    }
}

/// Output of one encoded video frame (main 4:2:0 + optional aux 4:2:0 for AVC444).
pub struct EncodedFrame {
    pub main: Vec<u8>,
    pub aux: Option<Vec<u8>>,
    pub keyframe: bool,
}

/// Raw packed BGRA frame in CPU memory (for `gliff-sw` CPU fallback).
pub struct BgraImage {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

/// Events produced by the display capture thread.
#[cfg_attr(not(windows), allow(dead_code))]
pub enum CaptureEvent {
    Frame(crate::capture::CapturedFrame),
    CursorShape {
        width: u32,
        height: u32,
        hot_x: i32,
        hot_y: i32,
        /// Straight B8G8R8A8 pixels (width * height * 4 bytes).
        argb: Vec<u8>,
    },
    CursorPos {
        x: f64,
        y: f64,
        visible: bool,
    },
    /// Output resolution or DPI changed; new monitor geometry attached.
    MonitorChanged(MonitorInfo),
    Stopped,
    Error(String),
}

/// Commands sent from the session loop to the input injector.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone)]
pub enum InputCmd {
    SetMonitor(MonitorInfo),
    Key {
        code: u32,
        pressed: bool,
    },
    Motion {
        x: f64,
        y: f64,
    },
    Button {
        button: u32,
        pressed: bool,
    },
    Axis {
        axis: gliff_proto::Axis,
        value: f64,
        discrete: Option<i32>,
        stop: bool,
    },
    ReleaseAll,
}

/// Clipboard events coming from the local Windows clipboard listener.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug)]
pub enum LocalClipboardEvent {
    /// Local Windows clipboard contents changed.
    Changed {
        mime_types: Vec<String>,
        /// File paths if `CF_HDROP` is present.
        files: Vec<PathBuf>,
    },
    /// A local Windows app requested data for a delayed-rendered format we offered.
    RenderRequest {
        mime_type: String,
        /// Channel to deliver the fetched bytes (or `None` on failure/timeout).
        reply: std::sync::mpsc::SyncSender<Option<Vec<u8>>>,
    },
    /// A local Windows app requested `CF_HDROP` files we offered.
    RenderFilesRequest {
        reply: std::sync::mpsc::SyncSender<Option<Vec<PathBuf>>>,
    },
}

/// Helper for computing default config/data directory (`%LOCALAPPDATA%\gliff-win`).
pub fn data_dir() -> Result<PathBuf> {
    let base = dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow::anyhow!("could not determine user data directory"))?;
    Ok(base.join("gliff-win"))
}

/// Shared machine-wide data directory used by the Windows service (`%ProgramData%\gliff-win`).
pub fn system_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            if !pd.trim().is_empty() {
                return PathBuf::from(pd).join("gliff-win");
            }
        }
        PathBuf::from(r"C:\ProgramData\gliff-win")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/gliff-win")
    }
}

/// Request 1 ms Windows timer resolution while a client session is active so
/// 60 fps frame pacing doesn't quantize to the default 15.6 ms system tick,
/// without holding the high-res timer while idle.
pub struct HighResTimer {
    #[cfg(windows)]
    active: bool,
}

impl HighResTimer {
    pub fn enable() -> Self {
        #[cfg(windows)]
        {
            #[link(name = "winmm")]
            extern "system" {
                fn timeBeginPeriod(uPeriod: u32) -> u32;
            }
            // SAFETY: Standard Win32 multimedia timer call paired with timeEndPeriod in Drop.
            let ok = unsafe { timeBeginPeriod(1) == 0 };
            Self { active: ok }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }
}

impl Drop for HighResTimer {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            #[link(name = "winmm")]
            extern "system" {
                fn timeEndPeriod(uPeriod: u32) -> u32;
            }
            // SAFETY: Paired with the matching timeBeginPeriod(1) call in enable().
            unsafe {
                let _ = timeEndPeriod(1);
            }
        }
    }
}

/// Ensure the calling thread is attached to the currently active Windows input
/// desktop (normal `Default` desktop, UAC `Winlogon` secure desktop, or Lock
/// Screen). Returns `true` if the thread switched to a different desktop.
///
/// Mirrors RustDesk's `selectInputDesktop` / `inputDesktopSelected` pattern:
/// when running elevated as `SYSTEM` in the console session, calling this before
/// `SendInput` and DXGI `DuplicateOutput` keeps control alive across Task
/// Manager, elevated apps, UAC prompts, and lock screen transitions.
#[cfg(windows)]
pub fn ensure_input_desktop() -> bool {
    use windows::Win32::Foundation::{GENERIC_WRITE, HANDLE};
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop,
        SetThreadDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, HDESK, UOI_NAME,
    };
    use windows::Win32::System::Threading::GetCurrentThreadId;

    // Access mask covering desktop read/write/switch (matching RustDesk).
    const ACCESS: u32 = 0x0001 // DESKTOP_READOBJECTS
        | 0x0002 // DESKTOP_CREATEWINDOW
        | 0x0004 // DESKTOP_CREATEMENU
        | 0x0008 // DESKTOP_HOOKCONTROL
        | 0x0040 // DESKTOP_ENUMERATE
        | 0x0080 // DESKTOP_WRITEOBJECTS
        | 0x0100 // DESKTOP_SWITCHDESKTOP
        | GENERIC_WRITE.0;

    fn desktop_name(desk: HDESK) -> Option<Vec<u16>> {
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        // SAFETY: `desk` is a valid HDESK handle and `buf` is a live writable buffer.
        let ok = unsafe {
            GetUserObjectInformationW(
                HANDLE(desk.0),
                UOI_NAME,
                Some(buf.as_mut_ptr().cast()),
                std::mem::size_of_val(&buf) as u32,
                Some(&mut needed),
            )
            .is_ok()
        };
        if !ok {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(buf[..len].to_vec())
    }

    // SAFETY: GetCurrentThreadId and OpenInputDesktop have no memory safety
    // preconditions; returned handles are closed unless handed to SetThreadDesktop.
    let Ok(input_desk) = (unsafe {
        OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(ACCESS),
        )
    }) else {
        return false;
    };
    // SAFETY: GetCurrentThreadId returns the current thread ID; GetThreadDesktop
    // returns its current desktop handle.
    let Ok(cur_desk) = (unsafe { GetThreadDesktop(GetCurrentThreadId()) }) else {
        // SAFETY: `input_desk` was opened above and is not in use.
        let _ = unsafe { CloseDesktop(input_desk) };
        return false;
    };

    if desktop_name(cur_desk) == desktop_name(input_desk) {
        // SAFETY: Already attached to the input desktop; close the extra handle.
        let _ = unsafe { CloseDesktop(input_desk) };
        return false;
    }

    // SAFETY: `input_desk` is a valid desktop handle for the active session.
    if unsafe { SetThreadDesktop(input_desk) }.is_ok() {
        // SAFETY: `cur_desk` is no longer attached to this thread.
        let _ = unsafe { CloseDesktop(cur_desk) };
        true
    } else {
        // SAFETY: SetThreadDesktop failed, so we still own `input_desk`.
        let _ = unsafe { CloseDesktop(input_desk) };
        false
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn ensure_input_desktop() -> bool {
    false
}

/// Return `true` if this process has an elevated Windows token (Administrator
/// or `SYSTEM`, required to send input to Task Manager and elevated windows).
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; token is an out slot.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elev = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `token` is a valid token opened with TOKEN_QUERY and `elev` is writable.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elev).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok()
    };
    // SAFETY: Close the token handle opened above.
    let _ = unsafe { CloseHandle(token) };
    ok && elev.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Outcome of an interactive Windows desktop Yes/No confirmation dialog.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptOutcome {
    /// The local Windows user explicitly clicked Yes.
    Approved,
    /// The local Windows user clicked No or dismissed the dialog.
    Denied,
    /// No response was received before the timeout elapsed.
    TimedOut,
    /// No interactive console session is available (or non-Windows host).
    Unavailable,
}

/// Display a native top-most Yes/No confirmation dialog on the active Windows
/// console desktop via `WTSSendMessageW`, defaulting to **No** (`MB_DEFBUTTON2`)
/// and automatically closing after `timeout_secs` seconds.
///
/// Works both when running as the elevated `SYSTEM` service and when running
/// interactively in a user session.
#[cfg(windows)]
pub fn prompt_yes_no(title: &str, message: &str, timeout_secs: u32) -> PromptOutcome {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSSendMessageW};
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
        MESSAGEBOX_RESULT,
    };

    // Win32 WTSSendMessage return values for timeout / async (from wtsapi32.h).
    const IDTIMEOUT_VAL: i32 = 32_000;
    const IDASYNC_VAL: i32 = 32_001;

    // SAFETY: WTSGetActiveConsoleSessionId has no preconditions.
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == 0xFFFF_FFFF {
        return PromptOutcome::Unavailable;
    }

    let title_w: Vec<u16> = std::ffi::OsStr::new(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let msg_w: Vec<u16> = std::ffi::OsStr::new(message)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let title_bytes = (title_w.len().saturating_sub(1) * std::mem::size_of::<u16>()) as u32;
    let msg_bytes = (msg_w.len().saturating_sub(1) * std::mem::size_of::<u16>()) as u32;

    let style = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND;
    let mut response = MESSAGEBOX_RESULT(0);

    // SAFETY: `title_w` and `msg_w` are NUL-terminated UTF-16 strings with matching
    // byte counts; `None` selects WTS_CURRENT_SERVER_HANDLE (local machine).
    let res = unsafe {
        WTSSendMessageW(
            None,
            session_id,
            PCWSTR(title_w.as_ptr()),
            title_bytes,
            PCWSTR(msg_w.as_ptr()),
            msg_bytes,
            style,
            timeout_secs,
            &mut response,
            true,
        )
    };
    if res.is_err() {
        return PromptOutcome::Unavailable;
    }
    if response == IDYES {
        PromptOutcome::Approved
    } else if response.0 == IDTIMEOUT_VAL || response.0 == IDASYNC_VAL {
        PromptOutcome::TimedOut
    } else {
        PromptOutcome::Denied
    }
}

#[cfg(not(windows))]
pub fn prompt_yes_no(_title: &str, _message: &str, _timeout_secs: u32) -> PromptOutcome {
    PromptOutcome::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_extent_preserves_aspect_and_even_size() {
        assert_eq!(
            EncoderSettings::fit_extent(1920, 1080, (4096, 4096)),
            (1920, 1080)
        );
        assert_eq!(
            EncoderSettings::fit_extent(5120, 2880, (4096, 4096)),
            (4096, 2304)
        );
        assert_eq!(
            EncoderSettings::fit_extent(1921, 1081, (4096, 4096)),
            (1920, 1080)
        );
        let (w, h) = EncoderSettings::fit_extent(3840, 2160, (1920, 1080));
        assert_eq!((w, h), (1920, 1080));
        assert_eq!(w % 2, 0);
        assert_eq!(h % 2, 0);
    }
}
