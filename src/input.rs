//! Keyboard and mouse injection through `SendInput`.
//!
//! Commands from the session loop are processed on a dedicated thread that
//! tracks every key and mouse button it pressed, so a disconnect (or
//! [`InputCmd::ReleaseAll`], or dropping [`Input`]) never leaves anything
//! stuck down on the Windows desktop.
//!
//! On non-Windows targets [`Input::start`] fails with "Windows only"; the
//! coordinate and scroll math is still compiled and unit tested there.

use gliff_proto::Axis;

use crate::platform::MonitorInfo;

#[cfg(not(windows))]
pub use stub::Input;
#[cfg(windows)]
pub use win::Input;

/// Win32 `WHEEL_DELTA`: one wheel detent.
#[cfg_attr(not(windows), allow(dead_code))]
const WHEEL_DELTA: i32 = 120;

/// Virtual desktop rectangle `(x, y, width, height)` in physical pixels.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VirtualDesktop {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

/// Map monitor-local logical coordinates to physical virtual-desktop pixels,
/// clamped to the monitor so the pointer never leaks onto a neighbour.
#[cfg_attr(not(windows), allow(dead_code))]
fn logical_to_physical(monitor: &MonitorInfo, x: f64, y: f64) -> (f64, f64) {
    let scale = f64::from(monitor.scale.max(0.5));
    let max_x = f64::from(monitor.width.max(1) - 1);
    let max_y = f64::from(monitor.height.max(1) - 1);
    (
        f64::from(monitor.origin_x) + (x * scale).clamp(0.0, max_x),
        f64::from(monitor.origin_y) + (y * scale).clamp(0.0, max_y),
    )
}

/// Normalize a physical virtual-desktop pixel to the `0..=65535` range
/// `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` expects.
#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_absolute(px: f64, py: f64, desktop: VirtualDesktop) -> (i32, i32) {
    let norm = |p: f64, origin: i32, len: i32| {
        let span = f64::from((len - 1).max(1));
        ((p - f64::from(origin)) * 65535.0 / span)
            .round()
            .clamp(0.0, 65535.0) as i32
    };
    (
        norm(px, desktop.x, desktop.width),
        norm(py, desktop.y, desktop.height),
    )
}

/// Compute the Win32 wheel delta for a Wayland-style axis event.
///
/// Returns `None` for axis-stop events and deltas that round to zero.
/// Wayland's vertical axis grows downwards while `WHEEL_DELTA` grows upwards,
/// so vertical deltas are negated; both conventions agree that positive
/// horizontal values scroll right.
#[cfg_attr(not(windows), allow(dead_code))]
fn wheel_delta(axis: Axis, value: f64, discrete: Option<i32>, stop: bool) -> Option<i32> {
    if stop && value == 0.0 && discrete.is_none() {
        return None;
    }
    let delta = match discrete {
        Some(d) if d != 0 => d.saturating_mul(WHEEL_DELTA),
        // GTK reports ~10.0 per detent (or pixel deltas): 10.0 * 12 = 120.
        _ => (value * 12.0).round() as i32,
    };
    if delta == 0 {
        return None;
    }
    Some(match axis {
        Axis::Vertical => -delta,
        Axis::Horizontal => delta,
    })
}

#[cfg(windows)]
mod win {
    use std::collections::HashSet;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Context, Result};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE,
        MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
        MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
        MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT,
        MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    use super::{logical_to_physical, normalize_absolute, wheel_delta, VirtualDesktop};
    use crate::keymap::{evdev_to_mouse_button, evdev_to_win_key, MouseButton, WinKey};
    use crate::platform::{ensure_input_desktop, InputCmd, MonitorInfo};

    const DESKTOP_CHECK_INTERVAL: Duration = Duration::from_millis(500);

    /// `XBUTTON1` / `XBUTTON2` values for `MOUSEINPUT::mouseData`.
    const XBUTTON1: u32 = 1;
    const XBUTTON2: u32 = 2;

    const ALL_BUTTONS: [MouseButton; 5] = [
        MouseButton::Left,
        MouseButton::Right,
        MouseButton::Middle,
        MouseButton::X1,
        MouseButton::X2,
    ];

    enum Msg {
        Cmd(InputCmd),
        Shutdown,
    }

    /// `SendInput` injector running on its own thread.
    pub struct Input {
        tx: Sender<Msg>,
        thread: Option<JoinHandle<()>>,
    }

    impl Input {
        pub fn start(monitor: MonitorInfo) -> Result<Self> {
            let (tx, rx) = channel();
            let thread = std::thread::Builder::new()
                .name("gliff-input".into())
                .spawn(move || input_thread(monitor, rx))
                .context("failed to spawn input thread")?;
            Ok(Self {
                tx,
                thread: Some(thread),
            })
        }

        pub fn send(&self, cmd: InputCmd) -> Result<()> {
            self.tx
                .send(Msg::Cmd(cmd))
                .map_err(|_| anyhow!("input thread has stopped"))
        }
    }

    impl Drop for Input {
        fn drop(&mut self) {
            let _ = self.tx.send(Msg::Shutdown);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn input_thread(monitor: MonitorInfo, rx: Receiver<Msg>) {
        let _ = ensure_input_desktop();
        let mut injector = Injector {
            monitor,
            keys: HashSet::new(),
            buttons: 0,
            warned_blocked: false,
            last_desktop_check: Instant::now(),
        };
        while let Ok(msg) = rx.recv() {
            match msg {
                Msg::Cmd(cmd) => injector.handle(cmd),
                Msg::Shutdown => break,
            }
        }
        injector.release_all();
    }

    struct Injector {
        monitor: MonitorInfo,
        /// Evdev keycodes currently held down.
        keys: HashSet<u32>,
        /// Bit set of held mouse buttons (see [`button_bit`]).
        buttons: u8,
        warned_blocked: bool,
        last_desktop_check: Instant,
    }

    impl Injector {
        fn handle(&mut self, cmd: InputCmd) {
            match cmd {
                InputCmd::SetMonitor(m) => self.monitor = m,
                InputCmd::Motion { x, y } => self.motion(x, y),
                InputCmd::Button { button, pressed } => {
                    if let Some(b) = evdev_to_mouse_button(button) {
                        self.button(b, pressed);
                    } else {
                        tracing::debug!(button, "unmapped mouse button");
                    }
                }
                InputCmd::Axis {
                    axis,
                    value,
                    discrete,
                    stop,
                } => {
                    if let Some(delta) = wheel_delta(axis, value, discrete, stop) {
                        let flags = match axis {
                            gliff_proto::Axis::Vertical => MOUSEEVENTF_WHEEL,
                            gliff_proto::Axis::Horizontal => MOUSEEVENTF_HWHEEL,
                        };
                        // mouseData carries the signed delta as a DWORD.
                        self.send(&[mouse_input(0, 0, delta as u32, flags)]);
                    }
                }
                InputCmd::Key { code, pressed } => self.key(code, pressed),
                InputCmd::ReleaseAll => self.release_all(),
            }
        }

        fn motion(&mut self, x: f64, y: f64) {
            let (px, py) = logical_to_physical(&self.monitor, x, y);
            let (nx, ny) = normalize_absolute(px, py, virtual_desktop());
            self.send(&[mouse_input(
                nx,
                ny,
                0,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            )]);
        }

        fn button(&mut self, button: MouseButton, pressed: bool) {
            let bit = button_bit(button);
            if pressed {
                self.buttons |= bit;
            } else {
                self.buttons &= !bit;
            }
            let (flags, data) = button_flags(button, pressed);
            self.send(&[mouse_input(0, 0, data, flags)]);
        }

        fn key(&mut self, code: u32, pressed: bool) {
            let Some(key) = evdev_to_win_key(code) else {
                tracing::debug!(code, "unmapped key");
                return;
            };
            if pressed {
                self.keys.insert(code);
            } else {
                self.keys.remove(&code);
            }
            self.send(&[key_input(key, pressed)]);
        }

        fn release_all(&mut self) {
            let mut inputs: Vec<INPUT> = self
                .keys
                .drain()
                .filter_map(evdev_to_win_key)
                .map(|key| key_input(key, false))
                .collect();
            for button in ALL_BUTTONS {
                if self.buttons & button_bit(button) != 0 {
                    let (flags, data) = button_flags(button, false);
                    inputs.push(mouse_input(0, 0, data, flags));
                }
            }
            self.buttons = 0;
            if !inputs.is_empty() {
                self.send(&inputs);
            }
        }

        fn send(&mut self, inputs: &[INPUT]) {
            if self.last_desktop_check.elapsed() >= DESKTOP_CHECK_INTERVAL {
                if ensure_input_desktop() {
                    tracing::info!("input thread switched to active Windows desktop");
                }
                self.last_desktop_check = Instant::now();
            }
            // SAFETY: `inputs` is a valid slice of initialized INPUT records
            // and the size argument matches the element type.
            let mut sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
            if (sent as usize) < inputs.len() && ensure_input_desktop() {
                tracing::info!("input thread switched to active desktop after blocked SendInput");
                self.last_desktop_check = Instant::now();
                // SAFETY: Retry once on the newly attached input desktop.
                sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
            }
            if (sent as usize) < inputs.len() && !self.warned_blocked {
                // Typically UIPI: the foreground window is elevated (e.g. Task Manager)
                // and gliff-win is not running as the elevated SYSTEM service (`--install`).
                tracing::warn!(
                    sent,
                    requested = inputs.len(),
                    "SendInput was blocked (UIPI / elevated window or secure desktop; run `gliff-win --install` as Administrator to fix): {}",
                    std::io::Error::last_os_error()
                );
                self.warned_blocked = true;
            } else if sent as usize == inputs.len() {
                self.warned_blocked = false;
            }
        }
    }

    fn virtual_desktop() -> VirtualDesktop {
        // SAFETY: GetSystemMetrics only reads system state.
        unsafe {
            VirtualDesktop {
                x: GetSystemMetrics(SM_XVIRTUALSCREEN),
                y: GetSystemMetrics(SM_YVIRTUALSCREEN),
                width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
                height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
            }
        }
    }

    fn button_bit(button: MouseButton) -> u8 {
        match button {
            MouseButton::Left => 0b00001,
            MouseButton::Right => 0b00010,
            MouseButton::Middle => 0b00100,
            MouseButton::X1 => 0b01000,
            MouseButton::X2 => 0b10000,
        }
    }

    fn button_flags(button: MouseButton, pressed: bool) -> (MOUSE_EVENT_FLAGS, u32) {
        match (button, pressed) {
            (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
            (MouseButton::X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
            (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
            (MouseButton::X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
        }
    }

    fn mouse_input(dx: i32, dy: i32, data: u32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn key_input(key: WinKey, pressed: bool) -> INPUT {
        let (vk, scan, mut flags) = match key {
            WinKey::Scan { code, extended } => {
                let mut flags = KEYEVENTF_SCANCODE;
                if extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                (VIRTUAL_KEY(0), code, flags)
            }
            WinKey::Vk(vk) => (VIRTUAL_KEY(vk), 0, KEYBD_EVENT_FLAGS(0)),
        };
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }
}

#[cfg(not(windows))]
mod stub {
    #![allow(dead_code)]

    use anyhow::{bail, Result};

    use crate::platform::{InputCmd, MonitorInfo};

    /// Placeholder; `SendInput` exists only on Windows.
    pub struct Input {
        _private: (),
    }

    impl Input {
        pub fn start(_monitor: MonitorInfo) -> Result<Self> {
            bail!("Windows only")
        }

        pub fn send(&self, _cmd: InputCmd) -> Result<()> {
            bail!("Windows only")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(width: u32, height: u32, scale: f32, origin_x: i32, origin_y: i32) -> MonitorInfo {
        MonitorInfo {
            name: "DISPLAY1".into(),
            width,
            height,
            scale,
            origin_x,
            origin_y,
            primary: origin_x == 0 && origin_y == 0,
            adapter_index: 0,
            output_index: 0,
        }
    }

    #[test]
    fn logical_coordinates_scale_and_offset() {
        let m = monitor(3840, 2160, 2.0, 1920, 0);
        assert_eq!(logical_to_physical(&m, 0.0, 0.0), (1920.0, 0.0));
        assert_eq!(logical_to_physical(&m, 100.5, 50.0), (2121.0, 100.0));
        // Clamped to the monitor rectangle.
        assert_eq!(
            logical_to_physical(&m, 5000.0, -10.0),
            (1920.0 + 3839.0, 0.0)
        );
    }

    #[test]
    fn negative_origin_monitor_maps_correctly() {
        let m = monitor(1920, 1080, 1.25, -1920, -200);
        let (x, y) = logical_to_physical(&m, 800.0, 400.0);
        assert_eq!((x, y), (-1920.0 + 1000.0, -200.0 + 500.0));
    }

    #[test]
    fn normalizes_to_virtual_desktop_range() {
        let desk = VirtualDesktop {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        };
        assert_eq!(normalize_absolute(0.0, 0.0, desk), (0, 0));
        assert_eq!(normalize_absolute(1919.0, 1079.0, desk), (65535, 65535));
        let (cx, cy) = normalize_absolute(959.5, 539.5, desk);
        assert!(
            (cx - 32768).abs() <= 1 && (cy - 32768).abs() <= 1,
            "{cx} {cy}"
        );
    }

    #[test]
    fn normalizes_with_negative_virtual_origin() {
        // Left monitor at -1920, primary at 0: virtual desktop 3840 wide.
        let desk = VirtualDesktop {
            x: -1920,
            y: 0,
            width: 3840,
            height: 1080,
        };
        assert_eq!(normalize_absolute(-1920.0, 0.0, desk).0, 0);
        assert_eq!(normalize_absolute(1919.0, 0.0, desk).0, 65535);
        let (x, _) = normalize_absolute(0.0, 0.0, desk);
        assert_eq!(x, (1920.0_f64 * 65535.0 / 3839.0).round() as i32);
        // Out-of-range points clamp.
        assert_eq!(normalize_absolute(-5000.0, 5000.0, desk), (0, 65535));
    }

    #[test]
    fn degenerate_virtual_desktop_does_not_divide_by_zero() {
        let desk = VirtualDesktop {
            x: 0,
            y: 0,
            width: 0,
            height: 1,
        };
        assert_eq!(normalize_absolute(0.0, 0.0, desk), (0, 0));
    }

    #[test]
    fn discrete_scroll_uses_wheel_delta_and_flips_vertical() {
        assert_eq!(
            wheel_delta(Axis::Vertical, 10.0, Some(1), false),
            Some(-120)
        );
        assert_eq!(
            wheel_delta(Axis::Vertical, -10.0, Some(-2), false),
            Some(240)
        );
        assert_eq!(
            wheel_delta(Axis::Horizontal, 10.0, Some(1), false),
            Some(120)
        );
        assert_eq!(
            wheel_delta(Axis::Horizontal, -10.0, Some(-1), false),
            Some(-120)
        );
    }

    #[test]
    fn continuous_scroll_scales_value() {
        assert_eq!(wheel_delta(Axis::Vertical, 10.0, None, false), Some(-120));
        assert_eq!(wheel_delta(Axis::Vertical, 2.5, None, false), Some(-30));
        assert_eq!(wheel_delta(Axis::Horizontal, -1.0, None, false), Some(-12));
        // Discrete zero falls back to the continuous value.
        assert_eq!(wheel_delta(Axis::Horizontal, 5.0, Some(0), false), Some(60));
    }

    #[test]
    fn axis_stop_and_tiny_deltas_are_ignored() {
        assert_eq!(wheel_delta(Axis::Vertical, 0.0, None, true), None);
        assert_eq!(wheel_delta(Axis::Vertical, 0.01, None, false), None);
        // A stop event that still carries motion is honoured.
        assert_eq!(wheel_delta(Axis::Vertical, 10.0, None, true), Some(-120));
    }
}
