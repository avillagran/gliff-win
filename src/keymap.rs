//! Mapping between Linux evdev keycodes/mouse buttons (sent by the Gliff
//! client) and Windows PS/2 Set 1 scan codes / virtual buttons.

#![cfg_attr(not(windows), allow(dead_code))]

/// A Windows keyboard target for `SendInput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinKey {
    /// Hardware scan code (PS/2 Set 1) with optional `KEYEVENTF_EXTENDEDKEY`.
    Scan { code: u16, extended: bool },
    /// Virtual-key fallback for keys without a clean 1-byte Set 1 scancode
    /// (e.g. Pause, multimedia keys).
    Vk(u16),
}

/// Mouse button decoded from Linux evdev `BTN_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// Convert a Linux evdev `BTN_*` code into a [`MouseButton`].
pub fn evdev_to_mouse_button(button: u32) -> Option<MouseButton> {
    match button {
        0x110 => Some(MouseButton::Left),   // BTN_LEFT
        0x111 => Some(MouseButton::Right),  // BTN_RIGHT
        0x112 => Some(MouseButton::Middle), // BTN_MIDDLE
        0x113 => Some(MouseButton::X1),     // BTN_SIDE (Back)
        0x114 => Some(MouseButton::X2),     // BTN_EXTRA (Forward)
        _ => None,
    }
}

/// Convert a Linux evdev keycode (`KEY_*` from `<linux/input-event-codes.h>`)
/// to a Windows scan code or virtual key.
pub fn evdev_to_win_key(keycode: u32) -> Option<WinKey> {
    let scan = |code: u16| {
        Some(WinKey::Scan {
            code,
            extended: false,
        })
    };
    let ext = |code: u16| {
        Some(WinKey::Scan {
            code,
            extended: true,
        })
    };
    let vk = |code: u16| Some(WinKey::Vk(code));

    match keycode {
        // 1..=68: KEY_ESC through KEY_F10 match PS/2 Set 1 1:1.
        1..=68 => scan(keycode as u16),
        // KEY_NUMLOCK needs EXTENDEDKEY in Windows SendInput so it doesn't act as Pause.
        69 => ext(0x45),
        // KEY_SCROLLLOCK through KEY_KPDOT (70..=83) match PS/2 Set 1 1:1.
        70..=83 => scan(keycode as u16),
        // KEY_102ND (ISO < > | key next to Left Shift)
        86 => scan(0x56),
        // KEY_F11, KEY_F12
        87 => scan(0x57),
        88 => scan(0x58),
        // KEY_RO, KEY_KATAKANA, KEY_HIRAGANA, KEY_HENKAN, KEY_KATAKANAHIRAGANA, KEY_MUHENKAN
        89 => scan(0x73),
        92 => scan(0x79),
        93 => scan(0x70),
        94 => scan(0x7B),
        // Extended navigation, modifiers, and numpad operators.
        96 => ext(0x1C),  // KEY_KPENTER
        97 => ext(0x1D),  // KEY_RIGHTCTRL
        98 => ext(0x35),  // KEY_KPSLASH
        99 => ext(0x37),  // KEY_SYSRQ / PrintScreen
        100 => ext(0x38), // KEY_RIGHTALT (AltGr)
        102 => ext(0x47), // KEY_HOME
        103 => ext(0x48), // KEY_UP
        104 => ext(0x49), // KEY_PAGEUP
        105 => ext(0x4B), // KEY_LEFT
        106 => ext(0x4D), // KEY_RIGHT
        107 => ext(0x4F), // KEY_END
        108 => ext(0x50), // KEY_DOWN
        109 => ext(0x51), // KEY_PAGEDOWN
        110 => ext(0x52), // KEY_INSERT
        111 => ext(0x53), // KEY_DELETE
        // Media & volume (Win32 VK_VOLUME_* / VK_MEDIA_*)
        113 => vk(0xAD),   // KEY_MUTE -> VK_VOLUME_MUTE
        114 => vk(0xAE),   // KEY_VOLUMEDOWN -> VK_VOLUME_DOWN
        115 => vk(0xAF),   // KEY_VOLUMEUP -> VK_VOLUME_UP
        117 => scan(0x59), // KEY_KPEQUAL
        119 => vk(0x13),   // KEY_PAUSE -> VK_PAUSE
        121 => scan(0x7E), // KEY_KPCOMMA
        124 => scan(0x7D), // KEY_YEN
        125 => ext(0x5B),  // KEY_LEFTMETA (Left Win)
        126 => ext(0x5C),  // KEY_RIGHTMETA (Right Win)
        127 => ext(0x5D),  // KEY_COMPOSE (Menu / Apps)
        163 => vk(0xB0),   // KEY_NEXTSONG -> VK_MEDIA_NEXT_TRACK
        164 => vk(0xB3),   // KEY_PLAYPAUSE -> VK_MEDIA_PLAY_PAUSE
        165 => vk(0xB1),   // KEY_PREVIOUSSONG -> VK_MEDIA_PREV_TRACK
        166 => vk(0xB2),   // KEY_STOPCD -> VK_MEDIA_STOP
        // F13..=F24
        183 => scan(0x64),
        184 => scan(0x65),
        185 => scan(0x66),
        186 => scan(0x67),
        187 => scan(0x68),
        188 => scan(0x69),
        189 => scan(0x6A),
        190 => scan(0x6B),
        191 => scan(0x6C),
        192 => scan(0x6D),
        193 => scan(0x6E),
        194 => scan(0x76),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_keys_and_modifiers() {
        assert_eq!(
            evdev_to_win_key(1),
            Some(WinKey::Scan {
                code: 0x01,
                extended: false
            })
        ); // ESC
        assert_eq!(
            evdev_to_win_key(30),
            Some(WinKey::Scan {
                code: 0x1E,
                extended: false
            })
        ); // A
        assert_eq!(
            evdev_to_win_key(28),
            Some(WinKey::Scan {
                code: 0x1C,
                extended: false
            })
        ); // Enter
        assert_eq!(
            evdev_to_win_key(29),
            Some(WinKey::Scan {
                code: 0x1D,
                extended: false
            })
        ); // LCtrl
        assert_eq!(
            evdev_to_win_key(97),
            Some(WinKey::Scan {
                code: 0x1D,
                extended: true
            })
        ); // RCtrl
        assert_eq!(
            evdev_to_win_key(100),
            Some(WinKey::Scan {
                code: 0x38,
                extended: true
            })
        ); // RAlt
        assert_eq!(
            evdev_to_win_key(103),
            Some(WinKey::Scan {
                code: 0x48,
                extended: true
            })
        ); // Up
        assert_eq!(
            evdev_to_win_key(125),
            Some(WinKey::Scan {
                code: 0x5B,
                extended: true
            })
        ); // LWin
        assert_eq!(
            evdev_to_win_key(86),
            Some(WinKey::Scan {
                code: 0x56,
                extended: false
            })
        ); // ISO <>
        assert_eq!(
            evdev_to_win_key(87),
            Some(WinKey::Scan {
                code: 0x57,
                extended: false
            })
        ); // F11
        assert_eq!(
            evdev_to_win_key(88),
            Some(WinKey::Scan {
                code: 0x58,
                extended: false
            })
        ); // F12
        assert_eq!(evdev_to_win_key(9999), None);
    }

    #[test]
    fn maps_mouse_buttons() {
        assert_eq!(evdev_to_mouse_button(0x110), Some(MouseButton::Left));
        assert_eq!(evdev_to_mouse_button(0x111), Some(MouseButton::Right));
        assert_eq!(evdev_to_mouse_button(0x112), Some(MouseButton::Middle));
        assert_eq!(evdev_to_mouse_button(0x113), Some(MouseButton::X1));
        assert_eq!(evdev_to_mouse_button(0x114), Some(MouseButton::X2));
        assert_eq!(evdev_to_mouse_button(0), None);
    }
}
