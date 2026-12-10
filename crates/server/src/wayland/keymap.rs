// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Set 1 scancodes (with the `0xE0` extended flag) to Linux evdev key codes,
//! the values `NotifyKeyboardKeycode` takes. Only key positions are mapped:
//! the compositor applies its own XKB layout, as `SendInput` does on Windows.

const KEY_SYSRQ: i32 = 99;

/// evdev code of a Set 1 scancode, or `None` when the key has no mapping.
pub fn evdev_keycode(scancode: u16, extended: bool) -> Option<i32> {
    if extended {
        extended_keycode(scancode)
    } else {
        plain_keycode(scancode)
    }
}

/// Set 1 codes `0x01..=0x58` carry the evdev code of the same key, except
/// `0x54` (Alt+Print Screen), which is `KEY_SYSRQ`.
fn plain_keycode(scancode: u16) -> Option<i32> {
    match scancode {
        0x54 => Some(KEY_SYSRQ),
        0x01..=0x58 => Some(i32::from(scancode)),
        _ => None,
    }
}

fn extended_keycode(scancode: u16) -> Option<i32> {
    let code = match scancode {
        0x10 => 165, // KEY_PREVIOUSSONG
        0x19 => 163, // KEY_NEXTSONG
        0x1C => 96,  // KEY_KPENTER
        0x1D => 97,  // KEY_RIGHTCTRL
        0x20 => 113, // KEY_MUTE
        0x22 => 164, // KEY_PLAYPAUSE
        0x24 => 166, // KEY_STOPCD
        0x2E => 114, // KEY_VOLUMEDOWN
        0x30 => 115, // KEY_VOLUMEUP
        0x35 => 98,  // KEY_KPSLASH
        0x37 => KEY_SYSRQ,
        0x38 => 100, // KEY_RIGHTALT
        0x47 => 102, // KEY_HOME
        0x48 => 103, // KEY_UP
        0x49 => 104, // KEY_PAGEUP
        0x4B => 105, // KEY_LEFT
        0x4D => 106, // KEY_RIGHT
        0x4F => 107, // KEY_END
        0x50 => 108, // KEY_DOWN
        0x51 => 109, // KEY_PAGEDOWN
        0x52 => 110, // KEY_INSERT
        0x53 => 111, // KEY_DELETE
        0x5B => 125, // KEY_LEFTMETA
        0x5C => 126, // KEY_RIGHTMETA
        0x5D => 127, // KEY_COMPOSE (context menu)
        0x5E => 116, // KEY_POWER
        0x5F => 142, // KEY_SLEEP
        0x63 => 143, // KEY_WAKEUP
        _ => return None,
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::evdev_keycode;

    #[test]
    fn plain_keys_carry_their_evdev_code() {
        assert_eq!(evdev_keycode(0x01, false), Some(1)); // KEY_ESC
        assert_eq!(evdev_keycode(0x1C, false), Some(28)); // KEY_ENTER
        assert_eq!(evdev_keycode(0x1E, false), Some(30)); // KEY_A
        assert_eq!(evdev_keycode(0x2A, false), Some(42)); // KEY_LEFTSHIFT
        assert_eq!(evdev_keycode(0x47, false), Some(71)); // KEY_KP7
        assert_eq!(evdev_keycode(0x58, false), Some(88)); // KEY_F12
    }

    #[test]
    fn alt_print_screen_is_sysrq() {
        assert_eq!(evdev_keycode(0x54, false), Some(99));
    }

    #[test]
    fn extended_keys_do_not_fall_back_to_their_plain_twin() {
        assert_eq!(evdev_keycode(0x1D, true), Some(97)); // KEY_RIGHTCTRL, not 29
        assert_eq!(evdev_keycode(0x1C, true), Some(96)); // KEY_KPENTER, not 28
        assert_eq!(evdev_keycode(0x48, true), Some(103)); // KEY_UP
        assert_eq!(evdev_keycode(0x53, true), Some(111)); // KEY_DELETE
        assert_eq!(evdev_keycode(0x5B, true), Some(125)); // KEY_LEFTMETA
    }

    #[test]
    fn codes_without_a_mapping_are_none() {
        assert_eq!(evdev_keycode(0x00, false), None);
        assert_eq!(evdev_keycode(0x59, false), None);
        assert_eq!(evdev_keycode(0x7F, true), None);
    }
}
