// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es
//          Adolfo Gómez, dkmaster at dkmon dot com

//! Set 1 scancodes (with the `0xE0` extended flag) to Linux evdev key codes,
//! the values `NotifyKeyboardKeycode` takes. Only key positions are mapped:
//! the compositor applies its own XKB layout, as `SendInput` does on Windows.

const KEY_SYSRQ: i32 = 99;

/// XKB names for the keymaps the agent compiles (the virtual keyboard's
/// uploaded keymap) and for the session layout the runner applies. The
/// remote layout belongs to the golden image: the admin sets it with
/// `localectl set-x11-keymap` (Debian stores it in /etc/default/keyboard),
/// and the scancodes the client sends are interpreted with it. The
/// `XKB_DEFAULT_*` environment variables win over the file, and "us" is the
/// final fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XkbNames {
    /// XKB rules set ("evdev").
    pub rules: String,
    /// Keyboard model ("pc105").
    pub model: String,
    /// Layout name ("es", "us", "de", …).
    pub layout: String,
    /// Layout variant, or empty for none.
    pub variant: String,
    /// XKB options, or empty for none.
    pub options: String,
}

/// The system's XKB names: environment first, /etc/default/keyboard next.
#[must_use]
pub fn system_names() -> XkbNames {
    let file = std::fs::read_to_string("/etc/default/keyboard").unwrap_or_default();
    names_from(&file, |key| std::env::var(key).ok())
}

fn names_from(file: &str, env: impl Fn(&str) -> Option<String>) -> XkbNames {
    let file_value = |key: &str| {
        file.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| name.trim() == key)
            .and_then(|(_, value)| {
                let value = value.trim().trim_matches('"');
                (!value.is_empty()).then(|| value.to_string())
            })
    };
    let pick = |env_key: &str, file_key: &str, fallback: &str| {
        env(env_key)
            .filter(|value| !value.is_empty())
            .or_else(|| file_value(file_key))
            .unwrap_or_else(|| fallback.to_string())
    };
    XkbNames {
        rules: pick("XKB_DEFAULT_RULES", "XKBRULES", "evdev"),
        model: pick("XKB_DEFAULT_MODEL", "XKBMODEL", "pc105"),
        layout: pick("XKB_DEFAULT_LAYOUT", "XKBLAYOUT", "us"),
        variant: pick("XKB_DEFAULT_VARIANT", "XKBVARIANT", ""),
        options: pick("XKB_DEFAULT_OPTIONS", "XKBOPTIONS", ""),
    }
}

/// evdev code of a Set 1 scancode, or `None` when the key has no mapping.
#[must_use]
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
    use super::{evdev_keycode, names_from};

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

    #[test]
    fn the_system_names_come_from_the_keyboard_file() {
        let file = "# comment\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"es\"\nXKBVARIANT=\"\"\nBACKSPACE=\"guess\"\n";
        let names = names_from(file, |_| None);
        assert_eq!(names.model, "pc105");
        assert_eq!(names.layout, "es");
        assert_eq!(names.variant, "");
        assert_eq!(names.rules, "evdev");
    }

    #[test]
    fn the_environment_wins_over_the_keyboard_file() {
        let file = "XKBLAYOUT=\"es\"\n";
        let names = names_from(file, |key| {
            (key == "XKB_DEFAULT_LAYOUT").then(|| "de".to_string())
        });
        assert_eq!(names.layout, "de");
        // An empty environment value does not override the file.
        let names = names_from(file, |key| (key == "XKB_DEFAULT_LAYOUT").then(String::new));
        assert_eq!(names.layout, "es");
    }

    #[test]
    fn without_file_or_environment_the_layout_is_us() {
        let names = names_from("", |_| None);
        assert_eq!(names.layout, "us");
    }
}
