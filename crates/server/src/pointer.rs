// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Pointer and wheel translation from protocol units to portal units.

#[cfg(any(feature = "wayland", test))]
use protocol::PointerButton;

/// Portal vertical steps are positive for scroll down; the protocol wheel is
/// positive for up.
const VERTICAL_SIGN: i32 = -1;

/// evdev `BTN_*` code of a protocol pointer button.
#[cfg(any(feature = "wayland", test))]
pub fn evdev_button(button: PointerButton) -> i32 {
    match button {
        PointerButton::Left => 0x110,   // BTN_LEFT
        PointerButton::Right => 0x111,  // BTN_RIGHT
        PointerButton::Middle => 0x112, // BTN_MIDDLE
        PointerButton::X1 => 0x113,     // BTN_SIDE (back)
        PointerButton::X2 => 0x114,     // BTN_EXTRA (forward)
    }
}

/// Maps a coordinate normalized to `0..=65535` over the whole desktop onto a
/// logical position of an axis `extent` units long; 65535 is the last unit.
pub fn normalized_to_logical(value: u16, extent: u32) -> f64 {
    if extent <= 1 {
        return 0.0;
    }
    let last = f64::from(extent - 1);
    (f64::from(value) * last / 65535.0).clamp(0.0, last)
}

/// Vertical scroll steps for a protocol wheel delta (positive = up).
pub fn vertical_steps(delta: i16) -> i32 {
    VERTICAL_SIGN * i32::from(delta)
}

/// Horizontal scroll steps for a protocol wheel delta (positive = right).
pub fn horizontal_steps(delta: i16) -> i32 {
    i32::from(delta)
}

/// One wheel notch in protocol delta units.
pub const WHEEL_NOTCH: i32 = 120;

/// Turns signed steps (120 per notch) into discrete clicks for APIs such as
/// the portal's `NotifyPointerAxisDiscrete`, which count clicks, not deltas.
/// Sub-notch remainders (trackpads) accumulate across calls.
pub fn discrete_clicks(remainder: &mut i32, steps: i32) -> i32 {
    let total = *remainder + steps;
    let clicks = total / WHEEL_NOTCH;
    *remainder = total % WHEEL_NOTCH;
    clicks
}

#[cfg(test)]
mod tests {
    use super::{evdev_button, horizontal_steps, normalized_to_logical, vertical_steps};
    use protocol::PointerButton;

    #[test]
    fn buttons_map_to_evdev_button_codes() {
        assert_eq!(evdev_button(PointerButton::Left), 272);
        assert_eq!(evdev_button(PointerButton::Right), 273);
        assert_eq!(evdev_button(PointerButton::Middle), 274);
        assert_eq!(evdev_button(PointerButton::X1), 275);
        assert_eq!(evdev_button(PointerButton::X2), 276);
    }

    #[test]
    fn normalized_edges_hit_first_and_last_unit() {
        assert_eq!(normalized_to_logical(0, 1920), 0.0);
        assert_eq!(normalized_to_logical(65535, 1920), 1919.0);
    }

    #[test]
    fn normalized_midpoint_is_proportional() {
        let mid = normalized_to_logical(32768, 1920);
        assert!((mid - 959.5).abs() < 0.5, "mid = {mid}");
    }

    #[test]
    fn single_unit_axis_is_zero() {
        assert_eq!(normalized_to_logical(65535, 1), 0.0);
        assert_eq!(normalized_to_logical(65535, 0), 0.0);
    }

    #[test]
    fn wheel_up_is_negative_vertical_steps() {
        assert_eq!(vertical_steps(120), -120);
        assert_eq!(vertical_steps(-120), 120);
    }

    #[test]
    fn wheel_right_is_positive_horizontal_steps() {
        assert_eq!(horizontal_steps(1), 1);
        assert_eq!(horizontal_steps(-3), -3);
    }

    #[test]
    fn discrete_clicks_accumulate_sub_notch_deltas() {
        let mut remainder = 0;
        assert_eq!(super::discrete_clicks(&mut remainder, 120), 1);
        assert_eq!(super::discrete_clicks(&mut remainder, 60), 0);
        assert_eq!(super::discrete_clicks(&mut remainder, 60), 1);
        assert_eq!(super::discrete_clicks(&mut remainder, -150), -1);
        assert_eq!(super::discrete_clicks(&mut remainder, -150), -1);
        assert_eq!(remainder, -60);
    }
}
