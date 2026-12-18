// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Test client for the uds-rp protocol.
//!
//! Minimal development binary to exercise the framework end to end
//! (direct connection, no gateway). It is the reference *consumer* of the
//! `client` crate event/command API (§15.3): the session (connection,
//! decoding, A/V sync, audio, mic, probing) runs on its own task, and this
//! binary only renders damage rects from the shared framebuffer into a
//! minifb window, paints the remote cursor locally, and forwards window
//! input as `ClientCommand`s. `--headless` validates the pipeline without
//! a GUI.
//!
//! Usage: `testclient --key <hex64> --ticket <hex96> [--addr host:port]
//!                     [--headless] [--max-frames N] [--no-audio]
//!                     [--mic] [--mic-test-tone FREQ]`

use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use client::mic::MicMode;
use client::{ClientCommand, ClientConfig, ClientEvent, CommandSender, Displays, Rect, Session};
use protocol::{self, InputMessage, PointerButton};
use tracing::{info, warn};

// CLI flags are plain booleans by nature.
#[allow(clippy::struct_excessive_bools)]
struct Args {
    addr: std::net::SocketAddr,
    key: [u8; 32],
    ticket: [u8; protocol::TICKET_LENGTH],
    headless: bool,
    max_frames: Option<u64>,
    /// Scripted input sequence for E2E tests (§10): sends moves, clicks and
    /// keys on a fixed schedule, independent of the local windowing system.
    selftest_input: bool,
    /// Audio playback (§9); disabled with `--no-audio`.
    audio: bool,
    /// Lab aid: `--audio-dump PATH` writes decoded audio as raw s16le PCM.
    audio_dump: Option<std::path::PathBuf>,
    /// Lab aid: `--frame-dump PATH` rewrites PATH with a PPM (P6) snapshot
    /// of the display-0 framebuffer every ~60 frames.
    frame_dump: Option<std::path::PathBuf>,
    /// Mic capture (§9.2): off by default, `--mic` captures the default
    /// input device, `--mic-test-tone FREQ` sends a synthetic sine instead.
    mic: MicMode,
    /// Privacy screen (M7): `--privacy` asks the server to hide the
    /// physical console behind the branded lock overlay.
    privacy: bool,
    /// Preferred resolution sent in the HELLO (§18.37), `--resolution WxH`;
    /// `(0, 0)` means no preference.
    pref_resolution: (u16, u16),
    /// Clipboard sync (M8); disabled with `--no-clipboard`.
    clipboard: bool,
    /// Lab aid: `--selftest-clipboard TEXT` announces TEXT as the local
    /// clipboard once, ~3 s into the session (E2E without a desktop).
    selftest_clipboard: Option<String>,
    /// Storage (M8): `--upload PATH` sends PATH to the server spool ~2 s
    /// into the session.
    upload: Option<std::path::PathBuf>,
    /// Storage (M8): `--download NAME` pulls NAME from the server spool
    /// into the current directory ~2 s into the session.
    download: Option<String>,
    /// Storage (M8): `--storage-list` requests the spool listing ~2 s in.
    storage_list: bool,
    /// Lab aid: `--selftest-resize WxH` sends one `DesktopResize` request
    /// ~4 s into the session (§18.37 E2E without a desktop).
    selftest_resize: Option<(u32, u32)>,
    /// Smartcard redirection (§17): `--smartcard` offers the channel in
    /// the HELLO and runs the request dispatcher against the local PC/SC.
    smartcard: bool,
    /// Webcam redirection (§18.57): `--webcam` offers the channel in the
    /// HELLO (set `UDSRP_CAM_MOCK=1` for a camera-less E2E).
    webcam: bool,
    /// Printer redirection (§18.57): `--printer-save DIR` accepts jobs and
    /// drops the received PDFs in DIR.
    printer_save: Option<std::path::PathBuf>,
    /// Console-conflict answer (§18.53): `--on-conflict take-over|deny`
    /// (default take-over, the consumer default).
    on_conflict_take_over: bool,
}

/// One scripted input action for `--selftest-input`.
struct SelfTest {
    start: Instant,
    sent: usize,
}

impl SelfTest {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            sent: 0,
        }
    }

    /// Fixed schedule: `(delay from start, message)`.
    fn schedule() -> Vec<(Duration, InputMessage)> {
        use InputMessage as I;
        // Fixed schedule: `(delay from start, message)`. Pointer positions
        // are normalized 0..=65535 (§18.37); the values below target roughly
        // the same spots as the old pixel schedule on a ~1680x1050 desktop.
        let mut v: Vec<(Duration, InputMessage)> = vec![
            (
                Duration::from_millis(2000),
                I::PointerMove {
                    display_id: 0,
                    x: 27306,
                    y: 24965,
                },
            ),
            (
                Duration::from_millis(2500),
                I::PointerButton {
                    button: PointerButton::Left,
                    down: true,
                },
            ),
            (
                Duration::from_millis(2600),
                I::PointerButton {
                    button: PointerButton::Left,
                    down: false,
                },
            ),
            (
                Duration::from_millis(4000),
                I::PointerMove {
                    display_id: 0,
                    x: 1755,
                    y: 2871,
                },
            ),
            (
                Duration::from_millis(4500),
                I::PointerButton {
                    button: PointerButton::Left,
                    down: true,
                },
            ),
            (
                Duration::from_millis(4600),
                I::PointerButton {
                    button: PointerButton::Left,
                    down: false,
                },
            ),
            (
                Duration::from_millis(8000),
                I::PointerMove {
                    display_id: 0,
                    x: 27306,
                    y: 24965,
                },
            ),
            (
                Duration::from_millis(8500),
                I::PointerButton {
                    button: PointerButton::Right,
                    down: true,
                },
            ),
            (
                Duration::from_millis(8600),
                I::PointerButton {
                    button: PointerButton::Right,
                    down: false,
                },
            ),
        ];
        // "test" (Set 1: t=0x14, e=0x12, s=0x1F) typed at t=10s.
        for (i, sc) in [0x14u16, 0x12, 0x1F, 0x14].iter().enumerate() {
            let base = Duration::from_millis(10_000 + 200 * i as u64);
            v.push((
                base,
                I::Key {
                    down: true,
                    scancode: *sc,
                    extended: false,
                },
            ));
            v.push((
                base + Duration::from_millis(100),
                I::Key {
                    down: false,
                    scancode: *sc,
                    extended: false,
                },
            ));
        }
        v
    }

    /// Messages due at this tick (each returned once).
    fn due(&mut self) -> Vec<InputMessage> {
        let sched = Self::schedule();
        let now = self.start.elapsed();
        let mut out = Vec::new();
        while self.sent < sched.len() && sched[self.sent].0 <= now {
            out.push(sched[self.sent].1);
            self.sent += 1;
        }
        out
    }
}

// One arm per flag; the CLI surface is the structure.
#[allow(clippy::too_many_lines)]
fn parse_args() -> Result<Args> {
    let mut args = Args {
        addr: "127.0.0.1:19790".parse().expect("valid default"),
        key: [0; 32],
        ticket: [0; protocol::TICKET_LENGTH],
        headless: false,
        max_frames: None,
        selftest_input: false,
        audio: true,
        audio_dump: None,
        frame_dump: None,
        mic: MicMode::Off,
        privacy: false,
        pref_resolution: (0, 0),
        clipboard: true,
        selftest_clipboard: None,
        upload: None,
        download: None,
        storage_list: false,
        selftest_resize: None,
        smartcard: false,
        webcam: false,
        printer_save: None,
        on_conflict_take_over: true,
    };
    let mut key_seen = false;
    let mut ticket_seen = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        if arg == "--headless" {
            args.headless = true;
            continue;
        }
        if arg == "--selftest-input" {
            args.selftest_input = true;
            continue;
        }
        if arg == "--no-audio" {
            args.audio = false;
            continue;
        }
        if arg == "--mic" {
            args.mic = MicMode::Device;
            continue;
        }
        if arg == "--privacy" {
            args.privacy = true;
            continue;
        }
        if arg == "--no-clipboard" {
            args.clipboard = false;
            continue;
        }
        if arg == "--storage-list" {
            args.storage_list = true;
            continue;
        }
        if arg == "--smartcard" {
            args.smartcard = true;
            continue;
        }
        if arg == "--webcam" {
            args.webcam = true;
            continue;
        }
        let value = it.next().context(format!("missing value for {arg}"))?;
        match arg.as_str() {
            "--addr" => args.addr = value.parse().context("bad --addr")?,
            "--resolution" => {
                let (w, h) = value
                    .split_once(['x', 'X'])
                    .context("bad --resolution (WxH)")?;
                args.pref_resolution = (
                    w.trim().parse().context("bad --resolution width")?,
                    h.trim().parse().context("bad --resolution height")?,
                );
            }
            "--key" => {
                args.key = protocol::hex::decode(&value)?;
                key_seen = true;
            }
            "--ticket" => {
                args.ticket = protocol::hex::decode(&value)?;
                ticket_seen = true;
            }
            "--max-frames" => args.max_frames = Some(value.parse().context("bad --max-frames")?),
            "--audio-dump" => args.audio_dump = Some(value.into()),
            "--frame-dump" => args.frame_dump = Some(value.into()),
            "--mic-test-tone" => {
                args.mic = MicMode::Tone(value.parse().context("bad --mic-test-tone")?);
            }
            "--selftest-clipboard" => args.selftest_clipboard = Some(value),
            "--selftest-resize" => {
                let (w, h) = value
                    .split_once(['x', 'X'])
                    .context("bad --selftest-resize (WxH)")?;
                args.selftest_resize = Some((
                    w.trim().parse().context("bad --selftest-resize width")?,
                    h.trim().parse().context("bad --selftest-resize height")?,
                ));
            }
            "--upload" => args.upload = Some(value.into()),
            "--printer-save" => args.printer_save = Some(value.into()),
            "--download" => args.download = Some(value),
            "--on-conflict" => {
                args.on_conflict_take_over = match value.as_str() {
                    "take-over" => true,
                    "deny" => false,
                    other => bail!("bad --on-conflict value: {other} (take-over|deny)"),
                };
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    if !key_seen || !ticket_seen {
        bail!("--key <hex64> and --ticket <hex96> are required");
    }
    Ok(args)
}

/// Announces local clipboard text to the session (channels watcher
/// callback → session command). Echo suppression lives in the handle.
struct ClipboardAnnounce {
    commands: CommandSender,
}

impl channels::clipboard::ClipboardCallback for ClipboardAnnounce {
    fn text_available(&self, text: String) {
        info!(len = text.len(), "local clipboard changed");
        let _ = self
            .commands
            .try_send(ClientCommand::ClipboardChanged(text));
    }
}

/// Last cursor state received from the server (§10): the client paints the
/// cursor locally at the pointer position it injects.
struct ClientCursor {
    visible: bool,
    shape: Option<CursorShape>,
}

/// One cursor shape in RGBA (as delivered by `ClientEvent::CursorShape`).
struct CursorShape {
    width: u16,
    height: u16,
    hot_x: u16,
    hot_y: u16,
    rgba: Vec<u8>,
    #[expect(dead_code, reason = "the terminal renderer only uses the RGBA")]
    xor_mask: Vec<u8>,
}

impl ClientCursor {
    fn new() -> Self {
        Self {
            visible: true,
            shape: None,
        }
    }
}

/// Alpha-blends the cursor shape over `pixels` (`0x00RRGGBB`, minifb format)
/// with its top-left at `(x, y)` in frame coordinates (hotspot already
/// subtracted by the caller). Pure: unit-tested without a window.
// Bitmap blits mix signed cursor coords with unsigned frame indices; cursor
// dims are ≤ MAX_CURSOR_DIM and frames ≤ 2^31 px, so the casts cannot lose
// information. Short names follow the x/y pixel-loop convention.
#[allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss // dy/dx are bounds-checked before indexing
)]
fn overlay_cursor(
    pixels: &mut [u32],
    frame_w: usize,
    frame_h: usize,
    shape: &CursorShape,
    x: i32,
    y: i32,
) {
    let (sw, sh) = (usize::from(shape.width), usize::from(shape.height));
    for sy in 0..sh {
        let dy = y + sy as i32;
        if dy < 0 || dy >= frame_h as i32 {
            continue;
        }
        for sx in 0..sw {
            let dx = x + sx as i32;
            if dx < 0 || dx >= frame_w as i32 {
                continue;
            }
            let p = (sy * sw + sx) * 4;
            let (r, g, b, a) = (
                u32::from(shape.rgba[p]),
                u32::from(shape.rgba[p + 1]),
                u32::from(shape.rgba[p + 2]),
                u32::from(shape.rgba[p + 3]),
            );
            if a == 0 {
                continue;
            }
            let dst = &mut pixels[dy as usize * frame_w + dx as usize];
            let (dr, dg, db) = ((*dst >> 16) & 0xFF, (*dst >> 8) & 0xFF, *dst & 0xFF);
            let blend = |s: u32, d: u32| (s * a + d * (255 - a)) / 255;
            *dst = (blend(r, dr) << 16) | (blend(g, dg) << 8) | blend(b, db);
        }
    }
}

/// minifb renderer for display 0 (multi-monitor arrives later, §8.3): keeps
/// the window and a persistent `0x00RRGGBB` pixel buffer that damage rects
/// are copied into.
struct Gui {
    window: Option<minifb::Window>,
    pixels: Vec<u32>,
    /// Size of the display-0 framebuffer (for window→display coord mapping).
    frame_size: (u32, u32),
    headless: bool,
}

impl Gui {
    fn new(headless: bool) -> Self {
        Self {
            window: None,
            pixels: Vec::new(),
            frame_size: (0, 0),
            headless,
        }
    }

    /// Pumps window events without presenting a frame. Required when the
    /// desktop is static (no frames flowing): minifb only processes X events
    /// during `update*` calls, and input polling depends on them (§10).
    fn pump_events(&mut self) {
        if let Some(window) = &mut self.window {
            window.update();
        }
    }

    /// True while the window is open and Escape is not pressed (always true
    /// headless).
    fn alive(&mut self) -> bool {
        match &mut self.window {
            Some(window) => window.is_open() && !window.is_key_down(minifb::Key::Escape),
            None => true,
        }
    }

    /// Copies the dirty rects of display 0 from the shared framebuffer into
    /// the window buffer and presents, with the cursor overlaid at the local
    /// pointer position (§10). No-op headless beyond bookkeeping.
    fn render(&mut self, displays: &Displays, rects: &[Rect], cursor: &ClientCursor) -> Result<()> {
        let Some(display) = displays.get(0) else {
            return Ok(());
        };
        let (w, h) = {
            let guard = display
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.width(), guard.height())
        };
        if w == 0 || h == 0 {
            return Ok(());
        }
        self.frame_size = (w, h);
        if self.headless {
            return Ok(());
        }
        let (w, h) = (w as usize, h as usize);
        if self.window.is_none() {
            let window =
                minifb::Window::new("uds-rp testclient", w, h, minifb::WindowOptions::default())
                    .context("window creation")?;
            self.window = Some(window);
        }
        self.pixels.resize(w * h, 0);
        {
            let guard = display
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let fb = guard.pixels();
            for rect in rects {
                blit_rect(fb, w, h, *rect, &mut self.pixels);
            }
        }
        // Local cursor rendering (§10): painted at the local pointer
        // position, which is what we inject into the remote session.
        let window = self.window.as_mut().expect("just created");
        if cursor.visible
            && let Some(shape) = &cursor.shape
            && let Some((mx, my)) = window.get_mouse_pos(minifb::MouseMode::Clamp)
        {
            let (ww, wh) = window.get_size();
            if ww > 0 && wh > 0 {
                #[allow(clippy::cast_precision_loss)] // pixel dims fit in f32
                let (wf, hf, wwf, whf) = (w as f32, h as f32, ww as f32, wh as f32);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let (fx, fy) = (
                    (mx * wf / wwf) as i32 - i32::from(shape.hot_x),
                    (my * hf / whf) as i32 - i32::from(shape.hot_y),
                );
                overlay_cursor(&mut self.pixels, w, h, shape, fx, fy);
            }
        }
        window
            .update_with_buffer(&self.pixels, w, h)
            .context("render")?;
        Ok(())
    }
}

/// Copies one damage rect from the tight-BGRA framebuffer into the minifb
/// `0x00RRGGBB` buffer, clipped to the frame.
// Pixel math mixes signed rect origins with unsigned frame indices; rects
// are bounds-checked before indexing. Short names follow the x/y
// pixel-loop convention.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::many_single_char_names
)]
fn blit_rect(fb: &[u8], w: usize, h: usize, rect: Rect, pixels: &mut [u32]) {
    let x0 = rect.x.max(0) as usize;
    let y0 = rect.y.max(0) as usize;
    let x1 = (rect.x.saturating_add(rect.w as i32)).max(0) as usize;
    let y1 = (rect.y.saturating_add(rect.h as i32)).max(0) as usize;
    let (x1, y1) = (x1.min(w), y1.min(h));
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    for row in y0..y1 {
        for col in x0..x1 {
            let p = (row * w + col) * 4;
            let (b, g, r) = (fb[p], fb[p + 1], fb[p + 2]);
            pixels[row * w + col] = u32::from_le_bytes([b, g, r, 0]);
        }
    }
}

/// Writes the display-0 framebuffer (tight BGRA) as a binary PPM (P6).
fn dump_frame_ppm(displays: &Displays, path: &std::path::Path) -> Result<()> {
    use std::io::Write as _;
    let Some(display) = displays.get(0) else {
        bail!("no display 0")
    };
    let guard = display
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (w, h) = (guard.width() as usize, guard.height() as usize);
    let fb = guard.pixels();
    let mut out = Vec::with_capacity(w * h * 3);
    for px in fb.as_chunks::<4>().0 {
        out.extend_from_slice(&[px[2], px[1], px[0]]); // BGRA → RGB
    }
    drop(guard);
    let mut file = std::fs::File::create(path)?;
    write!(file, "P6\n{w} {h}\n255\n")?;
    file.write_all(&out)?;
    Ok(())
}

/// Input event capture over the minifb window (§10): polls at ~125 Hz and
/// emits protocol messages for the diffs (moves, buttons, keys).
struct InputPoll {
    last_pos: Option<(u16, u16)>,
    buttons: [bool; 3],
    keys: Vec<minifb::Key>,
}

impl InputPoll {
    fn new() -> Self {
        Self {
            last_pos: None,
            buttons: [false; 3],
            keys: Vec::new(),
        }
    }

    /// Collects the input events since the last poll.
    fn poll(&mut self, gui: &Gui) -> Vec<InputMessage> {
        let mut out = Vec::new();
        let Some(window) = &gui.window else {
            return out;
        };
        let (fw, fh) = gui.frame_size;
        if fw == 0 || fh == 0 {
            return out;
        }
        // Pointer position, normalized to 0..=65535 over the window
        // (§18.37): the server maps it onto the whole desktop.
        if let Some((mx, my)) = window.get_mouse_pos(minifb::MouseMode::Clamp) {
            let (ww, wh) = window.get_size();
            // Screen sizes are tiny; f32 precision is more than enough here.
            #[allow(clippy::cast_precision_loss)]
            let (wwf, whf) = (ww.max(1) as f32, wh.max(1) as f32);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let pos = (
                (mx / wwf * 65535.0).clamp(0.0, 65535.0) as u16,
                (my / whf * 65535.0).clamp(0.0, 65535.0) as u16,
            );
            if self.last_pos != Some(pos) {
                self.last_pos = Some(pos);
                out.push(InputMessage::PointerMove {
                    display_id: 0,
                    x: pos.0,
                    y: pos.1,
                });
            }
        }
        // Buttons (minifb exposes left/right/middle only).
        for (i, btn) in [
            minifb::MouseButton::Left,
            minifb::MouseButton::Right,
            minifb::MouseButton::Middle,
        ]
        .iter()
        .enumerate()
        {
            let down = window.get_mouse_down(*btn);
            if down != self.buttons[i] {
                tracing::debug!(button = i, down, "pointer button change");
                self.buttons[i] = down;
                let button = match i {
                    0 => PointerButton::Left,
                    1 => PointerButton::Right,
                    _ => PointerButton::Middle,
                };
                out.push(InputMessage::PointerButton { button, down });
            }
        }
        // Keys: press/release diffs of the currently-pressed set.
        let pressed = window.get_keys();
        for key in &pressed {
            if !self.keys.contains(key)
                && let Some((scancode, extended)) = set1_scancode(*key)
            {
                out.push(InputMessage::Key {
                    down: true,
                    scancode,
                    extended,
                });
            }
        }
        for key in &self.keys {
            if !pressed.contains(key)
                && let Some((scancode, extended)) = set1_scancode(*key)
            {
                out.push(InputMessage::Key {
                    down: false,
                    scancode,
                    extended,
                });
            }
        }
        self.keys = pressed;
        out
    }
}

/// Maps a minifb key to a Set 1 scancode + extended (`0xE0`) flag (§10).
/// Unknown/unmapped keys return `None` (ignored by the PoC client).
// A flat key table is the readable form; the line count is the table.
#[allow(clippy::too_many_lines)]
fn set1_scancode(key: minifb::Key) -> Option<(u16, bool)> {
    use minifb::Key;
    let (code, ext) = match key {
        Key::Escape => (0x01, false),
        Key::Key1 => (0x02, false),
        Key::Key2 => (0x03, false),
        Key::Key3 => (0x04, false),
        Key::Key4 => (0x05, false),
        Key::Key5 => (0x06, false),
        Key::Key6 => (0x07, false),
        Key::Key7 => (0x08, false),
        Key::Key8 => (0x09, false),
        Key::Key9 => (0x0A, false),
        Key::Key0 => (0x0B, false),
        Key::Minus => (0x0C, false),
        Key::Equal => (0x0D, false),
        Key::Backspace => (0x0E, false),
        Key::Tab => (0x0F, false),
        Key::Q => (0x10, false),
        Key::W => (0x11, false),
        Key::E => (0x12, false),
        Key::R => (0x13, false),
        Key::T => (0x14, false),
        Key::Y => (0x15, false),
        Key::U => (0x16, false),
        Key::I => (0x17, false),
        Key::O => (0x18, false),
        Key::P => (0x19, false),
        Key::LeftBracket => (0x1A, false),
        Key::RightBracket => (0x1B, false),
        Key::Enter => (0x1C, false),
        Key::LeftCtrl => (0x1D, false),
        Key::A => (0x1E, false),
        Key::S => (0x1F, false),
        Key::D => (0x20, false),
        Key::F => (0x21, false),
        Key::G => (0x22, false),
        Key::H => (0x23, false),
        Key::J => (0x24, false),
        Key::K => (0x25, false),
        Key::L => (0x26, false),
        Key::Semicolon => (0x27, false),
        Key::Apostrophe => (0x28, false),
        Key::Backquote => (0x29, false),
        Key::LeftShift => (0x2A, false),
        Key::Backslash => (0x2B, false),
        Key::Z => (0x2C, false),
        Key::X => (0x2D, false),
        Key::C => (0x2E, false),
        Key::V => (0x2F, false),
        Key::B => (0x30, false),
        Key::N => (0x31, false),
        Key::M => (0x32, false),
        Key::Comma => (0x33, false),
        Key::Period => (0x34, false),
        Key::Slash => (0x35, false),
        Key::RightShift => (0x36, false),
        Key::NumPadAsterisk => (0x37, false),
        Key::LeftAlt => (0x38, false),
        Key::Space => (0x39, false),
        Key::CapsLock => (0x3A, false),
        Key::F1 => (0x3B, false),
        Key::F2 => (0x3C, false),
        Key::F3 => (0x3D, false),
        Key::F4 => (0x3E, false),
        Key::F5 => (0x3F, false),
        Key::F6 => (0x40, false),
        Key::F7 => (0x41, false),
        Key::F8 => (0x42, false),
        Key::F9 => (0x43, false),
        Key::F10 => (0x44, false),
        Key::NumLock => (0x45, false),
        Key::ScrollLock => (0x46, false),
        Key::NumPad7 => (0x47, false),
        Key::NumPad8 => (0x48, false),
        Key::NumPad9 => (0x49, false),
        Key::NumPadMinus => (0x4A, false),
        Key::NumPad4 => (0x4B, false),
        Key::NumPad5 => (0x4C, false),
        Key::NumPad6 => (0x4D, false),
        Key::NumPadPlus => (0x4E, false),
        Key::NumPad1 => (0x4F, false),
        Key::NumPad2 => (0x50, false),
        Key::NumPad3 => (0x51, false),
        Key::NumPad0 => (0x52, false),
        Key::NumPadDot => (0x53, false),
        Key::F11 => (0x57, false),
        Key::F12 => (0x58, false),
        // Extended keys (0xE0 prefix).
        Key::NumPadEnter => (0x1C, true),
        Key::RightCtrl => (0x1D, true),
        Key::NumPadSlash => (0x35, true),
        Key::RightAlt => (0x38, true),
        Key::Home => (0x47, true),
        Key::Up => (0x48, true),
        Key::PageUp => (0x49, true),
        Key::Left => (0x4B, true),
        Key::Right => (0x4D, true),
        Key::End => (0x4F, true),
        Key::Down => (0x50, true),
        Key::PageDown => (0x51, true),
        Key::Insert => (0x52, true),
        Key::Delete => (0x53, true),
        Key::LeftSuper => (0x5B, true),
        Key::RightSuper => (0x5C, true),
        _ => return None,
    };
    Some((code, ext))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("testclient: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Consumer loop (§15.3): the session runs on its own task; this loop
/// receives events, renders damage rects, and forwards window input as
/// commands until the session ends or the window closes.
// One match arm per event kind; the variants are the structure.
#[allow(clippy::too_many_lines)]
async fn run() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = parse_args()?;

    let config = ClientConfig {
        addr: args.addr,
        udp_port: None,
        ticket: args.ticket,
        key: args.key,
        audio: args.audio,
        audio_dump: args.audio_dump,
        mic: args.mic,
        privacy_screen: args.privacy,
        integrations: labclient::build_integrations(
            args.webcam,
            args.printer_save.clone(),
            matches!(args.mic, client::mic::MicMode::Device),
            args.audio,
            args.smartcard,
        ),
        pref_resolution: args.pref_resolution,
        credentials: None,
    };
    let (events_tx, events_rx) = flume::bounded(client::EVENT_CHANNEL_CAPACITY);
    let (session, commands, displays) = Session::new(config, events_tx);
    let session_task = tokio::spawn(session.run());

    let mut gui = Gui::new(args.headless);
    let mut cursor = ClientCursor::new();
    let mut input = InputPoll::new();
    let mut selftest = args.selftest_input.then(SelfTest::new);
    // Clipboard sync (M8): channels watcher owns the OS clipboard; the
    // selftest announces its text once, ~3 s in.
    let clipboard = if args.clipboard {
        channels::clipboard::ClipboardHandle::new()
            .and_then(|handle| {
                handle.start(std::sync::Arc::new(ClipboardAnnounce {
                    commands: commands.clone(),
                }))?;
                Ok(handle)
            })
            .map_err(|e| warn!("clipboard unavailable ({e}); clipboard sync disabled"))
            .ok()
    } else {
        None
    };
    let mut selftest_clip = args
        .selftest_clipboard
        .map(|text| (Instant::now() + Duration::from_secs(3), text));
    // Resize selftest (§18.37): one DesktopResize ~4 s into the session.
    let mut selftest_resize = args
        .selftest_resize
        .map(|size| (Instant::now() + Duration::from_secs(4), size));
    // Storage (M8): requested transfers fire once, ~2 s into the session;
    // the session is closed when all of them settled (E2E determinism).
    let storage_at = Instant::now() + Duration::from_secs(2);
    let mut storage_pending_actions =
        (args.upload.is_some() || args.download.is_some() || args.storage_list)
            .then_some(storage_at);
    let mut transfers_in_flight = 0u32;
    let transfers_requested = u32::from(args.upload.is_some()) + u32::from(args.download.is_some());
    // §18.53: fixed conflict answer from `--on-conflict` (default take-over).
    let on_conflict_take_over = args.on_conflict_take_over;
    let mut frames = 0u64;
    let start = Instant::now();
    let mut close_sent = false;
    let mut input_tick = tokio::time::interval(Duration::from_millis(8));
    loop {
        tokio::select! {
            event = events_rx.recv_async() => {
                let Ok(event) = event else {
                    info!("event channel closed");
                    break;
                };
                match event {
                    ClientEvent::Connected { udp } => info!(udp, "session connected"),
                    ClientEvent::Stats(snapshot) => tracing::debug!(?snapshot, "stats"),
                    ClientEvent::DisplayInfo { display_id, width, height, codec } => {
                        info!(display_id, width, height, ?codec, "display announced");
                    }
                    ClientEvent::FrameDirty { display_id, rects } => {
                        if display_id == 0 {
                            frames += 1;
                            if frames % 30 == 1 {
                                let elapsed = start.elapsed().as_secs_f64();
                                #[allow(clippy::cast_precision_loss)] // frame counts are tiny
                                let fps = frames as f64 / elapsed.max(0.001);
                                info!(frames, fps, "display");
                            }
                            if let Some(path) = &args.frame_dump
                            && frames % 60 == 1
                            && let Err(e) = dump_frame_ppm(&displays, path)
                        {
                            warn!("frame dump failed: {e}");
                        }
                        gui.render(&displays, &rects, &cursor)?;
                        }
                        if args.max_frames.is_some_and(|max| frames >= max) && !close_sent {
                            info!(frames, "done");
                            close_sent = true;
                            let _ = commands.try_send(ClientCommand::Close);
                        }
                    }
                    ClientEvent::CursorVisibility { visible } => {
                        info!(visible, "cursor visibility");
                        cursor.visible = visible;
                    }
                    ClientEvent::CursorShape { width, height, hot_x, hot_y, rgba, xor_mask } => {
                        info!(width, height, xor = xor_mask.len(), "cursor shape");
                        cursor.shape = Some(CursorShape { width, height, hot_x, hot_y, rgba, xor_mask });
                    }
                    ClientEvent::ClipboardData { text } => {
                        info!(len = text.len(), "remote clipboard data");
                        if let Some(handle) = &clipboard {
                            match handle.set_text(&text) {
                                Ok(()) => info!(len = text.len(), "remote clipboard applied locally"),
                                Err(e) => warn!("clipboard set failed: {e}"),
                            }
                        }
                    }
                    ClientEvent::StorageList { entries } => {
                        for (name, size) in &entries {
                            info!(name, size, "UDSRP-STORAGE-LIST");
                        }
                        info!(entries = entries.len(), "storage listing done");
                    }
                    ClientEvent::TransferDone { direction, name, bytes, .. } => {
                        match direction {
                            client::TransferDirection::Upload => {
                                info!(name, bytes, "UDSRP-UPLOAD-OK");
                            }
                            client::TransferDirection::Download => {
                                info!(name, bytes, "UDSRP-DOWNLOAD-OK");
                            }
                        }
                        transfers_in_flight = transfers_in_flight.saturating_sub(1);
                        if transfers_requested > 0 && transfers_in_flight == 0 && !close_sent {
                            close_sent = true;
                            let _ = commands.try_send(ClientCommand::Close);
                        }
                    }
                    ClientEvent::TransferProgress { direction, done_bytes, total_bytes, .. } => {
                        info!(?direction, done_bytes, ?total_bytes, "transfer progress");
                    }
                    ClientEvent::TransferError { transfer_id, message } => {
                        warn!(transfer_id, message, "UDSRP-TRANSFER-ERR");
                        transfers_in_flight = transfers_in_flight.saturating_sub(1);
                        if transfers_requested > 0 && transfers_in_flight == 0 && !close_sent {
                            close_sent = true;
                            let _ = commands.try_send(ClientCommand::Close);
                        }
                    }
                    ClientEvent::SecureDesktop { active } => {
                        info!(active, "UDSRP-SECURE-DESKTOP");
                    }
                    ClientEvent::ConsoleConflict { user, state } => {
                        info!(?user, state, take_over = on_conflict_take_over, "UDSRP-CONSOLE-CONFLICT");
                        let _ = commands.try_send(ClientCommand::AnswerConflict {
                            take_over: on_conflict_take_over,
                        });
                    }
                    ClientEvent::WebcamConsentRequired { width, height, fps } => {
                        // §18.78: the operator's `--webcam` flag is the
                        // local consent; without it the camera stays shut.
                        info!(width, height, fps, "UDSRP-WEBCAM-CONSENT-REQUIRED");
                        let allow = args.webcam;
                        let _ = commands.try_send(ClientCommand::WebcamConsent(allow));
                    }
                    ClientEvent::WebcamActive { active } => {
                        info!(active, "UDSRP-WEBCAM-ACTIVE");
                    }
                    ClientEvent::SmartcardConsentRequired => {
                        info!("UDSRP-SMARTCARD-CONSENT-REQUIRED");
                        let allow = args.smartcard;
                        let _ = commands.try_send(ClientCommand::SmartcardConsent(allow));
                    }
                    ClientEvent::Status(msg) => info!("UDSRP-STATUS: {msg}"),
                    ClientEvent::PrintJobDone { path, bytes } => {
                        info!(path = %path.display(), bytes, "UDSRP-PRINT-OK");
                    }
                    ClientEvent::Error(e) => warn!("session error: {e}"),
                    ClientEvent::Disconnected => {
                        info!("session disconnected");
                        break;
                    }
                }
            }
            _ = input_tick.tick() => {
                // Events must be pumped even when the desktop is static (no
                // frames → no render → no event pump, §10).
                gui.pump_events();
                if !gui.alive() && !close_sent {
                    info!("window closed");
                    close_sent = true;
                    let _ = commands.try_send(ClientCommand::Close);
                }
                for msg in input.poll(&gui) {
                    let _ = commands.try_send(ClientCommand::Input(msg));
                }
                if let Some(st) = &mut selftest {
                    for msg in st.due() {
                        info!(?msg, "selftest input");
                        let _ = commands.try_send(ClientCommand::Input(msg));
                    }
                }
                if let Some((when, text)) = &selftest_clip
                    && Instant::now() >= *when
                {
                    info!(len = text.len(), "selftest clipboard announce");
                    let _ = commands.try_send(ClientCommand::ClipboardChanged(text.clone()));
                    selftest_clip = None;
                }
                if let Some((when, (width, height))) = &selftest_resize
                    && Instant::now() >= *when
                {
                    info!(width, height, "selftest resize request");
                    let _ = commands.try_send(ClientCommand::Resize { width: *width, height: *height });
                    selftest_resize = None;
                }
                if storage_pending_actions.is_some_and(|when| Instant::now() >= when) {
                    storage_pending_actions = None;
                    if args.storage_list {
                        let _ = commands.try_send(ClientCommand::StorageList);
                    }
                    if let Some(path) = &args.upload {
                        info!(path = %path.display(), "storage upload requested");
                        transfers_in_flight += 1;
                        let _ = commands.try_send(ClientCommand::StorageUpload { path: path.clone() });
                    }
                    if let Some(name) = &args.download {
                        let dest = std::path::PathBuf::from(format!("downloaded-{name}"));
                        info!(name, dest = %dest.display(), "storage download requested");
                        transfers_in_flight += 1;
                        let _ = commands.try_send(ClientCommand::StorageDownload { name: name.clone(), dest });
                    }
                }
            }
        }
    }
    drop(commands);
    session_task.await.context("session task")?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape_1px(r: u8, g: u8, b: u8, a: u8) -> CursorShape {
        CursorShape {
            width: 1,
            height: 1,
            hot_x: 0,
            hot_y: 0,
            rgba: vec![r, g, b, a],
            xor_mask: Vec::new(),
        }
    }

    #[test]
    fn overlay_blends_over_background() {
        let mut px = vec![0x0000_0000u32]; // black 1x1
        overlay_cursor(&mut px, 1, 1, &shape_1px(255, 0, 0, 128), 0, 0);
        // ~50% red over black
        assert_eq!(px[0], 128 << 16);
    }

    #[test]
    fn overlay_opaque_replaces() {
        let mut px = vec![0x0012_3456u32];
        overlay_cursor(&mut px, 1, 1, &shape_1px(255, 255, 255, 255), 0, 0);
        assert_eq!(px[0], 0x00FF_FFFF);
    }

    #[test]
    fn overlay_transparent_keeps() {
        let mut px = vec![0x0012_3456u32];
        overlay_cursor(&mut px, 1, 1, &shape_1px(255, 255, 255, 0), 0, 0);
        assert_eq!(px[0], 0x0012_3456);
    }

    #[test]
    fn overlay_clips_outside_frame() {
        let mut px = vec![0u32; 4]; // 2x2
        overlay_cursor(&mut px, 2, 2, &shape_1px(255, 255, 255, 255), -1, 5);
        assert_eq!(px, vec![0u32; 4]);
    }

    #[test]
    fn blit_converts_bgra_and_clips() {
        // 2x1 BGRA framebuffer: pixel 0 = red, pixel 1 = green.
        let fb: [u8; 8] = [0, 0, 255, 0, 0, 255, 0, 0];
        let mut px = vec![0u32; 2];
        blit_rect(
            &fb,
            2,
            1,
            Rect {
                x: 0,
                y: 0,
                w: 2,
                h: 1,
            },
            &mut px,
        );
        assert_eq!(px, vec![0x00FF_0000, 0x0000_FF00]);
        // A rect entirely outside leaves the buffer untouched.
        px.fill(7);
        blit_rect(
            &fb,
            2,
            1,
            Rect {
                x: 5,
                y: 0,
                w: 2,
                h: 1,
            },
            &mut px,
        );
        assert_eq!(px, vec![7, 7]);
    }
}
