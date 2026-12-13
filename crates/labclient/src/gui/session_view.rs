// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Session view: renders the remote display (display 0 for now; the model
//! is multi-display ready), forwards keyboard/pointer input and paints the
//! cursor locally (§10: the cursor never travels inside the video).

use client::{ClientCommand, ClientEvent, CommandSender, Displays, Rect, StatsSnapshot};
use protocol::InputMessage;
use tracing::{debug, info, warn};
use winit::event::{MouseButton, MouseScrollDelta};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::window::Window;

use crate::gui::gpu::{CursorDraw, Gpu, Panel};
use crate::gui::keymap;

/// Live session state owned by the GUI thread.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent UI flags; grouping them would obscure the event handlers"
)]
pub struct SessionView {
    commands: CommandSender,
    events: flume::Receiver<ClientEvent>,
    displays: Displays,
    texture: Option<Texture>,
    /// Display geometry (display 0).
    display_size: (u32, u32),
    /// Codec of display 0, from its announcement.
    codec: Option<codec::VideoCodecType>,
    /// True while the UDP leg is active (from `ClientEvent::Connected`).
    udp: bool,
    status: String,
    disconnected: bool,
    clipboard: Option<channels::clipboard::ClipboardHandle>,
    pointer: (f64, f64),
    /// One scratch buffer for rect copies (hot path: no per-frame alloc).
    scratch: Vec<u8>,
    /// Latest stats snapshot (with arrival time) and the previous one (for
    /// per-second rates).
    stats: Option<(StatsSnapshot, std::time::Instant)>,
    prev_stats: Option<(StatsSnapshot, std::time::Instant)>,
    /// Debug overlay visible (toggled with F3, not forwarded to the remote).
    show_stats: bool,
    /// True while the remote console shows a secure desktop (§18.41).
    secure: bool,
    /// Keys currently held down, as (scancode, extended), so they can all be
    /// released when the window loses focus (otherwise they stick remotely).
    pressed_keys: std::collections::HashSet<(u16, bool)>,
    /// Keys that fired a substitute-combo action (Ctrl+Alt+L → Win+L): their
    /// press was consumed locally, so their repeats and release must not be
    /// forwarded either.
    swallowed_keys: std::collections::HashSet<KeyCode>,
    /// AltGr↔Ctrl pairing state (Windows' fake LCtrl events are unreliable).
    altgr: crate::gui::altgr::AltGr,
    /// Non-Windows stacks emulating Windows-style AltGr (Moba/X): timestamp
    /// of the last LCtrl down, to spot the fake Ctrl that precedes AltGr.
    last_lctrl_down: Option<std::time::Instant>,
    /// True when we released a fake LCtrl on AltGr down and must swallow
    /// its matching key-up (non-Windows clients only).
    fake_ctrl_suppressed: bool,
    /// Current remote cursor sprite; None until the first shape arrives.
    cursor: Option<CursorSprite>,
    /// Whether the remote cursor is visible (server-driven, §10).
    cursor_visible: bool,
    /// §18.78: local consent for the camera and the smartcard. The
    /// operator's CLI flags (`--webcam`, `--smartcard`) are the consent;
    /// a remote peer asking for them is not.
    allow_webcam: bool,
    allow_smartcard: bool,
}

struct Texture {
    texture: wgpu::Texture,
    view: wgpu::TextureView,
}

/// Software-rendered remote cursor (§10): the OS cursor cannot XOR-invert
/// (masked-color shapes), so the sprite is drawn in the render pass at the
/// local pointer position and the OS cursor stays hidden during the session.
struct CursorSprite {
    /// RGBA sprite; XOR pixels carry alpha 0 (the invert pass draws them).
    tex: Texture,
    /// R8 mask, 255 where the pixel XORs the background.
    mask: Texture,
    /// Sprite width in remote-desktop pixels.
    width: u16,
    /// Sprite height in remote-desktop pixels.
    height: u16,
    /// Hotspot X offset inside the sprite.
    hot_x: u16,
    /// Hotspot Y offset inside the sprite.
    hot_y: u16,
}

/// Announces local clipboard text to the remote session (channels watcher
/// callback → session command).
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

/// Stats overlay geometry (top-right corner).
const STATS_PANEL_W: f32 = 322.0;
/// Stats overlay height: 5 lines × 16 px + padding.
const STATS_PANEL_H: f32 = 92.0;
/// Stats overlay margin from the window edges.
const STATS_PANEL_MARGIN: f32 = 10.0;

/// Secure-desktop banner geometry (§18.41): centered top strip.
const SECURE_BANNER_W: f32 = 460.0;
/// Secure-desktop banner height.
const SECURE_BANNER_H: f32 = 28.0;

impl SessionView {
    /// Wires the pieces handed by `client::Session::new`.
    #[must_use]
    pub fn new(
        commands: CommandSender,
        events: flume::Receiver<ClientEvent>,
        displays: Displays,
    ) -> Self {
        Self::with_consent(commands, events, displays, false, false)
    }

    /// Wires the pieces handed by `client::Session::new` and records the
    /// operator's consent for the camera and the smartcard (§18.78).
    #[must_use]
    pub fn with_consent(
        commands: CommandSender,
        events: flume::Receiver<ClientEvent>,
        displays: Displays,
        allow_webcam: bool,
        allow_smartcard: bool,
    ) -> Self {
        // Local clipboard: event-driven watcher (channels crate); every new
        // local text is announced to the remote. The handle's echo
        // suppression keeps remote-applied text from bouncing back.
        let clipboard = channels::clipboard::ClipboardHandle::new()
            .map_err(|e| warn!("clipboard unavailable ({e}); clipboard sync disabled"))
            .ok()
            .and_then(|handle| {
                let announce = ClipboardAnnounce {
                    commands: commands.clone(),
                };
                handle
                    .start(std::sync::Arc::new(announce))
                    .map_err(|e| warn!("clipboard watcher failed ({e}); clipboard sync disabled"))
                    .ok()?;
                Some(handle)
            });
        Self {
            commands,
            events,
            displays,
            texture: None,
            display_size: (0, 0),
            codec: None,
            udp: false,
            status: "connecting…".to_string(),
            disconnected: false,
            clipboard,
            pointer: (0.0, 0.0),
            scratch: Vec::new(),
            stats: None,
            prev_stats: None,
            show_stats: false,
            secure: false,
            pressed_keys: std::collections::HashSet::new(),
            swallowed_keys: std::collections::HashSet::new(),
            altgr: crate::gui::altgr::AltGr::default(),
            last_lctrl_down: None,
            fake_ctrl_suppressed: false,
            cursor: None,
            cursor_visible: true,
            allow_webcam,
            allow_smartcard,
        }
    }

    /// True once the session ended (the app shows a farewell screen).
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        self.disconnected
    }

    /// Current one-line status for the overlay.
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Sends a session-ending command.
    pub fn close(&self) {
        let _ = self.commands.try_send(ClientCommand::Close);
    }

    /// Notifies the session of a new preferred resolution (§18.37): the
    /// server re-applies its resolution policy and answers with a fresh
    /// `DisplayInfo` carrying the real geometry.
    pub fn resize(&self, width: u32, height: u32) {
        let _ = self
            .commands
            .try_send(ClientCommand::Resize { width, height });
    }

    /// Drains pending session events; returns false when the session is gone.
    pub fn poll_events(&mut self, gpu: &Gpu, window: &Window) -> bool {
        while let Ok(event) = self.events.try_recv() {
            match event {
                ClientEvent::Connected { udp } => {
                    self.udp = udp;
                    self.status = format!("connected ({})", if udp { "UDP" } else { "TCP" });
                    // The remote pointer is painted by us (§10): the OS
                    // cursor cannot XOR-invert masked-color shapes, so it
                    // stays hidden for the whole session.
                    window.set_cursor_visible(false);
                    hide_cursor_xfixes(window);
                }
                ClientEvent::DisplayInfo {
                    display_id,
                    width,
                    height,
                    codec,
                } => {
                    debug!(display_id, width, height, ?codec, "display announced");
                    if display_id == 0 {
                        self.display_size = (width, height);
                        self.codec = Some(codec);
                        // Recreate the texture only when the geometry changes:
                        // on a codec switch (same size) keeping it retains the
                        // last presented frame instead of flashing black until
                        // the first frame of the new codec arrives.
                        let size_changed = self.texture.as_ref().is_none_or(|t| {
                            t.texture.width() != width || t.texture.height() != height
                        });
                        if size_changed {
                            self.texture = Some(make_texture(gpu, width, height));
                        }
                        // The window is NEVER resized to the remote geometry:
                        // the user owns the window size; the session scales
                        // (§18.37 — a self-resize fed back into DesktopResize
                        // and ping-ponged the console mode).
                    }
                }
                ClientEvent::FrameDirty { display_id, rects } => {
                    if display_id == 0 {
                        self.upload_rects(gpu, display_id, &rects);
                    }
                }
                ClientEvent::CursorVisibility { visible } => {
                    self.cursor_visible = visible;
                }
                ClientEvent::CursorShape {
                    width,
                    height,
                    hot_x,
                    hot_y,
                    rgba,
                    xor_mask,
                } => {
                    self.cursor = Some(make_cursor_sprite(
                        gpu, width, height, hot_x, hot_y, &rgba, &xor_mask,
                    ));
                }
                ClientEvent::ClipboardData { text } => {
                    if let Some(clipboard) = &self.clipboard
                        && let Err(e) = clipboard.set_text(&text)
                    {
                        warn!("setting the local clipboard: {e}");
                    }
                }
                ClientEvent::Stats(snapshot) => {
                    self.prev_stats = self.stats.replace((snapshot, std::time::Instant::now()));
                }
                ClientEvent::Error(message) | ClientEvent::Status(message) => {
                    self.status = message;
                }
                ClientEvent::PrintJobDone { path, bytes } => {
                    info!(path = %path.display(), bytes, "print job received");
                    self.status = format!("printed: {} ({bytes} B)", path.display());
                }
                ClientEvent::Disconnected => {
                    self.disconnected = true;
                    self.status = "disconnected".to_string();
                    window.set_cursor_visible(true);
                    return false;
                }
                ClientEvent::SecureDesktop { active } => {
                    self.secure = active;
                }
                ClientEvent::ConsoleConflict { user, state } => {
                    // §18.53: default consumer answer is take-over (the
                    // ticket IS the authorization). A future dialog can ask
                    // the local user; for now we answer immediately.
                    info!(
                        ?user,
                        state, "console conflict; answering take-over (default)"
                    );
                    self.status = "console conflict: taking over".to_string();
                    let _ = self
                        .commands
                        .try_send(ClientCommand::AnswerConflict { take_over: true });
                }
                ClientEvent::WebcamConsentRequired { width, height, fps } => {
                    // §18.78: the operator's `--webcam` flag is the consent.
                    // Without it the camera stays closed and the peer is
                    // told the channel is unavailable.
                    info!(width, height, fps, "webcam requested by the server");
                    if self.allow_webcam {
                        let _ = self.commands.try_send(ClientCommand::WebcamConsent(true));
                        self.status = "webcam: streaming".to_string();
                    } else {
                        let _ = self.commands.try_send(ClientCommand::WebcamConsent(false));
                        self.status = "webcam refused (not enabled locally)".to_string();
                    }
                }
                ClientEvent::WebcamActive { active } => {
                    self.status = if active {
                        "webcam: streaming".to_string()
                    } else {
                        "webcam: stopped".to_string()
                    };
                }
                ClientEvent::SmartcardConsentRequired => {
                    // §18.78: same rule for the smartcard.
                    info!("smartcard requested by the server");
                    if self.allow_smartcard {
                        let _ = self
                            .commands
                            .try_send(ClientCommand::SmartcardConsent(true));
                        self.status = "smartcard: in use by the session".to_string();
                    } else {
                        let _ = self
                            .commands
                            .try_send(ClientCommand::SmartcardConsent(false));
                        self.status = "smartcard refused (not enabled locally)".to_string();
                    }
                }
                ClientEvent::StorageList { .. }
                | ClientEvent::TransferDone { .. }
                | ClientEvent::TransferError { .. }
                | ClientEvent::TransferProgress { .. } => {}
            }
        }
        true
    }

    /// Sends one key event and tracks it in the held set.
    fn send_key(&mut self, key: (u16, bool), down: bool) {
        if down {
            self.pressed_keys.insert(key);
        } else {
            self.pressed_keys.remove(&key);
        }
        let (scancode, extended) = key;
        let _ = self
            .commands
            .try_send(ClientCommand::Input(InputMessage::Key {
                down,
                scancode,
                extended,
            }));
    }

    /// Forwards a key press/release to the remote and tracks the held set.
    /// AltGr (RAlt) is paired with an owned LCtrl (see `altgr` module).
    ///
    /// Ctrl+Alt+Shift+L asks the server to lock the remote session (§18.50):
    /// the local OS grabs Win+L at Winlogon level before any application can
    /// see it, and an injected Win+L keysym does not trigger the lock on
    /// the far end either (lab-confirmed), so the combo travels as an
    /// explicit `LockRequest` control message instead of synthetic keys.
    /// Plain Ctrl+Alt+L is registered as a GLOBAL hotkey by vendor overlays
    /// (AMD Adrenalin; lab-confirmed it never reaches our window), so the
    /// combo carries Shift. Left Alt is required so AltGr (LCtrl+RAlt on
    /// Windows) never collides with real typing — AltGr+L is ł on Polish
    /// layouts, for instance.
    pub fn handle_key(&mut self, code: KeyCode, down: bool) {
        const LCTRL: (u16, bool) = (0x1D, false);
        const RCTRL: (u16, bool) = (0x1D, true);
        const LALT: (u16, bool) = (0x38, false);
        const LSHIFT: (u16, bool) = (0x2A, false);
        const RSHIFT: (u16, bool) = (0x36, false);
        if down
            && code == KeyCode::KeyL
            && !self.swallowed_keys.contains(&code)
            && (self.pressed_keys.contains(&LCTRL) || self.pressed_keys.contains(&RCTRL))
            && self.pressed_keys.contains(&LALT)
            && (self.pressed_keys.contains(&LSHIFT) || self.pressed_keys.contains(&RSHIFT))
        {
            self.swallowed_keys.insert(code);
            debug!("Ctrl+Alt+Shift+L combo: requesting remote lock");
            let _ = self.commands.try_send(ClientCommand::LockRemote);
            return;
        }
        if self.swallowed_keys.contains(&code) {
            // Swallow the auto-repeats and the release of a combo key.
            if !down {
                self.swallowed_keys.remove(&code);
            }
            return;
        }
        match (code, down) {
            (KeyCode::ControlLeft, true) => {
                self.altgr.ctrl_down(std::time::Instant::now());
                if !cfg!(windows) {
                    self.last_lctrl_down = Some(std::time::Instant::now());
                }
            }
            (KeyCode::ControlLeft, false) => {
                self.altgr.ctrl_up();
                if !cfg!(windows) {
                    self.last_lctrl_down = None;
                    if self.fake_ctrl_suppressed {
                        // Key-up of the Moba/X fake Ctrl we already released.
                        self.fake_ctrl_suppressed = false;
                        return;
                    }
                }
            }
            (KeyCode::AltRight, down) => {
                // The AltGr↔LCtrl pairing only exists on Windows, where the OS
                // emits a fake LCtrl alongside RAlt. On Linux/macOS clients
                // AltGr arrives as a clean AltRight and injecting LCtrl would
                // turn every AltGr chord into Ctrl+Alt+key (e.g. AltGr+2 would
                // never produce @ on an es layout).
                if !cfg!(windows) {
                    // Stacks like Moba/X emulate Windows-style AltGr: a real
                    // LCtrl down lands milliseconds before the AltGr. Release
                    // that fake Ctrl remotely and swallow its key-up later.
                    if down
                        && self
                            .last_lctrl_down
                            .is_some_and(|t| t.elapsed() <= std::time::Duration::from_millis(100))
                        && self.pressed_keys.contains(&LCTRL)
                    {
                        self.send_key(LCTRL, false);
                        self.fake_ctrl_suppressed = true;
                    }
                    if let Some(key) = keymap::map_key(code) {
                        self.send_key(key, down);
                    }
                    return;
                }
                let now = std::time::Instant::now();
                let action = if down {
                    self.altgr
                        .altgr_down(now, self.pressed_keys.contains(&LCTRL))
                } else {
                    self.altgr.altgr_up()
                };
                match action {
                    crate::gui::altgr::CtrlAction::Press => self.send_key(LCTRL, true),
                    // Release after the RAlt-up below (mirror of the OS order).
                    crate::gui::altgr::CtrlAction::Release
                    | crate::gui::altgr::CtrlAction::Keep => {}
                }
                if let Some(key) = keymap::map_key(code) {
                    self.send_key(key, down);
                }
                if action == crate::gui::altgr::CtrlAction::Release {
                    self.send_key(LCTRL, false);
                }
                return;
            }
            _ => {}
        }
        if let Some(key) = keymap::map_key(code) {
            self.send_key(key, down);
        }
    }

    /// Releases every key currently held (window lost focus, so the matching
    /// key-up events will never reach us and the keys would stick remotely).
    pub fn release_all_keys(&mut self) {
        self.altgr.reset();
        self.swallowed_keys.clear();
        for (scancode, extended) in self.pressed_keys.drain() {
            let _ = self
                .commands
                .try_send(ClientCommand::Input(InputMessage::Key {
                    down: false,
                    scancode,
                    extended,
                }));
        }
    }

    /// Forwards pointer motion, normalized to 0..=65535 over the window
    /// (§18.37): the server maps it onto the whole desktop at injection
    /// time, so resizes never race and no side stores the other's geometry.
    pub fn handle_pointer_move(&mut self, x: f64, y: f64, window: &Window) {
        self.pointer = (x, y);
        let size = window.inner_size();
        if size.width == 0 || size.height == 0 {
            return;
        }
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let (nx, ny) = (
            (x / f64::from(size.width) * 65535.0)
                .round()
                .clamp(0.0, 65535.0) as u16,
            (y / f64::from(size.height) * 65535.0)
                .round()
                .clamp(0.0, 65535.0) as u16,
        );
        let _ = self
            .commands
            .try_send(ClientCommand::Input(InputMessage::PointerMove {
                display_id: 0,
                x: nx,
                y: ny,
            }));
    }

    /// Forwards a pointer button.
    pub fn handle_button(&self, button: MouseButton, down: bool) {
        let button = match button {
            MouseButton::Left => protocol::PointerButton::Left,
            MouseButton::Right => protocol::PointerButton::Right,
            MouseButton::Middle => protocol::PointerButton::Middle,
            MouseButton::Back => protocol::PointerButton::X1,
            MouseButton::Forward => protocol::PointerButton::X2,
            MouseButton::Other(_) => return,
        };
        let _ = self
            .commands
            .try_send(ClientCommand::Input(InputMessage::PointerButton {
                button,
                down,
            }));
    }

    /// Forwards wheel motion (detents).
    pub fn handle_wheel(&self, delta: MouseScrollDelta) {
        let (v, h) = match delta {
            MouseScrollDelta::LineDelta(x, y) => (y, x),
            MouseScrollDelta::PixelDelta(pos) => {
                #[expect(clippy::cast_possible_truncation)]
                let (x, y) = (pos.x as f32 / 120.0, pos.y as f32 / 120.0);
                (y, x)
            }
        };
        #[expect(clippy::cast_possible_truncation)]
        let (v, h) = ((v * 120.0) as i16, (h * 120.0) as i16);
        if v != 0 || h != 0 {
            let _ = self
                .commands
                .try_send(ClientCommand::Input(InputMessage::PointerWheel {
                    delta: v,
                    hdelta: h,
                }));
        }
    }

    /// The texture to draw this frame, if any.
    #[must_use]
    pub fn texture_view(&self) -> Option<&wgpu::TextureView> {
        self.texture.as_ref().map(|t| &t.view)
    }

    /// Toggles the debug stats overlay (F3; the key is never forwarded).
    pub fn toggle_stats(&mut self) {
        self.show_stats = !self.show_stats;
    }

    /// Translucent background panel for the stats overlay, top-right.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "window sizes fit in f32")]
    pub fn stats_panel(&self, window_width: u32) -> Option<Panel> {
        if !self.show_stats || self.stats.is_none() {
            return None;
        }
        Some(Panel {
            x: (window_width as f32 - STATS_PANEL_W - STATS_PANEL_MARGIN).max(0.0),
            y: STATS_PANEL_MARGIN,
            w: STATS_PANEL_W,
            h: STATS_PANEL_H,
            color: [0.02, 0.03, 0.05, 0.65],
        })
    }

    /// Text sections of the stats overlay (top-right, small). The loss line
    /// turns red-ish past 5 ‰.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "window sizes fit in f32")]
    pub fn stats_sections(&self, window_width: u32) -> Vec<wgpu_text::glyph_brush::OwnedSection> {
        use wgpu_text::glyph_brush::{OwnedSection, OwnedText};
        let Some(panel) = self.stats_panel(window_width) else {
            return Vec::new();
        };
        let Some((snap, _)) = &self.stats else {
            return Vec::new();
        };
        let dt = self
            .prev_stats
            .as_ref()
            .map_or(1.0, |(_, t)| t.elapsed().as_secs_f32())
            .max(0.001);
        let rate = |cur: u64, prev: u64| cur.saturating_sub(prev) as f32 / dt;
        let (fps, dec_rate, plc_rate) =
            self.prev_stats.as_ref().map_or((0.0, 0.0, 0.0), |(p, _)| {
                (
                    rate(snap.presented, p.presented),
                    rate(snap.audio_decoded, p.audio_decoded),
                    rate(snap.audio_plc, p.audio_plc),
                )
            });
        let (w, h) = self.display_size;
        let codec = self
            .codec
            .map_or_else(|| "?".to_string(), |c| format!("{c:?}").to_lowercase());
        let underrun_s = snap.audio_underrun_samples as f32 / 96_000.0; // 48k stereo
        let lines = [
            format!("{} {w}x{h} {codec}", if snap.udp { "UDP" } else { "TCP" }),
            format!(
                "rtt {:.2}ms · jit {:.2}ms · loss {:.1}‰",
                snap.rtt_ms, snap.jitter_ms, snap.loss_permille
            ),
            format!(
                "fps {fps:.0} · hold {} · ovf {} · stale {} · kf {}",
                snap.present_queue_len,
                snap.dropped_overflow,
                snap.dropped_stale,
                snap.keyframe_requests
            ),
            format!(
                "avsync {} · skew {}/{}ms",
                if snap.audio_clock_live {
                    "audio"
                } else {
                    "no-audio"
                },
                snap.skew_avg_ms,
                snap.skew_max_abs_ms
            ),
            format!(
                "audio {dec_rate:.0}/s · plc {plc_rate:.0}/s · rs {} · und {underrun_s:.1}s",
                snap.audio_resyncs
            ),
        ];
        let loss_color = if snap.loss_permille > 5.0 {
            [1.0, 0.45, 0.4, 1.0]
        } else {
            [0.75, 0.9, 0.75, 1.0]
        };
        lines
            .iter()
            .enumerate()
            .map(|(i, line)| {
                let color = if i == 1 {
                    loss_color
                } else {
                    [0.85, 0.88, 0.92, 1.0]
                };
                OwnedSection::default()
                    .with_screen_position((panel.x + 8.0, panel.y + 6.0 + i as f32 * 16.0))
                    .add_text(
                        OwnedText::new(line.clone())
                            .with_scale(13.0)
                            .with_color(color),
                    )
            })
            .collect()
    }

    /// Translucent banner shown while the remote console is on a secure
    /// desktop (§18.41): centered top strip with an explanatory line.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "window sizes fit in f32")]
    pub fn secure_banner(
        &self,
        window_width: u32,
    ) -> Option<(Panel, wgpu_text::glyph_brush::OwnedSection)> {
        use wgpu_text::glyph_brush::{OwnedSection, OwnedText};
        if !self.secure {
            return None;
        }
        let panel = Panel {
            x: (window_width as f32 - SECURE_BANNER_W).max(0.0) / 2.0,
            y: STATS_PANEL_MARGIN,
            w: SECURE_BANNER_W,
            h: SECURE_BANNER_H,
            color: [0.35, 0.22, 0.02, 0.75],
        };
        let section = OwnedSection::default()
            .with_screen_position((panel.x + 10.0, panel.y + 6.0))
            .add_text(
                OwnedText::new("Secure desktop (UAC / lock screen) — low rate, sanitized input")
                    .with_scale(13.0)
                    .with_color([1.0, 0.85, 0.55, 1.0]),
            );
        Some((panel, section))
    }

    fn upload_rects(&mut self, gpu: &Gpu, display_id: u8, rects: &[Rect]) {
        let (Some(display), Some(tex)) = (self.displays.get(display_id), &self.texture) else {
            return;
        };
        let Ok(display) = display.read() else {
            return;
        };
        for rect in rects {
            self.scratch.clear();
            display.copy_rect_to(*rect, &mut self.scratch);
            if self.scratch.is_empty() {
                continue;
            }
            let (x, y) = (rect.x.max(0).cast_unsigned(), rect.y.max(0).cast_unsigned());
            let clipped_w = rect.w.min(display.width().saturating_sub(x));
            let clipped_h = rect.h.min(display.height().saturating_sub(y));
            if clipped_w == 0 || clipped_h == 0 {
                continue;
            }
            gpu.queue.write_texture(
                wgpu::TexelCopyTextureInfo {
                    texture: &tex.texture,
                    mip_level: 0,
                    origin: wgpu::Origin3d { x, y, z: 0 },
                    aspect: wgpu::TextureAspect::All,
                },
                &self.scratch,
                wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(clipped_w * 4),
                    rows_per_image: Some(clipped_h),
                },
                wgpu::Extent3d {
                    width: clipped_w,
                    height: clipped_h,
                    depth_or_array_layers: 1,
                },
            );
        }
    }

    /// The software cursor sprite to draw this frame (§10), positioned at the
    /// local pointer with the remote hotspot and scaled like the display
    /// (the frame quad is stretched to the whole window).
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "window sizes fit in f32"
    )]
    pub fn cursor_draw(&self, window: &Window) -> Option<CursorDraw<'_>> {
        if !self.cursor_visible || self.texture.is_none() {
            return None;
        }
        let sprite = self.cursor.as_ref()?;
        let (disp_w, disp_h) = self.display_size;
        let win = window.inner_size();
        if disp_w == 0 || disp_h == 0 || win.width == 0 || win.height == 0 {
            return None;
        }
        let sx = win.width as f32 / disp_w as f32;
        let sy = win.height as f32 / disp_h as f32;
        let (px, py) = (self.pointer.0 as f32, self.pointer.1 as f32);
        Some(CursorDraw {
            texture: &sprite.tex.view,
            mask: &sprite.mask.view,
            x: px - f32::from(sprite.hot_x) * sx,
            y: py - f32::from(sprite.hot_y) * sy,
            w: f32::from(sprite.width) * sx,
            h: f32::from(sprite.height) * sy,
        })
    }
}

/// Hides the OS cursor server-side via XFIXES on X11 sessions (Linux):
/// winit hides it with a transparent cursor icon, which some X servers
/// (MobaXterm and other remote/Windows-hosted ones) still paint.
#[cfg(target_os = "linux")]
fn hide_cursor_xfixes(window: &Window) {
    use winit::raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};

    type HideFn = unsafe extern "C" fn(*mut core::ffi::c_void, core::ffi::c_ulong);

    let (Ok(display), Ok(handle)) = (window.display_handle(), window.window_handle()) else {
        return;
    };
    let (RawDisplayHandle::Xlib(display), RawWindowHandle::Xlib(xwindow)) =
        (display.as_raw(), handle.as_raw())
    else {
        return; // Wayland: winit's hide already goes through the compositor.
    };
    unsafe {
        let lib = libc::dlopen(c"libXfixes.so.3".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if lib.is_null() {
            return;
        }
        let sym = libc::dlsym(lib, c"XFixesHideCursor".as_ptr());
        if !sym.is_null() {
            let hide: HideFn = core::mem::transmute(sym);
            let Some(display) = display.display else { return };
            hide(display.as_ptr(), xwindow.window);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn hide_cursor_xfixes(_window: &Window) {}

/// Builds the two sprite textures from a wire cursor shape: the RGBA one
/// with XOR pixels' alpha zeroed (the invert pass draws them), and the R8
/// mask with 255 where the pixel XORs the background.
fn make_cursor_sprite(
    gpu: &Gpu,
    width: u16,
    height: u16,
    hot_x: u16,
    hot_y: u16,
    rgba: &[u8],
    xor_mask: &[u8],
) -> CursorSprite {
    let mut pixels = rgba.to_vec();
    let mut mask = vec![0u8; usize::from(width) * usize::from(height)];
    for (i, m) in mask.iter_mut().enumerate() {
        let xor = xor_mask
            .get(i / 8)
            .is_some_and(|b| b & (0x80 >> (i % 8)) != 0);
        if xor {
            *m = 255;
            pixels[i * 4 + 3] = 0; // the invert pass owns this pixel
        }
    }
    let upload = |data: &[u8], bpp: u32, format: wgpu::TextureFormat, label: &str| {
        let texture = gpu.device.create_texture(&wgpu::TextureDescriptor {
            label: Some(label),
            size: wgpu::Extent3d {
                width: u32::from(width).max(1),
                height: u32::from(height).max(1),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        gpu.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            data,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(u32::from(width) * bpp),
                rows_per_image: Some(u32::from(height)),
            },
            wgpu::Extent3d {
                width: u32::from(width).max(1),
                height: u32::from(height).max(1),
                depth_or_array_layers: 1,
            },
        );
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        Texture { texture, view }
    };
    // Same sRGB convention as the display texture: sampled values decode to
    // linear and the surface write-back re-encodes, so blending matches.
    let tex = upload(&pixels, 4, wgpu::TextureFormat::Rgba8UnormSrgb, "cursor");
    let mask = upload(&mask, 1, wgpu::TextureFormat::R8Unorm, "cursor-mask");
    CursorSprite {
        tex,
        mask,
        width,
        height,
        hot_x,
        hot_y,
    }
}

fn make_texture(gpu: &Gpu, width: u32, height: u32) -> Texture {
    let texture = gpu.device.create_texture(&wgpu::TextureDescriptor {
        label: Some("display"),
        size: wgpu::Extent3d {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        // Decoded frames are tight BGRA (codec crate) — the exact match for
        // this format, so uploads need no conversion. It must be the sRGB
        // variant: the surface is sRGB, and sampling a non-sRGB texture
        // would feed sRGB-encoded values into the surface's linear→sRGB
        // write-back, washing the whole picture out (double gamma).
        format: wgpu::TextureFormat::Bgra8UnormSrgb,
        usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
        view_formats: &[],
    });
    let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
    Texture { texture, view }
}

/// Physical key extraction helper for the app shell.
#[must_use]
pub fn physical_code(event: &winit::event::KeyEvent) -> Option<KeyCode> {
    match event.physical_key {
        PhysicalKey::Code(code) => Some(code),
        PhysicalKey::Unidentified(_) => None,
    }
}

/// Resolves the winit key event to the `KeyCode` we should send.
///
/// Physical positions are canonical (the remote applies its own layout),
/// but only while the local stack reports them truthfully: nested/remote X
/// servers (MobaXterm's Moba/X, x2go's nxagent, Xvnc, ...) reassign keycodes
/// at the *keysym* level and the "physical" codes arrive mangled (arrows
/// show up as Convert/NonConvert/Lang3 on Moba/X, lab-confirmed). Named
/// keys are layout- and position-independent, so for them the logical key
/// is the safer source; character keys still go by physical position so
/// dead keys and layout-dependent symbols keep working.
#[must_use]
pub fn resolve_code(event: &winit::event::KeyEvent) -> Option<KeyCode> {
    use winit::keyboard::{Key, NamedKey};
    if let Key::Named(named) = &event.logical_key {
        let code = match named {
            NamedKey::ArrowUp => KeyCode::ArrowUp,
            NamedKey::ArrowDown => KeyCode::ArrowDown,
            NamedKey::ArrowLeft => KeyCode::ArrowLeft,
            NamedKey::ArrowRight => KeyCode::ArrowRight,
            NamedKey::Home => KeyCode::Home,
            NamedKey::End => KeyCode::End,
            NamedKey::PageUp => KeyCode::PageUp,
            NamedKey::PageDown => KeyCode::PageDown,
            NamedKey::Insert => KeyCode::Insert,
            NamedKey::Delete => KeyCode::Delete,
            NamedKey::Enter => KeyCode::Enter,
            NamedKey::Escape => KeyCode::Escape,
            NamedKey::Tab => KeyCode::Tab,
            NamedKey::Space => KeyCode::Space,
            NamedKey::Backspace => KeyCode::Backspace,
            NamedKey::CapsLock => KeyCode::CapsLock,
            NamedKey::NumLock => KeyCode::NumLock,
            NamedKey::ScrollLock => KeyCode::ScrollLock,
            NamedKey::Pause => KeyCode::Pause,
            NamedKey::PrintScreen => KeyCode::PrintScreen,
            NamedKey::ContextMenu => KeyCode::ContextMenu,
            NamedKey::F1 => KeyCode::F1,
            NamedKey::F2 => KeyCode::F2,
            NamedKey::F3 => KeyCode::F3,
            NamedKey::F4 => KeyCode::F4,
            NamedKey::F5 => KeyCode::F5,
            NamedKey::F6 => KeyCode::F6,
            NamedKey::F7 => KeyCode::F7,
            NamedKey::F8 => KeyCode::F8,
            NamedKey::F9 => KeyCode::F9,
            NamedKey::F10 => KeyCode::F10,
            NamedKey::F11 => KeyCode::F11,
            NamedKey::F12 => KeyCode::F12,
            // AltGr arrives from mangling X stacks (Moba/X, nxagent) as the
            // ISO_Level3_Shift keysym even when the physical code is junk.
            NamedKey::AltGraph => KeyCode::AltRight,
            _ => return physical_code(event),
        };
        return Some(code);
    }
    physical_code(event)
}
