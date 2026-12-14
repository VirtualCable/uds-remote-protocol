// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! X11 backend: screen capture and input of an Xvfb session, for desktops
//! without a Wayland session (XFCE, MATE, LXDE...).
//!
//! Capture reads the root window through MIT-SHM (plain GetImage as the
//! fallback) and paces itself on XDamage notifications. Input goes through
//! XTest: keys arrive as evdev scancodes and are sent as X11 keycodes
//! (evdev + 8), which the server keymap (the session's `setxkbmap`) turns
//! into symbols, exactly like a real keyboard.

use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use protocol::PointerButton;
use tracing::{debug, warn};
use x11rb::connection::{Connection, RequestConnection};
use x11rb::protocol::Event;
use x11rb::protocol::damage::{self, ConnectionExt as _};
use x11rb::protocol::shm::ConnectionExt as _;
use x11rb::protocol::xfixes::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, ConnectionExt as _, ImageFormat, KEY_PRESS_EVENT,
    KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

use crate::capture::{CapturedCursor, CapturedFrame, CursorUpdate, FrameSource, Rect};
use crate::input::InputInjector;
use crate::{keymap, pointer};

/// Damage level: one event per damaged rectangle.
const DAMAGE_LEVEL: damage::ReportLevel = damage::ReportLevel::RAW_RECTANGLES;
/// Cap of dirty rects per frame; past it the whole frame is reported.
const MAX_DIRTY_RECTS: usize = 64;
/// X11 keycode of evdev code 0: X11 keycodes are evdev codes plus 8.
const EVDEV_TO_X11: i32 = 8;
/// Poll granularity while waiting for damage.
const WAIT_SLICE: Duration = Duration::from_millis(2);
/// Scroll buttons, as in X: 4 up, 5 down, 6 left, 7 right.
const WHEEL_UP: u8 = 4;
const WHEEL_DOWN: u8 = 5;
const WHEEL_LEFT: u8 = 6;
const WHEEL_RIGHT: u8 = 7;

/// A shared-memory block the X server draws frames into.
struct ShmSegment {
    id: i32,
    ptr: *mut u8,
    len: usize,
}

// The pointer is only dereferenced from the capture thread.
unsafe impl Send for ShmSegment {}

impl ShmSegment {
    fn new(len: usize) -> Result<Self> {
        // SAFETY: plain libc shm calls; the id is owned by this segment.
        let id = unsafe { libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600) };
        if id < 0 {
            return Err(std::io::Error::last_os_error()).context("shmget failed");
        }
        // SAFETY: `id` is a fresh segment of `len` bytes.
        let ptr = unsafe { libc::shmat(id, ptr::null(), 0) };
        if ptr == libc::MAP_FAILED.cast() {
            let err = std::io::Error::last_os_error();
            // SAFETY: the segment is not attached; mark it removed.
            unsafe { libc::shmctl(id, libc::IPC_RMID, ptr::null_mut()) };
            return Err(err).context("shmat failed");
        }
        Ok(Self {
            id,
            ptr: ptr.cast(),
            len,
        })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: `ptr` points to `len` mapped bytes for the segment's life.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for ShmSegment {
    fn drop(&mut self) {
        // SAFETY: detaches the mapping and marks the segment removed.
        unsafe {
            libc::shmdt(self.ptr.cast());
            libc::shmctl(self.id, libc::IPC_RMID, ptr::null_mut());
        }
    }
}

/// Screen frames of the X session's root window.
pub struct X11Capture {
    conn: Arc<RustConnection>,
    root: u32,
    width: u32,
    height: u32,
    damage: u32,
    shm: Option<(u32, ShmSegment)>,
    /// Persistent framebuffer: only the damaged regions are refreshed per
    /// frame, so a small update never costs a full-screen SHM read.
    frame: Vec<u8>,
    /// The first frame must be a full update: the client has no base image to
    /// apply partial damage to.
    first: bool,
    /// Latest cursor shape, pending delivery on the next
    /// `take_cursor_update`. Seeded at `open` and replaced on every
    /// `XFixesCursorNotify` (XDamage never reports cursor changes).
    cursor: Option<CapturedCursor>,
}

/// Keyboard and pointer of the X session, over the shared connection.
pub struct X11Injector {
    conn: Arc<RustConnection>,
    root: u32,
    width: u32,
    height: u32,
}

/// Connects to the X display named by `DISPLAY` and subscribes to root damage.
pub fn open() -> Result<(X11Capture, X11Injector)> {
    let (conn, screen) = x11rb::connect(None).context("cannot connect to the X display")?;
    let root = conn.setup().roots[screen].root;
    let (width, height) = {
        let screen = &conn.setup().roots[screen];
        (
            u32::from(screen.width_in_pixels),
            u32::from(screen.height_in_pixels),
        )
    };
    conn.extension_information(damage::X11_EXTENSION_NAME)
        .context("the X server has no XDamage extension")?;
    conn.extension_information(x11rb::protocol::shm::X11_EXTENSION_NAME)
        .context("the X server has no MIT-SHM extension")?;
    conn.extension_information(x11rb::protocol::xtest::X11_EXTENSION_NAME)
        .context("the X server has no XTEST extension")?;
    conn.extension_information(xfixes::X11_EXTENSION_NAME)
        .context("the X server has no XFIXES extension")?;
    // XFIXES rejects requests until the version is negotiated; 2.0 is the
    // first one with the cursor-image requests.
    conn.xfixes_query_version(2, 0)
        .context("cannot negotiate the XFIXES version")?
        .reply()
        .context("negotiating the XFIXES version")?;
    conn.xfixes_select_cursor_input(root, xfixes::CursorNotifyMask::DISPLAY_CURSOR)
        .context("cannot subscribe to cursor changes")?
        .check()
        .context("subscribing to cursor changes")?;
    // DAMAGE rejects every request with BadRequest until the client
    // negotiates a version first.
    conn.damage_query_version(1, 1)
        .context("cannot negotiate the XDamage version")?
        .reply()
        .context("negotiating the XDamage version")?;
    let damage = conn
        .generate_id()
        .context("cannot allocate a damage object id")?;
    conn.damage_create(damage, root, DAMAGE_LEVEL)
        .context("cannot subscribe to root damage")?
        .check()
        .context("subscribing to root damage")?;
    // Requests sit in the write buffer until a flush; without one the
    // subscription above never reaches the server and no DamageNotify
    // event is ever delivered.
    conn.flush().context("flushing the damage subscription")?;

    let shm = (|| {
        let segment = ShmSegment::new(usize::try_from(width * height * 4).ok()?).ok()?;
        let server_id = conn.generate_id().ok()?;
        conn.shm_attach(server_id, u32::try_from(segment.id).ok()?, false)
            .ok()?
            .check()
            .ok()?;
        Some((server_id, segment))
    })();
    if shm.is_none() {
        warn!("MIT-SHM segments unavailable; capture falls back to GetImage");
    }

    let conn = Arc::new(conn);
    let cursor = fetch_cursor(&conn);
    Ok((
        X11Capture {
            conn: Arc::clone(&conn),
            root,
            width,
            height,
            damage,
            shm,
            frame: vec![0; usize::try_from(width * height * 4).unwrap_or(0)],
            first: true,
            cursor,
        },
        X11Injector {
            conn,
            root,
            width,
            height,
        },
    ))
}

/// Reads the current cursor image as a wire shape. XFIXES pixels are
/// straight (non-premultiplied) ARGB32; the wire format wants RGBA and has
/// no XOR concept for X11 cursors.
fn fetch_cursor(conn: &RustConnection) -> Option<CapturedCursor> {
    let image = conn.xfixes_get_cursor_image().ok()?.reply().ok()?;
    if image.width == 0 || image.height == 0 {
        return None;
    }
    let mut rgba = Vec::with_capacity(image.cursor_image.len() * 4);
    for pixel in &image.cursor_image {
        rgba.push(u8::try_from(pixel >> 16 & 0xFF).unwrap_or(0));
        rgba.push(u8::try_from(pixel >> 8 & 0xFF).unwrap_or(0));
        rgba.push(u8::try_from(pixel & 0xFF).unwrap_or(0));
        rgba.push(u8::try_from(pixel >> 24 & 0xFF).unwrap_or(0));
    }
    Some(CapturedCursor {
        width: image.width,
        height: image.height,
        hot_x: image.xhot,
        hot_y: image.yhot,
        rgba,
        xor_mask: Vec::new(),
    })
}

impl X11Capture {
    /// Damage rects since the last frame, waiting up to `timeout` for the
    /// first one. `None` means no damage within the timeout.
    fn take_damage(&mut self, timeout: Duration) -> Result<Option<Vec<Rect>>> {
        let deadline = Instant::now() + timeout;
        let mut rects = Vec::new();
        loop {
            // The deadline is checked on every pass: a busy desktop keeps the
            // queue non-empty (panel clock, animations) and `poll_for_event`
            // would never return `None`, starving the capture thread.
            if Instant::now() >= deadline {
                break;
            }
            match self.conn.poll_for_event().context("reading X events")? {
                Some(Event::DamageNotify(event)) => {
                    let area = event.area;
                    rects.push(Rect {
                        left: i32::from(area.x),
                        top: i32::from(area.y),
                        right: i32::from(area.x) + i32::from(area.width),
                        bottom: i32::from(area.y) + i32::from(area.height),
                    });
                }
                Some(Event::XfixesCursorNotify(_)) => {
                    // Cursor changes carry no damage: refresh the pending
                    // shape; the session loop picks it up on its next poll.
                    if let Some(shape) = fetch_cursor(&self.conn) {
                        self.cursor = Some(shape);
                    }
                }
                Some(_) => {}
                None => {
                    if !rects.is_empty() || Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(WAIT_SLICE);
                }
            }
        }
        if rects.is_empty() {
            return Ok(None);
        }
        if rects.len() > MAX_DIRTY_RECTS {
            return Ok(Some(vec![self.full_rect()]));
        }
        Ok(Some(rects))
    }

    fn full_rect(&self) -> Rect {
        Rect {
            left: 0,
            top: 0,
            right: i32::try_from(self.width).unwrap_or(i32::MAX),
            bottom: i32::try_from(self.height).unwrap_or(i32::MAX),
        }
    }

    /// Reads one region of the root window into `self.frame`, fixing the
    /// unused alpha byte.
    fn read_region(&mut self, rect: &Rect) -> Result<()> {
        let width = u32::try_from(rect.right - rect.left).unwrap_or(0);
        let height = u32::try_from(rect.bottom - rect.top).unwrap_or(0);
        if width == 0 || height == 0 {
            return Ok(());
        }
        let raw = if let Some((server_id, segment)) = &self.shm {
            self.conn
                .shm_get_image(
                    self.root,
                    i16::try_from(rect.left).unwrap_or(0),
                    i16::try_from(rect.top).unwrap_or(0),
                    u16::try_from(width)?,
                    u16::try_from(height)?,
                    u32::MAX,
                    u8::from(ImageFormat::Z_PIXMAP),
                    *server_id,
                    0,
                )
                .context("reading the root window over MIT-SHM")?
                .reply()
                .context("reading the root window over MIT-SHM")?;
            segment.bytes()[..usize::try_from(width * height * 4)?].to_vec()
        } else {
            self.conn
                .get_image(
                    ImageFormat::Z_PIXMAP,
                    self.root,
                    i16::try_from(rect.left).unwrap_or(0),
                    i16::try_from(rect.top).unwrap_or(0),
                    u16::try_from(width)?,
                    u16::try_from(height)?,
                    u32::MAX,
                )
                .context("reading the root window")?
                .reply()
                .context("reading the root window")?
                .data
        };
        // 24-bit depth over Z_PIXMAP arrives as xRGB8888: B, G, R, X per byte
        // group; make the unused byte an opaque alpha.
        let stride = usize::try_from(self.width)? * 4;
        let row = usize::try_from(width)? * 4;
        for (y, src) in raw
            .as_chunks::<4>()
            .0
            .chunks_exact(usize::try_from(width)?)
            .enumerate()
        {
            let offset = (usize::try_from(rect.top).unwrap_or(0) + y) * stride
                + usize::try_from(rect.left).unwrap_or(0) * 4;
            let dst = &mut self.frame[offset..offset + row];
            for (pixel, src) in dst.as_chunks_mut::<4>().0.iter_mut().zip(src) {
                *pixel = [src[0], src[1], src[2], 0xFF];
            }
        }
        Ok(())
    }

    /// Refreshes the framebuffer from the damaged rects and hands it over.
    fn refresh(&mut self, rects: &[Rect]) -> Result<CapturedFrame> {
        for rect in rects {
            self.read_region(rect)?;
        }
        Ok(CapturedFrame {
            width: self.width,
            height: self.height,
            stride: usize::try_from(self.width)? * 4,
            data: self.frame.clone(),
            dirty_rects: rects.to_vec(),
        })
    }
}

impl FrameSource for X11Capture {
    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let first = std::mem::take(&mut self.first);
        let Some(mut rects) = self.take_damage(if first { Duration::ZERO } else { timeout })?
        else {
            if first {
                // No damage yet: the desktop was drawn before we subscribed,
                // so still hand over the full root once.
                let full = self.full_rect();
                return Ok(Some(self.refresh(&[full])?));
            }
            return Ok(None);
        };
        if first {
            rects = vec![self.full_rect()];
        }
        Ok(Some(self.refresh(&rects)?))
    }

    fn take_cursor_update(&mut self) -> Option<CursorUpdate> {
        self.cursor.take().map(|shape| CursorUpdate {
            visible: Some(true),
            shape: Some(shape),
        })
    }
}

impl Drop for X11Capture {
    fn drop(&mut self) {
        let _ = self.conn.damage_destroy(self.damage);
        if let Some((server_id, _)) = &self.shm {
            let _ = self.conn.shm_detach(*server_id);
        }
    }
}

impl X11Injector {
    fn fake_input(&self, event_type: u8, detail: u8, x: i16, y: i16, what: &str) {
        let delivered = self
            .conn
            .xtest_fake_input(event_type, detail, 0, self.root, x, y, 0)
            .map(|_| ())
            .and_then(|()| self.conn.flush());
        if let Err(err) = delivered {
            warn!(error = %err, "{what} was not delivered to the X session");
        }
    }

    fn click(&self, button: u8, times: i32) {
        for _ in 0..times {
            self.fake_input(BUTTON_PRESS_EVENT, button, 0, 0, "wheel");
            self.fake_input(BUTTON_RELEASE_EVENT, button, 0, 0, "wheel");
        }
    }
}

/// Protocol wheel detents are 120 units (one notch); sub-notch touchpad
/// deltas round to the nearest click but always move at least one.
fn detents_to_clicks(units: i32) -> i32 {
    if units == 0 {
        return 0;
    }
    ((units + 60) / 120).max(1)
}

impl InputInjector for X11Injector {
    fn key(&mut self, down: bool, scancode: u16, extended: bool) {
        let Some(code) = keymap::evdev_keycode(scancode, extended) else {
            debug!(scancode, extended, "key without an evdev mapping; ignored");
            return;
        };
        let Ok(code) = u8::try_from(code + EVDEV_TO_X11) else {
            debug!(scancode, extended, "keycode out of the X11 range; ignored");
            return;
        };
        let event_type = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        self.fake_input(event_type, code, 0, 0, "key");
    }

    #[allow(clippy::cast_possible_truncation)] // logical coordinates always fit an i16
    fn pointer_move(&mut self, display_id: u8, x: u16, y: u16) {
        if display_id != 0 {
            debug!(display_id, "only the first X screen is served");
            return;
        }
        let x = pointer::normalized_to_logical(x, self.width) as i16;
        let y = pointer::normalized_to_logical(y, self.height) as i16;
        self.fake_input(MOTION_NOTIFY_EVENT, 0, x, y, "pointer move");
    }

    fn pointer_button(&mut self, button: PointerButton, down: bool) {
        let code = match button {
            PointerButton::Left => 1,
            PointerButton::Middle => 2,
            PointerButton::Right => 3,
            PointerButton::X1 => 8,
            PointerButton::X2 => 9,
        };
        let event_type = if down {
            BUTTON_PRESS_EVENT
        } else {
            BUTTON_RELEASE_EVENT
        };
        self.fake_input(event_type, code, 0, 0, "pointer button");
    }

    fn pointer_wheel(&mut self, delta: i16, hdelta: i16) {
        // The protocol wheel arrives in Windows-style detents (120 = one
        // wheel notch, positive = up). X wants one button click per notch:
        // 4/5 for up/down, 6/7 for left/right — no sign flip, unlike the
        // portal axis convention.
        let (button, times) = if delta > 0 {
            (WHEEL_UP, i32::from(delta))
        } else {
            (WHEEL_DOWN, -i32::from(delta))
        };
        self.click(button, detents_to_clicks(times));
        let (button, times) = if hdelta > 0 {
            (WHEEL_RIGHT, i32::from(hdelta))
        } else {
            (WHEEL_LEFT, -i32::from(hdelta))
        };
        self.click(button, detents_to_clicks(times));
    }

    fn sync_modifiers(&mut self, caps_lock: bool, num_lock: bool, scroll_lock: bool) {
        debug!(
            caps_lock,
            num_lock, scroll_lock, "lock-key state is not forwarded to the X session"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a live X display with XTEST/XDamage/MIT-SHM (Xvfb serves all).
    #[test]
    #[ignore = "needs a live X display"]
    fn live_x_session_delivers_frames_and_accepts_input() {
        let (mut capture, mut injector) = open().expect("opening the X session");
        let (width, height) = capture.dimensions();
        assert!(width > 0 && height > 0, "no geometry from the X server");
        let frame = capture
            .next_frame(Duration::from_secs(10))
            .expect("reading a frame")
            .expect("a frame within 10 s");
        assert_eq!((frame.width, frame.height), (width, height));
        assert!(
            frame
                .data
                .as_chunks::<4>()
                .0
                .iter()
                .all(|pixel| pixel[3] == 0xFF)
        );
        let lit = frame
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|pixel| pixel[..3] != [0, 0, 0])
            .count();
        println!(
            "x11 first frame: {lit} non-black pixels of {}",
            frame.data.len() / 4
        );
        // Damage must keep flowing after the first frame: moving the pointer
        // redraws the software cursor, so the next frame carries its rects.
        injector.pointer_move(0, 30_000, 30_000);
        let second = capture
            .next_frame(Duration::from_secs(10))
            .expect("reading a second frame")
            .expect("no damage event within 10 s of the first frame");
        println!("x11 second frame: {} dirty rects", second.dirty_rects.len());
        injector.key(true, 0x1E, false);
        injector.key(false, 0x1E, false);
        println!("x11 screen {width}x{height}, first frame ok");
    }

    #[test]
    fn wheel_detents_round_to_clicks() {
        assert_eq!(detents_to_clicks(0), 0);
        assert_eq!(detents_to_clicks(120), 1);
        assert_eq!(detents_to_clicks(240), 2);
        assert_eq!(
            detents_to_clicks(30),
            1,
            "a small touchpad delta still scrolls"
        );
        assert_eq!(detents_to_clicks(179), 1);
        assert_eq!(detents_to_clicks(180), 2);
    }
}
