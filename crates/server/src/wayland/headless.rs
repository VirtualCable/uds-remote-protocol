// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Client of a headless wlroots compositor. Frames come from
//! `zwlr_screencopy` and input goes through `zwlr_virtual_pointer` and
//! `zwp_virtual_keyboard`. None of them asks for consent: the compositor
//! belongs to the user the agent logged in, so nobody is there to click a
//! portal dialog.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr;
use std::slice;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use tracing::{debug, warn};
use wayland_client::{
    Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum, delegate_noop,
    globals::{GlobalListContents, registry_queue_init},
    protocol::{
        wl_buffer::{self, WlBuffer},
        wl_output::{self, WlOutput},
        wl_pointer::{Axis, ButtonState},
        wl_registry::WlRegistry,
        wl_seat::{self, WlSeat},
        wl_shm::{self, WlShm},
        wl_shm_pool::WlShmPool,
    },
};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
    zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
};
use wayland_protocols_wlr::{
    screencopy::v1::client::{
        zwlr_screencopy_frame_v1::{self, ZwlrScreencopyFrameV1},
        zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1,
    },
    virtual_pointer::v1::client::{
        zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1,
        zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1,
    },
};
use xkbcommon::xkb;

use super::keymap;
use super::pixels::{self, PixelFormat};
use crate::capture::{CapturedFrame, FrameSource, Rect};
use crate::input::InputInjector;
use protocol::PointerButton;

/// Full range of the normalized pointer coordinates the protocol carries.
const POINTER_EXTENT: u32 = 65535;
/// Pixels reported per wheel detent; compositors scale discrete steps by it.
const WHEEL_STEP_PIXELS: f64 = 15.0;
/// `wl_keyboard.keymap_format` value for XKB text keymaps.
const KEYMAP_FORMAT_XKB_V1: u32 = 1;
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct FrameEvents {
    buffer: Option<(WEnum<wl_shm::Format>, u32, u32, u32)>,
    buffer_done: bool,
    ready: bool,
    failed: bool,
}

#[derive(Default)]
struct State {
    frame: FrameEvents,
    output_size: Option<(u32, u32)>,
}

/// One connection to a headless compositor, with the globals the session needs.
pub struct HeadlessSession {
    conn: Connection,
    queue: EventQueue<State>,
    state: State,
    shm: WlShm,
    output: WlOutput,
    screencopy: ZwlrScreencopyManagerV1,
    pointer: ZwlrVirtualPointerV1,
    keyboard: ZwpVirtualKeyboardV1,
    started: Instant,
}

impl HeadlessSession {
    /// Connects to the compositor listening on `socket` and creates the
    /// virtual pointer and keyboard on its seat.
    pub fn connect(socket: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket)
            .with_context(|| format!("cannot connect to {}", socket.display()))?;
        let conn = Connection::from_socket(stream).context("not a Wayland socket")?;
        let (globals, mut queue) =
            registry_queue_init::<State>(&conn).context("cannot list the compositor globals")?;
        let qh = queue.handle();
        let mut state = State::default();

        let output: WlOutput = globals
            .bind(&qh, 1..=4, ())
            .context("the compositor has no wl_output")?;
        let seat: WlSeat = globals
            .bind(&qh, 1..=7, ())
            .context("the compositor has no wl_seat")?;
        let shm: WlShm = globals
            .bind(&qh, 1..=1, ())
            .context("the compositor has no wl_shm")?;
        let screencopy: ZwlrScreencopyManagerV1 = globals
            .bind(&qh, 1..=3, ())
            .context("the compositor has no zwlr_screencopy_manager_v1")?;
        let pointer_manager: ZwlrVirtualPointerManagerV1 = globals
            .bind(&qh, 1..=2, ())
            .context("the compositor has no zwlr_virtual_pointer_manager_v1")?;
        let keyboard_manager: ZwpVirtualKeyboardManagerV1 = globals
            .bind(&qh, 1..=1, ())
            .context("the compositor has no zwp_virtual_keyboard_manager_v1")?;

        queue
            .roundtrip(&mut state)
            .context("the compositor did not answer the global binds")?;
        let pointer =
            pointer_manager.create_virtual_pointer_with_output(Some(&seat), Some(&output), &qh, ());
        let keyboard = keyboard_manager.create_virtual_keyboard(&seat, &qh, ());
        upload_default_keymap(&keyboard)?;
        queue
            .roundtrip(&mut state)
            .context("the compositor rejected the virtual input devices")?;

        Ok(Self {
            conn,
            queue,
            state,
            shm,
            output,
            screencopy,
            pointer,
            keyboard,
            started: Instant::now(),
        })
    }

    /// Captures the whole output as a tightly packed BGRA frame.
    pub fn capture(&mut self) -> Result<CapturedFrame> {
        let qh = self.queue.handle();
        self.state.frame = FrameEvents::default();
        let frame = self.screencopy.capture_output(1, &self.output, &qh, ());
        self.wait_until(|s| s.frame.buffer_done || s.frame.failed)?;
        if self.state.frame.failed {
            bail!("the compositor refused the screen capture");
        }
        let (wl_format, width, height, stride) = self
            .state
            .frame
            .buffer
            .ok_or_else(|| anyhow!("the compositor sent no buffer description"))?;
        let WEnum::Value(shm_format) = wl_format else {
            bail!("the compositor offered an unknown shm format");
        };
        let format = pixel_format(shm_format)?;
        let len = usize::try_from(stride)? * usize::try_from(height)?;
        let shm = ShmBuffer::new(len)?;
        let pool: WlShmPool = self
            .shm
            .create_pool(shm.fd().as_fd(), i32::try_from(len)?, &qh, ());
        let buffer: WlBuffer = pool.create_buffer(
            0,
            i32::try_from(width)?,
            i32::try_from(height)?,
            i32::try_from(stride)?,
            shm_format,
            &qh,
            (),
        );
        frame.copy(&buffer);
        self.conn.flush().context("cannot send the frame copy")?;
        self.wait_until(|s| s.frame.ready || s.frame.failed)?;
        if self.state.frame.failed {
            bail!("the compositor failed to copy the frame");
        }
        let data = pixels::to_bgra(format, width, height, usize::try_from(stride)?, shm.bytes())?;
        frame.destroy();
        buffer.destroy();
        pool.destroy();
        self.conn.flush()?;
        Ok(CapturedFrame {
            width,
            height,
            stride: usize::try_from(width)? * 4,
            data,
            dirty_rects: vec![Rect {
                left: 0,
                top: 0,
                right: i32::try_from(width)?,
                bottom: i32::try_from(height)?,
            }],
        })
    }

    fn send_key(&mut self, keycode: u32, pressed: bool) -> Result<()> {
        self.keyboard
            .key(self.time_ms(), keycode, u32::from(pressed));
        self.flush_requests()
    }

    fn send_motion(&mut self, x: u32, y: u32) -> Result<()> {
        self.pointer
            .motion_absolute(self.time_ms(), x, y, POINTER_EXTENT, POINTER_EXTENT);
        self.pointer.frame();
        self.flush_requests()
    }

    fn send_button(&mut self, button: u32, pressed: bool) -> Result<()> {
        let state = if pressed {
            ButtonState::Pressed
        } else {
            ButtonState::Released
        };
        self.pointer.button(self.time_ms(), button, state);
        self.pointer.frame();
        self.flush_requests()
    }

    fn send_axis(&mut self, axis: Axis, steps: i32) -> Result<()> {
        if steps == 0 {
            return Ok(());
        }
        self.pointer.axis_discrete(
            self.time_ms(),
            axis,
            f64::from(steps) * WHEEL_STEP_PIXELS,
            steps,
        );
        self.pointer.frame();
        self.flush_requests()
    }

    fn time_ms(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX)
    }

    fn flush_requests(&self) -> Result<()> {
        self.conn.flush().context("cannot send the input event")
    }

    /// Dispatches events until `done` holds, waiting at most `FRAME_TIMEOUT`.
    fn wait_until(&mut self, done: impl Fn(&State) -> bool) -> Result<()> {
        let deadline = Instant::now() + FRAME_TIMEOUT;
        loop {
            self.queue
                .dispatch_pending(&mut self.state)
                .context("cannot dispatch compositor events")?;
            if done(&self.state) {
                return Ok(());
            }
            self.conn.flush()?;
            let Some(guard) = self.queue.prepare_read() else {
                continue;
            };
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| anyhow!("timed out waiting for the compositor"))?;
            if !poll_readable(guard.connection_fd().as_raw_fd(), remaining)? {
                drop(guard);
                bail!("timed out waiting for the compositor");
            }
            guard.read().context("cannot read compositor events")?;
        }
    }
}

impl FrameSource for HeadlessSession {
    fn dimensions(&self) -> (u32, u32) {
        self.state.output_size.unwrap_or((0, 0))
    }

    /// Screencopy is pull-based: every call captures one frame. The timeout is
    /// not used yet, so the caller paces the loop.
    fn next_frame(&mut self, _timeout: Duration) -> Result<Option<CapturedFrame>> {
        self.capture().map(Some)
    }
}

impl InputInjector for HeadlessSession {
    fn key(&mut self, down: bool, scancode: u16, extended: bool) {
        if let Some(code) = keymap::evdev_keycode(scancode, extended) {
            log_on_error(self.send_key(u32::try_from(code).unwrap_or(0), down), "key");
        } else {
            debug!(scancode, extended, "key without an evdev mapping; ignored");
        }
    }

    fn pointer_move(&mut self, display_id: u8, x: u16, y: u16) {
        if display_id != 0 {
            debug!(display_id, "only the first output is served");
            return;
        }
        log_on_error(self.send_motion(u32::from(x), u32::from(y)), "pointer move");
    }

    fn pointer_button(&mut self, button: PointerButton, down: bool) {
        let code = keymap_button(button);
        log_on_error(self.send_button(code, down), "pointer button");
    }

    fn pointer_wheel(&mut self, delta: i16, hdelta: i16) {
        log_on_error(
            self.send_axis(Axis::VerticalScroll, super::pointer::vertical_steps(delta)),
            "wheel",
        );
        log_on_error(
            self.send_axis(
                Axis::HorizontalScroll,
                super::pointer::horizontal_steps(hdelta),
            ),
            "wheel",
        );
    }

    fn sync_modifiers(&mut self, caps_lock: bool, num_lock: bool, scroll_lock: bool) {
        debug!(
            caps_lock,
            num_lock, scroll_lock, "lock-key state is not forwarded"
        );
    }
}

fn keymap_button(button: PointerButton) -> u32 {
    u32::try_from(super::pointer::evdev_button(button)).unwrap_or(0)
}

fn log_on_error(result: Result<()>, what: &str) {
    if let Err(e) = result {
        warn!(error = %e, "{what} was not delivered");
    }
}

fn pixel_format(format: wl_shm::Format) -> Result<PixelFormat> {
    match format {
        wl_shm::Format::Xrgb8888 => Ok(PixelFormat::Bgrx),
        wl_shm::Format::Argb8888 => Ok(PixelFormat::Bgra),
        wl_shm::Format::Xbgr8888 => Ok(PixelFormat::Rgbx),
        wl_shm::Format::Abgr8888 => Ok(PixelFormat::Rgba),
        other => bail!("unsupported screen format {other:?}"),
    }
}

fn upload_default_keymap(keyboard: &ZwpVirtualKeyboardV1) -> Result<()> {
    // The keymap follows the system's keyboard configuration (the golden
    // image's layout), not a hardcoded "us": wlroots compositors key the
    // injected scancodes with the keymap uploaded here, and GNOME applies
    // its session layout on top.
    let names = keymap::system_names();
    let context = xkb::Context::new(xkb::CONTEXT_NO_FLAGS);
    let compiled = xkb::Keymap::new_from_names(
        &context,
        &names.rules,
        &names.model,
        &names.layout,
        &names.variant,
        (!names.options.is_empty()).then(|| names.options.clone()),
        xkb::KEYMAP_COMPILE_NO_FLAGS,
    )
    .ok_or_else(|| anyhow!("cannot compile the default keymap"))?;
    let mut text = compiled
        .get_as_string(xkb::KEYMAP_FORMAT_TEXT_V1)
        .into_bytes();
    text.push(0);
    let fd = memfd_with(&text)?;
    keyboard.keymap(KEYMAP_FORMAT_XKB_V1, fd.as_fd(), u32::try_from(text.len())?);
    Ok(())
}

fn memfd_with(bytes: &[u8]) -> Result<OwnedFd> {
    let fd = memfd(bytes.len())?;
    let mut file = File::from(fd);
    file.write_all(bytes).context("cannot write the keymap")?;
    Ok(OwnedFd::from(file))
}

fn memfd(len: usize) -> Result<OwnedFd> {
    let name = CString::new("udsrp-wlroots").expect("static name has no NUL");
    // SAFETY: `name` is a valid NUL-terminated string that outlives the call.
    let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("memfd_create failed");
    }
    // SAFETY: memfd_create returned a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let size = libc::off_t::try_from(len)?;
    // SAFETY: `fd` is a valid memfd owned by this function.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size) } != 0 {
        return Err(io::Error::last_os_error()).context("ftruncate failed");
    }
    Ok(fd)
}

/// Shared-memory block the compositor writes a frame into.
struct ShmBuffer {
    fd: OwnedFd,
    map: *mut libc::c_void,
    len: usize,
}

impl ShmBuffer {
    fn new(len: usize) -> Result<Self> {
        let fd = memfd(len)?;
        // SAFETY: `fd` is a memfd of `len` bytes; the mapping is undone in Drop.
        let map = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error()).context("mmap failed");
        }
        Ok(Self { fd, map, len })
    }

    fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping is `len` readable bytes for as long as `self` lives.
        unsafe { slice::from_raw_parts(self.map.cast::<u8>(), self.len) }
    }
}

impl Drop for ShmBuffer {
    fn drop(&mut self) {
        // SAFETY: `map` and `len` come from the successful mmap in `new`.
        unsafe {
            libc::munmap(self.map, self.len);
        }
    }
}

fn poll_readable(fd: i32, timeout: Duration) -> Result<bool> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: `pollfd` is one valid entry and the count matches it.
    let ready = unsafe { libc::poll(ptr::from_mut(&mut pollfd), 1, millis) };
    if ready < 0 {
        return Err(io::Error::last_os_error()).context("poll failed");
    }
    Ok(ready > 0)
}

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlOutput, ()> for State {
    fn event(
        state: &mut Self,
        _: &WlOutput,
        event: wl_output::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Mode { width, height, .. } = event {
            state.output_size = Some((
                u32::try_from(width).unwrap_or(0),
                u32::try_from(height).unwrap_or(0),
            ));
        }
    }
}

impl Dispatch<WlSeat, ()> for State {
    fn event(
        _: &mut Self,
        _: &WlSeat,
        _: wl_seat::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlShm, ()> for State {
    fn event(
        _: &mut Self,
        _: &WlShm,
        _: wl_shm::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlBuffer, ()> for State {
    fn event(
        _: &mut Self,
        _: &WlBuffer,
        _: wl_buffer::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwlrScreencopyFrameV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_screencopy_frame_v1::Event::Buffer {
                format,
                width,
                height,
                stride,
            } => state.frame.buffer = Some((format, width, height, stride)),
            zwlr_screencopy_frame_v1::Event::BufferDone => state.frame.buffer_done = true,
            zwlr_screencopy_frame_v1::Event::Ready { .. } => state.frame.ready = true,
            zwlr_screencopy_frame_v1::Event::Failed => state.frame.failed = true,
            _ => {}
        }
    }
}

delegate_noop!(State: ZwlrScreencopyManagerV1);
delegate_noop!(State: ZwlrVirtualPointerManagerV1);
delegate_noop!(State: ZwlrVirtualPointerV1);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);
delegate_noop!(State: ZwpVirtualKeyboardV1);
delegate_noop!(State: WlShmPool);

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{HeadlessSession, pixel_format};
    use crate::capture::{CapturedFrame, FrameSource};
    use crate::input::InputInjector;
    use crate::wayland::pixels::PixelFormat;
    use protocol::PointerButton;
    use wayland_client::protocol::wl_shm::Format;

    /// evdev `KEY_X`, the key the lab sway config binds to a marker file.
    const KEY_X: u32 = 45;

    #[test]
    fn shm_formats_map_to_the_pixel_layouts_the_encoder_reads() {
        assert_eq!(pixel_format(Format::Xrgb8888).unwrap(), PixelFormat::Bgrx);
        assert_eq!(pixel_format(Format::Argb8888).unwrap(), PixelFormat::Bgra);
        assert_eq!(pixel_format(Format::Xbgr8888).unwrap(), PixelFormat::Rgbx);
        assert_eq!(pixel_format(Format::Abgr8888).unwrap(), PixelFormat::Rgba);
        assert!(pixel_format(Format::Rgb565).is_err());
    }

    /// Pixel coordinates whose color differs between two frames of the same size.
    fn differing_pixels(before: &CapturedFrame, after: &CapturedFrame) -> Vec<(u32, u32)> {
        assert_eq!((before.width, before.height), (after.width, after.height));
        let width = usize::try_from(before.width).expect("width fits in usize");
        let (old, _) = before.data.as_chunks::<4>();
        let (new, _) = after.data.as_chunks::<4>();
        old.iter()
            .zip(new)
            .enumerate()
            .filter(|(_, (old, new))| old != new)
            .map(|(index, _)| {
                let x = u32::try_from(index % width).unwrap_or(u32::MAX);
                let y = u32::try_from(index / width).unwrap_or(u32::MAX);
                (x, y)
            })
            .collect()
    }

    /// Where a normalized pointer coordinate lands on an axis `extent` pixels long.
    fn pointer_pixel(normalized: u16, extent: u32) -> u32 {
        let last = u64::from(extent.saturating_sub(1));
        u32::try_from(u64::from(normalized) * last / 65535).unwrap_or(0)
    }

    fn change_near(changes: &[(u32, u32)], x: u32, y: u32, radius: u32) -> bool {
        changes
            .iter()
            .any(|&(cx, cy)| cx.abs_diff(x) <= radius && cy.abs_diff(y) <= radius)
    }

    fn wait_for_file(path: &Path, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if path.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn env_path(name: &str) -> PathBuf {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name}")))
    }

    /// Needs a live headless sway started by `login-probe` with the lab config
    /// that binds key `x` and mouse button 1 to creating marker files.
    ///
    /// ```text
    /// UDSRP_HEADLESS_SOCKET=/run/user/1000/wayland-2 \
    /// UDSRP_HEADLESS_KEY_MARKER=$HOME/marker-key-x \
    /// UDSRP_HEADLESS_BUTTON_MARKER=$HOME/marker-button1 \
    /// cargo test -p server --features wayland-headless --lib live_headless -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "needs a live headless compositor and the lab marker config"]
    fn live_headless_session_captures_and_injects() {
        let socket = env_path("UDSRP_HEADLESS_SOCKET");
        let key_marker = env_path("UDSRP_HEADLESS_KEY_MARKER");
        let button_marker = env_path("UDSRP_HEADLESS_BUTTON_MARKER");
        let _ = fs::remove_file(&key_marker);
        let _ = fs::remove_file(&button_marker);

        let mut session = HeadlessSession::connect(&socket).expect("connect to the compositor");
        let (width, height) = session.dimensions();
        let frame = session
            .next_frame(Duration::from_millis(0))
            .expect("capture")
            .expect("a frame");
        eprintln!(
            "captured {}x{} (output reports {width}x{height})",
            frame.width, frame.height
        );
        assert!(frame.width > 0 && frame.height > 0);
        assert_eq!(frame.data.len(), frame.stride * frame.height as usize);
        let (pixels, _) = frame.data.as_chunks::<4>();
        assert!(pixels.iter().all(|pixel| pixel[3] == 0xFF));

        let key_x = u16::try_from(KEY_X).expect("KEY_X fits in a scancode");
        session.key(true, key_x, false);
        session.key(false, key_x, false);
        assert!(
            wait_for_file(&key_marker, Duration::from_secs(5)),
            "the virtual keyboard key did not reach the compositor"
        );

        // The cursor is composited into the frames, so moving the pointer changes
        // pixels around its old and new positions.
        let (first_x, first_y) = (16384_u16, 16384_u16);
        let (second_x, second_y) = (49152_u16, 49152_u16);
        session.pointer_move(0, first_x, first_y);
        let at_first = session.capture().expect("capture at the first position");
        session.pointer_move(0, second_x, second_y);
        let at_second = session.capture().expect("capture at the second position");
        let changes = differing_pixels(&at_first, &at_second);
        let (w, h) = (at_second.width, at_second.height);
        let (x1, y1) = (pointer_pixel(first_x, w), pointer_pixel(first_y, h));
        let (x2, y2) = (pointer_pixel(second_x, w), pointer_pixel(second_y, h));
        assert!(
            change_near(&changes, x1, y1, 24) && change_near(&changes, x2, y2, 24),
            "the pointer did not move to ({x1},{y1}) and ({x2},{y2}); {} pixels changed",
            changes.len()
        );

        session.pointer_move(0, 32768, 32768);
        session.pointer_button(PointerButton::Left, true);
        session.pointer_button(PointerButton::Left, false);
        assert!(
            wait_for_file(&button_marker, Duration::from_secs(5)),
            "the virtual pointer button did not reach the compositor"
        );
    }
}
