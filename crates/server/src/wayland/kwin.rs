// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Screen and input of a headless KWin session, through the zkde_screencast
//! stream and the org_kde_kwin_fake_input device the compositor itself offers.
//!
//! No portal and no consent: KWin only exposes these interfaces to clients
//! whose executable matches the `Exec` of an installed `.desktop` file that
//! lists them in `X-KDE-Wayland-Interfaces` (the runner installs
//! `uds-rp-agent.desktop` for this agent). Frames come from the PipeWire node
//! the stream announces; input is injected as evdev codes, which KWin keys
//! with the session keymap (its `kxkbrc`, as with any real keyboard).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use protocol::PointerButton;
use tracing::{debug, warn};
use wayland_client::{
    Connection, Dispatch, Proxy, QueueHandle, delegate_noop,
    globals::{GlobalListContents, registry_queue_init},
    protocol::{wl_output::WlOutput, wl_registry::WlRegistry},
};
use wayland_protocols_plasma::{
    fake_input::client::org_kde_kwin_fake_input::OrgKdeKwinFakeInput,
    screencast::v1::client::{
        zkde_screencast_stream_unstable_v1::{self, ZkdeScreencastStreamUnstableV1},
        zkde_screencast_unstable_v1::ZkdeScreencastUnstableV1,
    },
};

use super::capture::PipeWireCapture;
use super::frame_slot::FrameSlot;
use super::{FORMAT_TIMEOUT, WaylandCapture, keymap, pointer};
use crate::capture::{CapturedFrame, FrameSource};
use crate::input::InputInjector;

/// `zkde_screencast_unstable_v1` pointer mode: no cursor drawn into the
/// frames; shape and position travel as `SPA_META_Cursor` PipeWire metadata.
const POINTER_METADATA: u32 = 4;
/// Axes of `org_kde_kwin_fake_input.axis`, as in `wl_pointer.axis`.
const AXIS_VERTICAL: u32 = 0;
const AXIS_HORIZONTAL: u32 = 1;
/// Wheel delta per detent, in the units KWin feeds its input pipeline with.
const WHEEL_STEP: f64 = 15.0;
/// Time the stream may take to announce its PipeWire node.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct State {
    node: Option<u32>,
    failed: Option<String>,
    closed: bool,
}

impl Dispatch<ZkdeScreencastStreamUnstableV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ZkdeScreencastStreamUnstableV1,
        event: zkde_screencast_stream_unstable_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zkde_screencast_stream_unstable_v1::Event::Created { node } => {
                debug!(node, "KWin screen stream announced");
                state.node = Some(node);
            }
            zkde_screencast_stream_unstable_v1::Event::Failed { error } => {
                state.failed = Some(error);
            }
            zkde_screencast_stream_unstable_v1::Event::Closed => {
                state.closed = true;
            }
            _ => {}
        }
    }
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

delegate_noop!(State: ignore ZkdeScreencastUnstableV1);
delegate_noop!(State: ignore WlOutput);
delegate_noop!(State: ignore OrgKdeKwinFakeInput);

/// Keeps the Wayland connection that drives the stream dispatched; dropping it
/// closes the stream and joins the dispatch thread.
struct StreamGuard {
    stop: Arc<AtomicBool>,
    stream: ZkdeScreencastStreamUnstableV1,
    conn: Connection,
    thread: Option<JoinHandle<()>>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.stream.close();
        let _ = self.conn.flush();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Screen frames read from the KWin stream's PipeWire node.
pub struct KwinCapture {
    capture: WaylandCapture,
    _stream: StreamGuard,
}

impl FrameSource for KwinCapture {
    fn dimensions(&self) -> (u32, u32) {
        self.capture.dimensions()
    }

    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        self.capture.next_frame(timeout)
    }
}

/// Keyboard and pointer of the KWin session, over its own connection.
pub struct KwinInjector {
    conn: Connection,
    fake_input: OrgKdeKwinFakeInput,
    geometry: FrameSlot,
}

impl InputInjector for KwinInjector {
    fn key(&mut self, down: bool, scancode: u16, extended: bool) {
        let Some(code) =
            keymap::evdev_keycode(scancode, extended).and_then(|code| u32::try_from(code).ok())
        else {
            debug!(scancode, extended, "key without an evdev mapping; ignored");
            return;
        };
        self.fake_input.keyboard_key(code, u32::from(down));
        self.flush("key");
    }

    fn pointer_move(&mut self, display_id: u8, x: u16, y: u16) {
        if display_id != 0 {
            debug!(display_id, "only the first KWin stream is served");
            return;
        }
        let Some((width, height)) = self.geometry.geometry() else {
            debug!("the KWin stream has no size yet; pointer move dropped");
            return;
        };
        let (x, y) = (
            pointer::normalized_to_logical(x, width),
            pointer::normalized_to_logical(y, height),
        );
        self.fake_input.pointer_motion_absolute(x, y);
        self.flush("pointer move");
    }

    fn pointer_button(&mut self, button: PointerButton, down: bool) {
        let code = u32::try_from(pointer::evdev_button(button)).unwrap_or(0);
        self.fake_input.button(code, u32::from(down));
        self.flush("pointer button");
    }

    fn pointer_wheel(&mut self, delta: i16, hdelta: i16) {
        let vertical = pointer::vertical_steps(delta);
        if vertical != 0 {
            self.fake_input
                .axis(AXIS_VERTICAL, f64::from(vertical) * WHEEL_STEP);
        }
        let horizontal = pointer::horizontal_steps(hdelta);
        if horizontal != 0 {
            self.fake_input
                .axis(AXIS_HORIZONTAL, f64::from(horizontal) * WHEEL_STEP);
        }
        if vertical != 0 || horizontal != 0 {
            self.flush("wheel");
        }
    }

    fn sync_modifiers(&mut self, caps_lock: bool, num_lock: bool, scroll_lock: bool) {
        debug!(
            caps_lock,
            num_lock, scroll_lock, "lock-key state is not forwarded to the KWin session"
        );
    }
}

impl KwinInjector {
    fn flush(&self, what: &str) {
        if let Err(err) = self.conn.flush() {
            warn!(error = %err, "{what} was not delivered to the KWin session");
        }
    }
}

/// Opens the headless KWin session of this process's user: binds the screen
/// stream on one Wayland connection and the fake input device on another.
/// Blocks until the stream has announced its PipeWire node and negotiated its
/// format. `runtime_dir` is only used to locate the user's PipeWire daemon.
pub fn open(_runtime_dir: &Path) -> Result<(KwinCapture, KwinInjector)> {
    let conn = Connection::connect_to_env().context("connecting to the KWin session")?;
    let (globals, mut queue) =
        registry_queue_init::<State>(&conn).context("cannot list the KWin globals")?;
    let qh = queue.handle();
    let mut state = State::default();

    let output: WlOutput = globals
        .bind(&qh, 1..=4, ())
        .context("the KWin session has no wl_output")?;
    // KWin 6.3 advertises v5 of the stream; the bindings cover up to v4, and
    // everything this client needs (stream_output + created/failed) is in v1.
    let screencast: ZkdeScreencastUnstableV1 = globals.bind(&qh, 1..=4, ()).context(
        "KWin does not expose zkde_screencast_unstable_v1; is uds-rp-agent.desktop \
         installed and XDG_MENU_PREFIX=plasma- set?",
    )?;
    queue
        .roundtrip(&mut state)
        .context("the KWin session did not answer the global binds")?;

    let stream = screencast.stream_output(&output, POINTER_METADATA, &qh, ());
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while state.node.is_none() && state.failed.is_none() {
        if Instant::now() >= deadline {
            bail!("the KWin screen stream did not start in time");
        }
        conn.flush()
            .context("cannot ask KWin for the screen stream")?;
        queue
            .roundtrip(&mut state)
            .context("the KWin screen stream did not answer")?;
    }
    if let Some(error) = state.failed.take() {
        bail!("KWin refused the screen stream: {error}");
    }
    let node_id = state.node.expect("checked above");

    let slot = FrameSlot::new();
    let cursor = crate::wayland::capture::CursorSlot::new_premultiplied();
    let pipewire = PipeWireCapture::start_daemon(node_id, slot.clone(), cursor.clone())?;
    let (width, height) = slot
        .wait_geometry(FORMAT_TIMEOUT)
        .context("the KWin screen stream did not negotiate a format")?;

    let stop = Arc::new(AtomicBool::new(false));
    let dispatch_thread = {
        let stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("kwin-events".to_string())
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if queue.blocking_dispatch(&mut state).is_err() {
                        warn!("the KWin session connection ended; screen capture stops");
                        break;
                    }
                }
            })
            .context("starting the KWin event thread")?
    };
    let capture = KwinCapture {
        capture: WaylandCapture {
            slot: slot.clone(),
            cursor,
            dims: (width, height),
            _pipewire: pipewire,
        },
        _stream: StreamGuard {
            stop,
            stream,
            conn,
            thread: Some(dispatch_thread),
        },
    };

    let injector = connect_fake_input(slot)?;
    Ok((capture, injector))
}

/// Binds the fake input device on its own connection and authenticates it, so
/// KWin accepts the events that follow.
fn connect_fake_input(geometry: FrameSlot) -> Result<KwinInjector> {
    let conn = Connection::connect_to_env().context("connecting to the KWin session")?;
    let (globals, mut queue) =
        registry_queue_init::<State>(&conn).context("cannot list the KWin globals")?;
    // keyboard_key is since v4; KWin 6.3 offers v5, which the bindings cover.
    let fake_input: OrgKdeKwinFakeInput = globals.bind(&queue.handle(), 4..=5, ()).context(
        "KWin does not expose org_kde_kwin_fake_input; is uds-rp-agent.desktop \
         installed and XDG_MENU_PREFIX=plasma- set?",
    )?;
    let mut state = State::default();
    fake_input.authenticate(
        "udsrp".to_string(),
        "UDS Remote Protocol session".to_string(),
    );
    queue
        .roundtrip(&mut state)
        .context("the KWin session did not authenticate the input device")?;
    Ok(KwinInjector {
        conn,
        fake_input,
        geometry,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a live headless KWin session of the user: run it as that user,
    /// with `XDG_RUNTIME_DIR` and `WAYLAND_DISPLAY` of the session.
    #[test]
    #[ignore = "needs a live headless KWin session with zkde_screencast and fake_input"]
    fn live_kwin_session_delivers_frames_and_accepts_input() {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR is not set");
        let (mut capture, mut injector) =
            open(Path::new(&runtime_dir)).expect("opening the KWin session");
        let (width, height) = capture.dimensions();
        assert!(width > 0 && height > 0, "no geometry from the KWin stream");
        let frame = capture
            .next_frame(Duration::from_secs(10))
            .expect("reading a frame")
            .expect("a frame within 10 s");
        assert_eq!((frame.width, frame.height), (width, height));
        injector.key(true, 0x1E, false);
        injector.key(false, 0x1E, false);
        println!("kwin stream {width}x{height}, first frame ok");
    }
}
