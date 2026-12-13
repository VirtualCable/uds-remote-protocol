// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Screen and input of a GNOME Shell session, through the ScreenCast and
//! RemoteDesktop services that Mutter exposes on the session bus.
//!
//! The portal asks the user for consent; these services do not, because the
//! session belongs to the account the runner logged in. Frames come from the
//! PipeWire stream Mutter announces, and input goes through the Notify calls of
//! the RemoteDesktop session that drives that stream.

use std::collections::{HashMap, VecDeque};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc as std_mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use protocol::PointerButton;
use serde::Serialize;
use tokio::sync::Notify;
use tokio::time::timeout;
use tracing::{debug, warn};
use zbus::names::BusName;
use zbus::zvariant::DynamicType;
use zbus::{Connection, Message, OwnedObjectPath, OwnedVariant, Proxy, Variant, fdo};

use super::capture::PipeWireCapture;
use super::frame_slot::FrameSlot;
use super::keymap;
use super::pointer;
use super::portal::PortalStream;
use super::capture::CursorSlot;
use super::{FORMAT_TIMEOUT, WaylandCapture};
use crate::input::InputInjector;

const SCREEN_CAST: &str = "org.gnome.Mutter.ScreenCast";
const SCREEN_CAST_PATH: &str = "/org/gnome/Mutter/ScreenCast";
const SCREEN_CAST_SESSION: &str = "org.gnome.Mutter.ScreenCast.Session";
const SCREEN_CAST_STREAM: &str = "org.gnome.Mutter.ScreenCast.Stream";
const REMOTE_DESKTOP: &str = "org.gnome.Mutter.RemoteDesktop";
const REMOTE_DESKTOP_PATH: &str = "/org/gnome/Mutter/RemoteDesktop";
const REMOTE_DESKTOP_SESSION: &str = "org.gnome.Mutter.RemoteDesktop.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// `cursor-mode` 2 keeps the pointer out of the frames and reports it as
/// PipeWire cursor metadata instead (position, hotspot and bitmap), which
/// the cursor channel forwards to the client. Mode 1 would draw it into
/// the frames: the user then sees a lagging second pointer chasing theirs.
const CURSOR_METADATA: u32 = 2;
/// Axes of `NotifyPointerAxisDiscrete`, as in the portal's RemoteDesktop spec.
const AXIS_VERTICAL: u32 = 0;
const AXIS_HORIZONTAL: u32 = 1;
/// Time the session may take to start: its services on the bus, then its PipeWire
/// stream.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Commands the input queue holds. Consecutive moves share one place; when the queue
/// is full of other commands, the input session is closed.
const INPUT_QUEUE_CAPACITY: usize = 1024;
/// Time one input call may take on the bus. Past it the input session is closed.
const INPUT_CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// One input event for the session thread, already in Mutter's units.
#[derive(Debug, Clone, PartialEq)]
enum MutterCommand {
    Key {
        keycode: u32,
        pressed: bool,
    },
    Button {
        button: i32,
        pressed: bool,
    },
    /// Moves the pointer to a normalized position. A run of consecutive moves is
    /// applied as its last position.
    Motion {
        x: u16,
        y: u16,
    },
    Scroll {
        axis: u32,
        steps: i32,
    },
}

/// Keyboard and pointer of a started GNOME session. Dropping it ends the session.
pub struct MutterInjector {
    queue: Arc<InputQueue>,
    vertical_remainder: i32,
    horizontal_remainder: i32,
}

impl Drop for MutterInjector {
    fn drop(&mut self) {
        self.queue.close();
    }
}

impl MutterInjector {
    fn send(&self, command: MutterCommand) {
        self.queue.push(command);
    }
}

/// Input waiting for the session thread, in the order it was sent. A move that
/// follows a move replaces it, so a burst of moves takes one place.
struct InputQueue {
    state: Mutex<QueueState>,
    ready: Notify,
}

#[derive(Default)]
struct QueueState {
    commands: VecDeque<MutterCommand>,
    closed: bool,
}

impl QueueState {
    /// Drops the commands still queued. `pop` returns nothing after this.
    fn close(&mut self) {
        self.closed = true;
        self.commands.clear();
    }
}

impl InputQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            ready: Notify::new(),
        }
    }

    fn push(&self, command: MutterCommand) {
        let mut state = self.lock();
        if state.closed {
            return;
        }
        if matches!(command, MutterCommand::Motion { .. })
            && matches!(state.commands.back(), Some(MutterCommand::Motion { .. }))
        {
            state.commands.pop_back();
        }
        if state.commands.len() == INPUT_QUEUE_CAPACITY {
            state.close();
            drop(state);
            warn!("the GNOME input queue is full; closing the input session");
            self.ready.notify_one();
            return;
        }
        state.commands.push_back(command);
        drop(state);
        self.ready.notify_one();
    }

    /// The oldest queued command. `None` when nothing is queued or the queue is closed.
    fn try_pop(&self) -> Option<MutterCommand> {
        let mut state = self.lock();
        if state.closed {
            return None;
        }
        state.commands.pop_front()
    }

    /// Waits for the next command. `None` once the queue is closed.
    async fn pop(&self) -> Option<MutterCommand> {
        loop {
            if self.is_closed() {
                return None;
            }
            if let Some(command) = self.try_pop() {
                return Some(command);
            }
            self.ready.notified().await;
        }
    }

    /// Drops what is queued and wakes a session thread that waits for input.
    fn close(&self) {
        self.lock().close();
        self.ready.notify_one();
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .expect("the GNOME input queue lock is not poisoned")
    }
}

impl InputInjector for MutterInjector {
    fn key(&mut self, down: bool, scancode: u16, extended: bool) {
        let Some(keycode) =
            keymap::evdev_keycode(scancode, extended).and_then(|code| u32::try_from(code).ok())
        else {
            debug!(scancode, extended, "key without an evdev mapping; ignored");
            return;
        };
        self.send(MutterCommand::Key {
            keycode,
            pressed: down,
        });
    }

    fn pointer_move(&mut self, display_id: u8, x: u16, y: u16) {
        if display_id != 0 {
            debug!(display_id, "only the first GNOME stream is served");
            return;
        }
        self.send(MutterCommand::Motion { x, y });
    }

    fn pointer_button(&mut self, button: PointerButton, down: bool) {
        self.send(MutterCommand::Button {
            button: pointer::evdev_button(button),
            pressed: down,
        });
    }

    fn pointer_wheel(&mut self, delta: i16, hdelta: i16) {
        // NotifyPointerAxisDiscrete counts clicks, not protocol delta units.
        let vertical = pointer::discrete_clicks(
            &mut self.vertical_remainder,
            pointer::vertical_steps(delta),
        );
        if vertical != 0 {
            self.send(MutterCommand::Scroll {
                axis: AXIS_VERTICAL,
                steps: vertical,
            });
        }
        let horizontal = pointer::discrete_clicks(
            &mut self.horizontal_remainder,
            pointer::horizontal_steps(hdelta),
        );
        if horizontal != 0 {
            self.send(MutterCommand::Scroll {
                axis: AXIS_HORIZONTAL,
                steps: horizontal,
            });
        }
    }

    fn sync_modifiers(&mut self, caps_lock: bool, num_lock: bool, scroll_lock: bool) {
        debug!(
            caps_lock,
            num_lock, scroll_lock, "lock-key state is not forwarded to the GNOME session"
        );
    }
}

/// Opens the GNOME session of the user on the session bus of this process.
/// `runtime_dir` is the user's `XDG_RUNTIME_DIR`, where PipeWire listens.
/// Blocks until the screen stream has negotiated its format.
pub fn open(runtime_dir: &Path) -> Result<(WaylandCapture, MutterInjector)> {
    let (ready_tx, ready_rx) = std_mpsc::channel();
    let queue = Arc::new(InputQueue::new());
    // Created before the thread: if opening fails below, dropping it ends the thread.
    let injector = MutterInjector {
        queue: Arc::clone(&queue),
        vertical_remainder: 0,
        horizontal_remainder: 0,
    };
    let slot = FrameSlot::new();
    let (thread_queue, thread_slot) = (queue, slot.clone());
    thread::Builder::new()
        .name("gnome-session".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    let _ = ready_tx.send(Err(err.into()));
                    return;
                }
            };
            runtime.block_on(run(ready_tx, thread_queue, thread_slot));
        })
        .context("starting the GNOME session thread")?;
    let node_id = ready_rx
        .recv_timeout(SETUP_TIMEOUT)
        .context("the GNOME session did not start in time")??;

    let cursor = CursorSlot::new();
    let pipewire = PipeWireCapture::start(
        connect_pipewire(runtime_dir)?,
        PortalStream {
            node_id,
            serial: None,
            size: (0, 0),
        },
        slot.clone(),
        cursor.clone(),
    )?;
    let (width, height) = slot
        .wait_geometry(FORMAT_TIMEOUT)
        .context("the GNOME screen stream did not negotiate a format")?;
    Ok((
        WaylandCapture {
            slot,
            cursor,
            dims: (width, height),
            _pipewire: pipewire,
        },
        injector,
    ))
}

/// Runs the session on the thread's runtime: starts the RemoteDesktop session
/// within `SETUP_TIMEOUT` (if Mutter never answers, the thread ends), reports its
/// stream, then applies input until the injector goes away.
async fn run(ready: std_mpsc::Sender<Result<u32>>, queue: Arc<InputQueue>, geometry: FrameSlot) {
    let session = match timeout(SETUP_TIMEOUT, start()).await {
        Ok(Ok(session)) => session,
        Ok(Err(err)) => {
            let _ = ready.send(Err(err));
            return;
        }
        Err(_) => {
            let _ = ready.send(Err(anyhow::anyhow!(
                "the GNOME session did not register its services in time"
            )));
            return;
        }
    };
    let _ = ready.send(Ok(session.node_id));
    while let Some(command) = queue.pop().await {
        match within(INPUT_CALL_TIMEOUT, session.apply(command, &geometry)).await {
            Some(Ok(())) => {}
            Some(Err(err)) => warn!("GNOME input event failed: {err:#}"),
            None => {
                warn!("GNOME did not answer an input call in time; closing the input session");
                queue.close();
                break;
            }
        }
    }
    session.stop().await;
}

/// `None` when `call` did not finish within `deadline`.
async fn within<T>(
    deadline: Duration,
    call: impl std::future::Future<Output = Result<T>>,
) -> Option<Result<T>> {
    timeout(deadline, call).await.ok()
}

/// A started RemoteDesktop session and the ScreenCast stream it drives.
struct Session {
    connection: Connection,
    remote_desktop: OwnedObjectPath,
    stream: OwnedObjectPath,
    node_id: u32,
}

impl Session {
    /// Applies one queued event. A move reads the stream size as it is when it is
    /// applied, so it lands where the client pointed on the stream as it is now.
    async fn apply(&self, command: MutterCommand, geometry: &FrameSlot) -> Result<()> {
        let remote = self.remote_desktop.as_str();
        match command {
            MutterCommand::Key { keycode, pressed } => {
                call(
                    &self.connection,
                    REMOTE_DESKTOP,
                    remote,
                    REMOTE_DESKTOP_SESSION,
                    "NotifyKeyboardKeycode",
                    &(keycode, pressed),
                )
                .await?;
            }
            MutterCommand::Button { button, pressed } => {
                call(
                    &self.connection,
                    REMOTE_DESKTOP,
                    remote,
                    REMOTE_DESKTOP_SESSION,
                    "NotifyPointerButton",
                    &(button, pressed),
                )
                .await?;
            }
            MutterCommand::Motion { x, y } => {
                let Some(size) = geometry.geometry() else {
                    debug!("the GNOME stream has no size yet; pointer move dropped");
                    return Ok(());
                };
                let (x, y) = logical_position(x, y, size);
                call(
                    &self.connection,
                    REMOTE_DESKTOP,
                    remote,
                    REMOTE_DESKTOP_SESSION,
                    "NotifyPointerMotionAbsolute",
                    &(self.stream.as_str(), x, y),
                )
                .await?;
            }
            MutterCommand::Scroll { axis, steps } => {
                call(
                    &self.connection,
                    REMOTE_DESKTOP,
                    remote,
                    REMOTE_DESKTOP_SESSION,
                    "NotifyPointerAxisDiscrete",
                    &(axis, steps),
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Stopping the RemoteDesktop session also stops the ScreenCast it drives.
    async fn stop(&self) {
        let stopped = within(
            INPUT_CALL_TIMEOUT,
            call(
                &self.connection,
                REMOTE_DESKTOP,
                self.remote_desktop.as_str(),
                REMOTE_DESKTOP_SESSION,
                "Stop",
                &(),
            ),
        )
        .await;
        match stopped {
            Some(Ok(_)) => {}
            Some(Err(err)) => debug!("stopping the GNOME remote desktop session: {err:#}"),
            None => debug!("the GNOME remote desktop session did not stop in time"),
        }
    }
}

/// Pixel position on a stream of `size`, from the normalized position the client
/// sent.
fn logical_position(x: u16, y: u16, (width, height): (u32, u32)) -> (f64, f64) {
    (
        pointer::normalized_to_logical(x, width),
        pointer::normalized_to_logical(y, height),
    )
}

/// Waits until Mutter owns both of its services on the bus. GNOME Shell creates
/// its Wayland socket before it registers them, so the socket alone is no signal.
async fn wait_for_services(connection: &Connection) -> Result<()> {
    let bus = fdo::DBusProxy::new(connection)
        .await
        .context("reading the session bus")?;
    let mut owners = bus
        .receive_name_owner_changed()
        .await
        .context("listening for bus name changes")?;
    loop {
        if owns(&bus, REMOTE_DESKTOP).await? && owns(&bus, SCREEN_CAST).await? {
            return Ok(());
        }
        if owners.next().await.is_none() {
            bail!("the session bus closed before GNOME registered its services");
        }
    }
}

async fn owns(bus: &fdo::DBusProxy<'_>, name: &str) -> Result<bool> {
    let bus_name = BusName::try_from(name).with_context(|| format!("invalid bus name {name}"))?;
    bus.name_has_owner(bus_name)
        .await
        .with_context(|| format!("asking the session bus who owns {name}"))
}

/// Creates the sessions, starts the stream and returns once Mutter announces
/// its PipeWire node.
async fn start() -> Result<Session> {
    let connection = Connection::session()
        .await
        .context("connecting to the session bus")?;
    wait_for_services(&connection).await?;
    let remote_desktop = object_path(
        &call(
            &connection,
            REMOTE_DESKTOP,
            REMOTE_DESKTOP_PATH,
            REMOTE_DESKTOP,
            "CreateSession",
            &(),
        )
        .await?,
    )?;
    let session_id = session_id(&connection, &remote_desktop).await?;

    let mut link: HashMap<&str, Variant<'_>> = HashMap::new();
    link.insert("remote-desktop-session-id", Variant::from(session_id));
    let screen_cast = object_path(
        &call(
            &connection,
            SCREEN_CAST,
            SCREEN_CAST_PATH,
            SCREEN_CAST,
            "CreateSession",
            &(link,),
        )
        .await?,
    )?;

    let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
    options.insert("cursor-mode", Variant::from(CURSOR_METADATA));
    let stream = object_path(
        &call(
            &connection,
            SCREEN_CAST,
            screen_cast.as_str(),
            SCREEN_CAST_SESSION,
            "RecordVirtual",
            &(options,),
        )
        .await?,
    )?;

    let mut announced = {
        let node = Proxy::new(
            &connection,
            SCREEN_CAST,
            stream.as_str(),
            SCREEN_CAST_STREAM,
        )
        .await
        .context("reading the GNOME screen stream")?;
        node.receive_signal("PipeWireStreamAdded")
            .await
            .context("listening for the GNOME screen stream")?
    };
    call(
        &connection,
        REMOTE_DESKTOP,
        remote_desktop.as_str(),
        REMOTE_DESKTOP_SESSION,
        "Start",
        &(),
    )
    .await?;

    let signal: Message = announced
        .next()
        .await
        .context("the GNOME screen stream ended before it had a PipeWire node")?;
    let (node_id,): (u32,) = signal
        .body()
        .deserialize()
        .context("reading the PipeWire node of the GNOME stream")?;
    debug!(node_id, "GNOME screen stream announced");
    Ok(Session {
        connection,
        remote_desktop,
        stream,
        node_id,
    })
}

/// The `SessionId` a ScreenCast session links to, so its stream is driven by
/// the RemoteDesktop session.
async fn session_id(connection: &Connection, remote_desktop: &OwnedObjectPath) -> Result<String> {
    let reply = call(
        connection,
        REMOTE_DESKTOP,
        remote_desktop.as_str(),
        PROPERTIES,
        "Get",
        &(REMOTE_DESKTOP_SESSION, "SessionId"),
    )
    .await?;
    let (value,): (OwnedVariant,) = reply
        .body()
        .deserialize()
        .context("reading the remote desktop session id")?;
    String::try_from(value).context("the remote desktop session id is not a string")
}

async fn call<B>(
    connection: &Connection,
    destination: &str,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> Result<Message>
where
    B: Serialize + DynamicType,
{
    connection
        .call_method(Some(destination), path, Some(interface), method, body)
        .await
        .with_context(|| format!("{interface}.{method} on {path}"))
}

fn object_path(reply: &Message) -> Result<OwnedObjectPath> {
    let (path,): (OwnedObjectPath,) = reply
        .body()
        .deserialize()
        .context("reading an object path from the GNOME session")?;
    Ok(path)
}

/// Opens the user's PipeWire socket, the way the portal hands over its remote.
fn connect_pipewire(runtime_dir: &Path) -> Result<OwnedFd> {
    let path = runtime_dir.join("pipewire-0");
    let socket =
        UnixStream::connect(&path).with_context(|| format!("connecting to {}", path.display()))?;
    Ok(OwnedFd::from(socket))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::capture::FrameSource;

    fn injector() -> (MutterInjector, Arc<InputQueue>) {
        let queue = Arc::new(InputQueue::new());
        (
            MutterInjector {
                queue: Arc::clone(&queue),
                vertical_remainder: 0,
                horizontal_remainder: 0,
            },
            queue,
        )
    }

    /// Everything queued so far, in the order the session thread would apply it.
    fn drain(queue: &InputQueue) -> Vec<MutterCommand> {
        std::iter::from_fn(|| queue.try_pop()).collect()
    }

    #[test]
    fn keys_and_buttons_reach_the_session_as_evdev_codes() {
        let (mut injector, queue) = injector();
        injector.key(true, 0x1E, false);
        injector.pointer_button(PointerButton::Left, false);
        assert_eq!(
            queue.try_pop().unwrap(),
            MutterCommand::Key {
                keycode: 30,
                pressed: true,
            }
        );
        assert_eq!(
            queue.try_pop().unwrap(),
            MutterCommand::Button {
                button: 0x110,
                pressed: false,
            }
        );
    }

    #[test]
    fn a_detent_is_one_step_on_its_axis() {
        let (mut injector, queue) = injector();
        injector.pointer_wheel(120, 0);
        injector.pointer_wheel(0, -120);
        assert_eq!(
            queue.try_pop().unwrap(),
            MutterCommand::Scroll {
                axis: AXIS_VERTICAL,
                steps: -1,
            }
        );
        assert_eq!(
            queue.try_pop().unwrap(),
            MutterCommand::Scroll {
                axis: AXIS_HORIZONTAL,
                steps: -1,
            }
        );
        assert!(queue.try_pop().is_none());
    }

    #[test]
    fn sub_detent_deltas_accumulate_into_clicks() {
        let (mut injector, queue) = injector();
        injector.pointer_wheel(60, 0);
        assert!(queue.try_pop().is_none());
        injector.pointer_wheel(60, 0);
        assert_eq!(
            queue.try_pop().unwrap(),
            MutterCommand::Scroll {
                axis: AXIS_VERTICAL,
                steps: -1,
            }
        );
        assert!(queue.try_pop().is_none());
    }

    #[test]
    fn a_move_before_a_click_is_applied_before_it() {
        let (mut injector, queue) = injector();
        injector.pointer_move(0, 10, 10);
        injector.pointer_button(PointerButton::Left, true);
        injector.pointer_move(0, 500, 500);
        assert_eq!(
            drain(&queue),
            vec![
                MutterCommand::Motion { x: 10, y: 10 },
                MutterCommand::Button {
                    button: 0x110,
                    pressed: true,
                },
                MutterCommand::Motion { x: 500, y: 500 },
            ]
        );
    }

    #[test]
    fn a_run_of_moves_is_applied_as_its_last_position() {
        let (mut injector, queue) = injector();
        for step in 0..1000u16 {
            injector.pointer_move(0, step, step);
        }
        injector.key(true, 0x1E, false);
        assert_eq!(
            drain(&queue),
            vec![
                MutterCommand::Motion { x: 999, y: 999 },
                MutterCommand::Key {
                    keycode: 30,
                    pressed: true,
                },
            ]
        );
    }

    #[test]
    fn a_burst_of_moves_takes_one_place_and_keeps_its_last_position() {
        let (mut injector, queue) = injector();
        for step in 0..2048u16 {
            injector.pointer_move(0, step, 0);
        }
        assert!(!queue.is_closed());
        assert_eq!(drain(&queue), vec![MutterCommand::Motion { x: 2047, y: 0 }]);
    }

    #[test]
    fn a_full_queue_closes_the_input_session() {
        let (mut injector, queue) = injector();
        for _ in 0..INPUT_QUEUE_CAPACITY {
            injector.key(true, 0x1E, false);
        }
        assert!(!queue.is_closed());
        injector.key(false, 0x1E, false);
        assert!(queue.is_closed());
        assert!(queue.try_pop().is_none());
    }

    #[test]
    fn dropping_the_injector_closes_the_queue() {
        let (injector, queue) = injector();
        drop(injector);
        assert!(queue.is_closed());
    }

    /// Counts the wake-ups of the task that polls a future by hand.
    #[derive(Default)]
    struct WakeCounter(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn closing_the_queue_wakes_a_pending_pop() {
        let queue = InputQueue::new();
        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(Arc::clone(&counter));
        let mut context = std::task::Context::from_waker(&waker);
        let mut pop = std::pin::pin!(queue.pop());
        assert!(pop.as_mut().poll(&mut context).is_pending());
        queue.close();
        assert!(counter.0.load(std::sync::atomic::Ordering::SeqCst) > 0);
        assert_eq!(
            pop.as_mut().poll(&mut context),
            std::task::Poll::Ready(None)
        );
    }

    #[test]
    fn a_call_that_never_answers_is_cut_off_at_its_deadline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime");
        let never = runtime.block_on(within(
            Duration::from_millis(20),
            std::future::pending::<Result<()>>(),
        ));
        assert!(never.is_none());
        let answered = runtime.block_on(within(Duration::from_secs(5), async { Ok(7) }));
        assert!(matches!(answered, Some(Ok(7))));
    }

    #[test]
    fn pointer_positions_follow_the_stream_size() {
        assert_eq!(logical_position(65535, 65535, (1280, 720)), (1279.0, 719.0));
        assert_eq!(
            logical_position(65535, 65535, (1920, 1080)),
            (1919.0, 1079.0)
        );
    }

    #[test]
    fn a_missing_pipewire_socket_is_an_error_not_a_panic() {
        let dir = PathBuf::from("/nonexistent/udsrp-test-runtime");
        assert!(connect_pipewire(&dir).is_err());
    }

    /// Needs a live GNOME session of the user: run it as that user, with the
    /// `DBUS_SESSION_BUS_ADDRESS` and `XDG_RUNTIME_DIR` of the session.
    #[test]
    #[ignore = "needs a live GNOME session with its session bus and runtime directory"]
    fn live_gnome_session_delivers_frames_and_accepts_input() {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR is not set");
        let (mut capture, mut injector) =
            open(Path::new(&runtime_dir)).expect("opening the GNOME session");
        let (width, height) = capture.dimensions();
        assert!(width > 0 && height > 0, "no geometry from the GNOME stream");
        let frame = capture
            .next_frame(Duration::from_secs(10))
            .expect("reading a frame")
            .expect("a frame within 10 s");
        assert_eq!((frame.width, frame.height), (width, height));
        injector.key(true, 0x1E, false);
        injector.key(false, 0x1E, false);
        println!("gnome stream {width}x{height}, first frame ok");
    }
}
