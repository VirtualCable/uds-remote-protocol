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

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use protocol::PointerButton;
use serde::Serialize;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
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
/// `cursor-mode` 1 draws the pointer into the frames, as the portal path does.
const CURSOR_EMBEDDED: u32 = 1;
/// Axes of `NotifyPointerAxisDiscrete`, as in the portal's RemoteDesktop spec.
const AXIS_VERTICAL: u32 = 0;
const AXIS_HORIZONTAL: u32 = 1;
/// Time the session may take to start: its services on the bus, then its PipeWire
/// stream.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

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
    /// Moves the pointer to the latest position stored by the injector.
    Motion,
    Scroll {
        axis: u32,
        steps: i32,
    },
}

/// Latest pointer position, shared by the injector and the session thread. Moves
/// are not queued one by one: only the last position is sent, so a burst of
/// motion never pushes key and button events out of the way.
#[derive(Clone, Default)]
struct PointerState {
    /// Normalized position not sent yet.
    latest: Arc<Mutex<Option<(u16, u16)>>>,
    /// Whether a `Motion` command is already waiting in the queue.
    queued: Arc<AtomicBool>,
}

/// Keyboard and pointer of a started GNOME session.
pub struct MutterInjector {
    commands: UnboundedSender<MutterCommand>,
    pointer: PointerState,
}

impl MutterInjector {
    fn send(&self, command: MutterCommand) {
        if self.commands.send(command).is_err() {
            debug!("the GNOME session is closed; input event dropped");
        }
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
        *self
            .pointer
            .latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((x, y));
        if !self.pointer.queued.swap(true, Ordering::AcqRel) {
            self.send(MutterCommand::Motion);
        }
    }

    fn pointer_button(&mut self, button: PointerButton, down: bool) {
        self.send(MutterCommand::Button {
            button: pointer::evdev_button(button),
            pressed: down,
        });
    }

    fn pointer_wheel(&mut self, delta: i16, hdelta: i16) {
        if delta != 0 {
            self.send(MutterCommand::Scroll {
                axis: AXIS_VERTICAL,
                steps: pointer::vertical_steps(delta),
            });
        }
        if hdelta != 0 {
            self.send(MutterCommand::Scroll {
                axis: AXIS_HORIZONTAL,
                steps: pointer::horizontal_steps(hdelta),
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
    let (commands_tx, commands_rx) = unbounded_channel();
    let pointer = PointerState::default();
    let slot = FrameSlot::new();
    let (thread_pointer, thread_slot) = (pointer.clone(), slot.clone());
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
            runtime.block_on(run(ready_tx, commands_rx, thread_pointer, thread_slot));
        })
        .context("starting the GNOME session thread")?;
    let node_id = ready_rx
        .recv_timeout(SETUP_TIMEOUT)
        .context("the GNOME session did not start in time")??;

    let pipewire = PipeWireCapture::start(
        connect_pipewire(runtime_dir)?,
        PortalStream {
            node_id,
            serial: None,
            size: (0, 0),
        },
        slot.clone(),
    )?;
    let (width, height) = slot
        .wait_geometry(FORMAT_TIMEOUT)
        .context("the GNOME screen stream did not negotiate a format")?;
    Ok((
        WaylandCapture {
            slot,
            dims: (width, height),
            _pipewire: pipewire,
        },
        MutterInjector {
            commands: commands_tx,
            pointer,
        },
    ))
}

/// Runs the session on the thread's runtime: starts the RemoteDesktop session
/// within `SETUP_TIMEOUT` (if Mutter never answers, the thread ends), reports its
/// stream, then applies input until the injector goes away.
async fn run(
    ready: std_mpsc::Sender<Result<u32>>,
    mut commands: UnboundedReceiver<MutterCommand>,
    pointer: PointerState,
    geometry: FrameSlot,
) {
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
    while let Some(command) = commands.recv().await {
        if let Err(err) = session.apply(command, &pointer, &geometry).await {
            warn!("GNOME input event failed: {err:#}");
        }
    }
    session.stop().await;
}

/// A started RemoteDesktop session and the ScreenCast stream it drives.
struct Session {
    connection: Connection,
    remote_desktop: OwnedObjectPath,
    stream: OwnedObjectPath,
    node_id: u32,
}

impl Session {
    /// Applies one queued event. A move reads the latest position and the stream
    /// size as they are at that moment, so it lands where the client pointed even
    /// if the stream was renegotiated after the move was queued.
    async fn apply(
        &self,
        command: MutterCommand,
        pointer: &PointerState,
        geometry: &FrameSlot,
    ) -> Result<()> {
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
            MutterCommand::Motion => {
                pointer.queued.store(false, Ordering::Release);
                let latest = pointer
                    .latest
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                let Some((x, y)) = latest else {
                    return Ok(());
                };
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
        let stopped = call(
            &self.connection,
            REMOTE_DESKTOP,
            self.remote_desktop.as_str(),
            REMOTE_DESKTOP_SESSION,
            "Stop",
            &(),
        )
        .await;
        if let Err(err) = stopped {
            debug!("stopping the GNOME remote desktop session: {err:#}");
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
    options.insert("cursor-mode", Variant::from(CURSOR_EMBEDDED));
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

    fn injector() -> (MutterInjector, UnboundedReceiver<MutterCommand>) {
        let (commands, receiver) = unbounded_channel();
        (
            MutterInjector {
                commands,
                pointer: PointerState::default(),
            },
            receiver,
        )
    }

    #[test]
    fn keys_and_buttons_reach_the_session_as_evdev_codes() {
        let (mut injector, mut received) = injector();
        injector.key(true, 0x1E, false);
        injector.pointer_button(PointerButton::Left, false);
        assert_eq!(
            received.try_recv().unwrap(),
            MutterCommand::Key {
                keycode: 30,
                pressed: true,
            }
        );
        assert_eq!(
            received.try_recv().unwrap(),
            MutterCommand::Button {
                button: 0x110,
                pressed: false,
            }
        );
    }

    #[test]
    fn a_detent_is_one_step_on_its_axis() {
        let (mut injector, mut received) = injector();
        injector.pointer_wheel(1, 0);
        injector.pointer_wheel(0, -1);
        assert_eq!(
            received.try_recv().unwrap(),
            MutterCommand::Scroll {
                axis: AXIS_VERTICAL,
                steps: -1,
            }
        );
        assert_eq!(
            received.try_recv().unwrap(),
            MutterCommand::Scroll {
                axis: AXIS_HORIZONTAL,
                steps: -1,
            }
        );
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn a_burst_of_moves_queues_one_motion_and_keeps_the_last_position() {
        let (mut injector, mut received) = injector();
        for step in 0..1000u16 {
            injector.pointer_move(0, step, step);
        }
        injector.key(true, 0x1E, false);
        injector.key(false, 0x1E, false);
        assert_eq!(received.try_recv().unwrap(), MutterCommand::Motion);
        assert_eq!(
            received.try_recv().unwrap(),
            MutterCommand::Key {
                keycode: 30,
                pressed: true,
            }
        );
        assert_eq!(
            received.try_recv().unwrap(),
            MutterCommand::Key {
                keycode: 30,
                pressed: false,
            }
        );
        assert!(received.try_recv().is_err());
        assert_eq!(*injector.pointer.latest.lock().unwrap(), Some((999, 999)));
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
