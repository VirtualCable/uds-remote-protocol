// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Janier Rodríguez, jrodriguez at virtualcable dot es

//! X11 clipboard backend: one hidden window on the session display.
//!
//! The X clipboard is a protocol between clients, not a buffer: copying makes
//! a client the owner of the `CLIPBOARD` selection, and pasting asks that
//! owner to convert its data. Local copies are observed with XFIXES owner
//! notifications and read with `ConvertSelection`; remote text is published
//! by taking ownership and answering `SelectionRequest`s.
//!
//! Anti-echo comes for free: an owner change to our own window is ours.
//! Incremental transfers (`INCR`, which clients use only for texts larger than
//! one X request) are not bridged.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use anyhow::{Context as _, Result};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{info, warn};
use x11rb::connection::{Connection as _, RequestConnection as _};
use x11rb::protocol::Event;
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEventMask};
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ClientMessageEvent, ConnectionExt as _, CreateWindowAux, EventMask, PropMode,
    SelectionNotifyEvent, SelectionRequestEvent, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{CURRENT_TIME, NONE};

use super::{ClipboardBridge, ClipboardCommand, ClipboardEvent};

x11rb::atom_manager! {
    pub Atoms: AtomsCookie {
        CLIPBOARD,
        TARGETS,
        TEXT,
        UTF8_STRING,
        INCR,
        UDSRP_CLIPBOARD,
        UDSRP_WAKE,
    }
}

/// Largest property read in one go, in 32-bit units (16 MiB).
const MAX_PROPERTY_WORDS: u32 = 4 << 20;
/// Fixed part of a `ChangeProperty` request.
const CHANGE_PROPERTY_HEADER_BYTES: usize = 24;

/// What to answer to a paste request for our selection.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SelectionReply<'a> {
    Targets([Atom; 3]),
    Text(&'a [u8]),
    Refuse,
}

pub(super) fn selection_reply<'a>(
    owned: Option<&'a str>,
    target: Atom,
    atoms: &Atoms,
) -> SelectionReply<'a> {
    let Some(text) = owned else {
        return SelectionReply::Refuse;
    };
    if target == atoms.TARGETS {
        SelectionReply::Targets([atoms.TARGETS, atoms.UTF8_STRING, atoms.TEXT])
    } else if target == atoms.UTF8_STRING || target == atoms.TEXT {
        SelectionReply::Text(text.as_bytes())
    } else {
        SelectionReply::Refuse
    }
}

/// Spawns the backend on `display_name`; `None` when the display cannot be used (logged).
pub fn spawn(display_name: &str) -> Option<ClipboardBridge> {
    match Backend::open(display_name) {
        Ok(backend) => Some(backend.start()),
        Err(err) => {
            warn!(display = display_name, error = %format!("{err:#}"), "X11 clipboard unavailable");
            None
        }
    }
}

struct Backend {
    conn: Arc<RustConnection>,
    window: Window,
    atoms: Atoms,
}

impl Backend {
    fn open(display: &str) -> Result<Self> {
        let (conn, screen) =
            x11rb::connect(Some(display)).context("cannot connect to the X display")?;
        conn.xfixes_query_version(5, 0)
            .context("XFIXES is not available")?
            .reply()
            .context("XFIXES version query failed")?;
        let atoms = Atoms::new(&conn)?
            .reply()
            .context("cannot intern clipboard atoms")?;
        let root = conn.setup().roots[screen].root;
        let window = conn.generate_id()?;
        conn.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            window,
            root,
            -1,
            -1,
            1,
            1,
            0,
            WindowClass::INPUT_OUTPUT,
            x11rb::COPY_FROM_PARENT,
            &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
        )?;
        conn.xfixes_select_selection_input(
            window,
            atoms.CLIPBOARD,
            SelectionEventMask::SET_SELECTION_OWNER,
        )?;
        conn.flush()?;
        Ok(Self {
            conn: Arc::new(conn),
            window,
            atoms,
        })
    }

    fn start(self) -> ClipboardBridge {
        let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = channel::<ClipboardCommand>();
        let waker = Waker {
            conn: Arc::clone(&self.conn),
            window: self.window,
            atom: self.atoms.UDSRP_WAKE,
        };
        std::thread::spawn(move || {
            if let Err(err) = self.run(&event_tx, &cmd_rx) {
                warn!(error = %format!("{err:#}"), "X11 clipboard backend stopped");
            }
        });
        info!("X11 clipboard backend active");
        ClipboardBridge {
            events: event_rx,
            commands: cmd_tx,
            wake: Box::new(move || waker.wake()),
        }
    }

    fn run(
        &self,
        events: &UnboundedSender<ClipboardEvent>,
        commands: &Receiver<ClipboardCommand>,
    ) -> Result<()> {
        let mut owned: Option<String> = None;
        loop {
            match self.conn.wait_for_event()? {
                Event::ClientMessage(e) if e.type_ == self.atoms.UDSRP_WAKE => loop {
                    match commands.try_recv() {
                        Ok(ClipboardCommand::SetText(text)) => {
                            owned = Some(text);
                            self.conn.set_selection_owner(
                                self.window,
                                self.atoms.CLIPBOARD,
                                CURRENT_TIME,
                            )?;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return Ok(()),
                    }
                },
                Event::XfixesSelectionNotify(e) if e.owner != self.window && e.owner != NONE => {
                    owned = None;
                    self.conn.convert_selection(
                        self.window,
                        self.atoms.CLIPBOARD,
                        self.atoms.UTF8_STRING,
                        self.atoms.UDSRP_CLIPBOARD,
                        e.selection_timestamp,
                    )?;
                }
                Event::SelectionNotify(e) if e.property != NONE => {
                    if let Some(text) = self.read_converted_text()?
                        && events.send(ClipboardEvent::TextChanged(text)).is_err()
                    {
                        return Ok(());
                    }
                }
                Event::SelectionRequest(e) => self.answer(&e, owned.as_deref())?,
                Event::SelectionClear(_) => owned = None,
                _ => {}
            }
            self.conn.flush()?;
        }
    }

    fn read_converted_text(&self) -> Result<Option<String>> {
        let reply = self
            .conn
            .get_property(
                true,
                self.window,
                self.atoms.UDSRP_CLIPBOARD,
                AtomEnum::ANY,
                0,
                MAX_PROPERTY_WORDS,
            )?
            .reply()?;
        if reply.type_ == self.atoms.INCR {
            warn!("clipboard text sent incrementally (INCR); not bridged");
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&reply.value).into_owned()))
    }

    fn answer(&self, request: &SelectionRequestEvent, owned: Option<&str>) -> Result<()> {
        let property = if request.property == NONE {
            request.target
        } else {
            request.property
        };
        let granted = match selection_reply(owned, request.target, &self.atoms) {
            SelectionReply::Targets(targets) => {
                self.conn.change_property32(
                    PropMode::REPLACE,
                    request.requestor,
                    property,
                    AtomEnum::ATOM,
                    &targets,
                )?;
                true
            }
            SelectionReply::Text(bytes) if !self.fits_in_one_request(bytes) => {
                warn!(
                    bytes = bytes.len(),
                    "clipboard text too large for one X request; paste refused"
                );
                false
            }
            SelectionReply::Text(bytes) => {
                self.conn.change_property8(
                    PropMode::REPLACE,
                    request.requestor,
                    property,
                    self.atoms.UTF8_STRING,
                    bytes,
                )?;
                true
            }
            SelectionReply::Refuse => false,
        };
        let notify = SelectionNotifyEvent {
            response_type: x11rb::protocol::xproto::SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property: if granted { property } else { NONE },
        };
        self.conn
            .send_event(false, request.requestor, EventMask::NO_EVENT, notify)?;
        Ok(())
    }

    fn fits_in_one_request(&self, bytes: &[u8]) -> bool {
        bytes.len() + CHANGE_PROPERTY_HEADER_BYTES <= self.conn.maximum_request_bytes()
    }
}

/// Wakes the backend loop from the session thread: a client message to our own
/// window, which X delivers to its creator. Dropped with the bridge, after the
/// command sender, so its last wake lets the loop see the disconnect and exit.
struct Waker {
    conn: Arc<RustConnection>,
    window: Window,
    atom: Atom,
}

impl Waker {
    fn wake(&self) {
        let message = ClientMessageEvent::new(32, self.window, self.atom, [0u32; 5]);
        let sent = self
            .conn
            .send_event(false, self.window, EventMask::NO_EVENT, message);
        if sent.is_err() || self.conn.flush().is_err() {
            warn!("cannot wake the X11 clipboard backend");
        }
    }
}

impl Drop for Waker {
    fn drop(&mut self) {
        self.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};
    use x11rb::protocol::xproto::SelectionNotifyEvent;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn fake_atoms() -> Atoms {
        Atoms {
            CLIPBOARD: 10,
            TARGETS: 11,
            TEXT: 12,
            UTF8_STRING: 13,
            INCR: 14,
            UDSRP_CLIPBOARD: 15,
            UDSRP_WAKE: 16,
        }
    }

    #[test]
    fn nothing_owned_refuses_every_target() {
        let atoms = fake_atoms();
        assert_eq!(
            selection_reply(None, atoms.TARGETS, &atoms),
            SelectionReply::Refuse
        );
        assert_eq!(
            selection_reply(None, atoms.UTF8_STRING, &atoms),
            SelectionReply::Refuse
        );
    }

    #[test]
    fn targets_advertise_utf8_text() {
        let atoms = fake_atoms();
        assert_eq!(
            selection_reply(Some("x"), atoms.TARGETS, &atoms),
            SelectionReply::Targets([atoms.TARGETS, atoms.UTF8_STRING, atoms.TEXT])
        );
    }

    #[test]
    fn utf8_and_text_targets_get_the_utf8_bytes() {
        let atoms = fake_atoms();
        for target in [atoms.UTF8_STRING, atoms.TEXT] {
            assert_eq!(
                selection_reply(Some("añ€"), target, &atoms),
                SelectionReply::Text("añ€".as_bytes())
            );
        }
    }

    #[test]
    fn unsupported_target_is_refused() {
        let atoms = fake_atoms();
        assert_eq!(
            selection_reply(Some("x"), AtomEnum::STRING.into(), &atoms),
            SelectionReply::Refuse
        );
    }

    struct Xvfb {
        child: Child,
        display: String,
    }

    /// Concurrent Xvfb starts race creating the socket directory.
    static XVFB_STARTUP: std::sync::Mutex<()> = std::sync::Mutex::new(());

    impl Xvfb {
        fn start(number: u32) -> Self {
            let _startup = XVFB_STARTUP
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let display = format!(":{number}");
            let child = Command::new("Xvfb")
                .args([display.as_str(), "-noreset", "-nolisten", "tcp"])
                .spawn()
                .expect("Xvfb");
            let xvfb = Self { child, display };
            let deadline = Instant::now() + TIMEOUT;
            while x11rb::connect(Some(&xvfb.display)).is_err() {
                assert!(
                    Instant::now() < deadline,
                    "Xvfb did not come up on {}",
                    xvfb.display
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            xvfb
        }
    }

    impl Drop for Xvfb {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Another X client on the same display, playing the local application.
    struct Peer {
        conn: RustConnection,
        window: Window,
        atoms: Atoms,
    }

    impl Peer {
        fn connect(display: &str) -> Self {
            let (conn, screen) = x11rb::connect(Some(display)).unwrap();
            let atoms = Atoms::new(&conn).unwrap().reply().unwrap();
            let window = conn.generate_id().unwrap();
            let root = conn.setup().roots[screen].root;
            conn.create_window(
                0,
                window,
                root,
                0,
                0,
                1,
                1,
                0,
                WindowClass::INPUT_OUTPUT,
                0,
                &CreateWindowAux::new(),
            )
            .unwrap();
            conn.flush().unwrap();
            Self {
                conn,
                window,
                atoms,
            }
        }

        fn next_event(&self, deadline: Instant) -> Option<Event> {
            while Instant::now() < deadline {
                if let Some(event) = self.conn.poll_for_event().unwrap() {
                    return Some(event);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            None
        }

        fn paste(&self, target: Atom) -> Option<Vec<u8>> {
            let property = self.atoms.UDSRP_CLIPBOARD;
            self.conn
                .convert_selection(
                    self.window,
                    self.atoms.CLIPBOARD,
                    target,
                    property,
                    CURRENT_TIME,
                )
                .unwrap();
            self.conn.flush().unwrap();
            let deadline = Instant::now() + TIMEOUT;
            loop {
                if let Event::SelectionNotify(e) = self.next_event(deadline)? {
                    if e.property == NONE {
                        return None;
                    }
                    let reply = self
                        .conn
                        .get_property(
                            true,
                            self.window,
                            property,
                            AtomEnum::ANY,
                            0,
                            MAX_PROPERTY_WORDS,
                        )
                        .unwrap()
                        .reply()
                        .unwrap();
                    return Some(reply.value);
                }
            }
        }

        fn copy_and_serve_once(self, text: &'static str) -> std::thread::JoinHandle<()> {
            self.conn
                .set_selection_owner(self.window, self.atoms.CLIPBOARD, CURRENT_TIME)
                .unwrap();
            self.conn.flush().unwrap();
            std::thread::spawn(move || {
                let deadline = Instant::now() + TIMEOUT;
                while let Some(event) = self.next_event(deadline) {
                    let Event::SelectionRequest(request) = event else {
                        continue;
                    };
                    self.conn
                        .change_property8(
                            PropMode::REPLACE,
                            request.requestor,
                            request.property,
                            self.atoms.UTF8_STRING,
                            text.as_bytes(),
                        )
                        .unwrap()
                        .check()
                        .unwrap();
                    let notify = SelectionNotifyEvent {
                        response_type: x11rb::protocol::xproto::SELECTION_NOTIFY_EVENT,
                        sequence: 0,
                        time: request.time,
                        requestor: request.requestor,
                        selection: request.selection,
                        target: request.target,
                        property: request.property,
                    };
                    self.conn
                        .send_event(false, request.requestor, EventMask::NO_EVENT, notify)
                        .unwrap()
                        .check()
                        .unwrap();
                    return;
                }
            })
        }

        fn clipboard_owner(&self) -> Window {
            self.conn
                .get_selection_owner(self.atoms.CLIPBOARD)
                .unwrap()
                .reply()
                .unwrap()
                .owner
        }
    }

    fn start_backend(display_name: &str) -> ClipboardBridge {
        Backend::open(display_name)
            .expect("X11 clipboard backend")
            .start()
    }

    fn recv_event(bridge: &mut ClipboardBridge) -> Option<ClipboardEvent> {
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(event) = bridge.events.try_recv() {
                return Some(event);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }

    fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    #[ignore = "requires Xvfb"]
    fn remote_text_is_pasted_by_local_clients() {
        let xvfb = Xvfb::start(91);
        let bridge = start_backend(&xvfb.display);
        let peer = Peer::connect(&xvfb.display);

        bridge.send_command(ClipboardCommand::SetText("añ€ remote".into()));
        assert!(wait_until(|| peer.clipboard_owner() != NONE));

        assert_eq!(
            peer.paste(peer.atoms.UTF8_STRING).as_deref(),
            Some("añ€ remote".as_bytes())
        );
        let targets = peer.paste(peer.atoms.TARGETS).expect("targets");
        let utf8 = peer.atoms.UTF8_STRING.to_ne_bytes();
        assert!(targets.chunks(4).any(|atom| atom == utf8));
        assert_eq!(peer.paste(AtomEnum::STRING.into()), None);
    }

    #[test]
    #[ignore = "requires Xvfb"]
    fn local_copy_is_reported_and_own_text_is_not_echoed() {
        let xvfb = Xvfb::start(92);
        let mut bridge = start_backend(&xvfb.display);
        bridge.send_command(ClipboardCommand::SetText("from remote".into()));
        let peer = Peer::connect(&xvfb.display);
        assert!(wait_until(|| peer.clipboard_owner() != NONE));

        let server = peer.copy_and_serve_once("from local");

        assert_eq!(
            recv_event(&mut bridge),
            Some(ClipboardEvent::TextChanged("from local".into()))
        );
        server.join().unwrap();
        assert!(bridge.events.try_recv().is_err());
    }

    #[test]
    #[ignore = "requires Xvfb"]
    fn dropping_the_bridge_releases_the_clipboard() {
        let xvfb = Xvfb::start(93);
        let bridge = start_backend(&xvfb.display);
        let peer = Peer::connect(&xvfb.display);
        bridge.send_command(ClipboardCommand::SetText("bye".into()));
        assert!(wait_until(|| peer.clipboard_owner() != NONE));

        drop(bridge);

        assert!(wait_until(|| peer.clipboard_owner() == NONE));
    }

    #[test]
    fn unusable_display_yields_no_backend() {
        assert!(spawn(":199").is_none());
    }
}
