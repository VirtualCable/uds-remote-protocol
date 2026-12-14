// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Wayland clipboard backend: the data-control protocols on the session
//! compositor.
//!
//! Wayland has no core clipboard a client may read without focus, so the
//! bridge speaks the clipboard-manager protocols instead:
//! `ext-data-control-v1` (the only one mutter exposes, GNOME 48) first and
//! `wlr-data-control-unstable-v1` (KWin 6.x, wlroots) as the fallback. Both
//! have the same shape: local copies arrive as `selection` events carrying
//! an offer whose contents are read through a pipe, and remote text is
//! published by taking the selection with a source that answers `send`.
//!
//! Anti-echo: our sources advertise a private marker MIME alongside the text
//! ones, so the offer the compositor sends back for our own selection is
//! recognized and dropped instead of read and re-reported.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{info, warn};
use wayland_client::backend::ObjectId;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop};
use wayland_protocols::ext::data_control::v1::client::{
    ext_data_control_device_v1::{self, ExtDataControlDeviceV1},
    ext_data_control_manager_v1::ExtDataControlManagerV1,
    ext_data_control_offer_v1::{self, ExtDataControlOfferV1},
    ext_data_control_source_v1::{self, ExtDataControlSourceV1},
};
use wayland_protocols_wlr::data_control::v1::client::{
    zwlr_data_control_device_v1::{self, ZwlrDataControlDeviceV1},
    zwlr_data_control_manager_v1::ZwlrDataControlManagerV1,
    zwlr_data_control_offer_v1::{self, ZwlrDataControlOfferV1},
    zwlr_data_control_source_v1::{self, ZwlrDataControlSourceV1},
};

use super::{ClipboardBridge, ClipboardCommand, ClipboardEvent};

/// Offered/pasted first: the canonical Wayland text MIME.
const MIME_UTF8: &str = "text/plain;charset=utf-8";
/// Fallback text MIME some clients still prefer.
const MIME_PLAIN: &str = "text/plain";
/// Marks a selection we published ourselves (see the module docs).
const MIME_OWNED: &str = "application/x-udsrp-owned";
/// Reading stops here; the wire ceiling is far below anyway (§18.78).
const MAX_OFFER_BYTES: usize = 16 << 20;
/// A clipboard owner that does not answer its own pipe in time is skipped.
const RECEIVE_DEADLINE: Duration = Duration::from_secs(3);

/// The text MIME a offer is read with, or `None` when it has none.
#[must_use]
fn pick_mime(mimes: &[String]) -> Option<&'static str> {
    [MIME_UTF8, MIME_PLAIN]
        .into_iter()
        .find(|candidate| mimes.iter().any(|mime| mime == candidate))
}

/// Clipboard device of one of the two data-control protocols.
enum Manager {
    Ext(ExtDataControlManagerV1),
    Wlr(ZwlrDataControlManagerV1),
}

enum Device {
    Ext(ExtDataControlDeviceV1),
    Wlr(ZwlrDataControlDeviceV1),
}

enum Source {
    Ext(ExtDataControlSourceV1),
    Wlr(ZwlrDataControlSourceV1),
}

enum Offer {
    Ext(ExtDataControlOfferV1),
    Wlr(ZwlrDataControlOfferV1),
}

impl Manager {
    fn create_source(&self, qh: &QueueHandle<State>) -> Source {
        match self {
            Self::Ext(manager) => Source::Ext(manager.create_data_source(qh, ())),
            Self::Wlr(manager) => Source::Wlr(manager.create_data_source(qh, ())),
        }
    }

    fn device(&self, seat: &WlSeat, qh: &QueueHandle<State>) -> Device {
        match self {
            Self::Ext(manager) => Device::Ext(manager.get_data_device(seat, qh, ())),
            Self::Wlr(manager) => Device::Wlr(manager.get_data_device(seat, qh, ())),
        }
    }
}

impl Device {
    fn set_selection(&self, source: Option<&Source>) {
        match (self, source) {
            (Self::Ext(device), Some(Source::Ext(source))) => device.set_selection(Some(source)),
            (Self::Ext(device), None) => device.set_selection(None),
            (Self::Wlr(device), Some(Source::Wlr(source))) => device.set_selection(Some(source)),
            (Self::Wlr(device), None) => device.set_selection(None),
            _ => unreachable!("device and source come from the same manager"),
        }
    }
}

impl Source {
    fn offer(&self, mime: &str) {
        match self {
            Self::Ext(source) => source.offer(mime.to_string()),
            Self::Wlr(source) => source.offer(mime.to_string()),
        }
    }

    fn id(&self) -> ObjectId {
        match self {
            Self::Ext(source) => source.id(),
            Self::Wlr(source) => source.id(),
        }
    }

    fn destroy(self) {
        match self {
            Self::Ext(source) => source.destroy(),
            Self::Wlr(source) => source.destroy(),
        }
    }
}

impl Offer {
    fn id(&self) -> ObjectId {
        match self {
            Self::Ext(offer) => offer.id(),
            Self::Wlr(offer) => offer.id(),
        }
    }

    fn receive(&self, mime: &str, fd: BorrowedFd<'_>) {
        match self {
            Self::Ext(offer) => offer.receive(mime.to_string(), fd),
            Self::Wlr(offer) => offer.receive(mime.to_string(), fd),
        }
    }

    fn destroy(self) {
        match self {
            Self::Ext(offer) => offer.destroy(),
            Self::Wlr(offer) => offer.destroy(),
        }
    }
}

/// A `selection` event pending processing.
enum SelectionEvent {
    /// The selection changed hands; the offer describes its contents.
    Selected(Offer),
    /// The selection was emptied (its owner disappeared).
    Cleared,
}

/// Queue-affine clipboard state, mutated by the dispatch impls and drained
/// by the backend loop after every dispatch batch.
#[derive(Default)]
struct State {
    /// Offers announced with `data_offer`, with the MIME list each
    /// accumulates until the `selection` event picks one of them.
    offers: HashMap<ObjectId, (Offer, Vec<String>)>,
    /// Latest `selection` event, pending processing.
    selection: Option<SelectionEvent>,
    /// Text we currently publish, answered to `send` requests.
    owned_text: Option<String>,
    /// Last known clipboard content, to report a change only once.
    current: Option<String>,
    /// The source publishing `owned_text`, when we own the selection.
    source: Option<Source>,
    /// The compositor ended the device (`finished`): the backend stops.
    device_finished: bool,
}

impl State {
    /// Records the MIME an offer accumulates before it is selected.
    fn offer_mime(&mut self, id: &ObjectId, mime: String) {
        if let Some((_, mimes)) = self.offers.get_mut(id) {
            mimes.push(mime);
        }
    }

    /// Answers a `send` request of our source: the text for text MIMEs,
    /// nothing (an immediate EOF) for anything else.
    fn answer_send(&self, mime: &str, fd: OwnedFd) {
        if (mime == MIME_UTF8 || mime == MIME_PLAIN)
            && let Some(text) = &self.owned_text
        {
            let mut file = File::from(fd);
            let _ = file.write_all(text.as_bytes());
        }
    }

    /// Our source lost the selection (another client took over).
    fn source_cancelled(&mut self, id: &ObjectId) {
        if self
            .source
            .as_ref()
            .is_some_and(|source| &source.id() == id)
        {
            self.source = None;
            self.owned_text = None;
        }
    }
}

/// Spawns the backend on the session's Wayland display (`connect_to_env`
/// resolves `WAYLAND_DISPLAY` inside `XDG_RUNTIME_DIR`); `None` when the
/// compositor cannot be used or speaks neither data-control protocol (both
/// logged).
pub fn spawn() -> Option<ClipboardBridge> {
    match Backend::open() {
        Ok((backend, wake_write)) => Some(backend.start(wake_write)),
        Err(err) => {
            warn!(error = %format!("{err:#}"), "Wayland clipboard unavailable");
            None
        }
    }
}

struct Backend {
    conn: Connection,
    queue: EventQueue<State>,
    state: State,
    manager: Manager,
    device: Device,
    wake_read: io::PipeReader,
}

impl Backend {
    fn open() -> Result<(Self, io::PipeWriter)> {
        let conn = Connection::connect_to_env().context("cannot connect to the Wayland display")?;
        let (globals, mut queue) =
            registry_queue_init::<State>(&conn).context("cannot list the compositor globals")?;
        let qh = queue.handle();
        let seat: WlSeat = globals
            .bind(&qh, 1..=7, ())
            .context("the compositor has no wl_seat")?;
        let manager = globals
            .bind::<ExtDataControlManagerV1, _, _>(&qh, 1..=1, ())
            .map(Manager::Ext)
            .or_else(|_| {
                globals
                    .bind::<ZwlrDataControlManagerV1, _, _>(&qh, 1..=2, ())
                    .map(Manager::Wlr)
            })
            .context("the compositor speaks neither ext-data-control-v1 nor wlr-data-control-v1")?;
        let device = manager.device(&seat, &qh);
        let mut state = State::default();
        let protocol = match &manager {
            Manager::Ext(_) => "ext-data-control-v1",
            Manager::Wlr(_) => "wlr-data-control-v1",
        };
        // Picks up the selection that already exists at connection time.
        queue
            .roundtrip(&mut state)
            .context("the compositor did not answer the data-device creation")?;
        let (wake_read, wake_write) = io::pipe().context("wake pipe")?;
        info!(protocol, "Wayland clipboard backend active");
        Ok((
            Self {
                conn,
                queue,
                state,
                manager,
                device,
                wake_read,
            },
            wake_write,
        ))
    }

    fn start(self, wake_write: io::PipeWriter) -> ClipboardBridge {
        let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = channel::<ClipboardCommand>();
        let waker = Waker { writer: wake_write };
        std::thread::spawn(move || {
            if let Err(err) = self.run(&event_tx, &cmd_rx) {
                warn!(error = %format!("{err:#}"), "Wayland clipboard backend stopped");
            }
        });
        ClipboardBridge {
            events: event_rx,
            commands: cmd_tx,
            wake: Box::new(move || waker.wake()),
        }
    }

    fn run(
        mut self,
        events: &UnboundedSender<ClipboardEvent>,
        commands: &Receiver<ClipboardCommand>,
    ) -> Result<()> {
        loop {
            self.process_selection(events);
            if self.state.device_finished || events.is_closed() {
                return Ok(());
            }
            self.conn
                .flush()
                .context("cannot flush the Wayland connection")?;
            let mut commands_ready = false;
            if let Some(guard) = self.queue.prepare_read() {
                let (wayland_ready, woken) = poll_channels(
                    guard.connection_fd().as_raw_fd(),
                    self.wake_read.as_raw_fd(),
                )
                .context("poll failed")?;
                commands_ready = woken;
                if wayland_ready {
                    guard.read().context("cannot read Wayland events")?;
                } else {
                    drop(guard);
                }
            }
            if commands_ready {
                self.drain_wake();
                let Self {
                    queue,
                    state,
                    manager,
                    device,
                    ..
                } = &mut self;
                let qh = queue.handle();
                loop {
                    match commands.try_recv() {
                        Ok(ClipboardCommand::SetText(text)) => {
                            set_text(state, manager, device, text, &qh);
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return Ok(()),
                    }
                }
            }
            self.queue
                .dispatch_pending(&mut self.state)
                .context("cannot dispatch Wayland events")?;
        }
    }

    /// Empties the wake pipe so the next command wakes the loop again.
    fn drain_wake(&mut self) {
        let mut buf = [0u8; 64];
        // The pipe is never refilled faster than the loop drains it; one
        // best-effort read per wake is enough.
        let _ = (&self.wake_read).read(&mut buf);
    }

    /// Handles the pending `selection` event, if any: reads the offered text
    /// and reports it, unless the offer is our own (marker MIME) or repeats
    /// the content we already know.
    fn process_selection(&mut self, events: &UnboundedSender<ClipboardEvent>) {
        let Some(selection) = self.state.selection.take() else {
            return;
        };
        let SelectionEvent::Selected(offer) = selection else {
            self.state.current = None;
            for (_, (stale, _)) in self.state.offers.drain() {
                stale.destroy();
            }
            return;
        };
        let selected_entry = self.state.offers.remove(&offer.id());
        // Offers superseded before ever being selected are released.
        for (_, (stale, _)) in self.state.offers.drain() {
            stale.destroy();
        }
        let mimes = selected_entry.map_or_else(Vec::new, |(_, mimes)| mimes);
        if mimes.iter().any(|mime| mime == MIME_OWNED) {
            offer.destroy();
            return;
        }
        let Some(mime) = pick_mime(&mimes) else {
            offer.destroy();
            return;
        };
        match receive_text(&offer, mime, &self.conn) {
            Ok(text) => {
                offer.destroy();
                if self.state.current.as_ref() != Some(&text) {
                    self.state.current = Some(text.clone());
                    let _ = events.send(ClipboardEvent::TextChanged(text));
                }
            }
            Err(err) => {
                offer.destroy();
                warn!(error = %format!("{err:#}"), "cannot read a clipboard offer");
            }
        }
    }
}

/// Publishes remote text: a fresh source (the old one is destroyed) takes the
/// selection with the text MIMEs plus the marker that tells the anti-echo our
/// own offers apart.
fn set_text(
    state: &mut State,
    manager: &Manager,
    device: &Device,
    text: String,
    qh: &QueueHandle<State>,
) {
    if let Some(source) = state.source.take() {
        source.destroy();
    }
    let source = manager.create_source(qh);
    source.offer(MIME_UTF8);
    source.offer(MIME_PLAIN);
    source.offer(MIME_OWNED);
    device.set_selection(Some(&source));
    state.current = Some(text.clone());
    state.owned_text = Some(text);
    state.source = Some(source);
}

/// Reads an offer's text: the owner writes to the pipe the compositor handed
/// both ends of, so no dispatching is needed while the pipe is drained with
/// a deadline (a stuck owner is skipped, never awaited forever).
fn receive_text(offer: &Offer, mime: &str, conn: &Connection) -> Result<String> {
    let (mut reader, writer) = io::pipe().context("offer pipe")?;
    offer.receive(mime, writer.as_fd());
    drop(writer);
    conn.flush().context("cannot request the clipboard offer")?;
    let deadline = Instant::now() + RECEIVE_DEADLINE;
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("the clipboard owner did not answer in time");
        }
        let mut pfd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the descriptor is open for the duration of the call.
        let ready = unsafe {
            libc::poll(
                &raw mut pfd,
                1,
                remaining.as_millis().try_into().unwrap_or(i32::MAX),
            )
        };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("polling the clipboard offer failed");
        }
        if ready == 0 {
            bail!("the clipboard owner did not answer in time");
        }
        let read = reader
            .read(&mut chunk)
            .context("reading the clipboard offer")?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
        if data.len() > MAX_OFFER_BYTES {
            bail!("clipboard offer larger than {MAX_OFFER_BYTES} bytes");
        }
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Waits until the Wayland connection or the command pipe is readable and
/// reports which ones are (`(wayland, commands)`).
fn poll_channels(wayland: i32, commands: i32) -> io::Result<(bool, bool)> {
    let mut fds = [
        libc::pollfd {
            fd: wayland,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: commands,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // SAFETY: both descriptors are open for the duration of the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let readable = |index: usize| fds[index].revents & (libc::POLLIN | libc::POLLHUP) != 0;
        return Ok((readable(0), readable(1)));
    }
}

/// Wakes the backend loop from the session thread: a byte through the
/// command pipe. Dropped with the bridge, after the command sender, so its
/// last wake lets the loop see the disconnect and exit.
struct Waker {
    writer: io::PipeWriter,
}

impl Waker {
    fn wake(&self) {
        if (&self.writer).write_all(&[0]).is_err() {
            warn!("cannot wake the Wayland clipboard backend");
        }
    }
}

impl Drop for Waker {
    fn drop(&mut self) {
        self.wake();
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

delegate_noop!(State: ignore WlSeat);
delegate_noop!(State: ExtDataControlManagerV1);
delegate_noop!(State: ZwlrDataControlManagerV1);

impl Dispatch<ExtDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ExtDataControlDeviceV1,
        event: ext_data_control_device_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            ext_data_control_device_v1::Event::DataOffer { id } => {
                state.offers.insert(id.id(), (Offer::Ext(id), Vec::new()));
            }
            ext_data_control_device_v1::Event::Selection { id } => {
                state.selection = Some(match id {
                    Some(offer) => SelectionEvent::Selected(Offer::Ext(offer)),
                    None => SelectionEvent::Cleared,
                });
            }
            ext_data_control_device_v1::Event::Finished => state.device_finished = true,
            _ => {}
        }
    }

    wayland_client::event_created_child!(State, ExtDataControlDeviceV1, [
        0 => (ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ZwlrDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &ZwlrDataControlDeviceV1,
        event: zwlr_data_control_device_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_data_control_device_v1::Event::DataOffer { id } => {
                state.offers.insert(id.id(), (Offer::Wlr(id), Vec::new()));
            }
            zwlr_data_control_device_v1::Event::Selection { id } => {
                state.selection = Some(match id {
                    Some(offer) => SelectionEvent::Selected(Offer::Wlr(offer)),
                    None => SelectionEvent::Cleared,
                });
            }
            zwlr_data_control_device_v1::Event::Finished => state.device_finished = true,
            _ => {}
        }
    }

    wayland_client::event_created_child!(State, ZwlrDataControlDeviceV1, [
        0 => (ZwlrDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ExtDataControlOfferV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &ExtDataControlOfferV1,
        event: ext_data_control_offer_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let ext_data_control_offer_v1::Event::Offer { mime_type } = event {
            state.offer_mime(&proxy.id(), mime_type);
        }
    }
}

impl Dispatch<ZwlrDataControlOfferV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &ZwlrDataControlOfferV1,
        event: zwlr_data_control_offer_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwlr_data_control_offer_v1::Event::Offer { mime_type } = event {
            state.offer_mime(&proxy.id(), mime_type);
        }
    }
}

impl Dispatch<ExtDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &ExtDataControlSourceV1,
        event: ext_data_control_source_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            ext_data_control_source_v1::Event::Send { mime_type, fd } => {
                state.answer_send(&mime_type, fd);
            }
            ext_data_control_source_v1::Event::Cancelled => {
                proxy.destroy();
                state.source_cancelled(&proxy.id());
            }
            _ => {}
        }
    }
}

impl Dispatch<ZwlrDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &ZwlrDataControlSourceV1,
        event: zwlr_data_control_source_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_data_control_source_v1::Event::Send { mime_type, fd } => {
                state.answer_send(&mime_type, fd);
            }
            zwlr_data_control_source_v1::Event::Cancelled => {
                proxy.destroy();
                state.source_cancelled(&proxy.id());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MIME_OWNED, MIME_PLAIN, MIME_UTF8, pick_mime};

    #[test]
    fn utf8_is_the_preferred_offer_mime() {
        let mimes = vec![MIME_PLAIN.to_string(), MIME_UTF8.to_string()];
        assert_eq!(pick_mime(&mimes), Some(MIME_UTF8));
    }

    #[test]
    fn plain_text_is_the_fallback_mime() {
        let mimes = vec!["image/png".to_string(), MIME_PLAIN.to_string()];
        assert_eq!(pick_mime(&mimes), Some(MIME_PLAIN));
    }

    #[test]
    fn offers_without_text_are_skipped() {
        let mimes = vec!["image/png".to_string(), MIME_OWNED.to_string()];
        assert_eq!(pick_mime(&mimes), None);
    }
}
