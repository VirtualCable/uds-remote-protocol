// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Unix-socket smartcard reader origin for Linux sessions.
//!
//! The runner owns the root-only listener and passes its descriptor to the
//! session agent. The plugin runs inside `pcscd` as root; every accepted peer
//! is checked through `SO_PEERCRED` before any RDPESC request is emitted.

use std::fs;
use std::io;
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use protocol::{SCOPE_USER, SmartcardMessage};
use tokio::runtime::Handle;
use tracing::{info, warn};
use udsscard_proto::{
    CMD_INJECT_CARD, IO_RESP_ERROR_UNIX, IO_RESP_OK_UNIX, IO_TRANSMIT, read_frame, write_frame,
};

use crate::smartcard::{RelayError, RouterRelay, SmartcardRelay as _};

/// Fixed local endpoint for the first virtual reader.
pub const DEFAULT_SOCKET_PATH: &str = "/run/uds-rp/smartcard/0.sock";
/// Descriptor used by the runner to pass the listener before dropping root.
pub const INHERITED_FD: RawFd = 4;

const DEFAULT_ROOT_PATH: &str = "/run/uds-rp";
const SCARD_SHARE_SHARED: u32 = 2;
const SCARD_PROTOCOL_ANY: u32 = 0x3;
const SCARD_LEAVE_CARD: u32 = 0;
const SCARD_E_UNEXPECTED: u32 = 0x8010_001F;
const ACCEPT_POLL: Duration = Duration::from_millis(50);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn create_socket_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

fn protect_default_socket_dir(path: &Path) -> Result<()> {
    create_socket_dir(path).with_context(|| format!("creating {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("protecting {}", path.display()))
}

/// Root-owned listening socket and its filesystem cleanup guard.
#[derive(Debug)]
pub struct SmartcardListener {
    listener: UnixListener,
    path: PathBuf,
}

impl SmartcardListener {
    /// Binds a private socket, replacing only a stale socket, never another
    /// file type.
    pub fn bind(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if path == Path::new(DEFAULT_SOCKET_PATH) {
                protect_default_socket_dir(Path::new(DEFAULT_ROOT_PATH))?;
                protect_default_socket_dir(parent)?;
            } else {
                // A custom parent may be shared; only new directories are ours to restrict.
                create_socket_dir(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
        }
        remove_existing_socket(&path)?;
        let listener =
            UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("protecting {}", path.display()))?;
        Ok(Self { listener, path })
    }

    /// Descriptor passed to the session agent.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// Clones the listener so direct-mode agents can retain the cleanup guard.
    pub fn try_clone(&self) -> Result<UnixListener> {
        self.listener
            .try_clone()
            .context("cloning smartcard listener")
    }
}

impl Drop for SmartcardListener {
    fn drop(&mut self) {
        if let Err(error) = remove_existing_socket(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            warn!(path = %self.path.display(), %error, "could not remove smartcard socket");
        }
    }
}

fn remove_existing_socket(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to replace a non-socket path",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Adopts the listener descriptor installed by the runner.
///
/// # Safety
/// `fd` must be a live Unix listener owned by this process and not adopted by
/// any other object.
#[must_use]
pub unsafe fn adopt_listener(fd: RawFd) -> UnixListener {
    // SAFETY: the caller transfers the descriptor invariant to this function.
    unsafe { UnixListener::from_raw_fd(fd) }
}

fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    // SAFETY: zero is a valid initial representation for `libc::ucred`.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = libc::socklen_t::try_from(size_of::<libc::ucred>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ucred size"))?;
    // SAFETY: both output pointers are valid and the socket stays alive.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short peer credentials",
        ));
    }
    Ok(credentials.uid)
}

fn authorize_peer(stream: &UnixStream, expected_uid: libc::uid_t) -> Result<()> {
    let uid = peer_uid(stream).context("reading smartcard peer credentials")?;
    if uid != expected_uid {
        bail!("smartcard peer uid {uid} is not the expected uid {expected_uid}");
    }
    Ok(())
}

/// Running Unix reader origin. Dropping it stops accepts and disconnects the
/// active plugin before joining the worker.
pub struct UnixOrigin {
    stop: Arc<AtomicBool>,
    active: Arc<Mutex<Option<UnixStream>>>,
    worker: Option<JoinHandle<()>>,
}

impl UnixOrigin {
    /// Spawns the accept loop. Only `pcscd` (UID 0) may connect.
    #[must_use]
    pub fn spawn(listener: UnixListener, relay: RouterRelay, runtime: Handle) -> Option<Self> {
        if let Err(error) = listener.set_nonblocking(true) {
            warn!(%error, "cannot configure smartcard listener");
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(None));
        let worker_stop = Arc::clone(&stop);
        let worker_active = Arc::clone(&active);
        let worker = thread::Builder::new()
            .name("scard-unix".into())
            .spawn(move || accept_loop(&listener, &relay, &runtime, &worker_stop, &worker_active))
            .map_err(|error| warn!(%error, "cannot spawn smartcard Unix origin"))
            .ok()?;
        Some(Self {
            stop,
            active,
            worker: Some(worker),
        })
    }
}

impl Drop for UnixOrigin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(stream) = lock(&self.active).take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn accept_loop(
    listener: &UnixListener,
    relay: &RouterRelay,
    runtime: &Handle,
    stop: &AtomicBool,
    active: &Arc<Mutex<Option<UnixStream>>>,
) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(error) = authorize_peer(&stream, 0) {
                    warn!(%error, "rejected smartcard plugin peer");
                    continue;
                }
                if let Ok(clone) = stream.try_clone() {
                    *lock(active) = Some(clone);
                } else {
                    continue;
                }
                if let Err(error) = serve_connection(&stream, relay, runtime)
                    && !stop.load(Ordering::Acquire)
                {
                    warn!(%error, "smartcard Unix connection ended");
                }
                if let Some(stream) = lock(active).take() {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
            }
            Err(error) => {
                warn!(%error, "smartcard listener failed");
                break;
            }
        }
    }
}

struct ClientCard {
    context: u32,
    card: u32,
    active_protocol: u32,
    reader: String,
    state: u32,
    atr: Vec<u8>,
}

fn handshake(relay: &RouterRelay, runtime: &Handle) -> Result<Option<ClientCard>> {
    let reply = runtime.block_on(relay.call(SmartcardMessage::EstablishContext {
        request_id: 0,
        scope: SCOPE_USER,
    }))?;
    let SmartcardMessage::ContextEstablished { context, .. } = reply else {
        bail!("EstablishContext: unexpected reply {reply:?}");
    };
    let result = handshake_inner(relay, runtime, context);
    if matches!(result, Ok(None)) {
        let _ = runtime.block_on(relay.call(SmartcardMessage::ReleaseContext {
            request_id: 0,
            context,
        }));
    }
    result
}

fn handshake_inner(
    relay: &RouterRelay,
    runtime: &Handle,
    context: u32,
) -> Result<Option<ClientCard>> {
    let reply = runtime.block_on(relay.call(SmartcardMessage::ListReaders {
        request_id: 0,
        context,
    }))?;
    let SmartcardMessage::Readers { readers, .. } = reply else {
        bail!("ListReaders: unexpected reply {reply:?}");
    };
    for reader in readers {
        let reply = runtime.block_on(relay.call(SmartcardMessage::Connect {
            request_id: 0,
            context,
            reader: reader.clone(),
            share_mode: SCARD_SHARE_SHARED,
            preferred_protocols: SCARD_PROTOCOL_ANY,
        }));
        let Ok(SmartcardMessage::Connected {
            card,
            active_protocol,
            ..
        }) = reply
        else {
            continue;
        };
        let reply = runtime.block_on(relay.call(SmartcardMessage::Status {
            request_id: 0,
            card,
        }))?;
        let SmartcardMessage::StatusReply { state, atr, .. } = reply else {
            bail!("Status: unexpected reply {reply:?}");
        };
        info!(%reader, "smartcard Unix origin: using client reader");
        return Ok(Some(ClientCard {
            context,
            card,
            active_protocol,
            reader,
            state,
            atr,
        }));
    }
    Ok(None)
}

const SCARD_STATE_PRESENT: u32 = 0x20;
const WATCH_TIMEOUT_MS: u32 = 1_000;

struct CardWatch {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl CardWatch {
    fn spawn(
        relay: &RouterRelay,
        runtime: &Handle,
        session: &ClientCard,
        writer: Arc<Mutex<UnixStream>>,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let watch_relay = relay.clone();
        let watch_runtime = runtime.clone();
        let context = session.context;
        let reader = session.reader.clone();
        let mut current_state = session.state;
        let worker = thread::Builder::new()
            .name("scard-watch".into())
            .spawn(move || {
                watch_loop(
                    &watch_relay,
                    &watch_runtime,
                    context,
                    &reader,
                    &mut current_state,
                    &worker_stop,
                    &writer,
                );
            })
            .context("spawning smartcard removal watch")?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

fn write_shared(writer: &Arc<Mutex<UnixStream>>, tag: u8, payload: &[u8]) -> Result<()> {
    let mut stream = lock(writer);
    write_frame(&mut *stream, tag, payload).context("writing shared smartcard socket")
}

fn remove_watched_card(writer: &Arc<Mutex<UnixStream>>) {
    let _ = write_shared(writer, udsscard_proto::CMD_EJECT_CARD, &[]);
    lock(writer).shutdown(Shutdown::Both).ok();
}

fn watch_loop(
    relay: &RouterRelay,
    runtime: &Handle,
    context: u32,
    reader: &str,
    current_state: &mut u32,
    stop: &AtomicBool,
    writer: &Arc<Mutex<UnixStream>>,
) {
    while !stop.load(Ordering::Acquire) {
        let reply = runtime.block_on(relay.call(SmartcardMessage::GetStatusChange {
            request_id: 0,
            context,
            timeout_ms: WATCH_TIMEOUT_MS,
            states: vec![protocol::ReaderState {
                reader: reader.to_string(),
                current_state: *current_state,
                event_state: 0,
                atr: Vec::new(),
            }],
        }));
        match reply {
            Ok(SmartcardMessage::StatusChange { states, .. }) => {
                let Some(state) = states.iter().find(|state| state.reader == reader) else {
                    warn!(%reader, "smartcard watch returned no matching reader");
                    remove_watched_card(writer);
                    break;
                };
                if state.event_state & SCARD_STATE_PRESENT == 0 {
                    info!(%reader, "physical smartcard removed");
                    remove_watched_card(writer);
                    break;
                }
                *current_state = state.event_state;
            }
            Err(RelayError::Timeout) => {}
            Ok(other) => {
                warn!(?other, "unexpected smartcard watch reply");
                remove_watched_card(writer);
                break;
            }
            Err(error) => {
                warn!(%error, "smartcard watch failed");
                remove_watched_card(writer);
                break;
            }
        }
    }
}

fn serve_connection(stream: &UnixStream, relay: &RouterRelay, runtime: &Handle) -> Result<()> {
    stream
        .set_write_timeout(Some(WRITE_TIMEOUT))
        .context("configuring smartcard write timeout")?;
    let Some(session) = handshake(relay, runtime)? else {
        info!("smartcard Unix origin: no client card available");
        return Ok(());
    };
    write_frame(&mut &*stream, CMD_INJECT_CARD, &session.atr).context("injecting smartcard ATR")?;
    info!(atr = %protocol::hex::encode(&session.atr), "smartcard injected over Unix socket");

    let writer = Arc::new(Mutex::new(
        stream.try_clone().context("cloning smartcard connection")?,
    ));
    let mut watch = CardWatch::spawn(relay, runtime, &session, Arc::clone(&writer))?;
    let result = transmit_loop(stream, relay, runtime, &session, &writer);
    watch.stop.store(true, Ordering::Release);
    let _ = runtime.block_on(relay.call(SmartcardMessage::Cancel {
        request_id: 0,
        context: session.context,
    }));
    if let Some(worker) = watch.worker.take() {
        let _ = worker.join();
    }
    let _ = runtime.block_on(relay.call(SmartcardMessage::Disconnect {
        request_id: 0,
        card: session.card,
        disposition: SCARD_LEAVE_CARD,
    }));
    let _ = runtime.block_on(relay.call(SmartcardMessage::ReleaseContext {
        request_id: 0,
        context: session.context,
    }));
    result
}

fn transmit_loop(
    stream: &UnixStream,
    relay: &RouterRelay,
    runtime: &Handle,
    session: &ClientCard,
    writer: &Arc<Mutex<UnixStream>>,
) -> Result<()> {
    loop {
        let (tag, apdu) = match read_frame(&mut &*stream) {
            Ok(frame) => frame,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error).context("reading smartcard frame"),
        };
        if tag != IO_TRANSMIT {
            bail!("unexpected smartcard request tag {tag}");
        }
        let reply = runtime.block_on(relay.call(SmartcardMessage::Transmit {
            request_id: 0,
            card: session.card,
            send_protocol: session.active_protocol,
            data: apdu,
        }));
        let (response_tag, payload) = match reply {
            Ok(SmartcardMessage::TransmitReply { data, .. }) => (IO_RESP_OK_UNIX, data),
            Ok(SmartcardMessage::Error { code, .. }) => {
                (IO_RESP_ERROR_UNIX, code.to_le_bytes().to_vec())
            }
            Ok(other) => {
                warn!(?other, "unexpected smartcard transmit reply");
                (
                    IO_RESP_ERROR_UNIX,
                    SCARD_E_UNEXPECTED.to_le_bytes().to_vec(),
                )
            }
            Err(RelayError::Disconnected) => {
                write_shared(
                    writer,
                    IO_RESP_ERROR_UNIX,
                    &SCARD_E_UNEXPECTED.to_le_bytes(),
                )?;
                bail!("smartcard relay disconnected");
            }
            Err(error) => {
                warn!(%error, "smartcard transmit failed");
                (
                    IO_RESP_ERROR_UNIX,
                    SCARD_E_UNEXPECTED.to_le_bytes().to_vec(),
                )
            }
        };
        write_shared(writer, response_tag, &payload)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smartcard::SmartcardRouter;
    use protocol::SmartcardMessage;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::thread;
    use udsscard_proto::{CMD_INJECT_CARD, IO_RESP_OK_UNIX, IO_TRANSMIT, read_frame, write_frame};

    const ATR: &[u8] = &[0x3B, 0x85, 0x80, 0x01, 0x55, 0x44, 0x53, 0x00];

    #[test]
    fn listener_socket_is_private_and_refuses_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reader.sock");
        let listener = SmartcardListener::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(listener);
        std::fs::write(&path, b"not a socket").unwrap();
        assert!(SmartcardListener::bind(&path).is_err());
    }

    #[test]
    fn listener_creates_private_parent_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("uds-rp");
        let parent = root.join("smartcard");
        let listener = SmartcardListener::bind(parent.join("0.sock")).unwrap();

        for path in [&root, &parent] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{} is not private", path.display());
        }
        drop(listener);
    }

    #[test]
    fn default_directory_permissions_are_repaired() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("uds-rp");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

        protect_default_socket_dir(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn peer_credentials_are_checked() {
        let (local, peer) = UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        assert_eq!(peer_uid(&peer).unwrap(), uid);
        assert!(authorize_peer(&peer, uid).is_ok());
        assert!(authorize_peer(&peer, uid + 1).is_err());
        drop(local);
    }

    #[test]
    fn complete_apdu_flow_matches_the_windows_sequence() {
        let (mut plugin, server) = UnixStream::pair().unwrap();
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
        let router = Arc::new(SmartcardRouter::new(out_tx));
        let client_router = Arc::clone(&router);
        let client = thread::spawn(move || {
            loop {
                let request = out_rx.blocking_recv().expect("expected client request");
                let finished = matches!(request, SmartcardMessage::ReleaseContext { .. });
                let id = request.request_id();
                let reply = match request {
                    SmartcardMessage::EstablishContext { .. } => {
                        SmartcardMessage::ContextEstablished {
                            request_id: id,
                            context: 10,
                        }
                    }
                    SmartcardMessage::ListReaders { .. } => SmartcardMessage::Readers {
                        request_id: id,
                        readers: vec!["physical".to_string()],
                    },
                    SmartcardMessage::Connect { .. } => SmartcardMessage::Connected {
                        request_id: id,
                        card: 20,
                        active_protocol: 1,
                    },
                    SmartcardMessage::Status { .. } => SmartcardMessage::StatusReply {
                        request_id: id,
                        reader: "physical".to_string(),
                        state: 0x20,
                        protocol: 1,
                        atr: ATR.to_vec(),
                    },
                    SmartcardMessage::GetStatusChange { .. } => SmartcardMessage::StatusChange {
                        request_id: id,
                        states: vec![protocol::ReaderState {
                            reader: "physical".to_string(),
                            current_state: 0x20,
                            event_state: 0x20,
                            atr: ATR.to_vec(),
                        }],
                    },
                    SmartcardMessage::Cancel { .. } => {
                        SmartcardMessage::Cancelled { request_id: id }
                    }
                    SmartcardMessage::Transmit { data, .. } => {
                        assert_eq!(data, [0x00, 0xA4, 0x04, 0x00]);
                        SmartcardMessage::TransmitReply {
                            request_id: id,
                            recv_protocol: 1,
                            data: vec![0x90, 0x00],
                        }
                    }
                    SmartcardMessage::Disconnect { .. } => {
                        SmartcardMessage::Disconnected { request_id: id }
                    }
                    SmartcardMessage::ReleaseContext { .. } => {
                        SmartcardMessage::ContextReleased { request_id: id }
                    }
                    other => panic!("unexpected request: {other:?}"),
                };
                client_router.route(reply);
                if finished {
                    break;
                }
            }
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let handle = runtime.handle().clone();
        let relay = crate::smartcard::RouterRelay::new(router);
        let origin = thread::spawn(move || serve_connection(&server, &relay, &handle));

        let (tag, atr) = read_frame(&mut plugin).unwrap();
        assert_eq!(tag, CMD_INJECT_CARD);
        assert_eq!(atr, ATR);
        write_frame(&mut plugin, IO_TRANSMIT, &[0x00, 0xA4, 0x04, 0x00]).unwrap();
        let (tag, response) = read_frame(&mut plugin).unwrap();
        assert_eq!(tag, IO_RESP_OK_UNIX);
        assert_eq!(response, [0x90, 0x00]);
        drop(plugin);
        origin.join().unwrap().unwrap();
        drop(runtime);
        client.join().unwrap();
    }

    #[test]
    fn physical_removal_ejects_and_closes_the_connection() {
        let (mut plugin, server) = UnixStream::pair().unwrap();
        plugin
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
        let router = Arc::new(SmartcardRouter::new(out_tx));
        let client_router = Arc::clone(&router);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_stop = Arc::clone(&stop);
        let client = thread::spawn(move || {
            loop {
                if client_stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let request = match out_rx.try_recv() {
                    Ok(request) => request,
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                };
                let id = request.request_id();
                let reply = match request {
                    SmartcardMessage::EstablishContext { .. } => {
                        SmartcardMessage::ContextEstablished {
                            request_id: id,
                            context: 10,
                        }
                    }
                    SmartcardMessage::ListReaders { .. } => SmartcardMessage::Readers {
                        request_id: id,
                        readers: vec!["physical".to_string()],
                    },
                    SmartcardMessage::Connect { .. } => SmartcardMessage::Connected {
                        request_id: id,
                        card: 20,
                        active_protocol: 1,
                    },
                    SmartcardMessage::Status { .. } => SmartcardMessage::StatusReply {
                        request_id: id,
                        reader: "physical".to_string(),
                        state: 0x20,
                        protocol: 1,
                        atr: ATR.to_vec(),
                    },
                    SmartcardMessage::GetStatusChange { .. } => SmartcardMessage::StatusChange {
                        request_id: id,
                        states: vec![protocol::ReaderState {
                            reader: "physical".to_string(),
                            current_state: 0x20,
                            event_state: 0x10,
                            atr: Vec::new(),
                        }],
                    },
                    SmartcardMessage::Cancel { .. } => {
                        SmartcardMessage::Cancelled { request_id: id }
                    }
                    SmartcardMessage::Disconnect { .. } => {
                        SmartcardMessage::Disconnected { request_id: id }
                    }
                    SmartcardMessage::ReleaseContext { .. } => {
                        SmartcardMessage::ContextReleased { request_id: id }
                    }
                    other => panic!("unexpected request: {other:?}"),
                };
                client_router.route(reply);
            }
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let handle = runtime.handle().clone();
        let relay = crate::smartcard::RouterRelay::new(router);
        let origin = thread::spawn(move || serve_connection(&server, &relay, &handle));

        let (tag, _) = read_frame(&mut plugin).unwrap();
        assert_eq!(tag, CMD_INJECT_CARD);
        let (tag, payload) = read_frame(&mut plugin).unwrap();
        assert_eq!(tag, udsscard_proto::CMD_EJECT_CARD);
        assert_eq!(payload, Vec::<u8>::new());
        origin.join().unwrap().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        drop(runtime);
        client.join().unwrap();
    }
}
