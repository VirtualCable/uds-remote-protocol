// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! GNOME clipboard through Mutter's RemoteDesktop session API.
//!
//! Mutter 48 exposes neither data-control protocol. Its private D-Bus API is
//! the one gnome-remote-desktop uses: `SelectionOwnerChanged` announces local
//! copies, `SelectionRead` pulls their text, and `SetSelection` publishes our
//! text, whose contents Mutter requests later through `SelectionTransfer`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd as StdOwnedFd};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use futures_util::StreamExt as _;
use serde::Serialize;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tracing::{info, warn};
use zbus::zvariant::{DynamicType, OwnedVariant, Variant};
use zbus::{Connection, Message, OwnedFd, OwnedObjectPath, Proxy};

use super::{ClipboardBridge, ClipboardCommand, ClipboardEvent};

const REMOTE_DESKTOP: &str = "org.gnome.Mutter.RemoteDesktop";
const REMOTE_DESKTOP_PATH: &str = "/org/gnome/Mutter/RemoteDesktop";
const SESSION_INTERFACE: &str = "org.gnome.Mutter.RemoteDesktop.Session";
const MIME_UTF8: &str = "text/plain;charset=utf-8";
const MIME_PLAIN: &str = "text/plain";
const MAX_OFFER_BYTES: usize = 16 << 20;
const RECEIVE_DEADLINE: Duration = Duration::from_secs(4);
const SETUP_DEADLINE: Duration = Duration::from_secs(30);

/// The text MIME to pull from a Mutter selection. Our own selection is an
/// echo of a remote copy and must not travel back to the client.
#[must_use]
fn selection_to_read(session_is_owner: bool, mimes: &[String]) -> Option<&'static str> {
    if session_is_owner {
        return None;
    }
    [MIME_UTF8, MIME_PLAIN]
        .into_iter()
        .find(|candidate| mimes.iter().any(|mime| mime == candidate))
}

/// Starts the Mutter session on a private runtime and returns once clipboard
/// is enabled. A separate std-to-tokio forwarder keeps the common bridge
/// contract without blocking the D-Bus event loop.
pub fn spawn() -> Option<ClipboardBridge> {
    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = channel::<ClipboardCommand>();
    let (async_cmd_tx, async_cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = channel::<bool>();

    std::thread::spawn(move || {
        while let Ok(command) = cmd_rx.recv() {
            if async_cmd_tx.send(command).is_err() {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                warn!(error = %err, "cannot create the Mutter clipboard runtime");
                ready_tx.send(false).ok();
                return;
            }
        };
        let result = runtime.block_on(run(event_tx, async_cmd_rx, ready_tx.clone()));
        if let Err(err) = result {
            ready_tx.send(false).ok();
            warn!(error = %format!("{err:#}"), "Mutter clipboard backend stopped");
        }
    });

    match ready_rx.recv_timeout(SETUP_DEADLINE) {
        Ok(true) => Some(ClipboardBridge {
            events: event_rx,
            commands: cmd_tx,
            wake: Box::new(|| {}),
        }),
        Ok(false) | Err(_) => None,
    }
}

async fn run(
    events: UnboundedSender<ClipboardEvent>,
    mut commands: UnboundedReceiver<ClipboardCommand>,
    ready: Sender<bool>,
) -> Result<()> {
    let connection = Connection::session()
        .await
        .context("connecting to the GNOME session bus")?;
    let reply = call(
        &connection,
        REMOTE_DESKTOP_PATH,
        REMOTE_DESKTOP,
        "CreateSession",
        &(),
    )
    .await?;
    let path = object_path(&reply)?;
    let proxy = Proxy::new(
        &connection,
        REMOTE_DESKTOP,
        path.as_str(),
        SESSION_INTERFACE,
    )
    .await
    .context("opening the Mutter RemoteDesktop session")?;
    let mut owner_changes = proxy
        .receive_signal("SelectionOwnerChanged")
        .await
        .context("listening for Mutter clipboard changes")?;
    let mut transfers = proxy
        .receive_signal("SelectionTransfer")
        .await
        .context("listening for Mutter clipboard requests")?;
    call(&connection, path.as_str(), SESSION_INTERFACE, "Start", &()).await?;
    let options: HashMap<&str, Variant<'_>> = HashMap::new();
    call(
        &connection,
        path.as_str(),
        SESSION_INTERFACE,
        "EnableClipboard",
        &(options,),
    )
    .await?;
    info!("Mutter clipboard backend active");
    ready.send(true).ok();

    let mut owned_text: Option<String> = None;
    let mut current: Option<String> = None;
    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(ClipboardCommand::SetText(text)) = command else {
                    break;
                };
                owned_text = Some(text.clone());
                current = Some(text);
                if let Err(err) = set_selection(&connection, &path).await {
                    warn!(error = %format!("{err:#}"), "cannot publish the remote clipboard in GNOME");
                }
            }
            signal = owner_changes.next() => {
                let Some(signal) = signal else {
                    bail!("the Mutter clipboard selection stream ended");
                };
                if let Err(err) = read_owner_change(&connection, &path, signal, &events, &mut current).await {
                    warn!(error = %format!("{err:#}"), "cannot read the GNOME clipboard");
                }
            }
            signal = transfers.next() => {
                let Some(signal) = signal else {
                    bail!("the Mutter clipboard transfer stream ended");
                };
                if let Err(err) = answer_transfer(&connection, &path, signal, owned_text.clone()).await {
                    warn!(error = %format!("{err:#}"), "cannot answer a GNOME clipboard request");
                }
            }
        }
        if events.is_closed() {
            break;
        }
    }

    let _ = call(
        &connection,
        path.as_str(),
        SESSION_INTERFACE,
        "DisableClipboard",
        &(),
    )
    .await;
    let _ = call(&connection, path.as_str(), SESSION_INTERFACE, "Stop", &()).await;
    Ok(())
}

async fn set_selection(connection: &Connection, path: &OwnedObjectPath) -> Result<()> {
    let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
    options.insert(
        "mime-types",
        Variant::from(vec![MIME_UTF8.to_string(), MIME_PLAIN.to_string()]),
    );
    call(
        connection,
        path.as_str(),
        SESSION_INTERFACE,
        "SetSelection",
        &(options,),
    )
    .await?;
    Ok(())
}

fn mime_types(value: OwnedVariant) -> Result<Vec<String>> {
    let wrapped = value
        .try_clone()
        .context("cloning the mime-types variant")?;
    if let Ok(mimes) = Vec::<String>::try_from(value) {
        Ok(mimes)
    } else {
        let (mimes,): (Vec<String>,) = wrapped
            .try_into()
            .context("mime-types is neither a string array nor Mutter's one-element tuple")?;
        Ok(mimes)
    }
}

async fn read_owner_change(
    connection: &Connection,
    path: &OwnedObjectPath,
    signal: Message,
    events: &UnboundedSender<ClipboardEvent>,
    current: &mut Option<String>,
) -> Result<()> {
    let (options,): (HashMap<String, OwnedVariant>,) = signal
        .body()
        .deserialize()
        .context("decoding SelectionOwnerChanged")?;
    let session_is_owner = options
        .get("session-is-owner")
        .cloned()
        .map(bool::try_from)
        .transpose()
        .context("session-is-owner is not a boolean")?
        .unwrap_or(false);
    if session_is_owner {
        return Ok(());
    }
    let mimes = options
        .get("mime-types")
        .cloned()
        .map(mime_types)
        .transpose()?
        .unwrap_or_default();
    let Some(mime) = selection_to_read(false, &mimes) else {
        *current = None;
        return Ok(());
    };
    let text = read_selection(connection, path, mime).await?;
    if current.as_ref() != Some(&text) {
        *current = Some(text.clone());
        let _ = events.send(ClipboardEvent::TextChanged(text));
    }
    Ok(())
}

async fn read_selection(
    connection: &Connection,
    path: &OwnedObjectPath,
    mime: &str,
) -> Result<String> {
    let reply = call(
        connection,
        path.as_str(),
        SESSION_INTERFACE,
        "SelectionRead",
        &(mime,),
    )
    .await?;
    let (fd,): (OwnedFd,) = reply
        .body()
        .deserialize()
        .context("reading the SelectionRead descriptor")?;
    read_fd(fd)
}

fn read_fd(fd: OwnedFd) -> Result<String> {
    let mut file = File::from(StdOwnedFd::from(fd));
    let deadline = Instant::now() + RECEIVE_DEADLINE;
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("the clipboard owner did not answer in time");
        }
        let mut pfd = libc::pollfd {
            fd: file.as_raw_fd(),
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
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("polling the Mutter clipboard failed");
        }
        if ready == 0 {
            bail!("the clipboard owner did not answer in time");
        }
        let read = file
            .read(&mut chunk)
            .context("reading the Mutter clipboard")?;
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

async fn answer_transfer(
    connection: &Connection,
    path: &OwnedObjectPath,
    signal: Message,
    text: Option<String>,
) -> Result<()> {
    let (mime, serial): (String, u32) = signal
        .body()
        .deserialize()
        .context("decoding SelectionTransfer")?;
    let text = text.filter(|_| mime == MIME_UTF8 || mime == MIME_PLAIN);
    let Some(text) = text else {
        call(
            connection,
            path.as_str(),
            SESSION_INTERFACE,
            "SelectionWriteDone",
            &(serial, false),
        )
        .await?;
        return Ok(());
    };
    let result: Result<()> = async {
        let reply = call(
            connection,
            path.as_str(),
            SESSION_INTERFACE,
            "SelectionWrite",
            &(serial,),
        )
        .await?;
        let (fd,): (OwnedFd,) = reply
            .body()
            .deserialize()
            .context("reading the SelectionWrite descriptor")?;
        File::from(StdOwnedFd::from(fd))
            .write_all(text.as_bytes())
            .context("writing the Mutter clipboard")?;
        Result::Ok(())
    }
    .await;
    if let Err(err) = &result {
        warn!(error = %format!("{err:#}"), "Mutter clipboard write failed");
    }
    call(
        connection,
        path.as_str(),
        SESSION_INTERFACE,
        "SelectionWriteDone",
        &(serial, result.is_ok()),
    )
    .await?;
    Ok(())
}

fn object_path(message: &Message) -> Result<OwnedObjectPath> {
    let (path,): (OwnedObjectPath,) = message
        .body()
        .deserialize()
        .context("reading the Mutter session path")?;
    Ok(path)
}

async fn call<B>(
    connection: &Connection,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> Result<Message>
where
    B: Serialize + DynamicType,
{
    connection
        .call_method(Some(REMOTE_DESKTOP), path, Some(interface), method, body)
        .await
        .with_context(|| format!("{interface}.{method} on {path}"))
}

#[cfg(test)]
mod tests {
    use zbus::{OwnedVariant, Variant};

    use super::{MIME_PLAIN, MIME_UTF8, mime_types, selection_to_read};

    #[test]
    fn our_own_mutter_selection_is_not_reported_back() {
        let mimes = vec![MIME_UTF8.to_string()];
        assert_eq!(selection_to_read(true, &mimes), None);
    }

    #[test]
    fn mutter_offers_prefer_utf8_text() {
        let mimes = vec![MIME_PLAIN.to_string(), MIME_UTF8.to_string()];
        assert_eq!(selection_to_read(false, &mimes), Some(MIME_UTF8));
    }

    #[test]
    fn mutter_tuple_wrapped_mime_arrays_are_accepted() {
        let value = OwnedVariant::try_from(Variant::from((vec![MIME_UTF8.to_string()],)))
            .expect("the test variant is owned");
        assert_eq!(mime_types(value).unwrap(), vec![MIME_UTF8.to_string()]);
    }
}
