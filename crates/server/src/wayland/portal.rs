// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! xdg-desktop-portal session: RemoteDesktop for keyboard and pointer, with
//! the ScreenCast source attached to the same session (the portal requires
//! that for combined capture and input).
//!
//! The D-Bus work runs on a dedicated thread with its own current-thread
//! runtime, so the synchronous session loop can start the session and send
//! input without an async context.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self as std_mpsc, SyncSender};
use std::thread;

use anyhow::{Context, Result, bail};
use ashpd::desktop::remote_desktop::{
    Axis, DeviceType, KeyState, NotifyKeyboardKeycodeOptions, NotifyPointerAxisDiscreteOptions,
    NotifyPointerButtonOptions, NotifyPointerMotionAbsoluteOptions, RemoteDesktop,
    SelectDevicesOptions, StartOptions,
};
use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, Session};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tracing::{debug, warn};

use super::restore_token;

/// The screen stream the portal selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalStream {
    /// PipeWire node id from the portal answer; absolute pointer events name it.
    pub node_id: u32,
    /// Object serial of the node, the stable way to target it when present.
    pub serial: Option<u64>,
    /// Logical (compositor) size; absolute pointer positions use this space.
    /// `(0, 0)` when the portal did not report a size.
    pub size: (u32, u32),
}

/// A started portal session as seen by the capture side.
pub struct PortalStart {
    /// PipeWire remote to connect the screen stream over.
    pub remote: OwnedFd,
    /// The screen stream to read.
    pub stream: PortalStream,
}

/// One input event for the portal worker, already in portal units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PortalCommand {
    /// Key press or release by evdev code.
    Key { keycode: i32, pressed: bool },
    /// Absolute pointer position, logical units of `stream`.
    Motion { stream: u32, x: f64, y: f64 },
    /// Button press or release by evdev `BTN_*` code.
    Button { button: i32, pressed: bool },
    /// Discrete scroll on one axis.
    Scroll { axis: Axis, steps: i32 },
}

/// Starts the portal session. Blocks until the start request has been answered
/// (the user may have to confirm a consent dialog first) and returns the capture
/// handles plus the channel the input injector writes to. Dropping the channel
/// closes the portal session.
pub fn open(restore_token_path: &Path) -> Result<(PortalStart, UnboundedSender<PortalCommand>)> {
    let previous_token = restore_token::load(restore_token_path);
    let (commands_tx, commands_rx) = unbounded_channel();
    let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
    let path: PathBuf = restore_token_path.to_path_buf();
    thread::Builder::new()
        .name("udsrp-portal".to_owned())
        .spawn(move || serve(&path, previous_token.as_deref(), ready_tx, commands_rx))
        .context("cannot start the portal thread")?;
    let start = ready_rx
        .recv()
        .context("portal thread stopped before answering")??;
    Ok((start, commands_tx))
}

fn serve(
    restore_token_path: &Path,
    previous_token: Option<&str>,
    ready: SyncSender<Result<PortalStart>>,
    commands: UnboundedReceiver<PortalCommand>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = ready.send(Err(e.into()));
            return;
        }
    };
    runtime.block_on(async move {
        let established = match establish(restore_token_path, previous_token).await {
            Ok(established) => established,
            Err(e) => {
                let _ = ready.send(Err(e));
                return;
            }
        };
        let Established {
            remote_desktop,
            session,
            start,
        } = established;
        let _ = ready.send(Ok(start));
        serve_commands(&remote_desktop, &session, commands).await;
        if let Err(e) = session.close().await {
            warn!(error = %e, "closing the portal session failed");
        }
        debug!("portal session closed");
    });
}

struct Established {
    remote_desktop: RemoteDesktop,
    session: Session<RemoteDesktop>,
    start: PortalStart,
}

async fn establish(restore_token_path: &Path, previous_token: Option<&str>) -> Result<Established> {
    let remote_desktop = RemoteDesktop::new()
        .await
        .context("RemoteDesktop portal is not available")?;
    let session = remote_desktop
        .create_session(CreateSessionOptions::default())
        .await
        .context("RemoteDesktop.CreateSession failed")?;

    let devices = SelectDevicesOptions::default()
        .set_devices(DeviceType::KEYBOARD | DeviceType::POINTER)
        .set_persist_mode(PersistMode::ExplicitlyRevoked)
        .set_restore_token(previous_token);
    remote_desktop
        .select_devices(&session, devices)
        .await
        .context("RemoteDesktop.SelectDevices failed")?
        .response()
        .context("keyboard and pointer control was refused")?;

    let screencast = Screencast::new()
        .await
        .context("ScreenCast portal is not available")?;
    let sources = SelectSourcesOptions::default()
        .set_sources(SourceType::MONITOR)
        .set_cursor_mode(CursorMode::EMBEDDED)
        .set_multiple(false);
    screencast
        .select_sources(&session, sources)
        .await
        .context("ScreenCast.SelectSources failed")?
        .response()
        .context("screen selection was refused")?;

    let started = remote_desktop
        .start(&session, None, StartOptions::default())
        .await
        .context("RemoteDesktop.Start failed")?
        .response()
        .context("the portal session start was refused")?;

    if let Some(token) = started.restore_token()
        && let Err(e) = restore_token::save(restore_token_path, token)
    {
        warn!(error = %e, "cannot store the portal restore token; the next start will ask again");
    }
    let granted = started.devices();
    if !granted.contains(DeviceType::KEYBOARD | DeviceType::POINTER) {
        bail!("the portal granted only {granted:?}; keyboard and pointer are both needed");
    }
    let stream = started
        .streams()
        .first()
        .context("the portal returned no screen stream")?;
    let size = stream.size().map_or((0, 0), |(w, h)| {
        (u32::try_from(w).unwrap_or(0), u32::try_from(h).unwrap_or(0))
    });
    let portal_stream = PortalStream {
        node_id: stream.pipe_wire_node_id(),
        serial: stream.pipewire_serial(),
        size,
    };

    let remote = screencast
        .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
        .await
        .context("ScreenCast.OpenPipeWireRemote failed")?;

    Ok(Established {
        remote_desktop,
        session,
        start: PortalStart {
            remote,
            stream: portal_stream,
        },
    })
}

async fn serve_commands(
    remote_desktop: &RemoteDesktop,
    session: &Session<RemoteDesktop>,
    mut commands: UnboundedReceiver<PortalCommand>,
) {
    while let Some(command) = commands.recv().await {
        if let Err(e) = send_command(remote_desktop, session, command).await {
            warn!(error = %e, ?command, "the portal rejected an input event");
        }
    }
}

async fn send_command(
    remote_desktop: &RemoteDesktop,
    session: &Session<RemoteDesktop>,
    command: PortalCommand,
) -> Result<(), ashpd::Error> {
    match command {
        PortalCommand::Key { keycode, pressed } => {
            remote_desktop
                .notify_keyboard_keycode(
                    session,
                    keycode,
                    key_state(pressed),
                    NotifyKeyboardKeycodeOptions::default(),
                )
                .await
        }
        PortalCommand::Motion { stream, x, y } => {
            remote_desktop
                .notify_pointer_motion_absolute(
                    session,
                    stream,
                    x,
                    y,
                    NotifyPointerMotionAbsoluteOptions::default(),
                )
                .await
        }
        PortalCommand::Button { button, pressed } => {
            remote_desktop
                .notify_pointer_button(
                    session,
                    button,
                    key_state(pressed),
                    NotifyPointerButtonOptions::default(),
                )
                .await
        }
        PortalCommand::Scroll { axis, steps } => {
            remote_desktop
                .notify_pointer_axis_discrete(
                    session,
                    axis,
                    steps,
                    NotifyPointerAxisDiscreteOptions::default(),
                )
                .await
        }
    }
}

fn key_state(pressed: bool) -> KeyState {
    if pressed {
        KeyState::Pressed
    } else {
        KeyState::Released
    }
}
