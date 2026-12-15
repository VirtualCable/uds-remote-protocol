// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Linux Wayland backend: screen capture and input through the
//! xdg-desktop-portal ScreenCast and RemoteDesktop interfaces.
//!
//! One portal session carries both. The screen is read from PipeWire, and
//! input goes through `Notify*` calls on the same RemoteDesktop session. The
//! first start may show the compositor's consent dialog; the restore token the
//! portal returns is stored, so later starts can skip it.
//!
//! Limits of this first version: only the first monitor is served, frames
//! must be in CPU-mapped memory (buffers in DMA-BUF memory are dropped), the
//! cursor is drawn into the frames, and lock-key state is not forwarded.
//!
//! [`mutter`] serves the same frames and input from a GNOME Shell session,
//! through its own ScreenCast and RemoteDesktop services, without the portal
//! and its consent dialog.

pub(crate) mod capture;
mod frame_slot;
#[cfg(feature = "wayland-headless")]
pub mod headless;
mod input;
#[cfg(feature = "wayland-headless")]
pub mod kwin;
#[cfg(feature = "wayland-headless")]
pub mod login;
pub mod mutter;
mod pixels;
mod portal;
mod restore_token;

pub use crate::keymap;
pub(crate) use crate::pointer;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::capture::{CapturedFrame, FrameSource};
use capture::PipeWireCapture;
use frame_slot::FrameSlot;

pub use input::PortalInjector;

/// How the portal session is opened.
#[derive(Debug, Clone)]
pub struct WaylandOptions {
    /// Where the portal's restore token is kept (private, mode 0600).
    pub restore_token_path: PathBuf,
}

/// Screen frames read from the portal's PipeWire stream.
pub struct WaylandCapture {
    slot: FrameSlot,
    cursor: capture::CursorSlot,
    dims: (u32, u32),
    _pipewire: PipeWireCapture,
}

/// A started portal session: the frame source and the input injector.
pub struct WaylandSession {
    /// Frames of the shared screen.
    pub capture: WaylandCapture,
    /// Keyboard and pointer of the same session.
    pub injector: PortalInjector,
}

/// How long the stream may take to negotiate its format after the portal
/// started it.
const FORMAT_TIMEOUT: Duration = Duration::from_secs(20);

/// Opens the portal session. Blocks until the consent dialog (if any) is
/// answered and the stream has negotiated its pixel size.
pub fn open(options: &WaylandOptions) -> Result<WaylandSession> {
    let (mut start, commands) = portal::open(&options.restore_token_path)?;
    let slot = FrameSlot::new();
    let cursor = capture::CursorSlot::new();
    let pipewire =
        PipeWireCapture::start(start.remote, start.stream, slot.clone(), cursor.clone())?;
    let (width, height) = slot
        .wait_geometry(FORMAT_TIMEOUT)
        .context("the screen stream did not negotiate a format within 20 s")?;
    if start.stream.size == (0, 0) {
        start.stream.size = (width, height);
    }
    Ok(WaylandSession {
        capture: WaylandCapture {
            slot,
            cursor,
            dims: (width, height),
            _pipewire: pipewire,
        },
        injector: PortalInjector::new(commands, start.stream),
    })
}

/// `$XDG_STATE_HOME/udsrp/wayland-restore-token`, or the same under
/// `~/.local/state`. `None` when neither variable gives a location.
pub fn default_restore_token_path() -> Option<PathBuf> {
    restore_token_path_from(
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

fn restore_token_path_from(
    xdg_state_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    let state_home = match xdg_state_home.filter(|path| path.is_absolute()) {
        Some(state_home) => state_home,
        None => home?.join(".local").join("state"),
    };
    Some(state_home.join("udsrp").join("wayland-restore-token"))
}

impl FrameSource for WaylandCapture {
    fn dimensions(&self) -> (u32, u32) {
        self.dims
    }

    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        let frame = self
            .slot
            .take(timeout)
            .map_err(|_| anyhow!("the screen stream closed"))?;
        if let Some(frame) = &frame {
            self.dims = (frame.width, frame.height);
        }
        Ok(frame)
    }

    fn take_cursor_update(&mut self) -> Option<crate::capture::CursorUpdate> {
        self.cursor.take()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::restore_token_path_from;
    use super::{WaylandOptions, default_restore_token_path, open, restore_token};
    use crate::capture::FrameSource;
    use crate::input::InputInjector;

    /// Manual check against the desktop's real portal. The first run shows the
    /// compositor's consent dialog on the desktop and waits for it; the restore
    /// token stored then lets later runs skip the dialog.
    ///
    /// ```text
    /// cargo test -p server --features wayland --lib portal_session_delivers_frames -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "needs a Wayland desktop with xdg-desktop-portal; the first run waits for consent on the desktop"]
    fn portal_session_delivers_frames() {
        let token_path = default_restore_token_path().expect("no per-user state directory");
        let mut session = open(&WaylandOptions {
            restore_token_path: token_path.clone(),
        })
        .expect("the portal session did not open");
        let (width, height) = session.capture.dimensions();
        eprintln!("portal session open, screen {width}x{height}");
        assert!(
            width > 0 && height > 0,
            "the portal reported an empty screen"
        );
        assert!(
            restore_token::load(&token_path).is_some(),
            "the portal returned no restore token; the next start will ask for consent again"
        );

        // An idle desktop sends no frames: moving the pointer makes the compositor report damage.
        let mut frame = None;
        for step in 0..40u16 {
            session.injector.pointer_move(0, step * 1600, step * 1600);
            frame = session
                .capture
                .next_frame(Duration::from_millis(500))
                .expect("the screen stream closed");
            if frame.is_some() {
                break;
            }
        }
        let frame = frame.expect("no frame within 20 s of pointer motion");
        assert_eq!((frame.width, frame.height), (width, height));
        assert_eq!(frame.data.len(), frame.stride * frame.height as usize);
        assert!(
            frame
                .data
                .as_chunks::<4>()
                .0
                .iter()
                .all(|pixel| pixel[3] == 0xFF),
            "frames must come out opaque"
        );
    }

    #[test]
    fn absolute_xdg_state_home_wins() {
        let path = restore_token_path_from(Some("/state".into()), Some("/home/u".into()));
        assert_eq!(
            path,
            Some(PathBuf::from("/state/udsrp/wayland-restore-token"))
        );
    }

    #[test]
    fn relative_xdg_state_home_is_ignored() {
        let path = restore_token_path_from(Some("relative".into()), Some("/home/u".into()));
        assert_eq!(
            path,
            Some(PathBuf::from(
                "/home/u/.local/state/udsrp/wayland-restore-token"
            ))
        );
    }

    #[test]
    fn home_is_the_fallback() {
        let path = restore_token_path_from(None, Some("/home/u".into()));
        assert_eq!(
            path,
            Some(PathBuf::from(
                "/home/u/.local/state/udsrp/wayland-restore-token"
            ))
        );
    }

    #[test]
    fn no_location_gives_none() {
        assert_eq!(restore_token_path_from(None, None), None);
    }
}
