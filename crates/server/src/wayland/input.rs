// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Input injection through the RemoteDesktop portal session. The session
//! loop calls these methods synchronously, so each event is queued for the
//! portal thread, which keeps the order.

use ashpd::desktop::remote_desktop::Axis;
use protocol::PointerButton;
use tokio::sync::mpsc::UnboundedSender;
use tracing::debug;

use super::keymap;
use super::pointer;
use super::portal::{PortalCommand, PortalStream};
use crate::input::InputInjector;

/// Injects protocol input into the portal session's keyboard and pointer.
pub struct PortalInjector {
    commands: UnboundedSender<PortalCommand>,
    stream: PortalStream,
    vertical_remainder: i32,
    horizontal_remainder: i32,
}

impl PortalInjector {
    pub(super) fn new(commands: UnboundedSender<PortalCommand>, stream: PortalStream) -> Self {
        Self {
            commands,
            stream,
            vertical_remainder: 0,
            horizontal_remainder: 0,
        }
    }

    fn send(&self, command: PortalCommand) {
        if self.commands.send(command).is_err() {
            debug!("the portal session is closed; input event dropped");
        }
    }
}

impl InputInjector for PortalInjector {
    fn key(&mut self, down: bool, scancode: u16, extended: bool) {
        if let Some(keycode) = keymap::evdev_keycode(scancode, extended) {
            self.send(PortalCommand::Key {
                keycode,
                pressed: down,
            });
        } else {
            debug!(scancode, extended, "key without an evdev mapping; ignored");
        }
    }

    fn pointer_move(&mut self, display_id: u8, x: u16, y: u16) {
        if display_id != 0 {
            debug!(display_id, "only the first portal stream is served");
            return;
        }
        let (width, height) = self.stream.size;
        self.send(PortalCommand::Motion {
            stream: self.stream.node_id,
            x: pointer::normalized_to_logical(x, width),
            y: pointer::normalized_to_logical(y, height),
        });
    }

    fn pointer_button(&mut self, button: PointerButton, down: bool) {
        self.send(PortalCommand::Button {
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
            self.send(PortalCommand::Scroll {
                axis: Axis::Vertical,
                steps: vertical,
            });
        }
        let horizontal = pointer::discrete_clicks(
            &mut self.horizontal_remainder,
            pointer::horizontal_steps(hdelta),
        );
        if horizontal != 0 {
            self.send(PortalCommand::Scroll {
                axis: Axis::Horizontal,
                steps: horizontal,
            });
        }
    }

    fn sync_modifiers(&mut self, caps_lock: bool, num_lock: bool, scroll_lock: bool) {
        debug!(
            caps_lock,
            num_lock, scroll_lock, "lock-key state is not forwarded through the portal"
        );
    }
}
