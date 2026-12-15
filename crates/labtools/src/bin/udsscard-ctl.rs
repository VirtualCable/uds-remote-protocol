// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Control/verification utility for the UDS virtual smartcard readers.
//!
//! Subcommands:
//!
//! - `run [--atr HEX] [--no-auto-inject]`: play the service side of the
//!   driver IPC, auto-inject the fake card unless disabled, answer every
//!   TRANSMIT with `6D 00`, and accept stdin commands `inject`, `eject`,
//!   `quit`. Windows uses the UMDF named pipes; Linux uses the PC/SC Unix
//!   socket.

#[cfg(target_os = "linux")]
#[path = "udsscard-ctl/linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "udsscard-ctl/imp.rs"]
mod imp;

fn main() -> anyhow::Result<()> {
    #[cfg(any(windows, target_os = "linux"))]
    {
        imp::run()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        anyhow::bail!("udsscard-ctl only supports Windows and Linux")
    }
}
