// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Per-session CUPS queue used by the Linux runner.

use std::process::{Command, Output};

use anyhow::{Context, Result, ensure};
use server::cups_backend::DEVICE_URI;
use tracing::{debug, warn};

/// A CUPS queue restricted to the account of one URP session.
pub struct CupsQueue {
    name: String,
}

impl CupsQueue {
    /// Creates and enables a private PDF queue. CUPS or backend absence fails
    /// closed: the caller logs it and disables printer redirection.
    pub fn create(user: &str, uid: libc::uid_t) -> Result<Self> {
        ensure!(
            command("lpstat", &["-r"])?.status.success(),
            "the CUPS scheduler is not running"
        );
        let devices = command("lpinfo", &["-v"])?;
        ensure!(devices.status.success(), "cannot enumerate CUPS backends");
        let devices = String::from_utf8_lossy(&devices.stdout);
        ensure!(
            backend_recognized(&devices),
            "CUPS does not advertise the URP backend"
        );

        let name = format!("UDS-{uid}");
        let access = format!("allow:{user}");
        let output = command(
            "lpadmin",
            &[
                "-p",
                &name,
                "-E",
                "-v",
                DEVICE_URI,
                "-m",
                "raw",
                "-o",
                "printer-is-shared=false",
                "-o",
                "printer-error-policy=abort-job",
                "-o",
                "job-sheets-default=none",
                "-u",
                &access,
            ],
        )?;
        ensure!(
            output.status.success(),
            "cannot create the CUPS queue: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        if !output.stderr.is_empty() {
            debug!(queue = %name, message = %String::from_utf8_lossy(&output.stderr).trim(), "CUPS queue notice");
        }
        Ok(Self { name })
    }
}

impl Drop for CupsQueue {
    fn drop(&mut self) {
        match command("lpadmin", &["-x", &self.name]) {
            Ok(output) if output.status.success() => {}
            Ok(output) => warn!(
                queue = %self.name,
                error = %String::from_utf8_lossy(&output.stderr).trim(),
                "cannot remove the CUPS queue"
            ),
            Err(error) => warn!(
                queue = %self.name,
                %error,
                "cannot invoke CUPS queue cleanup"
            ),
        }
    }
}

fn command(program: &str, args: &[&str]) -> Result<Output> {
    Command::new("/usr/bin/timeout")
        .arg("10")
        .arg(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot execute {program}"))
}

fn backend_recognized(output: &str) -> bool {
    output.split_whitespace().any(|field| field == DEVICE_URI)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cups_must_advertise_the_urp_backend() {
        assert!(backend_recognized(
            "direct udsrp: \"UDS Remote Protocol PDF\" \"UDS Remote Protocol\"\n"
        ));
        assert!(!backend_recognized("network socket\n"));
    }
}
