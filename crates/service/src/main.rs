// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! UDS Remote Protocol orchestrator service (session 0).
//!
//! Owns everything that must live outside the user session (see
//! doc/plan/servicio-y-sesion.md): session-agent spawning, the named-mutex
//! session watchdog and the named pipes towards the credential provider and
//! the agent.
//!
//! M0 scope: SCM integration, self-install (`--install` / `--uninstall`),
//! file logging, start/stop. Later milestones add the orchestration itself.
//!
//! Linux builds run the lab runner (`linux_runner`) instead.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(unix)]
    {
        let args: Vec<String> = std::env::args().collect();
        if let Some(code) = server::wayland::login::serve_pam_session(&args) {
            return code;
        }
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("udsrp-service: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn run() -> anyhow::Result<()> {
    service::run()
}

#[cfg(unix)]
fn run() -> anyhow::Result<()> {
    service::linux_runner::run()
}

#[cfg(not(any(windows, unix)))]
fn run() -> anyhow::Result<()> {
    anyhow::bail!("udsrp-service is not supported on this platform")
}
