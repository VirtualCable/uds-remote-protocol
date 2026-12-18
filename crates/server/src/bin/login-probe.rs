// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Lab probe of the Linux login path; not part of the agent. Run as root, since
//! a logind session needs it. The account password is the second line of stdin:
//! sudo reads the first line for itself, so
//! `printf 'sudo-password\nuser-password\n' | sudo -S login-probe ...` keeps both
//! out of the command line.
//!
//! The probe logs the user in, starts a headless compositor (sway with the given
//! config, or GNOME Shell with `--desktop gnome`), writes the Wayland socket name
//! to `--ready-file` and waits until the compositor exits. Stopping the compositor
//! ends the probe and closes the session.

use std::io::{self, BufRead};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use server::wayland::login::{Desktop, SessionRequest, UserSession, unique_socket_name};

struct Args {
    user: String,
    desktop: Desktop,
    compositor: PathBuf,
    config: Option<PathBuf>,
    ready_file: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut user = None;
    let mut desktop = Desktop::Sway;
    let mut compositor = None;
    let mut config = None;
    let mut ready_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .with_context(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--user" => user = Some(value),
            "--desktop" => desktop = parse_desktop(&value)?,
            "--compositor" => compositor = Some(PathBuf::from(value)),
            "--config" => config = Some(PathBuf::from(value)),
            "--ready-file" => ready_file = Some(PathBuf::from(value)),
            other => bail!("unknown option {other}"),
        }
    }
    if desktop == Desktop::Gnome && config.is_some() {
        bail!("--config configures sway; GNOME Shell takes no config file");
    }
    Ok(Args {
        user: user.context("--user is required")?,
        desktop,
        compositor: compositor.unwrap_or_else(|| PathBuf::from(desktop.default_compositor())),
        config,
        ready_file: ready_file.context("--ready-file is required")?,
    })
}

fn parse_desktop(value: &str) -> Result<Desktop> {
    match value {
        "sway" => Ok(Desktop::Sway),
        "gnome" => Ok(Desktop::Gnome),
        other => bail!("unknown desktop {other}; use sway or gnome"),
    }
}

fn read_password() -> Result<String> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("cannot read the password from stdin")?;
    let password = line.trim_end_matches(['\r', '\n']).to_owned();
    if password.is_empty() {
        bail!("no password on stdin");
    }
    Ok(password)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = server::wayland::login::serve_pam_session(&args) {
        return code;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("login-probe: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args = parse_args()?;
    let password = read_password()?;
    let config = args
        .config
        .as_deref()
        .map(|path| path.to_str().context("the config path is not valid UTF-8"))
        .transpose()?;
    let socket = args.desktop.socket_prefix().map(unique_socket_name);
    let compositor_args = args.desktop.compositor_args(config, socket.as_deref());
    let mut session = UserSession::start(&SessionRequest {
        user: &args.user,
        password: &password,
        compositor: &args.compositor,
        compositor_args: &compositor_args,
        desktop: args.desktop,
        compositor_env: args.desktop.compositor_env(),
        socket_timeout: Duration::from_secs(30),
        session_bus: args.desktop.needs_session_bus(),
        socket_name: socket.as_deref(),
    })?;
    drop(password);
    let socket_name = session
        .socket()
        .file_name()
        .and_then(|name| name.to_str())
        .context("the compositor socket has no UTF-8 name")?
        .to_owned();
    std::fs::write(&args.ready_file, &socket_name)
        .with_context(|| format!("cannot write {}", args.ready_file.display()))?;
    eprintln!("login-probe: {} logged in, socket {socket_name}", args.user);
    let status = session.wait().context("cannot wait for the compositor")?;
    eprintln!("login-probe: compositor exited ({status})");
    Ok(())
}
