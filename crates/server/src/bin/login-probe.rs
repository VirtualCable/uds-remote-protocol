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
//! The probe logs the user in, starts a headless compositor with the given config,
//! writes the Wayland socket name to `--ready-file` and waits until the compositor
//! exits. Stopping the compositor ends the probe and closes the session.

use std::io::{self, BufRead};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use server::wayland::login::{SessionRequest, UserSession};

const WLROOTS_ENV: [(&str, &str); 3] = [
    ("WLR_BACKENDS", "headless"),
    ("WLR_RENDERER", "pixman"),
    ("LIBSEAT_BACKEND", "noop"),
];

struct Args {
    user: String,
    compositor: PathBuf,
    config: PathBuf,
    ready_file: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut user = None;
    let mut compositor = PathBuf::from("/usr/bin/sway");
    let mut config = None;
    let mut ready_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .with_context(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--user" => user = Some(value),
            "--compositor" => compositor = PathBuf::from(value),
            "--config" => config = Some(PathBuf::from(value)),
            "--ready-file" => ready_file = Some(PathBuf::from(value)),
            other => bail!("unknown option {other}"),
        }
    }
    Ok(Args {
        user: user.context("--user is required")?,
        compositor,
        config: config.context("--config is required")?,
        ready_file: ready_file.context("--ready-file is required")?,
    })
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
        .to_str()
        .context("the config path is not valid UTF-8")?;
    let mut session = UserSession::start(&SessionRequest {
        user: &args.user,
        password: &password,
        compositor: &args.compositor,
        compositor_args: &["--config", config],
        compositor_env: &WLROOTS_ENV,
        socket_timeout: Duration::from_secs(30),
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
