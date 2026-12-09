// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Linux runner (lab prototype): the Linux counterpart of the Windows service.
//!
//! Per connection: ML-KEM handshake with the ticket validated against the
//! broker, PAM login as the account of the grant, a headless wlroots
//! compositor started as that account, `SessionReady`, and the connected
//! socket handed to a `server` process running as the same account. The
//! server reads its config from stdin and finds the socket on fd 3.
//! Connections are served one at a time, in the order they are accepted.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::unix::io::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use protocol::service_ipc::{AgentConfig, HandoffInfo, encode_agent_config};
use server::wayland::login::{Desktop, SessionRequest, UserSession, unique_socket_name};
use tracing::{info, warn};
use transport::{EncryptedStream, TcpTransport, TransportError};

use crate::broker::{ConnectionProvider, PqProvider, SessionGrant, SessionStats};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Descriptor the session agent reads its connected socket from.
const SOCKET_FD: libc::c_int = 3;

/// Settings shared by every connection.
struct Runner {
    provider: PqProvider,
    bind: SocketAddr,
    spool_quota_mb: u32,
    clipboard_max_kb: u32,
    input_events_per_sec: u32,
    desktop: Desktop,
    compositor: PathBuf,
    compositor_config: Option<PathBuf>,
    server: PathBuf,
}

/// Account the session runs as, taken from its compositor's runtime directory.
struct Account {
    user: String,
    runtime_dir: PathBuf,
    display: OsString,
    uid: u32,
    gid: u32,
    /// Private session bus of the desktop, when it has one.
    bus_address: Option<String>,
}

struct Options {
    desktop: Desktop,
    compositor: Option<PathBuf>,
    compositor_config: Option<PathBuf>,
    server: PathBuf,
}

/// Loads the config, then serves connections until the process is stopped.
pub fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    let runner = Arc::new(load_runner(parse_args()?)?);
    accept_loop(runner)
}

fn parse_args() -> Result<Options> {
    let mut options = Options {
        desktop: Desktop::Sway,
        compositor: None,
        compositor_config: None,
        server: std::env::current_exe()
            .context("locating the runner binary")?
            .with_file_name("server"),
    };
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .with_context(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--desktop" => options.desktop = parse_desktop(&value)?,
            "--compositor" => options.compositor = Some(PathBuf::from(value)),
            "--compositor-config" => options.compositor_config = Some(PathBuf::from(value)),
            "--server" => options.server = PathBuf::from(value),
            other => bail!(
                "unknown argument {other}; usage: udsrp-service [--desktop sway|gnome] [--compositor PATH] [--compositor-config PATH] [--server PATH]"
            ),
        }
    }
    if options.desktop == Desktop::Gnome && options.compositor_config.is_some() {
        bail!("--compositor-config configures sway; GNOME Shell takes no config file");
    }
    Ok(options)
}

fn parse_desktop(value: &str) -> Result<Desktop> {
    match value {
        "sway" => Ok(Desktop::Sway),
        "gnome" => Ok(Desktop::Gnome),
        other => bail!("unknown desktop {other}; use sway or gnome"),
    }
}

fn load_runner(options: Options) -> Result<Runner> {
    let path = server_config::find_config_file().context(
        "no uds-rp-server.toml in the working directory, next to the binary or in /etc/uds-rp",
    )?;
    let config =
        server_config::load(&path).with_context(|| format!("loading {}", path.display()))?;
    if config.connection_method != server_config::ConnectionMethod::Pq {
        bail!(
            "the linux runner needs connection_method = \"pq\" in {}",
            path.display()
        );
    }
    let broker = config
        .broker
        .context("connection_method = \"pq\" needs a [broker] section")?;
    let provider = PqProvider::new(&broker.url, broker.verify_ssl)?;
    info!(config = %path.display(), url = %broker.url, mode = provider.mode(), "linux runner configured");
    let desktop = options.desktop;
    Ok(Runner {
        provider,
        bind: config.bind,
        spool_quota_mb: config.limits.spool_quota_mb,
        clipboard_max_kb: config.limits.clipboard_max_kb,
        input_events_per_sec: config.limits.input_events_per_sec,
        desktop,
        compositor: options
            .compositor
            .unwrap_or_else(|| PathBuf::from(desktop.default_compositor())),
        compositor_config: options.compositor_config,
        server: options.server,
    })
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("creating the runtime")
}

fn accept_loop(runner: Arc<Runner>) -> Result<()> {
    let runtime = runtime()?;
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind(runner.bind))
        .with_context(|| format!("binding {}", runner.bind))?;
    info!(bind = %runner.bind, "linux runner listening");
    loop {
        let (socket, peer) = runtime
            .block_on(listener.accept())
            .context("accepting a connection")?;
        info!(%peer, "connection accepted");
        let socket = socket.into_std().context("detaching the accepted socket")?;
        // Served on this thread: pam_loginuid writes /proc/self/loginuid, and
        // that write fails from a worker thread.
        if let Err(err) = serve_connection(socket, peer, Arc::clone(&runner)) {
            warn!(%peer, error = %format!("{err:#}"), "connection ended without a session");
        }
    }
}

fn serve_connection(
    socket: std::net::TcpStream,
    peer: SocketAddr,
    runner: Arc<Runner>,
) -> Result<()> {
    let runtime = runtime()?;
    let (mut stream, grant) = runtime.block_on(async {
        let socket =
            tokio::net::TcpStream::from_std(socket).context("adopting the client socket")?;
        handshake(socket, peer, &runner).await
    })?;
    info!(%peer, has_credentials = grant.credentials.is_some(), "ticket validated by the broker");
    let started = Instant::now();

    let key = grant.key;
    let wallpaper_off = grant.wallpaper_off;
    let channels = grant.channels;
    let display_policy = grant.display.as_ref();
    let video = grant.video.as_ref();
    let credentials = grant
        .credentials
        .as_ref()
        .context("the ticket carries no logon credentials")?;

    runtime.block_on(
        stream.send(
            protocol::channel::CONTROL,
            &protocol::ControlMessage::SessionProgress {
                stage: protocol::SESSION_STAGE_AUTOLOGON,
            }
            .encode()?,
        ),
    )?;
    let mut session = login(&runner, &credentials.user, &credentials.password)?;
    let bus_address = session.bus_address().map(str::to_owned);
    let socket_path = session.socket().to_path_buf();
    let runtime_dir = socket_path
        .parent()
        .context("the compositor socket has no directory")?
        .to_path_buf();
    let display = socket_path
        .file_name()
        .context("the compositor socket has no name")?
        .to_os_string();
    let (uid, gid) = session.ids();
    let account = Account {
        user: credentials.user.clone(),
        runtime_dir,
        display,
        uid,
        gid,
        bus_address,
    };
    info!(%peer, user = %account.user, "headless session ready");

    runtime.block_on(stream.send(
        protocol::channel::CONTROL,
        &protocol::ControlMessage::SessionReady.encode()?,
    ))?;

    let (tcp, hello, seqs, session_salt) = stream.into_handoff();
    let socket = tcp
        .into_stream()
        .into_std()
        .context("tokio -> std socket")?;

    let preset = video
        .as_ref()
        .and_then(|video| video.preset.clone())
        .unwrap_or_else(|| "ladder".to_string());
    let ladder = video
        .as_ref()
        .and_then(|video| video.ladder.clone())
        .unwrap_or_default();
    let fps_adapt = video
        .as_ref()
        .and_then(|video| video.adaptive_fps.clone())
        .unwrap_or_default();
    let fixed_resolution = display_policy
        .as_ref()
        .filter(|display| display.fixed)
        .map_or((0, 0), |display| (display.width, display.height));
    let agent = AgentConfig {
        key,
        ticket: hello.ticket,
        bind: runner.bind.to_string(),
        output_name: String::new(),
        preset,
        ladder,
        fps_adapt,
        stats_csv: String::new(),
        cam_sink: String::new(),
        mic_sink: String::new(),
        quality: String::new(),
        encoder: String::new(),
        secure_event: String::new(),
        fixed_resolution,
        allow_lock: channels.lock,
        wallpaper_off,
        spool_quota_mb: runner.spool_quota_mb,
        clipboard_max_kb: runner.clipboard_max_kb,
        input_events_per_sec: runner.input_events_per_sec,
        channels: channels.to_mask(),
        handoff: Some(HandoffInfo {
            send_seq: seqs.send,
            recv_seq: seqs.recv,
            session_salt,
            hello: hello.encode().to_vec(),
            socket_info: SOCKET_FD.to_le_bytes().to_vec(),
        }),
    };

    let mut child = spawn_agent(&runner, &account, &agent, socket.as_raw_fd())?;
    drop(socket);
    let status = wait_for_agent(&mut child, || session.compositor_exited())
        .context("waiting for the session agent")?;
    info!(%peer, user = %account.user, ?status, "session ended");
    let stats = SessionStats {
        elapsed: started.elapsed(),
        bytes_sent: 0,
        bytes_received: 0,
    };
    runtime.block_on(runner.provider.stop(&grant, &stats));
    drop(session);
    Ok(())
}

async fn handshake(
    socket: tokio::net::TcpStream,
    peer: SocketAddr,
    runner: &Arc<Runner>,
) -> Result<(EncryptedStream<TcpTransport>, SessionGrant)> {
    let peer_ip = peer.ip().to_string();
    let grant_slot: Arc<Mutex<Option<SessionGrant>>> = Arc::new(Mutex::new(None));
    let grants = Arc::clone(&grant_slot);
    let validator = Arc::clone(runner);
    let handshake = EncryptedStream::server_handshake_with(
        TcpTransport::new(socket),
        None,
        move |ticket| async move {
            let grant = validator
                .provider
                .start(&ticket, &peer_ip)
                .await
                .map_err(|err| TransportError::UnexpectedMessage(format!("broker: {err:#}")))?;
            let key = grant.key;
            *grants.lock().expect("grant slot poisoned") = Some(grant);
            Ok(key)
        },
    );
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .context("handshake timed out")?
        .context("handshake failed")?;
    let grant = grant_slot
        .lock()
        .expect("grant slot poisoned")
        .take()
        .context("handshake finished without a session grant")?;
    Ok((stream, grant))
}

fn login(runner: &Runner, user: &str, password: &str) -> Result<UserSession> {
    let config = runner
        .compositor_config
        .as_ref()
        .map(|path| path.display().to_string());
    let socket = runner.desktop.socket_prefix().map(unique_socket_name);
    let compositor_args = runner
        .desktop
        .compositor_args(config.as_deref(), socket.as_deref());
    UserSession::start(&SessionRequest {
        user,
        password,
        compositor: &runner.compositor,
        compositor_args: &compositor_args,
        compositor_env: runner.desktop.compositor_env(),
        socket_timeout: LOGIN_TIMEOUT,
        session_bus: runner.desktop.needs_session_bus(),
        socket_name: socket.as_deref(),
    })
    .with_context(|| format!("starting the session of {user}"))
}

fn spawn_agent(
    runner: &Runner,
    account: &Account,
    agent: &AgentConfig,
    socket_fd: libc::c_int,
) -> Result<Child> {
    let mut command = Command::new(&runner.server);
    command
        .args([
            "--agent-config-stdin",
            "--source",
            runner.desktop.agent_source(),
        ])
        .env_clear()
        .env("XDG_RUNTIME_DIR", &account.runtime_dir)
        .env("WAYLAND_DISPLAY", &account.display)
        .env("HOME", &account.runtime_dir)
        .env("USER", &account.user)
        .env("LOGNAME", &account.user)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("RUST_LOG", "info")
        .current_dir(&account.runtime_dir)
        .stdin(Stdio::piped());
    if let Some(address) = &account.bus_address {
        command.env("DBUS_SESSION_BUS_ADDRESS", address);
    }
    let (uid, gid) = (account.uid, account.gid);
    // SAFETY: the closure runs in the forked child before exec and only makes
    // async-signal-safe system calls.
    unsafe {
        command.pre_exec(move || enter_session(socket_fd, uid, gid));
    }
    let mut child = command.spawn().context("starting the session agent")?;
    let mut stdin = child
        .stdin
        .take()
        .context("the session agent stdin is not piped")?;
    stdin
        .write_all(&encode_agent_config(agent))
        .context("sending the agent config")?;
    Ok(child)
}

const AGENT_POLL: Duration = Duration::from_millis(200);
const AGENT_STOP_GRACE: Duration = Duration::from_secs(5);

/// The agent streams the session's desktop, so it is stopped as soon as that desktop ends
/// (the user logs out, the compositor exits). Otherwise the launcher stays connected to a
/// session with no desktop.
fn wait_for_agent(
    child: &mut Child,
    mut desktop_ended: impl FnMut() -> io::Result<bool>,
) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if desktop_ended()? {
            info!("the desktop ended; stopping the session agent");
            stop_agent(child)?;
            return child.wait();
        }
        std::thread::sleep(AGENT_POLL);
    }
}

fn stop_agent(child: &mut Child) -> io::Result<()> {
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: the child is not reaped yet, so `pid` still names it.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let deadline = Instant::now() + AGENT_STOP_GRACE;
    while Instant::now() < deadline {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        std::thread::sleep(AGENT_POLL);
    }
    child.kill()
}

#[cfg(test)]
mod agent_tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    #[test]
    fn an_agent_that_exits_on_its_own_is_not_stopped() {
        let mut agent = Command::new("true").spawn().expect("spawn true");
        let status = wait_for_agent(&mut agent, || Ok(false)).expect("agent status");
        assert!(status.success());
    }

    #[test]
    fn the_agent_is_stopped_once_the_desktop_ends() {
        let mut agent = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let mut checks = 0;
        let status = wait_for_agent(&mut agent, || {
            checks += 1;
            Ok(checks > 2)
        })
        .expect("agent status");
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }
}

/// Runs in the forked child: puts the connected socket on fd 3, then drops
/// root's supplementary groups and switches to the session account. The
/// switch needs root, so it comes last.
fn enter_session(fd: libc::c_int, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    // SAFETY: only async-signal-safe calls on this process's own descriptors and
    // credentials, in an order where every step but the last still needs root.
    unsafe {
        let placed = if fd == SOCKET_FD {
            libc::fcntl(fd, libc::F_SETFD, 0)
        } else {
            libc::dup2(fd, SOCKET_FD)
        };
        if placed == -1
            || libc::setgroups(0, std::ptr::null()) == -1
            || libc::setgid(gid) == -1
            || libc::setuid(uid) == -1
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
