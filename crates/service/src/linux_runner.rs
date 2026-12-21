// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
// Authors: Andres Schumann, aschumann at virtualcable dot es
// Authors: Janier Rodríguez, jrodriguez at virtualcable dot es

//! Linux runner (lab prototype): the Linux counterpart of the Windows service.
//!
//! Per connection: ML-KEM handshake with the ticket validated against the
//! broker, PAM login as the account of the grant, a headless wlroots
//! compositor started as that account, `SessionReady`, and the connected
//! socket handed to a `server` process running as the same account. The
//! server reads its config from stdin and finds the socket on fd 3.
//! Connections are served one at a time, in the order they are accepted.

use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::unix::io::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use protocol::service_ipc::{AgentConfig, HandoffInfo, encode_agent_config};
use server::wayland::keymap;
use server::wayland::login::{
    DBUS_SHADOW_DIR, Desktop, GNOME_SESSIONS_DIR, SESSION_MARKER, SessionRequest, UserSession,
    end_orphaned_sessions, free_x11_display, gnome_session_name, run_as_user, spawn_as_user,
    unique_socket_name,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use transport::{EncryptedStream, TcpTransport, TransportError};

use crate::broker::{
    ChannelPolicy, ConnectionProvider, PqProvider, SessionCredentials, SessionGrant, SessionStats,
    StandaloneProvider, pq_endpoint,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
const PLASMA_CONFIG_DEADLINE_SECS: &str = "5";
/// Descriptor the session agent reads its connected socket from.
const SOCKET_FD: libc::c_int = 3;
/// Storage spool of a session, under the runtime directory of its account and
/// named after its compositor socket: sessions of one account share the
/// runtime directory, so a shared name would let one session's end wipe the
/// spool of another.
const SPOOL_PREFIX: &str = "udsrp-spool-";

/// Shell extension that hides and neutralizes the panel's screen-sharing
/// indicator: GNOME shows it for every shared session and its button kills
/// the sharing — the remote desktop included. Deployed system-wide by the
/// runner and enabled per session. `shell-version` names the GNOME releases
/// the extension is declared for; newer shells need it extended.
const SHELL_EXTENSION_UUID: &str = "urp-disable-screensharing@virtualcable.net";
const SHELL_EXTENSION_METADATA: &str = r#"{
  "uuid": "urp-disable-screensharing@virtualcable.net",
  "name": "UDS-RP: disable screen-sharing indicator",
  "description": "Hides and neutralizes GNOME Shell's screen-sharing stop indicator so the local user cannot kill the remote session.",
  "shell-version": ["47", "48", "49", "50"],
  "version": 1
}
"#;
const SHELL_EXTENSION_JS: &str = "import GLib from 'gi://GLib';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {ScreenSharingIndicator} from 'resource:///org/gnome/shell/ui/status/remoteAccess.js';

export default class UrpDisableScreenSharing {
    enable() {
        // Only the sessions the runner starts are neutralized: a local session of the same account keeps its own controls.
        const session = GLib.getenv('UDSRP_SESSION');
        if (!session)
            return;
        this._origSync = ScreenSharingIndicator.prototype._sync;
        this._origStop = ScreenSharingIndicator.prototype._stopSharing;
        ScreenSharingIndicator.prototype._sync = function () { this.hide(); };
        ScreenSharingIndicator.prototype._stopSharing = function () {};
        Main.panel.statusArea['screenSharing']?.hide();
        this._neutralized = true;
    }

    disable() {
        if (!this._neutralized)
            return;
        ScreenSharingIndicator.prototype._sync = this._origSync;
        ScreenSharingIndicator.prototype._stopSharing = this._origStop;
        this._neutralized = false;
    }
}
";
/// D-Bus service file deployed under [`DBUS_SHADOW_DIR`]: on the session's
/// private bus, `org.freedesktop.secrets` resolves to /bin/false. A headless
/// session has no keyring to unlock, and gnome-terminal waited ~25 s on the
/// activation before starting.
const SECRETS_SHADOW_SERVICE: &str =
    "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/bin/false\n";

/// Settings shared by every connection.
struct Runner {
    provider: Arc<dyn ConnectionProvider>,
    brokered: bool,
    bind: SocketAddr,
    spool_quota_mb: u32,
    clipboard_max_kb: u32,
    input_events_per_sec: u32,
    desktop: Desktop,
    compositor: PathBuf,
    compositor_config: Option<PathBuf>,
    server: PathBuf,
    /// `[quality]` section in compact wire form for the session agent
    /// (empty string was a bug: the section never left the runner).
    quality: String,
    /// XKB names resolved once from `[xkb]`, the environment and the system
    /// keyboard file; seeded into every session the runner starts.
    xkb: keymap::XkbNames,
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

impl Account {
    fn spool_dir(&self) -> PathBuf {
        let mut name = OsString::from(SPOOL_PREFIX);
        name.push(&self.display);
        self.runtime_dir.join(name)
    }
}

/// Removes the storage spool when the session ends, on every path out of it.
struct SessionSpool(PathBuf);

impl Drop for SessionSpool {
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.0) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                warn!(spool = %self.0.display(), "could not remove the session spool: {err}");
            }
            _ => {}
        }
    }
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
    // A previous runner may have exited without ending its sessions (service
    // restart, crash): their compositors and session processes survive,
    // adopted by init. Reap them before accepting connections.
    let orphans = end_orphaned_sessions();
    if !orphans.is_empty() {
        info!(
            sessions = orphans.len(),
            "reaped sessions of a previous runner"
        );
    }
    // Sessions may land on any installed desktop (the ticket can ask for
    // one), so every servable desktop gets its integration, not only the
    // configured one.
    if Path::new(Desktop::Gnome.default_compositor()).exists() {
        ensure_gnome_integration();
    }
    if Path::new(Desktop::Kde.default_compositor()).exists() {
        ensure_kde_integration(&runner);
    }
    accept_loop(&runner)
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
                "unknown argument {other}; usage: udsrp-service [--desktop sway|gnome|kde] [--compositor PATH] [--compositor-config PATH] [--server PATH]"
            ),
        }
    }
    if options.desktop != Desktop::Sway && options.compositor_config.is_some() {
        bail!("--compositor-config configures sway; the other desktops take no config file");
    }
    Ok(options)
}

fn parse_desktop(value: &str) -> Result<Desktop> {
    match value {
        "sway" => Ok(Desktop::Sway),
        "gnome" => Ok(Desktop::Gnome),
        "kde" => Ok(Desktop::Kde),
        "x11" => Ok(Desktop::X11),
        other => bail!("unknown desktop {other}; use sway, gnome, kde or x11"),
    }
}

/// Desktop a ticket asks for (the payload's `desktop` field): the
/// technology and, for the X family, the exact session to prefer.
#[derive(Debug, Clone, Copy)]
enum DesktopRequest {
    Gnome,
    Kde,
    /// X11, preferring this X session program (`None` = any installed one).
    X11(Option<&'static str>),
    /// First servable of KDE, GNOME, X11, in that order.
    Auto,
}

/// Maps a ticket desktop name to its request. Unknown names are not an
/// error here: the resolver falls back to the configured default.
///
/// KDE note (lab-measured, 2026-12): `kde` (Plasma Wayland) is only servable
/// with a real or virtualized GPU. KWin delivers screencast frames through a
/// GL readback (`glGetnTexImage`) of the full output per frame; under a
/// software renderer (llvmpipe) that alone pins kwin_wayland above one core
/// and the session degrades to ~3 fps. There is no userspace workaround —
/// SHM buffers move the same readback, not remove it. For software-rendered
/// guests (typical VDI without vGPU) the KDE path is `kde-x11`: the Xvfb +
/// DAMAGE capture costs nothing measurable and the session is fully usable.
fn parse_desktop_request(value: &str) -> Option<DesktopRequest> {
    Some(match value {
        "gnome" => DesktopRequest::Gnome,
        "kde" => DesktopRequest::Kde,
        "xfce" => DesktopRequest::X11(Some("startxfce4")),
        "kde-x11" => DesktopRequest::X11(Some("startplasma-x11")),
        "mate" => DesktopRequest::X11(Some("mate-session")),
        "lxde" => DesktopRequest::X11(Some("startlxde")),
        "x11" => DesktopRequest::X11(None),
        "auto" => DesktopRequest::Auto,
        _ => return None,
    })
}

/// The desktop one connection gets.
struct SessionDesktop {
    desktop: Desktop,
    /// Compositor binary for `desktop`: the configured one when the
    /// resolution lands on the configured desktop (the lab's `--compositor`
    /// override keeps working), the desktop's default otherwise.
    compositor: PathBuf,
    /// X session the ticket pinned, when it asked for one.
    preferred_x11: Option<&'static str>,
}

/// The X session to start: the pinned one when installed, the first
/// installed of the preference list otherwise.
fn x11_session(preferred: Option<&str>) -> Option<&'static (&'static str, &'static str)> {
    fn installed(entry: &(&'static str, &'static str)) -> bool {
        Path::new("/usr/bin").join(entry.0).exists()
    }
    preferred
        .and_then(|name| X11_SESSIONS.iter().find(|(program, _)| *program == name))
        .filter(|entry| installed(entry))
        .or_else(|| X11_SESSIONS.iter().find(|entry| installed(entry)))
}

/// Whether this host can serve `desktop`: its compositor binary exists and the
/// session it needs is installed. The X family needs an X session; GNOME needs the
/// session file gnome-session starts, which `sessions_dir` holds.
fn desktop_servable(
    desktop: Desktop,
    compositor: &Path,
    preferred_x11: Option<&str>,
    sessions_dir: &Path,
) -> bool {
    let session_installed = match desktop {
        Desktop::X11 => x11_session(preferred_x11).is_some(),
        Desktop::Gnome => sessions_dir
            .join(format!("{}.session", gnome_session_name(sessions_dir)))
            .exists(),
        _ => true,
    };
    compositor.exists() && session_installed
}

/// Resolves the desktop of one connection: the ticket's choice when this
/// host can serve it, the configured default otherwise. Only when neither
/// is servable is the session refused (`SESSION_END_INVALID_DESKTOP`).
fn resolve_session_desktop(runner: &Runner, ticket: Option<&str>) -> Result<SessionDesktop> {
    let request = ticket.and_then(|name| {
        parse_desktop_request(name).or_else(|| {
            warn!(
                desktop = name,
                "ticket asks for an unknown desktop; the configured default applies"
            );
            None
        })
    });
    let mut candidates: Vec<(Desktop, Option<&'static str>)> = match request {
        Some(DesktopRequest::Gnome) => vec![(Desktop::Gnome, None)],
        Some(DesktopRequest::Kde) => vec![(Desktop::Kde, None)],
        Some(DesktopRequest::X11(program)) => vec![(Desktop::X11, program)],
        Some(DesktopRequest::Auto) => vec![
            (Desktop::Kde, None),
            (Desktop::Gnome, None),
            (Desktop::X11, None),
        ],
        None => Vec::new(),
    };
    if !candidates
        .iter()
        .any(|(desktop, _)| *desktop == runner.desktop)
    {
        candidates.push((runner.desktop, None));
    }
    for (desktop, preferred_x11) in candidates {
        let compositor = if desktop == runner.desktop {
            runner.compositor.clone()
        } else {
            PathBuf::from(desktop.default_compositor())
        };
        if desktop_servable(
            desktop,
            &compositor,
            preferred_x11,
            Path::new(GNOME_SESSIONS_DIR),
        ) {
            info!(
                ?desktop,
                ticket = ticket.unwrap_or("-"),
                "session desktop resolved"
            );
            return Ok(SessionDesktop {
                desktop,
                compositor,
                preferred_x11,
            });
        }
        info!(
            ?desktop,
            "desktop is not servable on this host; trying the next candidate"
        );
    }
    bail!(
        "invalid desktop: {} (and the configured default {:?} is unavailable too)",
        ticket.unwrap_or("auto"),
        runner.desktop
    )
}

/// Desktop file naming the session agent, installed system-wide. KWin keeps
/// its screencast and fake-input interfaces private unless the connecting
/// binary (found through /proc/<pid>/exe) is the `Exec` of a desktop file
/// listing them in `X-KDE-Wayland-Interfaces`. OS packages ship this file;
/// the runner deploys it as well so a bare build works, with `Exec` pointing
/// at the agent binary it will actually spawn.
const AGENT_DESKTOP_FILE: &str = "/usr/share/applications/uds-rp-agent.desktop";
const AGENT_DESKTOP_INTERFACES: &str = "org_kde_kwin_fake_input,zkde_screencast_unstable_v1";

/// Deploys the system-wide KDE integration file: the desktop entry that
/// authorizes the session agent for KWin's private interfaces. Best-effort:
/// the runner must not fail over it, a session without it only gets no
/// screen and no input.
fn ensure_kde_integration(runner: &Runner) {
    let exec = runner
        .server
        .canonicalize()
        .unwrap_or_else(|_| runner.server.clone());
    let content = format!(
        "[Desktop Entry]\nType=Application\nName=UDS Remote Protocol session agent\nNoDisplay=true\nExec={}\nX-KDE-Wayland-Interfaces={}\n",
        exec.display(),
        AGENT_DESKTOP_INTERFACES,
    );
    write_if_stale(Path::new(AGENT_DESKTOP_FILE), &content);
}

/// Deploys the system-wide GNOME integration files: the shell extension that
/// neutralizes the screen-sharing indicator, and the D-Bus service shadow
/// that keeps `org.freedesktop.secrets` unactivatable on the sessions'
/// private bus. Best-effort: the runner must not fail over them, a session
/// without them only shows the indicator again or starts terminals slowly.
fn ensure_gnome_integration() {
    let extension_dir = Path::new("/usr/share/gnome-shell/extensions").join(SHELL_EXTENSION_UUID);
    write_if_stale(
        &extension_dir.join("metadata.json"),
        SHELL_EXTENSION_METADATA,
    );
    write_if_stale(&extension_dir.join("extension.js"), SHELL_EXTENSION_JS);
    write_if_stale(
        &Path::new(DBUS_SHADOW_DIR).join("dbus-1/services/org.freedesktop.secrets.service"),
        SECRETS_SHADOW_SERVICE,
    );
}

/// Writes `content` to `path` unless the file already holds exactly that.
fn write_if_stale(path: &Path, content: &str) {
    if fs::read_to_string(path).is_ok_and(|current| current == content) {
        return;
    }
    let Some(parent) = path.parent() else {
        warn!(path = %path.display(), "integration file has no parent directory");
        return;
    };
    let written = fs::create_dir_all(parent).and_then(|()| fs::write(path, content));
    match written {
        Ok(()) => info!(path = %path.display(), "deployed GNOME integration file"),
        Err(err) => warn!(path = %path.display(), "cannot deploy GNOME integration file: {err}"),
    }
}

/// Enables the screen-sharing-neutralizing extension in one session: the
/// user's enabled list is read, ours is appended when missing, and written
/// back through gsettings as the session user on the session's private bus —
/// the same path a desktop would use, so dconf persists it. GNOME Shell
/// watches the key and loads the extension live, even mid-startup.
fn enable_shell_extension(user: &str, bus_address: &str) {
    let env = [("DBUS_SESSION_BUS_ADDRESS", bus_address)];
    let current = run_as_user(
        user,
        &env,
        "gsettings",
        &["get", "org.gnome.shell", "enabled-extensions"],
    );
    let current = match current {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot read the enabled shell extensions");
            return;
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot read the enabled shell extensions");
            return;
        }
    };
    let mut extensions = parse_enabled_extensions(&current);
    if extensions.iter().any(|uuid| uuid == SHELL_EXTENSION_UUID) {
        return;
    }
    extensions.push(SHELL_EXTENSION_UUID.to_string());
    let value = format!(
        "[{}]",
        extensions
            .iter()
            .map(|uuid| format!("'{uuid}'"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    match run_as_user(
        user,
        &env,
        "gsettings",
        &["set", "org.gnome.shell", "enabled-extensions", &value],
    ) {
        Ok(out) if out.status.success() => {
            info!(user, "screen-sharing indicator neutralized for the session");
        }
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot enable the shell extension");
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot enable the shell extension");
        }
    }
}

/// Gives a GNOME session the configured keyboard layout when its user has no
/// input sources of their own. Headless GNOME starts on "us" regardless of
/// the system configuration, and the scancodes the client sends are
/// interpreted with the session layout — which belongs to the golden image
/// (the installer records it in the `[xkb]` section). Sources the user chose
/// always win.
fn apply_system_keyboard_layout(user: &str, bus_address: &str, names: &keymap::XkbNames) {
    let layout = if names.variant.is_empty() {
        names.layout.clone()
    } else {
        format!("{}+{}", names.layout, names.variant)
    };
    let env = [("DBUS_SESSION_BUS_ADDRESS", bus_address)];
    let current = run_as_user(
        user,
        &env,
        "gsettings",
        &["get", "org.gnome.desktop.input-sources", "sources"],
    );
    let current = match current {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot read the session input sources");
            return;
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot read the session input sources");
            return;
        }
    };
    if current.contains("('") {
        return;
    }
    let value = format!("[('xkb', '{layout}')]");
    match run_as_user(
        user,
        &env,
        "gsettings",
        &["set", "org.gnome.desktop.input-sources", "sources", &value],
    ) {
        Ok(out) if out.status.success() => {
            info!(
                user,
                layout, "session keyboard layout set from the system configuration"
            );
        }
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot set the session keyboard layout");
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot set the session keyboard layout");
        }
    }
}

/// Plasma applies its own keyboard configuration (kxkbrc) on startup, over
/// any setxkbmap, and without one it falls back to "us". The configured
/// layout is written there before the session starts unless the user chose a
/// layout. Plasma 6 only: without kreadconfig6 the read fails, a warning is
/// logged and the session stays on "us".
fn apply_system_keyboard_layout_to_plasma(user: &str, names: &keymap::XkbNames) {
    configure_plasma_layout(user, names, |tool, args| {
        run_as_user(user, &[], "timeout", &deadline_args(tool, args))
    });
}

/// The runner accepts one connection at a time: a kconfig tool that hangs
/// would hold every later session, so each call runs under coreutils
/// `timeout`, killed if it ignores the TERM.
fn deadline_args<'a>(tool: &'a str, args: &[&'a str]) -> Vec<&'a str> {
    [&["-k", "1", PLASMA_CONFIG_DEADLINE_SECS, tool][..], args].concat()
}

fn configure_plasma_layout(
    user: &str,
    names: &keymap::XkbNames,
    mut run: impl FnMut(&str, &[&str]) -> Result<Output>,
) {
    let kxkbrc = ["--file", "kxkbrc", "--group", "Layout", "--key"];
    match run("kreadconfig6", &[&kxkbrc[..], &["LayoutList"]].concat()) {
        Ok(out) if out.status.success() && out.stdout.trim_ascii().is_empty() => {}
        Ok(out) if out.status.success() => return,
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot read the Plasma keyboard layout");
            return;
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot read the Plasma keyboard layout");
            return;
        }
    }
    for (key, value) in plasma_layout_entries(names) {
        let args = [&kxkbrc[..], &[key, value.as_str()]].concat();
        match run("kwriteconfig6", &args) {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot set the Plasma keyboard layout");
                return;
            }
            Err(err) => {
                warn!(user, error = %format!("{err:#}"), "cannot set the Plasma keyboard layout");
                return;
            }
        }
    }
    info!(
        user,
        "Plasma keyboard layout set from the system configuration"
    );
}

/// kxkbrc `[Layout]` entries that select the system's XKB names.
/// `LayoutList` goes last: it is what the guard reads, so a write that stops
/// halfway leaves it empty and the next session repairs the file.
fn plasma_layout_entries(names: &keymap::XkbNames) -> Vec<(&'static str, String)> {
    let mut entries = vec![("Use", "true".to_string()), ("Model", names.model.clone())];
    if !names.variant.is_empty() {
        entries.push(("VariantList", names.variant.clone()));
    }
    if !names.options.is_empty() {
        entries.push(("ResetOldOptions", "true".to_string()));
        entries.push(("Options", names.options.clone()));
    }
    entries.push(("LayoutList", names.layout.clone()));
    entries
}

/// Desktop environment of a KWin session: KWin is only the compositor, so the
/// shell (plasmashell) and the session services (kded6) are spawned here,
/// inside the session — its Wayland socket, its private bus and the session
/// tag, so the session reaper takes them down with the compositor. The sycoca
/// refresh comes first: KWin authorizes the agent through the desktop file
/// the runner deploys, and a stale sycoca would hide it.
fn start_kde_desktop(account: &Account, marker: &str) {
    let user = account.user.as_str();
    let runtime_dir = account.runtime_dir.to_string_lossy().into_owned();
    let display = account.display.to_string_lossy().into_owned();
    let sycoca_env = [
        ("XDG_RUNTIME_DIR", runtime_dir.as_str()),
        ("XDG_MENU_PREFIX", "plasma-"),
    ];
    match run_as_user(user, &sycoca_env, "kbuildsycoca6", &["--noincremental"]) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot refresh the session sycoca");
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot refresh the session sycoca");
        }
    }
    let Some(bus) = account.bus_address.as_deref() else {
        warn!(
            user,
            "KDE session has no private bus; the shell is not started"
        );
        return;
    };
    let env = [
        ("XDG_RUNTIME_DIR", runtime_dir.as_str()),
        ("WAYLAND_DISPLAY", display.as_str()),
        ("DBUS_SESSION_BUS_ADDRESS", bus),
        ("XDG_CURRENT_DESKTOP", "KDE"),
        ("XDG_SESSION_DESKTOP", "KDE"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_MENU_PREFIX", "plasma-"),
        ("QT_QPA_PLATFORM", "wayland"),
        ("KDE_SESSION_VERSION", "6"),
        ("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
        ("LANG", "C.UTF-8"),
        (SESSION_MARKER, marker),
    ];
    for program in ["plasmashell", "kded6"] {
        match spawn_as_user(user, &env, program, &[]) {
            Ok(child) => {
                reap_when_done(child);
                info!(user, program, "KDE session component started");
            }
            Err(err) => {
                warn!(user, program, error = %format!("{err:#}"), "cannot start the KDE session component");
            }
        }
    }
}

/// X desktops served, in preference order: (session program, XDG desktop name).
const X11_SESSIONS: [(&str, &str); 4] = [
    ("startxfce4", "XFCE"),
    ("startplasma-x11", "KDE"),
    ("mate-session", "MATE"),
    ("startlxde", "LXDE"),
];

/// Starts the X desktop of the session and points its keymap at the
/// configured one, so the scancodes the client sends mean the same keys they
/// do on a console. `preferred` pins the X session when the ticket asked for
/// one.
fn start_x11_desktop(
    account: &Account,
    marker: &str,
    preferred: Option<&str>,
    names: &keymap::XkbNames,
) {
    let user = account.user.as_str();
    let runtime_dir = account.runtime_dir.to_string_lossy().into_owned();
    let display = account.display.to_string_lossy().into_owned();
    let Some(&(program, xdg)) = x11_session(preferred) else {
        warn!(
            user,
            "no X desktop session found (startxfce4, mate-session, startlxde); the display stays empty"
        );
        return;
    };
    let Some(bus) = account.bus_address.as_deref() else {
        warn!(
            user,
            "X11 session has no private bus; the desktop is not started"
        );
        return;
    };
    let env = [
        ("XDG_RUNTIME_DIR", runtime_dir.as_str()),
        ("DISPLAY", display.as_str()),
        ("DBUS_SESSION_BUS_ADDRESS", bus),
        ("XDG_CURRENT_DESKTOP", xdg),
        ("XDG_SESSION_DESKTOP", xdg),
        ("XDG_SESSION_TYPE", "x11"),
        ("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
        ("LANG", "C.UTF-8"),
        (SESSION_MARKER, marker),
    ];
    if program == "startplasma-x11" {
        apply_system_keyboard_layout_to_plasma(user, names);
    }
    match spawn_as_user(user, &env, program, &[]) {
        Ok(child) => {
            reap_when_done(child);
            info!(user, program, "X desktop session started");
        }
        Err(err) => {
            warn!(user, program, error = %format!("{err:#}"), "cannot start the X desktop session");
            return;
        }
    }
    let mut args = vec![
        "-rules",
        names.rules.as_str(),
        "-model",
        names.model.as_str(),
        "-layout",
        names.layout.as_str(),
    ];
    if !names.variant.is_empty() {
        args.extend(["-variant", names.variant.as_str()]);
    }
    if !names.options.is_empty() {
        args.extend(["-option", names.options.as_str()]);
    }
    match run_as_user(user, &[("DISPLAY", display.as_str())], "setxkbmap", &args) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            warn!(user, stderr = %String::from_utf8_lossy(&out.stderr), "cannot apply the system keyboard layout");
        }
        Err(err) => {
            warn!(user, error = %format!("{err:#}"), "cannot apply the system keyboard layout");
        }
    }
}

/// Session components outlive the call that starts them and end with the
/// session (logout or the session reaper). The runner outlives every session,
/// so each one left unreaped stays behind as a zombie.
fn reap_when_done(mut child: Child) {
    let pid = child.id();
    let reaper = std::thread::Builder::new()
        .name("udsrp-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
    if let Err(err) = reaper {
        warn!(pid, error = %err, "cannot start the reaper of a session component");
    }
}

/// The quoted entries of a GVariant string array (`['a@b', 'c']`, `@as []`).
fn parse_enabled_extensions(value: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('\'') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('\'') else { break };
        entries.push(rest[..end].to_string());
        rest = &rest[end + 1..];
    }
    entries
}

fn linux_actor(
    config: &server_config::ServerConfig,
) -> Result<Option<crate::actor_token::ActorLink>> {
    let named = config
        .broker
        .as_ref()
        .map(|broker| broker.actor_config.as_path())
        .filter(|path| !path.as_os_str().is_empty());
    if let Some(path) = named {
        return crate::actor_token::read_file_actor(path)
            .map(Some)
            .with_context(|| format!("reading the UDS actor config {}", path.display()));
    }
    let Some(path) = crate::actor_token::default_actor_config_path() else {
        return Ok(None);
    };
    crate::actor_token::discover_file_actor(&path)
        .with_context(|| format!("reading the UDS actor config {}", path.display()))
}

fn load_runner(options: Options) -> Result<Runner> {
    let path = server_config::find_config_file().context(
        "no uds-rp-server.toml in the working directory, next to the binary or in /etc/uds-rp",
    )?;
    let config =
        server_config::load(&path).with_context(|| format!("loading {}", path.display()))?;
    let provider: Arc<dyn ConnectionProvider> = match config.connection_method {
        server_config::ConnectionMethod::Pq => {
            let endpoint = pq_endpoint(&config, linux_actor(&config)?)?;
            Arc::new(PqProvider::new(
                &endpoint.ticket_url,
                endpoint.verify_ssl,
                endpoint.tokens,
            )?)
        }
        server_config::ConnectionMethod::Oneshot => {
            bail!("connection_method = \"oneshot\" is not supported by the linux runner");
        }
        server_config::ConnectionMethod::Standalone => Arc::new(StandaloneProvider::new(&config)?),
    };
    info!(config = %path.display(), mode = provider.mode(), "linux runner configured");
    let desktop = options.desktop;
    Ok(Runner {
        provider,
        brokered: matches!(
            config.connection_method,
            server_config::ConnectionMethod::Pq
        ),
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
        quality: config.quality.to_wire(),
        xkb: keymap::resolve_names(&config.xkb),
    })
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("creating the runtime")
}

fn accept_loop(runner: &Arc<Runner>) -> Result<()> {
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
        // Served on this thread, one connection at a time: the PAM helper of each
        // login is a child of this process and is reaped before the next login.
        if let Err(err) = serve_connection(socket, peer, runner) {
            warn!(%peer, error = %format!("{err:#}"), "connection ended without a session");
        }
    }
}

/// Mic sink for a session. Only brokered sessions with "Enable Microphone" get the
/// "UDS Mic" source. Standalone sessions keep the empty sink here.
fn mic_sink_for(brokered: bool, channels: ChannelPolicy) -> &'static str {
    if brokered && channels.mic {
        "pipewire"
    } else {
        ""
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the authenticated session lifecycle is deliberately kept in one ordered function"
)]
fn serve_connection(
    socket: std::net::TcpStream,
    peer: SocketAddr,
    runner: &Arc<Runner>,
) -> Result<()> {
    let runtime = runtime()?;
    let (mut stream, mut grant) = runtime.block_on(async {
        let socket =
            tokio::net::TcpStream::from_std(socket).context("adopting the client socket")?;
        handshake(
            socket,
            peer,
            &runner.provider,
            tokio::time::sleep(HANDSHAKE_TIMEOUT),
        )
        .await
    })?;
    info!(%peer, has_credentials = grant.credentials.is_some(), "ticket validated by the broker");
    let started = Instant::now();
    let (logon, stop_grant) = split_grant(&mut grant);
    let _granted = GrantedSession {
        runtime: &runtime,
        runner: Arc::clone(runner),
        grant: stop_grant,
        started,
    };

    let key = grant.key;
    let wallpaper_off = grant.wallpaper_off;
    let mut channels = grant.channels;
    let display_policy = grant.display.as_ref();
    let video = grant.video.as_ref();
    let credentials = logon.context("the ticket carries no logon credentials")?;

    let session_desktop = match resolve_session_desktop(runner, grant.desktop.as_deref()) {
        Ok(resolved) => resolved,
        Err(err) => {
            warn!(%peer, error = %format!("{err:#}"), "session refused: no servable desktop");
            let refusal = protocol::ControlMessage::SessionEnd {
                reason: protocol::SESSION_END_INVALID_DESKTOP,
            };
            if let Ok(encoded) = refusal.encode() {
                let _ = runtime.block_on(stream.send(protocol::channel::CONTROL, &encoded));
            }
            return Err(err);
        }
    };
    let desktop = session_desktop.desktop;

    runtime.block_on(
        stream.send(
            protocol::channel::CONTROL,
            &protocol::ControlMessage::SessionProgress {
                stage: protocol::SESSION_STAGE_AUTOLOGON,
            }
            .encode()?,
        ),
    )?;
    let mut session = login(
        runner,
        &session_desktop,
        &credentials.user,
        &credentials.password,
    )?;
    let bus_address = session.bus_address().map(str::to_owned);
    let socket_path = session.socket().to_path_buf();
    let (uid, gid) = session.ids();
    // The X11 socket lives in the shared /tmp/.X11-unix, not in the account's
    // runtime directory, and its display is the socket name with a colon.
    let runtime_dir = if desktop == Desktop::X11 {
        PathBuf::from(format!("/run/user/{uid}"))
    } else {
        socket_path
            .parent()
            .context("the compositor socket has no directory")?
            .to_path_buf()
    };
    let display = if desktop == Desktop::X11 {
        let name = socket_path
            .file_name()
            .context("the compositor socket has no name")?
            .to_string_lossy();
        std::ffi::OsString::from(format!(":{}", name.trim_start_matches('X')))
    } else {
        socket_path
            .file_name()
            .context("the compositor socket has no name")?
            .to_os_string()
    };
    let account = Account {
        user: credentials.user.clone(),
        runtime_dir,
        display,
        uid,
        gid,
        bus_address,
    };
    drop(credentials);
    info!(%peer, user = %account.user, "headless session ready");
    if desktop == Desktop::Gnome
        && let Some(bus) = &account.bus_address
    {
        enable_shell_extension(&account.user, bus);
        apply_system_keyboard_layout(&account.user, bus, &runner.xkb);
    }
    if desktop == Desktop::Kde {
        start_kde_desktop(&account, session.marker());
    }
    if desktop == Desktop::X11 {
        start_x11_desktop(
            &account,
            session.marker(),
            session_desktop.preferred_x11,
            &runner.xkb,
        );
    }

    let printer = if channels.printer {
        start_printer(&account)
    } else {
        None
    };
    if printer.is_none() {
        channels.printer = false;
    }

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
        mic_sink: mic_sink_for(runner.brokered, channels).to_owned(),
        quality: runner.quality.clone(),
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

    let _spool = SessionSpool(account.spool_dir());
    let smartcard_listener = if channels.smartcard {
        match server::smartcard_socket::SmartcardListener::bind(
            server::smartcard_socket::DEFAULT_SOCKET_PATH,
        ) {
            Ok(listener) => Some(listener),
            Err(error) => {
                warn!(%error, "smartcard listener unavailable; continuing without a reader");
                None
            }
        }
    } else {
        None
    };
    info!(
        enabled = channels.smartcard,
        listening = smartcard_listener.is_some(),
        "smartcard session listener"
    );
    let smartcard_fd = smartcard_listener
        .as_ref()
        .map(server::smartcard_socket::SmartcardListener::as_raw_fd);
    let mut child = spawn_agent(
        runner,
        desktop,
        &account,
        &agent,
        socket.as_raw_fd(),
        smartcard_fd,
    )?;
    drop(socket);
    let status = wait_for_agent(&mut child, || session.compositor_exited());
    drop(session);
    let status = status.context("waiting for the session agent")?;
    info!(%peer, user = %account.user, ?status, "session ended");
    Ok(())
}

/// Tells the broker that a granted session ended, on every path out of it.
struct GrantedSession<'a> {
    runtime: &'a tokio::runtime::Runtime,
    runner: Arc<Runner>,
    grant: SessionGrant,
    started: Instant,
}

/// Takes the logon credentials out of a granted session: they go to the login and nowhere
/// else. The copy that `GrantedSession` keeps for `stop` has none, since `stop` never reads
/// the password.
fn split_grant(grant: &mut SessionGrant) -> (Option<SessionCredentials>, SessionGrant) {
    let logon = grant.credentials.take();
    (logon, grant.clone())
}

/// A grant that is only going to be stopped does not need the logon password.
fn stop_only(mut grant: SessionGrant) -> SessionGrant {
    grant.credentials = None;
    grant
}

impl Drop for GrantedSession<'_> {
    fn drop(&mut self) {
        let stats = SessionStats {
            elapsed: self.started.elapsed(),
            bytes_sent: 0,
            bytes_received: 0,
        };
        self.runtime
            .block_on(self.runner.provider.stop(&self.grant, &stats));
    }
}

/// What a handshake shares with the task that asks the broker for its session.
#[derive(Default)]
struct GrantSlot {
    /// The grant the broker answered with, until the handshake takes it.
    grant: Option<SessionGrant>,
    /// Set when the handshake gave up. A grant that arrives after that is stopped.
    abandoned: bool,
    /// The task that asks the broker. A handshake that gives up waits for it.
    task: Option<JoinHandle<()>>,
}

async fn handshake<P, D>(
    socket: tokio::net::TcpStream,
    peer: SocketAddr,
    provider: &Arc<P>,
    deadline: D,
) -> Result<(EncryptedStream<TcpTransport>, SessionGrant)>
where
    P: ConnectionProvider + ?Sized + 'static,
    D: Future<Output = ()>,
{
    let peer_ip = peer.ip().to_string();
    let slot = Arc::new(Mutex::new(GrantSlot::default()));
    let task_provider = Arc::clone(provider);
    let task_slot = Arc::clone(&slot);
    let handshake = EncryptedStream::server_handshake_with(
        TcpTransport::new(socket),
        None,
        move |ticket| async move { start_session(&task_provider, &task_slot, ticket, peer_ip).await },
    );
    let outcome = tokio::select! {
        biased;
        result = handshake => result.context("handshake failed"),
        () = deadline => Err(anyhow::anyhow!("handshake timed out")),
    };
    match outcome {
        Ok(stream) => {
            let grant = slot
                .lock()
                .expect("grant slot poisoned")
                .grant
                .take()
                .context("handshake finished without a session grant")?;
            Ok((stream, grant))
        }
        Err(err) => {
            let (grant, task) = abandon_handshake(&slot);
            settle_abandoned(provider, grant, task).await;
            Err(err)
        }
    }
}

/// Asks the broker for the session of `ticket` in a task of its own, and waits for the
/// key of that session. The task keeps running when this wait is cancelled, so a grant
/// the broker answers late is not lost: the task stops it, or `settle_abandoned` does.
async fn start_session<P: ConnectionProvider + ?Sized + 'static>(
    provider: &Arc<P>,
    slot: &Arc<Mutex<GrantSlot>>,
    ticket: [u8; protocol::TICKET_LENGTH],
    peer_ip: String,
) -> Result<[u8; 32], TransportError> {
    let (key_tx, key_rx) = oneshot::channel();
    let task = tokio::spawn(broker_start(
        Arc::clone(provider),
        Arc::clone(slot),
        ticket,
        peer_ip,
        key_tx,
    ));
    slot.lock().expect("grant slot poisoned").task = Some(task);
    key_rx
        .await
        .map_err(|_| TransportError::UnexpectedMessage("broker: no answer".into()))?
        .map_err(|err| TransportError::UnexpectedMessage(format!("broker: {err:#}")))
}

/// The broker call of one handshake. It answers the handshake with the key of the
/// session, or stops the grant when the handshake has already given up.
async fn broker_start<P: ConnectionProvider + ?Sized + 'static>(
    provider: Arc<P>,
    slot: Arc<Mutex<GrantSlot>>,
    ticket: [u8; protocol::TICKET_LENGTH],
    peer_ip: String,
    key_tx: oneshot::Sender<Result<[u8; 32]>>,
) {
    if slot.lock().expect("grant slot poisoned").abandoned {
        return;
    }
    let answer = match provider.start(&ticket, &peer_ip).await {
        Ok(grant) => {
            let key = grant.key;
            if let Some(late) = keep_grant(&slot, grant) {
                provider
                    .stop(&stop_only(late), &SessionStats::default())
                    .await;
                return;
            }
            Ok(key)
        }
        Err(err) => Err(err),
    };
    let _ = key_tx.send(answer);
}

/// Keeps a grant for the handshake. When the handshake has already given up, the grant
/// comes back, so the caller stops it.
fn keep_grant(slot: &Mutex<GrantSlot>, grant: SessionGrant) -> Option<SessionGrant> {
    let mut slot = slot.lock().expect("grant slot poisoned");
    if slot.abandoned {
        return Some(grant);
    }
    slot.grant = Some(grant);
    None
}

/// Marks a handshake as given up and takes what its broker call has left: the grant the
/// handshake kept, if any, and the task that may still be asking the broker.
fn abandon_handshake(slot: &Mutex<GrantSlot>) -> (Option<SessionGrant>, Option<JoinHandle<()>>) {
    let mut slot = slot.lock().expect("grant slot poisoned");
    slot.abandoned = true;
    (slot.grant.take(), slot.task.take())
}

/// Waits for the broker call of a given-up handshake to end, then stops the grant the
/// handshake had kept. Each grant is stopped once: here, or by the task that got it.
async fn settle_abandoned<P: ConnectionProvider + ?Sized + 'static>(
    provider: &Arc<P>,
    grant: Option<SessionGrant>,
    task: Option<JoinHandle<()>>,
) {
    let grant = grant.map(stop_only);
    if let Some(task) = task {
        let _ = task.await;
    }
    if let Some(grant) = grant {
        provider.stop(&grant, &SessionStats::default()).await;
    }
}

fn start_printer(account: &Account) -> Option<(crate::linux_printer::CupsQueue, SessionSpool)> {
    let path = server::cups_backend::spool_path(&account.runtime_dir);
    match fs::remove_dir_all(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            warn!(path = %path.display(), %error, "cannot clear the previous print spool");
            return None;
        }
    }
    let path_arg = path.to_string_lossy().into_owned();
    let created = run_as_user(
        &account.user,
        &[],
        "/usr/bin/install",
        &["-d", "-m", "0700", &path_arg],
    );
    match created {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            warn!(
                path = %path.display(),
                stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                "cannot create the session print spool"
            );
            return None;
        }
        Err(error) => {
            warn!(path = %path.display(), %error, "cannot create the session print spool");
            return None;
        }
    }
    let spool = SessionSpool(path);
    let queue = match crate::linux_printer::CupsQueue::create(&account.user, account.uid) {
        Ok(queue) => queue,
        Err(error) => {
            warn!(user = %account.user, error = %format!("{error:#}"), "printer redirection unavailable");
            return None;
        }
    };
    info!(user = %account.user, "printer redirection active");
    Some((queue, spool))
}

fn login(
    runner: &Runner,
    session_desktop: &SessionDesktop,
    user: &str,
    password: &str,
) -> Result<UserSession> {
    let desktop = session_desktop.desktop;
    let config = runner
        .compositor_config
        .as_ref()
        .map(|path| path.display().to_string());
    // X11 displays are numbered, not named: the first free one becomes both
    // the Xvfb argument and the socket the session waits for.
    let x11_display = if desktop == Desktop::X11 {
        Some(free_x11_display().context("no free X11 display")?)
    } else {
        None
    };
    let x11_name = x11_display.map(|number| format!(":{number}"));
    let socket = match x11_display {
        Some(number) => Some(format!("/tmp/.X11-unix/X{number}")),
        None => desktop.socket_prefix().map(unique_socket_name),
    };
    let compositor_args =
        desktop.compositor_args(config.as_deref(), x11_name.as_deref().or(socket.as_deref()));
    UserSession::start(&SessionRequest {
        user,
        password,
        compositor: &session_desktop.compositor,
        compositor_args: &compositor_args,
        desktop,
        compositor_env: desktop.compositor_env(),
        socket_timeout: LOGIN_TIMEOUT,
        session_bus: desktop.needs_session_bus(),
        socket_name: socket.as_deref(),
    })
    .with_context(|| format!("starting the session of {user}"))
}

fn spawn_agent(
    runner: &Runner,
    desktop: Desktop,
    account: &Account,
    agent: &AgentConfig,
    socket_fd: libc::c_int,
    smartcard_fd: Option<libc::c_int>,
) -> Result<Child> {
    let mut command = agent_command(
        &runner.server,
        desktop.agent_source(),
        account,
        &runner.xkb,
        smartcard_fd,
    );
    command.stdin(Stdio::piped());
    let (uid, gid) = (account.uid, account.gid);
    // SAFETY: the closure runs in the forked child before exec and only makes
    // async-signal-safe system calls.
    unsafe {
        command.pre_exec(move || enter_session(socket_fd, smartcard_fd, uid, gid));
    }
    let mut child = command.spawn().context("starting the session agent")?;
    deliver_agent_config(
        &mut child,
        &encode_agent_config(agent),
        AGENT_CONFIG_DEADLINE,
    )?;
    Ok(child)
}

fn agent_command(
    server: &Path,
    source: &str,
    account: &Account,
    names: &keymap::XkbNames,
    smartcard_fd: Option<libc::c_int>,
) -> Command {
    let mut command = Command::new(server);
    command
        .args(["--agent-config-stdin", "--source", source])
        .arg("--spool")
        .arg(account.spool_dir())
        .env_clear()
        .env("XDG_RUNTIME_DIR", &account.runtime_dir)
        .env("HOME", &account.runtime_dir)
        .env("USER", &account.user)
        .env("LOGNAME", &account.user)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("RUST_LOG", "debug")
        .current_dir(&account.runtime_dir);
    // The agent compiles the keymap of its virtual keyboard from these; the
    // environment wins over the system keyboard file there (see keymap.rs).
    command
        .env("XKB_DEFAULT_RULES", &names.rules)
        .env("XKB_DEFAULT_MODEL", &names.model)
        .env("XKB_DEFAULT_LAYOUT", &names.layout);
    if !names.variant.is_empty() {
        command.env("XKB_DEFAULT_VARIANT", &names.variant);
    }
    if !names.options.is_empty() {
        command.env("XKB_DEFAULT_OPTIONS", &names.options);
    }
    if source == "x11" {
        command.env("DISPLAY", &account.display);
    } else {
        command.env("WAYLAND_DISPLAY", &account.display);
    }
    if let Some(address) = &account.bus_address {
        command.env("DBUS_SESSION_BUS_ADDRESS", address);
    }
    if smartcard_fd.is_some() {
        command
            .arg("--smartcard-fd")
            .arg(server::smartcard_socket::INHERITED_FD.to_string());
    }
    command
}

/// Time the agent may take to read its configuration from the pipe.
const AGENT_CONFIG_DEADLINE: Duration = Duration::from_secs(5);

/// Hands the agent its configuration on stdin and closes the pipe. A child that
/// cannot take it in time is killed and reaped here, not left behind.
fn deliver_agent_config(child: &mut Child, config: &[u8], deadline: Duration) -> Result<()> {
    let delivered = match child.stdin.take() {
        Some(stdin) => write_within(stdin, config, deadline).context("sending the agent config"),
        None => Err(anyhow::anyhow!("the session agent stdin is not piped")),
    };
    if delivered.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    delivered
}

/// Writes `config` without blocking and gives up at `deadline`. `stdin` is dropped on
/// every path, which closes the pipe.
fn write_within(mut stdin: ChildStdin, config: &[u8], deadline: Duration) -> io::Result<()> {
    let fd = stdin.as_raw_fd();
    set_nonblocking(fd)?;
    let until = Instant::now() + deadline;
    let mut sent = 0;
    while sent < config.len() {
        if Instant::now() >= until {
            return Err(config_timed_out());
        }
        match stdin.write(&config[sent..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => sent += written,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => wait_writable(fd, until)?,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Waits until `fd` can take data or its pipe is closed. Fails with `TimedOut` once
/// `until` has passed; a signal does not restart the wait.
fn wait_writable(fd: libc::c_int, until: Instant) -> io::Result<()> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(config_timed_out());
        }
        let millis =
            libc::c_int::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX);
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `poll_fd` is one valid pollfd and the count is 1, so the kernel reads
        // and writes only that entry.
        match unsafe { libc::poll(&raw mut poll_fd, 1, millis) } {
            0 => {}
            ready if ready > 0 => return Ok(()),
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }
}

fn config_timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the session agent did not take its config in time",
    )
}

/// Puts `fd` in non-blocking mode.
fn set_nonblocking(fd: libc::c_int) -> io::Result<()> {
    // SAFETY: `fd` is an open descriptor owned by the caller, and only its status flags
    // are read and set.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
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
mod servable_desktop_tests {
    use std::fs;

    use super::{Desktop, desktop_servable};

    #[test]
    fn gnome_is_servable_with_the_session_file_of_its_host() {
        let compositor = std::env::current_exe().expect("test binary");
        let empty = tempfile::tempdir().expect("tempdir");
        assert!(!desktop_servable(
            Desktop::Gnome,
            &compositor,
            None,
            empty.path()
        ));
        assert!(desktop_servable(
            Desktop::Sway,
            &compositor,
            None,
            empty.path()
        ));
        let debian = tempfile::tempdir().expect("tempdir");
        fs::write(debian.path().join("gnome.session"), "").expect("gnome.session");
        assert!(desktop_servable(
            Desktop::Gnome,
            &compositor,
            None,
            debian.path()
        ));
        let ubuntu = tempfile::tempdir().expect("tempdir");
        fs::write(ubuntu.path().join("ubuntu.session"), "").expect("ubuntu.session");
        assert!(desktop_servable(
            Desktop::Gnome,
            &compositor,
            None,
            ubuntu.path()
        ));
    }
}

#[cfg(test)]
mod gnome_integration_tests {
    use super::parse_enabled_extensions;

    #[test]
    fn enabled_extensions_parse_the_gvariant_string_array() {
        assert_eq!(
            parse_enabled_extensions("['a@b', 'c@d']\n"),
            vec!["a@b".to_string(), "c@d".to_string()]
        );
        assert_eq!(
            parse_enabled_extensions("['urp-disable-screensharing@virtualcable.net']"),
            vec!["urp-disable-screensharing@virtualcable.net".to_string()]
        );
        assert_eq!(
            parse_enabled_extensions("@as []"),
            [] as [std::string::String; 0]
        );
        assert_eq!(
            parse_enabled_extensions("[]"),
            [] as [std::string::String; 0]
        );
        assert_eq!(parse_enabled_extensions(""), [] as [std::string::String; 0]);
        // A truncated value yields what parses, not a panic.
        assert_eq!(
            parse_enabled_extensions("['a@b', '"),
            vec!["a@b".to_string()]
        );
    }
}

#[cfg(test)]
mod desktop_request_tests {
    use super::{DesktopRequest, X11_SESSIONS, parse_desktop_request};

    #[test]
    fn documented_ticket_desktops_map_to_their_session() {
        assert!(matches!(
            parse_desktop_request("gnome"),
            Some(DesktopRequest::Gnome)
        ));
        assert!(matches!(
            parse_desktop_request("kde"),
            Some(DesktopRequest::Kde)
        ));
        assert!(matches!(
            parse_desktop_request("kde-x11"),
            Some(DesktopRequest::X11(Some("startplasma-x11")))
        ));
        assert!(matches!(
            parse_desktop_request("xfce"),
            Some(DesktopRequest::X11(Some("startxfce4")))
        ));
        assert!(matches!(
            parse_desktop_request("mate"),
            Some(DesktopRequest::X11(Some("mate-session")))
        ));
        assert!(matches!(
            parse_desktop_request("lxde"),
            Some(DesktopRequest::X11(Some("startlxde")))
        ));
        assert!(matches!(
            parse_desktop_request("auto"),
            Some(DesktopRequest::Auto)
        ));
    }

    #[test]
    fn every_pinned_x11_desktop_is_a_known_session() {
        for name in ["kde-x11", "xfce", "mate", "lxde"] {
            let Some(DesktopRequest::X11(Some(program))) = parse_desktop_request(name) else {
                panic!("{name} does not pin an X session");
            };
            assert!(
                X11_SESSIONS.iter().any(|(session, _)| *session == program),
                "{name} pins {program}, which is not in X11_SESSIONS"
            );
        }
    }

    #[test]
    fn x11_asks_for_any_installed_x_desktop() {
        assert!(matches!(
            parse_desktop_request("x11"),
            Some(DesktopRequest::X11(None))
        ));
    }

    #[test]
    fn an_unknown_ticket_desktop_is_left_to_the_configured_default() {
        assert!(parse_desktop_request("noexiste").is_none());
    }
}

#[cfg(test)]
mod plasma_layout_tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, ExitStatus, Output};
    use std::time::{Duration, Instant};

    use super::{configure_plasma_layout, deadline_args, plasma_layout_entries};
    use server::wayland::keymap::XkbNames;

    fn names(variant: &str, options: &str) -> XkbNames {
        XkbNames {
            rules: "evdev".to_string(),
            model: "pc105".to_string(),
            layout: "es".to_string(),
            variant: variant.to_string(),
            options: options.to_string(),
        }
    }

    fn entry<'a>(entries: &'a [(&str, String)], key: &str) -> Option<&'a str> {
        entries
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn the_system_layout_is_enabled_in_plasma() {
        let entries = plasma_layout_entries(&names("", ""));
        assert_eq!(entry(&entries, "Use"), Some("true"));
        assert_eq!(entry(&entries, "Model"), Some("pc105"));
        assert_eq!(entry(&entries, "LayoutList"), Some("es"));
        assert_eq!(entry(&entries, "VariantList"), None);
        assert_eq!(entry(&entries, "ResetOldOptions"), None);
        assert_eq!(entry(&entries, "Options"), None);
    }

    #[test]
    fn the_layout_list_is_written_last() {
        for entries in [
            plasma_layout_entries(&names("", "")),
            plasma_layout_entries(&names("cat", "compose:ralt")),
        ] {
            assert_eq!(entries.last().map(|(key, _)| *key), Some("LayoutList"));
        }
    }

    #[test]
    fn variant_and_options_follow_the_layout() {
        let entries = plasma_layout_entries(&names("cat", "compose:ralt"));
        assert_eq!(entry(&entries, "VariantList"), Some("cat"));
        assert_eq!(entry(&entries, "ResetOldOptions"), Some("true"));
        assert_eq!(entry(&entries, "Options"), Some("compose:ralt"));
    }

    fn output(exit_code: i32, stdout: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(exit_code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    /// Runs the decision against a profile whose kxkbrc `LayoutList` reads
    /// `current`; the write whose key is `failing_key` fails. Returns the keys
    /// written, in order.
    fn written_keys(current: &str, failing_key: Option<&str>) -> Vec<String> {
        let mut written = Vec::new();
        configure_plasma_layout("someone", &names("", ""), |tool, args| {
            if tool == "kreadconfig6" {
                return Ok(output(0, current));
            }
            let key = args[args.len() - 2].to_string();
            let failed = Some(key.as_str()) == failing_key;
            written.push(key);
            Ok(output(i32::from(failed), ""))
        });
        written
    }

    #[test]
    fn an_empty_profile_gets_the_system_layout() {
        assert_eq!(written_keys("\n", None), ["Use", "Model", "LayoutList"]);
    }

    #[test]
    fn a_layout_the_user_chose_is_kept() {
        assert_eq!(written_keys("us\n", None), Vec::<String>::new());
    }

    #[test]
    fn a_failed_write_stops_before_the_layout_list() {
        assert_eq!(written_keys("", Some("Model")), ["Use", "Model"]);
    }

    #[test]
    fn a_hung_kconfig_tool_is_killed_at_the_deadline() {
        let started = Instant::now();
        let status = Command::new("timeout")
            .args(deadline_args("sleep", &["60"]))
            .status()
            .expect("coreutils timeout");
        assert_eq!(status.code(), Some(124));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

#[cfg(test)]
mod handshake_tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;
    use crate::broker::TicketPayload;

    const KEY: [u8; 32] = [7; 32];
    const TICKET: [u8; protocol::TICKET_LENGTH] = [b'a'; protocol::TICKET_LENGTH];
    const PEER: &str = "192.0.2.1";

    /// A grant that carries logon credentials, as the broker sends them for a session.
    fn grant_with_password() -> SessionGrant {
        let payload = TicketPayload::from_value(serde_json::json!({
            "version": 1,
            "credentials": {"user": "u", "domain": "d", "password": "p"},
        }))
        .expect("a payload with logon credentials");
        SessionGrant::from_payload(payload, KEY, None)
    }

    /// Broker stand-in. It answers after `delay`, or refuses the ticket. When `gated`, a
    /// call is announced on `entered` and answered only after `release`. Counts its calls.
    struct FakeBroker {
        delay: Duration,
        refuse: bool,
        gated: bool,
        entered: Notify,
        release: Notify,
        starts: AtomicUsize,
        stops: AtomicUsize,
        stops_with_password: AtomicUsize,
    }

    impl FakeBroker {
        fn new(delay: Duration, refuse: bool, gated: bool) -> Arc<Self> {
            Arc::new(Self {
                delay,
                refuse,
                gated,
                entered: Notify::new(),
                release: Notify::new(),
                starts: AtomicUsize::new(0),
                stops: AtomicUsize::new(0),
                stops_with_password: AtomicUsize::new(0),
            })
        }

        fn answering(delay: Duration) -> Arc<Self> {
            Self::new(delay, false, false)
        }

        fn refusing() -> Arc<Self> {
            Self::new(Duration::ZERO, true, false)
        }

        fn gated() -> Arc<Self> {
            Self::new(Duration::ZERO, false, true)
        }
    }

    #[async_trait::async_trait]
    impl ConnectionProvider for FakeBroker {
        async fn start(
            &self,
            _ticket: &[u8; protocol::TICKET_LENGTH],
            _client_ip: &str,
        ) -> Result<SessionGrant> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            if self.gated {
                self.release.notified().await;
            }
            tokio::time::sleep(self.delay).await;
            if self.refuse {
                bail!("ticket refused");
            }
            Ok(grant_with_password())
        }

        async fn stop(&self, grant: &SessionGrant, _stats: &SessionStats) {
            self.stops.fetch_add(1, Ordering::SeqCst);
            if grant.credentials.is_some() {
                self.stops_with_password.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn mode(&self) -> &'static str {
            "fake"
        }
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime")
            .block_on(future)
    }

    fn new_slot() -> Arc<Mutex<GrantSlot>> {
        Arc::new(Mutex::new(GrantSlot::default()))
    }

    /// What a handshake does when it gives up: abandon it, then settle what it left.
    async fn give_up(broker: &Arc<FakeBroker>, slot: &Mutex<GrantSlot>) {
        let (grant, task) = abandon_handshake(slot);
        settle_abandoned(broker, grant, task).await;
    }

    /// Starts the broker call of a handshake, polls it once and drops it: what a
    /// handshake does when it gives up before the answer. Nothing else runs meanwhile.
    fn start_and_leave(broker: &Arc<FakeBroker>, slot: &Arc<Mutex<GrantSlot>>) {
        let mut call = Box::pin(start_session(broker, slot, TICKET, PEER.into()));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(call.as_mut().poll(&mut context).is_pending());
    }

    #[test]
    fn a_grant_answered_in_time_is_kept_for_the_handshake() {
        let broker = FakeBroker::answering(Duration::ZERO);
        let slot = new_slot();
        block_on(async {
            let key = start_session(&broker, &slot, TICKET, PEER.into())
                .await
                .expect("the broker answers");
            assert_eq!(key, KEY);
            let task = slot
                .lock()
                .expect("slot")
                .task
                .take()
                .expect("the task is kept");
            task.await.expect("the task ends");
            assert!(slot.lock().expect("slot").grant.is_some());
        });
        assert_eq!(broker.stops.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_grant_that_arrives_after_the_handshake_gave_up_is_stopped() {
        let broker = FakeBroker::gated();
        let slot = new_slot();
        block_on(async {
            start_and_leave(&broker, &slot);
            tokio::time::timeout(Duration::from_secs(5), broker.entered.notified())
                .await
                .expect("the broker call starts");
            let (grant, task) = abandon_handshake(&slot);
            assert!(grant.is_none(), "nothing has been answered yet");
            broker.release.notify_one();
            tokio::time::timeout(
                Duration::from_secs(5),
                settle_abandoned(&broker, grant, task),
            )
            .await
            .expect("the broker call settles");
            assert!(slot.lock().expect("slot").grant.is_none());
        });
        assert_eq!(broker.stops.load(Ordering::SeqCst), 1);
        assert_eq!(
            broker.stops_with_password.load(Ordering::SeqCst),
            0,
            "the late grant is stopped without the logon password"
        );
    }

    #[test]
    fn a_grant_kept_before_the_handshake_gave_up_is_stopped_once() {
        let broker = FakeBroker::answering(Duration::ZERO);
        let slot = new_slot();
        block_on(async {
            start_session(&broker, &slot, TICKET, PEER.into())
                .await
                .expect("the broker answers");
            give_up(&broker, &slot).await;
        });
        assert_eq!(broker.stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_refused_ticket_fails_the_handshake_and_stops_nothing() {
        let broker = FakeBroker::refusing();
        let slot = new_slot();
        block_on(async {
            let err = start_session(&broker, &slot, TICKET, PEER.into())
                .await
                .expect_err("the broker refuses");
            assert!(format!("{err:?}").contains("ticket refused"), "{err:?}");
            give_up(&broker, &slot).await;
        });
        assert_eq!(broker.stops.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_handshake_that_gives_up_before_its_broker_call_starts_makes_no_call() {
        let broker = FakeBroker::answering(Duration::ZERO);
        let slot = new_slot();
        block_on(async {
            start_and_leave(&broker, &slot);
            give_up(&broker, &slot).await;
        });
        assert_eq!(broker.starts.load(Ordering::SeqCst), 0);
        assert_eq!(broker.stops.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_handshake_that_times_out_stops_the_grant_its_broker_call_issued() {
        use std::io::Write as _;

        let broker = FakeBroker::gated();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a local listener");
        let address = listener.local_addr().expect("the listener address");
        let mut client = std::net::TcpStream::connect(address).expect("the client connects");
        let hello = protocol::Hello {
            version: protocol::PROTOCOL_VERSION,
            command: protocol::Command::Open,
            flags: 0,
            ticket: TICKET,
            pref_width: 0,
            pref_height: 0,
        };
        client
            .write_all(&hello.encode())
            .expect("the client sends its hello");
        let (server, peer) = listener.accept().expect("the server accepts");
        server.set_nonblocking(true).expect("a non-blocking socket");
        let (closed_tx, closed) = tokio::sync::oneshot::channel::<()>();
        std::thread::spawn(move || {
            use std::io::Read as _;
            client
                .set_read_timeout(Some(Duration::from_secs(6)))
                .expect("a read timeout");
            let mut byte = [0u8; 1];
            loop {
                match client.read(&mut byte) {
                    Ok(0) => {
                        let _ = closed_tx.send(());
                        return;
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return,
                }
            }
        });
        block_on(async {
            let socket = tokio::net::TcpStream::from_std(server).expect("adopting the socket");
            let (deadline_tx, deadline) = tokio::sync::oneshot::channel::<()>();
            let handshake_done = handshake(socket, peer, &broker, async {
                let _ = deadline.await;
            });
            let deadline_passes = async {
                broker.entered.notified().await;
                let _ = deadline_tx.send(());
                closed.await.expect("the handshake closes its socket");
                broker.release.notify_one();
            };
            let (outcome, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(handshake_done, deadline_passes)
            })
            .await
            .expect("the handshake ends");
            let err = outcome.err().expect("the handshake gives up");
            assert_eq!(err.to_string(), "handshake timed out");
        });
        assert_eq!(broker.starts.load(Ordering::SeqCst), 1);
        assert_eq!(broker.stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_given_up_handshake_stops_the_grant_it_kept_without_the_logon_password() {
        let broker = FakeBroker::answering(Duration::ZERO);
        let slot = new_slot();
        slot.lock().expect("slot").grant = Some(grant_with_password());

        block_on(give_up(&broker, &slot));

        assert_eq!(
            broker.stops.load(Ordering::SeqCst),
            1,
            "the grant is stopped once"
        );
        assert_eq!(
            broker.stops_with_password.load(Ordering::SeqCst),
            0,
            "and without the logon password"
        );
    }
}

#[cfg(test)]
mod granted_session_tests {
    use super::*;
    use crate::broker::TicketPayload;

    #[test]
    fn the_password_leaves_the_grant_and_the_copy_kept_for_stop_has_none() {
        let payload = TicketPayload::from_value(serde_json::json!({
            "version": 1,
            "credentials": {"user": "u", "domain": "d", "password": "p"},
        }))
        .expect("a payload with logon credentials");
        let mut grant = SessionGrant::from_payload(payload, [7; 32], Some("stop-ticket".into()));

        let (logon, kept) = split_grant(&mut grant);

        assert_eq!(logon.expect("the logon credentials").password, "p");
        assert!(
            grant.credentials.is_none(),
            "the grant no longer holds the password"
        );
        assert!(
            kept.credentials.is_none(),
            "the copy kept for stop has no password"
        );
        assert_eq!(kept.key, [7; 32]);
        assert_eq!(
            kept.notify.as_deref(),
            Some("stop-ticket"),
            "stop keeps its ticket"
        );
    }
}

#[cfg(test)]
mod reap_tests {
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::reap_when_done;

    /// Covers the reaper alone: the calls in `start_kde_desktop` and
    /// `start_x11_desktop` spawn real desktops as the session user, so dropping
    /// one of them is not caught here.
    #[test]
    fn a_finished_session_component_leaves_no_zombie() {
        let child = Command::new("true").spawn().expect("spawn");
        let proc_entry = format!("/proc/{}", child.id());
        reap_when_done(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Path::new(&proc_entry).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!Path::new(&proc_entry).exists());
    }
}

#[cfg(test)]
mod agent_tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    fn io_kind(err: &anyhow::Error) -> Option<io::ErrorKind> {
        err.downcast_ref::<io::Error>().map(io::Error::kind)
    }

    #[test]
    fn an_agent_that_closes_its_stdin_is_killed_and_reaped() {
        let mut agent = Command::new("sh")
            .args(["-c", "exec 0<&-; exec sleep 30"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let config = vec![0u8; 1 << 20];
        let err = deliver_agent_config(&mut agent, &config, AGENT_CONFIG_DEADLINE)
            .expect_err("the agent closed its stdin");
        assert_eq!(io_kind(&err), Some(io::ErrorKind::BrokenPipe));
        let status = agent
            .try_wait()
            .expect("poll the agent")
            .expect("the agent was reaped");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn an_agent_that_never_reads_its_config_is_killed_at_the_deadline() {
        let mut agent = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn sleep");
        let config = vec![0u8; 1 << 20];
        let started = Instant::now();
        let err = deliver_agent_config(&mut agent, &config, Duration::from_millis(200))
            .expect_err("the agent never reads its config");
        let waited = started.elapsed();
        assert_eq!(io_kind(&err), Some(io::ErrorKind::TimedOut));
        assert!(
            waited >= Duration::from_millis(200),
            "gave up after {waited:?}"
        );
        assert!(waited < Duration::from_secs(2), "took {waited:?}");
        let status = agent
            .try_wait()
            .expect("poll the agent")
            .expect("the agent was reaped");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn an_agent_that_reads_its_config_gets_all_of_it() {
        use std::io::Read as _;

        let mut agent = Command::new("wc")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn wc");
        let config = vec![7u8; 1 << 20];
        let delivered = deliver_agent_config(&mut agent, &config, AGENT_CONFIG_DEADLINE);
        let mut counted = String::new();
        let read = agent
            .stdout
            .take()
            .expect("stdout is piped")
            .read_to_string(&mut counted);
        let status = agent.wait().expect("the agent ends");
        delivered.expect("the agent takes its config");
        read.expect("the agent reports the size it read");
        assert_eq!(counted.trim(), config.len().to_string());
        assert!(status.success());
    }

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

/// Runs in the forked child: puts the connected socket on fd 3 and the
/// optional smartcard listener on fd 4, then drops root's supplementary groups
/// and switches to the session account. The switch needs root, so it comes last.
fn enter_session(
    fd: libc::c_int,
    smartcard_fd: Option<libc::c_int>,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<()> {
    // SAFETY: only async-signal-safe calls on this process's own descriptors and
    // credentials, in an order where every step but the last still needs root.
    unsafe {
        let placed = place_descriptor(fd, SOCKET_FD);
        let listener_placed = match smartcard_fd {
            Some(fd) => place_descriptor(fd, server::smartcard_socket::INHERITED_FD),
            None => 0,
        };
        if placed == -1
            || listener_placed == -1
            || libc::setgroups(0, std::ptr::null()) == -1
            || libc::setgid(gid) == -1
            || libc::setuid(uid) == -1
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

unsafe fn place_descriptor(fd: libc::c_int, target: libc::c_int) -> libc::c_int {
    // SAFETY: the caller owns both descriptors in the pre-exec child.
    unsafe {
        if fd == target {
            libc::fcntl(fd, libc::F_SETFD, 0)
        } else {
            libc::dup2(fd, target)
        }
    }
}

#[cfg(test)]
mod mic_sink_tests {
    use super::*;

    fn policy(audio: bool, mic: bool) -> ChannelPolicy {
        ChannelPolicy {
            audio,
            mic,
            ..ChannelPolicy::default()
        }
    }

    #[test]
    fn brokered_sessions_with_mic_get_the_uds_mic_source() {
        assert_eq!(mic_sink_for(true, policy(false, true)), "pipewire");
        assert_eq!(mic_sink_for(true, policy(true, true)), "pipewire");
    }

    #[test]
    fn audio_alone_does_not_create_the_uds_mic_source() {
        assert_eq!(mic_sink_for(true, policy(true, false)), "");
    }

    #[test]
    fn no_mic_source_without_mic_or_outside_the_broker() {
        assert_eq!(mic_sink_for(true, policy(false, false)), "");
        assert_eq!(mic_sink_for(false, policy(false, true)), "");
        assert_eq!(mic_sink_for(false, policy(true, true)), "");
    }
}

#[cfg(test)]
mod spool_tests {
    use super::*;

    fn account_in(runtime_dir: &Path) -> Account {
        session_in(runtime_dir, "wayland-1")
    }

    fn session_in(runtime_dir: &Path, display: &str) -> Account {
        Account {
            user: "u".into(),
            runtime_dir: runtime_dir.to_path_buf(),
            display: display.into(),
            uid: 1000,
            gid: 1000,
            bus_address: None,
        }
    }

    #[test]
    fn the_agent_gets_a_spool_inside_the_runtime_dir_of_its_account() {
        let account = account_in(Path::new("/run/user/1000"));
        let command = agent_command(
            Path::new("/usr/bin/server"),
            "mutter",
            &account,
            &keymap::XkbNames {
                rules: "evdev".to_string(),
                model: "pc105".to_string(),
                layout: "us".to_string(),
                variant: String::new(),
                options: String::new(),
            },
            None,
        );
        let args: Vec<_> = command.get_args().collect();
        let at = args
            .iter()
            .position(|arg| *arg == "--spool")
            .expect("--spool");
        assert_eq!(
            args[at + 1],
            Path::new("/run/user/1000/udsrp-spool-wayland-1")
        );
    }

    #[test]
    fn the_agent_gets_the_smartcard_listener_descriptor_when_enabled() {
        let account = account_in(Path::new("/run/user/1000"));
        let command = agent_command(
            Path::new("/usr/bin/server"),
            "mutter",
            &account,
            &keymap::XkbNames {
                rules: "evdev".to_string(),
                model: "pc105".to_string(),
                layout: "us".to_string(),
                variant: String::new(),
                options: String::new(),
            },
            Some(16),
        );
        let args: Vec<_> = command.get_args().collect();
        let at = args
            .iter()
            .position(|arg| *arg == "--smartcard-fd")
            .expect("--smartcard-fd");
        assert_eq!(args[at + 1], "4");
    }

    #[test]
    fn the_end_of_one_session_keeps_the_spool_of_another_of_the_same_account() {
        let runtime = tempfile::tempdir().expect("runtime dir");
        let ending = session_in(runtime.path(), "wayland-uds-1").spool_dir();
        let staying = session_in(runtime.path(), "wayland-uds-2").spool_dir();
        std::fs::create_dir_all(&ending).expect("ending spool");
        std::fs::create_dir_all(&staying).expect("staying spool");
        std::fs::write(staying.join("upload.bin"), b"data").expect("file");

        drop(SessionSpool(ending.clone()));

        assert!(!ending.exists());
        assert!(staying.join("upload.bin").exists());
    }

    #[test]
    fn the_spool_and_its_files_go_away_with_the_session() {
        let runtime = tempfile::tempdir().expect("runtime dir");
        let spool = account_in(runtime.path()).spool_dir();
        std::fs::create_dir_all(spool.join("nested")).expect("spool");
        std::fs::write(spool.join("nested/upload.bin"), b"data").expect("file");

        drop(SessionSpool(spool.clone()));

        assert!(!spool.exists());
        assert!(runtime.path().exists());
    }

    #[test]
    fn a_spool_replaced_by_a_link_only_loses_the_link() {
        let runtime = tempfile::tempdir().expect("runtime dir");
        let outside = tempfile::tempdir().expect("outside dir");
        std::fs::write(outside.path().join("keep"), b"data").expect("file");
        let spool = account_in(runtime.path()).spool_dir();
        std::os::unix::fs::symlink(outside.path(), &spool).expect("link");

        drop(SessionSpool(spool.clone()));

        assert!(std::fs::symlink_metadata(&spool).is_err());
        assert!(outside.path().join("keep").exists());
    }

    #[test]
    fn a_session_that_never_created_its_spool_ends_quietly() {
        let runtime = tempfile::tempdir().expect("runtime dir");
        drop(SessionSpool(account_in(runtime.path()).spool_dir()));
    }
}
