// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es
//          Adolfo Gómez, dkmaster at dkmon dot com

//! Real login for a headless Wayland session. PAM authenticates the user and
//! opens a logind session; then a headless wlroots compositor starts as that
//! user, inside that session. Whoever holds a [`UserSession`] owns both: when it
//! is dropped the compositor stops and the PAM session closes.
//!
//! Opening a logind session needs root, so the caller runs with enough
//! privilege for `pam_open_session` (the agent service does).

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, ExitStatus, Output, Stdio};
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use tracing::{debug, info, warn};

/// PAM service whose stack already has password auth and pam_systemd.
const PAM_SERVICE: &str = "login";

/// How long a compositor gets to exit after SIGTERM before it is killed.
const COMPOSITOR_STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How many times the sweep of a session's processes repeats: a process that a victim
/// starts while a round runs is only caught by the next one.
const SWEEP_ROUNDS: usize = 3;

/// Environment variable that tags every process of one session.
/// Environment variable tagging every process of a session, so the runner can
/// find (and reap) them later. Read by [`session_processes`]; exported for the
/// runner, which tags the session processes it spawns itself.
pub const SESSION_MARKER: &str = "UDSRP_SESSION";

/// Minimal libpam binding: the handful of calls a login needs. Declared here
/// instead of generated, so the build needs neither bindgen nor libclang.
mod libpam {
    use std::ffi::{c_char, c_int, c_void};

    pub const PAM_SUCCESS: c_int = 0;
    pub const PAM_BUF_ERR: c_int = 5;
    pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
    pub const PAM_USER: c_int = 2;
    pub const PAM_ESTABLISH_CRED: c_int = 0x0002;
    pub const PAM_DELETE_CRED: c_int = 0x0004;

    #[repr(C)]
    pub struct Message {
        pub msg_style: c_int,
        pub msg: *const c_char,
    }

    #[repr(C)]
    pub struct Response {
        pub resp: *mut c_char,
        pub resp_retcode: c_int,
    }

    #[repr(C)]
    pub struct Conversation {
        pub conv: Option<
            unsafe extern "C" fn(
                c_int,
                *mut *const Message,
                *mut *mut Response,
                *mut c_void,
            ) -> c_int,
        >,
        pub appdata_ptr: *mut c_void,
    }

    /// Opaque `pam_handle_t`.
    #[repr(C)]
    pub struct Handle {
        _private: [u8; 0],
    }

    #[link(name = "pam")]
    unsafe extern "C" {
        pub fn pam_start(
            service: *const c_char,
            user: *const c_char,
            conversation: *const Conversation,
            handle: *mut *mut Handle,
        ) -> c_int;
        pub fn pam_end(handle: *mut Handle, status: c_int) -> c_int;
        pub fn pam_authenticate(handle: *mut Handle, flags: c_int) -> c_int;
        pub fn pam_acct_mgmt(handle: *mut Handle, flags: c_int) -> c_int;
        pub fn pam_setcred(handle: *mut Handle, flags: c_int) -> c_int;
        pub fn pam_open_session(handle: *mut Handle, flags: c_int) -> c_int;
        pub fn pam_close_session(handle: *mut Handle, flags: c_int) -> c_int;
        pub fn pam_putenv(handle: *mut Handle, name_value: *const c_char) -> c_int;
        pub fn pam_getenvlist(handle: *mut Handle) -> *mut *mut c_char;
        pub fn pam_get_item(
            handle: *mut Handle,
            item_type: c_int,
            item: *mut *const c_void,
        ) -> c_int;
        pub fn pam_strerror(handle: *mut Handle, errnum: c_int) -> *const c_char;
    }
}

/// Desktop a user session runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desktop {
    /// Headless sway, read through its wlroots protocols.
    Sway,
    /// GNOME Shell on its own socket and session bus, read through its
    /// ScreenCast and RemoteDesktop services.
    Gnome,
    /// Headless KWin (virtual backend) with a Plasma shell, read through its
    /// zkde_screencast stream, driven through org_kde_kwin_fake_input.
    Kde,
    /// Xvfb display with an X11 desktop (XFCE, MATE, LXDE...), read through
    /// MIT-SHM/XDamage, driven through XTest.
    X11,
}

/// Environment of a headless sway session.
const WLROOTS_ENV: [(&str, &str); 3] = [
    ("WLR_BACKENDS", "headless"),
    ("WLR_RENDERER", "pixman"),
    ("LIBSEAT_BACKEND", "noop"),
];
/// Where gnome-session finds the session files it can start.
pub const GNOME_SESSIONS_DIR: &str = "/usr/share/gnome-session/sessions";
/// Longest wait for logind to make a new GNOME session the display of its user.
const DISPLAY_WAIT: Duration = Duration::from_secs(15);
/// Longest single `loginctl` query while that wait runs.
const DISPLAY_PROBE_WAIT: Duration = Duration::from_secs(5);
/// Shortest query worth starting while that wait runs: less than this is left to the
/// deadline.
const DISPLAY_MIN_PROBE: Duration = Duration::from_millis(100);
/// Environment of a gnome-session GNOME session on the Wayland backend, for the
/// `ubuntu` session: the desktop is `ubuntu:GNOME`. `XDG_DATA_DIRS` is not here:
/// it is built from the PAM value by `merged_data_dirs`.
const GNOME_ENV: [(&str, &str); 6] = [
    ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME"),
    ("XDG_SESSION_DESKTOP", "ubuntu"),
    ("DESKTOP_SESSION", "ubuntu"),
    ("XDG_SESSION_TYPE", "wayland"),
    ("GDK_BACKEND", "wayland"),
    ("XDG_MENU_PREFIX", "gnome-"),
];
/// The same environment for the `gnome` session, which Debian installs instead.
const GNOME_ENV_DEBIAN: [(&str, &str); 6] = [
    ("XDG_CURRENT_DESKTOP", "GNOME"),
    ("XDG_SESSION_DESKTOP", "gnome"),
    ("DESKTOP_SESSION", "gnome"),
    ("XDG_SESSION_TYPE", "wayland"),
    ("GDK_BACKEND", "wayland"),
    ("XDG_MENU_PREFIX", "gnome-"),
];

/// The session gnome-session starts on this host: Ubuntu's `ubuntu` session when its
/// session file is installed, Debian's `gnome` session when only that one is.
/// Ubuntu's file lists the GNOME Shell components of Ubuntu's desktop.
#[must_use]
pub fn gnome_session_name(sessions_dir: &Path) -> &'static str {
    let installed = |name: &str| sessions_dir.join(format!("{name}.session")).exists();
    if !installed("ubuntu") && installed("gnome") {
        "gnome"
    } else {
        "ubuntu"
    }
}

/// The `--session=` flag of this host's GNOME session.
fn gnome_session_flag() -> &'static str {
    match gnome_session_name(Path::new(GNOME_SESSIONS_DIR)) {
        "gnome" => "--session=gnome",
        _ => "--session=ubuntu",
    }
}

/// Environment of this host's GNOME session, see [`gnome_session_name`].
fn gnome_env() -> &'static [(&'static str, &'static str)] {
    match gnome_session_name(Path::new(GNOME_SESSIONS_DIR)) {
        "gnome" => &GNOME_ENV_DEBIAN,
        _ => &GNOME_ENV,
    }
}
/// Prefix of the name of the socket KWin listens on. Each session adds its own
/// marker, so no two sessions share a name.
const KWIN_SOCKET_PREFIX: &str = "kwin-urp";
/// Environment of a headless KWin session. `XDG_MENU_PREFIX` is not cosmetic:
/// without it KService hides every application, KWin finds no desktop file for
/// the session agent and keeps its screencast/fake-input interfaces private.
/// `KWIN_COMPOSE` selects QPainter: a headless session usually has no GPU node.
/// `XDG_DATA_DIRS` is not here: it is built from the PAM value by
/// `merged_data_dirs`.
const KDE_ENV: [(&str, &str); 7] = [
    ("XDG_CURRENT_DESKTOP", "KDE"),
    ("XDG_SESSION_DESKTOP", "KDE"),
    ("XDG_SESSION_TYPE", "wayland"),
    ("XDG_MENU_PREFIX", "plasma-"),
    ("QT_QPA_PLATFORM", "wayland"),
    ("KDE_SESSION_VERSION", "6"),
    ("KWIN_COMPOSE", "O2"),
];
/// Environment of the Xvfb server. The X desktop's own components get theirs
/// from the runner; the server itself only needs the session type marker.
const X11_ENV: [(&str, &str); 1] = [("XDG_SESSION_TYPE", "x11")];
/// First display number tried for a session's Xvfb; low numbers belong to
/// consoles and display managers.
const X11_DISPLAY_BASE: u32 = 99;
/// Freedesktop data dirs of a session when PAM sets none.
const DEFAULT_DATA_DIRS: &str = "/usr/local/share:/usr/share";
/// Data dir prepended to the private session bus's `XDG_DATA_DIRS`: service
/// files the runner deploys under it shadow the system ones for everything
/// activated on that bus (e.g. `org.freedesktop.secrets`, which has no
/// keyring to talk to in a headless session and stalled activations on it).
pub const DBUS_SHADOW_DIR: &str = "/usr/share/uds-rp";
/// Where snapd exports the desktop files of snap applications.
const SNAP_DESKTOP_DIR: &str = "/var/lib/snapd/desktop";

/// `XDG_DATA_DIRS` of a session: the value PAM set, or the defaults, with the snap
/// desktop directory appended when it is missing.
fn merged_data_dirs(configured: Option<&str>) -> String {
    let base = match configured {
        Some(dirs) if !dirs.is_empty() => dirs,
        _ => DEFAULT_DATA_DIRS,
    };
    if base.split(':').any(|dir| dir == SNAP_DESKTOP_DIR) {
        base.to_string()
    } else {
        format!("{base}:{SNAP_DESKTOP_DIR}")
    }
}

/// PAM modules may rename the account. A session is only opened for the account
/// that was asked for.
fn ensure_account(requested: &str, authenticated: &str) -> Result<()> {
    if authenticated != requested {
        bail!("PAM authenticated {authenticated}, not the requested account {requested}");
    }
    Ok(())
}

impl Desktop {
    /// Compositor binary used when the caller names none.
    #[must_use]
    pub fn default_compositor(self) -> &'static str {
        match self {
            Self::Sway => "/usr/bin/sway",
            Self::Gnome => "/usr/bin/gnome-session",
            Self::Kde => "/usr/bin/kwin_wayland",
            Self::X11 => "/usr/bin/Xvfb",
        }
    }

    /// `--source` the session agent reads this desktop with.
    #[must_use]
    pub fn agent_source(self) -> &'static str {
        match self {
            Self::Sway => "wayland-headless",
            Self::Gnome => "mutter",
            Self::Kde => "kwin",
            Self::X11 => "x11",
        }
    }

    /// Arguments for the compositor. Sway reads its config file when one is
    /// given. GNOME runs its session through gnome-session, which names the
    /// socket itself. KWin listens on `socket`, a name the caller makes unique
    /// with [`unique_socket_name`].
    #[must_use]
    pub fn compositor_args<'a>(
        self,
        config: Option<&'a str>,
        socket: Option<&'a str>,
    ) -> Vec<&'a str> {
        match (self, config) {
            (Self::Sway, Some(path)) => vec!["--config", path],
            (Self::Sway, None) => Vec::new(),
            (Self::Gnome, _) => vec![gnome_session_flag()],
            // --virtual alone defaults the headless output to 1024x768; pin
            // the same 1920x1080 the X11 path uses so the aspect matches.
            (Self::Kde, _) => vec![
                "--virtual",
                "--width",
                "1920",
                "--height",
                "1080",
                "-s",
                socket.unwrap_or(KWIN_SOCKET_PREFIX),
            ],
            // For X11 `socket` carries the display name (":99"); DAMAGE, XTEST
            // and MIT-SHM are static Xvfb extensions, always on. Without
            // -noreset Xvfb regenerates whenever its last client leaves, which
            // drops the keymap the runner applies before the desktop connects.
            (Self::X11, _) => vec![
                socket.unwrap_or(":99"),
                "-screen",
                "0",
                "1920x1080x24",
                "-nolisten",
                "tcp",
                "-noreset",
            ],
        }
    }

    /// Environment of the compositor, on top of the PAM environment.
    #[must_use]
    pub fn compositor_env(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Sway => &WLROOTS_ENV,
            Self::Gnome => gnome_env(),
            Self::Kde => &KDE_ENV,
            Self::X11 => &X11_ENV,
        }
    }

    /// Whether the session gets a private session bus. KWin, the X desktops and
    /// their services talk over it, and the agent reaches them through it. GNOME
    /// runs on the user's own bus instead, where its session manager lives.
    #[must_use]
    pub fn needs_session_bus(self) -> bool {
        matches!(self, Self::Kde | Self::X11)
    }

    /// Prefix of the compositor's socket name, for a desktop that listens on a
    /// name of its own. `None` takes the first new `wayland-N` socket, which is how
    /// sway and gnome-session name theirs.
    #[must_use]
    pub fn socket_prefix(self) -> Option<&'static str> {
        match self {
            Self::Sway | Self::X11 | Self::Gnome => None,
            Self::Kde => Some(KWIN_SOCKET_PREFIX),
        }
    }
}

/// First X display number nobody listens on: neither a lock file nor a socket
/// of an earlier server. Sessions start at [`X11_DISPLAY_BASE`].
#[must_use]
pub fn free_x11_display() -> Option<u32> {
    (X11_DISPLAY_BASE..X11_DISPLAY_BASE + 100).find(|number| {
        !Path::new(&format!("/tmp/.X{number}-lock")).exists()
            && !Path::new(&format!("/tmp/.X11-unix/X{number}")).exists()
    })
}

/// A socket name no earlier session used: `prefix` and this session's marker.
#[must_use]
pub fn unique_socket_name(prefix: &str) -> String {
    format!("{prefix}-{}", session_marker())
}

/// What the agent needs to start a user session.
pub struct SessionRequest<'a> {
    /// Account to log in.
    pub user: &'a str,
    /// Password of `user`, from the connection ticket.
    pub password: &'a str,
    /// Compositor binary, run as `user`.
    pub compositor: &'a Path,
    /// Arguments for the compositor.
    pub compositor_args: &'a [&'a str],
    /// Desktop the compositor serves. GNOME gets the snap desktop directory in its
    /// data dirs.
    pub desktop: Desktop,
    /// Environment for the compositor, on top of the PAM environment.
    pub compositor_env: &'a [(&'a str, &'a str)],
    /// How long the compositor may take to create its Wayland socket.
    pub socket_timeout: Duration,
    /// Starts a private session bus for the compositor. The address goes to the
    /// compositor and to the session agent as `DBUS_SESSION_BUS_ADDRESS`.
    pub session_bus: bool,
    /// Name of the compositor's Wayland socket, unique to this session. `None`
    /// takes the first new `wayland-N` socket instead.
    pub socket_name: Option<&'a str>,
}

/// A logged-in user with a running headless compositor.
pub struct UserSession {
    compositor: Child,
    socket: PathBuf,
    marker: String,
    bus_address: Option<String>,
    uid: u32,
    gid: u32,
    /// Ended with the session, and reaped, by its own `Drop`.
    _bus: Option<SessionBus>,
    /// The GNOME session: it ends through GNOME's own logout.
    gnome: Option<GnomeSession>,
    /// Held for its `Drop`: it closes the logind session.
    _pam: PamSessionHolder,
}

impl UserSession {
    /// Authenticates, opens the session and starts the compositor as the user.
    /// Returns once the compositor has created its Wayland socket.
    #[allow(clippy::too_many_lines)] // one arm per desktop environment grew it past the limit
    pub fn start(request: &SessionRequest<'_>) -> Result<Self> {
        let session_type = (request.desktop == Desktop::Gnome).then_some("wayland");
        let mut pam = PamSessionHolder::open(request.user, request.password, session_type)?;
        let pam_env = pam.take_environment();
        let marker = session_marker();

        let account = Account::lookup(request.user)?;
        // The path comes from the account, not from PAM's environment: this code
        // reads that directory as root.
        let runtime_dir = PathBuf::from(format!("/run/user/{}", account.uid));
        check_runtime_dir(&runtime_dir, account.uid)?;
        if request.desktop == Desktop::Gnome {
            let session = pam_env
                .iter()
                .find(|(key, value)| key == "XDG_SESSION_ID" && !value.is_empty())
                .map(|(_, value)| value.as_str())
                .context("PAM gave no session id to the GNOME session")?;
            wait_until_display(request.user, session)?;
        }
        if matches!(request.desktop, Desktop::Kde | Desktop::X11) {
            ensure_pipewire(&account, &runtime_dir);
            ensure_audio_sink(&account, &runtime_dir);
        }
        let before = wayland_sockets(&runtime_dir)?;
        let (bus, bus_address) = if request.session_bus {
            let socket_name = format!("{SESSION_BUS_SOCKET}-{marker}");
            let (daemon, address) = spawn_session_bus(
                &runtime_dir,
                &socket_name,
                &account,
                request.user,
                &pam_env,
                &marker,
            )?;
            let bus = SessionBus {
                daemon,
                marker: marker.clone(),
            };
            (Some(bus), Some(address))
        } else if request.desktop == Desktop::Gnome {
            (
                None,
                Some(format!("unix:path={}/bus", runtime_dir.display())),
            )
        } else {
            (None, None)
        };

        let data_dirs = matches!(request.desktop, Desktop::Gnome | Desktop::Kde).then(|| {
            merged_data_dirs(
                pam_env
                    .iter()
                    .find(|(key, _)| key.as_str() == "XDG_DATA_DIRS")
                    .map(|(_, value)| value.as_str()),
            )
        });
        // GTK applications (gnome-terminal-server included) refuse to run
        // under a non-UTF-8 locale, and PAM rarely sets one in headless
        // sessions: default to C.UTF-8 unless the account already names a
        // locale. Published to the bus as well (see publish_activation_env).
        let locale = pam_env
            .iter()
            .find(|(key, _)| key == "LANG" || key == "LC_ALL")
            .map_or_else(|| "C.UTF-8".to_string(), |(_, value)| value.clone());
        let mut command = Command::new(request.compositor);
        command
            .args(request.compositor_args)
            .env_clear()
            .envs(pam_env)
            .env("LANG", &locale);
        // Set before compositor_env, so an explicit XDG_DATA_DIRS there still wins.
        if let Some(dirs) = &data_dirs {
            command.env("XDG_DATA_DIRS", dirs);
        }
        command
            .envs(request.compositor_env.iter().copied())
            .env("HOME", &account.home)
            .env("USER", request.user)
            .env("LOGNAME", request.user)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .current_dir(&account.home)
            .stdin(Stdio::null());
        if let Some(address) = &bus_address {
            command.env("DBUS_SESSION_BUS_ADDRESS", address);
        }
        // A marker in GNOME's environment would reach the user's systemd manager and
        // every unit it starts. A GNOME session needs none: it ends through GNOME's logout.
        if request.desktop != Desktop::Gnome {
            command.env(SESSION_MARKER, &marker);
        }
        let identity = account.identity()?;
        let gnome = match (request.desktop, &bus_address) {
            (Desktop::Gnome, Some(address)) => Some(GnomeSession {
                identity: identity.clone(),
                runtime_dir: runtime_dir.clone(),
                bus_address: address.clone(),
            }),
            _ => None,
        };
        // SAFETY: the closure runs in the forked child before exec and only calls
        // libc identity functions with values prepared before the fork.
        unsafe {
            command.pre_exec(move || identity.become_user());
        }
        let mut compositor = command
            .spawn()
            .with_context(|| format!("cannot start {}", request.compositor.display()))?;
        let socket = match request.socket_name {
            Some(name) => {
                wait_for_named_socket(&runtime_dir, name, request.socket_timeout, &mut compositor)
            }
            None => wait_for_new_socket(
                &runtime_dir,
                &before,
                request.socket_timeout,
                &mut compositor,
            ),
        };
        let socket = match socket {
            Ok(socket) => socket,
            Err(e) => {
                match &gnome {
                    Some(session) => end_gnome_session(&mut compositor, || session.log_out()),
                    None => end_session(&mut compositor, &marker),
                }
                return Err(e);
            }
        };
        debug!(user = request.user, socket = %socket.display(), "headless session ready");
        if let (true, Some(address)) = (request.session_bus, &bus_address) {
            publish_activation_env(
                &account,
                &socket,
                &runtime_dir,
                request.compositor_env,
                &locale,
                address,
            );
        }
        Ok(Self {
            compositor,
            socket,
            marker,
            bus_address,
            uid: account.uid,
            gid: account.gid,
            _bus: bus,
            gnome,
            _pam: pam,
        })
    }

    /// Address of the session's private bus, when the session has one.
    #[must_use]
    pub fn bus_address(&self) -> Option<&str> {
        self.bus_address.as_deref()
    }

    /// Uid and gid of the account the session runs as.
    #[must_use]
    pub fn ids(&self) -> (u32, u32) {
        (self.uid, self.gid)
    }

    /// Tag the session's processes carry in [`SESSION_MARKER`]. Processes the
    /// runner spawns into the session itself (a Plasma shell, say) take it in
    /// their environment so the session reaper finds them.
    #[must_use]
    pub fn marker(&self) -> &str {
        &self.marker
    }

    /// Wayland socket of the compositor, under the user's runtime directory.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Blocks until the compositor exits.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.compositor.wait()
    }

    /// Whether the compositor has exited, without blocking.
    pub fn compositor_exited(&mut self) -> io::Result<bool> {
        Ok(self.compositor.try_wait()?.is_some())
    }
}

impl Drop for UserSession {
    fn drop(&mut self) {
        match &self.gnome {
            Some(session) => end_gnome_session(&mut self.compositor, || session.log_out()),
            None => end_session(&mut self.compositor, &self.marker),
        }
    }
}

/// Private session bus of a session. Dropping it ends the daemon and reaps it,
/// also when the session fails before its compositor starts.
struct SessionBus {
    daemon: Child,
    marker: String,
}

impl Drop for SessionBus {
    fn drop(&mut self) {
        end_marked(&self.marker);
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

/// The GNOME session of an account. Its identity and bus are read when the session
/// starts, so ending the session looks up no account: name lookups go through NSS,
/// which can block.
struct GnomeSession {
    identity: Identity,
    runtime_dir: PathBuf,
    bus_address: String,
}

impl GnomeSession {
    /// Runs `busctl --user` as the user, on the session's bus, bounded by a timeout.
    /// `--auto-start=no` keeps busctl from starting a session manager.
    fn busctl(&self, args: &[&str]) -> io::Result<Output> {
        let identity = self.identity.clone();
        let mut command = Command::new("/usr/bin/timeout");
        command
            .args([
                "-k",
                "1",
                "15",
                "/usr/bin/busctl",
                "--user",
                "--auto-start=no",
            ])
            .args(args)
            .env_clear()
            .env("PATH", SESSION_PATH)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("DBUS_SESSION_BUS_ADDRESS", &self.bus_address)
            .stdin(Stdio::null());
        // SAFETY: the closure runs in the forked child before exec and only calls
        // libc identity functions with values prepared before the fork.
        unsafe {
            command.pre_exec(move || identity.become_user());
        }
        command.output()
    }

    /// Whether a session manager owns its bus name.
    fn manager_present(&self) -> bool {
        match self.busctl(&[
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            "s",
            "org.gnome.SessionManager",
        ]) {
            Ok(output) if output.status.success() => {
                String::from_utf8_lossy(&output.stdout).trim() == "b true"
            }
            Ok(output) => {
                warn!(
                    status = %output.status,
                    stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                    "cannot ask the bus whether GNOME's session manager runs"
                );
                false
            }
            Err(err) => {
                warn!(error = %err, "cannot ask the bus whether GNOME's session manager runs");
                false
            }
        }
    }

    /// Asks GNOME to log the session out, as its own Log Out does; forced, so no
    /// inhibitor waits for an answer. Returns whether GNOME took the request. Without a
    /// session manager there is nothing to log out, which is not a failure.
    fn log_out(&self) -> bool {
        if !self.manager_present() {
            return false;
        }
        match self.busctl(&[
            "call",
            "org.gnome.SessionManager",
            "/org/gnome/SessionManager",
            "org.gnome.SessionManager",
            "Logout",
            "u",
            "2",
        ]) {
            Ok(output) if output.status.success() => true,
            Ok(output) => {
                warn!(
                    status = %output.status,
                    stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                    "cannot ask GNOME to log the session out"
                );
                false
            }
            Err(err) => {
                warn!(error = %err, "cannot ask GNOME to log the session out");
                false
            }
        }
    }
}

/// Ends a GNOME session. GNOME is asked to log out even when the compositor has
/// already exited, because a session manager can outlive its compositor. The
/// compositor is waited for only while the request is taken, and stopped if it
/// outlives that. The processes it started before are killed afterwards.
fn end_gnome_session(compositor: &mut Child, log_out: impl FnOnce() -> bool) {
    let alive = matches!(compositor.try_wait(), Ok(None));
    let started = if alive {
        libc::pid_t::try_from(compositor.id())
            .map(tree_victims)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let requested = log_out();
    if alive && requested {
        let deadline = Instant::now() + COMPOSITOR_STOP_TIMEOUT;
        while Instant::now() < deadline && matches!(compositor.try_wait(), Ok(None)) {
            thread::sleep(Duration::from_millis(50));
        }
    }
    stop_compositor(compositor);
    for victim in &started {
        victim.signal(libc::SIGKILL);
    }
}

/// Waits until logind makes `session` the display of `user`. gnome-session and
/// GNOME Shell look the session up as soon as they start, and a session still
/// being set up is not found yet. Each query runs for no longer than what is left
/// of the wait, so the wait ends at its deadline (a fifth of a second of slack at most).
fn wait_until_display(user: &str, session: &str) -> Result<()> {
    let deadline = Instant::now() + DISPLAY_WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left < DISPLAY_MIN_PROBE {
            bail!("logind did not make session {session} the display of {user}");
        }
        let probe = format!("{:.3}", left.min(DISPLAY_PROBE_WAIT).as_secs_f64());
        let output = Command::new("/usr/bin/timeout")
            .args([
                "-k",
                "0.2",
                probe.as_str(),
                "/usr/bin/loginctl",
                "show-user",
                user,
                "--property=Display",
                "--value",
            ])
            .output()
            .context("cannot ask logind for the display of the user")?;
        if !output.status.success() {
            bail!(
                "logind refused to name the display of {user}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        if names_session(&String::from_utf8_lossy(&output.stdout), session) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Whether the output of `loginctl show-user --property=Display --value` is `session`.
fn names_session(loginctl_output: &str, session: &str) -> bool {
    loginctl_output.trim() == session
}

/// Owned PAM transaction. Closes the session and ends the transaction on drop.
/// The password and the conversation struct stay boxed here because libpam keeps
/// pointers to them for the whole transaction.
struct PamLogin {
    handle: *mut libpam::Handle,
    _conversation: Box<libpam::Conversation>,
    _password: Box<CString>,
    session_open: bool,
}

impl PamLogin {
    fn start(user: &str, password: &str) -> Result<Self> {
        let service = CString::new(PAM_SERVICE).expect("static service name has no NUL");
        let user = CString::new(user).context("the user name has a NUL byte")?;
        let password = Box::new(CString::new(password).context("the password has a NUL byte")?);
        let conversation = Box::new(libpam::Conversation {
            conv: Some(answer_with_password),
            appdata_ptr: ptr::from_ref::<CString>(&password)
                .cast_mut()
                .cast::<c_void>(),
        });
        let mut handle = ptr::null_mut();
        // SAFETY: the strings and the conversation outlive the call; libpam copies
        // the conversation struct and keeps `appdata_ptr`, which `password` backs
        // for the lifetime of this struct.
        let code = unsafe {
            libpam::pam_start(
                service.as_ptr(),
                user.as_ptr(),
                ptr::from_ref(&*conversation),
                ptr::from_mut(&mut handle),
            )
        };
        if code != libpam::PAM_SUCCESS || handle.is_null() {
            bail!("pam_start failed with code {code}");
        }
        Ok(Self {
            handle,
            _conversation: conversation,
            _password: password,
            session_open: false,
        })
    }

    fn authenticate(&mut self) -> Result<()> {
        // SAFETY: `handle` is a live transaction from pam_start.
        let code = unsafe { libpam::pam_authenticate(self.handle, 0) };
        self.check(code, "pam_authenticate")?;
        // SAFETY: as above.
        let code = unsafe { libpam::pam_acct_mgmt(self.handle, 0) };
        self.check(code, "pam_acct_mgmt")
    }

    /// Adds a `NAME=value` entry to the PAM environment. pam_systemd reads the
    /// session type and class from it when the session opens.
    fn put_env(&mut self, assignment: &str) -> Result<()> {
        let assignment =
            CString::new(assignment).context("PAM environment entry has a NUL byte")?;
        // SAFETY: `handle` is live; libpam copies the string before returning.
        let code = unsafe { libpam::pam_putenv(self.handle, assignment.as_ptr()) };
        self.check(code, "pam_putenv")
    }

    fn open_session(&mut self, user: &str) -> Result<()> {
        // SAFETY: as above.
        let code = unsafe { libpam::pam_setcred(self.handle, libpam::PAM_ESTABLISH_CRED) };
        self.check(code, "pam_setcred")?;
        ensure_account(user, &self.authenticated_user()?)?;
        // SAFETY: as above.
        let code = unsafe { libpam::pam_open_session(self.handle, 0) };
        self.check(code, "pam_open_session")?;
        self.session_open = true;
        Ok(())
    }

    /// The account name PAM holds once its modules ran. They may change the name
    /// the transaction started with.
    fn authenticated_user(&self) -> Result<String> {
        let mut item: *const c_void = ptr::null();
        // SAFETY: `handle` is live. For PAM_USER the item is a NUL-terminated name
        // that the handle owns until pam_end.
        let code = unsafe {
            libpam::pam_get_item(self.handle, libpam::PAM_USER, ptr::from_mut(&mut item))
        };
        self.check(code, "pam_get_item")?;
        if item.is_null() {
            bail!("PAM returned no user name");
        }
        // SAFETY: as above.
        let name = unsafe { CStr::from_ptr(item.cast::<c_char>()) };
        Ok(name.to_string_lossy().into_owned())
    }

    /// Environment set by the PAM modules (XDG_SESSION_ID, XDG_RUNTIME_DIR, ...).
    fn environment(&mut self) -> Vec<(String, String)> {
        // SAFETY: `handle` is live; the returned list is NULL-terminated and owned by us.
        let list = unsafe { libpam::pam_getenvlist(self.handle) };
        let mut pairs = Vec::new();
        if list.is_null() {
            return pairs;
        }
        let mut cursor = list;
        // SAFETY: the list has one entry per variable and a final NULL; each entry
        // is a malloc'd "KEY=VALUE" string that we free once copied.
        unsafe {
            while !(*cursor).is_null() {
                let entry = CStr::from_ptr(*cursor).to_string_lossy().into_owned();
                if let Some((key, value)) = entry.split_once('=') {
                    pairs.push((key.to_owned(), value.to_owned()));
                }
                libc::free((*cursor).cast());
                cursor = cursor.add(1);
            }
            libc::free(list.cast());
        }
        pairs
    }

    fn check(&self, code: c_int, what: &str) -> Result<()> {
        if code == libpam::PAM_SUCCESS {
            return Ok(());
        }
        // SAFETY: `handle` is live; pam_strerror returns a static description.
        let text = unsafe {
            let message = libpam::pam_strerror(self.handle, code);
            if message.is_null() {
                format!("code {code}")
            } else {
                CStr::from_ptr(message).to_string_lossy().into_owned()
            }
        };
        bail!("{what} failed: {text}")
    }
}

/// Argument that makes the binary a PAM session holder: see [`serve_pam_session`].
const PAM_SESSION_ARG: &str = "--pam-session";

/// Runs the PAM session holder when the arguments ask for one, and returns its exit
/// code. The leader of a logind session is the process that opened it, and logind
/// refuses to open a session for a leader it still knows, even after the session
/// closed. The runner therefore opens no session itself: each login gets a helper
/// process, which closes the session and exits when the runner closes its stdin.
#[must_use]
pub fn serve_pam_session(args: &[String]) -> Option<ExitCode> {
    let [_, flag, user, session_type] = args else {
        return None;
    };
    if flag.as_str() != PAM_SESSION_ARG {
        return None;
    }
    let session_type = (session_type.as_str() != "-").then_some(session_type.as_str());
    let Ok(mut report) = take_report_channel() else {
        return Some(ExitCode::FAILURE);
    };
    Some(match hold_pam_session(user, session_type, &mut report) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let reason = format!("{err:#}").replace('\n', " ");
            let _ = writeln!(report, "ERR {reason}");
            ExitCode::FAILURE
        }
    })
}

/// The report channel: a duplicate of the stdout pipe the runner reads. Stdout
/// itself goes to stderr, so output that PAM modules print cannot reach the report.
fn take_report_channel() -> io::Result<fs::File> {
    // SAFETY: duplicates and redirects this process's own standard descriptors.
    unsafe {
        let report = libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 0);
        if report < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fs::File::from_raw_fd(report))
    }
}

/// Largest password the runner may send, in bytes.
const PASSWORD_LIMIT: u64 = 4096;
/// How long the runner waits for a helper's environment report. The runner serves
/// one connection at a time, so this bounds every login.
const HELPER_REPORT_WAIT: Duration = Duration::from_secs(60);
/// How long a helper gets to close its session once its stdin has closed, and to
/// exit after a failed login, before it is killed.
const HELPER_CLOSE_WAIT: Duration = Duration::from_secs(15);

/// Reads the password the runner sends: its bytes, then a NUL. A password cannot
/// hold a NUL, so the terminator is never ambiguous, and nothing is trimmed.
fn read_password(input: &mut impl BufRead) -> Result<String> {
    let mut bytes = Vec::new();
    input
        .take(PASSWORD_LIMIT + 1)
        .read_until(0, &mut bytes)
        .context("cannot read the password")?;
    if bytes.last() != Some(&0) {
        bail!("the password was not sent in full");
    }
    bytes.pop();
    String::from_utf8(bytes).context("the password is not UTF-8")
}

/// Whether a PAM environment entry fits the report: a name without `=`, blanks or
/// line breaks, and a value without a line break.
fn report_entry_is_valid(key: &str, value: &str) -> bool {
    !key.is_empty()
        && !key.contains(|c: char| c == '=' || c.is_whitespace())
        && !value.contains('\n')
}

/// Authenticates, opens the session, reports its environment and holds the
/// session until stdin closes.
fn hold_pam_session(user: &str, session_type: Option<&str>, report: &mut fs::File) -> Result<()> {
    let password = read_password(&mut io::stdin().lock())?;
    let mut pam = PamLogin::start(user, &password)?;
    pam.authenticate()?;
    ensure_account(user, &pam.authenticated_user()?)?;
    if let Some(kind) = session_type {
        pam.put_env(&format!("XDG_SESSION_TYPE={kind}"))?;
    }
    pam.open_session(user)?;
    ensure_account(user, &pam.authenticated_user()?)?;
    for (key, value) in pam.environment() {
        if !report_entry_is_valid(&key, &value) {
            bail!("PAM set an environment entry the report cannot carry: {key:?}");
        }
        writeln!(report, "{key}={value}")?;
    }
    writeln!(report)?;
    report.flush()?;
    io::copy(&mut io::stdin().lock(), &mut io::sink()).context("waiting for the runner")?;
    Ok(())
}

/// A PAM session held by its own helper process (see [`serve_pam_session`]).
/// Dropping it closes the session.
struct PamSessionHolder {
    helper: Child,
    stdin: Option<ChildStdin>,
    environment: Vec<(String, String)>,
}

impl PamSessionHolder {
    /// Starts the helper, gives it the password and reads the environment of the
    /// session it opened.
    fn open(user: &str, password: &str, session_type: Option<&str>) -> Result<Self> {
        if password.contains('\0') {
            bail!("the password holds a NUL byte");
        }
        if password.len() as u64 > PASSWORD_LIMIT {
            bail!("the password is longer than {PASSWORD_LIMIT} bytes");
        }
        let program = std::env::current_exe().context("cannot find the runner binary")?;
        let mut helper = Command::new(program)
            .arg(PAM_SESSION_ARG)
            .arg(user)
            .arg(session_type.unwrap_or("-"))
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .context("cannot start the PAM session helper")?;
        let (Some(stdin), Some(stdout)) = (helper.stdin.take(), helper.stdout.take()) else {
            reap_helper(&mut helper, Duration::ZERO);
            bail!("the PAM session helper has no stdin or stdout");
        };
        match exchange_with_helper(stdin, stdout, password.to_owned(), HELPER_REPORT_WAIT) {
            Ok((stdin, environment)) => Ok(Self {
                helper,
                stdin: Some(stdin),
                environment,
            }),
            Err(err) => {
                reap_helper(&mut helper, HELPER_CLOSE_WAIT);
                Err(err)
            }
        }
    }

    /// The environment PAM set for the session. Taking it leaves the holder empty.
    fn take_environment(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.environment)
    }
}

/// Sends the password to the helper, then waits for its report. The exchange runs on
/// a thread that owns the helper's stdin, so the wait is bounded as a whole, the
/// write included. After a timeout the thread keeps reading: once the report or an
/// error arrives it drops stdin, which lets the helper close its session.
fn exchange_with_helper(
    stdin: ChildStdin,
    stdout: ChildStdout,
    password: String,
    report_wait: Duration,
) -> Result<(ChildStdin, Vec<(String, String)>)> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut stdin = stdin;
        let exchanged = send_password(&mut stdin, &password)
            .and_then(|()| read_environment_report(BufReader::new(stdout)));
        let _ = sender.send(exchanged.map(|environment| (stdin, environment)));
    });
    match receiver.recv_timeout(report_wait) {
        Ok(exchanged) => exchanged,
        Err(RecvTimeoutError::Timeout) => bail!("the PAM session helper did not report in time"),
        Err(RecvTimeoutError::Disconnected) => {
            bail!("the PAM session helper stopped without reporting")
        }
    }
}

/// Writes the password and its NUL terminator, which the helper reads up to.
fn send_password(stdin: &mut ChildStdin, password: &str) -> Result<()> {
    stdin
        .write_all(password.as_bytes())
        .and_then(|()| stdin.write_all(&[0]))
        .and_then(|()| stdin.flush())
        .context("cannot send the password to the PAM session helper")
}

/// Reads the helper's report: `KEY=value` lines ended by an empty line, or an
/// `ERR` line with the reason it could not open the session.
fn read_environment_report(mut reader: impl BufRead) -> Result<Vec<(String, String)>> {
    let mut environment = Vec::new();
    loop {
        let mut line = String::new();
        if reader
            .read_line(&mut line)
            .context("cannot read the PAM session report")?
            == 0
        {
            bail!("the PAM session helper ended without a report");
        }
        let line = line
            .strip_suffix('\n')
            .context("the PAM session report ended mid-line")?;
        if let Some(reason) = line.strip_prefix("ERR ") {
            bail!("{reason}");
        }
        if line.is_empty() {
            return Ok(environment);
        }
        let (key, value) = line
            .split_once('=')
            .context("malformed PAM environment entry")?;
        environment.push((key.to_string(), value.to_string()));
    }
}

impl Drop for PamSessionHolder {
    fn drop(&mut self) {
        // Closing stdin is what ends the session: the helper closes it and exits.
        drop(self.stdin.take());
        reap_helper(&mut self.helper, HELPER_CLOSE_WAIT);
    }
}

/// Waits up to `patience` for the helper to exit, then kills it and reaps it, with the
/// processes below it: the PAM modules it ran included. Those that moved to a session
/// of their own (pam_exec calls setsid) are found through its tree; the rest through
/// its process group (see `open`).
fn reap_helper(helper: &mut Child, patience: Duration) {
    let deadline = Instant::now() + patience;
    loop {
        match helper.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => break,
            // Without its status the helper may already be reaped, and its pid reused:
            // nothing is signalled then.
            Err(err) => {
                warn!(error = %err, "cannot check the PAM session helper");
                return;
            }
        }
    }
    // Taken while the helper lives: once it is dead, its children are reparented.
    if let Ok(pid) = libc::pid_t::try_from(helper.id()) {
        for victim in tree_victims(pid) {
            victim.signal(libc::SIGKILL);
        }
    }
    kill_helper_group(helper.id());
    if let Err(err) = helper.kill() {
        warn!(error = %err, "cannot kill the PAM session helper");
    }
    if let Err(err) = helper.wait() {
        warn!(error = %err, "cannot reap the PAM session helper");
    }
}

/// SIGKILL to the process group of a helper that is not reaped yet, so its group id
/// still names that group and cannot have been reused by another process.
fn kill_helper_group(pid: u32) {
    let Ok(group) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: the group is the helper's own, and the helper has not been reaped, so
    // the group id still names it.
    unsafe {
        libc::killpg(group, libc::SIGKILL);
    }
}

impl Drop for PamLogin {
    fn drop(&mut self) {
        if self.session_open {
            // SAFETY: the session was opened on this live handle.
            let code = unsafe { libpam::pam_close_session(self.handle, 0) };
            if let Err(err) = self.check(code, "pam_close_session") {
                // The report was already read: stderr, which reaches the runner's
                // journal, is the only way out left.
                eprintln!("{err:#}");
            }
        }
        // SAFETY: `handle` is live until pam_end below.
        let credentials = unsafe { libpam::pam_setcred(self.handle, libpam::PAM_DELETE_CRED) };
        // SAFETY: last use of `handle`.
        unsafe {
            libpam::pam_end(self.handle, credentials);
        }
    }
}

/// PAM conversation that answers every echo-off prompt with the password and
/// nothing else. Responses are allocated with `calloc`/`strdup` because libpam
/// frees them.
unsafe extern "C" fn answer_with_password(
    count: c_int,
    messages: *mut *const libpam::Message,
    responses: *mut *mut libpam::Response,
    appdata: *mut c_void,
) -> c_int {
    let Ok(count) = usize::try_from(count) else {
        return libpam::PAM_BUF_ERR;
    };
    // SAFETY: libpam passes `count` message pointers, and `appdata` is the
    // `CString` that `PamLogin` keeps alive for the whole transaction.
    unsafe {
        let replies =
            libc::calloc(count, std::mem::size_of::<libpam::Response>()).cast::<libpam::Response>();
        if replies.is_null() {
            return libpam::PAM_BUF_ERR;
        }
        let password = &*appdata.cast::<CString>();
        for index in 0..count {
            let message = *messages.add(index);
            if (*message).msg_style == libpam::PAM_PROMPT_ECHO_OFF {
                (*replies.add(index)).resp = libc::strdup(password.as_ptr());
            }
        }
        *responses = replies;
    }
    libpam::PAM_SUCCESS
}

/// Local account data the compositor needs, read once before the fork.
struct Account {
    name: CString,
    uid: u32,
    gid: u32,
    home: PathBuf,
}

impl Account {
    fn lookup(user: &str) -> Result<Self> {
        let name = CString::new(user).context("the user name has a NUL byte")?;
        // SAFETY: `name` is NUL-terminated; getpwnam returns a pointer into static storage.
        let entry = unsafe { libc::getpwnam(name.as_ptr()) };
        if entry.is_null() {
            bail!("no local account named {user}");
        }
        // SAFETY: `entry` is non-null and valid until the next passwd call; copy out now.
        let (uid, gid, home) = unsafe {
            let entry = &*entry;
            let home = CStr::from_ptr(entry.pw_dir).to_string_lossy().into_owned();
            (entry.pw_uid, entry.pw_gid, PathBuf::from(home))
        };
        Ok(Self {
            name,
            uid,
            gid,
            home,
        })
    }

    fn identity(&self) -> Result<Identity> {
        Ok(Identity {
            groups: supplementary_groups(self.name.as_c_str(), self.gid)?,
            uid: self.uid,
            gid: self.gid,
        })
    }
}

/// Group and id switch performed in the child before exec. The groups are read in
/// the parent: `getgrouplist` consults NSS, which is not safe after a fork.
#[derive(Clone)]
struct Identity {
    uid: u32,
    gid: u32,
    groups: Vec<libc::gid_t>,
}

/// Groups of `name`, primary group included.
fn supplementary_groups(name: &CStr, gid: u32) -> Result<Vec<libc::gid_t>> {
    let mut capacity = 32;
    loop {
        let mut groups: Vec<libc::gid_t> = vec![0; capacity];
        let mut count = i32::try_from(capacity).context("too many groups")?;
        // SAFETY: `groups` has room for `capacity` entries, and `count` is updated
        // with the number of groups the call found.
        let result =
            unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &raw mut count) };
        let found = usize::try_from(count).context("a negative group count")?;
        if result >= 0 {
            groups.truncate(found);
            return Ok(groups);
        }
        if capacity >= 65536 {
            bail!("cannot list the groups of {}", name.to_string_lossy());
        }
        capacity = found.max(capacity * 2);
    }
}

impl Identity {
    fn become_user(&self) -> io::Result<()> {
        // SAFETY: plain libc identity calls over values prepared before the fork.
        unsafe {
            if libc::setgroups(self.groups.len(), self.groups.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(self.gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(self.uid) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// Runs `program` as `user` with a cleared environment plus `env`, capturing
/// its output. Session setup steps (enabling a Shell extension through
/// gsettings on the session's private bus) must run with the session's
/// identity; su/sudo would open a PAM session of their own and pull the setup
/// away from the runner's control.
pub fn run_as_user(
    user: &str,
    env: &[(&str, &str)],
    program: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    let account = Account::lookup(user)?;
    let identity = account.identity()?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", SESSION_PATH)
        .env("HOME", &account.home)
        .env("USER", user)
        .env("LOGNAME", user)
        .envs(env.iter().copied())
        .stdin(Stdio::null());
    // SAFETY: the closure runs in the forked child before exec and only calls
    // libc identity functions with values prepared before the fork.
    unsafe {
        command.pre_exec(move || identity.become_user());
    }
    command
        .output()
        .with_context(|| format!("running {program} as {user}"))
}

/// Starts `program` as `user` with a cleared environment plus `env` and leaves
/// it running: session components the desktop does not spawn itself (the
/// Plasma shell of a KWin session) belong to the session, not to the runner.
/// Its output lands on the runner's journal. The caller tags it with
/// [`SESSION_MARKER`] through `env`, so the session reaper takes it down with
/// the rest of the session.
pub fn spawn_as_user(
    user: &str,
    env: &[(&str, &str)],
    program: &str,
    args: &[&str],
) -> Result<Child> {
    let account = Account::lookup(user)?;
    let identity = account.identity()?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", SESSION_PATH)
        .env("HOME", &account.home)
        .env("USER", user)
        .env("LOGNAME", user)
        .envs(env.iter().copied())
        .stdin(Stdio::null());
    // SAFETY: the closure runs in the forked child before exec and only calls
    // libc identity functions with values prepared before the fork.
    unsafe {
        command.pre_exec(move || identity.become_user());
    }
    command
        .spawn()
        .with_context(|| format!("spawning {program} as {user}"))
}

/// File identity of a socket: inode and modification time. The compositor
/// recreates its socket on every start, so the identity changes even when the
/// name is an old one.
type SocketStamp = (u64, i64, i64);

/// Stops the compositor so it can remove its socket and lock files. SIGKILL
/// leaves them behind, and the next compositor then reuses the same name.
fn stop_compositor(compositor: &mut Child) {
    // Once reaped, a pid may belong to another process: signal only a child that
    // has not been waited for.
    if let Ok(Some(_)) = compositor.try_wait() {
        return;
    }
    if let Ok(pid) = libc::pid_t::try_from(compositor.id()) {
        // SAFETY: the child is not reaped (checked above), so `pid` still names it.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + COMPOSITOR_STOP_TIMEOUT;
    while Instant::now() < deadline {
        if matches!(compositor.try_wait(), Ok(Some(_))) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = compositor.kill();
    let _ = compositor.wait();
}

/// Unique per session, so only that session's processes carry its marker.
fn session_marker() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{}-{nanos}", std::process::id())
}

/// Ends the session: the compositor first, then every process of the session.
/// KWin's screencast and the session agent both talk to the user's PipeWire
/// daemon, and nothing starts it in a headless session (on a desktop, login
/// does). Bring it up before the compositor, which connects on startup.
/// Best-effort: a failure here only means the stream will not come up.
fn ensure_pipewire(account: &Account, runtime_dir: &Path) {
    let start = (|| {
        let identity = account.identity()?;
        let mut command = Command::new("systemctl");
        command
            .args([
                "--user",
                "try-restart",
                "pipewire.socket",
                "pipewire.service",
                "pipewire-pulse.socket",
                "pipewire-pulse.service",
                "wireplumber.service",
            ])
            .env_clear()
            .env("XDG_RUNTIME_DIR", runtime_dir)
            .env("HOME", &account.home)
            .env("USER", account.name.to_str().unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: same pattern as the compositor spawn above.
        unsafe {
            command.pre_exec(move || identity.become_user());
        }
        command
            .status()
            .context("cannot run systemctl --user for the session PipeWire")
    })();
    match start {
        Ok(status) if status.success() => {}
        Ok(status) => warn!(user = account.uid, %status, "the session PipeWire did not start"),
        Err(err) => {
            warn!(user = account.uid, error = %format!("{err:#}"), "the session PipeWire did not start");
        }
    }
}

/// Runs `program` as the session user with the runtime dir set and returns
/// its output. Best-effort helper for session plumbing; callers decide how
/// much of a failure matters.
fn run_user_command(
    account: &Account,
    runtime_dir: &Path,
    program: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    let identity = account.identity()?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("HOME", &account.home)
        .env("USER", account.name.to_str().unwrap_or_default())
        .stdin(Stdio::null());
    // SAFETY: same pattern as the compositor spawn above.
    unsafe {
        command.pre_exec(move || identity.become_user());
    }
    command
        .output()
        .with_context(|| format!("cannot run {program} as the session user"))
}

/// A headless host has no audio hardware, so there is no sink whose monitor
/// the agent could capture and no default endpoint for the desktop apps.
/// Create a null sink then; a host with real devices is left untouched.
/// Best-effort: a failure here only means the session has no audio.
fn ensure_audio_sink(account: &Account, runtime_dir: &Path) {
    const SINK: &str = "udsrp_session";
    let listed = run_user_command(account, runtime_dir, "pactl", &["list", "sinks", "short"]);
    match listed {
        Ok(output) if output.status.success() && !output.stdout.is_empty() => return,
        Ok(_) => {}
        Err(err) => {
            warn!(user = account.uid, error = %format!("{err:#}"), "cannot list the session sinks");
            return;
        }
    }
    let created = run_user_command(
        account,
        runtime_dir,
        "pactl",
        &[
            "load-module",
            "module-null-sink",
            &format!("sink_name={SINK}"),
            "sink_properties=device.description='UDS Remote Session'",
        ],
    );
    match created {
        Ok(output) if output.status.success() => {
            let _ = run_user_command(account, runtime_dir, "pactl", &["set-default-sink", SINK]);
            info!(user = account.uid, "session audio sink created ({SINK})");
        }
        Ok(output) => {
            warn!(user = account.uid, status = %output.status, "the session audio sink was not created");
        }
        Err(err) => {
            warn!(user = account.uid, error = %format!("{err:#}"), "the session audio sink was not created");
        }
    }
}

fn end_session(compositor: &mut Child, marker: &str) {
    stop_compositor(compositor);
    end_marked(marker);
}

/// Ends every process of the session: SIGTERM, then SIGKILL for whatever is
/// still alive after the timeout. Each round takes a new list, so a process that
/// a victim starts meanwhile is ended by the next one, up to `SWEEP_ROUNDS`.
fn end_marked(marker: &str) {
    for _ in 0..SWEEP_ROUNDS {
        let victims = session_victims(marker);
        if victims.is_empty() {
            return;
        }
        for victim in &victims {
            victim.signal(libc::SIGTERM);
        }
        let deadline = Instant::now() + COMPOSITOR_STOP_TIMEOUT;
        while victims.iter().any(|victim| !victim.exited()) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        for victim in victims.iter().filter(|victim| !victim.exited()) {
            victim.signal(libc::SIGKILL);
        }
    }
}

/// Ends every session a previous runner left behind. A runner that exits
/// without serving its sessions to the end (a service restart, a crash)
/// cannot run their cleanup: the compositor and the session's processes are
/// adopted by init and stay alive, still carrying their session marker. The
/// next runner reaps them here, before it accepts connections — no live
/// session can exist yet at that point, so every marked process is an
/// orphan. Returns the markers of the sessions it ended. GNOME sessions carry no
/// marker: one that a runner left open stays open.
#[must_use]
pub fn end_orphaned_sessions() -> Vec<String> {
    let markers = orphaned_markers();
    for marker in &markers {
        end_marked(marker);
    }
    markers
}

/// The markers that live processes carry: the sessions a previous runner left.
fn orphaned_markers() -> Vec<String> {
    let mut markers: Vec<String> = Vec::new();
    for entry in process_table() {
        if entry.state == 'Z' {
            continue;
        }
        if let Some(marker) = session_marker_of(entry.pid)
            && !markers.contains(&marker)
        {
            markers.push(marker);
        }
    }
    markers
}

/// The `UDSRP_SESSION` value in the process's initial environment, when it
/// has one.
fn session_marker_of(pid: libc::pid_t) -> Option<String> {
    let env = fs::read(format!("/proc/{pid}/environ")).ok()?;
    let prefix = format!("{SESSION_MARKER}=");
    env.split(|byte| *byte == 0)
        .find_map(|var| var.strip_prefix(prefix.as_bytes()))
        .map(|value| String::from_utf8_lossy(value).into_owned())
}

/// A process of the session, held by a pidfd. Signals sent through it reach that
/// process only, even when its pid is recycled after the process table was read.
struct Victim {
    pidfd: OwnedFd,
}

impl Victim {
    /// Opens the process `entry` describes. The pid must still belong to the same
    /// process: its start time has to match the one read from the table.
    fn open(entry: &ProcessEntry) -> Option<Self> {
        // SAFETY: pidfd_open takes a pid and a flags word, and returns a new
        // descriptor or -1.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_pidfd_open,
                libc::c_long::from(entry.pid),
                0 as libc::c_long,
            )
        };
        let fd = i32::try_from(raw).ok().filter(|fd| *fd >= 0)?;
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd) };
        read_entry(entry.pid)
            .is_some_and(|now| now.start == entry.start)
            .then_some(Self { pidfd })
    }

    fn signal(&self, signal: libc::c_int) {
        // SAFETY: the pidfd names one process, and a null siginfo sends the default
        // one. A process that has already exited makes the call fail, harmlessly.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                libc::c_long::from(self.pidfd.as_raw_fd()),
                libc::c_long::from(signal),
                ptr::null::<libc::siginfo_t>(),
                0 as libc::c_long,
            );
        }
    }

    fn exited(&self) -> bool {
        let mut poll = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialised pollfd and a zero timeout.
        unsafe { libc::poll(ptr::from_mut(&mut poll), 1, 0) > 0 }
    }
}

/// Opens every process of the session that is still there, see [`Victim::open`].
fn session_victims(marker: &str) -> Vec<Victim> {
    session_processes(marker)
        .iter()
        .filter_map(Victim::open)
        .collect()
}

/// The session's processes: those tagged with `marker` and every descendant of
/// them. Some components clear their environment (KWin does), so the tag alone
/// misses them.
fn session_processes(marker: &str) -> Vec<ProcessEntry> {
    let table = process_table();
    let wanted = format!("{SESSION_MARKER}={marker}");
    let tagged: Vec<ProcessEntry> = table
        .iter()
        .copied()
        .filter(|entry| entry.state != 'Z' && has_variable(entry.pid, &wanted))
        .collect();
    with_descendants(&table, tagged)
}

/// `roots` and every live process of `table` below them. A pid can be recycled while
/// the table is read, so the children of a parent are taken only if the parent is
/// still the process it was when it was read.
fn with_descendants(table: &[ProcessEntry], roots: Vec<ProcessEntry>) -> Vec<ProcessEntry> {
    let mut found = roots;
    let mut next = 0;
    while next < found.len() {
        let parent = found[next];
        let children: Vec<ProcessEntry> = table
            .iter()
            .copied()
            .filter(|entry| {
                entry.ppid == parent.pid
                    && entry.state != 'Z'
                    && entry.start >= parent.start
                    && !found.iter().any(|known| known.pid == entry.pid)
            })
            .filter(|child| is_child_of(child, parent))
            .collect();
        if read_entry(parent.pid).is_some_and(|now| now.start == parent.start) {
            found.extend(children);
        }
        next += 1;
    }
    found
}

/// Whether `child` is still the process the table read, and still `parent`'s child: a
/// child starts after its parent, and a reparented one no longer names it.
fn is_child_of(child: &ProcessEntry, parent: ProcessEntry) -> bool {
    read_entry(child.pid).is_some_and(|now| now.start == child.start && now.ppid == parent.pid)
}

/// The process `root` and every process below it, opened as victims while `root`
/// lives. A PAM module may run its command in a session of its own (pam_exec calls
/// setsid): that leaves the helper's process group, not the helper's tree.
fn tree_victims(root: libc::pid_t) -> Vec<Victim> {
    let table = process_table();
    let roots: Vec<ProcessEntry> = table
        .iter()
        .copied()
        .filter(|entry| entry.pid == root && entry.state != 'Z')
        .collect();
    with_descendants(&table, roots)
        .iter()
        .filter_map(Victim::open)
        .collect()
}

/// Whether the process's initial environment has exactly `entry` (`KEY=value`).
fn has_variable(pid: libc::pid_t, entry: &str) -> bool {
    fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| {
        env.split(|byte| *byte == 0)
            .any(|var| var == entry.as_bytes())
    })
}

/// What the process table says about one process.
#[derive(Debug, Clone, Copy)]
struct ProcessEntry {
    pid: libc::pid_t,
    ppid: libc::pid_t,
    state: char,
    /// Start time in clock ticks since boot. With the pid it names one process.
    start: u64,
}

/// Every process readable in /proc.
fn process_table() -> Vec<ProcessEntry> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| read_entry(entry.file_name().into_string().ok()?.parse().ok()?))
        .collect()
}

/// The table entry of `pid`, when that process exists.
fn read_entry(pid: libc::pid_t) -> Option<ProcessEntry> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after_name) = text.rsplit_once(')')?;
    let mut fields = after_name.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let parent = fields.next()?.parse().ok()?;
    // starttime is field 22. Two fields are read above, so it is the 18th left.
    let start_time = fields.nth(17)?.parse().ok()?;
    Some(ProcessEntry {
        pid,
        ppid: parent,
        state,
        start: start_time,
    })
}

fn wayland_sockets(dir: &Path) -> Result<HashMap<String, SocketStamp>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", dir.display())),
    };
    let mut sockets = HashMap::new();
    for entry in entries.filter_map(Result::ok) {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !is_socket_name(&name) || !entry.file_type().is_ok_and(|kind| kind.is_socket()) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        sockets.insert(
            name,
            (metadata.ino(), metadata.mtime(), metadata.mtime_nsec()),
        );
    }
    Ok(sockets)
}

/// A socket under `dir` that is new since `before`: a name not seen before, or
/// a name whose file was recreated.
fn first_new_socket(dir: &Path, before: &HashMap<String, SocketStamp>) -> Result<Option<String>> {
    Ok(wayland_sockets(dir)?
        .into_iter()
        .find(|(name, stamp)| before.get(name) != Some(stamp))
        .map(|(name, _)| name))
}

fn is_socket_name(name: &str) -> bool {
    name.strip_prefix("wayland-")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// Prefix of the private session bus socket's name; the session adds its marker.
const SESSION_BUS_SOCKET: &str = "udsrp-bus";
/// How long the private session bus may take to create its socket.
const SESSION_BUS_TIMEOUT: Duration = Duration::from_secs(5);
/// Search path of the session's daemons when the PAM environment sets none.
const SESSION_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Starts the user's private session bus and returns it with its address.
fn spawn_session_bus(
    runtime_dir: &Path,
    socket_name: &str,
    account: &Account,
    user: &str,
    pam_env: &[(String, String)],
    marker: &str,
) -> Result<(Child, String)> {
    let socket = runtime_dir.join(socket_name);
    let address = format!("unix:path={}", socket.display());
    // The bus discovers activatable services through its own XDG_DATA_DIRS;
    // the shadow dir comes first so runner-deployed files win over the system
    // ones for everything activated on this bus.
    let data_dirs = pam_env
        .iter()
        .find(|(key, _)| key == "XDG_DATA_DIRS")
        .map_or_else(|| DEFAULT_DATA_DIRS.to_string(), |(_, value)| value.clone());
    let mut command = Command::new("dbus-daemon");
    command
        .args(["--session", "--nofork", "--nopidfile"])
        .arg(format!("--address={address}"))
        .env_clear()
        .env("PATH", SESSION_PATH)
        .env("USER", user)
        .env("LOGNAME", user)
        .envs(pam_env.iter().cloned())
        .env("XDG_DATA_DIRS", format!("{DBUS_SHADOW_DIR}:{data_dirs}"))
        .env("HOME", &account.home)
        .env(SESSION_MARKER, marker)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .current_dir(&account.home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let identity = account.identity()?;
    // SAFETY: the closure runs in the forked child before exec and only calls
    // libc identity functions with values prepared before the fork.
    unsafe {
        command.pre_exec(move || identity.become_user());
    }
    let mut bus = command.spawn().context("cannot start dbus-daemon")?;
    if let Err(e) = wait_for_path(&socket, SESSION_BUS_TIMEOUT, &mut bus, "the session bus") {
        end_session(&mut bus, marker);
        return Err(e);
    }
    Ok((bus, address))
}

/// Publishes the session's display environment on the private bus so
/// D-Bus-activated applications (gnome-terminal-server and friends) can
/// find the compositor. They inherit the bus's activation environment, not
/// the compositor's, so without this `WAYLAND_DISPLAY` never reaches them
/// and they exit before mapping any window. Best-effort: a session without
/// activatable apps must not fail over a missing helper.
fn publish_activation_env(
    account: &Account,
    socket: &Path,
    runtime_dir: &Path,
    compositor_env: &[(&str, &str)],
    locale: &str,
    bus_address: &str,
) {
    let Some(socket_name) = socket.file_name().and_then(|name| name.to_str()) else {
        warn!("cannot name the Wayland socket; activation environment not published");
        return;
    };
    let mut assignments: Vec<String> = vec![
        format!("WAYLAND_DISPLAY={socket_name}"),
        format!("XDG_RUNTIME_DIR={}", runtime_dir.display()),
        format!("LANG={locale}"),
    ];
    assignments.extend(
        compositor_env
            .iter()
            .map(|(key, value)| format!("{key}={value}")),
    );
    let mut command = Command::new("dbus-update-activation-environment");
    command
        .args(&assignments)
        .env_clear()
        .env("PATH", SESSION_PATH)
        .env("DBUS_SESSION_BUS_ADDRESS", bus_address)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let identity = match account.identity() {
        Ok(identity) => identity,
        Err(e) => {
            warn!("cannot resolve the session identity: {e:#}");
            return;
        }
    };
    // SAFETY: the closure runs in the forked child before exec and only calls
    // libc identity functions with values prepared before the fork.
    unsafe {
        command.pre_exec(move || identity.become_user());
    }
    match command.spawn().map(|mut child| child.wait()) {
        Ok(Ok(status)) if status.success() => {
            debug!(assignments = ?assignments, "activation environment published");
        }
        Ok(Ok(status)) => warn!("dbus-update-activation-environment exited with {status}"),
        Ok(Err(e)) => warn!("cannot wait for dbus-update-activation-environment: {e}"),
        Err(e) => warn!("cannot run dbus-update-activation-environment: {e}"),
    }
}

/// Waits until `path` is a socket. Fails early if `owner` exits first.
fn wait_for_path(path: &Path, timeout: Duration, owner: &mut Child, what: &str) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if is_socket(path) {
            return Ok(());
        }
        if let Some(status) = owner.try_wait().context("cannot poll the process")? {
            bail!("{what} exited before creating {}: {status}", path.display());
        }
        if Instant::now() >= deadline {
            bail!("{what} created no {} within {timeout:?}", path.display());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Waits for the compositor to create the Wayland socket with a fixed name.
fn wait_for_named_socket(
    runtime_dir: &Path,
    name: &str,
    timeout: Duration,
    compositor: &mut Child,
) -> Result<PathBuf> {
    let socket = runtime_dir.join(name);
    wait_for_path(&socket, timeout, compositor, "the compositor")?;
    Ok(socket)
}

fn is_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

/// The runtime directory is read as root, so it must be a real directory of the
/// account and open to nobody else.
fn check_runtime_dir(dir: &Path, uid: u32) -> Result<()> {
    let meta =
        fs::symlink_metadata(dir).with_context(|| format!("cannot read {}", dir.display()))?;
    if !meta.file_type().is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        bail!(
            "{} is not a private runtime directory of the account",
            dir.display()
        );
    }
    Ok(())
}

fn wait_for_new_socket(
    dir: &Path,
    before: &HashMap<String, SocketStamp>,
    timeout: Duration,
    compositor: &mut Child,
) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(name) = first_new_socket(dir, before)? {
            return Ok(dir.join(name));
        }
        if let Some(status) = compositor
            .try_wait()
            .context("cannot poll the compositor")?
        {
            bail!("the compositor exited before creating its socket: {status}");
        }
        if Instant::now() >= deadline {
            bail!("the compositor created no Wayland socket within {timeout:?}");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        Account, COMPOSITOR_STOP_TIMEOUT, ProcessEntry, SESSION_MARKER, Victim, check_runtime_dir,
        end_gnome_session, end_marked, ensure_account, first_new_socket, is_socket_name,
        merged_data_dirs, process_table, read_entry, stop_compositor, unique_socket_name,
        wayland_sockets,
    };

    #[test]
    fn data_dirs_keep_the_pam_value_and_gain_the_snap_directory() {
        assert_eq!(
            merged_data_dirs(None),
            "/usr/local/share:/usr/share:/var/lib/snapd/desktop"
        );
        assert_eq!(
            merged_data_dirs(Some("")),
            "/usr/local/share:/usr/share:/var/lib/snapd/desktop"
        );
        assert_eq!(
            merged_data_dirs(Some("/opt/share:/usr/share")),
            "/opt/share:/usr/share:/var/lib/snapd/desktop"
        );
        assert_eq!(
            merged_data_dirs(Some("/usr/share:/var/lib/snapd/desktop")),
            "/usr/share:/var/lib/snapd/desktop"
        );
    }

    #[test]
    fn a_session_is_only_opened_for_the_requested_account() {
        assert!(ensure_account("uds", "uds").is_ok());
        assert!(ensure_account("uds", "root").is_err());
    }

    #[test]
    fn the_identity_keeps_the_primary_group() {
        let account = Account::lookup("root").expect("root has an account");
        let identity = account.identity().expect("the groups of root");
        assert!(identity.groups.contains(&account.gid));
    }

    #[test]
    fn the_runtime_directory_must_be_exactly_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("udsrp-runtime-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("a test directory");
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode 0700");
        assert!(check_runtime_dir(&dir, uid).is_ok());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o1700)).expect("sticky mode");
        assert!(check_runtime_dir(&dir, uid).is_err());
        fs::remove_dir(&dir).expect("cleanup");
    }

    /// Whether the process exists and is not a zombie.
    fn is_alive(pid: libc::pid_t) -> bool {
        read_entry(pid).is_some_and(|entry| entry.state != 'Z')
    }

    #[test]
    fn only_numbered_wayland_sockets_count() {
        assert!(is_socket_name("wayland-0"));
        assert!(is_socket_name("wayland-12"));
        assert!(!is_socket_name("wayland-0.lock"));
        assert!(!is_socket_name("wayland-"));
        assert!(!is_socket_name("pipewire-0"));
    }

    #[test]
    fn a_socket_recreated_under_a_known_name_is_new() {
        let dir = std::env::temp_dir().join(format!("udsrp-login-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("test directory");
        let path = dir.join("wayland-1");
        // A killed compositor leaves its socket file behind, with nobody listening.
        drop(UnixListener::bind(&path).expect("stale socket"));
        let before = wayland_sockets(&dir).expect("snapshot");
        assert_eq!(first_new_socket(&dir, &before).expect("check"), None);

        fs::remove_file(&path).expect("remove the stale socket");
        // File timestamps are coarse; wait so the recreated socket gets a later one.
        thread::sleep(Duration::from_millis(20));
        let _fresh = UnixListener::bind(&path).expect("recreated socket");
        assert_eq!(
            first_new_socket(&dir, &before).expect("check"),
            Some("wayland-1".to_string())
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn stop_compositor_ends_a_child_that_honours_sigterm_without_the_kill_timeout() {
        let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
        let started = Instant::now();
        stop_compositor(&mut child);
        assert!(started.elapsed() < COMPOSITOR_STOP_TIMEOUT);
        assert!(child.try_wait().expect("status").is_some());
    }

    #[test]
    fn gnome_end_still_asks_for_the_logout_when_the_compositor_has_exited() {
        let mut compositor = Command::new("true").spawn().expect("true");
        compositor.wait().expect("status");
        let mut asked = false;
        end_gnome_session(&mut compositor, || {
            asked = true;
            true
        });
        assert!(asked);
    }

    #[test]
    fn gnome_end_waits_for_a_compositor_that_leaves_once_the_logout_is_taken() {
        let mut compositor = Command::new("sleep").arg("0.3").spawn().expect("sleep");
        end_gnome_session(&mut compositor, || true);
        let status = compositor.try_wait().expect("status").expect("exited");
        assert_eq!(status.code(), Some(0));
    }

    #[test]
    fn gnome_end_stops_the_compositor_at_once_when_the_logout_is_not_taken() {
        let mut compositor = Command::new("sleep").arg("30").spawn().expect("sleep");
        let started = Instant::now();
        end_gnome_session(&mut compositor, || false);
        assert!(started.elapsed() < COMPOSITOR_STOP_TIMEOUT);
        let status = compositor.try_wait().expect("status").expect("exited");
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn end_marked_takes_tagged_processes_and_their_untagged_children() {
        let marker = format!("test-{}", std::process::id());
        let mut parent = Command::new("sh")
            .arg("-c")
            .arg("env -u UDSRP_SESSION sleep 30 & wait")
            .env(SESSION_MARKER, &marker)
            .spawn()
            .expect("tagged shell");
        let parent_pid = libc::pid_t::try_from(parent.id()).expect("pid");
        let child_pid = wait_for_child(parent_pid);
        let mut bystander = Command::new("sleep").arg("30").spawn().expect("bystander");

        end_marked(&marker);

        assert!(parent.try_wait().expect("status").is_some());
        assert!(!is_alive(child_pid));
        assert!(bystander.try_wait().expect("status").is_none());
        bystander.kill().expect("cleanup");
        let _ = bystander.wait();
    }

    #[test]
    fn the_orphaned_markers_are_found_and_only_the_given_one_is_swept() {
        let marker = format!("orphan-test-{}", std::process::id());
        let mut parent = Command::new("sleep")
            .arg("30")
            .env(SESSION_MARKER, &marker)
            .spawn()
            .expect("tagged orphan");
        let mut bystander = Command::new("sleep").arg("30").spawn().expect("bystander");

        assert!(super::orphaned_markers().contains(&marker));
        super::end_marked(&marker);

        assert!(parent.try_wait().expect("status").is_some());
        assert!(bystander.try_wait().expect("status").is_none());
        bystander.kill().expect("cleanup");
        let _ = bystander.wait();
    }

    #[test]
    fn a_victim_is_refused_when_its_pid_now_belongs_to_another_process() {
        let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = libc::pid_t::try_from(child.id()).expect("pid");
        let entry = read_entry(pid).expect("the child's table entry");
        let recycled = ProcessEntry {
            start: entry.start.wrapping_add(1),
            ..entry
        };
        assert!(Victim::open(&recycled).is_none());

        let victim = Victim::open(&entry).expect("the same process opens");
        victim.signal(libc::SIGKILL);
        child.wait().expect("reaped");
        assert!(victim.exited());
    }

    #[test]
    fn unique_socket_names_do_not_repeat_between_sessions() {
        let first = unique_socket_name("gnome-desk");
        thread::sleep(Duration::from_millis(1));
        let second = unique_socket_name("gnome-desk");
        assert!(first.starts_with("gnome-desk-"));
        assert_ne!(first, second);
    }

    #[test]
    fn the_runtime_directory_must_be_a_private_directory_of_the_account() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("udsrp-runtime-dir-{pid}"));
        let link = std::env::temp_dir().join(format!("udsrp-runtime-link-{pid}"));
        fs::create_dir_all(&dir).expect("test directory");
        let uid = fs::metadata(&dir).expect("metadata").uid();
        symlink(&dir, &link).expect("symlink");

        for mode in [0o755, 0o750, 0o500] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("set the mode");
            assert!(
                check_runtime_dir(&dir, uid).is_err(),
                "mode {mode:o} is not 0700"
            );
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("close the directory");
        assert!(check_runtime_dir(&dir, uid).is_ok());
        assert!(
            check_runtime_dir(&dir, uid.wrapping_add(1)).is_err(),
            "another account's directory"
        );
        assert!(check_runtime_dir(&link, uid).is_err(), "a symlink");

        fs::remove_file(&link).expect("cleanup link");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn wait_for_child(parent: libc::pid_t) -> libc::pid_t {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let child = process_table()
                .into_iter()
                .find(|entry| entry.ppid == parent && entry.state != 'Z')
                .map(|entry| entry.pid);
            if let Some(pid) = child {
                return pid;
            }
            assert!(
                Instant::now() < deadline,
                "the shell never started its child"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn the_x_server_keeps_its_keymap_between_clients() {
        let args = super::Desktop::X11.compositor_args(None, Some(":99"));
        assert!(args.contains(&"-noreset"));
    }

    #[test]
    fn gnome_runs_its_session_through_gnome_session_on_the_user_bus() {
        let gnome = super::Desktop::Gnome;
        let name = super::gnome_session_name(Path::new(super::GNOME_SESSIONS_DIR));
        assert_eq!(gnome.default_compositor(), "/usr/bin/gnome-session");
        assert_eq!(
            gnome.compositor_args(None, None),
            [format!("--session={name}")]
        );
        assert!(!gnome.needs_session_bus());
        assert_eq!(gnome.socket_prefix(), None);
        let desktop = if name == "gnome" {
            "GNOME"
        } else {
            "ubuntu:GNOME"
        };
        let env = gnome.compositor_env();
        assert!(env.contains(&("XDG_CURRENT_DESKTOP", desktop)));
        assert!(env.contains(&("DESKTOP_SESSION", name)));
        assert!(env.contains(&("XDG_SESSION_TYPE", "wayland")));
    }

    #[test]
    fn the_display_answer_must_name_the_new_session() {
        assert!(super::names_session("53\n", "53"));
        assert!(!super::names_session("53\n", "127"));
        assert!(!super::names_session("", "127"));
    }

    #[test]
    fn the_pam_helper_report_ends_at_an_empty_line() {
        let report = "XDG_SESSION_ID=7\nPATH=/a=b\n\n";
        assert_eq!(
            super::read_environment_report(report.as_bytes()).expect("report"),
            vec![
                ("XDG_SESSION_ID".to_string(), "7".to_string()),
                ("PATH".to_string(), "/a=b".to_string()),
            ]
        );
        let refused = super::read_environment_report("ERR no account\n".as_bytes());
        assert!(refused.is_err_and(|err| format!("{err:#}").contains("no account")));
        assert!(super::read_environment_report("XDG_SESSION_ID=7\n".as_bytes()).is_err());
    }

    #[test]
    fn the_pam_helper_report_keeps_each_value_as_sent() {
        let report = "A=x=y\nB=1\r\n\n";
        assert_eq!(
            super::read_environment_report(report.as_bytes()).expect("report"),
            vec![
                ("A".to_string(), "x=y".to_string()),
                ("B".to_string(), "1\r".to_string()),
            ]
        );
    }

    #[test]
    fn a_malformed_pam_helper_report_is_refused() {
        assert!(super::read_environment_report("NOEQUALS\n\n".as_bytes()).is_err());
        assert!(super::read_environment_report("A=1".as_bytes()).is_err());
        assert!(super::read_environment_report("".as_bytes()).is_err());
    }

    #[test]
    fn only_entries_the_report_can_carry_are_sent() {
        assert!(super::report_entry_is_valid("XDG_SESSION_ID", "7"));
        assert!(super::report_entry_is_valid("PATH", "/a=b"));
        assert!(!super::report_entry_is_valid("", "7"));
        assert!(!super::report_entry_is_valid("A=B", "7"));
        assert!(!super::report_entry_is_valid("ERR boom", "7"));
        assert!(!super::report_entry_is_valid("A", "line\nbreak"));
    }

    #[test]
    fn the_password_arrives_unchanged_up_to_its_nul() {
        let mut input: &[u8] = b"  pa\nss \r\0";
        assert_eq!(
            super::read_password(&mut input).expect("password"),
            "  pa\nss \r"
        );
    }

    #[test]
    fn a_password_without_its_nul_is_refused() {
        assert!(super::read_password(&mut &b"secret"[..]).is_err());
        assert!(super::read_password(&mut &b""[..]).is_err());
    }

    #[test]
    fn a_password_is_limited_in_length_and_must_be_utf8() {
        let limit = usize::try_from(super::PASSWORD_LIMIT).expect("limit");
        let mut longest = vec![b'a'; limit];
        longest.push(0);
        assert_eq!(
            super::read_password(&mut longest.as_slice())
                .expect("password")
                .len(),
            limit
        );
        let mut too_long = vec![b'a'; limit + 1];
        too_long.push(0);
        assert!(super::read_password(&mut too_long.as_slice()).is_err());
        assert!(super::read_password(&mut &b"\xff\0"[..]).is_err());
    }

    #[test]
    fn a_helper_that_outlives_its_patience_is_killed_and_reaped() {
        let mut helper = Command::new("sleep").arg("60").spawn().expect("sleep");
        let started = Instant::now();
        super::reap_helper(&mut helper, Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(helper.try_wait().expect("status").is_some());
    }

    #[test]
    fn a_helper_that_finishes_in_time_keeps_its_status() {
        let mut helper = Command::new("sh")
            .args(["-c", "exit 3"])
            .spawn()
            .expect("sh");
        super::reap_helper(&mut helper, Duration::from_secs(10));
        let status = helper.try_wait().expect("status").expect("exited");
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn a_helper_that_outlives_its_patience_takes_its_group_with_it() {
        let mut helper = Command::new("sh")
            .args(["-c", "sleep 60 & echo $!; wait"])
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("sh");
        let mut pid_line = String::new();
        BufReader::new(helper.stdout.take().expect("stdout"))
            .read_line(&mut pid_line)
            .expect("the pid of the child");
        let child: libc::pid_t = pid_line.trim().parse().expect("a pid");
        super::reap_helper(&mut helper, Duration::from_millis(100));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_is_gone(child) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(process_is_gone(child));
    }

    #[test]
    fn the_password_exchange_returns_the_report_and_the_helper_stdin() {
        let mut helper = Command::new("sh")
            .args([
                "-c",
                "head -c 3 >/dev/null; printf 'A=1\\n\\n'; cat >/dev/null",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh");
        let stdin = helper.stdin.take().expect("stdin");
        let stdout = helper.stdout.take().expect("stdout");
        let (stdin, environment) =
            super::exchange_with_helper(stdin, stdout, "pw".to_string(), Duration::from_secs(10))
                .expect("exchange");
        assert_eq!(environment, vec![("A".to_string(), "1".to_string())]);
        drop(stdin);
        super::reap_helper(&mut helper, Duration::from_secs(5));
        let status = helper.try_wait().expect("status").expect("exited");
        assert_eq!(status.code(), Some(0));
    }

    #[test]
    fn a_helper_that_never_reports_is_given_up_on_in_time() {
        let mut helper = Command::new("sh")
            .args(["-c", "head -c 3 >/dev/null; sleep 30"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("sh");
        let stdin = helper.stdin.take().expect("stdin");
        let stdout = helper.stdout.take().expect("stdout");
        let started = Instant::now();
        let exchanged = super::exchange_with_helper(
            stdin,
            stdout,
            "pw".to_string(),
            Duration::from_millis(200),
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(exchanged.is_err_and(|err| format!("{err:#}").contains("did not report in time")));
        super::reap_helper(&mut helper, Duration::ZERO);
    }

    #[test]
    fn gnome_session_name_is_ubuntus_when_present_and_debians_otherwise() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(super::gnome_session_name(dir.path()), "ubuntu");
        fs::write(dir.path().join("gnome.session"), "").expect("gnome.session");
        assert_eq!(super::gnome_session_name(dir.path()), "gnome");
        fs::write(dir.path().join("ubuntu.session"), "").expect("ubuntu.session");
        assert_eq!(super::gnome_session_name(dir.path()), "ubuntu");
    }

    #[test]
    fn a_helper_that_outlives_its_patience_takes_the_children_that_left_its_group() {
        let mut helper = Command::new("sh")
            .args(["-c", "setsid sleep 60 & echo $!; wait"])
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("sh");
        let mut pid_line = String::new();
        BufReader::new(helper.stdout.take().expect("stdout"))
            .read_line(&mut pid_line)
            .expect("the pid of the child");
        let child: libc::pid_t = pid_line.trim().parse().expect("a pid");
        let deadline = Instant::now() + Duration::from_secs(2);
        while group_of(child) != child && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(group_of(child), child, "the child leads a group of its own");
        super::reap_helper(&mut helper, Duration::from_millis(100));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_is_gone(child) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(process_is_gone(child));
    }

    #[test]
    fn a_report_that_comes_late_still_closes_the_helper_input() {
        let mut helper = Command::new("sh")
            .args([
                "-c",
                "head -c 3 >/dev/null; sleep 0.5; printf 'A=1\\n\\n'; cat >/dev/null",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh");
        let stdin = helper.stdin.take().expect("stdin");
        let stdout = helper.stdout.take().expect("stdout");
        let exchanged = super::exchange_with_helper(
            stdin,
            stdout,
            "pw".to_string(),
            Duration::from_millis(100),
        );
        assert!(exchanged.is_err_and(|err| format!("{err:#}").contains("did not report in time")));
        super::reap_helper(&mut helper, Duration::from_secs(10));
        let status = helper.try_wait().expect("status").expect("exited");
        assert_eq!(status.code(), Some(0));
    }

    /// The process group of `pid`.
    fn group_of(pid: libc::pid_t) -> libc::pid_t {
        // SAFETY: getpgid only reads the process table.
        unsafe { libc::getpgid(pid) }
    }

    /// Whether no process has `pid` any more, or only its zombie is left.
    fn process_is_gone(pid: libc::pid_t) -> bool {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit(')')
                .next()
                .is_some_and(|fields| fields.trim_start().starts_with('Z')),
        }
    }

    #[test]
    #[ignore = "requires Xvfb and setxkbmap"]
    fn a_layout_survives_its_client_leaving() {
        let display = ":93";
        let mut xvfb = Command::new("Xvfb")
            .args(super::Desktop::X11.compositor_args(None, Some(display)))
            .spawn()
            .expect("Xvfb");
        let socket = std::path::Path::new("/tmp/.X11-unix/X93");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        let setxkbmap = |args: &[&str]| {
            Command::new("setxkbmap")
                .args(["-display", display])
                .args(args)
                .output()
                .expect("setxkbmap")
        };
        let applied = setxkbmap(&["-layout", "es"]);
        thread::sleep(Duration::from_millis(500));
        let query = setxkbmap(&["-query"]);
        let _ = xvfb.kill();
        let _ = xvfb.wait();
        assert!(applied.status.success());
        let layout = String::from_utf8_lossy(&query.stdout).into_owned();
        assert!(
            layout
                .lines()
                .any(|line| line.starts_with("layout:") && line.ends_with(" es")),
            "{layout}"
        );
    }
}
