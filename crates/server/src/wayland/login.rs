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
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use tracing::{debug, info, warn};

/// PAM service whose stack already has password auth and pam_systemd.
const PAM_SERVICE: &str = "login";

/// How long a compositor gets to exit after SIGTERM before it is killed.
const COMPOSITOR_STOP_TIMEOUT: Duration = Duration::from_secs(5);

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
/// Prefix of the name of the socket GNOME Shell listens on. Each session adds its
/// own marker, so no two sessions share a name.
const GNOME_SOCKET_PREFIX: &str = "gnome-desk";
/// Environment of a GNOME Shell session on the Wayland backend. `XDG_DATA_DIRS` is
/// not here: it is built from the PAM value by `merged_data_dirs`.
const GNOME_ENV: [(&str, &str); 5] = [
    ("XDG_CURRENT_DESKTOP", "GNOME"),
    ("XDG_SESSION_DESKTOP", "gnome"),
    ("XDG_SESSION_TYPE", "wayland"),
    ("GDK_BACKEND", "wayland"),
    ("XDG_MENU_PREFIX", "gnome-"),
];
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
            Self::Gnome => "/usr/bin/gnome-shell",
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
    /// given. GNOME Shell and KWin listen on `socket`, a name the caller makes
    /// unique with [`unique_socket_name`].
    #[must_use]
    pub fn compositor_args<'a>(
        self,
        config: Option<&'a str>,
        socket: Option<&'a str>,
    ) -> Vec<&'a str> {
        match (self, config) {
            (Self::Sway, Some(path)) => vec!["--config", path],
            (Self::Sway, None) => Vec::new(),
            (Self::Gnome, _) => vec![
                "--wayland",
                "--no-x11",
                "--wayland-display",
                socket.unwrap_or(GNOME_SOCKET_PREFIX),
            ],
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
            Self::Gnome => &GNOME_ENV,
            Self::Kde => &KDE_ENV,
            Self::X11 => &X11_ENV,
        }
    }

    /// Whether the session gets a private session bus. GNOME Shell, KWin, the
    /// X desktops and their services talk over it, and the agent reaches them
    /// through it.
    #[must_use]
    pub fn needs_session_bus(self) -> bool {
        matches!(self, Self::Gnome | Self::Kde | Self::X11)
    }

    /// Prefix of the compositor's socket name, for a desktop that listens on a
    /// name of its own. `None` takes the first new `wayland-N` socket, which is how
    /// sway names its own.
    #[must_use]
    pub fn socket_prefix(self) -> Option<&'static str> {
        match self {
            Self::Sway | Self::X11 => None,
            Self::Gnome => Some(GNOME_SOCKET_PREFIX),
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
    /// Held for its `Drop`: it closes the logind session.
    _pam: PamLogin,
}

impl UserSession {
    /// Authenticates, opens the session and starts the compositor as the user.
    /// Returns once the compositor has created its Wayland socket.
    #[allow(clippy::too_many_lines)] // one arm per desktop environment grew it past the limit
    pub fn start(request: &SessionRequest<'_>) -> Result<Self> {
        let mut pam = PamLogin::start(request.user, request.password)?;
        pam.authenticate()?;
        ensure_account(request.user, &pam.authenticated_user()?)?;
        pam.open_session(request.user)?;
        ensure_account(request.user, &pam.authenticated_user()?)?;
        let pam_env = pam.environment();
        let marker = session_marker();

        let account = Account::lookup(request.user)?;
        // The path comes from the account, not from PAM's environment: this code
        // reads that directory as root.
        let runtime_dir = PathBuf::from(format!("/run/user/{}", account.uid));
        check_runtime_dir(&runtime_dir, account.uid)?;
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
            .env(SESSION_MARKER, &marker)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .current_dir(&account.home)
            .stdin(Stdio::null());
        if let Some(address) = &bus_address {
            command.env("DBUS_SESSION_BUS_ADDRESS", address);
        }
        let identity = account.identity()?;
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
                end_session(&mut compositor, &marker);
                return Err(e);
            }
        };
        debug!(user = request.user, socket = %socket.display(), "headless session ready");
        if let Some(address) = &bus_address {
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
        end_session(&mut self.compositor, &self.marker);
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

impl Drop for PamLogin {
    fn drop(&mut self) {
        if self.session_open {
            // SAFETY: the session was opened on this live handle.
            unsafe {
                libpam::pam_close_session(self.handle, 0);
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
/// still alive after the timeout.
fn end_marked(marker: &str) {
    let victims = session_victims(marker);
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

/// Ends every session a previous runner left behind. A runner that exits
/// without serving its sessions to the end (a service restart, a crash)
/// cannot run their cleanup: the compositor and the session's processes are
/// adopted by init and stay alive, still carrying their session marker. The
/// next runner reaps them here, before it accepts connections — no live
/// session can exist yet at that point, so every marked process is an
/// orphan. Returns the markers of the sessions it ended.
#[must_use]
pub fn end_orphaned_sessions() -> Vec<String> {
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
    for marker in &markers {
        end_marked(marker);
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
    let mut found: Vec<ProcessEntry> = table
        .iter()
        .copied()
        .filter(|entry| entry.state != 'Z' && has_variable(entry.pid, &wanted))
        .collect();
    let mut next = 0;
    while next < found.len() {
        let parent = found[next].pid;
        let children: Vec<ProcessEntry> = table
            .iter()
            .copied()
            .filter(|entry| {
                entry.ppid == parent
                    && entry.state != 'Z'
                    && !found.iter().any(|known| known.pid == entry.pid)
            })
            .collect();
        found.extend(children);
        next += 1;
    }
    found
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
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        Account, COMPOSITOR_STOP_TIMEOUT, ProcessEntry, SESSION_MARKER, Victim, check_runtime_dir,
        end_marked, end_orphaned_sessions, ensure_account, first_new_socket, is_socket_name,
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
    fn end_orphaned_sessions_sweeps_every_marker_left_behind() {
        let marker = format!("orphan-test-{}", std::process::id());
        let mut parent = Command::new("sleep")
            .arg("30")
            .env(SESSION_MARKER, &marker)
            .spawn()
            .expect("tagged orphan");
        let mut bystander = Command::new("sleep").arg("30").spawn().expect("bystander");

        let swept = end_orphaned_sessions();

        assert!(swept.contains(&marker));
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
