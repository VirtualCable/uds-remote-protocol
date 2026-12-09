// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Real login for a headless Wayland session. PAM authenticates the user and
//! opens a logind session; then a headless wlroots compositor starts as that
//! user, inside that session. Whoever holds a [`UserSession`] owns both: when it
//! is dropped the compositor stops and the PAM session closes.
//!
//! Opening a logind session needs root, so the caller runs with enough
//! privilege for `pam_open_session` (the agent service does).

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_int, c_void};
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use tracing::debug;

/// PAM service whose stack already has password auth and pam_systemd.
const PAM_SERVICE: &str = "login";

/// How long a compositor gets to exit after SIGTERM before it is killed.
const COMPOSITOR_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Environment variable that tags every process of one session.
const SESSION_MARKER: &str = "UDSRP_SESSION";

/// Minimal libpam binding: the handful of calls a login needs. Declared here
/// instead of generated, so the build needs neither bindgen nor libclang.
mod libpam {
    use std::ffi::{c_char, c_int, c_void};

    pub const PAM_SUCCESS: c_int = 0;
    pub const PAM_BUF_ERR: c_int = 5;
    pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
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
        pub fn pam_strerror(handle: *mut Handle, errnum: c_int) -> *const c_char;
    }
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
    /// Environment for the compositor, on top of the PAM environment.
    pub compositor_env: &'a [(&'a str, &'a str)],
    /// How long the compositor may take to create its Wayland socket.
    pub socket_timeout: Duration,
}

/// A logged-in user with a running headless compositor.
pub struct UserSession {
    compositor: Child,
    socket: PathBuf,
    marker: String,
    /// Held for its `Drop`: it closes the logind session.
    _pam: PamLogin,
}

impl UserSession {
    /// Authenticates, opens the session and starts the compositor as the user.
    /// Returns once the compositor has created its Wayland socket.
    pub fn start(request: &SessionRequest<'_>) -> Result<Self> {
        let mut pam = PamLogin::start(request.user, request.password)?;
        pam.authenticate()?;
        pam.open_session()?;
        let pam_env = pam.environment();
        let marker = session_marker();

        let account = Account::lookup(request.user)?;
        let runtime_dir = pam_env
            .iter()
            .find(|(key, _)| key == "XDG_RUNTIME_DIR")
            .map_or_else(
                || PathBuf::from(format!("/run/user/{}", account.uid)),
                |(_, value)| PathBuf::from(value),
            );
        let before = wayland_sockets(&runtime_dir)?;

        let mut command = Command::new(request.compositor);
        command
            .args(request.compositor_args)
            .env_clear()
            .envs(pam_env)
            .envs(request.compositor_env.iter().copied())
            .env("HOME", &account.home)
            .env("USER", request.user)
            .env("LOGNAME", request.user)
            .env(SESSION_MARKER, &marker)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .current_dir(&account.home)
            .stdin(Stdio::null());
        let identity = account.identity();
        // SAFETY: the closure runs in the forked child before exec and only calls
        // libc identity functions with values prepared before the fork.
        unsafe {
            command.pre_exec(move || identity.become_user());
        }
        let mut compositor = command
            .spawn()
            .with_context(|| format!("cannot start {}", request.compositor.display()))?;
        let socket = match wait_for_new_socket(
            &runtime_dir,
            &before,
            request.socket_timeout,
            &mut compositor,
        ) {
            Ok(socket) => socket,
            Err(e) => {
                end_session(&mut compositor, &marker);
                return Err(e);
            }
        };
        debug!(user = request.user, socket = %socket.display(), "headless session ready");
        Ok(Self {
            compositor,
            socket,
            marker,
            _pam: pam,
        })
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

    fn open_session(&mut self) -> Result<()> {
        // SAFETY: as above.
        let code = unsafe { libpam::pam_setcred(self.handle, libpam::PAM_ESTABLISH_CRED) };
        self.check(code, "pam_setcred")?;
        // SAFETY: as above.
        let code = unsafe { libpam::pam_open_session(self.handle, 0) };
        self.check(code, "pam_open_session")?;
        self.session_open = true;
        Ok(())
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

    fn identity(&self) -> Identity {
        Identity {
            name: self.name.clone(),
            uid: self.uid,
            gid: self.gid,
        }
    }
}

/// Group and id switch performed in the child before exec.
struct Identity {
    name: CString,
    uid: u32,
    gid: u32,
}

impl Identity {
    fn become_user(&self) -> io::Result<()> {
        // SAFETY: plain libc identity calls with values prepared before the fork.
        unsafe {
            if libc::initgroups(self.name.as_ptr(), self.gid) != 0 {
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

/// File identity of a socket: inode and modification time. The compositor
/// recreates its socket on every start, so the identity changes even when the
/// name is an old one.
type SocketStamp = (u64, i64, i64);

/// Stops the compositor so it can remove its socket and lock files. SIGKILL
/// leaves them behind, and the next compositor then reuses the same name.
fn stop_compositor(compositor: &mut Child) {
    if let Ok(pid) = libc::pid_t::try_from(compositor.id()) {
        // SAFETY: the child is not waited for yet, so `pid` still names it.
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
fn end_session(compositor: &mut Child, marker: &str) {
    stop_compositor(compositor);
    end_marked(marker);
}

/// Ends every process of the session: SIGTERM, then SIGKILL for whatever is
/// still alive after the timeout.
fn end_marked(marker: &str) {
    let victims = session_processes(marker);
    signal_all(&victims, libc::SIGTERM);
    let deadline = Instant::now() + COMPOSITOR_STOP_TIMEOUT;
    while victims.iter().any(|pid| is_alive(*pid)) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    let survivors: Vec<libc::pid_t> = victims.into_iter().filter(|pid| is_alive(*pid)).collect();
    signal_all(&survivors, libc::SIGKILL);
}

/// The session's processes: those tagged with `marker` and every descendant of
/// them. Some components clear their environment (KWin does), so the tag alone
/// misses them.
fn session_processes(marker: &str) -> Vec<libc::pid_t> {
    let table = process_table();
    let wanted = format!("{SESSION_MARKER}={marker}");
    let mut found: Vec<libc::pid_t> = table
        .iter()
        .filter(|(pid, _, state)| *state != 'Z' && has_variable(*pid, &wanted))
        .map(|(pid, _, _)| *pid)
        .collect();
    let mut next = 0;
    while next < found.len() {
        let parent = found[next];
        let children: Vec<libc::pid_t> = table
            .iter()
            .filter(|(pid, ppid, state)| *ppid == parent && *state != 'Z' && !found.contains(pid))
            .map(|(pid, _, _)| *pid)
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

/// Pid, parent pid and state letter of every process readable in /proc.
fn process_table() -> Vec<(libc::pid_t, libc::pid_t, char)> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid = entry
                .file_name()
                .into_string()
                .ok()?
                .parse::<libc::pid_t>()
                .ok()?;
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let (_, rest) = stat.rsplit_once(')')?;
            let mut fields = rest.split_whitespace();
            let state = fields.next()?.chars().next()?;
            let ppid = fields.next()?.parse::<libc::pid_t>().ok()?;
            Some((pid, ppid, state))
        })
        .collect()
}

/// Whether the process exists and is not a zombie.
fn is_alive(pid: libc::pid_t) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state != "Z")
    })
}

fn signal_all(pids: &[libc::pid_t], signal: libc::c_int) {
    for &pid in pids {
        // SAFETY: kill(2) only delivers a signal; no memory is touched.
        unsafe {
            libc::kill(pid, signal);
        }
    }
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
        COMPOSITOR_STOP_TIMEOUT, SESSION_MARKER, end_marked, first_new_socket, is_alive,
        is_socket_name, process_table, stop_compositor, wayland_sockets,
    };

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

    fn wait_for_child(parent: libc::pid_t) -> libc::pid_t {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let child = process_table()
                .into_iter()
                .find(|(_, ppid, state)| *ppid == parent && *state != 'Z')
                .map(|(pid, _, _)| pid);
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
}
