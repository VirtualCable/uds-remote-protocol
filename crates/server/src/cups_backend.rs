// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Storage backend for CUPS print jobs belonging to a URP session.

use std::ffi::{CStr, CString, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

/// Fixed device URI of the URP backend. It deliberately carries no path.
pub const DEVICE_URI: &str = "udsrp:";

const SPOOL_BASE: &str = "uds-rp";
const SPOOL_NAME: &str = "printer";
const OUTPUT_NAME: &str = "uds-job.pdf";
const MAX_JOB_BYTES: u64 = 256 * 1024 * 1024;
const CUPS_BACKEND_OK: u8 = 0;
const CUPS_BACKEND_FAILED: u8 = 1;
const CUPS_BACKEND_RETRY: u8 = 6;

/// Private print spool below the session user's runtime directory.
#[must_use]
pub fn spool_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(SPOOL_BASE).join(SPOOL_NAME)
}

/// Runs the CUPS discovery or print-job entry point and returns its exit code.
#[must_use]
pub fn run() -> u8 {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.len() == 1 {
        println!("direct {DEVICE_URI} \"UDS Remote Protocol PDF\" \"UDS Remote Protocol\"");
        return CUPS_BACKEND_OK;
    }
    match run_job(&args) {
        Ok(()) => CUPS_BACKEND_OK,
        Err(error) if destination_exists(&error) => {
            eprintln!("ERROR: a previous URP print job is still waiting; retrying later");
            CUPS_BACKEND_RETRY
        }
        Err(error) => {
            eprintln!("ERROR: {error:#}");
            CUPS_BACKEND_FAILED
        }
    }
}

fn run_job(args: &[OsString]) -> Result<()> {
    ensure!(args.len() == 6 || args.len() == 7, "invalid CUPS arguments");
    ensure!(
        std::env::var_os("DEVICE_URI").as_deref() == Some(std::ffi::OsStr::new(DEVICE_URI)),
        "invalid URP device URI"
    );
    let job_id: u32 = args[1]
        .to_string_lossy()
        .parse()
        .context("invalid CUPS job id")?;
    let username = CString::new(args[2].as_os_str().as_bytes())
        .context("the CUPS user contains a NUL byte")?;
    let (uid, gid) = lookup_user(&username)?;
    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));

    let mut input: Box<dyn Read> = if let Some(path) = args.get(6) {
        let path = Path::new(path);
        ensure!(
            path.starts_with("/var/spool/cups"),
            "the CUPS input is outside its spool"
        );
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("cannot open the CUPS input {}", path.display()))?;
        ensure!(
            file.metadata()?.file_type().is_file(),
            "the CUPS input is not a regular file"
        );
        Box::new(file)
    } else {
        Box::new(io::stdin())
    };
    store_pdf(&runtime_dir, uid, gid, job_id, &mut input).map(|_| ())
}

fn lookup_user(username: &CStr) -> Result<(libc::uid_t, libc::gid_t)> {
    // SAFETY: `username` is NUL-terminated and the returned passwd is only read
    // while the process is single-threaded, before any other libc lookup.
    let entry = unsafe { libc::getpwnam(username.as_ptr()) };
    ensure!(!entry.is_null(), "unknown CUPS user");
    // SAFETY: the non-null entry points to a valid passwd owned by libc.
    Ok(unsafe { ((*entry).pw_uid, (*entry).pw_gid) })
}

fn path_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).context("a filesystem path contains a NUL byte")
}

fn verify_directory(fd: &OwnedFd, uid: libc::uid_t, path: &Path) -> Result<()> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `metadata` points to enough writable memory and `fd` stays open.
    let result = unsafe { libc::fstat(fd.as_raw_fd(), metadata.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot inspect {}", path.display()));
    }
    // SAFETY: a successful fstat initialized the structure.
    let metadata = unsafe { metadata.assume_init() };
    ensure!(
        metadata.st_mode & libc::S_IFMT == libc::S_IFDIR
            && metadata.st_uid == uid
            && metadata.st_mode & 0o7777 == 0o700,
        "{} is not a private directory of the session user",
        path.display()
    );
    Ok(())
}

fn open_directory(path: &Path, uid: libc::uid_t) -> Result<OwnedFd> {
    let path_string = path_cstring(path)?;
    // SAFETY: `path_string` is valid and the flags request a read-only directory FD.
    let fd = unsafe {
        libc::open(
            path_string.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot open {}", path.display()));
    }
    // SAFETY: a successful open transferred ownership of the descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    verify_directory(&fd, uid, path)?;
    Ok(fd)
}

fn open_subdirectory(parent: &OwnedFd, name: &str, uid: libc::uid_t) -> Result<OwnedFd> {
    let name = CString::new(name)?;
    // SAFETY: the parent and name are valid and the result is a new owned FD.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot open {}", name.to_string_lossy()));
    }
    // SAFETY: a successful openat transferred ownership of the descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    verify_directory(&fd, uid, Path::new(SPOOL_NAME))?;
    Ok(fd)
}

fn open_spool(runtime_dir: &Path, uid: libc::uid_t) -> Result<OwnedFd> {
    let runtime = open_directory(runtime_dir, uid)?;
    let base = open_subdirectory(&runtime, SPOOL_BASE, uid)?;
    open_subdirectory(&base, SPOOL_NAME, uid)
}

struct PendingJob {
    directory: OwnedFd,
    file: Option<File>,
    temporary_name: CString,
    published: bool,
}

impl PendingJob {
    fn create(directory: OwnedFd, job_id: u32) -> Result<Self> {
        let temporary_name = CString::new(format!(".uds-job-{job_id}-{}.tmp", std::process::id()))?;
        // SAFETY: the directory FD and name are valid; exclusive creation and
        // O_NOFOLLOW prevent replacement or symlink following.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                temporary_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error())
                .context("cannot create the temporary print job");
        }
        // SAFETY: a successful openat transferred ownership of the descriptor.
        let file = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            directory,
            file: Some(File::from(file)),
            temporary_name,
            published: false,
        })
    }

    fn write(mut self, input: &mut dyn Read, uid: libc::uid_t, gid: libc::gid_t) -> Result<Self> {
        let mut magic = [0u8; 5];
        input
            .read_exact(&mut magic)
            .context("empty CUPS print job")?;
        ensure!(magic == *b"%PDF-", "the CUPS job is not PDF");

        let file = self.file.as_mut().context("print job file is closed")?;
        file.write_all(&magic)?;
        let mut remaining = input.take(MAX_JOB_BYTES - magic.len() as u64 + 1);
        let copied = io::copy(&mut remaining, file)?;
        ensure!(
            magic.len() as u64 + copied <= MAX_JOB_BYTES,
            "the CUPS job exceeds the 256 MiB limit"
        );
        file.sync_all()?;
        // SAFETY: the FD belongs to this job; UID/GID came from the CUPS user.
        let result = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        if result != 0 {
            return Err(io::Error::last_os_error()).context("cannot assign the print job");
        }
        // SAFETY: the FD belongs to this job and the mode is a valid file mode.
        let result = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if result != 0 {
            return Err(io::Error::last_os_error()).context("cannot protect the print job");
        }
        Ok(self)
    }

    fn publish(mut self) -> Result<()> {
        self.file.take();
        let output_name = CString::new(OUTPUT_NAME)?;
        // SAFETY: both names and the directory FD remain valid. RENAME_NOREPLACE
        // publishes the completed PDF atomically without replacing a pending job.
        let result = unsafe {
            libc::renameat2(
                self.directory.as_raw_fd(),
                self.temporary_name.as_ptr(),
                self.directory.as_raw_fd(),
                output_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error()).context("cannot publish the print job");
        }
        self.published = true;
        Ok(())
    }
}

impl Drop for PendingJob {
    fn drop(&mut self) {
        if !self.published {
            // SAFETY: the directory and temporary name remain valid; failure is
            // harmless because the spool is removed with its session.
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), self.temporary_name.as_ptr(), 0);
            }
        }
    }
}

fn store_pdf(
    runtime_dir: &Path,
    uid: libc::uid_t,
    gid: libc::gid_t,
    job_id: u32,
    input: &mut dyn Read,
) -> Result<PathBuf> {
    let directory = open_spool(runtime_dir, uid)?;
    PendingJob::create(directory, job_id)?
        .write(input, uid, gid)?
        .publish()?;
    Ok(spool_path(runtime_dir).join(OUTPUT_NAME))
}

fn destination_exists(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.raw_os_error() == Some(libc::EEXIST))
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use super::*;

    fn private_runtime() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("runtime");
        let spool = runtime.join(SPOOL_BASE).join(SPOOL_NAME);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&spool)
            .unwrap();
        (root, runtime)
    }

    fn store(runtime: &Path, job_id: u32, content: &[u8]) -> Result<PathBuf> {
        let mut reader = content;
        store_pdf(
            runtime,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
            job_id,
            &mut reader,
        )
    }

    #[test]
    fn valid_pdf_is_private_and_owned_by_the_session_user() {
        let (_root, runtime) = private_runtime();
        let output = store(&runtime, 10, b"%PDF-1.7\nvalid\n").unwrap();

        assert_eq!(fs::read(&output).unwrap(), b"%PDF-1.7\nvalid\n");
        let metadata = fs::metadata(output).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.gid(), unsafe { libc::getegid() });
    }

    #[test]
    fn non_pdf_input_leaves_no_file_behind() {
        let (_root, runtime) = private_runtime();

        assert!(store(&runtime, 11, b"not a PDF").is_err());

        let spool = runtime.join(SPOOL_BASE).join(SPOOL_NAME);
        assert!(fs::read_dir(spool).unwrap().next().is_none());
    }

    #[test]
    fn a_symlinked_spool_is_rejected() {
        let (_root, runtime) = private_runtime();
        let spool = runtime.join(SPOOL_BASE).join(SPOOL_NAME);
        let target = runtime.join("elsewhere");
        fs::create_dir(&target).unwrap();
        fs::remove_dir(&spool).unwrap();
        std::os::unix::fs::symlink(target, &spool).unwrap();

        assert!(store(&runtime, 12, b"%PDF-1.7\n").is_err());
    }

    #[test]
    fn a_pending_job_is_never_overwritten() {
        let (_root, runtime) = private_runtime();
        let output = runtime.join(SPOOL_BASE).join(SPOOL_NAME).join(OUTPUT_NAME);
        fs::write(&output, b"original").unwrap();

        assert!(store(&runtime, 13, b"%PDF-1.7\nnew").is_err());

        assert_eq!(fs::read(output).unwrap(), b"original");
    }
}
