// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Current broker and `own_token` of the UDS actor installed on this machine.
//!
//! The token is read for every broker operation, so actor token rotation does
//! not require a service restart. A missing token is valid: the broker decides
//! whether the ticket requires actor authentication (Standard) or stands on
//! its own (Unmanaged). `master_token` is never a substitute.

use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// Current `own_token` of the actor, or `None` when there is no usable token.
pub trait ActorTokenSource: Send + Sync {
    /// Returns the current token, or `None` when the ticket must go alone.
    fn own_token(&self) -> Result<Option<String>>;
}

/// A machine without an actor token: the broker gets the ticket alone.
#[derive(Debug, Default)]
pub struct NoActorTokens;

impl ActorTokenSource for NoActorTokens {
    fn own_token(&self) -> Result<Option<String>> {
        Ok(None)
    }
}

/// The actor installed where the service looks for one at start.
pub struct ActorLink {
    /// Broker REST root, ending in `/`.
    pub broker_url: String,
    /// TLS verification the actor uses with its broker.
    pub verify_ssl: bool,
    /// Source of the actor's current `own_token`.
    pub tokens: Arc<dyn ActorTokenSource>,
}

/// Only these actor fields are read. `master_token` is deliberately absent.
#[derive(serde::Deserialize)]
struct ActorFields {
    broker_url: Option<String>,
    verify_ssl: Option<bool>,
    own_token: Option<String>,
}

/// Validates a token without ever accepting an empty string.
pub fn checked_token(token: &str) -> Result<String> {
    let token = token.trim();
    ensure!(
        !token.is_empty(),
        "UDS actor own_token is missing or not initialized"
    );
    ensure!(
        token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
        "UDS actor own_token holds a character the broker does not issue"
    );
    Ok(token.to_owned())
}

/// Broker and TLS setting captured when the service started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorRoot {
    broker_url: String,
    verify_ssl: bool,
}

fn root_of(fields: &ActorFields) -> Result<ActorRoot> {
    let broker_url = fields.broker_url.clone().unwrap_or_default();
    ensure!(!broker_url.is_empty(), "UDS actor config has no broker_url");
    ensure!(
        broker_url.ends_with('/'),
        "UDS actor broker_url must end with '/'"
    );
    check_broker_root(&broker_url)?;
    let verify_ssl = fields
        .verify_ssl
        .context("UDS actor config has no verify_ssl")?;
    Ok(ActorRoot {
        broker_url,
        verify_ssl,
    })
}

/// Returns the current token only while the actor still targets the broker
/// captured at startup. No token is a valid result, not an authentication error.
fn token_while_unchanged(fields: &ActorFields, started: &ActorRoot) -> Result<Option<String>> {
    ensure!(
        root_of(fields)? == *started,
        "the UDS actor's broker or TLS setting changed after the service started; restart the service"
    );
    fields.own_token.as_deref().map(checked_token).transpose()
}

fn link_of(
    fields: &ActorFields,
    tokens_for: impl FnOnce(ActorRoot) -> Arc<dyn ActorTokenSource>,
) -> Result<ActorLink> {
    let root = root_of(fields)?;
    let tokens = tokens_for(root.clone());
    Ok(ActorLink {
        broker_url: root.broker_url,
        verify_ssl: root.verify_ssl,
        tokens,
    })
}

fn check_broker_root(broker_url: &str) -> Result<()> {
    let root = reqwest::Url::parse(broker_url).context("UDS actor broker_url is not a URL")?;
    ensure!(
        matches!(root.scheme(), "http" | "https"),
        "UDS actor broker_url must be http or https"
    );
    ensure!(
        root.host_str().is_some(),
        "UDS actor broker_url has no host"
    );
    ensure!(
        root.username().is_empty() && root.password().is_none(),
        "UDS actor broker_url must not carry credentials"
    );
    ensure!(
        root.query().is_none() && root.fragment().is_none(),
        "UDS actor broker_url must not carry a query or a fragment"
    );
    Ok(())
}

/// Registry values are base64-encoded JSON. Parser errors never echo secrets.
fn registry_fields(encoded: &[u8]) -> Result<ActorFields> {
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| anyhow::anyhow!("UDS actor registry config is not base64"))?;
    serde_json::from_slice(&decoded)
        .map_err(|_| anyhow::anyhow!("UDS actor registry config is not valid JSON"))
}

/// Decodes the actor's current token from its registry representation.
pub fn decode_actor_own_token(encoded: &[u8], started: &ActorRoot) -> Result<Option<String>> {
    token_while_unchanged(&registry_fields(encoded)?, started)
}

/// Decodes the actor's broker link from its registry representation.
pub fn decode_actor_link(
    encoded: &[u8],
    tokens_for: impl FnOnce(ActorRoot) -> Arc<dyn ActorTokenSource>,
) -> Result<ActorLink> {
    link_of(&registry_fields(encoded)?, tokens_for)
}

/// Token source backed by the actor's TOML configuration file.
#[cfg(unix)]
#[derive(Debug)]
pub struct FileActorTokenSource {
    path: std::path::PathBuf,
    started: ActorRoot,
}

#[cfg(unix)]
impl FileActorTokenSource {
    /// Creates a source that rereads `path` for every operation.
    #[must_use]
    pub fn new(path: &std::path::Path, started: ActorRoot) -> Self {
        Self {
            path: path.to_path_buf(),
            started,
        }
    }
}

#[cfg(unix)]
const MAX_ACTOR_CONFIG_BYTES: u64 = 1024 * 1024;

/// A FIFO or device cannot block the async handshake by pretending to be the
/// actor configuration. The descriptor is checked again before reading it.
#[cfg(unix)]
fn open_actor_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

#[cfg(unix)]
fn read_actor_fields(file: std::fs::File, path: &std::path::Path) -> Result<ActorFields> {
    use std::io::Read;

    let meta = file
        .metadata()
        .with_context(|| format!("reading UDS actor config {}", path.display()))?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_ACTOR_CONFIG_BYTES,
        "UDS actor config {} must be a regular file of at most {} bytes",
        path.display(),
        MAX_ACTOR_CONFIG_BYTES
    );
    let mut text = String::new();
    file.take(MAX_ACTOR_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading UDS actor config {}", path.display()))?;
    ensure!(
        text.len() as u64 <= MAX_ACTOR_CONFIG_BYTES,
        "UDS actor config {} grew past {} bytes while it was read",
        path.display(),
        MAX_ACTOR_CONFIG_BYTES
    );
    toml::from_str(&text)
        .map_err(|_| anyhow::anyhow!("parsing UDS actor config {}", path.display()))
}

#[cfg(unix)]
fn read_actor_file(path: &std::path::Path) -> Result<ActorFields> {
    let file = open_actor_file(path)
        .with_context(|| format!("reading UDS actor config {}", path.display()))?;
    read_actor_fields(file, path)
}

#[cfg(unix)]
impl ActorTokenSource for FileActorTokenSource {
    fn own_token(&self) -> Result<Option<String>> {
        token_while_unchanged(&read_actor_file(&self.path)?, &self.started)
    }
}

/// An explicitly named actor file must exist and be readable.
#[cfg(unix)]
pub fn read_file_actor(path: &std::path::Path) -> Result<ActorLink> {
    let fields = read_actor_file(path)?;
    link_of(&fields, |started| {
        Arc::new(FileActorTokenSource::new(path, started))
    })
}

/// The default actor file may be absent, which means no actor is installed.
#[cfg(unix)]
pub fn discover_file_actor(path: &std::path::Path) -> Result<Option<ActorLink>> {
    match open_actor_file(path) {
        Ok(file) => {
            let fields = read_actor_fields(file, path)?;
            link_of(&fields, |started| {
                Arc::new(FileActorTokenSource::new(path, started))
            })
            .map(Some)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && nothing_at(path) => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("reading UDS actor config {}", path.display()))
        }
    }
}

#[cfg(unix)]
fn nothing_at(path: &std::path::Path) -> bool {
    let missing = |entry: &std::path::Path| matches!(entry.symlink_metadata(), Err(err) if err.kind() == std::io::ErrorKind::NotFound);
    let unresolvable_link = |dir: &std::path::Path| {
        dir.symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
            && dir.metadata().is_err()
    };
    missing(path) && !path.ancestors().skip(1).any(unresolvable_link)
}

/// Returns the actor's platform configuration path, or `None` in a debug
/// build without a home directory.
#[cfg(unix)]
#[must_use]
pub fn default_actor_config_path() -> Option<std::path::PathBuf> {
    actor_config_path(cfg!(debug_assertions), std::env::var_os("HOME"))
}

#[cfg(unix)]
fn actor_config_path(debug: bool, home: Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    if !debug {
        return Some(std::path::PathBuf::from("/etc/udsactor/udsactor.cfg"));
    }
    home.filter(|home| !home.is_empty())
        .map(|home| std::path::PathBuf::from(home).join(".config/udsactor/udsactor.cfg"))
}

/// Token source backed by the actor's registry configuration.
#[cfg(windows)]
#[derive(Debug)]
pub struct RegistryActorTokenSource {
    started: ActorRoot,
}

#[cfg(windows)]
impl ActorTokenSource for RegistryActorTokenSource {
    fn own_token(&self) -> Result<Option<String>> {
        let encoded =
            read_actor_registry_value()?.context("the UDS actor registry value is gone")?;
        decode_actor_own_token(&encoded, &self.started)
    }
}

/// Discovers the actor's broker link from its registry configuration.
#[cfg(windows)]
pub fn discover_registry_actor() -> Result<Option<ActorLink>> {
    read_actor_registry_value()?
        .map(|encoded| {
            decode_actor_link(&encoded, |started| {
                Arc::new(RegistryActorTokenSource { started })
            })
        })
        .transpose()
}

#[cfg(windows)]
struct RegistryKey(windows::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by RegOpenKeyExW and is closed only here.
        let _ = unsafe { windows::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

#[cfg(windows)]
fn read_actor_registry_value() -> Result<Option<Vec<u8>>> {
    use windows::{
        Win32::{
            Foundation::ERROR_FILE_NOT_FOUND,
            System::Registry::{
                HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegOpenKeyExW,
                RegQueryValueExW,
            },
        },
        core::w,
    };

    let root = if std::env::var("UDS_ACTOR_TEST").is_ok() || cfg!(debug_assertions) {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };

    let mut hkey = HKEY::default();
    // SAFETY: `hkey` is a valid out pointer and the path is a static wide string.
    let status = unsafe {
        RegOpenKeyExW(
            root,
            w!("SOFTWARE\\UDSActor"),
            None,
            KEY_QUERY_VALUE,
            &raw mut hkey,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        status.is_ok(),
        "opening the UDS actor registry key failed: Win32 error {}",
        status.0
    );
    let key = RegistryKey(hkey);

    let mut size: u32 = 0;
    // SAFETY: a null data pointer only requests the value size.
    let status = unsafe { RegQueryValueExW(key.0, None, None, None, None, Some(&raw mut size)) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        status.is_ok(),
        "reading the UDS actor registry value size failed: Win32 error {}",
        status.0
    );

    let mut data = vec![0u8; size as usize];
    // SAFETY: `data` has the length reported by the previous call.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            None,
            None,
            None,
            Some(data.as_mut_ptr()),
            Some(&raw mut size),
        )
    };
    ensure!(
        status.is_ok(),
        "reading the UDS actor registry value failed: Win32 error {}",
        status.0
    );
    data.truncate(size as usize);
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_value(json: &str) -> Vec<u8> {
        STANDARD.encode(json).into_bytes()
    }

    fn started() -> ActorRoot {
        ActorRoot {
            broker_url: "https://broker.example.com/uds/rest/".to_owned(),
            verify_ssl: true,
        }
    }

    #[test]
    fn decode_reads_own_token() {
        let token = decode_actor_own_token(
            &registry_value(
                r#"{"broker_url":"https://broker.example.com/uds/rest/","verify_ssl":true,"own_token":"first"}"#,
            ),
            &started(),
        )
        .expect("own_token");
        assert_eq!(token.as_deref(), Some("first"));
    }

    #[test]
    fn decode_allows_an_actor_without_a_token() {
        let token = decode_actor_own_token(
            &registry_value(
                r#"{"broker_url":"https://broker.example.com/uds/rest/","verify_ssl":true,"own_token":null}"#,
            ),
            &started(),
        )
        .expect("an unmanaged actor may not have a token yet");
        assert_eq!(token, None);
    }

    #[test]
    fn decode_never_falls_back_to_master_token() {
        let master_only = registry_value(
            r#"{"broker_url":"https://broker.example.com/uds/rest/","verify_ssl":true,"master_token":"master"}"#,
        );
        let token = decode_actor_own_token(&master_only, &started())
            .expect("a missing own token means ticket-only authentication");
        assert_eq!(token, None);
    }

    #[test]
    fn decode_rejects_a_changed_broker() {
        let moved = registry_value(
            r#"{"broker_url":"https://other.example.com/uds/rest/","verify_ssl":true,"own_token":"first"}"#,
        );
        assert!(decode_actor_own_token(&moved, &started()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_actor_rereads_the_current_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("udsactor.cfg");
        let write = |token: &str| {
            std::fs::write(
                &path,
                format!(
                    "broker_url = \"https://broker.example.com/uds/rest/\"\nverify_ssl = true\nown_token = \"{token}\"\n"
                ),
            )
            .expect("write actor config");
        };
        write("first");
        let actor = read_file_actor(&path).expect("actor");

        assert_eq!(
            actor.tokens.own_token().expect("first").as_deref(),
            Some("first")
        );
        write("second");
        assert_eq!(
            actor.tokens.own_token().expect("second").as_deref(),
            Some("second")
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_actor_allows_a_missing_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("udsactor.cfg");
        std::fs::write(
            &path,
            "broker_url = \"https://broker.example.com/uds/rest/\"\nverify_ssl = true\n",
        )
        .expect("write actor config");
        let actor = read_file_actor(&path).expect("actor");

        assert_eq!(actor.tokens.own_token().expect("no token"), None);
    }
}
