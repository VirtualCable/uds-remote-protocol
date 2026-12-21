// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! The ticket payload schema (protocol of ours, version 1).
//!
//! The payload travels in `remotes[0].extra` of the broker's ticket
//! response (the `connection` kind of the `actor/v3` `ticket` action,
//! which mirrors the tunnel ticket contract). The per-session PSK does NOT
//! live here: it comes from the response's `shared_secret` field, which
//! the broker generates when it creates the ticket and delivers both to us
//! (actor channel) and to the client (its own ticket path).

use serde::{Deserialize, Serialize};

/// Payload schema version. Unknown versions are rejected, never parsed
/// leniently.
pub const PAYLOAD_VERSION: u32 = 1;

/// What the broker answers to `start` inside `remotes[0].extra`
/// (the session definition; the PSK arrives separately in the
/// response's `shared_secret` field).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketPayload {
    /// Schema version ([`PAYLOAD_VERSION`]).
    pub version: u32,
    /// Auto-logon credentials for the credential provider; `None` means the
    /// machine must already have an interactive session (no auto-logon).
    #[serde(default)]
    pub credentials: Option<SessionCredentials>,
    /// Display policy the session must honour; `None` = capture as-is.
    #[serde(default)]
    pub display: Option<DisplayPolicy>,
    /// Video pipeline selection; `None` = agent defaults.
    #[serde(default)]
    pub video: Option<VideoPolicy>,
    /// Which optional channels the session offers (server is mandatory:
    /// the client cannot enable what this disables).
    #[serde(default)]
    pub channels: ChannelPolicy,
    /// Blank the desktop wallpaper during the session (§18.54; the shell
    /// animation reduction is unconditional — this is the only opt-in).
    #[serde(default)]
    pub wallpaper_off: bool,
    /// The broker does not know the logon credentials ("empty creds") and
    /// allows the client to supply them interactively after the handshake
    /// (`ControlMessage::SessionCredentials`). Off by default: without this
    /// flag the service never waits for nor accepts client credentials.
    #[serde(default)]
    pub interactive_credentials: bool,
    /// Console-conflict policy (§18.53): another user owns the console.
    #[serde(default)]
    pub console_conflict: server_config::ConsoleConflictPolicy,
    /// Whether the `ask` conflict message may reveal the console owner's
    /// name (privacy; off by default).
    #[serde(default)]
    pub console_conflict_reveal_user: bool,
    /// Ask timeout in seconds (fail-closed).
    #[serde(default = "default_conflict_timeout")]
    pub console_conflict_timeout_secs: u64,
    /// How a takeover evicts the console owner.
    #[serde(default)]
    pub console_takeover: server_config::TakeoverMode,
    /// Desktop environment the session should run (Linux): `"gnome"`,
    /// `"kde"`, `"kde-x11"`, `"xfce"`, `"mate"`, `"lxde"` or `"auto"`. A value the host
    /// cannot serve (unknown name, desktop not installed) falls back to the
    /// service's configured default — never to a payload error — and only if
    /// the default is unavailable too is the session refused
    /// (`SESSION_END_INVALID_DESKTOP`). `None` = the service decides.
    #[serde(default)]
    pub desktop: Option<String>,
}

fn default_conflict_timeout() -> u64 {
    server_config::DEFAULT_CONFLICT_TIMEOUT_SECS
}

/// Auto-logon credentials delivered per session by the broker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCredentials {
    /// Username.
    pub user: String,
    /// Domain; empty/"." pins the logon to the local accounts.
    #[serde(default)]
    pub domain: String,
    /// Password (only ever inside the authenticated actor channel).
    pub password: String,
}

/// Display policy: requested geometry and whether the client may override
/// it (plan §18.37).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DisplayPolicy {
    /// Horizontal resolution.
    pub width: u32,
    /// Vertical resolution.
    pub height: u32,
    /// Capture frames per second.
    pub fps: u32,
    /// `true` = the server resolution is fixed; the client scales locally.
    #[serde(default)]
    pub fixed: bool,
}

/// Video pipeline selection (codec preset and tuning overrides).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VideoPolicy {
    /// Codec preset name (from `codec::PRESETS`), e.g. `"ladder"`.
    pub preset: Option<String>,
    /// Codec-ladder overrides in wire form (`k=v,...`).
    pub ladder: Option<String>,
    /// Adaptive-fps overrides in wire form (`k=v,...`, §12.7).
    pub adaptive_fps: Option<String>,
}

/// Which optional channels the session offers. Defaults mirror the
/// conservative standalone defaults: audio and clipboard on, the rest off.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // a switch bag
pub struct ChannelPolicy {
    /// Audio out. The microphone input has its own switch, `mic`.
    pub audio: bool,
    /// Clipboard bridge.
    pub clipboard: bool,
    /// File transfer spool.
    pub storage: bool,
    /// Virtual smart card reader bridge.
    pub smartcard: bool,
    /// Webcam redirection (future).
    pub webcam: bool,
    /// Printer redirection (future, §21).
    pub printer: bool,
    /// The client may ask to lock the remote console (`LockRequest`).
    pub lock: bool,
    /// Client microphone input ("UDS Mic" source), from "Enable Microphone".
    pub mic: bool,
}

impl Default for ChannelPolicy {
    fn default() -> Self {
        Self {
            audio: true,
            clipboard: true,
            storage: false,
            smartcard: false,
            webcam: false,
            printer: false,
            lock: false,
            mic: false,
        }
    }
}

impl ChannelPolicy {
    /// Packs the switches into the service→agent wire bitmask
    /// (`protocol::service_ipc::CHANNEL_*`). Webcam, mic and lock travel their
    /// own ways (`cam_sink`, `mic_sink`, `allow_lock`). Microphone implies audio
    /// output: mic-only is deliberately normalized to audio+mic, never hidden mic.
    #[must_use]
    pub fn to_mask(self) -> u8 {
        use protocol::service_ipc as ipc;
        let mut mask = 0u8;
        mask |= if self.audio || self.mic {
            ipc::CHANNEL_AUDIO
        } else {
            0
        };
        mask |= if self.clipboard {
            ipc::CHANNEL_CLIPBOARD
        } else {
            0
        };
        mask |= if self.storage {
            ipc::CHANNEL_STORAGE
        } else {
            0
        };
        mask |= if self.smartcard {
            ipc::CHANNEL_SMARTCARD
        } else {
            0
        };
        mask |= if self.printer {
            ipc::CHANNEL_PRINTER
        } else {
            0
        };
        mask
    }
}

impl TicketPayload {
    /// Parses a payload from its JSON form, rejecting unknown versions.
    pub fn from_json(text: &str) -> anyhow::Result<Self> {
        Self::from_value(serde_json::from_str(text)?)
    }

    /// Parses a payload from an already-decoded JSON value (the
    /// `remotes[0].extra` field of the broker response).
    ///
    /// Strict by contract (§18.78): every field has a default, so a key must
    /// either be absent (default applies) or carry a valid value — an
    /// explicit `null`, an out-of-range number or an overlong string is an
    /// error, never a silent fallback.
    pub fn from_value(value: serde_json::Value) -> anyhow::Result<Self> {
        fn reject_nulls(value: &serde_json::Value, path: &str) -> anyhow::Result<()> {
            if let serde_json::Value::Object(map) = value {
                for (key, val) in map {
                    anyhow::ensure!(
                        !val.is_null(),
                        "ticket payload field {path}{key:?} is explicitly null (omit it instead)"
                    );
                    reject_nulls(val, &format!("{path}{key}."))?;
                }
            }
            Ok(())
        }
        reject_nulls(&value, "")?;
        let payload: Self = serde_json::from_value(value)?;
        anyhow::ensure!(
            payload.version == PAYLOAD_VERSION,
            "unsupported ticket payload version {} (expected {PAYLOAD_VERSION})",
            payload.version
        );
        if let Some(display) = &payload.display {
            anyhow::ensure!(
                (200..=7680).contains(&display.width) && (200..=7680).contains(&display.height),
                "ticket display policy {}x{} out of range (200..=7680 per axis)",
                display.width,
                display.height
            );
            anyhow::ensure!(
                (1..=60).contains(&display.fps),
                "ticket display fps {} out of range (1..=60)",
                display.fps
            );
        }
        if let Some(creds) = &payload.credentials {
            for (what, s) in [
                ("user", &creds.user),
                ("domain", &creds.domain),
                ("password", &creds.password),
            ] {
                anyhow::ensure!(
                    s.len() <= 1024,
                    "ticket credentials {what} exceeds 1024 bytes"
                );
            }
        }
        if let Some(video) = &payload.video {
            for (what, s) in [
                ("preset", &video.preset),
                ("ladder", &video.ladder),
                ("adaptive_fps", &video.adaptive_fps),
            ] {
                if let Some(s) = s {
                    anyhow::ensure!(s.len() <= 2048, "ticket video {what} exceeds 2048 bytes");
                }
            }
        }
        anyhow::ensure!(
            payload.console_conflict_timeout_secs <= 3600,
            "ticket console_conflict_timeout_secs {} out of range (<= 3600)",
            payload.console_conflict_timeout_secs
        );
        if let Some(desktop) = &payload.desktop {
            anyhow::ensure!(
                desktop.len() <= 64
                    && desktop
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "ticket desktop {desktop:?} is not a short desktop name"
            );
        }
        Ok(payload)
    }
}

/// A validated session: the PSK ready to use plus the parsed payload.
#[derive(Debug, Clone)]
pub struct SessionGrant {
    /// Per-session pre-shared key (the broker response's `shared_secret`,
    /// or the configured `shared_key` in standalone mode).
    pub key: [u8; 32],
    /// Auto-logon credentials, when the session defines them.
    pub credentials: Option<SessionCredentials>,
    /// Display policy (`None` = capture as-is).
    pub display: Option<DisplayPolicy>,
    /// Video pipeline selection (`None` = agent defaults).
    pub video: Option<VideoPolicy>,
    /// Channel switches.
    pub channels: ChannelPolicy,
    /// Blank the desktop wallpaper during the session (§18.54).
    pub wallpaper_off: bool,
    /// The client may supply the logon credentials interactively
    /// (`ControlMessage::SessionCredentials` right after the handshake).
    pub interactive_credentials: bool,
    /// Console-conflict policy (§18.53).
    pub console_conflict: server_config::ConsoleConflictPolicy,
    /// Whether the `ask` conflict message may reveal the console owner.
    pub console_conflict_reveal_user: bool,
    /// Ask timeout in seconds (fail-closed).
    pub console_conflict_timeout_secs: u64,
    /// How a takeover evicts the console owner.
    pub console_takeover: server_config::TakeoverMode,
    /// Desktop environment the ticket asks for (Linux; see
    /// [`TicketPayload::desktop`]).
    pub desktop: Option<String>,
    /// Stop-notification ticket (`None` = no stop notification).
    pub notify: Option<String>,
}

impl SessionGrant {
    /// Builds a grant from a payload plus the session PSK.
    #[must_use]
    pub fn from_payload(payload: TicketPayload, key: [u8; 32], notify: Option<String>) -> Self {
        Self {
            key,
            credentials: payload.credentials,
            display: payload.display,
            video: payload.video,
            channels: payload.channels,
            wallpaper_off: payload.wallpaper_off,
            interactive_credentials: payload.interactive_credentials,
            console_conflict: payload.console_conflict,
            console_conflict_reveal_user: payload.console_conflict_reveal_user,
            console_conflict_timeout_secs: payload.console_conflict_timeout_secs,
            console_takeover: payload.console_takeover,
            desktop: payload.desktop,
            notify,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip() {
        let json = r#"{"version": 1,
                "credentials": {"user": "u", "domain": "d", "password": "p"},
                "channels": {"audio": true, "clipboard": false, "storage": true,
                              "smartcard": false, "webcam": true, "printer": false}}"#;
        let payload = TicketPayload::from_json(json).unwrap();
        assert!(payload.credentials.is_some());
        assert!(payload.channels.storage);
        let grant = SessionGrant::from_payload(payload, [0x73; 32], Some("stop-ticket".into()));
        assert_eq!(grant.key[0], 0x73);
        assert_eq!(grant.notify.as_deref(), Some("stop-ticket"));
    }

    #[test]
    fn channel_policy_mask_matches_wire_bits() {
        use protocol::service_ipc as ipc;
        let policy = ChannelPolicy {
            audio: true,
            clipboard: false,
            storage: true,
            smartcard: false,
            webcam: false,
            printer: true,
            lock: true, // lock travels as allow_lock, not in the mask
            mic: true,  // mic travels as mic_sink, not in the mask
        };
        assert_eq!(
            policy.to_mask(),
            ipc::CHANNEL_AUDIO | ipc::CHANNEL_STORAGE | ipc::CHANNEL_PRINTER
        );
        assert_eq!(ChannelPolicy::default().to_mask(), ipc::CHANNELS_DEFAULT);
    }

    #[test]
    fn microphone_implies_audio_and_all_off_is_an_empty_mask() {
        let mic_only = ChannelPolicy {
            audio: false,
            mic: true,
            ..ChannelPolicy::default()
        };
        assert_ne!(mic_only.to_mask() & protocol::service_ipc::CHANNEL_AUDIO, 0);

        let all_off = ChannelPolicy {
            audio: false,
            clipboard: false,
            ..ChannelPolicy::default()
        };
        assert_eq!(all_off.to_mask(), 0);
    }

    #[test]
    fn payload_keeps_video_preset_from_broker() {
        let payload =
            TicketPayload::from_json(r#"{"version": 1, "video": {"preset": "vp9-balanced"}}"#)
                .expect("valid payload");
        let video = payload.video.expect("video policy present");
        assert_eq!(video.preset.as_deref(), Some("vp9-balanced"));
    }

    #[test]
    fn payload_rejects_unknown_version() {
        assert!(TicketPayload::from_json(r#"{"version": 99}"#).is_err());
    }

    #[test]
    fn payload_defaults_are_conservative() {
        let payload = TicketPayload::from_json(r#"{"version": 1}"#).unwrap();
        assert!(payload.credentials.is_none());
        assert!(payload.channels.audio);
        assert!(!payload.channels.smartcard);
    }

    #[test]
    fn payload_mic_switch_is_independent_of_audio() {
        let payload = TicketPayload::from_json(
            r#"{"version": 1, "channels": {"audio": false, "mic": true}}"#,
        )
        .unwrap();
        assert!(payload.channels.mic);
        assert!(!payload.channels.audio);
        let older =
            TicketPayload::from_json(r#"{"version": 1, "channels": {"audio": true}}"#).unwrap();
        assert!(!older.channels.mic);
    }

    #[test]
    fn payload_rejects_explicit_nulls() {
        // §18.78: a field is absent (default applies) or valid; explicit
        // null is an error, at any nesting level.
        assert!(TicketPayload::from_json(r#"{"version": 1, "display": null}"#).is_err());
        assert!(TicketPayload::from_json(r#"{"version": 1, "video": {"preset": null}}"#).is_err());
    }

    #[test]
    fn payload_desktop_reaches_the_grant() {
        let payload =
            TicketPayload::from_json(r#"{"version": 1, "desktop": "kde"}"#).expect("valid payload");
        let grant = SessionGrant::from_payload(payload, [0x73; 32], None);
        assert_eq!(grant.desktop.as_deref(), Some("kde"));
        let payload = TicketPayload::from_json(r#"{"version": 1}"#).expect("valid payload");
        assert!(
            SessionGrant::from_payload(payload, [0x73; 32], None)
                .desktop
                .is_none()
        );
        // A desktop value is validated for shape, not for meaning: an unknown
        // name is the runner's fallback case, never a payload error.
        assert!(TicketPayload::from_json(r#"{"version": 1, "desktop": "gnoem"}"#).is_ok());
        assert!(TicketPayload::from_json(r#"{"version": 1, "desktop": "kde; rm -rf /"}"#).is_err());
    }

    #[test]
    fn payload_rejects_out_of_range_display() {
        assert!(
            TicketPayload::from_json(
                r#"{"version": 1, "display": {"width": 99999, "height": 1080, "fps": 30}}"#
            )
            .is_err()
        );
        assert!(
            TicketPayload::from_json(
                r#"{"version": 1, "display": {"width": 1920, "height": 1080, "fps": 0}}"#
            )
            .is_err()
        );
        assert!(
            TicketPayload::from_json(
                r#"{"version": 1, "display": {"width": 1920, "height": 1080, "fps": 30}}"#
            )
            .is_ok()
        );
    }
}
