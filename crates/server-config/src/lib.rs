// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Server configuration (TOML) and ticket validation.
//!
//! The reference server supports two connection methods, selected with
//! `connection_method` in the config file:
//!
//! - `"oneshot"` (the default): a random 48-byte ticket is generated on
//!   startup and printed to stdout; each accepted session must present it.
//!   This is the laboratory mode used throughout development.
//! - `"standalone"`: a fixed, human-typed ticket is configured once and
//!   accepted indefinitely, with optional session parameters (credentials
//!   for the credential provider auto-logon, display geometry, channel
//!   switches). This is the reference/broker-less mode: it exists for
//!   evaluation and as the living example the real broker-backed validator
//!   (phase 4) will mirror. It is NOT a production authentication
//!   mechanism — a real deployment validates and rotates tickets through
//!   the UDS broker.
//!
//! A human ticket is mapped to the wire ticket (`[u8; TICKET_LENGTH]`) as
//! SHA-384 of its UTF-8 bytes, so any string works.
//!
//! File lookup order (first hit wins): the `--config` path, then
//! `uds-rp-server.toml` in the current directory, then next to the
//! executable, then the platform config directory
//! (`/etc/uds-rp/` on Unix, `C:\ProgramData\VirtualCable\UDSRP\` on
//! Windows).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::Digest as _;

use protocol::TICKET_LENGTH;
use protocol::crypt::consts;

/// Default config file name.
pub const CONFIG_FILE_NAME: &str = "uds-rp-server.toml";

/// The shared key published in the shipped example configuration
/// (`crates/server/uds-rp-server.example.toml`) and in the project
/// documentation. It is public knowledge, so a deployment that keeps it is
/// not protected by the possession proof at all: any peer that reads the
/// repository can derive the session keys and complete the handshake.
const PUBLISHED_EXAMPLE_KEY: [u8; consts::KEY_LENGTH] = [
    0x73, 0x3b, 0x5b, 0x19, 0x75, 0x4e, 0xbb, 0x4a, 0xf7, 0x5e, 0xfa, 0x1b, 0x88, 0x5e, 0x07, 0x81,
    0x16, 0xb8, 0x5a, 0xbb, 0x84, 0x88, 0xc4, 0x38, 0x10, 0x78, 0xbf, 0x5f, 0xcb, 0x90, 0x95, 0x8c,
];

/// Decodes the configured shared key and rejects the values that offer no
/// protection: the key published in the shipped example configuration and
/// the all-zero key. Both are public knowledge, so a deployment that keeps
/// one of them hands every peer that can read the repository a valid
/// session credential.
pub fn resolve_shared_key(hex: &str) -> Result<[u8; consts::KEY_LENGTH]> {
    anyhow::ensure!(
        !hex.is_empty(),
        "shared_key must not be empty (hex, 32 bytes)"
    );
    let key: [u8; consts::KEY_LENGTH] = protocol::hex::decode(hex).context("bad shared_key hex")?;
    anyhow::ensure!(
        key != [0u8; consts::KEY_LENGTH],
        "shared_key must not be all zeros (it is public knowledge)"
    );
    anyhow::ensure!(
        key != PUBLISHED_EXAMPLE_KEY,
        "shared_key is the value published in the shipped example configuration; generate a private one with `openssl rand -hex 32`"
    );
    Ok(key)
}

/// Top-level server configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// `oneshot` or `standalone`.
    pub connection_method: ConnectionMethod,
    /// Shared key (hex, 32 bytes) for the encrypted handshake.
    pub shared_key: String,
    /// Listen address.
    pub bind: SocketAddr,
    /// Standalone section (required when `connection_method = "standalone"`).
    pub standalone: Option<StandaloneConfig>,
    /// Broker section used by the service when `connection_method = "pq"`.
    /// An installed actor supplies these values instead; this section is then optional.
    pub broker: Option<BrokerConfig>,
    /// Quality policy (`[quality]` table, §18.69): ceilings, hard floors,
    /// pressure weights and the level table. Defaults reproduce the fixed
    /// §12.5 ladder.
    pub quality: QualityConfig,
    /// Hardening caps against untrusted clients (`[limits]` table, §18.78).
    /// Absent keys keep the defaults; an explicit invalid value is a config
    /// error, never a silent fallback.
    pub limits: LimitsConfig,
    /// XKB names seeded into Linux headless sessions (`[xkb]` table). Every
    /// key is optional; see [`XkbConfig`] for the resolution order.
    pub xkb: XkbConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            connection_method: ConnectionMethod::Oneshot,
            shared_key: String::new(),
            bind: SocketAddr::from(([0, 0, 0, 0], 19790)),
            standalone: None,
            broker: None,
            quality: QualityConfig::default(),
            limits: LimitsConfig::default(),
            xkb: XkbConfig::default(),
        }
    }
}

/// The `[xkb]` section: XKB names the Linux runner seeds into the headless
/// sessions it starts (the session layout on X11/GNOME and the keymap of the
/// agent's virtual keyboard). Every key is optional; each one resolves, in
/// order, from this section, the `XKB_DEFAULT_*` environment, the system
/// keyboard configuration (`/etc/default/keyboard`) and finally
/// `evdev`/`pc105`/`us`.
///
/// The installer is expected to fill this in once (from `localectl status`
/// at install time), so the layout comes from our own configuration instead
/// of a distribution-specific file read at runtime. The seeded value is only
/// a default for sessions without their own choice: sources the user picked
/// always win on top of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct XkbConfig {
    /// XKB rules set (e.g. `"evdev"`).
    pub rules: Option<String>,
    /// Keyboard model (e.g. `"pc105"`).
    pub model: Option<String>,
    /// Layout name (e.g. `"es"`, `"us"`, `"de"`).
    pub layout: Option<String>,
    /// Layout variant; absent or empty for none.
    pub variant: Option<String>,
    /// XKB options; absent or empty for none.
    pub options: Option<String>,
}

/// The `[limits]` section (§18.78): hardening caps against untrusted
/// clients. Absent keys keep the defaults, so a config without the section
/// behaves exactly as before.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    /// Storage spool quota in MiB (a client cannot fill the server's disk
    /// with uploads past this).
    pub spool_quota_mb: u32,
    /// Clipboard text payload cap in KiB (the wire ceiling stays 8 MiB for
    /// future richer formats; this caps what the bridge accepts as text).
    pub clipboard_max_kb: u32,
    /// Maximum injected input events per second (token bucket; releases
    /// always pass so a flood cannot leave keys stuck).
    pub input_events_per_sec: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            spool_quota_mb: 256,
            clipboard_max_kb: 1024,
            input_events_per_sec: 2000,
        }
    }
}

impl LimitsConfig {
    /// Validates ranges; call after loading the file.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            (1..=65536).contains(&self.spool_quota_mb),
            "limits.spool_quota_mb must be in 1..=65536"
        );
        anyhow::ensure!(
            (16..=8192).contains(&self.clipboard_max_kb),
            "limits.clipboard_max_kb must be in 16..=8192"
        );
        anyhow::ensure!(
            (100..=100_000).contains(&self.input_events_per_sec),
            "limits.input_events_per_sec must be in 100..=100000"
        );
        Ok(())
    }
}

/// One row of the `[quality.levels]` table (§18.69). Maps 1:1 onto
/// `protocol::LevelSpec`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct QualityLevelConfig {
    /// Fraction of the video ceiling bitrate (0, 1].
    pub video_factor: f64,
    /// Capture fps ceiling at this level.
    pub fps: u32,
    /// Fraction of the audio ceiling bitrate (0, 1].
    pub audio_factor: f64,
    /// JPEG quality for the rects regime (1-100).
    pub jpeg_quality: i32,
    /// libvpx `cpu_used` for the VP9 regime (0-8).
    pub vp9_speed: i32,
    /// Safety-net keyframe interval in seconds at this level (§18.74).
    pub kf_secs: u32,
}

impl Default for QualityLevelConfig {
    fn default() -> Self {
        Self {
            video_factor: 1.0,
            fps: 30,
            audio_factor: 1.0,
            jpeg_quality: 80,
            vp9_speed: 8,
            kf_secs: 30,
        }
    }
}

/// The `[quality]` section (§18.69). Absent keys keep the §12.5 defaults, so
/// a config without the section behaves exactly as before.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct QualityConfig {
    /// Video bitrate ceiling (kbps). `None` = auto from the session
    /// resolution: 2000 at ≤1080p, scaling ~sqrt(pixels) above (4K ≈ 4000).
    pub video_kbps: Option<u32>,
    /// Audio bitrate ceiling (kbps).
    pub audio_kbps: u32,
    /// Hard video floor (kbps); only settable here, never via ticket data.
    pub video_floor_kbps: u32,
    /// Hard audio floor (kbps; 6 is the lowest sane Opus target).
    pub audio_floor_kbps: u32,
    /// Hard fps floor ("miner" guard): neither axis ever goes below this.
    pub min_fps_guaranteed: u32,
    /// Economy mode (§18.70): video budget in kbps for per-byte-billed
    /// deployments (cloud egress). `None` = best quality up to the ceiling.
    pub budget_kbps: Option<u32>,
    /// Pressure weights (normalized internally; §18.69).
    pub weight_change: f64,
    /// See `weight_change` (encoder load).
    pub weight_cpu: f64,
    /// See `weight_change` (bandwidth utilization; gated by congestion).
    pub weight_bandwidth: f64,
    /// Content-axis pressure above which a sample counts as bad.
    pub pressure_hi: f64,
    /// Content-axis pressure below which a sample counts as good.
    pub pressure_lo: f64,
    /// RTT / baseline above which a network sample counts as bad.
    pub rtt_bad_factor: f64,
    /// Absolute slack added to the RTT bad threshold (ms).
    pub rtt_bad_slack_ms: u64,
    /// Hard floor for the effective RTT baseline (ms). On LANs the window
    /// minimum collapses to sub-ms values and the bad threshold lands inside
    /// decode/scheduling noise, pinning the ladder with phantom congestion
    /// (§18.71 BUG-C2). `0` disables the floor.
    pub rtt_baseline_floor_ms: u64,
    /// Jitter above which a network sample counts as bad (ms).
    pub jitter_bad_ms: u64,
    /// Loss rate above which a network sample counts as bad (0-1).
    pub loss_bad: f64,
    /// Consecutive bad samples to step down one level (both axes).
    pub bad_to_down: u32,
    /// Consecutive good samples to step up one level (both axes).
    pub good_to_up: u32,
    /// Minimum seconds between two raises (both axes).
    pub raise_cooldown_secs: u64,
    /// H264 hardware rate control (§18.76): `Cbr` keeps the bitrate as a
    /// hard target (bandwidth bounded, quality floats with content);
    /// `Quality` keeps quality constant and lets bandwidth float (NVENC:
    /// const-QP with `h264_qp`; Media Foundation: quality VBR with
    /// `h264_quality`).
    pub h264_rc: H264Rc,
    /// QP for the NVENC const-QP mode (0-51; lower = better). Default 23.
    pub h264_qp: u32,
    /// Quality value for the MFT quality mode (1-100; higher = better).
    /// Default 75.
    pub h264_quality: u32,
    /// libvpx adaptive-quantization mode for the VP9 software leg (0 off,
    /// 3 perceptual; §18.76). No effect on MF/NVENC legs.
    pub vp9_aq: u32,
    /// Extra audio pipeline latency (ms) subtracted from the audio capture
    /// stamp, on top of the measured ring backlog. The audio path through
    /// the session's sound server (app buffer → sink → monitor) adds a
    /// constant delay the ring cannot see; fast video capture paths (X11
    /// DAMAGE) then expose it as lips moving ahead of the sound. Wayland
    /// video capture carries a similar constant latency, so it keeps 0.
    pub audio_extra_delay_ms: u32,
    /// The level table, N0 (full) first; validated monotonic on load.
    pub levels: Vec<QualityLevelConfig>,
}

/// H264 hardware rate-control mode (§18.76), `[quality] h264_rc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum H264Rc {
    /// Constant bitrate: the bitrate is a hard target (default). Bandwidth
    /// is bounded; quality floats with the content.
    #[default]
    Cbr,
    /// Quality-constrained VBR with a hard ceiling: average bitrate = the
    /// video ceiling, peak = 2× ceiling. Quality stays steadier than CBR
    /// on complex scenes without ever blowing the bandwidth budget.
    #[serde(rename = "vbr_hq")]
    VbrHq,
    /// Constant quality: bandwidth floats freely to hold the quality knob
    /// (NVENC: const-QP `h264_qp`; MFT: quality VBR `h264_quality`).
    /// No byte ceiling — for LANs/labs, not for billed egress.
    Quality,
}

impl H264Rc {
    /// Wire token (`h264rc=`).
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Cbr => "cbr",
            Self::VbrHq => "vbr_hq",
            Self::Quality => "quality",
        }
    }
}

impl Default for QualityConfig {
    fn default() -> Self {
        let net = protocol::QualityPolicy::standard(10_000);
        let pressure = protocol::PressurePolicy::default();
        Self {
            video_kbps: None,
            audio_kbps: 64,
            video_floor_kbps: net.video_floor_kbps,
            audio_floor_kbps: net.audio_floor_kbps,
            min_fps_guaranteed: 1,
            budget_kbps: None,
            weight_change: pressure.weight_change,
            weight_cpu: pressure.weight_cpu,
            weight_bandwidth: pressure.weight_bandwidth,
            pressure_hi: pressure.pressure_hi,
            pressure_lo: pressure.pressure_lo,
            rtt_bad_factor: net.rtt_bad_factor,
            rtt_bad_slack_ms: net.rtt_bad_slack_micros / 1_000,
            rtt_baseline_floor_ms: net.baseline_floor_micros / 1_000,
            jitter_bad_ms: net.jitter_bad_micros / 1_000,
            loss_bad: net.loss_bad,
            bad_to_down: net.bad_to_down,
            good_to_up: net.good_to_up,
            raise_cooldown_secs: 10,
            h264_rc: H264Rc::Cbr,
            h264_qp: 23,
            h264_quality: 75,
            vp9_aq: 0,
            audio_extra_delay_ms: 0,
            levels: protocol::default_levels()
                .iter()
                .map(|l| QualityLevelConfig {
                    video_factor: l.video_factor,
                    fps: l.fps,
                    audio_factor: l.audio_factor,
                    jpeg_quality: l.jpeg_quality,
                    vp9_speed: l.vp9_speed,
                    kf_secs: l.kf_secs,
                })
                .collect(),
        }
    }
}

impl QualityConfig {
    /// Validates ranges and table monotonicity; call after loading the file.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.levels.is_empty(),
            "quality.levels must have at least one row"
        );
        anyhow::ensure!(
            self.levels.len() <= 7,
            "quality.levels: at most 7 rows (got {})",
            self.levels.len()
        );
        for (i, l) in self.levels.iter().enumerate() {
            anyhow::ensure!(
                (0.0..=1.0).contains(&l.video_factor) && l.video_factor > 0.0,
                "quality.levels[{i}].video_factor must be in (0, 1]"
            );
            anyhow::ensure!(
                (1..=60).contains(&l.fps),
                "quality.levels[{i}].fps must be in 1..=60"
            );
            anyhow::ensure!(
                (0.0..=1.0).contains(&l.audio_factor) && l.audio_factor > 0.0,
                "quality.levels[{i}].audio_factor must be in (0, 1]"
            );
            anyhow::ensure!(
                (1..=100).contains(&l.jpeg_quality),
                "quality.levels[{i}].jpeg_quality must be in 1..=100"
            );
            anyhow::ensure!(
                (0..=8).contains(&l.vp9_speed),
                "quality.levels[{i}].vp9_speed must be in 0..=8"
            );
            anyhow::ensure!(
                (1..=300).contains(&l.kf_secs),
                "quality.levels[{i}].kf_secs must be in 1..=300"
            );
            if let Some(prev) = i.checked_sub(1).map(|p| &self.levels[p]) {
                anyhow::ensure!(
                    l.video_factor <= prev.video_factor
                        && l.fps <= prev.fps
                        && l.audio_factor <= prev.audio_factor,
                    "quality.levels[{i}] must not exceed the previous row \
                     (monotonic non-increasing factors/fps)"
                );
            }
        }
        anyhow::ensure!(
            self.video_floor_kbps > 0,
            "quality.video_floor_kbps must be > 0"
        );
        anyhow::ensure!(
            self.audio_floor_kbps > 0,
            "quality.audio_floor_kbps must be > 0"
        );
        anyhow::ensure!(
            self.min_fps_guaranteed >= 1,
            "quality.min_fps_guaranteed must be >= 1"
        );
        if let Some(budget) = self.budget_kbps {
            anyhow::ensure!(budget > 0, "quality.budget_kbps must be > 0 when set");
        }
        anyhow::ensure!(
            self.weight_change >= 0.0 && self.weight_cpu >= 0.0 && self.weight_bandwidth >= 0.0,
            "quality.weight_* must be >= 0"
        );
        anyhow::ensure!(
            (0.0..1.0).contains(&self.pressure_lo)
                && (0.0..=1.0).contains(&self.pressure_hi)
                && self.pressure_lo < self.pressure_hi,
            "quality.pressure_lo/pressure_hi must satisfy 0 < lo < hi <= 1"
        );
        anyhow::ensure!(
            self.rtt_bad_factor >= 1.0,
            "quality.rtt_bad_factor must be >= 1"
        );
        anyhow::ensure!(
            (0.0..1.0).contains(&self.loss_bad),
            "quality.loss_bad must be in (0, 1)"
        );
        anyhow::ensure!(self.bad_to_down >= 1, "quality.bad_to_down must be >= 1");
        anyhow::ensure!(self.good_to_up >= 1, "quality.good_to_up must be >= 1");
        anyhow::ensure!(self.h264_qp <= 51, "quality.h264_qp must be in 0..=51");
        anyhow::ensure!(
            (1..=100).contains(&self.h264_quality),
            "quality.h264_quality must be in 1..=100"
        );
        anyhow::ensure!(self.vp9_aq <= 3, "quality.vp9_aq must be in 0..=3");
        anyhow::ensure!(
            self.audio_extra_delay_ms <= 2000,
            "quality.audio_extra_delay_ms must be in 0..=2000"
        );
        Ok(())
    }

    /// Compact wire form for the service→agent config frame (§18.69):
    /// `key=value` pairs plus the level table as
    /// `levels=vf:fps:af:jq:vs:kf;...`. Parsed back by [`Self::from_wire`].
    #[must_use]
    pub fn to_wire(&self) -> String {
        let levels = self
            .levels
            .iter()
            .map(|l| {
                format!(
                    "{}:{}:{}:{}:{}:{}",
                    l.video_factor, l.fps, l.audio_factor, l.jpeg_quality, l.vp9_speed, l.kf_secs
                )
            })
            .collect::<Vec<_>>()
            .join(";");
        let vkbps = self
            .video_kbps
            .map_or_else(|| "auto".to_string(), |v| v.to_string());
        let budget = self
            .budget_kbps
            .map_or_else(|| "off".to_string(), |v| v.to_string());
        format!(
            "vkbps={vkbps},budget={budget},akbps={},vfloor={},afloor={},minfps={},wc={},wcpu={},wbw={},phi={},plo={},rttf={},rtts={},rttbf={},jit={},loss={},b2d={},g2u={},cd={},h264rc={},h264qp={},h264q={},vp9aq={},adlay={},levels={levels}",
            self.audio_kbps,
            self.video_floor_kbps,
            self.audio_floor_kbps,
            self.min_fps_guaranteed,
            self.weight_change,
            self.weight_cpu,
            self.weight_bandwidth,
            self.pressure_hi,
            self.pressure_lo,
            self.rtt_bad_factor,
            self.rtt_bad_slack_ms,
            self.rtt_baseline_floor_ms,
            self.jitter_bad_ms,
            self.loss_bad,
            self.bad_to_down,
            self.good_to_up,
            self.raise_cooldown_secs,
            self.h264_rc.token(),
            self.h264_qp,
            self.h264_quality,
            self.vp9_aq,
            self.audio_extra_delay_ms,
        )
    }

    /// Parses the wire form produced by [`Self::to_wire`]; an empty string
    /// yields the defaults. Unknown keys and malformed values are rejected —
    /// a typo must not silently tune nothing.
    pub fn from_wire(spec: &str) -> Result<Self> {
        let mut q = Self::default();
        if spec.trim().is_empty() {
            return Ok(q);
        }
        for pair in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (key, value) = pair
                .split_once('=')
                .with_context(|| format!("bad quality override (expected key=value): {pair}"))?;
            let value = value.trim();
            match key.trim() {
                "vkbps" => {
                    q.video_kbps = if value == "auto" {
                        None
                    } else {
                        Some(value.parse().context("bad vkbps")?)
                    };
                }
                "budget" => {
                    q.budget_kbps = if value == "off" {
                        None
                    } else {
                        Some(value.parse().context("bad budget")?)
                    };
                }
                "akbps" => q.audio_kbps = value.parse().context("bad akbps")?,
                "vfloor" => q.video_floor_kbps = value.parse().context("bad vfloor")?,
                "afloor" => q.audio_floor_kbps = value.parse().context("bad afloor")?,
                "minfps" => q.min_fps_guaranteed = value.parse().context("bad minfps")?,
                "wc" => q.weight_change = value.parse().context("bad wc")?,
                "wcpu" => q.weight_cpu = value.parse().context("bad wcpu")?,
                "wbw" => q.weight_bandwidth = value.parse().context("bad wbw")?,
                "phi" => q.pressure_hi = value.parse().context("bad phi")?,
                "plo" => q.pressure_lo = value.parse().context("bad plo")?,
                "rttf" => q.rtt_bad_factor = value.parse().context("bad rttf")?,
                "rtts" => q.rtt_bad_slack_ms = value.parse().context("bad rtts")?,
                "rttbf" => q.rtt_baseline_floor_ms = value.parse().context("bad rttbf")?,
                "jit" => q.jitter_bad_ms = value.parse().context("bad jit")?,
                "loss" => q.loss_bad = value.parse().context("bad loss")?,
                "b2d" => q.bad_to_down = value.parse().context("bad b2d")?,
                "g2u" => q.good_to_up = value.parse().context("bad g2u")?,
                "cd" => q.raise_cooldown_secs = value.parse().context("bad cd")?,
                "h264rc" => {
                    q.h264_rc = match value {
                        "cbr" => H264Rc::Cbr,
                        "vbr_hq" => H264Rc::VbrHq,
                        "quality" => H264Rc::Quality,
                        _ => anyhow::bail!("bad h264rc (cbr|vbr_hq|quality): {value}"),
                    };
                }
                "h264qp" => q.h264_qp = value.parse().context("bad h264qp")?,
                "h264q" => q.h264_quality = value.parse().context("bad h264q")?,
                "vp9aq" => q.vp9_aq = value.parse().context("bad vp9aq")?,
                "adlay" => {
                    q.audio_extra_delay_ms = value.parse().context("bad adlay")?;
                }
                "levels" => {
                    let mut rows = Vec::new();
                    for row in value.split(';').map(str::trim).filter(|r| !r.is_empty()) {
                        let fields: Vec<&str> = row.split(':').collect();
                        anyhow::ensure!(
                            fields.len() == 5 || fields.len() == 6,
                            "bad levels row (expected vf:fps:af:jq:vs[:kf]): {row}"
                        );
                        rows.push(QualityLevelConfig {
                            video_factor: fields[0].parse().context("bad levels video_factor")?,
                            fps: fields[1].parse().context("bad levels fps")?,
                            audio_factor: fields[2].parse().context("bad levels audio_factor")?,
                            jpeg_quality: fields[3].parse().context("bad levels jpeg_quality")?,
                            vp9_speed: fields[4].parse().context("bad levels vp9_speed")?,
                            // 5-field rows come from a pre-§18.74 service: keep
                            // the old fixed 30 s safety interval for them.
                            kf_secs: match fields.get(5) {
                                Some(f) => f.parse().context("bad levels kf_secs")?,
                                None => 30,
                            },
                        });
                    }
                    q.levels = rows;
                }
                other => anyhow::bail!("unknown quality key: {other}"),
            }
        }
        q.validate()?;
        Ok(q)
    }

    /// Builds the protocol network-axis policy (RTT baseline seeded later,
    /// per session, hence the parameter).
    #[must_use]
    pub fn network_policy(&self, baseline_rtt_micros: u64) -> protocol::QualityPolicy {
        protocol::QualityPolicy {
            baseline_rtt_micros,
            baseline_window: std::time::Duration::from_secs(60),
            baseline_floor_micros: self.rtt_baseline_floor_ms * 1_000,
            rtt_bad_factor: self.rtt_bad_factor,
            rtt_bad_slack_micros: self.rtt_bad_slack_ms * 1_000,
            jitter_bad_micros: self.jitter_bad_ms * 1_000,
            loss_bad: self.loss_bad,
            bad_to_down: self.bad_to_down,
            good_to_up: self.good_to_up,
            raise_cooldown: std::time::Duration::from_secs(self.raise_cooldown_secs),
            force_video_codec_at: 2,
            video_floor_kbps: self.video_floor_kbps,
            audio_floor_kbps: self.audio_floor_kbps,
            levels: self
                .levels
                .iter()
                .map(|l| protocol::LevelSpec {
                    video_factor: l.video_factor,
                    fps: l.fps,
                    audio_factor: l.audio_factor,
                    jpeg_quality: l.jpeg_quality,
                    vp9_speed: l.vp9_speed,
                    kf_secs: l.kf_secs,
                })
                .collect(),
            min_fps_guaranteed: self.min_fps_guaranteed,
            budget_kbps: self.budget_kbps,
        }
    }

    /// Builds the protocol content-axis policy.
    #[must_use]
    pub fn pressure_policy(&self) -> protocol::PressurePolicy {
        protocol::PressurePolicy {
            weight_change: self.weight_change,
            weight_cpu: self.weight_cpu,
            weight_bandwidth: self.weight_bandwidth,
            pressure_hi: self.pressure_hi,
            pressure_lo: self.pressure_lo,
            bad_to_down: self.bad_to_down,
            good_to_up: self.good_to_up,
            raise_cooldown: std::time::Duration::from_secs(self.raise_cooldown_secs),
        }
    }
}

/// How session tickets are validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionMethod {
    /// Random ticket printed on startup (laboratory default).
    Oneshot,
    /// Fixed human ticket from the config file (reference mode).
    Standalone,
    /// Per-session tickets validated against the UDS broker (the
    /// `connection` kind of the `actor/v3` `ticket` action). Only the
    /// service supports this mode.
    Pq,
}

/// Broker connection parameters (`connection_method = "pq"`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BrokerConfig {
    /// Full URL of the ticket endpoint (e.g.
    /// `https://broker/uds/rest/actor/v3/ticket/connection`).
    pub url: String,
    /// Verify the broker's TLS certificate (keep `true` in production).
    pub verify_ssl: bool,
    /// Linux only: the UDS actor's TOML file. Empty means the actor's default
    /// path. Windows reads the actor's registry value and ignores this key.
    pub actor_config: std::path::PathBuf,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            verify_ssl: true,
            actor_config: std::path::PathBuf::new(),
        }
    }
}

/// Console-conflict policy (§18.53): what the service does when the console
/// session belongs to a user other than the one in the session credentials.
/// Server-side mandatory — the client never decides on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleConflictPolicy {
    /// Evict the console owner and let the new session in (VDI default: the
    /// ticket IS the authorization; the console is an assigned resource,
    /// not a possession).
    #[default]
    TakeOver,
    /// Reject the connection (`SessionEnd` reason `CONSOLE_BUSY`).
    Deny,
    /// Ask the CONNECTING client whether to take over; timeout → deny.
    Ask,
}

/// How a console takeover evicts the previous owner (§18.53).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverMode {
    /// `WTSDisconnectSession`: the evicted session survives disconnected,
    /// keeping its apps. Only when the deployment explicitly wants the old
    /// session preserved (e.g. same-user reconnects).
    Disconnect,
    /// `WTSLogoffSession` (default): the evicted session is logged off,
    /// killing its apps. A takeover reassigns the WHOLE machine — a
    /// surviving disconnected session would hold locks (roaming profiles),
    /// GPO state and resources that no longer belong to it.
    #[default]
    Logoff,
}

/// Default ask timeout for the console-conflict exchange (§18.53).
pub const DEFAULT_CONFLICT_TIMEOUT_SECS: u64 = 30;

/// Fixed-ticket session definition (reference mode, see module docs).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StandaloneConfig {
    /// The fixed, human-typed ticket.
    pub ticket: String,
    /// Credentials handed to the credential provider for auto-logon.
    pub user: Option<String>,
    /// Password for `user` (keep the file ACL'd: 0600 / admins only).
    pub password: Option<String>,
    /// Optional domain for the auto-logon.
    pub domain: Option<String>,
    /// Display geometry requested for the virtual display.
    pub width: u32,
    /// See `width`.
    pub height: u32,
    /// Fixed console resolution `"WIDTHxHEIGHT"` (§18.37): when set, the
    /// server is authoritative and the client's preference is ignored.
    /// Unset: the agent approaches the client's preferred mode.
    pub resolution: Option<String>,
    /// Frames per second for capture.
    pub fps: u32,
    /// Codec preset name (from `codec::PRESETS`).
    pub preset: String,
    /// VP9 encoder backend: "" / `"auto"` (Media Foundation when a
    /// *hardware* MFT exists), `"mf"` (same hardware-only rule, explicit)
    /// or `"software"` (force libvpx). The Microsoft Store software MFT is
    /// never used — it measured clearly worse than tuned libvpx. No or
    /// failing HW MFT falls back to libvpx with a warning in the log.
    pub encoder: String,
    /// Which desktop output to capture: case-insensitive substring of the
    /// adapter description or GDI device string. `None` captures the UDS
    /// virtual display (service default); set it to the physical console
    /// adapter (e.g. `"QXL"`) to mirror the console session instead.
    pub output_name: Option<String>,
    /// Channel switches (flat keys in the TOML `[standalone]` section).
    #[serde(flatten)]
    pub channels: ChannelSwitches,
    /// Blank the desktop wallpaper during sessions (§18.54; the shell
    /// animation reduction is unconditional — this is the only opt-in).
    pub wallpaper_off: bool,
    /// Codec-ladder sensitivity overrides (`[standalone.ladder]` table);
    /// unset keys keep the agent's built-in balanced defaults.
    pub ladder: LadderTuning,
    /// Adaptive-fps overrides (`[standalone.adaptive_fps]` table); the
    /// table's mere presence enables the adapter (§12.7), unset keys keep
    /// the balanced defaults.
    pub adaptive_fps: Option<AdaptiveFpsTuning>,
    /// Per-session telemetry CSV path; `None` keeps telemetry log-only.
    pub stats_csv: Option<String>,
    /// Webcam sink for the session agent (§18.57): `None`/`null` keeps
    /// webcam redirection off; `raw:PATH` records decoded frames (E2E).
    pub cam_sink: Option<String>,
    /// Audio-in sink for the agent (§9.2; empty/`null` = mic off, "uds" =
    /// the udsaudio virtual microphone, "wav:PATH" = E2E file).
    pub mic_sink: Option<String>,
    /// Accept client-supplied interactive credentials
    /// (`ControlMessage::SessionCredentials`) when no auto-logon
    /// credentials are configured. Off by default: without it the service
    /// never waits for nor accepts credentials from the wire.
    pub allow_client_credentials: bool,
    /// Console-conflict policy (§18.53): another user owns the console.
    pub console_conflict: ConsoleConflictPolicy,
    /// Whether the `ask` conflict message may reveal the console owner's
    /// name to the connecting client (privacy; off by default).
    pub console_conflict_reveal_user: bool,
    /// Ask timeout in seconds; without an explicit answer the connection is
    /// denied (fail-closed).
    pub console_conflict_timeout_secs: u64,
    /// How a takeover evicts the console owner (default logoff kills their
    /// apps and frees the session; disconnect keeps it alive).
    pub console_takeover: TakeoverMode,
    /// Desktop the standalone session asks for (Linux), in the ticket
    /// payload's format (`"gnome"`, `"kde"`, `"kde-x11"`, `"xfce"`, `"mate"`,
    /// `"lxde"`, `"x11"`, `"auto"`); empty/absent = the runner's configured
    /// default. An X desktop that is not installed falls back to the first
    /// installed one, not to the runner's default.
    pub desktop: Option<String>,
}

/// Adaptive-fps tuning overrides (§12.7). Every key is optional; only the
/// set ones travel to the agent.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AdaptiveFpsTuning {
    /// Lowest rate the adapter may select.
    pub min_fps: Option<u32>,
    /// EMA encode load (fraction of the frame budget) that steps down.
    pub high_load: Option<f64>,
    /// EMA encode load below which the rate steps back up.
    pub low_load: Option<f64>,
    /// Sustained-overload time before stepping down (ms).
    pub hold_down_ms: Option<u64>,
    /// Sustained-underload time before stepping up (ms).
    pub hold_up_ms: Option<u64>,
    /// EMA smoothing factor (0, 1].
    pub ema_alpha: Option<f64>,
}

impl AdaptiveFpsTuning {
    /// Compact wire form (`key=value` pairs, comma-separated). The literal
    /// `on` marks "present, all defaults" so the agent can tell an enabled
    /// table apart from no table at all.
    #[must_use]
    pub fn to_wire(&self) -> String {
        let mut parts = Vec::new();
        if let Some(v) = self.min_fps {
            parts.push(format!("min_fps={v}"));
        }
        if let Some(v) = self.high_load {
            parts.push(format!("high={v}"));
        }
        if let Some(v) = self.low_load {
            parts.push(format!("low={v}"));
        }
        if let Some(v) = self.hold_down_ms {
            parts.push(format!("hold_down_ms={v}"));
        }
        if let Some(v) = self.hold_up_ms {
            parts.push(format!("hold_up_ms={v}"));
        }
        if let Some(v) = self.ema_alpha {
            parts.push(format!("ema_alpha={v}"));
        }
        if parts.is_empty() {
            return "on".to_string();
        }
        parts.join(",")
    }
}

/// Codec-ladder sensitivity overrides (design doc §8.5). Every key is
/// optional; only the set ones travel to the agent.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LadderTuning {
    /// EMA of changed-area percentage above which the VP9 regime engages.
    pub up_threshold_pct: Option<f64>,
    /// EMA percentage below which the JPEG regime is restored.
    pub down_threshold_pct: Option<f64>,
    /// Milliseconds the EMA must stay above the up threshold to switch.
    pub hold_up_ms: Option<u64>,
    /// Milliseconds the EMA must stay below the down threshold to switch.
    pub hold_down_ms: Option<u64>,
    /// Minimum time in a regime before any metric-driven switch (ms).
    pub min_dwell_ms: Option<u64>,
    /// Dwell multiplier applied when oscillation is detected (> 1.0).
    pub backoff: Option<f64>,
    /// Cap for the dynamic dwell (ms).
    pub dwell_max_ms: Option<u64>,
    /// EMA smoothing factor (0, 1]: weight of the newest sample.
    pub ema_alpha: Option<f64>,
    /// VP9 `cpu_used` for the High regime (0 best/slowest .. 8 fastest;
    /// default 8 — the ladder is the low-latency path).
    pub vp9_cpu_used: Option<i32>,
    /// Row-MT worker threads for the VP9 encoder (default 4; use 2 on small
    /// VMs to leave headroom for capture and the rest of the pipeline).
    pub threads: Option<u32>,
}

impl LadderTuning {
    /// Compact wire form (`key=value` pairs, comma-separated; empty when no
    /// override is set). Parsed back by the session agent.
    #[must_use]
    pub fn to_wire(&self) -> String {
        let mut parts = Vec::new();
        if let Some(v) = self.up_threshold_pct {
            parts.push(format!("up={v}"));
        }
        if let Some(v) = self.down_threshold_pct {
            parts.push(format!("down={v}"));
        }
        if let Some(v) = self.hold_up_ms {
            parts.push(format!("hold_up_ms={v}"));
        }
        if let Some(v) = self.hold_down_ms {
            parts.push(format!("hold_down_ms={v}"));
        }
        if let Some(v) = self.min_dwell_ms {
            parts.push(format!("min_dwell_ms={v}"));
        }
        if let Some(v) = self.backoff {
            parts.push(format!("backoff={v}"));
        }
        if let Some(v) = self.dwell_max_ms {
            parts.push(format!("dwell_max_ms={v}"));
        }
        if let Some(v) = self.ema_alpha {
            parts.push(format!("ema_alpha={v}"));
        }
        if let Some(v) = self.vp9_cpu_used {
            parts.push(format!("vp9_cpu={v}"));
        }
        if let Some(v) = self.threads {
            parts.push(format!("threads={v}"));
        }
        parts.join(",")
    }
}

/// Which optional channels the standalone session offers.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // a config file switch bag
pub struct ChannelSwitches {
    /// Audio out (and in, when the endpoint exists).
    pub audio: bool,
    /// Clipboard bridge.
    pub clipboard: bool,
    /// File transfer spool.
    pub storage: bool,
    /// Virtual smart card reader bridge.
    pub smartcard: bool,
    /// Printer redirection (PDF spool watch).
    pub printer: bool,
    /// The client may ask to lock the remote console (`LockRequest`).
    /// Server-side policy is mandatory: off means the request is rejected
    /// no matter what the client sends.
    pub lock: bool,
}

impl Default for StandaloneConfig {
    fn default() -> Self {
        Self {
            ticket: String::new(),
            user: None,
            password: None,
            domain: None,
            width: 1920,
            height: 1080,
            resolution: None,
            fps: 30,
            preset: "ladder".to_string(),
            encoder: String::new(),
            output_name: None,
            channels: ChannelSwitches {
                audio: true,
                clipboard: true,
                storage: false,
                smartcard: false,
                printer: false,
                lock: false,
            },
            wallpaper_off: false,
            ladder: LadderTuning::default(),
            adaptive_fps: None,
            stats_csv: None,
            cam_sink: None,
            mic_sink: None,
            allow_client_credentials: false,
            console_conflict: ConsoleConflictPolicy::default(),
            console_conflict_reveal_user: false,
            console_conflict_timeout_secs: DEFAULT_CONFLICT_TIMEOUT_SECS,
            console_takeover: TakeoverMode::default(),
            desktop: None,
        }
    }
}

/// Session parameters a successful validation yields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionParams {
    /// Auto-logon credentials (standalone may leave them `None`).
    pub user: Option<String>,
    /// See `user`.
    pub password: Option<String>,
    /// See `user`.
    pub domain: Option<String>,
}

/// Validates the ticket a client presents and yields the session
/// parameters. The phase-4 broker validator will implement this same
/// trait against the UDS broker API.
pub trait TicketValidator: Send + Sync + std::fmt::Debug {
    /// `Ok(params)` accepts the session; `Err` rejects it (the handshake
    /// is answered with an error and the connection closed).
    fn validate(&self, ticket: &[u8; TICKET_LENGTH]) -> Result<SessionParams>;
}

/// Maps a human ticket to its wire form: SHA-384 of the UTF-8 bytes.
/// rdphtml5 heritage: only the part before the first '.' is the actual
/// ticket (the broker appends a scrambler after it), so it is stripped
/// here — `ticket.scrambler` and `ticket` map to the same wire bytes.
#[must_use]
pub fn ticket_bytes(human: &str) -> [u8; TICKET_LENGTH] {
    let prefix = human.split('.').next().unwrap_or(human);
    let digest = sha2::Sha384::digest(prefix.as_bytes());
    let mut out = [0u8; TICKET_LENGTH];
    out.copy_from_slice(&digest);
    out
}

/// Laboratory validator: only the exact startup ticket passes.
#[derive(Debug)]
pub struct OneshotValidator {
    ticket: [u8; TICKET_LENGTH],
}

impl OneshotValidator {
    /// Wraps the ticket this server instance generated/read.
    #[must_use]
    pub fn new(ticket: [u8; TICKET_LENGTH]) -> Self {
        Self { ticket }
    }
}

impl TicketValidator for OneshotValidator {
    fn validate(&self, ticket: &[u8; TICKET_LENGTH]) -> Result<SessionParams> {
        if ticket == &self.ticket {
            Ok(SessionParams::default())
        } else {
            bail!("invalid ticket")
        }
    }
}

/// Reference-mode validator: the fixed human ticket from the config.
#[derive(Debug)]
pub struct StandaloneValidator {
    expected: [u8; TICKET_LENGTH],
    params: SessionParams,
}

impl StandaloneValidator {
    /// Builds the validator from the standalone section.
    #[must_use]
    pub fn new(config: &StandaloneConfig) -> Self {
        Self {
            expected: ticket_bytes(&config.ticket),
            params: SessionParams {
                user: config.user.clone(),
                password: config.password.clone(),
                domain: config.domain.clone(),
            },
        }
    }
}

impl TicketValidator for StandaloneValidator {
    fn validate(&self, ticket: &[u8; TICKET_LENGTH]) -> Result<SessionParams> {
        if ticket == &self.expected {
            Ok(self.params.clone())
        } else {
            bail!("invalid ticket")
        }
    }
}

impl ServerConfig {
    /// Parses and validates the config, resolving secrets.
    pub fn validated(self) -> Result<ResolvedConfig> {
        // The reference server only speaks the laboratory modes; pq tickets
        // are validated by the service against the broker.
        if self.connection_method == ConnectionMethod::Pq {
            let broker = self
                .broker
                .as_ref()
                .context("connection_method = \"pq\" requires a [broker] section")?;
            anyhow::ensure!(!broker.url.is_empty(), "broker.url must not be empty");
            bail!("connection_method = \"pq\" is only supported by the service");
        }
        anyhow::ensure!(
            !self.shared_key.is_empty(),
            "shared_key must not be empty (hex, 32 bytes)"
        );
        let key = resolve_shared_key(&self.shared_key)?;
        let validator: Box<dyn TicketValidator> = match self.connection_method {
            ConnectionMethod::Oneshot => {
                let mut ticket = [0u8; TICKET_LENGTH];
                getrandom::fill(&mut ticket)
                    .map_err(|e| anyhow::anyhow!("ticket generation: {e}"))?;
                println!("ticket: {}", protocol::hex::encode(&ticket));
                Box::new(OneshotValidator::new(ticket))
            }
            ConnectionMethod::Standalone => {
                let standalone = self.standalone.context(
                    "connection_method = \"standalone\" requires a [standalone] section",
                )?;
                anyhow::ensure!(
                    !standalone.ticket.is_empty(),
                    "standalone.ticket must not be empty"
                );
                Box::new(StandaloneValidator::new(&standalone))
            }
            // Handled above with an early bail (the reference server does
            // not speak pq; only the service does).
            ConnectionMethod::Pq => unreachable!("pq mode bails out before validation"),
        };
        Ok(ResolvedConfig {
            bind: self.bind,
            key,
            validator,
        })
    }
}

/// A validated config, ready to serve.
pub struct ResolvedConfig {
    /// Listen address.
    pub bind: SocketAddr,
    /// Shared key for the handshake.
    pub key: [u8; consts::KEY_LENGTH],
    /// The ticket validator for the chosen connection method.
    pub validator: Box<dyn TicketValidator>,
}

impl std::fmt::Debug for ResolvedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("bind", &self.bind)
            .field("validator", &self.validator)
            .finish_non_exhaustive()
    }
}

/// Loads a config file from an explicit path.
pub fn load(path: &Path) -> Result<ServerConfig> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let config: ServerConfig =
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
    // Reject a shared key that is public knowledge (the value shipped in the
    // example configuration, or an all-zero key) at load time: this is the
    // chokepoint every consumer goes through (the reference server and the
    // service both read the key from here), and a deployment that keeps the
    // published value offers no authentication at all.
    resolve_shared_key(&config.shared_key)
        .with_context(|| format!("validating shared_key of {}", path.display()))?;
    config
        .quality
        .validate()
        .with_context(|| format!("validating [quality] of {}", path.display()))?;
    config
        .limits
        .validate()
        .with_context(|| format!("validating [limits] of {}", path.display()))?;
    if let Some(standalone) = &config.standalone {
        anyhow::ensure!(
            matches!(standalone.encoder.as_str(), "" | "auto" | "mf" | "software"),
            "standalone.encoder must be \"auto\", \"mf\" or \"software\" (got {:?})",
            standalone.encoder
        );
    }
    Ok(config)
}

/// The platform fallback config directory.
#[must_use]
pub fn platform_config_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\VirtualCable\UDSRP")
    } else {
        PathBuf::from("/etc/uds-rp")
    }
}

/// Search order: cwd, executable directory, platform config directory.
#[must_use]
pub fn find_config_file() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(CONFIG_FILE_NAME)];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(CONFIG_FILE_NAME));
    }
    candidates.push(platform_config_dir().join(CONFIG_FILE_NAME));
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic test key (NOT the value published in the example config:
    /// that one is rejected on purpose, see `resolve_shared_key`).
    const KEY_HEX: &str = "4242424242424242424242424242424242424242424242424242424242424242";

    #[test]
    fn rejects_the_published_example_key() {
        // The key shipped in `crates/server/uds-rp-server.example.toml` is
        // public knowledge: a deployment that keeps it offers no protection.
        let err =
            resolve_shared_key("733b5b19754ebb4af75efa1b885e078116b85abb8488c4381078bf5fcb90958c")
                .expect_err("the published example key must be rejected");
        assert!(format!("{err:#}").contains("published"));
    }

    #[test]
    fn rejects_an_all_zero_key() {
        let err = resolve_shared_key(&"0".repeat(64)).expect_err("the zero key must be rejected");
        assert!(format!("{err:#}").contains("all zeros"));
    }

    #[test]
    fn accepts_a_synthetic_test_key() {
        let key = resolve_shared_key(KEY_HEX).expect("a synthetic test key is accepted");
        assert_eq!(key[0], 0x42);
    }

    #[test]
    fn the_shipped_example_config_is_refused() {
        // Regression: the example configuration used to ship a working,
        // publicly known shared key. It must now fail to load, so a
        // deployment that copies it unchanged cannot run with it.
        let example =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../server/uds-rp-server.example.toml");
        let loaded = load(&example);
        assert!(
            loaded.is_err(),
            "the shipped example configuration must not be loadable"
        );
    }

    #[test]
    fn human_ticket_maps_to_48_bytes() {
        let a = ticket_bytes("lab-ticket");
        let b = ticket_bytes("lab-ticket");
        let c = ticket_bytes("other");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), TICKET_LENGTH);
    }

    #[test]
    fn ticket_scrambler_suffix_is_ignored() {
        assert_eq!(ticket_bytes("lab.scrambler"), ticket_bytes("lab"));
    }

    #[test]
    fn standalone_accepts_the_fixed_ticket() {
        let config = StandaloneConfig {
            ticket: "lab-ticket".to_string(),
            user: Some("alice".to_string()),
            password: Some("secret".to_string()),
            ..StandaloneConfig::default()
        };
        let validator = StandaloneValidator::new(&config);
        let params = validator
            .validate(&ticket_bytes("lab-ticket"))
            .expect("valid ticket");
        assert_eq!(params.user.as_deref(), Some("alice"));
        assert!(validator.validate(&ticket_bytes("nope")).is_err());
    }

    #[test]
    fn oneshot_accepts_only_the_exact_ticket() {
        let validator = OneshotValidator::new([7u8; TICKET_LENGTH]);
        assert!(validator.validate(&[7u8; TICKET_LENGTH]).is_ok());
        assert!(validator.validate(&[8u8; TICKET_LENGTH]).is_err());
    }

    #[test]
    fn parses_a_standalone_config() {
        let text = format!(
            r#"
connection_method = "standalone"
shared_key = "{KEY_HEX}"
bind = "0.0.0.0:19790"

[standalone]
ticket = "lab-ticket"
user = "alice"
password = "secret"
width = 1680
height = 1050
smartcard = true
"#
        );
        let config: ServerConfig = toml::from_str(&text).expect("parse");
        assert_eq!(config.connection_method, ConnectionMethod::Standalone);
        let resolved = config.validated().expect("validated");
        let params = resolved
            .validator
            .validate(&ticket_bytes("lab-ticket"))
            .expect("valid ticket");
        assert_eq!(params.user.as_deref(), Some("alice"));
        assert!(resolved.validator.validate(&[0u8; TICKET_LENGTH]).is_err());
    }

    #[test]
    fn standalone_requires_its_section() {
        let text = format!(
            r#"
connection_method = "standalone"
shared_key = "{KEY_HEX}"
"#
        );
        let config: ServerConfig = toml::from_str(&text).expect("parse");
        assert!(config.validated().is_err());
    }

    #[test]
    fn quality_defaults_reproduce_the_fixed_ladder() {
        let q = QualityConfig::default();
        q.validate().expect("defaults are valid");
        assert_eq!(q.levels.len(), 7);
        let net = q.network_policy(10_000);
        assert_eq!(net.levels[0].jpeg_quality, 80);
        assert_eq!(net.levels[6].fps, 10);
        let pressure = q.pressure_policy();
        assert!((pressure.weight_bandwidth - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn quality_parses_a_custom_table() {
        let text = format!(
            r#"
shared_key = "{KEY_HEX}"

[quality]
video_kbps = 8000
weight_change = 0.0
weight_cpu = 0.7
weight_bandwidth = 0.3
min_fps_guaranteed = 2

[[quality.levels]]
video_factor = 1.0
fps = 30
audio_factor = 1.0
jpeg_quality = 70
vp9_speed = 8

[[quality.levels]]
video_factor = 0.3
fps = 15
audio_factor = 0.5
jpeg_quality = 55
vp9_speed = 8
"#
        );
        let config: ServerConfig = toml::from_str(&text).expect("parse");
        config.quality.validate().expect("valid");
        assert_eq!(config.quality.video_kbps, Some(8_000));
        assert_eq!(config.quality.levels.len(), 2);
        let net = config.quality.network_policy(10_000);
        assert_eq!(net.levels[1].jpeg_quality, 55);
        assert_eq!(net.min_fps_guaranteed, 2);
        let pressure = config.quality.pressure_policy();
        assert_eq!(pressure.weight_change, 0.0);
    }

    #[test]
    fn quality_rejects_a_non_monotonic_table() {
        let text = format!(
            r#"
shared_key = "{KEY_HEX}"

[[quality.levels]]
video_factor = 0.5

[[quality.levels]]
video_factor = 1.0
"#
        );
        let config: ServerConfig = toml::from_str(&text).expect("parse");
        let err = config
            .quality
            .validate()
            .expect_err("non-monotonic must fail");
        assert!(err.to_string().contains("monotonic"), "{err}");
    }

    #[test]
    fn quality_wire_roundtrip() {
        let q = QualityConfig {
            video_kbps: Some(8_000),
            weight_change: 0.0,
            levels: vec![
                QualityLevelConfig {
                    video_factor: 1.0,
                    fps: 30,
                    audio_factor: 1.0,
                    jpeg_quality: 70,
                    vp9_speed: 8,
                    kf_secs: 30,
                },
                QualityLevelConfig {
                    video_factor: 0.3,
                    fps: 12,
                    audio_factor: 0.5,
                    jpeg_quality: 55,
                    vp9_speed: 6,
                    kf_secs: 4,
                },
            ],
            ..QualityConfig::default()
        };
        let back = QualityConfig::from_wire(&q.to_wire()).expect("parse");
        assert_eq!(back.video_kbps, Some(8_000));
        assert_eq!(back.weight_change, 0.0);
        assert_eq!(back.levels.len(), 2);
        assert_eq!(back.levels[1].jpeg_quality, 55);
        assert_eq!(back.levels[1].vp9_speed, 6);
        assert_eq!(back.levels[0].kf_secs, 30);
        assert_eq!(back.levels[1].kf_secs, 4);
        // Encoder knobs (§18.76) round-trip; defaults stay out of the way.
        assert_eq!(back.h264_rc, H264Rc::Cbr);
        assert_eq!(back.h264_qp, 23);
        assert_eq!(back.h264_quality, 75);
        assert_eq!(back.vp9_aq, 0);
        let tuned =
            QualityConfig::from_wire("h264rc=quality,h264qp=20,h264q=90,vp9aq=3").expect("tuned");
        assert_eq!(tuned.h264_rc, H264Rc::Quality);
        assert_eq!(tuned.h264_qp, 20);
        assert_eq!(tuned.h264_quality, 90);
        assert_eq!(tuned.vp9_aq, 3);
        assert_eq!(
            QualityConfig::from_wire("h264rc=vbr_hq")
                .expect("vbr_hq")
                .h264_rc,
            H264Rc::VbrHq
        );
        assert!(QualityConfig::from_wire("h264rc=vbr").is_err());
        assert!(QualityConfig::from_wire("h264qp=52").is_err());
        assert!(QualityConfig::from_wire("vp9aq=4").is_err());
        // Pre-§18.74 5-field rows stay parseable, with the old 30 s default.
        let legacy =
            QualityConfig::from_wire("levels=1.0:30:1.0:70:8;0.3:12:0.5:55:6").expect("legacy");
        assert!(legacy.levels.iter().all(|l| l.kf_secs == 30));
        // Empty wire = defaults; garbage is rejected.
        assert_eq!(
            QualityConfig::from_wire("").expect("defaults").levels.len(),
            7
        );
        assert!(QualityConfig::from_wire("vkbps=abc").is_err());
        assert!(QualityConfig::from_wire("bogus=1").is_err());
        assert!(QualityConfig::from_wire("levels=1.0:30:1.0").is_err());
    }

    #[test]
    fn quality_rejects_bad_rows() {
        let mut q = QualityConfig::default();
        q.levels[0].fps = 0;
        assert!(q.validate().is_err());
        let mut q = QualityConfig::default();
        q.levels[1].jpeg_quality = 200;
        assert!(q.validate().is_err());
        let mut q = QualityConfig::default();
        q.levels[0].vp9_speed = 9;
        assert!(q.validate().is_err());
        let q = QualityConfig {
            pressure_lo: 0.9,
            ..QualityConfig::default()
        };
        assert!(q.validate().is_err(), "lo >= hi must fail");
    }

    #[test]
    fn parses_an_xkb_section() {
        let text = format!(
            r#"
shared_key = "{KEY_HEX}"

[xkb]
rules = "evdev"
model = "pc105"
layout = "es"
variant = "nodeadkeys"
"#
        );
        let config: ServerConfig = toml::from_str(&text).expect("parse");
        assert_eq!(config.xkb.layout.as_deref(), Some("es"));
        assert_eq!(config.xkb.variant.as_deref(), Some("nodeadkeys"));
        assert_eq!(config.xkb.options, None);
        // A config without the section keeps an empty one.
        let bare: ServerConfig =
            toml::from_str(&format!("shared_key = \"{KEY_HEX}\"")).expect("parse");
        assert_eq!(bare.xkb, XkbConfig::default());
    }

    #[test]
    fn pq_does_not_require_a_static_broker_token() {
        let config = ServerConfig {
            connection_method: ConnectionMethod::Pq,
            shared_key: KEY_HEX.to_string(),
            broker: Some(BrokerConfig {
                url: "https://broker.example.com/uds/rest/actor/v3/ticket/connection".to_string(),
                ..BrokerConfig::default()
            }),
            ..ServerConfig::default()
        };

        let err = config.validated().expect_err("reference server rejects pq");

        assert!(!format!("{err:#}").contains("broker.token"));
    }

    #[test]
    fn rejects_an_empty_shared_key() {
        let config = ServerConfig::default();
        assert!(config.validated().is_err());
    }
}
