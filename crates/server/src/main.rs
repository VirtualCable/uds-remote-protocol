// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Development server: serves a synthetic moving test pattern or a real
//! desktop capture (DXGI, Windows) over the protocol.
//!
//! Usage: `server --key <hex64> [--ticket <hex96>] [--bind host:port]
//!                 [--source synthetic|dxgi|wayland|mutter] [--output N | --output-name SUBSTR]
//!                 [--wayland-restore-token PATH]
//!                 [--preset NAME] [--bitrate KBPS]
//!                 [--width N] [--height N] [--fps N] [--max-frames N]
//!                 [--audio-preset NAME] [--audio-source auto|synthetic|uds-loopback|wasapi|pipewire]
//!                 [--no-audio] [--mic-sink null|uds|pipewire|wav:PATH] [--cam-sink null|raw:PATH] [--allow-lock]`
//!
//! `--preset` is a name from `codec::PRESETS` (e.g. `raw`, `vp9-balanced`),
//! `ladder`, or the abstract alias `h264` (forced hardware H.264 leg, no
//! ladder: NVENC, only when the client advertised H.264 decode; anything
//! missing degrades to the ladder with a warning, §18.78). VP9 presets
//! require the crate feature `vp9`. The chosen codec/geometry is announced
//! on the control channel (`DisplayInfo`) before the first frame.
//!
//! `--output N` captures the Nth output of the first adapter that has one
//! (0 = primary, the default — console mirroring); `--output-name SUBSTR`
//! captures the first output whose adapter description or device name
//! contains SUBSTR (case-insensitive), e.g. `--output-name "QXL"`.
//!
//! Audio (§9) is served by default: one Opus frame (preset named by
//! `--audio-preset`, a name from `codec::AUDIO_PRESETS`, default
//! `opus-music`) per datagram on channel `AUDIO_OUT`. `--no-audio` disables
//! it. `--audio-source` picks the capture: `uds-loopback` (the udsaudio
//! driver's render→loopback ring read via the control device — the preferred
//! source when the driver is installed: it bypasses the engine loopback
//! path, which delivered garbage bursts on stream starts), `wasapi` (real
//! desktop loopback, Windows with the `windows-capture` feature),
//! `synthetic` (two-tone generator) or `auto` (the default: driver loopback,
//! then WASAPI, then synthetic; an explicit source failure disables audio
//! with a loud error).
//!
//! The session ticket is printed on startup when not given; pass it to the
//! test client with `--ticket`.
//!
//! Audio-in (§9.2): `--mic-sink uds` feeds the udsaudio virtual microphone,
//! `--mic-sink pipewire` the "UDS Mic" PipeWire source (Linux),
//! `--mic-sink wav:PATH` records the client microphone to a
//! WAV file (48 kHz mono) and announces audio-in support to the client; the
//! default `null` keeps audio-in off (no announcement, packets discarded).
//! Webcam (§18.57): `--cam-sink raw:PATH` records decoded client camera
//! frames as raw BGRA; the default `null` keeps webcam redirection off (the
//! client's caps are logged and ignored, no stream ever starts).
//!
//! Privacy screen (M7): the client may negotiate `FLAG_PRIVACY_SCREEN`
//! (testclient `--privacy`). In console-mirror mode the request is logged
//! and ignored — covering the captured display would show the lock screen
//! to the remote user (see the archive/iddcx-display branch).

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use codec::{AudioPreset, CodecPreset, VideoEncoder as _};
use protocol::crypt::consts;
use protocol::fragment::Fragmenter;
use protocol::{self, ControlMessage, CursorMessage, Probe, ProbeAck, channel};
use server::audio::AudioSource;
use server::pacer::{Pacer, PacerRate};
use server::synthetic::SyntheticSource;
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, error, info, warn};
use transport::{
    DirectListener, EncryptedDatagram, EncryptedStream, ReliableTransport, UDP_CONFIRM_WAIT,
    UdpTransport, await_udp_confirmation, confirm_udp_ack, udp_offer,
};

#[allow(clippy::struct_excessive_bools)] // a CLI switch bag
struct Args {
    bind: SocketAddr,
    key: [u8; consts::KEY_LENGTH],
    ticket: Option<[u8; protocol::TICKET_LENGTH]>,
    source: String,
    /// Where the Wayland portal's restore token is kept; `None` uses the
    /// per-user state directory. Only read with `--source wayland`.
    wayland_restore_token: Option<std::path::PathBuf>,
    output: server::capture::OutputSelector,
    preset: String,
    /// Codec-ladder sensitivity overrides ("k=v,..."; empty = defaults).
    ladder: String,
    /// Adaptive-fps overrides ("k=v,..."; empty = disabled, §12.7).
    fps_adapt: String,
    bitrate: Option<u32>,
    width: u32,
    height: u32,
    /// Server-fixed console resolution (§18.37): when set, the client's
    /// HELLO/DesktopResize preference is ignored and this mode (or the
    /// closest supported one) is applied for the session.
    fixed_resolution: Option<(u32, u32)>,
    fps: u32,
    max_frames: Option<u32>,
    audio: bool,
    /// Clipboard bridge switch (§18.78 channel policy: service frame,
    /// `[standalone.channels]` or `--no-clipboard`).
    clipboard: bool,
    /// File-transfer spool switch (same policy chain).
    storage: bool,
    /// Smart-card bridge switch (same policy chain).
    smartcard: bool,
    /// Optional direct-mode smartcard socket path; the fixed default is used
    /// when the runner has not supplied an inherited descriptor.
    smartcard_socket: Option<std::path::PathBuf>,
    /// Listener descriptor inherited from the Linux runner.
    smartcard_fd: Option<i32>,
    audio_preset: String,
    audio_source: String,
    mic_sink: String,
    /// Webcam sink (§18.57): `null` (default, redirection off) or
    /// `raw:PATH` (decoded BGRA frames to a file, E2E verification).
    cam_sink: String,
    /// Storage spool directory (M8); defaults to the per-user spool.
    spool: Option<std::path::PathBuf>,
    /// Printer redirection (§18.57 phase 0): directory the "UDS Printer"
    /// port writes PDFs into. `None` disables the channel (`--no-printer`);
    /// defaults to the platform spool dir.
    printer_spool: Option<std::path::PathBuf>,
    /// Per-session telemetry CSV (§12.8); `None` keeps telemetry log-only.
    stats_csv: Option<std::path::PathBuf>,
    /// The client may ask to lock the remote console (`--allow-lock`,
    /// `[standalone.channels] lock`, or the broker ticket payload).
    allow_lock: bool,
    /// Blank the desktop wallpaper for the session (§18.54); the shell
    /// animation reduction itself is unconditional.
    wallpaper_off: bool,
    /// Validated-connection handoff from the orchestrator service (§18.32):
    /// when set, the agent does not bind its own TCP listener; it rebuilds
    /// the connected socket and serves exactly one session, then exits.
    handoff: Option<protocol::service_ipc::HandoffInfo>,
    /// Quality policy from the `[quality]` config section (§18.69): ceilings,
    /// floors, pressure weights and the level table.
    quality: server::config::QualityConfig,
    /// Video-regime encoder backend: "" / "auto" (NVENC H.264 when the GPU
    /// and the client decoder line up, then Media Foundation VP9, then
    /// libvpx), "nvenc" (force NVENC H.264 attempt), "mf" (force MF VP9
    /// attempt) or "software" (force libvpx). Explicit choices fall back to
    /// the chain with a warning. Only meaningful with `--preset ladder`.
    encoder: String,
    /// Name of the global secure-desktop event to mirror (M9), from the
    /// service's agent-config frame; empty disables the mirroring (dev
    /// mode without a service).
    secure_event: String,
    /// Hardening caps against untrusted clients (`[limits]`, §18.78).
    limits: server::config::LimitsConfig,
}

#[allow(clippy::too_many_lines)] // config file + CLI + agent-config frame seeding
fn parse_args() -> Result<Args> {
    let mut args = Args {
        bind: "127.0.0.1:19790".parse().expect("valid default"),
        key: [0; consts::KEY_LENGTH],
        ticket: None,
        source: "synthetic".to_string(),
        wayland_restore_token: None,
        output: server::capture::OutputSelector::Index(0),
        // Lab default: raw is debug-only (refused by release builds), so the
        // release default is the adaptive ladder like any real deployment.
        preset: if cfg!(debug_assertions) {
            "raw".to_string()
        } else {
            "ladder".to_string()
        },
        ladder: String::new(),
        fps_adapt: String::new(),
        bitrate: None,
        width: 640,
        height: 480,
        fixed_resolution: None,
        fps: 30,
        max_frames: None,
        audio: true,
        clipboard: true,
        storage: true,
        smartcard: true,
        smartcard_socket: None,
        smartcard_fd: None,
        audio_preset: "opus-music".to_string(),
        audio_source: "auto".to_string(),
        mic_sink: "null".to_string(),
        cam_sink: "null".to_string(),
        spool: None,
        printer_spool: server::printer::PrinterSpool::default_dir(),
        stats_csv: None,
        allow_lock: false,
        wallpaper_off: false,
        handoff: None,
        quality: server::config::QualityConfig::default(),
        encoder: String::new(),
        secure_event: String::new(),
        limits: server::config::LimitsConfig::default(),
    };
    let mut key_seen = false;
    // A config file (reference/standalone mode) seeds the defaults first;
    // any explicit CLI flag still overrides it.
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| a == "--config") {
        key_seen = apply_config_file(&mut args, &raw_args)?;
    }
    let mut it = raw_args.into_iter();
    while let Some(arg) = it.next() {
        if arg == "--config" {
            it.next(); // already applied above
            continue;
        }
        if arg == "--agent-config-stdin" {
            // Orchestrated mode (M3): the service hands us the whole config —
            // secrets included — over an anonymous pipe on stdin, so argv
            // stays clean. Read it before any other flag is processed.
            let frame = read_config_frame()?;
            let config = protocol::service_ipc::decode_agent_config(&frame)
                .context("decoding the agent config frame")?;
            args.key = config.key;
            args.ticket = Some(config.ticket);
            args.bind = config.bind.parse().context("config bind address")?;
            // Empty output_name = console mirroring: capture the primary
            // display of the console session.
            args.output = if config.output_name.is_empty() {
                server::capture::OutputSelector::Index(0)
            } else {
                server::capture::OutputSelector::NameContains(config.output_name)
            };
            args.preset = config.preset;
            args.encoder = config.encoder;
            args.secure_event = config.secure_event;
            args.ladder = config.ladder;
            args.fps_adapt = config.fps_adapt;
            // Broker-originated tuning is untrusted input (§18.78): the
            // broker is the source of truth but may be buggy, and a bad
            // string must not kill the session. Anything invalid falls
            // back to the defaults with a warning.
            args.preset = broker_preset_or_ladder(args.preset);
            #[cfg(feature = "ladder")]
            if let Err(e) = ladder_knobs(&args.ladder) {
                warn!(error = %e, "bad ladder overrides in the agent config; using defaults");
                args.ladder = String::new();
            }
            if !args.fps_adapt.is_empty()
                && let Err(e) = server::fps::FpsPolicy::from_wire(&args.fps_adapt)
            {
                warn!(error = %e, "bad adaptive-fps overrides in the agent config; disabled");
                args.fps_adapt = String::new();
            }
            if config.fixed_resolution.0 > 0 && config.fixed_resolution.1 > 0 {
                // Clamp the broker display policy to a sane desktop range.
                let w = config
                    .fixed_resolution
                    .0
                    .clamp(MIN_DESKTOP_DIMENSION, MAX_DESKTOP_DIMENSION);
                let h = config
                    .fixed_resolution
                    .1
                    .clamp(MIN_DESKTOP_DIMENSION, MAX_DESKTOP_DIMENSION);
                args.fixed_resolution = Some((w, h));
            }
            if !config.stats_csv.is_empty() {
                args.stats_csv = Some(config.stats_csv.into());
            }
            if !config.cam_sink.is_empty() {
                args.cam_sink = config.cam_sink;
            }
            if !config.mic_sink.is_empty() {
                args.mic_sink = config.mic_sink;
            }
            args.allow_lock = config.allow_lock;
            args.wallpaper_off = config.wallpaper_off;
            // Channel policy from the service (§18.78): mandatory switches —
            // a disabled channel never starts, whatever the client offers.
            let [audio, clipboard, storage, smartcard, printer] = channel_flags(config.channels);
            args.audio = audio;
            args.clipboard = clipboard;
            args.storage = storage;
            args.smartcard = smartcard;
            if !printer {
                args.printer_spool = None;
            }
            // [limits] via the service (§18.78); 0 keeps the defaults.
            if config.spool_quota_mb > 0 {
                args.limits.spool_quota_mb = config.spool_quota_mb;
            }
            if config.clipboard_max_kb > 0 {
                args.limits.clipboard_max_kb = config.clipboard_max_kb;
            }
            if config.input_events_per_sec > 0 {
                args.limits.input_events_per_sec = config.input_events_per_sec;
            }
            args.handoff = config.handoff;
            if !config.quality.is_empty() {
                match server::config::QualityConfig::from_wire(&config.quality) {
                    Ok(q) => args.quality = q,
                    // Untrusted broker input (§18.78): bad quality policy
                    // falls back to the §12.5 defaults, never kills the agent.
                    Err(e) => {
                        warn!(error = %e, "bad quality policy in the agent config; using defaults");
                    }
                }
            }
            args.source = "dxgi".to_string();
            key_seen = true;
            continue;
        }
        if arg == "--no-audio" {
            args.audio = false;
            continue;
        }
        if arg == "--no-clipboard" {
            args.clipboard = false;
            continue;
        }
        if arg == "--no-storage" {
            args.storage = false;
            continue;
        }
        if arg == "--no-smartcard" {
            args.smartcard = false;
            continue;
        }
        if arg == "--allow-lock" {
            args.allow_lock = true;
            continue;
        }
        if arg == "--wallpaper-off" {
            args.wallpaper_off = true;
            continue;
        }
        if arg == "--no-printer" {
            args.printer_spool = None;
            continue;
        }
        let value = it.next().context(format!("missing value for {arg}"))?;
        match arg.as_str() {
            "--bind" => args.bind = value.parse().context("bad --bind")?,
            "--key" => {
                args.key = protocol::hex::decode(&value)?;
                key_seen = true;
            }
            "--ticket" => args.ticket = Some(protocol::hex::decode(&value)?),
            "--source" => args.source = value,
            "--wayland-restore-token" => {
                args.wayland_restore_token = Some(std::path::PathBuf::from(value));
            }
            "--output" => {
                let n: u32 = value.parse().context("bad --output")?;
                args.output = server::capture::OutputSelector::Index(n);
            }
            "--output-name" => {
                anyhow::ensure!(!value.is_empty(), "--output-name must not be empty");
                args.output = server::capture::OutputSelector::NameContains(value);
            }
            "--preset" => args.preset = value,
            "--encoder" => args.encoder = value,
            "--ladder" => args.ladder = value,
            "--fps-adapt" => args.fps_adapt = value,
            "--bitrate" => args.bitrate = Some(value.parse().context("bad --bitrate")?),
            "--spool-quota-mb" => {
                args.limits.spool_quota_mb = value.parse().context("bad --spool-quota-mb")?;
            }
            "--clipboard-max-kb" => {
                args.limits.clipboard_max_kb = value.parse().context("bad --clipboard-max-kb")?;
            }
            "--input-rate" => {
                args.limits.input_events_per_sec = value.parse().context("bad --input-rate")?;
            }
            "--width" => args.width = value.parse().context("bad --width")?,
            "--height" => args.height = value.parse().context("bad --height")?,
            "--resolution" => {
                args.fixed_resolution = Some(parse_resolution(&value).context("bad --resolution")?);
            }
            "--fps" => args.fps = value.parse().context("bad --fps")?,
            "--max-frames" => args.max_frames = Some(value.parse().context("bad --max-frames")?),
            "--audio-preset" => args.audio_preset = value,
            "--audio-source" => args.audio_source = value,
            "--mic-sink" => args.mic_sink = value,
            "--cam-sink" => args.cam_sink = value,
            "--spool" => args.spool = Some(value.into()),
            "--printer-spool" => args.printer_spool = Some(value.into()),
            "--stats-csv" => args.stats_csv = Some(value.into()),
            "--smartcard-socket" => args.smartcard_socket = Some(value.into()),
            "--smartcard-fd" => {
                let fd = value.parse().context("bad --smartcard-fd")?;
                anyhow::ensure!(fd >= 0, "--smartcard-fd must be non-negative");
                args.smartcard_fd = Some(fd);
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    if !key_seen {
        bail!("--key <hex64> or --agent-config-stdin is required");
    }
    Ok(args)
}

/// Parses a `"WIDTHxHEIGHT"` resolution string (e.g. `1920x1080`).
fn parse_resolution(value: &str) -> Result<(u32, u32)> {
    let (w, h) = value
        .split_once(['x', 'X'])
        .context("expected WIDTHxHEIGHT")?;
    let w: u32 = w.trim().parse().context("bad width")?;
    let h: u32 = h.trim().parse().context("bad height")?;
    anyhow::ensure!(w > 0 && h > 0, "resolution must be non-zero");
    Ok((w, h))
}

/// Applies a TOML config file (reference/standalone mode) to `args`.
/// Returns whether the shared key was set by the file.
fn apply_config_file(args: &mut Args, raw_args: &[String]) -> Result<bool> {
    let pos = raw_args
        .iter()
        .position(|a| a == "--config")
        .expect("caller checked");
    let path = raw_args
        .get(pos + 1)
        .map(std::path::PathBuf::from)
        .or_else(server::config::find_config_file)
        .context("--config given but no config file found")?;
    let config = server::config::load(&path)?;
    info!(path = %path.display(), "loaded config file");
    args.key = protocol::hex::decode(&config.shared_key).context("bad shared_key")?;
    args.bind = config.bind;
    // [quality] is server policy (§18.69): top-level, independent of the
    // connection method; validated at load time.
    args.quality = config.quality;
    // [limits] (§18.78): same top-level policy status as [quality].
    args.limits = config.limits;
    if config.connection_method == server::config::ConnectionMethod::Standalone {
        let standalone = config
            .standalone
            .as_ref()
            .context("connection_method = \"standalone\" requires a [standalone] section")?;
        anyhow::ensure!(
            !standalone.ticket.is_empty(),
            "standalone.ticket must not be empty"
        );
        args.ticket = Some(server::config::ticket_bytes(&standalone.ticket));
        args.width = standalone.width;
        args.height = standalone.height;
        if let Some(resolution) = &standalone.resolution {
            args.fixed_resolution =
                Some(parse_resolution(resolution).context("bad standalone.resolution")?);
        }
        args.fps = standalone.fps;
        args.preset.clone_from(&standalone.preset);
        args.encoder.clone_from(&standalone.encoder);
        args.ladder = standalone.ladder.to_wire();
        args.fps_adapt = standalone
            .adaptive_fps
            .as_ref()
            .map_or_default(server::config::AdaptiveFpsTuning::to_wire);
        args.stats_csv = standalone.stats_csv.as_ref().map(std::path::PathBuf::from);
        if let Some(cam_sink) = &standalone.cam_sink {
            args.cam_sink.clone_from(cam_sink);
        }
        if let Some(mic_sink) = &standalone.mic_sink {
            args.mic_sink.clone_from(mic_sink);
        }
        args.audio = standalone.channels.audio;
        args.clipboard = standalone.channels.clipboard;
        args.storage = standalone.channels.storage;
        args.smartcard = standalone.channels.smartcard;
        if !standalone.channels.printer {
            args.printer_spool = None;
        }
        args.allow_lock = standalone.channels.lock;
        args.wallpaper_off = standalone.wallpaper_off;
        info!("standalone mode: fixed ticket active (reference implementation)");
    }
    Ok(true)
}

/// Reads the service→agent config frame from stdin (until the service closes
/// its write end). Portable: works on any OS, though only the Windows
/// orchestrated mode uses it today.
fn read_config_frame() -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut buf = Vec::with_capacity(256);
    std::io::stdin()
        .lock()
        .read_to_end(&mut buf)
        .context("reading the agent config frame from stdin")?;
    Ok(buf)
}

fn broker_preset_or_ladder(preset: String) -> String {
    if preset == "ladder" || preset == "h264" || codec::CodecPreset::by_name(&preset).is_some() {
        return preset;
    }
    warn!(preset = %preset, "unknown preset in the agent config; using ladder");
    "ladder".to_string()
}

/// Session legs after UDP detection (§4.2): the reliable control stream is
/// always alive; display traffic goes over the lossy UDP leg when present,
/// or over the stream as fallback.
/// How long a keyframe send may wait for paced-queue room before giving up
/// (the session loop stalls during the wait; audio has its own leg).
const KEYFRAME_QUEUE_WAIT: Duration = Duration::from_millis(25);

/// Safety net (§12.2): loss detection + forced keyframes should keep the
/// predictive chain healthy, but a periodic keyframe bounds the worst-case
/// recovery time even if the whole request path fails.
const KEYFRAME_SAFETY_INTERVAL: Duration = Duration::from_secs(30);

/// Dead-client detection (§18.39): the client probes at least once per
/// second on every leg; no inbound traffic at all for this long means the
/// network is gone (a crashed peer can keep its TCP socket open for hours
/// at the kernel default keepalive). The agent exits so the service frees
/// the session slot and a new client can connect.
const CLIENT_LIVENESS_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a resize may go without delivering a frame before the console
/// mode is reverted (§18.37). Secure-desktop transitions hold the
/// duplication denied for a few seconds, so this must be generous.
const RESIZE_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Session-resolution retry (§18.36): right after autologon the console can
/// still be coming up and refuse the mode change. The initial apply is
/// retried through the regular resize tick at this pace…
const MODE_RETRY_DELAY: Duration = Duration::from_millis(500);
/// …up to this many times before the session keeps the console's own mode.
const MODE_APPLY_ATTEMPTS: u32 = 20;

struct Legs {
    /// UDP send half, shared with the paced display-sender task (§12.6);
    /// `None` on the stream fallback.
    udp: Option<Arc<Mutex<transport::DatagramSink<UdpTransport>>>>,
    /// Control-class messages for the stream-IO task (probe acks, cursor,
    /// clipboard, storage, printer, smartcard; audio on the fallback).
    ctrl_tx: mpsc::Sender<StreamOut>,
    /// Display fragments queued for the sender task: the paced UDP one
    /// (§12.6) or the stream-IO one on the TCP fallback.
    frag_tx: mpsc::Sender<Vec<u8>>,
}

impl Legs {
    /// Minimum free datagram slots the paced queue must keep before the
    /// session loop encodes another frame (§12.6 backpressure): below this,
    /// the capture is skipped instead of piling latency into the queue.
    const FRAG_QUEUE_HEADROOM: usize = 384;

    /// True when the paced queue is congested enough that encoding a new
    /// frame would just pile up delay (§12.6).
    fn frag_queue_limited(&self) -> bool {
        self.frag_tx.capacity() < Self::FRAG_QUEUE_HEADROOM
    }

    /// Free datagram slots in the display queue.
    fn frag_queue_free(&self) -> usize {
        self.frag_tx.capacity()
    }

    /// Hands a control-class message to the stream-IO task without ever
    /// blocking the session loop. A full queue means the client stopped
    /// reading long ago (512 pending records): the session is unrecoverable.
    fn send_stream(&self, ch: channel::ChannelId, payload: Vec<u8>) -> transport::Result<()> {
        self.ctrl_tx
            .try_send(StreamOut { ch, payload })
            .map_err(|e| {
                transport::TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    format!("stream control queue unavailable: {e}"),
                ))
            })
    }

    /// Queues one frame's fragments **all-or-nothing**: a partially-sent
    /// frame is undecodable waste that still burns drain rate, so when the
    /// paced queue cannot hold the whole frame nothing is queued at all
    /// (returns `Ok(false)`; the caller must force a keyframe). Only the
    /// session task pushes, so the capacity check cannot race the sends.
    ///
    /// Keyframes are recovery-critical: dropping one restarts the whole
    /// request → encode → big-frame cycle under the same congestion that
    /// caused the loss, so instead of dropping we wait briefly for the
    /// pacer to drain (bounded by [`KEYFRAME_QUEUE_WAIT`]) before giving up.
    async fn send_frame(&mut self, frags: Vec<Vec<u8>>, keyframe: bool) -> transport::Result<bool> {
        let tx = &self.frag_tx;
        if tx.capacity() < frags.len() {
            if !keyframe {
                return Ok(false);
            }
            let deadline = Instant::now() + KEYFRAME_QUEUE_WAIT;
            while tx.capacity() < frags.len() {
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        for frag in frags {
            match tx.try_send(frag) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    unreachable!("capacity checked and this task is the only producer")
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(transport::TransportError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "display sender task ended",
                    )));
                }
            }
        }
        Ok(true)
    }

    async fn send_control(&mut self, msg: &[u8]) -> transport::Result<()> {
        match &self.udp {
            Some(d) => d.lock().await.send(channel::CONTROL, msg).await,
            None => self.send_stream(channel::CONTROL, msg.to_vec()),
        }
    }

    /// Audio datagrams (§9): one Opus frame per datagram on `AUDIO_OUT`,
    /// over the UDP leg when present, else the reliable stream fallback.
    /// On the fallback a congested queue drops the frame (a glitch is
    /// cheaper than a session reset).
    async fn send_audio(&mut self, payload: &[u8]) -> transport::Result<()> {
        if let Some(d) = &self.udp {
            return d.lock().await.send(channel::AUDIO_OUT, payload).await;
        }
        if self.ctrl_tx.capacity() == 0 {
            return Ok(());
        }
        self.send_stream(channel::AUDIO_OUT, payload.to_vec())
    }

    /// Cursor updates are delivered in order via the stream-IO task: the
    /// client keeps the last shape as state, so losing one would leave a
    /// stale cursor (§10).
    fn send_cursor(&mut self, msg: &[u8]) -> transport::Result<()> {
        self.send_stream(channel::CURSOR, msg.to_vec())
    }
}

/// Receives the next UDP datagram; pends forever when the session has no
/// UDP leg (TCP fallback), so it can sit in a `select!` branch.
async fn recv_udp(
    udp: &mut Option<transport::DatagramSource<UdpTransport>>,
    buf: &mut [u8],
) -> transport::Result<(channel::ChannelId, usize)> {
    match udp {
        Some(d) => d.recv_into(buf).await,
        None => std::future::pending().await,
    }
}

/// One record crossing the reliable stream in either direction.
#[derive(Debug)]
struct StreamOut {
    ch: channel::ChannelId,
    payload: Vec<u8>,
}

/// Capacity of the session→client control queue (records). A full queue
/// means the client has not been reading for far longer than the liveness
/// timeout, so senders treat it as a dead session.
const STREAM_CTRL_QUEUE: usize = 512;
/// Capacity of the client→session forward queue (records). Backpressuring
/// the IO task here just lets the kernel TCP buffer absorb bursts.
const STREAM_IN_QUEUE: usize = 256;

/// Stream IO task (§18.39 watchdog integrity): owns the reliable stream and
/// shuttles records in both directions so the session loop never performs a
/// blocking write itself. Before this split, a TCP-fallback client that
/// stopped reading wedged the loop inside a display `send`, the pending
/// probes went unread and the 5 s liveness watchdog killed a live session.
///
/// Poll order is biased: control records first, incoming packets second,
/// display fragments last — probes and input stay responsive no matter how
/// much video is queued. Ends when any leg errors or both out-queues close.
async fn stream_io<T: ReliableTransport + 'static>(
    mut stream: Box<EncryptedStream<T>>,
    mut ctrl_rx: mpsc::Receiver<StreamOut>,
    mut disp_rx: mpsc::Receiver<Vec<u8>>,
    in_tx: mpsc::Sender<StreamOut>,
) {
    let mut buf = vec![0u8; 65_536];
    loop {
        tokio::select! {
            biased;
            msg = ctrl_rx.recv() => {
                let Some(msg) = msg else { break };
                if let Err(e) = stream.send(msg.ch, &msg.payload).await {
                    warn!("stream IO: control send failed: {e}");
                    break;
                }
            }
            res = stream.recv_into(&mut buf) => {
                match res {
                    Ok((ch, n)) => {
                        let msg = StreamOut { ch, payload: buf[..n].to_vec() };
                        if in_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        info!("stream IO: receive ended: {e}");
                        break;
                    }
                }
            }
            frag = disp_rx.recv() => {
                let Some(frag) = frag else { break };
                if let Err(e) = stream.send(channel::DISPLAY, &frag).await {
                    warn!("stream IO: display send failed: {e}");
                    break;
                }
            }
        }
    }
}

/// Paced display sender (§12.6): drains the fragment queue at the shared
/// pacer rate. Runs in its own task so pacing sleeps never block the session
/// loop (probes, input and clipboard must stay responsive — a blocked loop
/// inflates the measured RTT and the quality controller spirals down).
async fn display_sender(
    mut rx: mpsc::Receiver<Vec<u8>>,
    sink: Arc<Mutex<transport::DatagramSink<UdpTransport>>>,
    mut pacer: Pacer,
) {
    // Sends in batches (§12.6): one pacing sleep per batch, not per
    // datagram — per-datagram sleeps fall below the OS timer granularity
    // and cap the drain at ~1000 dgrams/s whatever the configured rate.
    // The token bucket keeps the *average* rate; a batch is exactly the
    // burst the bucket size already allows.
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(96);
    // Heartbeat (freeze hunt): if this task dies silently the paced queue
    // fills and the session loop stalls behind it with no log anywhere.
    let mut drained: u64 = 0;
    let mut heartbeat = tokio::time::interval(STATS_LOG_INTERVAL);
    loop {
        let frag = tokio::select! {
            maybe = rx.recv() => {
                let Some(frag) = maybe else { break };
                frag
            }
            _ = heartbeat.tick() => {
                info!(dgrams = drained, "display sender alive");
                drained = 0;
                continue;
            }
        };
        let mut bytes = frag.len();
        batch.push(frag);
        let target = pacer.batch_target_bytes();
        while batch.len() < batch.capacity() && bytes < target {
            match rx.try_recv() {
                Ok(frag) => {
                    bytes += frag.len();
                    batch.push(frag);
                }
                // Empty: nothing more queued right now. Disconnected: send
                // what we drained; the outer recv ends the task next turn.
                Err(_) => break,
            }
        }
        pacer.pace(bytes).await;
        let mut sink = sink.lock().await;
        for frag in batch.drain(..) {
            if let Err(e) = sink.send(channel::DISPLAY, &frag).await {
                warn!("display sender: send failed, ending task: {e}");
                return;
            }
            drained += 1;
        }
        drop(sink);
    }
}

/// Capture source startup report: the display geometry. (Pointer
/// coordinates are desktop-normalized end to end, §18.37, so the output
/// device name is no longer needed for input translation.)
#[derive(Debug)]
struct ReadyInfo {
    width: u32,
    height: u32,
}

/// Capture thread → main loop messages.
#[derive(Debug)]
enum CaptureMsg {
    /// First message: the source is up (display geometry) or failed.
    Ready(Result<ReadyInfo>),
    /// One captured frame (owned, so the encoder can borrow from it).
    Frame(OwnedFrame),
    /// Cursor shape/visibility change observed while capturing (§10).
    Cursor(server::capture::CursorUpdate),
}

/// Owned frame data crossing the capture-thread boundary.
#[derive(Debug, Clone)]
struct OwnedFrame {
    width: u32,
    height: u32,
    stride: usize,
    /// Capture timestamp (ms on the session clock shared with audio) for
    /// A/V lip-sync (§9.1); stamped by the capture thread.
    capture_ts_ms: u32,
    data: Vec<u8>,
}

/// Runs the frame source on its own thread so the async loop never blocks
/// behind capture waits (probes and metrics must be handled on time, §12).
///
/// The thread paces itself from `fps_shared` (updated live by the quality
/// controller): each iteration sleeps the remainder of the frame budget —
/// DXGI only blocks *up to* `frame_time` waiting for damage, which paces an
/// idle desktop but not a constantly changing one (§18.72 BUG-B1). Frames
/// are stamped with `clock_start`'s clock — the same one audio uses (§9.1).
#[allow(clippy::too_many_lines)] // watchdog instrumentation grew it past the pedantic limit
fn spawn_capture(
    args: &Args,
    fps_shared: Arc<AtomicU32>,
    clock_start: Instant,
    wayland: Option<WaylandCapturePart>,
) -> (
    mpsc::Receiver<CaptureMsg>,
    std::thread::JoinHandle<()>,
    Arc<AtomicBool>,
) {
    let kind = args.source.clone();
    let (width, height, output) = (args.width, args.height, args.output.clone());
    let (tx, rx) = mpsc::channel(2);
    // Cooperative shutdown for the source's internal retry loops (DXGI
    // reinit can block for the whole reinit budget otherwise, and
    // `stop_capture`'s join would freeze the session loop behind it).
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut source = match Source::new(&kind, &output, width, height, &stop_thread, wayland) {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.blocking_send(CaptureMsg::Ready(Err(e)));
                return;
            }
        };
        let (width, height) = source.dimensions();
        let ready = ReadyInfo { width, height };
        if tx.blocking_send(CaptureMsg::Ready(Ok(ready))).is_err() {
            return;
        }
        // Watchdogs (freeze hunt): a wedged `next_frame` (GPU call stuck) and
        // a wedged session loop (queue full forever) are both silent — the
        // loop just stops emitting. Time both and heart-beat the thread.
        let mut frames_window = 0u32;
        let mut alive_last = Instant::now();
        loop {
            // The session may end while the desktop is idle (no frames to
            // send, so a dead receiver would go unnoticed and the DXGI
            // duplication would leak into the next session, breaking its
            // DuplicateOutput). Check liveness every iteration.
            if tx.is_closed() {
                return;
            }
            let fps = fps_shared.load(Ordering::Relaxed).max(1);
            let frame_time = Duration::from_secs_f64(1.0 / f64::from(fps));
            let next_start = Instant::now();
            let frame = source.next_frame(frame_time);
            let next_elapsed = next_start.elapsed();
            if next_elapsed > frame_time.mul_f64(3.0) + Duration::from_millis(250) {
                warn!(
                    elapsed_ms = u64::try_from(next_elapsed.as_millis()).unwrap_or(u64::MAX),
                    frame_time_ms = u64::try_from(frame_time.as_millis()).unwrap_or(u64::MAX),
                    "capture next_frame slow (GPU/source call wedged?)"
                );
            }
            match frame {
                Ok(Some(f)) => {
                    let owned = OwnedFrame {
                        width: f.width,
                        height: f.height,
                        stride: f.stride,
                        capture_ts_ms: millis_since(clock_start),
                        data: f.data.to_vec(),
                    };
                    let send_start = Instant::now();
                    if tx.blocking_send(CaptureMsg::Frame(owned)).is_err() {
                        return; // session over
                    }
                    let send_wait = send_start.elapsed();
                    if send_wait > Duration::from_millis(500) {
                        warn!(
                            waited_ms = u64::try_from(send_wait.as_millis()).unwrap_or(u64::MAX),
                            "capture→session queue congested (session loop wedged?)"
                        );
                    }
                    frames_window += 1;
                }
                Ok(None) => {} // no desktop damage this window
                Err(e) => {
                    // DXGI dies the instant a secure desktop (lock, UAC,
                    // Winlogon) takes the console — usually BEFORE the
                    // watcher's transition reaches the session loop, where a
                    // dead capture channel with no secure switch pending is
                    // fatal (§18.41, §18.52). Wait out a short grace: if a
                    // secure desktop now owns the console, idle until the
                    // stop flag (the secure branch stops/restarts capture
                    // properly); otherwise the failure is real — die.
                    #[cfg(all(windows, feature = "windows-capture"))]
                    if secure_grace_wait(&stop_thread) {
                        info!(
                            "capture lost to a secure desktop; waiting out the transition ({e:#})"
                        );
                        // The secure window can be SHORTER than the watcher
                        // poll (the auto-unlock chain raises and drops the
                        // credential UI in ~250 ms, §18.52), so the session
                        // loop may never see the transition and never restart
                        // us: poll the secure state ourselves and resume once
                        // it clears. When the session loop DOES see it, it
                        // owns the restart and stops this thread via the stop
                        // flag (the helper covers the secure desktop then).
                        // The lock curtain is NOT a secure desktop (§18.52.3),
                        // so also wait out the WTS lock state. And both gates
                        // have a flip window (~500 ms between LockWorkStation
                        // and the flags moving) where neither sees the
                        // transition: recreating a duplication inside it
                        // poisons the display stack (§18.52.4). Resume only
                        // after the desktop has been continuously stable for
                        // a second.
                        let mut clear_since: Option<Instant> = None;
                        while !stop_thread.load(Ordering::Relaxed) && !tx.is_closed() {
                            if server::secure_helper::secure_desktop_active()
                                || server::secure_helper::console_locked()
                            {
                                clear_since = None;
                            } else {
                                let since = clear_since.get_or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_secs(1) {
                                    break;
                                }
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        if stop_thread.load(Ordering::Relaxed) || tx.is_closed() {
                            return;
                        }
                        info!("desktop stable again; resuming capture");
                        continue;
                    }
                    warn!("capture failed: {e:#}");
                    return;
                }
            }
            if let Some(update) = source.take_cursor_update()
                && tx.blocking_send(CaptureMsg::Cursor(update)).is_err()
            {
                return; // session over
            }
            // Real fps pacing (§18.72 BUG-B1): `AcquireNextFrame(timeout)`
            // only WAITS for damage — with a constantly changing desktop it
            // returns immediately, so the loop ran at the damage rate and
            // the quality/adaptive fps ceiling never throttled anything.
            // Sleep the remainder of the frame budget instead; when the
            // iteration already consumed it (slow acquire, big frame) there
            // is nothing to wait.
            if let Some(remainder) = frame_time.checked_sub(next_start.elapsed()) {
                std::thread::sleep(remainder);
            }
            // Heartbeat: distinguishes "idle desktop, no damage" from a
            // wedged `next_frame` in the agent log.
            if alive_last.elapsed() >= STATS_LOG_INTERVAL {
                info!(frames = frames_window, "capture thread alive");
                frames_window = 0;
                alive_last = Instant::now();
            }
        }
    });
    (rx, handle, stop)
}

/// Grace window after a capture failure (§18.52): polls for a secure
/// desktop owning the console — the usual reason DXGI dies mid-session —
/// for up to two seconds, honouring the stop flag. The lock curtain is NOT
/// a secure desktop (§18.52.3) but invalidates the duplication all the
/// same, so the WTS lock state also grants the grace. `true` means the
/// failure is a console transition, not a real capture error.
#[cfg(all(windows, feature = "windows-capture"))]
fn secure_grace_wait(stop: &Arc<AtomicBool>) -> bool {
    for _ in 0..40 {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        if server::secure_helper::secure_desktop_active() || server::secure_helper::console_locked()
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Stops the capture thread: the stop flag breaks any internal retry loop
/// (a DXGI reinit can otherwise block for the whole reinit budget — with a
/// secure desktop owning the console it ALWAYS would, §18.41 — freezing the
/// session loop behind the join), dropping the receiver closes the channel
/// (the thread exits on its next liveness check or failed send), then the
/// join waits for the DXGI duplication to be fully released. Must run BEFORE
/// any console mode change (§18.37): a mode applied with a live duplication
/// poisons capture for the rest of the process on the Basic Render Driver
/// stack — every new duplication then fails with access-lost forever.
fn stop_capture(
    rx_slot: &mut Option<mpsc::Receiver<CaptureMsg>>,
    handle_slot: &mut Option<std::thread::JoinHandle<()>>,
    stop_slot: &mut Option<Arc<AtomicBool>>,
) {
    if let Some(stop) = stop_slot.take() {
        stop.store(true, Ordering::Relaxed);
    }
    rx_slot.take();
    if let Some(handle) = handle_slot.take()
        && handle.join().is_err()
    {
        warn!("capture thread panicked");
    }
}

/// Spawns a fresh capture thread into the slots (after [`stop_capture`]).
fn start_capture(
    args: &Args,
    fps_shared: &Arc<AtomicU32>,
    clock_start: Instant,
    rx_slot: &mut Option<mpsc::Receiver<CaptureMsg>>,
    handle_slot: &mut Option<std::thread::JoinHandle<()>>,
    stop_slot: &mut Option<Arc<AtomicBool>>,
    wayland_slot: &mut Option<WaylandCapturePart>,
) {
    let (rx, handle, stop) = spawn_capture(
        args,
        Arc::clone(fps_shared),
        clock_start,
        wayland_slot.take(),
    );
    *rx_slot = Some(rx);
    *handle_slot = Some(handle);
    *stop_slot = Some(stop);
}

/// Receives the next capture message; pends forever while the capture
/// thread is down for a display-mode change (§18.37), so it can sit in a
/// `select!` branch.
async fn recv_capture(rx: &mut Option<mpsc::Receiver<CaptureMsg>>) -> Option<CaptureMsg> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

/// Receives the next secure-desktop transition; pends forever when no
/// watcher is running (non-Windows builds, non-DXGI sources), so it can sit
/// in a `select!` branch.
async fn recv_secure(rx: &mut Option<tokio::sync::mpsc::UnboundedReceiver<bool>>) -> bool {
    match rx {
        Some(r) => match r.recv().await {
            Some(active) => active,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

/// Agent-side secure-pipe state (§18.41): both pipe servers are created ONCE
/// per agent and re-accept helper connections per secure-desktop transition
/// (recreating the pipe names raced the previous acceptor threads —
/// `CreateNamedPipeW` fails with `ERROR_ACCESS_DENIED` while the name is
/// still open — and permanently killed the secure pipes after the first
/// ~250 ms lock/unlock cycle).
#[cfg_attr(not(all(windows, feature = "windows-capture")), allow(dead_code))]
struct SecurePipes {
    /// Helper-frames receiver, parked here while the console capture owns
    /// `frame_rx`; taken on the secure-ON transition, parked back on OFF.
    rx: Option<mpsc::Receiver<CaptureMsg>>,
    /// Helper input-pipe writer slot; the pipe thread fills it while a
    /// helper is connected and clears it on disconnect/write failure.
    input: std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>,
}

/// Shared slot for the SYSTEM input injector's pipe (§18.42): `Some(file)`
/// once the service-spawned injector connects; input is forwarded there
/// instead of being injected locally (medium IL cannot reach elevated
/// windows; SYSTEM can).
type InjectorSlot = std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>;

/// Spawns the injector-pipe acceptor thread (§18.42): the pipe server
/// re-accepts the SYSTEM injector for the whole agent lifetime; until it
/// connects the slot stays `None` and input falls back to the local
/// (user-token) injector. Portable stub outside Windows: the slot simply
/// never fills.
#[cfg_attr(
    not(all(windows, feature = "windows-capture")),
    expect(unused_variables, reason = "stub: the injector exists only on Windows")
)]
fn spawn_injector_pipe(session_id: u32) -> InjectorSlot {
    let slot: InjectorSlot = std::sync::Arc::new(std::sync::Mutex::new(None));
    #[cfg(all(windows, feature = "windows-capture"))]
    {
        match server::secure_pipe::win::PipeServer::create(
            &server::secure_pipe::injector_pipe_name(session_id),
            false,
        ) {
            Ok(pipe) => {
                let target = std::sync::Arc::clone(&slot);
                std::thread::Builder::new()
                    .name("injector-input".into())
                    .spawn(move || outbound_pipe_loop(pipe, target, "SYSTEM input injector"))
                    .map_err(|e| warn!("injector pipe thread: {e}"))
                    .ok();
            }
            Err(e) => warn!("injector pipe: {e:#}"),
        }
    }
    slot
}

/// Outbound pipe acceptor loop (§18.41/§18.42): blocks for a client, hands
/// the connected end to the shared slot, watches for the client going away
/// (zero-length probe write), then disconnects and re-accepts. Runs for the
/// whole agent lifetime; the thread dies with the process.
#[cfg(all(windows, feature = "windows-capture"))]
fn outbound_pipe_loop(
    pipe: server::secure_pipe::win::PipeServer,
    slot: std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>,
    label: &'static str,
) {
    loop {
        if let Err(e) = pipe.wait_client() {
            warn!("{label} pipe accept failed; giving up: {e:#}");
            return;
        }
        match pipe.dup_file() {
            Ok(f) => {
                info!("{label} connected");
                *slot.lock().expect("pipe slot") = Some(f);
                while !pipe.outbound_client_gone() {
                    std::thread::sleep(Duration::from_millis(100));
                }
                // If the dispatcher already cleared the slot on a write
                // error this is a no-op; otherwise drop our end now.
                slot.lock().expect("pipe slot").take();
            }
            Err(e) => warn!("{label} pipe handle duplication failed: {e:#}"),
        }
        pipe.disconnect();
        info!("{label} disconnected; re-accepting");
    }
}

/// Creates both secure-mode pipe servers (frames + input) and spawns their
/// acceptor threads. Runs ONCE per agent at startup (Windows DXGI only);
/// the pipes then re-accept a helper per secure-desktop transition. `None`
/// when pipe creation fails (loud warning; secure mode stays dark for the
/// session) and always off Windows.
fn spawn_secure_pipes(session_id: u32, clock_start: Instant) -> Option<SecurePipes> {
    #[cfg(all(windows, feature = "windows-capture"))]
    {
        use server::secure_pipe::win::PipeServer;
        let frames =
            match PipeServer::create(&server::secure_pipe::frames_pipe_name(session_id), true) {
                Ok(s) => s,
                Err(e) => {
                    warn!("secure frames pipe: {e:#}");
                    return None;
                }
            };
        let input_pipe =
            match PipeServer::create(&server::secure_pipe::input_pipe_name(session_id), false) {
                Ok(s) => s,
                Err(e) => {
                    warn!("secure input pipe: {e:#}");
                    return None;
                }
            };
        let (tx, rx) = mpsc::channel(2);
        std::thread::Builder::new()
            .name("secure-frames".into())
            .spawn(move || secure_frames_main(frames, tx, clock_start))
            .map_err(|e| warn!("secure frames thread: {e}"))
            .ok()?;
        let input = std::sync::Arc::new(std::sync::Mutex::new(None));
        let slot = std::sync::Arc::clone(&input);
        std::thread::Builder::new()
            .name("secure-input".into())
            .spawn(move || outbound_pipe_loop(input_pipe, slot, "secure input"))
            .map_err(|e| warn!("secure input thread: {e}"))
            .ok()?;
        Some(SecurePipes {
            rx: Some(rx),
            input,
        })
    }
    #[cfg(not(all(windows, feature = "windows-capture")))]
    {
        let _ = (session_id, clock_start);
        None
    }
}

/// Frames pipe acceptor loop (§18.41): waits for a helper, forwards its
/// frame messages (a `Ready` with the geometry on the first frame of each
/// connection) until the helper disconnects, then re-accepts. Runs for the
/// whole agent lifetime; the pipe name is created once by the caller.
#[cfg(all(windows, feature = "windows-capture"))]
fn secure_frames_main(
    pipe: server::secure_pipe::win::PipeServer,
    tx: mpsc::Sender<CaptureMsg>,
    clock_start: Instant,
) {
    loop {
        if tx.is_closed() {
            return; // session over
        }
        if let Err(e) = pipe.wait_client() {
            warn!("secure frames pipe accept failed; giving up: {e:#}");
            return;
        }
        info!("secure helper connected (frames pipe)");
        let mut frames = match pipe.dup_file() {
            Ok(f) => f,
            Err(e) => {
                warn!("secure frames pipe handle duplication failed: {e:#}");
                pipe.disconnect();
                continue;
            }
        };
        let mut ready_sent = false;
        loop {
            if tx.is_closed() {
                return; // session over
            }
            match server::secure_pipe::read_msg(&mut frames) {
                Ok(Some((server::secure_pipe::TAG_FRAME, payload))) => {
                    let Ok((w, h, pixels)) = server::secure_pipe::decode_frame(&payload) else {
                        warn!("secure helper sent a malformed frame");
                        continue;
                    };
                    if !ready_sent {
                        if tx
                            .blocking_send(CaptureMsg::Ready(Ok(ReadyInfo {
                                width: w,
                                height: h,
                            })))
                            .is_err()
                        {
                            return;
                        }
                        ready_sent = true;
                    }
                    let frame = OwnedFrame {
                        width: w,
                        height: h,
                        stride: w as usize * 4,
                        capture_ts_ms: millis_since(clock_start),
                        data: pixels.to_vec(),
                    };
                    if tx.blocking_send(CaptureMsg::Frame(frame)).is_err() {
                        return; // session over
                    }
                }
                Ok(Some((tag, _))) => warn!(tag, "secure frames pipe: unexpected tag"),
                Ok(None) | Err(_) => break, // helper gone
            }
        }
        drop(frames);
        pipe.disconnect();
        info!("secure helper disconnected; frames pipe re-accepting");
    }
}

fn micros_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn millis_since(start: Instant) -> u32 {
    u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX)
}

/// One encoded audio frame crossing the audio-thread boundary.
#[derive(Debug)]
struct AudioPacket {
    /// Per-session sender counter for the client's jitter buffer (§9).
    seq: u32,
    /// Capture timestamp (ms since session start) for A/V lip-sync (§9.1).
    capture_ts_ms: u32,
    /// The encoded Opus frame.
    data: Vec<u8>,
}

/// Spawns the audio pipeline thread (§9): source → silence gate (PoC DTX) →
/// Opus encoder → one message per frame, paced at the preset's frame
/// duration. The congestion controller's knobs (§12.5) are applied to the
/// encoder at frame boundaries.
///
/// The source is created inside the thread (COM objects are bound to their
/// apartment thread), which reports readiness back before this function
/// returns: on init failure it returns `None` (audio disabled) instead of
/// announcing a stream that would never send.
#[expect(
    clippy::too_many_lines,
    reason = "audio capture, telemetry, encoding and pacing share one thread-local loop"
)]
fn spawn_audio(
    preset: AudioPreset,
    clock_start: Instant,
    source_kind: &str,
    audio_extra_delay_ms: u32,
    control: server::audio::AudioControl,
) -> Option<mpsc::Receiver<AudioPacket>> {
    let mut encoder = match codec::build_audio_encoder(&preset) {
        Ok(e) => e,
        Err(e) => {
            warn!(preset = preset.bitrate_kbps, "audio disabled: {e}");
            return None;
        }
    };
    let kind = source_kind.to_string();
    let (tx, rx) = mpsc::channel(8);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let frame_time = Duration::from_millis(u64::from(preset.frame_ms));
    std::thread::spawn(move || {
        let Some(mut source) = create_audio_source(&kind, &preset, audio_extra_delay_ms) else {
            return; // readiness channel dropped: the caller sees the failure
        };
        if ready_tx.send(()).is_err() {
            return; // session over while starting
        }
        let mut gate = server::audio::SilenceGate::new();
        let mut pcm = vec![0i16; preset.frame_samples() * usize::from(preset.channels)];
        let mut packet = Vec::with_capacity(512);
        let mut seq = 0u32;
        // Last control values applied to the encoder (§12.5).
        let mut applied = (preset.bitrate_kbps, preset.fec);
        // Absolute pacing: accumulate the frame period instead of sleeping a
        // fixed duration, so encode time does not drift the audio clock.
        let mut next_tick = Instant::now();
        // Level telemetry (audio counterpart of the display pipeline line):
        // peak/RMS of the source over 5 s windows, so "the client hears
        // nothing / hears noise" is diagnosable from the agent log alone.
        let mut level_peak = 0i32;
        let mut level_sq = 0u64;
        let mut level_samples = 0u64;
        let mut level_last = Instant::now();
        let mut level_last_bytes = 0u64;
        loop {
            // Same liveness rule as the capture thread: die with the session.
            if tx.is_closed() {
                return;
            }
            // Congestion control (§12.5): apply pending bitrate/FEC changes
            // at the frame boundary, before encoding.
            server::audio::apply_control(&mut *encoder, &control, &mut applied);
            if let Err(e) = source.fill_frame(&mut pcm) {
                warn!("audio source failed: {e:#}");
                return;
            }
            for &s in &pcm {
                let v = i32::from(s).abs();
                level_peak = level_peak.max(v);
                level_sq += u64::try_from(v * v).unwrap_or(0); // v >= 0 by abs()
            }
            level_samples += pcm.len() as u64;
            if level_last.elapsed() >= STATS_LOG_INTERVAL {
                #[allow(clippy::cast_precision_loss)] // RMS of i16 peaks is small
                let rms = if level_samples == 0 {
                    0.0
                } else {
                    (level_sq as f64 / level_samples as f64).sqrt()
                };
                let captured_now = source.captured_bytes();
                let elapsed_micros = level_last.elapsed().as_micros();
                let delta = u128::from(captured_now.saturating_sub(level_last_bytes));
                let bytes_per_sec = (delta * 1_000_000)
                    .checked_div(elapsed_micros)
                    .map_or(0, |rate| u64::try_from(rate).unwrap_or(u64::MAX));
                level_last_bytes = captured_now;
                info!(
                    peak = level_peak,
                    rms = (rms * 10.0).round() / 10.0,
                    depth_ms = source.capture_delay_ms(),
                    capture_bps = bytes_per_sec,
                    "audio source level"
                );
                level_peak = 0;
                level_sq = 0;
                level_samples = 0;
                level_last = Instant::now();
            }
            // PoC DTX (§9.1): only the silence onset goes out (keepalives
            // disabled — the video leg keeps UDP warm, and ~500 ms-spaced
            // keepalives flapped the client's A/V clock liveness). Skipped
            // frames do not advance `seq` (the client sees fewer frames,
            // not losses).
            if gate.should_send(&pcm) {
                packet.clear();
                match encoder.encode(&pcm, &mut packet) {
                    Ok(_) => {
                        let msg = AudioPacket {
                            seq,
                            // Stamp at capture time: the source may hold a
                            // backlog (PipeWire ring) that a plain wall-clock
                            // stamp would turn into a fixed lip-sync offset.
                            capture_ts_ms: millis_since(clock_start)
                                .saturating_sub(source.capture_delay_ms()),
                            data: packet.clone(),
                        };
                        let send_start = Instant::now();
                        if tx.blocking_send(msg).is_err() {
                            return; // session over
                        }
                        let send_wait = send_start.elapsed();
                        if send_wait > Duration::from_millis(500) {
                            warn!(
                                waited_ms =
                                    u64::try_from(send_wait.as_millis()).unwrap_or(u64::MAX),
                                "audio→session queue congested (session loop wedged?)"
                            );
                        }
                        seq = seq.wrapping_add(1);
                    }
                    Err(e) => {
                        warn!("audio encode failed: {e}");
                        return;
                    }
                }
            }
            next_tick += frame_time;
            std::thread::sleep(next_tick.saturating_duration_since(Instant::now()));
        }
    });
    // The thread always reports readiness (or dies trying, which drops the
    // sender and errors the recv), so this cannot block forever.
    ready_rx.recv().ok()?;
    Some(rx)
}

/// Resolves `--audio-source` (§9): `synthetic` is the two-tone generator,
/// `wasapi` is real desktop loopback (Windows with the `windows-capture`
/// feature) and `auto` prefers the UDS driver ring, then WASAPI. On Windows
/// `auto` never falls back to synthetic: with no sound device at all the
/// tones would be pure noise for a real user, so audio is disabled instead
/// (§18.79). An explicit `wasapi` that cannot start also disables audio
/// with a loud error — a silently-fake source would hide the
/// misconfiguration. On Linux `pipewire` (and `auto`) captures the monitor
/// of the session's default sink.
fn create_audio_source(
    kind: &str,
    preset: &AudioPreset,
    #[cfg_attr(
        not(all(target_os = "linux", any(feature = "wayland", feature = "x11"))),
        allow(unused_variables)
    )]
    audio_extra_delay_ms: u32,
) -> Option<Box<dyn AudioSource>> {
    let synthetic = || {
        Box::new(server::audio::SyntheticSource::new(
            preset.sample_rate,
            preset.channels,
            preset.frame_samples(),
        )) as Box<dyn AudioSource>
    };
    #[cfg(all(windows, feature = "windows-capture"))]
    let wasapi = |explicit: bool| match server::audio_wasapi::WasapiLoopbackSource::new(
        preset.sample_rate,
        preset.channels,
        preset.frame_samples(),
    ) {
        Ok(s) => Some(Box::new(s) as Box<dyn AudioSource>),
        Err(e) => {
            if explicit {
                error!("WASAPI loopback init failed; audio disabled: {e:#}");
            } else {
                warn!("WASAPI loopback unavailable ({e:#}); falling back to synthetic audio");
            }
            None
        }
    };
    #[cfg(all(windows, feature = "windows-capture"))]
    let uds_loopback = |explicit: bool| match server::audio_uds::UdsLoopbackSource::new(
        preset.sample_rate,
        preset.channels,
        preset.frame_samples(),
    ) {
        Ok(s) => Some(Box::new(s) as Box<dyn AudioSource>),
        Err(e) => {
            if explicit {
                error!("UDS driver loopback init failed; audio disabled: {e:#}");
            } else {
                info!("UDS driver loopback unavailable ({e:#}); trying WASAPI");
            }
            None
        }
    };
    match kind {
        "synthetic" => Some(synthetic()),
        #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
        "pipewire" => pipewire_loopback(preset, true, audio_extra_delay_ms),
        #[cfg(not(all(target_os = "linux", any(feature = "wayland", feature = "x11"))))]
        "pipewire" => {
            error!("--audio-source pipewire needs Linux with the wayland feature; audio disabled");
            None
        }
        #[cfg(all(windows, feature = "windows-capture"))]
        "uds-loopback" => uds_loopback(true),
        #[cfg(all(windows, feature = "windows-capture"))]
        "wasapi" => wasapi(true),
        #[cfg(not(all(windows, feature = "windows-capture")))]
        "wasapi" => {
            error!(
                "--audio-source wasapi needs Windows with the windows-capture feature; audio disabled"
            );
            None
        }
        "auto" => {
            // Prefer the driver ring: it is entirely under our control and
            // cannot exhibit the engine-loopback garbage bursts. Fall back
            // to WASAPI loopback (driver not installed).
            #[cfg(all(windows, feature = "windows-capture"))]
            {
                if let Some(s) = uds_loopback(false) {
                    return Some(s);
                }
                if let Some(s) = wasapi(false) {
                    return Some(s);
                }
                // No real source at all (VM without audio hardware, Audiosrv
                // down): do NOT fall back to synthetic — streaming the
                // two-tone generator to a real user is pure noise. Audio is
                // disabled instead; explicit `--audio-source synthetic`
                // remains for the lab.
                warn!(
                    "no audio source available (no driver ring, no render endpoint); audio disabled"
                );
                None
            }
            #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
            {
                pipewire_loopback(preset, false, audio_extra_delay_ms)
            }
            // Builds without a real backend must not stream the two-tone
            // generator to a user either: audio stays disabled.
            #[cfg(not(any(
                all(windows, feature = "windows-capture"),
                all(target_os = "linux", any(feature = "wayland", feature = "x11"))
            )))]
            {
                warn!("no audio backend on this platform; audio disabled");
                None
            }
        }
        other => {
            warn!(%other, "unknown audio source; audio disabled");
            None
        }
    }
}

#[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
fn pipewire_loopback(
    preset: &AudioPreset,
    explicit: bool,
    audio_extra_delay_ms: u32,
) -> Option<Box<dyn AudioSource>> {
    match server::audio_pipewire::PipeWireLoopbackSource::new(
        preset.sample_rate,
        preset.channels,
        preset.frame_samples(),
    )
    .map(|s| s.with_extra_delay_ms(audio_extra_delay_ms))
    {
        Ok(s) => Some(Box::new(s)),
        Err(e) => {
            if explicit {
                error!("PipeWire loopback init failed; audio disabled: {e:#}");
            } else {
                warn!("PipeWire loopback unavailable ({e:#}); audio disabled");
            }
            None
        }
    }
}

/// Receives the next encoded audio frame; pends forever when audio is
/// disabled, so it can sit in a `select!` branch.
async fn recv_audio(rx: &mut Option<mpsc::Receiver<AudioPacket>>) -> Option<AudioPacket> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

/// Fallback audio ceiling for quality targets when audio is off (§12.5);
/// the active preset's bitrate is used when audio is on.
const AUDIO_CEILING_KBPS: u32 = 64;

/// Display fragment queue depth for the paced sender task (§12.6), in
/// datagrams. ~2.4 MiB: absorbs one large keyframe at typical codecs; when
/// it fills (pacing behind schedule), the current frame is dropped and a
/// keyframe is forced instead of growing latency.
const DISPLAY_QUEUE_DGRAMS: usize = 2048;

/// Client-input hardening clamps (§18.78): the client is untrusted, so
/// anything it advertises or requests is bounded here before use.
/// Minimum accepted desktop dimension for `DesktopResize`.
const MIN_DESKTOP_DIMENSION: u32 = 200;
/// Maximum accepted desktop dimension for `DesktopResize` (8K UHD).
const MAX_DESKTOP_DIMENSION: u32 = 7680;
/// Cap for client-reported RTT/jitter (microseconds); beyond 60 s the
/// network baseline would be poisoned by nonsense.
const MAX_METRIC_MICROS: u64 = 60_000_000;
/// Maximum advertised webcam dimension (`WebcamCaps`).
const MAX_WEBCAM_DIMENSION: u32 = 7680;
/// Maximum advertised webcam frame rate (`WebcamCaps`).
const MAX_WEBCAM_FPS: u8 = 60;
/// Maximum advertised webcam codec list length (`WebcamCaps`).
const MAX_WEBCAM_CODECS: usize = 8;

/// Feeds one link-quality report into the quality controller. FEC reacts to
/// the loss signal on every report (hysteresis, §12.5); when the level
/// changes, the new targets are applied: video encoder bitrate, capture fps,
/// codec-ladder regime force and the audio thread's bitrate knob (§12.5).
fn handle_metrics(
    ctl: &mut ControlState,
    enc: &EncoderHandle,
    rtt_micros: u64,
    jitter_micros: u64,
    loss_permille: u16,
) {
    // The client is untrusted (§18.78): a bogus report must not poison the
    // network baseline, so clamp every field to a physically sane range.
    let rtt_micros = rtt_micros.min(MAX_METRIC_MICROS);
    let jitter_micros = jitter_micros.min(MAX_METRIC_MICROS);
    let loss_permille = loss_permille.min(1000);
    let loss = f64::from(loss_permille) / 1000.0;
    ctl.last_metrics = Some((rtt_micros, jitter_micros, loss_permille));
    // FEC is loss-driven, not level-driven: evaluate it on every report.
    if let Some(ac) = &ctl.audio_control {
        let fec = protocol::fec_update(ctl.fec_on, loss);
        if fec != ctl.fec_on {
            ctl.fec_on = fec;
            ac.set_fec(fec);
            info!(fec, loss_permille, "audio FEC toggled");
        }
    }
    let now = Instant::now();
    let (net_event, content_event) = {
        let controller = ctl.quality.get_or_insert_with(|| {
            info!(baseline_rtt_micros = rtt_micros, "quality baseline set");
            if let Some(budget) = ctl.quality_cfg.budget_kbps {
                if budget < ctl.quality_cfg.video_floor_kbps {
                    warn!(
                        budget_kbps = budget,
                        video_floor_kbps = ctl.quality_cfg.video_floor_kbps,
                        "quality budget below the video floor: the floor wins (budget unreachable)"
                    );
                } else {
                    info!(budget_kbps = budget, "economy mode: budget active");
                }
            }
            protocol::QualityController::new(ctl.quality_cfg.network_policy(rtt_micros))
        });
        // Economy mode (§18.70): utilization against the budget (the EMA is
        // tracked against the ceiling; rescale). Over budget reads as
        // congestion evidence even on a perfect network.
        let budget_util = controller
            .policy()
            .budget_kbps
            .map(|budget| ctl.util_ema * f64::from(ctl.video_ceiling_kbps) / f64::from(budget));
        let net_event = controller.update(
            now,
            protocol::Sample {
                rtt_micros,
                jitter_micros,
                loss,
                budget_util,
            },
        );
        // Decision trace (§18.71): every sample with its per-signal verdict,
        // so the log says *why* the ladder moves or stays put.
        if let Some(v) = controller.last_verdict() {
            info!(
                rtt_micros,
                rtt_threshold_micros = v.rtt_threshold_micros,
                baseline_rtt_micros = controller.baseline_rtt_micros(),
                jitter_micros,
                loss,
                budget_util = budget_util.unwrap_or(f64::NAN),
                bad = %v.bad_signals(),
                network_level = controller.level(),
                "quality sample"
            );
        }
        // Content axis (§18.69): same cadence as the client reports; the
        // pressure sample combines the encoder load, the content-change EMA
        // and the bandwidth utilization (gated on measured congestion).
        #[allow(clippy::cast_possible_truncation)] // clamped to 6
        let max_level = controller.policy().levels.len().saturating_sub(1).min(6) as u8;
        let pressure = ctl.pressure.get_or_insert_with(|| {
            protocol::PressureController::new(ctl.quality_cfg.pressure_policy(), max_level)
        });
        let psample = protocol::PressureSample {
            change: ctl.change_ema_cache.unwrap_or(0.0),
            cpu: ctl.cpu_load_ema,
            util: ctl.util_ema,
            congested: controller.level() > protocol::LEVEL_FULL || net_event.is_some(),
        };
        let pvalue = pressure.policy().pressure(&psample);
        let content_event = pressure.update(now, psample);
        info!(
            change = psample.change,
            cpu = psample.cpu,
            util = psample.util,
            congested = psample.congested,
            pressure = pvalue,
            pressure_hi = pressure.policy().pressure_hi,
            pressure_lo = pressure.policy().pressure_lo,
            content_level = pressure.level(),
            "content sample"
        );
        (net_event, content_event)
    };
    if let Some(event) = net_event {
        // Network level changed (with or without a content change): full
        // apply covers the content knobs too.
        apply_targets(ctl, enc, true);
        apply_codec_force(ctl, enc, event.force_video_codec);
    } else if content_event.is_some() {
        // Content-axis-only change: fps ceiling and codec knobs; bitrate
        // and audio targets stay.
        apply_targets(ctl, enc, false);
    }
}

/// Resolves the combined targets of both axes (§18.69) and applies them:
/// bitrate/audio targets only on network-axis changes (`network` flag);
/// fps ceiling and content knobs always.
fn apply_targets(ctl: &mut ControlState, enc: &EncoderHandle, network: bool) {
    let Some(controller) = &ctl.quality else {
        return;
    };
    let content_level = ctl
        .pressure
        .as_ref()
        .map_or(0, protocol::PressureController::level);
    let t = protocol::resolve_targets(
        controller.level(),
        content_level,
        ctl.video_ceiling_kbps,
        ctl.audio_ceiling_kbps,
        controller.policy(),
    );
    info!(
        network_level = controller.level(),
        content_level,
        network,
        video_kbps = t.video_kbps,
        audio_kbps = t.audio_kbps,
        fps = t.fps,
        jpeg_quality = t.jpeg_quality,
        vp9_speed = t.vp9_speed,
        kf_secs = t.kf_secs,
        "quality targets applied"
    );
    ctl.keyframe_interval = Duration::from_secs(u64::from(t.kf_secs));
    if network {
        enc.send(EncoderCmd::SetBitrate(t.video_kbps));
        // UDP burst pacing follows the video target (§12.6): level changes
        // move the token-bucket rate together with the encoder.
        ctl.pacer_rate.set_from_video_kbps(t.video_kbps);
        if let Some(ac) = &ctl.audio_control {
            // The audio thread applies the new target at the next frame.
            ac.set_target_kbps(t.audio_kbps);
        }
    }
    enc.send(EncoderCmd::SetContentKnobs {
        jpeg_quality: t.jpeg_quality,
        vp9_speed: t.vp9_speed,
    });
    // The quality target is a ceiling; the adaptive-fps controller (§12.7)
    // may still hold the capture below it when the encoder is the limit.
    ctl.quality_fps = t.fps;
    ctl.apply_fps();
}

/// Applies/removes the codec-ladder regime force on transitions only.
fn apply_codec_force(ctl: &mut ControlState, enc: &EncoderHandle, force: bool) {
    match (force, ctl.forced_video) {
        (true, false) => {
            enc.send(EncoderCmd::ForceVideoRegime(true));
            ctl.forced_video = true;
        }
        (false, true) => {
            enc.send(EncoderCmd::ForceVideoRegime(false));
            ctl.forced_video = false;
        }
        _ => {}
    }
}

/// Cancels the display sender when the session ends. `abort()` only requests
/// cancellation: the UDP socket the task holds is freed when the task finishes.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Answers UDP detection probes (§12.1): the client probes up to N times,
/// so keep replying until probes stop arriving. Returns whether at least
/// one valid probe was answered — with zero valid probes the leg must not
/// be committed to UDP (§18.78).
async fn answer_probes(
    dgram: &mut EncryptedDatagram<UdpTransport>,
    first: &[u8],
    clock_start: Instant,
) -> Result<bool> {
    let mut answered = false;
    let mut pending = Some(first.to_vec());
    let mut buf = vec![0u8; 2048];
    loop {
        let dgram_bytes = match pending.take() {
            Some(d) => d,
            None => {
                match tokio::time::timeout(Duration::from_millis(100), dgram.recv_into(&mut buf))
                    .await
                {
                    Ok(Ok((channel::CONTROL, n))) => buf[..n].to_vec(),
                    // No more probes (or display traffic already flowing).
                    Ok(_) | Err(_) => return Ok(answered),
                }
            }
        };
        let mut plain = vec![0u8; 2048];
        if let Some((channel::CONTROL, n)) = dgram.decrypt_received(&dgram_bytes, &mut plain)?
            && let Ok(probe) = Probe::decode(&plain[..n])
        {
            let now = micros_since(clock_start);
            let ack = ProbeAck {
                t1: probe.t1,
                t2: now,
                t3: now,
            };
            dgram.send(channel::CONTROL, &ack.encode()).await?;
            answered = true;
            info!("answered UDP probe");
        }
    }
}

/// Display-pipeline telemetry accumulator (§12.6 diagnostics): one log
/// line every [`STATS_LOG_INTERVAL`] with sizes, encode times, backpressure
/// and drop counters, the ladder state and the pacer rate. When a CSV path
/// is configured, the same data lands there as one row per interval (§12.8).
#[derive(Debug)]
struct FrameStats {
    frames: u64,
    /// Rect-codec frames with no changes (encode ran, nothing sent).
    empty: u64,
    encoded_bytes: u64,
    max_frame_bytes: usize,
    encode_micros: u64,
    max_encode_micros: u64,
    /// Frames skipped by backpressure before encoding.
    skipped_bp: u64,
    /// Whole frames dropped because the paced queue could not hold them.
    dropped_whole: u64,
    /// Smallest free datagram slots seen in the paced queue.
    min_queue_free: usize,
    last_log: Instant,
    /// Process CPU anchor (ms, total since start) at the last interval edge.
    cpu_anchor_ms: Option<f64>,
    /// CPU consumed by this process during the last finished interval (ms).
    cpu_ms_window: Option<u64>,
    /// Telemetry CSV sink (header already written); `None` = log only.
    csv: Option<std::io::BufWriter<std::fs::File>>,
}

/// Telemetry cadence for the display pipeline.
const STATS_LOG_INTERVAL: Duration = Duration::from_secs(5);

/// CSV header of the per-interval telemetry rows (§12.8). Keep it in sync
/// with [`FrameStats::csv_row`].
const STATS_CSV_HEADER: &str = "time,frames,sent,empty,skipped_bp,dropped_whole,avg_encode_ms,max_encode_ms,avg_kb,max_kb,min_queue_free,pacer_mbps,ladder_level,ladder_ema_pct,quality_fps,effective_fps,adaptive_load,rtt_ms,jitter_ms,loss_permille,proc_cpu_ms,net_level,content_level,video_kbps_target,audio_kbps_target,cpu_load_ema,util_ema";

/// Process CPU time (user+kernel) in milliseconds, Windows `GetProcessTimes`
/// or Linux `/proc/self/stat`. `None` on platforms without an implementation.
#[cfg(all(windows, feature = "windows-capture"))]
fn process_cpu_ms() -> Option<f64> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all out-params point to valid FILETIME locals.
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    }
    .ok()?;
    let ticks = |ft: FILETIME| (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    // FILETIME ticks are 100 ns.
    Some((ticks(kernel) + ticks(user)) as f64 / 10_000.0)
}

/// See the Windows variant.
#[cfg(target_os = "linux")]
fn process_cpu_ms() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_paren = stat.rsplit(')').next()?;
    let fields: Vec<&str> = after_paren.split_whitespace().collect();
    let ticks = fields.get(11)?.parse::<f64>().ok()? + fields.get(12)?.parse::<f64>().ok()?;
    Some(ticks * 10.0) // USER_HZ=100 → 10 ms per tick
}

/// See the Windows variant.
#[cfg(not(any(all(windows, feature = "windows-capture"), target_os = "linux")))]
fn process_cpu_ms() -> Option<f64> {
    None
}

impl FrameStats {
    fn new(queue_free: usize, csv_path: Option<&std::path::Path>) -> Self {
        let csv = csv_path.and_then(|path| {
            match std::fs::File::create(path) {
                Ok(file) => {
                    use std::io::Write as _;
                    let mut writer = std::io::BufWriter::new(file);
                    if let Err(e) = writeln!(writer, "{STATS_CSV_HEADER}") {
                        warn!(error = %e, "stats CSV header write failed; CSV disabled");
                        return None;
                    }
                    info!(path = %path.display(), "stats CSV active");
                    Some(writer)
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "cannot create the stats CSV; CSV disabled");
                    None
                }
            }
        });
        Self {
            frames: 0,
            empty: 0,
            encoded_bytes: 0,
            max_frame_bytes: 0,
            encode_micros: 0,
            max_encode_micros: 0,
            skipped_bp: 0,
            dropped_whole: 0,
            min_queue_free: queue_free,
            last_log: Instant::now(),
            cpu_anchor_ms: process_cpu_ms(),
            cpu_ms_window: None,
            csv,
        }
    }

    /// One CSV row for the finished interval (§12.8). Optional fields render
    /// empty (ladder on plain encoders, adaptive load without the adapter,
    /// link metrics before the first client report).
    #[allow(clippy::cast_precision_loss)] // telemetry rounding is fine
    fn csv_row(&self, ctl: &ControlState) -> String {
        let sent = self.frames - self.empty - self.skipped_bp - self.dropped_whole;
        let n_encoded = self.frames - self.skipped_bp;
        let avg_encode_ms = self.encode_micros.checked_div(n_encoded).unwrap_or(0) / 1000;
        let avg_kb = self.encoded_bytes.checked_div(sent).unwrap_or(0) / 1000;
        let (level, ema) = ctl.ladder_cache;
        let level = level.map_or(String::new(), |l| format!("{l:?}").to_lowercase());
        let ema = ema.map_or(String::new(), |e| format!("{e:.1}"));
        let load = ctl
            .fps_adapter
            .as_ref()
            .and_then(server::fps::FpsAdapter::load)
            .map_or(String::new(), |l| format!("{l:.2}"));
        let (rtt_ms, jitter_ms, loss) = ctl.last_metrics.map_or(
            (String::new(), String::new(), String::new()),
            |(rtt, jitter, loss)| {
                (
                    format!("{:.2}", rtt as f64 / 1000.0),
                    format!("{:.2}", jitter as f64 / 1000.0),
                    loss.to_string(),
                )
            },
        );
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let cpu_ms = self
            .cpu_ms_window
            .map_or_else(String::new, |c| c.to_string());
        // Quality axes (§12.8): resolved targets recomputed from the live
        // levels, so the CSV explains *what* the controller wanted.
        let (net_level, content_level, vkbps, akbps) = ctl.quality.as_ref().map_or_else(
            || (String::new(), String::new(), String::new(), String::new()),
            |controller| {
                let clevel = ctl
                    .pressure
                    .as_ref()
                    .map_or(0, protocol::PressureController::level);
                let t = protocol::resolve_targets(
                    controller.level(),
                    clevel,
                    ctl.video_ceiling_kbps,
                    ctl.audio_ceiling_kbps,
                    controller.policy(),
                );
                (
                    controller.level().to_string(),
                    clevel.to_string(),
                    t.video_kbps.to_string(),
                    t.audio_kbps.to_string(),
                )
            },
        );
        format!(
            "{time},{},{sent},{},{},{},{avg_encode_ms},{},{avg_kb},{},{},{},{level},{ema},{},{},{load},{rtt_ms},{jitter_ms},{loss},{cpu_ms},{net_level},{content_level},{vkbps},{akbps},{:.3},{:.3}",
            self.frames,
            self.empty,
            self.skipped_bp,
            self.dropped_whole,
            self.max_encode_micros / 1000,
            self.max_frame_bytes / 1000,
            self.min_queue_free,
            ctl.pacer_rate.bps() / 1_000_000,
            ctl.quality_fps,
            ctl.effective_fps(),
            ctl.cpu_load_ema,
            ctl.util_ema,
        )
    }

    /// Emits the period line (and CSV row when active) and resets the
    /// accumulators.
    fn log_and_reset(&mut self, ctl: &ControlState) {
        let sent = self.frames - self.empty - self.skipped_bp - self.dropped_whole;
        let n_encoded = self.frames - self.skipped_bp;
        #[allow(clippy::cast_possible_truncation)] // micros per frame fit u64
        let avg_encode_ms = self.encode_micros.checked_div(n_encoded).unwrap_or(0) / 1000;
        let avg_kb = self.encoded_bytes.checked_div(sent).unwrap_or(0) / 1000;
        let (level, ema) = ctl.ladder_cache;
        info!(
            frames = self.frames,
            sent,
            empty = self.empty,
            skipped_bp = self.skipped_bp,
            dropped_whole = self.dropped_whole,
            avg_kb,
            max_kb = self.max_frame_bytes / 1000,
            avg_encode_ms,
            max_encode_ms = self.max_encode_micros / 1000,
            min_queue_free = self.min_queue_free,
            pacer_mbps = ctl.pacer_rate.bps() / 1_000_000,
            ladder_level = ?level,
            ladder_ema_pct = ema.map(|e| (e * 10.0).round() / 10.0),
            "display pipeline"
        );
        if let Some(anchor) = self.cpu_anchor_ms {
            let now = process_cpu_ms();
            // Window deltas are small; rounding to whole ms is fine.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                self.cpu_ms_window = now.map(|n| (n - anchor).max(0.0).round() as u64);
            }
            if now.is_some() {
                self.cpu_anchor_ms = now;
            }
        }
        if self.csv.is_some() {
            use std::io::Write as _;
            let row = self.csv_row(ctl);
            if let Some(csv) = &mut self.csv {
                // Flush per row: at one row per 5 s the BufWriter would
                // otherwise hold the whole session (~KBs) and lose it all if
                // the session ends without a clean Drop (baseline lab hit).
                if let Err(e) = writeln!(csv, "{row}").and_then(|()| csv.flush()) {
                    warn!(error = %e, "stats CSV write failed; CSV disabled");
                    self.csv = None;
                }
            }
        }
        *self = Self {
            csv: self.csv.take(),
            ..Self::new(DISPLAY_QUEUE_DGRAMS, None)
        };
    }
}

/// Lab aid: with `UDSRP_DUMP_H264=<path>` in the environment, every H.264
/// packet leaving the encoder is appended to the file (Annex B stream) so
/// the live NVENC output can be decoded offline (`ffmpeg -i dump.h264`)
/// and compared against what the client renders.
fn dump_h264_packet(codec: codec::VideoCodecType, packet: &codec::EncodedPacket) {
    use std::sync::{Mutex, OnceLock};
    static FILE: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();
    if codec != codec::VideoCodecType::H264 || packet.data.is_empty() {
        return;
    }
    let file = FILE.get_or_init(|| {
        std::env::var_os("UDSRP_DUMP_H264")
            .and_then(|p| std::fs::File::create(p).ok())
            .map(Mutex::new)
    });
    if let Some(f) = file {
        use std::io::Write as _;
        if let Ok(mut g) = f.lock() {
            let _ = g.write_all(&packet.data);
        }
    }
}

/// Hands one captured frame to the encoder thread (§18.75.17). Returns
/// `false` when the frame was skipped (backpressure) and nothing was
/// queued. The frame id is NOT assigned here: ids are handed out in output
/// order by [`handle_encoded`], so empty frames keep consuming no id.
#[allow(clippy::too_many_arguments)] // session state travels as separate locals
fn submit_frame(
    frame: Arc<OwnedFrame>,
    legs: &Legs,
    enc: &EncoderHandle,
    in_flight: &mut usize,
    ctl: &mut ControlState,
    stats: &mut FrameStats,
    last_keyframe: &mut Instant,
) {
    stats.min_queue_free = stats.min_queue_free.min(legs.frag_queue_free());
    // Backpressure (§12.6): the paced queue is congested — skip this frame
    // entirely (no encode CPU burned, no latency piled up) and force the
    // next sent frame to be a keyframe, since the peer may be missing the
    // deltas we are skipping.
    stats.frames += 1; // every capture event, so `sent` never underflows
    if legs.frag_queue_limited() || *in_flight >= ENCODER_MAX_IN_FLIGHT {
        // Same skip when the encoder itself is the bottleneck (§18.75.17):
        // queueing the capture would only add latency the fps adapter then
        // has to bleed off anyway.
        enc.send(EncoderCmd::RequestKeyframe);
        stats.skipped_bp += 1;
        return;
    }
    // Periodic safety-net keyframe: bounds the worst-case recovery time even
    // if the whole loss-detection/request path fails (§12.2).
    if last_keyframe.elapsed() >= ctl.keyframe_interval {
        enc.send(EncoderCmd::RequestKeyframe);
    }
    *in_flight += 1;
    enc.send(EncoderCmd::Frame(frame));
}

/// Processes one encoded frame coming back from the encoder thread
/// (§18.75.17): re-announces the display on a ladder regime switch (§8.5),
/// updates the quality EMAs and sends the fragments. Returns the next
/// frame id.
#[allow(clippy::too_many_arguments)] // session state travels as separate locals
async fn handle_encoded(
    out: EncoderOutput,
    legs: &mut Legs,
    enc: &EncoderHandle,
    frame_id: u32,
    width: u32,
    height: u32,
    ctl: &mut ControlState,
    stats: &mut FrameStats,
    last_keyframe: &mut Instant,
) -> Result<u32> {
    stats.encode_micros += out.encode_micros;
    stats.max_encode_micros = stats.max_encode_micros.max(out.encode_micros);
    // Adaptive fps (§12.7): the encoder's own cost steers the capture rate.
    ctl.observe_encode(Duration::from_micros(out.encode_micros));
    // Content axis (§18.69): encoder load as a fraction of the frame budget.
    let budget_micros = 1_000_000.0 / f64::from(ctl.effective_fps().max(1));
    #[allow(clippy::cast_precision_loss)] // encode times are µs-scale, far under 2^52
    let load = (out.encode_micros as f64 / budget_micros).min(4.0);
    ctl.cpu_load_ema += 0.1 * (load - ctl.cpu_load_ema);
    // Telemetry caches: the metrics handler and the stats log read the
    // ladder state from here now that the encoder lives on its own thread.
    ctl.ladder_cache = out.ladder;
    ctl.change_ema_cache = out.change_ema;
    if let Some(new_codec) = out.codec_change {
        // Codec ladder switched regime: re-announce before the fragments so
        // the peer rebuilds its decoder (§8.5). The announced codec must be
        // the one the thread stamped on THIS output — the handle's cached
        // codec only tracks wholesale encoder swaps, not ladder switches.
        announce_display(legs, new_codec, width, height).await?;
    }
    if out.packet.data.is_empty() {
        stats.empty += 1;
        // Content axis (§18.69): nothing sent, utilization samples to zero.
        ctl.util_ema *= 0.9;
        return Ok(frame_id); // rect codecs: nothing changed on this frame
    }
    let packet = out.packet;
    stats.encoded_bytes += packet.data.len() as u64;
    dump_h264_packet(out.codec, &packet);
    // Content axis (§18.69): bandwidth utilization estimate (encoded rate
    // at the current fps over the ceiling).
    #[allow(clippy::cast_precision_loss)] // frame payloads are MiB-scale
    let kbps = packet.data.len() as f64 * 8.0 * f64::from(ctl.effective_fps()) / 1000.0;
    let util = (kbps / f64::from(ctl.video_ceiling_kbps)).min(2.0);
    ctl.util_ema += 0.1 * (util - ctl.util_ema);
    stats.max_frame_bytes = stats.max_frame_bytes.max(packet.data.len());
    // Every fragment carries the frame's capture timestamp (§9.1), and the
    // payload opens with the wire id of the codec that produced it (§8.5):
    // the DisplayInfo announce travels on another leg and can lose the race
    // against the first fragments (or be lost outright), so the per-frame
    // tag is what the client trusts to pick the decoder. Frames go out
    // all-or-nothing: a partial frame is undecodable waste.
    let mut tagged = Vec::with_capacity(packet.data.len() + 2);
    tagged.extend_from_slice(&out.codec.wire_id().to_be_bytes());
    tagged.extend_from_slice(&packet.data);
    let frags = Fragmenter::split(0, frame_id, out.capture_ts_ms, &tagged);
    let send_start = Instant::now();
    let frame_sent = legs.send_frame(frags, packet.keyframe).await?;
    let send_wait = send_start.elapsed();
    if send_wait > Duration::from_millis(500) {
        warn!(
            frame_id,
            waited_ms = u64::try_from(send_wait.as_millis()).unwrap_or(u64::MAX),
            "send_frame slow (paced queue drained slowly?)"
        );
    }
    if !frame_sent {
        // The paced queue cannot hold this frame right now (a huge keyframe
        // over a busy link): skip it whole and force a keyframe on the next
        // one (the client's loss recovery would ask for it anyway).
        stats.dropped_whole += 1;
        warn!(
            frame_id,
            "paced queue congested; whole frame dropped, keyframe forced"
        );
        enc.send(EncoderCmd::RequestKeyframe);
        return Ok(frame_id);
    }
    if packet.keyframe {
        *last_keyframe = Instant::now();
    }
    if stats.last_log.elapsed() >= STATS_LOG_INTERVAL {
        stats.log_and_reset(ctl);
    }
    Ok(frame_id.wrapping_add(1))
}

/// Capture and injector of a session opened with `--source wayland`; both are
/// `None` for every other source.
type WaylandParts = (
    Option<WaylandCapturePart>,
    Option<Box<dyn server::input::InputInjector>>,
);

/// Opens the Wayland portal session (consent dialog included) on a blocking
/// thread, so the async session loop keeps running while the user answers it.
#[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
async fn open_wayland(args: &Args) -> Result<WaylandParts> {
    #[cfg(feature = "wayland-headless")]
    if args.source == "wayland-headless" {
        return open_headless();
    }
    #[cfg(feature = "wayland")]
    if args.source == "mutter" {
        return open_mutter().await;
    }
    #[cfg(feature = "wayland-headless")]
    if args.source == "kwin" {
        return open_kwin().await;
    }
    #[cfg(feature = "x11")]
    if args.source == "x11" {
        return open_x11().await;
    }
    #[cfg(feature = "wayland")]
    if args.source == "wayland" {
        let restore_token_path = match &args.wayland_restore_token {
            Some(path) => path.clone(),
            None => server::wayland::default_restore_token_path().context(
                "no per-user state directory for the portal restore token; pass --wayland-restore-token",
            )?,
        };
        let options = server::wayland::WaylandOptions { restore_token_path };
        let session = tokio::task::spawn_blocking(move || server::wayland::open(&options))
            .await
            .context("the Wayland session task stopped")??;
        let injector: Box<dyn server::input::InputInjector> = Box::new(session.injector);
        return Ok((Some(Box::new(session.capture)), Some(injector)));
    }
    Ok((None, None))
}

/// Opens the headless compositor session the service started for this user:
/// capture and input both go through the compositor's own Wayland protocols.
#[cfg(all(target_os = "linux", feature = "wayland-headless"))]
fn open_headless() -> Result<WaylandParts> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    let display = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".to_string());
    let socket = std::path::PathBuf::from(runtime_dir).join(display);
    let capture: WaylandCapturePart = Box::new(
        server::wayland::headless::HeadlessSession::connect(&socket)?,
    );
    let injector: Box<dyn server::input::InputInjector> = Box::new(
        server::wayland::headless::HeadlessSession::connect(&socket)?,
    );
    Ok((Some(capture), Some(injector)))
}

/// Opens the GNOME Shell session the runner started for this user, through its
/// ScreenCast and RemoteDesktop services on the session bus.
#[cfg(all(target_os = "linux", feature = "wayland"))]
async fn open_mutter() -> Result<WaylandParts> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    let (capture, injector) = tokio::task::spawn_blocking(move || {
        server::wayland::mutter::open(std::path::Path::new(&runtime_dir))
    })
    .await
    .context("the GNOME session task stopped")??;
    let capture: WaylandCapturePart = Box::new(capture);
    let injector: Box<dyn server::input::InputInjector> = Box::new(injector);
    Ok((Some(capture), Some(injector)))
}

/// Opens the headless KWin session the runner started for this user, through
/// its zkde_screencast stream and org_kde_kwin_fake_input device.
#[cfg(all(target_os = "linux", feature = "wayland-headless"))]
async fn open_kwin() -> Result<WaylandParts> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
    let (capture, injector) = tokio::task::spawn_blocking(move || {
        server::wayland::kwin::open(std::path::Path::new(&runtime_dir))
    })
    .await
    .context("the KWin session task stopped")??;
    let capture: WaylandCapturePart = Box::new(capture);
    let injector: Box<dyn server::input::InputInjector> = Box::new(injector);
    Ok((Some(capture), Some(injector)))
}

/// Opens the X11 session the runner started for this user: capture through
/// MIT-SHM/XDamage and input through XTest.
#[cfg(all(target_os = "linux", feature = "x11"))]
async fn open_x11() -> Result<WaylandParts> {
    let (capture, injector) = tokio::task::spawn_blocking(server::x11::open)
        .await
        .context("the X11 session task stopped")??;
    let capture: WaylandCapturePart = Box::new(capture);
    let injector: Box<dyn server::input::InputInjector> = Box::new(injector);
    Ok((Some(capture), Some(injector)))
}

#[cfg(not(all(target_os = "linux", any(feature = "wayland", feature = "x11"))))]
async fn open_wayland(args: &Args) -> Result<WaylandParts> {
    let _ = args;
    Ok((None, None))
}

/// Real injection on Windows (`SendInput`), logging elsewhere (§10).
#[cfg(all(windows, feature = "windows-capture"))]
fn new_injector() -> Box<dyn server::input::InputInjector> {
    Box::new(server::input::SendInputInjector::new())
}

/// Development injector: logs input events without a Windows session.
#[cfg(not(all(windows, feature = "windows-capture")))]
fn new_injector() -> Box<dyn server::input::InputInjector> {
    Box::new(server::input::LogInjector::default())
}

/// Starts the audio pipeline (§9) and announces `AudioConfig` on the
/// control channel. Returns the receiver of encoded frames, the audio
/// bitrate ceiling for quality targets (§12.5) and the control knobs the
/// congestion controller writes to. Best-effort: an unknown preset, a
/// missing codec feature or a source init failure disables audio with a
/// warning instead of failing the session.
#[allow(clippy::type_complexity)] // the tuple is the session's audio state
async fn setup_audio(
    args: &Args,
    legs: &mut Legs,
    clock_start: Instant,
) -> Result<(
    Option<mpsc::Receiver<AudioPacket>>,
    u32,
    Option<server::audio::AudioControl>,
)> {
    if !args.audio {
        return Ok((None, AUDIO_CEILING_KBPS, None));
    }
    let Some(preset) = AudioPreset::by_name(&args.audio_preset) else {
        warn!(preset = %args.audio_preset, "unknown audio preset; audio disabled");
        return Ok((None, AUDIO_CEILING_KBPS, None));
    };
    let control = server::audio::AudioControl::new(preset.bitrate_kbps, preset.fec);
    let Some(rx) = spawn_audio(
        preset,
        clock_start,
        &args.audio_source,
        args.quality.audio_extra_delay_ms,
        control.clone(),
    ) else {
        return Ok((None, AUDIO_CEILING_KBPS, None));
    };
    let cfg = ControlMessage::AudioConfig {
        codec: codec::AudioCodecType::Opus.wire_id(),
        sample_rate: preset.sample_rate,
        channels: preset.channels,
        bitrate_kbps: preset.bitrate_kbps,
        frame_ms: preset.frame_ms,
        fec: preset.fec,
    };
    legs.send_control(&cfg.encode()?).await?;
    info!(preset = %args.audio_preset, source = %args.audio_source, "audio announced");
    Ok((Some(rx), preset.bitrate_kbps, Some(control)))
}

/// Sets up the audio-in (client microphone) receiving path (§9.2).
///
/// When `--mic-sink` selects a sink other than `null`, spawns the mic
/// thread (jitter + Opus decode + sink), announces the capability to the
/// client with [`ControlMessage::AudioInConfig`] and returns the channel
/// sender that incoming `AUDIO_IN` payloads are forwarded to. Returns
/// `None` — no announce, incoming packets dropped — when the sink is
/// `null`, unknown, or the decoder cannot be built.
fn channel_flags(mask: u8) -> [bool; 5] {
    [
        mask & protocol::service_ipc::CHANNEL_AUDIO != 0,
        mask & protocol::service_ipc::CHANNEL_CLIPBOARD != 0,
        mask & protocol::service_ipc::CHANNEL_STORAGE != 0,
        mask & protocol::service_ipc::CHANNEL_SMARTCARD != 0,
        mask & protocol::service_ipc::CHANNEL_PRINTER != 0,
    ]
}

fn setup_mic(args: &Args) -> Option<std::sync::mpsc::SyncSender<Vec<u8>>> {
    if args.mic_sink == "null" {
        return None;
    }
    let sink: Box<dyn server::mic::MicSink> = if args.mic_sink == "uds" {
        #[cfg(all(windows, feature = "windows-capture"))]
        {
            Box::new(server::mic_uds::UdsMicSink::new())
        }
        #[cfg(not(all(windows, feature = "windows-capture")))]
        {
            warn!("--mic-sink uds needs the udsaudio driver (Windows); audio-in disabled");
            return None;
        }
    } else if args.mic_sink == "pipewire" {
        #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
        {
            match server::mic_pipewire::PipeWireMicSink::new() {
                Ok(s) => Box::new(s),
                Err(e) => {
                    warn!("PipeWire mic sink init failed: {e:#}; audio-in disabled");
                    return None;
                }
            }
        }
        #[cfg(not(all(target_os = "linux", any(feature = "wayland", feature = "x11"))))]
        {
            warn!(
                "--mic-sink pipewire needs Linux with the wayland or x11 feature; audio-in disabled"
            );
            return None;
        }
    } else if let Some(path) = args.mic_sink.strip_prefix("wav:") {
        match server::mic::WavSink::create(path) {
            Ok(s) => Box::new(s),
            Err(e) => {
                warn!(path, "mic wav sink init failed: {e}; audio-in disabled");
                return None;
            }
        }
    } else {
        warn!(sink = %args.mic_sink, "unknown --mic-sink; audio-in disabled");
        return None;
    };
    let tx = server::mic::spawn_mic(sink)?;
    info!(sink = %args.mic_sink, "audio-in announced");
    Some(tx)
}

/// Announces the audio-in decode parameters to the client (§9.2). The
/// client sends raw Opus frames pre-jitter, so `jitter_ms`/`buffer_frames`
/// are server-side concerns and are not part of the wire message.
async fn announce_mic(legs: &mut Legs) -> Result<()> {
    let preset = server::mic::audio_in_preset();
    legs.send_control(
        &ControlMessage::AudioInConfig {
            codec: codec::AudioCodecType::Opus.wire_id(),
            sample_rate: preset.sample_rate,
            channels: preset.channels,
            bitrate_kbps: preset.bitrate_kbps,
            frame_ms: preset.frame_ms,
            fec: preset.fec,
        }
        .encode()?,
    )
    .await?;
    Ok(())
}

/// Forwards one `AUDIO_IN` payload to the mic thread. A full queue drops the
/// payload (bounded channel, §18.78: audio is lossy by nature and a flooding
/// client must not grow memory); a send failure means the thread ended and
/// disables forwarding for the rest of the session.
fn forward_mic(tx: &mut Option<std::sync::mpsc::SyncSender<Vec<u8>>>, payload: &[u8]) {
    let Some(t) = tx else { return };
    match t.try_send(payload.to_vec()) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            debug!("mic queue full; audio-in payload dropped");
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            warn!("mic thread ended; audio-in disabled for this session");
            *tx = None;
        }
    }
}

/// Server webcam endpoint for one session (§18.57): the sender that
/// incoming `WEBCAM` fragments are forwarded to, plus the signals the cam
/// thread raises (keyframe-needed on fragment loss, frame counters).
struct CamEndpoint {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    signals: std::sync::Arc<server::cam::CamSignals>,
}

/// Builds the webcam receive pipeline from `--cam-sink`. Returns `None` —
/// webcam redirection off, incoming fragments dropped, no `WebcamConfig`
/// ever sent — when the sink is `null`, unknown, or the VP9 decoder is not
/// compiled in.
fn setup_cam(args: &Args) -> Option<CamEndpoint> {
    if args.cam_sink == "null" {
        return None;
    }
    let sink: Box<dyn server::cam::CamSink> = if let Some(path) = args.cam_sink.strip_prefix("raw:")
    {
        match server::cam::RawSink::create(path) {
            Ok(s) => Box::new(s),
            Err(e) => {
                warn!("cannot open cam sink: {e:#}");
                return None;
            }
        }
    } else if args.cam_sink == "vcam" {
        #[cfg(all(windows, feature = "windows-capture"))]
        match server::cam_vcam::VcamSink::create() {
            Ok(s) => Box::new(s),
            Err(e) => {
                warn!("cannot open vcam sink: {e:#}");
                return None;
            }
        }
        #[cfg(not(all(windows, feature = "windows-capture")))]
        {
            warn!("cam sink 'vcam' requires windows-capture; webcam disabled");
            return None;
        }
    } else {
        warn!(sink = %args.cam_sink, "unknown --cam-sink; webcam disabled");
        return None;
    };
    let (tx, signals) = server::cam::spawn_cam(sink)?;
    info!(sink = %args.cam_sink, "webcam redirection announced");
    Some(CamEndpoint { tx, signals })
}

/// Forwards one `WEBCAM` fragment to the cam thread (same semantics as
/// [`forward_mic`]).
fn forward_cam(cam: &mut Option<CamEndpoint>, payload: &[u8]) {
    let Some(c) = cam else { return };
    match c.tx.try_send(payload.to_vec()) {
        Ok(()) => {}
        // Bounded queue (§18.78): a full queue drops the fragment; the loss
        // follows the usual dropped-frame → keyframe-request recovery.
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            debug!("cam queue full; webcam fragment dropped");
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            warn!("cam thread ended; webcam redirection disabled for this session");
            *cam = None;
        }
    }
}

/// Sends `WebcamRequestKeyframe` when the cam thread reported fragment
/// loss, rate-limited to one per 500 ms like the display path (§12.2,
/// riesgos §2.1): while throttled the flag stays set so the request is not
/// lost, only deferred.
async fn maybe_request_cam_keyframe(
    legs: &mut Legs,
    ctl: &mut ControlState,
    cam: Option<&CamEndpoint>,
) {
    let Some(c) = cam else { return };
    if !c.signals.keyframe_needed.swap(false, Ordering::Relaxed) {
        return;
    }
    if ctl
        .last_cam_key_req
        .is_some_and(|t| t.elapsed() < Duration::from_millis(500))
    {
        c.signals.keyframe_needed.store(true, Ordering::Relaxed);
        return;
    }
    info!("webcam keyframe requested (fragment loss)");
    match ControlMessage::WebcamRequestKeyframe.encode() {
        Ok(msg) => {
            if let Err(e) = legs.send_control(&msg).await {
                warn!("cannot send webcam keyframe request: {e}");
            } else {
                ctl.last_cam_key_req = Some(Instant::now());
            }
        }
        Err(e) => warn!("cannot encode webcam keyframe request: {e}"),
    }
}

/// Answers a client's `WebcamCaps` with `WebcamConfig` + `WebcamStart`
/// (§18.57): the server clamps its preferred defaults to the client caps
/// (Server > Client). No-op without a cam sink (`cam` is `None`) or when
/// the client offers no VP9.
async fn start_webcam(legs: &mut Legs, cam: Option<&CamEndpoint>, caps: (u32, u32, u8, Vec<u16>)) {
    let (max_width, max_height, max_fps, codecs) = caps;
    let Some(_) = cam else {
        info!(
            max_width,
            max_height, max_fps, "webcam caps ignored: no cam sink configured"
        );
        return;
    };
    let vp9 = codec::VideoCodecType::Vp9.wire_id();
    if !codecs.contains(&vp9) {
        warn!(?codecs, "client offers no usable webcam codec; webcam off");
        return;
    }
    let config = ControlMessage::WebcamConfig {
        codec: vp9,
        width: protocol::webcam::DEFAULT_WIDTH.min(max_width),
        height: protocol::webcam::DEFAULT_HEIGHT.min(max_height),
        fps: protocol::webcam::DEFAULT_FPS.min(max_fps).max(1),
        bitrate_kbps: protocol::webcam::DEFAULT_BITRATE_KBPS,
    };
    info!(?config, "webcam configured");
    let Ok(cfg) = config.encode() else {
        warn!("cannot encode webcam config");
        return;
    };
    if let Err(e) = legs.send_control(&cfg).await {
        warn!("cannot send webcam config: {e}");
        return;
    }
    match ControlMessage::WebcamStart.encode() {
        Ok(start) => {
            if let Err(e) = legs.send_control(&start).await {
                warn!("cannot send webcam start: {e}");
            }
        }
        Err(e) => warn!("cannot encode webcam start: {e}"),
    }
}

/// Handshake deadline for direct mode (§18.78): the accept loop serves one
/// session at a time, so an idle pre-auth peer must not stall it forever —
/// same budget the service listener applies.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

async fn serve<T: ReliableTransport>(
    raw: T,
    ticket: &[u8; protocol::TICKET_LENGTH],
    key: &[u8; consts::KEY_LENGTH],
    args: &Args,
) -> Result<()> {
    let stream = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        EncryptedStream::server_handshake(raw, key, None),
    )
    .await
    .context("handshake timed out")??;
    info!("handshake done");
    serve_stream(stream, ticket, key, args, args.bind).await
}

/// Session body once the handshake is done (either completed locally in
/// `serve` or received via the service's validated handoff, §18.32).
// The session loop owns capture, display, audio and mic branches; splitting
// it further would only scatter the shared session state.
#[allow(clippy::too_many_lines)]
async fn serve_stream<T: ReliableTransport + 'static>(
    mut stream: EncryptedStream<T>,
    ticket: &[u8; protocol::TICKET_LENGTH],
    key: &[u8; consts::KEY_LENGTH],
    args: &Args,
    udp_bind: std::net::SocketAddr,
) -> Result<()> {
    if stream
        .peer_hello()
        .is_some_and(|h| h.flags & protocol::FLAG_SMARTCARD != 0)
    {
        info!("client offers smartcard redirection (§17)");
    }

    // Privacy screen (M7): the client asks for it with FLAG_PRIVACY_SCREEN.
    // In console-mirror mode an overlay would cover the very display we
    // capture (DXGI delivers the composed desktop), so the remote user would
    // see the lock screen — the request is logged and ignored. Real privacy
    // needs a separate capture display (the archived IddCx work lives in the
    // archive/iddcx-display branch).
    #[cfg(all(windows, feature = "windows-capture"))]
    if stream
        .peer_hello()
        .is_some_and(|h| h.flags & protocol::FLAG_PRIVACY_SCREEN != 0)
    {
        warn!("privacy screen ignored: incompatible with console-mirror capture");
    }

    // H.264 decode capability (§18.75.8): H.264 hardware encoders
    // (NVENC/MFT) are only eligible when the client advertised a decoder.
    let client_h264 = stream
        .peer_hello()
        .is_some_and(|h| h.flags & protocol::FLAG_H264_DECODE != 0);
    info!(client_h264, "client H.264 decode capability");

    // Printer (§18.57): only when the client offered the channel — an
    // unwilling client must never receive job data. Captured now because
    // the stream moves into the IO task below.
    let client_printer = stream
        .peer_hello()
        .is_some_and(|h| h.flags & protocol::FLAG_PRINTER != 0);

    // Resolution policy (§18.36/§18.37): a fixed server resolution wins;
    // otherwise approach the client's HELLO preference without exceeding it.
    // Applied before capture starts so the first frames already carry the
    // final geometry; the guard restores the original mode on session end.
    // Right after autologon the console can still be coming up and refuse
    // the change — a refused session resolution is retried through the
    // regular resize tick (never blocking the session on it).
    let mut display_mode = server::display_mode::DisplayModeGuard::new();
    // Pending retry of the session resolution: (target mode, not-before).
    let mut session_mode_retry: Option<((u32, u32), Instant)> = None;
    let mut mode_attempts: u32 = 0;
    {
        let preferred = stream.peer_hello().map_or((0, 0), |h| {
            (u32::from(h.pref_width), u32::from(h.pref_height))
        });
        let policy = server::display_mode::ResolutionPolicy {
            fixed: args.fixed_resolution,
            preferred,
        };
        match display_mode.apply(&policy) {
            server::display_mode::ApplyOutcome::Applied => {
                info!(?args.fixed_resolution, ?preferred, "session resolution applied");
            }
            server::display_mode::ApplyOutcome::Unchanged => {}
            server::display_mode::ApplyOutcome::Failed => {
                if let Some(target) = display_mode.plan(&policy) {
                    warn!(
                        ?target,
                        "session resolution refused; will retry on the resize tick"
                    );
                    mode_attempts += 1;
                    session_mode_retry = Some((target, Instant::now() + MODE_RETRY_DELAY));
                    // Heads-up (§18.53): the adjustment can take a few
                    // seconds; the client shows the stage so the user does
                    // not read the stretched desktop as a glitch.
                    let notice = ControlMessage::SessionProgress {
                        stage: protocol::SESSION_STAGE_DISPLAY,
                    };
                    if let Ok(encoded) = notice.encode() {
                        let _ = stream.send(channel::CONTROL, &encoded).await;
                    }
                }
            }
        }
    }

    // Shell visual effects (§18.54): always reduced for the session (RDP-
    // style; not configurable); wallpaper blanking is the only opt-in.
    // The guard restores the user's settings on session end.
    let _effects_guard = server::sessionfx::VisualEffectsGuard::apply(args.wallpaper_off);

    // The agent offers UDP on the configured listener address, whether the
    // client is direct or arrives through a tunnel relay.
    let (pending, token) = udp_offer(&mut stream, &udp_bind.to_string(), ticket, key).await?;

    let clock_start = Instant::now();
    let udp = match tokio::time::timeout(Duration::from_secs(3), pending.wait_first(&token)).await {
        Ok(Ok((udp, first))) => {
            // The datagram leg uses the SAME per-session salt as the
            // stream (§6.1).
            let session_salt = *stream
                .session_salt()
                .ok_or_else(|| anyhow::anyhow!("no session salt"))?;
            let keys = protocol::crypt::derive_datagram_keys(ticket, &session_salt, key)?;
            let mut dgram = EncryptedDatagram::new(udp, &keys.s2c, &keys.c2s, &token);
            if answer_probes(&mut dgram, &first, clock_start).await? {
                if await_udp_confirmation(&mut stream, UDP_CONFIRM_WAIT).await? {
                    confirm_udp_ack(&mut stream).await?;
                    info!("display leg: UDP");
                    Some(dgram)
                } else {
                    info!("UDP confirmation timed out; display leg: TCP fallback");
                    None
                }
            } else {
                // §18.78: zero valid probes answered — the leg is unusable
                // even though some datagram carried the token.
                info!("no valid UDP probe answered; display leg: TCP fallback");
                None
            }
        }
        other => {
            if let Ok(Err(e)) = other {
                warn!("UDP accept failed: {e}");
            } else {
                info!("UDP detection timed out");
            }
            info!("display leg: TCP fallback");
            None
        }
    };
    let (pacer_rate, _) = PacerRate::new();
    // The reliable stream is owned by the IO task from here on: the session
    // loop never writes to it directly (§18.39; see `stream_io`).
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<StreamOut>(STREAM_CTRL_QUEUE);
    let (disp_tx, disp_rx) = mpsc::channel::<Vec<u8>>(DISPLAY_QUEUE_DGRAMS);
    let (in_tx, mut in_rx) = mpsc::channel::<StreamOut>(STREAM_IN_QUEUE);
    tokio::spawn(stream_io(Box::new(stream), ctrl_rx, disp_rx, in_tx));
    // Split the UDP leg: the source stays in this loop (probes, mic), the
    // sink is shared with the paced display-sender task (§12.6).
    let (udp_sink, mut udp_src, frag_tx, _display_sender) = match udp {
        Some(dgram) => {
            let (sink, src) = dgram.into_split();
            let sink = Arc::new(Mutex::new(sink));
            let (tx, rx) = mpsc::channel::<Vec<u8>>(DISPLAY_QUEUE_DGRAMS);
            let task = tokio::spawn(display_sender(
                rx,
                Arc::clone(&sink),
                Pacer::new(pacer_rate.clone()),
            ));
            (Some(sink), Some(src), tx, Some(AbortOnDrop(task)))
        }
        None => (None, None, disp_tx, None),
    };
    let mut legs = Legs {
        udp: udp_sink,
        ctrl_tx,
        frag_tx,
    };

    let fps_shared = Arc::new(AtomicU32::new(args.fps.max(1)));
    let mut frame_rx: Option<mpsc::Receiver<CaptureMsg>> = None;
    let mut frame_handle: Option<std::thread::JoinHandle<()>> = None;
    let mut capture_stop: Option<Arc<AtomicBool>> = None;
    let (mut wayland_capture, wayland_injector) = open_wayland(args).await?;
    // Secure desktop watch (§18.41): spawned BEFORE capture starts so its
    // initial state reaches both us and the service's secure-event mirror
    // even when the console is already locked at connect time (the service
    // spawns the helper on that event). Only real desktop capture needs
    // this; the synthetic source never does.
    #[cfg(all(windows, feature = "windows-capture"))]
    let (_secure_watch, mut secure_rx) = if args.source == "dxgi" {
        let (watch, rx) = server::secure_watch::SecureWatch::spawn(
            (!args.secure_event.is_empty()).then(|| args.secure_event.clone()),
        );
        (Some(watch), Some(rx))
    } else {
        (None, None)
    };
    #[cfg(not(all(windows, feature = "windows-capture")))]
    let mut secure_rx: Option<tokio::sync::mpsc::UnboundedReceiver<bool>> = None;
    // Secure-first startup (§18.52): when the console is already locked (or
    // on any secure desktop) at connect time, DXGI duplication is denied and
    // the init retry loop would die before the secure branch exists. Go
    // straight to the helper pipes; when the desktop returns to Default the
    // secure branch resumes the console capture.
    #[cfg(all(windows, feature = "windows-capture"))]
    let starts_secure = args.source == "dxgi" && server::secure_helper::secure_desktop_active();
    #[cfg(not(all(windows, feature = "windows-capture")))]
    let starts_secure = false;
    // Secure-mode pipe servers (§18.41): created ONCE per agent so the pipe
    // names never have to be recreated per transition (that raced the old
    // acceptor threads into permanent ERROR_ACCESS_DENIED).
    let session_id = server::secure_pipe::own_session_id().unwrap_or(0);
    let mut secure_pipes = if args.source == "dxgi" {
        spawn_secure_pipes(session_id, clock_start)
    } else {
        None
    };
    let mut secure_mode = starts_secure;
    if starts_secure {
        info!("secure desktop already active at connect; starting on the helper");
        legs.send_control(&ControlMessage::SecureDesktop { active: true }.encode()?)
            .await?;
        if let Some(pipes) = &mut secure_pipes {
            frame_rx = pipes.rx.take();
        }
        if frame_rx.is_none() {
            warn!("secure pipes unavailable; the secure desktop will stay dark");
        }
    } else {
        start_capture(
            args,
            &fps_shared,
            clock_start,
            &mut frame_rx,
            &mut frame_handle,
            &mut capture_stop,
            &mut wayland_capture,
        );
    }
    // Both capture paths report Ready before the first frame. The helper
    // only appears once the service sees the watcher's secure event, so give
    // that chain a bounded wait instead of hanging forever when no service
    // orchestrates us (manual dev runs).
    let ready = if starts_secure {
        match tokio::time::timeout(Duration::from_secs(15), recv_capture(&mut frame_rx)).await {
            Ok(Some(CaptureMsg::Ready(r))) => r?,
            Ok(other) => bail!("capture thread ended before reporting readiness ({other:?})"),
            Err(_) => bail!("secure helper did not appear within 15s (is the service running?)"),
        }
    } else {
        match recv_capture(&mut frame_rx).await {
            Some(CaptureMsg::Ready(r)) => r?,
            other => bail!("capture thread ended before reporting readiness ({other:?})"),
        }
    };
    let (mut width, mut height) = (ready.width, ready.height);
    let encoder = build_encoder(args, width, height, client_h264)?;

    // Announce the display codec/geometry before the first frame (§8.3/§8.4).
    announce_display(&mut legs, encoder.codec_type(), width, height).await?;

    // The encoder works on its own thread (§18.75.17): an inline encode
    // stalled every socket read of this loop for tens of milliseconds per
    // frame, polluting the probe RTT with the server's own encode time and
    // delaying audio datagrams behind it.
    let (enc, mut enc_out) = spawn_encoder_thread(encoder);
    // Frames handed to the encoder thread and not yet back (bounded by
    // ENCODER_MAX_IN_FLIGHT in `submit_frame`).
    let mut enc_in_flight = 0usize;

    // Audio endpoint policy (§9, driver-audio plan §8): point the session
    // default render endpoint at the UDS virtual speakers so app audio
    // reaches our loopback capture; the previous default is restored when
    // the session ends. Best-effort, and must happen BEFORE the WASAPI
    // capture below opens the default endpoint.
    #[cfg(all(windows, feature = "windows-capture"))]
    let _audio_endpoint_guard = if args.audio {
        match server::audio_endpoint::switch_default_to_uds() {
            Ok(guard) => guard,
            Err(e) => {
                warn!("cannot switch the default audio endpoint: {e:#}");
                None
            }
        }
    } else {
        None
    };

    // Audio (§9): announced right after the display, only when the pipeline
    // actually started (best-effort: a missing codec feature disables it).
    let (mut audio_rx, audio_ceiling_kbps, audio_control) =
        setup_audio(args, &mut legs, clock_start).await?;

    // Audio-in (§9.2): client microphone. Announced only when a sink was
    // configured and the decode thread started; otherwise AUDIO_IN packets
    // are dropped.
    let mut mic_tx = setup_mic(args);
    if mic_tx.is_some() {
        announce_mic(&mut legs).await?;
    }

    // Webcam (§18.57): client camera → server sink. Nothing is announced
    // here: when the client's `WebcamCaps` arrives, the loop answers with
    // `WebcamConfig` + `WebcamStart`. Without a sink the caps are logged
    // and ignored, so the client never streams into the void.
    let mut cam = setup_cam(args);

    // Clipboard (M8): OS bridge + wire session state. Policy-gated (§18.78);
    // best-effort — when the platform has no backend the channel simply
    // stays silent.
    let mut clipboard = if args.clipboard {
        server::clipboard::spawn()
    } else {
        None
    };
    if clipboard.is_some() {
        info!("clipboard bridge active");
    }
    let mut clip_session = protocol::ClipboardSession::new();
    // §18.78: clipboard text cap from [limits] (default 1 MiB).
    let clip_text_cap = args.limits.clipboard_max_kb as usize * 1024;

    // Storage (M8, model B): spool directory for explicit file transfers.
    // Policy-gated (§18.78); best-effort like the clipboard: when the
    // directory cannot be created the channel answers errors but the
    // session goes on.
    let mut spool = if args.storage {
        match server::storage::Spool::open(
            args.spool
                .clone()
                .unwrap_or_else(server::storage::Spool::default_root),
            args.limits.spool_quota_mb,
        ) {
            Ok(s) => {
                info!("storage spool active");
                Some(s)
            }
            Err(e) => {
                warn!("storage spool unavailable: {e}");
                None
            }
        }
    } else {
        None
    };
    // Download chunk pump: 4 x 64 KiB per millisecond tick ≈ 256 MiB/s of
    // headroom; the stream's own backpressure throttles the real rate.
    let mut storage_tick = tokio::time::interval(Duration::from_millis(1));

    // Printer (§18.57 phase 0): only when the client offered the channel in
    // its HELLO — an unwilling client must never receive job data.
    let mut printer = args.printer_spool.clone().and_then(|dir| {
        if !client_printer {
            return None;
        }
        match server::printer::PrinterSpool::open(dir.clone()) {
            Ok(s) => {
                info!(dir = %dir.display(), "printer redirection active");
                Some(s)
            }
            Err(e) => {
                warn!("printer spool unavailable: {e}");
                None
            }
        }
    });
    // Scan + pump tick: the watch file appears at job completion; 4 chunks
    // per tick keeps the interleave fair with display/input.
    let mut printer_tick = tokio::time::interval(Duration::from_millis(500));

    // Smartcard (§17): the platform reader origin talks to the same router.
    // Policy-gated (§18.78): a disabled channel never opens pipes or sockets.
    let (scard_tx, mut scard_rx) = mpsc::unbounded_channel::<protocol::SmartcardMessage>();
    let scard_router = Arc::new(server::smartcard::SmartcardRouter::new(scard_tx));
    #[cfg(all(windows, feature = "windows-capture"))]
    let _scard_origin = if args.smartcard {
        server::smartcard_pipe::PipeOrigin::spawn(
            server::smartcard::RouterRelay::new(Arc::clone(&scard_router)),
            tokio::runtime::Handle::current(),
        )
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let (_scard_listener, _scard_origin) = if args.smartcard {
        let mut listener_guard = None;
        let listener = if let Some(fd) = args.smartcard_fd {
            // SAFETY: the runner transferred this listener before dropping
            // privileges; no other object in this agent owns the descriptor.
            Some(unsafe { server::smartcard_socket::adopt_listener(fd) })
        } else {
            let path = args.smartcard_socket.clone().unwrap_or_else(|| {
                std::path::PathBuf::from(server::smartcard_socket::DEFAULT_SOCKET_PATH)
            });
            match server::smartcard_socket::SmartcardListener::bind(path) {
                Ok(socket) => match socket.try_clone() {
                    Ok(listener) => {
                        listener_guard = Some(socket);
                        Some(listener)
                    }
                    Err(error) => {
                        warn!(%error, "cannot clone the smartcard listener");
                        None
                    }
                },
                Err(error) => {
                    warn!(%error, "smartcard socket unavailable; reader stays empty");
                    None
                }
            }
        };
        let origin = listener.and_then(|listener| {
            server::smartcard_socket::UnixOrigin::spawn(
                listener,
                server::smartcard::RouterRelay::new(Arc::clone(&scard_router)),
                tokio::runtime::Handle::current(),
            )
        });
        (listener_guard, origin)
    } else {
        (None, None)
    };

    // Link-quality state (§12): created on the first MetricsReport, with the
    // first reported RTT as the baseline.
    let mut ctl = ControlState {
        quality: None,
        pressure: None,
        quality_cfg: args.quality.clone(),
        cpu_load_ema: 0.0,
        util_ema: 0.0,
        forced_video: false,
        last_keyframe_req: None,
        last_lock_req: None,
        allow_lock: args.allow_lock,
        injector: wayland_injector.unwrap_or_else(new_injector),
        video_ceiling_kbps: video_ceiling_kbps(args, width, height),
        keyframe_interval: KEYFRAME_SAFETY_INTERVAL,
        audio_ceiling_kbps,
        audio_control,
        fec_on: false,
        pacer_rate,
        fps_shared: Arc::clone(&fps_shared),
        quality_fps: args.fps.max(1),
        fps_adapter: if args.fps_adapt.is_empty() {
            None
        } else {
            let policy = server::fps::FpsPolicy::from_wire(&args.fps_adapt)?;
            info!(overrides = %args.fps_adapt, "adaptive fps enabled");
            Some(server::fps::FpsAdapter::new(policy, args.fps.max(1)))
        },
        last_metrics: None,
        resize_request: None,
        input_tokens: f64::from(args.limits.input_events_per_sec) * 2.0,
        input_refilled: Instant::now(),
        input_rate: f64::from(args.limits.input_events_per_sec),
        input_dropped: 0,
        bad_input_msgs: 0,
        bad_control_msgs: 0,
        secure_input: if starts_secure {
            secure_pipes
                .as_ref()
                .map(|p| std::sync::Arc::clone(&p.input))
        } else {
            None
        },
        // §18.42: the pipe acceptor waits for the service-spawned SYSTEM
        // injector; in manual/dev runs nobody connects and input stays local.
        injector_input: Some(spawn_injector_pipe(session_id)),
        cam_caps: None,
        last_cam_key_req: None,
        ladder_cache: (None, None),
        change_ema_cache: None,
    };

    let mut udp_buf = vec![0u8; 2048];
    // Reusable buffer for audio datagram payloads (header + Opus frame).
    let mut audio_buf = Vec::with_capacity(1024);
    let mut frame_id = 0u32;
    let mut frame_stats = FrameStats::new(DISPLAY_QUEUE_DGRAMS, args.stats_csv.as_deref());
    // Set when a resize was applied and no frame of the new geometry has
    // arrived yet; drives the poison-mode revert (§18.37).
    let mut resize_pending: Option<Instant> = None;
    // Latest captured frame, retained for the resize courtesy refresh
    // (§18.74.1). One 1080p BGRA frame ≈ 8 MiB — bounded and worth it.
    let mut last_frame: Option<Arc<OwnedFrame>> = None;
    // Modes that poisoned the capture this session (never delivered a
    // frame after being applied); excluded from future resizes.
    let mut bad_modes: Vec<(u32, u32)> = Vec::new();
    // Seeded in the past so the very first frame goes out as a keyframe even
    // if the encoder's first frame was not one for some reason.
    let mut last_keyframe = Instant::now()
        .checked_sub(KEYFRAME_SAFETY_INTERVAL)
        .unwrap_or_else(Instant::now);
    // Liveness (§18.39): the handshake itself was client traffic.
    let mut last_recv = Instant::now();
    let mut liveness_tick = tokio::time::interval(Duration::from_secs(1));
    // Heartbeat (§18.39): an idle desktop produces no server→client traffic
    // at all (no frames, no audio), and tunnel/NAT middleboxes can time the
    // connection out from their own idle rules even while the client's
    // probes flow client→server. A 1/s keepalive on the reliable stream
    // (and on the UDP leg when present) keeps both directions busy and
    // refreshes the client's liveness clock.
    let mut keepalive_tick = tokio::time::interval(Duration::from_secs(1));
    let keepalive_wire = ControlMessage::Keepalive.encode()?;
    // Resize requests get their own fast tick (gated on a pending request):
    // waiting for the 1 s liveness tick added up to a second of dead time
    // to every mode change for no reason (§18.37).
    let mut resize_tick = tokio::time::interval(Duration::from_millis(100));
    // Deferred console-capture restart after a secure-desktop release
    // (§18.52.4): the release event can fire while the console is still
    // locked or mid-transition (the credential UI drops BEFORE winlogon
    // finishes the unlock), and recreating a duplication there poisons the
    // display stack. The restart waits for 1 s of continuous stability.
    let mut capture_restart_pending = false;
    let mut capture_restart_clear: Option<Instant> = None;
    let mut stability_tick = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            msg = recv_capture(&mut frame_rx) => {
                match msg {
                    Some(CaptureMsg::Ready(r)) => {
                        // Capture (re)start after a display-mode change
                        // (§18.37): adopt the new geometry, rebuild the
                        // encoder and re-announce the display.
                        match r {
                            Ok(ready) => {
                                info!(
                                    w = ready.width,
                                    h = ready.height,
                                    "capture restarted; rebuilding encoder"
                                );
                                width = ready.width;
                                height = ready.height;
                                // The quality ceiling derives from the
                                // capture resolution; refresh it or every
                                // level stays scaled to the old mode.
                                ctl.video_ceiling_kbps = video_ceiling_kbps(args, width, height);
                                let new_encoder = build_encoder(args, width, height, client_h264)?;
                                announce_display(&mut legs, new_encoder.codec_type(), width, height)
                                    .await?;
                                enc.send(EncoderCmd::Swap(Box::new(new_encoder)));
                            }
                            Err(e) => {
                                // The fresh capture could not initialize on
                                // the new mode: treat it as poisoned — roll
                                // the console back and respawn once. With no
                                // mode applied there is nothing to roll back
                                // to; the session cannot capture at all.
                                warn!("capture failed to start after the mode change: {e:#}");
                                if let Some(mode) = display_mode.applied() {
                                    bad_modes.push(mode);
                                    stop_capture(&mut frame_rx, &mut frame_handle, &mut capture_stop);
                                    display_mode.restore();
                                    start_capture(
                                        args,
                                        &fps_shared,
                                        clock_start,
                                        &mut frame_rx,
                                        &mut frame_handle,
                                        &mut capture_stop,
                                        &mut wayland_capture,
                                    );
                                    resize_pending = Some(Instant::now());
                                } else {
                                    bail!("capture thread failed to start: {e:#}");
                                }
                            }
                        }
                    }
                    Some(CaptureMsg::Frame(frame)) => {
                        // Any frame proves the capture is healthy again.
                        resize_pending = None;
                        // Retain the latest frame (§18.74.1): a DesktopResize
                        // that changes no mode produces no damage, and the
                        // courtesy refresh re-sends this frame as a keyframe.
                        let frame = Arc::new(frame);
                        last_frame = Some(Arc::clone(&frame));
                        // Geometry change (mid-session resize, §18.37): the
                        // capture recovered from access-lost with a new mode;
                        // rebuild the encoder and re-announce the display.
                        if frame.width != width || frame.height != height {
                            info!(
                                old = ?(width, height),
                                new = ?(frame.width, frame.height),
                                "display geometry changed; rebuilding encoder"
                            );
                            width = frame.width;
                            height = frame.height;
                            // Same ceiling refresh as the capture-restart
                            // path above.
                            ctl.video_ceiling_kbps = video_ceiling_kbps(args, width, height);
                            let new_encoder = build_encoder(args, width, height, client_h264)?;
                            announce_display(&mut legs, new_encoder.codec_type(), width, height)
                                .await?;
                            enc.send(EncoderCmd::Swap(Box::new(new_encoder)));
                        }
                        submit_frame(
                            frame,
                            &legs,
                            &enc,
                            &mut enc_in_flight,
                            &mut ctl,
                            &mut frame_stats,
                            &mut last_keyframe,
                        );
                    }
                    Some(CaptureMsg::Cursor(update)) => {
                        send_cursor_update(&mut legs, &update)?;
                    }
                    other => {
                        // The helper's frames channel closes when the helper
                        // self-exits on the desktop switching back to Default —
                        // that EOF usually reaches us BEFORE the watcher's
                        // `active=false` transition. It is not a fatal capture
                        // end: park the receiver and let the secure branch
                        // restart the console capture.
                        if other.is_none() && ctl.secure_input.is_some() {
                            info!("secure helper stream ended; awaiting the desktop transition");
                            frame_rx = None;
                        } else {
                            bail!("capture thread ended ({other:?})");
                        }
                    }
                }
            }
            out = enc_out.recv() => {
                // Encoded frames come back in submission order (single
                // encoder thread), so frame ids stay gapless for the frames
                // that actually leave (§18.75.17).
                let Some(out) = out else {
                    bail!("encoder thread ended");
                };
                enc_in_flight = enc_in_flight.saturating_sub(1);
                frame_id = handle_encoded(
                    out,
                    &mut legs,
                    &enc,
                    frame_id,
                    width,
                    height,
                    &mut ctl,
                    &mut frame_stats,
                    &mut last_keyframe,
                )
                .await?;
                if args.max_frames.is_some_and(|max| frame_id >= max) {
                    info!(frame_id, "max frames reached, closing session");
                    return Ok(());
                }
            }
            msg = recv_audio(&mut audio_rx) => {
                if let Some(packet) = msg {
                    audio_buf.clear();
                    protocol::audio::encode_into(
                        protocol::audio::AudioHeader {
                            seq: packet.seq,
                            capture_ts_ms: packet.capture_ts_ms,
                        },
                        &packet.data,
                        &mut audio_buf,
                    );
                    legs.send_audio(&audio_buf).await?;
                } else {
                    // The audio thread died (encode/source failure): log
                    // once and disable the branch (None would re-fire
                    // immediately, spinning the loop).
                    warn!("audio thread ended; audio disabled for this session");
                    audio_rx = None;
                }
            }
            res = recv_udp(&mut udp_src, &mut udp_buf) => {
                // Continuous probing (§12.1): answer latency probes for the
                // whole session, not only during UDP detection.
                let (ch, n) = res?;
                last_recv = Instant::now();
                if ch == channel::CONTROL
                    && let Ok(probe) = Probe::decode(&udp_buf[..n])
                {
                    let now = micros_since(clock_start);
                    let ack = ProbeAck { t1: probe.t1, t2: now, t3: now };
                    legs.send_control(&ack.encode()).await?;
                } else if ch == channel::AUDIO_IN {
                    forward_mic(&mut mic_tx, &udp_buf[..n]);
                } else if ch == channel::WEBCAM {
                    forward_cam(&mut cam, &udp_buf[..n]);
                    maybe_request_cam_keyframe(&mut legs, &mut ctl, cam.as_ref()).await;
                }
            }
            msg = in_rx.recv() => {
                // The IO task ended (close or transport error, already
                // logged there). There is no client→server close message:
                // dropping the connection IS the normal way a session ends,
                // so finish cleanly instead of propagating an error — the
                // runner records this exit status.
                let Some(msg) = msg else {
                    info!("stream leg ended; client is gone");
                    break Ok(());
                };
                last_recv = Instant::now();
                let ch = msg.ch;
                let ctrl_buf = msg.payload;
                // Probes also arrive on the stream leg (TCP fallback
                // keepalive, §18.39): answer them here too.
                if ch == channel::CONTROL
                    && let Ok(probe) = Probe::decode(&ctrl_buf)
                {
                    let now = micros_since(clock_start);
                    let ack = ProbeAck { t1: probe.t1, t2: now, t3: now };
                    legs.send_control(&ack.encode()).await?;
                } else if ch == channel::AUDIO_IN {
                    forward_mic(&mut mic_tx, &ctrl_buf);
                } else if ch == channel::CLIPBOARD {
                    handle_clipboard_packet(&mut legs, &mut clip_session, clipboard.as_ref(), &ctrl_buf, clip_text_cap);
                } else if ch == channel::STORAGE {
                    handle_storage_packet(&mut legs, &mut spool, &ctrl_buf);
                } else if ch == channel::SMARTCARD {
                    scard_router.handle_packet(&ctrl_buf);
                } else if ch == channel::PRINTER {
                    match protocol::PrinterMessage::decode(&ctrl_buf) {
                        Ok(msg) => {
                            if let Some(p) = &mut printer {
                                p.on_reply(&msg);
                            }
                        }
                        Err(e) => warn!("bad printer message: {e}"),
                    }
                } else if ch == channel::WEBCAM {
                    // Lossy channel on the reliable leg: TCP fallback when
                    // there is no UDP (same as the display path).
                    forward_cam(&mut cam, &ctrl_buf);
                    maybe_request_cam_keyframe(&mut legs, &mut ctl, cam.as_ref()).await;
                } else {
                    handle_stream_packet(&mut ctl, &enc, ch, &ctrl_buf);
                }
                // A WebcamCaps (handled above, sync) is answered here with
                // the async config/start pair.
                if let Some(caps) = ctl.cam_caps.take() {
                    start_webcam(&mut legs, cam.as_ref(), caps).await;
                }
            }
            _ = storage_tick.tick(), if spool.as_ref().is_some_and(server::storage::Spool::has_pending) => {
                if let Some(s) = spool.as_mut() {
                    for msg in s.pump(4) {
                        if let Err(e) = legs.send_stream(channel::STORAGE, msg.encode()) {
                            warn!("storage chunk send failed: {e}");
                        }
                    }
                }
            }
            _ = printer_tick.tick(), if printer.is_some() => {
                if let Some(p) = printer.as_mut() {
                    p.scan();
                    for msg in p.pump(4) {
                        if let Err(e) = legs.send_stream(channel::PRINTER, msg.encode()) {
                            warn!("printer chunk send failed: {e}");
                        }
                    }
                }
            }
            _ = keepalive_tick.tick() => {
                // Reliable stream always (it is the tunnelled leg); the UDP
                // leg too when it exists. A full stream queue means the
                // client stopped reading long ago: warn and let the
                // liveness watchdog do the killing.
                if let Err(e) = legs.send_stream(channel::CONTROL, keepalive_wire.clone()) {
                    warn!("stream keepalive queue failed: {e}");
                }
                if let Some(d) = &legs.udp
                    && let Err(e) = d.lock().await.send(channel::CONTROL, &keepalive_wire).await {
                        warn!("UDP keepalive send failed: {e}");
                    }
            }
            _ = liveness_tick.tick() => {
                if last_recv.elapsed() >= CLIENT_LIVENESS_TIMEOUT {
                    bail!("client silent for {CLIENT_LIVENESS_TIMEOUT:?}; session dead");
                }
                // Poison-mode revert (§18.37): a resize that never delivers
                // a frame (the display stack invalidates every duplication
                // instantly) rolls back to the original console mode instead
                // of leaving the session blind until the storm breaker. The
                // failed mode is blacklisted so a queued request does not
                // re-apply it in a loop. Capture is restarted around the
                // restore too: the mode change must never happen with a
                // live duplication (see the resize path below).
                if let Some(since) = resize_pending
                    && since.elapsed() >= RESIZE_FRAME_TIMEOUT
                {
                    warn!(
                        "no frames {RESIZE_FRAME_TIMEOUT:?} after the resize; reverting the console mode"
                    );
                    if let Some(mode) = display_mode.applied() {
                        bad_modes.push(mode);
                    }
                    stop_capture(&mut frame_rx, &mut frame_handle, &mut capture_stop);
                    display_mode.restore();
                    start_capture(
                        args,
                        &fps_shared,
                        clock_start,
                        &mut frame_rx,
                        &mut frame_handle,
                        &mut capture_stop,
                        &mut wayland_capture,
                    );
                    resize_pending = None;
                }
            }
            _ = resize_tick.tick(), if ctl.resize_request.is_some() || session_mode_retry.is_some_and(|(_, at)| Instant::now() >= at) => {
                // Mid-session resize (§18.37): re-apply the resolution
                // policy with the client's new preference. The mode change
                // invalidates the DXGI duplication — and on the Basic
                // Render Driver stack a mode change with a LIVE duplication
                // poisons every future duplication of this process
                // (permanent access-lost storm). So the capture thread is
                // stopped (releasing the duplication) BEFORE the mode is
                // applied and a fresh one is spawned right after: same
                // condition as session start, which works. The new thread
                // reports Ready with the new geometry; the encoder rebuild
                // and re-announce happen in the capture branch.
                // Mode changes are serialized: while a previous change has
                // not delivered a frame, new requests wait for later ticks
                // (a window drag would otherwise stack mode changes on top
                // of a duplication still in transition).
                //
                // The same tick drives the session-resolution retry: the
                // initial apply can be refused while the console is still
                // coming up after autologon (§18.36). A fresh client
                // request wins over — and cancels — a pending retry.
                let fresh = ctl.resize_request.take();
                if fresh.is_some() {
                    mode_attempts = 0;
                    session_mode_retry = None;
                }
                let request = fresh.or_else(|| {
                    session_mode_retry
                        .and_then(|(target, at)| (Instant::now() >= at).then_some(target))
                });
                if let Some(request) = request {
                    // Mode changes are impossible while a secure desktop owns
                    // the console (§18.41): drop a client request; a session
                    // retry is rescheduled instead — the resolution is still
                    // owed when the secure desktop goes away.
                    if ctl.secure_input.is_some() {
                        if fresh.is_some() {
                            warn!(?request, "resize ignored while a secure desktop is active");
                        } else {
                            session_mode_retry =
                                Some((request, Instant::now() + MODE_RETRY_DELAY));
                        }
                    } else if resize_pending.is_some() {
                        if fresh.is_some() {
                            ctl.resize_request = Some(request);
                        }
                        // A retry stays scheduled and simply fires again on a
                        // later tick.
                    } else {
                        let policy = server::display_mode::ResolutionPolicy {
                            fixed: args.fixed_resolution,
                            preferred: request,
                        };
                        match display_mode.plan(&policy) {
                            // No change needed (no aspect match, or already
                            // at the target mode): leave the console alone,
                            // but refresh the client anyway (§18.74.1): with
                            // the ladder degraded and a static desktop there
                            // is no damage to repair the image with, so the
                            // window↔fullscreen switch looked broken until
                            // the safety keyframe happened to fire. Force a
                            // keyframe and re-send the last captured frame.
                            None => {
                                if fresh.is_none() {
                                    // Retry settled: the target is already
                                    // the current mode.
                                    session_mode_retry = None;
                                } else if let Some(last) = &last_frame {
                                    info!(
                                        ?request,
                                        "resize without mode change: courtesy keyframe refresh"
                                    );
                                    let mut courtesy = (**last).clone();
                                    courtesy.capture_ts_ms = millis_since(clock_start);
                                    enc.send(EncoderCmd::RequestKeyframe);
                                    submit_frame(
                                        Arc::new(courtesy),
                                        &legs,
                                        &enc,
                                        &mut enc_in_flight,
                                        &mut ctl,
                                        &mut frame_stats,
                                        &mut last_keyframe,
                                    );
                                }
                            }
                            Some(target) if bad_modes.contains(&target) => {
                                warn!(?target, "resize targeted a blacklisted mode; ignored");
                                if fresh.is_none() {
                                    session_mode_retry = None;
                                }
                            }
                            Some(_) => {
                                stop_capture(&mut frame_rx, &mut frame_handle, &mut capture_stop);
                                match display_mode.apply(&policy) {
                                    server::display_mode::ApplyOutcome::Applied => {
                                        session_mode_retry = None;
                                        mode_attempts = 0;
                                        resize_pending = Some(Instant::now());
                                    }
                                    server::display_mode::ApplyOutcome::Unchanged => {
                                        if fresh.is_none() {
                                            session_mode_retry = None;
                                        }
                                    }
                                    server::display_mode::ApplyOutcome::Failed => {
                                        // Only the session resolution is
                                        // retried; a failed client resize is
                                        // dropped (the client may ask again).
                                        if fresh.is_none() {
                                            if mode_attempts < MODE_APPLY_ATTEMPTS {
                                                mode_attempts += 1;
                                                session_mode_retry = Some((
                                                    request,
                                                    Instant::now() + MODE_RETRY_DELAY,
                                                ));
                                            } else {
                                                warn!(
                                                    ?request,
                                                    "session resolution retry budget exhausted; keeping the console mode"
                                                );
                                                session_mode_retry = None;
                                            }
                                        }
                                    }
                                }
                                start_capture(
                                    args,
                                    &fps_shared,
                                    clock_start,
                                    &mut frame_rx,
                                    &mut frame_handle,
                                    &mut capture_stop,
                                    &mut wayland_capture,
                                );
                            }
                        }
                    }
                    // A retry that settled (applied, already in place,
                    // blacklisted or budget exhausted) clears the client's
                    // progress notice (§18.53). A retry still scheduled —
                    // or postponed by a secure desktop — keeps it.
                    if fresh.is_none() && session_mode_retry.is_none()
                        && let Ok(encoded) = (ControlMessage::SessionProgress {
                            stage: protocol::SESSION_STAGE_READY,
                        })
                        .encode()
                    {
                        let _ = legs.send_control(&encoded).await;
                    }
                }
            }
            active = recv_secure(&mut secure_rx) => {
                // Secure-desktop transition (§18.41). Entering: stop the DXGI
                // capture (it is denied anyway) and switch frame_rx to the
                // helper pipes; the helper's first frame sends Ready, which
                // rebuilds the encoder and re-announces the display. Leaving:
                // back to a fresh console capture (same Ready path).
                if active && !secure_mode {
                    secure_mode = true;
                    info!("secure desktop active; switching capture/input to the helper");
                    capture_restart_pending = false;
                    legs.send_control(&ControlMessage::SecureDesktop { active: true }.encode()?).await?;
                    stop_capture(&mut frame_rx, &mut frame_handle, &mut capture_stop);
                    if let Some(pipes) = &mut secure_pipes {
                        frame_rx = pipes.rx.take();
                        ctl.secure_input = Some(std::sync::Arc::clone(&pipes.input));
                        // Drop frames queued while the receiver was parked
                        // (helper frames from before the transition are stale).
                        if let Some(rx) = &mut frame_rx {
                            while rx.try_recv().is_ok() {}
                        }
                    }
                } else if !active && secure_mode {
                    secure_mode = false;
                    ctl.secure_input = None;
                    // Park the helper-frames receiver (the persistent pipe
                    // thread keeps it alive) instead of dropping it.
                    if let Some(pipes) = &mut secure_pipes {
                        pipes.rx = frame_rx.take();
                    }
                    stop_capture(&mut frame_rx, &mut frame_handle, &mut capture_stop);
                    // The release event can fire while the console is still
                    // locked (the credential UI drops BEFORE winlogon finishes
                    // the unlock, §18.52.4): defer the capture restart to the
                    // stability tick instead of rebuilding the duplication
                    // mid-transition.
                    info!("secure desktop released; capture restart deferred until the desktop is stable");
                    capture_restart_pending = true;
                    capture_restart_clear = None;
                }
            }
            _ = stability_tick.tick() => {
                // Deferred capture restart (§18.52.4): fire it only after 1 s
                // with no secure desktop and no console lock.
                if capture_restart_pending {
                    #[cfg(all(windows, feature = "windows-capture"))]
                    let unstable = server::secure_helper::secure_desktop_active()
                        || server::secure_helper::console_locked();
                    #[cfg(not(all(windows, feature = "windows-capture")))]
                    let unstable = false;
                    if unstable {
                        capture_restart_clear = None;
                    } else {
                        let since = capture_restart_clear.get_or_insert_with(Instant::now);
                        if since.elapsed() >= Duration::from_secs(1) {
                            capture_restart_pending = false;
                            capture_restart_clear = None;
                            info!("desktop stable again; resuming console capture");
                            start_capture(
                                args,
                                &fps_shared,
                                clock_start,
                                &mut frame_rx,
                                &mut frame_handle,
                                &mut capture_stop,
                                &mut wayland_capture,
                            );
                            legs.send_control(&ControlMessage::SecureDesktop { active: false }.encode()?).await?;
                        }
                    }
                }
            }
            msg = scard_rx.recv() => {
                // Smartcard requests produced by the relay origin (§17);
                // pends forever while the channel is inert.
                if let Some(msg) = msg
                    && let Err(e) = legs.send_stream(channel::SMARTCARD, msg.encode())
                {
                    warn!("smartcard request send failed: {e}");
                }
            }
            ev = recv_clipboard(&mut clipboard) => {
                match ev {
                    Some(server::clipboard::ClipboardEvent::TextChanged(text)) => {
                        let offer = clip_session.local_text_changed(text.as_bytes());
                        if let Err(e) = legs.send_stream(channel::CLIPBOARD, offer.encode()) {
                            warn!("clipboard offer send failed: {e}");
                        }
                    }
                    None => {
                        warn!("clipboard thread ended; clipboard disabled for this session");
                        clipboard = None;
                    }
                }
            }
        }
    }
}

/// Awaits the next OS clipboard event; pends forever when there is no
/// backend (the branch is then inert) and yields `None` when the backend
/// thread died.
async fn recv_clipboard(
    bridge: &mut Option<server::clipboard::ClipboardBridge>,
) -> Option<server::clipboard::ClipboardEvent> {
    match bridge {
        Some(b) => b.events.recv().await,
        None => std::future::pending().await,
    }
}

/// Handles one packet from the clipboard channel (M8): offers are pulled,
/// requests answered from the session cache, and data applied to the OS
/// clipboard through the backend.
fn handle_clipboard_packet(
    legs: &mut Legs,
    session: &mut protocol::ClipboardSession,
    bridge: Option<&server::clipboard::ClipboardBridge>,
    buf: &[u8],
    max_text_bytes: usize,
) {
    use protocol::ClipboardMessage as M;
    match M::decode(buf) {
        Ok(M::Offer { seq, formats }) => {
            if let Some(req) = session.peer_offer(seq, formats)
                && let Err(e) = legs.send_stream(channel::CLIPBOARD, req.encode())
            {
                warn!("clipboard request send failed: {e}");
            }
        }
        Ok(M::Request { seq, format }) => {
            let resp = session.peer_request(seq, format);
            if let Err(e) = legs.send_stream(channel::CLIPBOARD, resp.encode()) {
                warn!("clipboard data send failed: {e}");
            }
        }
        Ok(M::Data {
            seq,
            format,
            payload,
        }) => {
            // §18.78: the session state consumes the generation either way,
            // but the OS bridge only accepts text within the configured cap
            // (the wire ceiling stays 8 MiB for future richer formats).
            if let Some(bytes) = session.peer_data(seq, format, &payload) {
                if bytes.len() > max_text_bytes {
                    warn!(
                        bytes = bytes.len(),
                        cap = max_text_bytes,
                        "clipboard data over the text cap; not bridged"
                    );
                } else if let Ok(text) = String::from_utf8(bytes) {
                    if let Some(b) = bridge {
                        b.send_command(server::clipboard::ClipboardCommand::SetText(text));
                    }
                } else {
                    warn!("clipboard data is not valid UTF-8");
                }
            }
        }
        Ok(M::DataFailed { seq }) => session.peer_data_failed(seq),
        Err(e) => warn!("bad clipboard message: {e}"),
    }
}

/// Handles one packet from the storage channel (M8): decodes the message,
/// applies it to the spool and sends back the immediate responses (chunk
/// streams are produced by the session loop's pump tick).
fn handle_storage_packet(legs: &mut Legs, spool: &mut Option<server::storage::Spool>, buf: &[u8]) {
    let msg = match protocol::StorageMessage::decode(buf) {
        Ok(m) => m,
        Err(e) => {
            warn!("bad storage message: {e}");
            return;
        }
    };
    let responses = if let Some(s) = spool {
        s.handle(&msg)
    } else {
        let id = match &msg {
            protocol::StorageMessage::PutStart { transfer_id, .. }
            | protocol::StorageMessage::GetStart { transfer_id, .. } => *transfer_id,
            _ => 0,
        };
        vec![protocol::StorageMessage::Error {
            transfer_id: id,
            code: protocol::ERR_IO,
            message: "storage unavailable on the server".into(),
        }]
    };
    for resp in responses {
        if let Err(e) = legs.send_stream(channel::STORAGE, resp.encode()) {
            warn!("storage response send failed: {e}");
        }
    }
}

/// Encodes and sends one cursor update (visibility and/or shape) on the
/// reliable stream (§10).
fn send_cursor_update(
    legs: &mut Legs,
    update: &server::capture::CursorUpdate,
) -> transport::Result<()> {
    if let Some(visible) = update.visible {
        legs.send_cursor(&CursorMessage::Visibility { visible }.encode())?;
    }
    if let Some(shape) = &update.shape {
        let msg = CursorMessage::Shape {
            width: shape.width,
            height: shape.height,
            hot_x: shape.hot_x,
            hot_y: shape.hot_y,
            pixels: shape.rgba.clone(),
            xor_mask: shape.xor_mask.clone(),
        }
        .encode();
        // A giant cursor must not kill the session: stream records cap at
        // MAX_PLAINTEXT (~64 KiB); oversized shapes are skipped (§10).
        if msg.len() > consts::MAX_PLAINTEXT {
            warn!(
                width = shape.width,
                height = shape.height,
                "cursor shape exceeds stream record size; skipped"
            );
        } else {
            legs.send_cursor(&msg)?;
        }
    }
    Ok(())
}

/// Mutable session state for control/input handling (§10/§12).
struct ControlState {
    /// Quality controller (network axis, §18.69); created on the first
    /// MetricsReport.
    quality: Option<protocol::QualityController>,
    /// Content-axis controller (§18.69): created on the first MetricsReport
    /// with the configured pressure policy.
    pressure: Option<protocol::PressureController>,
    /// The `[quality]` config in force (policies are derived per session).
    quality_cfg: server::config::QualityConfig,
    /// EMA of the encoder load: encode time / frame budget (0..1+, §18.69).
    cpu_load_ema: f64,
    /// EMA of the bandwidth utilization: encoded bitrate / ceiling (§18.69).
    util_ema: f64,
    /// True while congestion forces the codec ladder into its video regime.
    forced_video: bool,
    /// Keyframe requests are rate-limited server-side too (riesgos §2.1).
    last_keyframe_req: Option<Instant>,
    /// Lock requests are rate-limited: a burst of them storms the console
    /// through lock/SAS/unlock cycles (§18.52.4).
    last_lock_req: Option<Instant>,
    /// Server-side mandatory policy: the client may only lock the remote
    /// console when the session config allows it.
    allow_lock: bool,
    /// Platform input injector (SendInput on Windows, log elsewhere).
    injector: Box<dyn server::input::InputInjector>,
    /// SYSTEM injector pipe (§18.42): when filled, normal input is forwarded
    /// to the SYSTEM injector process instead of `injector` so elevated
    /// windows receive it (UIPI focus trap, lab-confirmed).
    injector_input: Option<InjectorSlot>,
    /// Negotiated video bitrate ceiling for quality targets.
    video_ceiling_kbps: u32,
    /// Safety-net keyframe interval of the current quality level (§18.74);
    /// retuned on every `apply_targets` from the level's `kf_secs`.
    keyframe_interval: Duration,
    /// Negotiated audio bitrate ceiling for quality targets (the active
    /// preset's bitrate, §12.5).
    audio_ceiling_kbps: u32,
    /// Control knobs of the audio encoder thread (§12.5); `None` when audio
    /// is off.
    audio_control: Option<server::audio::AudioControl>,
    /// Current FEC state (for the loss hysteresis, §12.5).
    fec_on: bool,
    /// UDP burst pacer rate knob (§12.6); retuned on every level change.
    pacer_rate: PacerRate,
    /// Capture-fps knob shared with the capture thread.
    fps_shared: Arc<AtomicU32>,
    /// Latest quality-controller fps target (a ceiling for the adapter).
    quality_fps: u32,
    /// Adaptive-fps controller (§12.7); `None` when not configured.
    fps_adapter: Option<server::fps::FpsAdapter>,
    /// Last link-quality report (for the telemetry CSV, §12.8).
    last_metrics: Option<(u64, u64, u16)>,
    /// Pending mid-session desktop resize requested by the client
    /// (`DesktopResize`, §18.37); applied by the liveness tick.
    resize_request: Option<(u32, u32)>,
    /// Input flood guard (§18.78): token bucket over injected events;
    /// `input_rate` events/s sustained, burst of 2 s. Releases (key/button
    /// up) never consume tokens so a flood cannot leave keys stuck.
    input_tokens: f64,
    /// Last token-bucket refill instant.
    input_refilled: Instant,
    /// Configured input rate limit (events per second, `[limits]`).
    input_rate: f64,
    /// Dropped input events since the last info log (drop spam guard).
    input_dropped: u64,
    /// Malformed wire messages since the last aggregated warn (§18.78 log
    /// cap): one counter for input records, one for control records.
    bad_input_msgs: u64,
    /// See `bad_input_msgs`.
    bad_control_msgs: u64,
    /// Secure-desktop helper input pipe (§18.41): while `Some`, input is
    /// forwarded to the helper on the Winlogon desktop instead of the local
    /// injector (the inner `Option` is `None` until the helper connects).
    secure_input: Option<std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>>,
    /// Client webcam capabilities pending an answer (§18.57): set by
    /// `handle_stream_packet`, consumed by the session loop which sends the
    /// `WebcamConfig`/`WebcamStart` pair (async, so not done in the sync
    /// handler).
    cam_caps: Option<(u32, u32, u8, Vec<u16>)>,
    /// Webcam keyframe requests are rate-limited like display ones.
    last_cam_key_req: Option<Instant>,
    /// Latest ladder level/EMA snapshot from the encoder thread (§18.75.17);
    /// refreshed on every encoded frame, read by the stats log/CSV.
    ladder_cache: (Option<codec::Level>, Option<f64>),
    /// Latest changed-area EMA from the encoder thread, for the content
    /// axis (§18.69).
    change_ema_cache: Option<f64>,
}

impl ControlState {
    /// The fps the capture thread should run at: the quality controller's
    /// target, lowered by the adaptive-fps controller when the encoder
    /// itself is the bottleneck (§12.7).
    fn effective_fps(&self) -> u32 {
        let adaptive = self
            .fps_adapter
            .as_ref()
            .map_or(u32::MAX, server::fps::FpsAdapter::fps);
        self.quality_fps.min(adaptive).max(1)
    }

    /// Pushes the effective fps to the capture thread.
    fn apply_fps(&self) {
        self.fps_shared
            .store(self.effective_fps(), Ordering::Relaxed);
    }

    /// Feeds one frame's encode time into the adaptive-fps controller;
    /// applies and logs the new rate when it changes (§12.7).
    fn observe_encode(&mut self, encode: Duration) {
        let Some(adapter) = self.fps_adapter.as_mut() else {
            return;
        };
        if let Some(fps) = adapter.observe(encode, Instant::now()) {
            let load = adapter.load().unwrap_or(0.0);
            info!(
                fps,
                quality_fps = self.quality_fps,
                load = (load * 100.0).round() / 100.0,
                "adaptive fps changed"
            );
            self.apply_fps();
        }
    }
}

/// Handles one packet from the reliable stream: input events (§10) and
/// control messages (§12).
#[expect(
    clippy::too_many_lines,
    reason = "input forwarding, flood control and control dispatch are one ordered handler"
)]
fn handle_stream_packet(ctl: &mut ControlState, enc: &EncoderHandle, ch: u16, buf: &[u8]) {
    if ch == channel::INPUT {
        // Secure mode (§18.41): forward the raw wire message to the helper
        // on the Winlogon desktop; it sanitizes and injects there.
        if let Some(pipe) = &ctl.secure_input {
            let mut slot = pipe.lock().expect("secure input pipe");
            if let Some(f) = slot.as_mut()
                && let Err(e) =
                    server::secure_pipe::write_msg(f, server::secure_pipe::TAG_INPUT, buf)
            {
                warn!("secure input pipe write failed; dropping helper input: {e}");
                *slot = None;
            }
            return;
        }
        // SYSTEM injector mode (§18.42): forward the raw wire message to
        // the injector on the Default desktop (reaches elevated windows).
        if let Some(pipe) = &ctl.injector_input {
            // Diagnose Win+L delivery: the injector process keeps no log, so
            // the agent logs LWin on its behalf (§18.50).
            if buf.len() == 4 && buf[0] == 1 && buf[1] & 2 != 0 && buf[2..4] == [0, 0x5B] {
                info!(
                    down = buf[1] & 1 != 0,
                    "LWin forwarded to the SYSTEM injector"
                );
            }
            let mut slot = pipe.lock().expect("injector input pipe");
            if slot.is_some() {
                if let Some(f) = slot.as_mut()
                    && let Err(e) =
                        server::secure_pipe::write_msg(f, server::secure_pipe::TAG_INPUT, buf)
                {
                    warn!("injector pipe write failed; falling back to local input: {e}");
                    *slot = None;
                }
                return;
            }
        }
        // Input channel (§10): fixed wire format, injected via SendInput on
        // Windows (logged elsewhere). Flood-guarded (§18.78): a token bucket
        // drops presses/moves/wheels over the configured rate; releases
        // always pass so a flood can never leave keys stuck.
        match protocol::InputMessage::decode(buf) {
            Ok(msg) => {
                let is_release = matches!(
                    msg,
                    protocol::InputMessage::Key { down: false, .. }
                        | protocol::InputMessage::PointerButton { down: false, .. }
                );
                let now = Instant::now();
                let burst = ctl.input_rate * 2.0;
                ctl.input_tokens = (ctl.input_tokens
                    + ctl.input_rate * now.duration_since(ctl.input_refilled).as_secs_f64())
                .min(burst);
                ctl.input_refilled = now;
                if is_release || ctl.input_tokens >= 1.0 {
                    ctl.input_tokens -= f64::from(!is_release);
                    server::input::dispatch(&mut *ctl.injector, &msg);
                } else {
                    ctl.input_dropped += 1;
                    if ctl.input_dropped >= 1000 {
                        warn!("input flood: 1000 events dropped (rate limit)");
                        ctl.input_dropped = 0;
                    }
                }
            }
            Err(e) => {
                // §18.78 log cap: malformed wire records arrive at wire
                // rate, so aggregate instead of logging each one.
                ctl.bad_input_msgs += 1;
                if ctl.bad_input_msgs == 1 || ctl.bad_input_msgs.is_multiple_of(1000) {
                    warn!(count = ctl.bad_input_msgs, "bad input message: {e}");
                }
            }
        }
        return;
    }
    if ch != channel::CONTROL {
        return;
    }
    match ControlMessage::decode(buf) {
        Ok(ControlMessage::MetricsReport {
            rtt_micros,
            jitter_micros,
            loss_permille,
        }) => {
            handle_metrics(ctl, enc, rtt_micros, jitter_micros, loss_permille);
        }
        Ok(ControlMessage::RequestKeyframe { display_id }) => {
            if ctl
                .last_keyframe_req
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
            {
                info!(display_id, "keyframe requested by client (frame loss)");
                enc.send(EncoderCmd::RequestKeyframe);
                ctl.last_keyframe_req = Some(Instant::now());
            }
        }
        Ok(ControlMessage::DesktopResize { width, height }) => {
            // The client is untrusted: clamp the requested geometry to a
            // sane desktop range before it reaches the resize machinery
            // (§18.78); an absurd request is clamped, never fatal.
            let width = width.clamp(MIN_DESKTOP_DIMENSION, MAX_DESKTOP_DIMENSION);
            let height = height.clamp(MIN_DESKTOP_DIMENSION, MAX_DESKTOP_DIMENSION);
            info!(width, height, "desktop resize requested by client (§18.37)");
            ctl.resize_request = Some((width, height));
        }
        Ok(ControlMessage::LockRequest) => {
            if !ctl.allow_lock {
                // Server-side policy is mandatory: the client cannot enable
                // locking on its own.
                info!("lock request rejected by server policy (allow_lock off)");
            } else if ctl
                .last_lock_req
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
            {
                // Rate-limit (§18.52.4): each lock triggers a full
                // lock → SAS → credential-provider → unlock cycle plus a DXGI
                // rebuild; a burst of them kills the session.
                info!("lock requested by client (§18.50)");
                lock_workstation();
                ctl.last_lock_req = Some(Instant::now());
            } else {
                debug!("lock request throttled (cycle still settling)");
            }
        }
        Ok(ControlMessage::WebcamCaps {
            max_width,
            max_height,
            max_fps,
            codecs,
        }) => {
            let caps = sanitize_webcam_caps(max_width, max_height, max_fps, codecs);
            info!(
                max_width = caps.0,
                max_height = caps.1,
                max_fps = caps.2,
                codecs = ?caps.3,
                "client webcam capabilities"
            );
            ctl.cam_caps = Some(caps);
        }
        Ok(_) => {} // other control messages: not handled here yet
        Err(e) => {
            // §18.78 log cap: same aggregation as malformed input records.
            ctl.bad_control_msgs += 1;
            if ctl.bad_control_msgs == 1 || ctl.bad_control_msgs.is_multiple_of(1000) {
                warn!(
                    count = ctl.bad_control_msgs,
                    "undecodable control message: {e}"
                );
            }
        }
    }
}

/// Sanitizes client-advertised webcam capabilities (§18.78): the client is
/// untrusted, so geometry/fps are clamped and only known codec wire ids are
/// kept (deduped, capped) before the caps steer format selection.
fn sanitize_webcam_caps(
    max_width: u32,
    max_height: u32,
    max_fps: u8,
    codecs: Vec<u16>,
) -> (u32, u32, u8, Vec<u16>) {
    let mut codecs: Vec<u16> = codecs
        .into_iter()
        .filter(|id| codec::VideoCodecType::from_wire_id(*id).is_some())
        .collect();
    codecs.dedup();
    codecs.truncate(MAX_WEBCAM_CODECS);
    (
        max_width.min(MAX_WEBCAM_DIMENSION),
        max_height.min(MAX_WEBCAM_DIMENSION),
        max_fps.clamp(1, MAX_WEBCAM_FPS),
        codecs,
    )
}

/// Locks the console session on a client `LockRequest` (§18.50): the OS
/// API is the only reliable trigger — synthesized Win+L key events do not
/// lock (lab-confirmed; the shell treats injected hotkeys as untrusted).
#[cfg(all(windows, feature = "windows-capture"))]
fn lock_workstation() {
    // SAFETY: no preconditions; locks the caller's own workstation.
    if let Err(e) = unsafe { windows::Win32::System::Shutdown::LockWorkStation() } {
        warn!("LockWorkStation failed: {e}");
    }
}

/// Non-Windows placeholder (Linux/macOS locking lands with their ports).
#[cfg(not(all(windows, feature = "windows-capture")))]
fn lock_workstation() {
    warn!("lock request ignored: unsupported on this platform");
}

/// Announces the display codec/geometry on the control channel (§8.3/§8.4);
/// also used after a codec-ladder regime switch (§8.5).
async fn announce_display(
    legs: &mut Legs,
    codec: codec::VideoCodecType,
    width: u32,
    height: u32,
) -> Result<()> {
    let info = ControlMessage::DisplayInfo {
        display_id: 0,
        width,
        height,
        codec: codec.wire_id(),
    };
    legs.send_control(&info.encode()?).await?;
    Ok(())
}

/// Display encoder used by the server: either a plain preset encoder or the
/// codec ladder (§8.5), kept concrete so congestion control can force its
/// regime (§12.5) without downcasting a trait object.
enum ServerEncoder {
    #[cfg(feature = "ladder")]
    Ladder(Box<codec::LadderEncoder>),
    Simple(Box<dyn codec::VideoEncoder>),
}

impl codec::VideoEncoder for ServerEncoder {
    fn encode(&mut self, frame: &codec::VideoFrame<'_>) -> codec::Result<codec::EncodedPacket> {
        match self {
            #[cfg(feature = "ladder")]
            Self::Ladder(e) => e.encode(frame),
            Self::Simple(e) => e.encode(frame),
        }
    }

    fn request_keyframe(&mut self) {
        match self {
            #[cfg(feature = "ladder")]
            Self::Ladder(e) => e.request_keyframe(),
            Self::Simple(e) => e.request_keyframe(),
        }
    }

    fn set_bitrate(&mut self, kbps: u32) -> codec::Result<()> {
        match self {
            #[cfg(feature = "ladder")]
            Self::Ladder(e) => e.set_bitrate(kbps),
            Self::Simple(e) => e.set_bitrate(kbps),
        }
    }

    fn codec_type(&self) -> codec::VideoCodecType {
        match self {
            #[cfg(feature = "ladder")]
            Self::Ladder(e) => e.codec_type(),
            Self::Simple(e) => e.codec_type(),
        }
    }

    fn take_codec_change(&mut self) -> Option<codec::VideoCodecType> {
        match self {
            #[cfg(feature = "ladder")]
            Self::Ladder(e) => e.take_codec_change(),
            Self::Simple(e) => e.take_codec_change(),
        }
    }
}

impl ServerEncoder {
    /// Orders the codec ladder into its video regime (VP9, real rate control)
    /// when congestion demands it; releasing (`on = false`) is a no-op: the
    /// ladder's own metric decides from there. Forcing a drop to the base
    /// regime on release stamped the ladder into JPEG even over video
    /// content, where the big rects saturated the paced queue and every
    /// frame arrived stale at the client (§18.75.16 freeze chain).
    /// No-op for plain encoders.
    fn force_video_regime(&mut self, on: bool) {
        #[cfg(feature = "ladder")]
        if on && let Self::Ladder(e) = self {
            e.force_level(codec::Level::High);
        }
        #[cfg(not(feature = "ladder"))]
        let _ = (self, on);
    }

    /// Applies the content-axis knobs (§18.69): JPEG quality of the rects
    /// leg and `cpu_used` of the VP9 leg. No-op for plain encoders.
    fn set_content_knobs(&mut self, jpeg_quality: i32, vp9_speed: i32) {
        #[cfg(feature = "ladder")]
        if let Self::Ladder(e) = self {
            e.set_jpeg_quality(jpeg_quality);
            if let Err(err) = e.set_vp9_speed(vp9_speed) {
                warn!("set_vp9_speed failed: {err}");
            }
        }
        #[cfg(not(feature = "ladder"))]
        let _ = (self, jpeg_quality, vp9_speed);
    }

    /// Changed-area EMA as a fraction (0..1) for the content axis (§18.69);
    /// `None` for plain encoders or before the first frame.
    fn change_ema_fraction(&self) -> Option<f64> {
        #[cfg(feature = "ladder")]
        {
            match self {
                Self::Ladder(e) => e.change_ema_fraction(),
                Self::Simple(_) => None,
            }
        }
        #[cfg(not(feature = "ladder"))]
        {
            let _ = self;
            None
        }
    }

    /// Current ladder regime and smoothed change-ratio for telemetry;
    /// `(None, None)` for plain encoders or builds without the ladder.
    fn ladder_snapshot(&self) -> (Option<codec::Level>, Option<f64>) {
        #[cfg(feature = "ladder")]
        {
            match self {
                Self::Ladder(e) => (Some(e.ladder().level()), e.ladder().ema()),
                Self::Simple(_) => (None, None),
            }
        }
        #[cfg(not(feature = "ladder"))]
        {
            let _ = self;
            (None, None)
        }
    }
}

/// Frames waiting on the encoder thread beyond which new captures are
/// skipped (§18.75.17): one encoding + one queued. More would pile up
/// latency; the fps adapter (§12.7) lowers the capture rate to match the
/// encoder's real speed anyway.
const ENCODER_MAX_IN_FLIGHT: usize = 2;

/// Commands the session loop sends to the dedicated encoder thread
/// (§18.75.17). Encoding a 1080p VP9 frame blocks for tens of milliseconds;
/// run inline in the session loop it stalled every socket read behind it,
/// so probe acks waited in the kernel queue and the client's RTT samples
/// measured the server's own encode time (the LAN "RTT spikes"), and audio
/// datagrams queued behind the same wait.
enum EncoderCmd {
    /// One captured frame to encode.
    Frame(Arc<OwnedFrame>),
    /// Force the next encoded frame to be a keyframe.
    RequestKeyframe,
    /// Retarget the video bitrate (quality targets, §12.5).
    SetBitrate(u32),
    /// Content-axis knobs (§18.69): JPEG quality and VP9 speed.
    SetContentKnobs {
        /// JPEG quality of the rects leg.
        jpeg_quality: i32,
        /// `cpu_used` of the VP9 leg.
        vp9_speed: i32,
    },
    /// Force/release the ladder's video regime (§12.5).
    ForceVideoRegime(bool),
    /// Replace the encoder wholesale (geometry change / capture restart).
    Swap(Box<ServerEncoder>),
}

/// One encoded frame coming back from the encoder thread, plus the
/// telemetry the session loop caches for its own decisions.
struct EncoderOutput {
    /// The encoded packet (may be empty: rect codecs with no changes).
    packet: codec::EncodedPacket,
    /// Wall time of the encode call.
    encode_micros: u64,
    /// Ladder regime switch pending announcement (§8.5).
    codec_change: Option<codec::VideoCodecType>,
    /// Codec that produced `packet` (tags the fragments, §8.5).
    codec: codec::VideoCodecType,
    /// Capture timestamp of the source frame (§9.1 lip-sync).
    capture_ts_ms: u32,
    /// Ladder level + change EMA snapshot for the stats log/CSV.
    ladder: (Option<codec::Level>, Option<f64>),
    /// Changed-area EMA as a fraction, for the content axis (§18.69).
    change_ema: Option<f64>,
}

/// Handle the session loop uses to talk to the encoder thread.
#[derive(Clone)]
struct EncoderHandle {
    /// Command channel to the thread.
    cmd_tx: std::sync::mpsc::Sender<EncoderCmd>,
}

impl EncoderHandle {
    /// Sends a command; a dead encoder thread is logged, not fatal (the next
    /// encode result will simply never arrive and the session dies on its
    /// own error paths).
    fn send(&self, cmd: EncoderCmd) {
        if self.cmd_tx.send(cmd).is_err() {
            warn!("encoder thread ended; command dropped");
        }
    }
}

/// Moves the display encoder onto its own thread (§18.75.17): the session
/// loop stays a pure I/O router and never waits behind an encode. Returns
/// the command handle and the receiver of encoded outputs. The thread ends
/// when the command channel closes (session teardown drops the handle).
fn spawn_encoder_thread(
    encoder: ServerEncoder,
) -> (
    EncoderHandle,
    tokio::sync::mpsc::UnboundedReceiver<EncoderOutput>,
) {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<EncoderCmd>();
    let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel::<EncoderOutput>();
    let codec = std::sync::Arc::new(std::sync::Mutex::new(encoder.codec_type()));
    let thread_codec = std::sync::Arc::clone(&codec);
    std::thread::Builder::new()
        .name("display-encoder".into())
        .spawn(move || {
            let mut encoder = encoder;
            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    EncoderCmd::Frame(frame) => {
                        let start = Instant::now();
                        let packet = match encoder.encode(&codec::VideoFrame {
                            width: frame.width,
                            height: frame.height,
                            stride: frame.stride,
                            data: &frame.data,
                        }) {
                            Ok(p) => p,
                            Err(e) => {
                                warn!("encode failed: {e}");
                                continue;
                            }
                        };
                        let encode_micros =
                            u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                        if encode_micros > 500_000 {
                            warn!(
                                encode_ms = encode_micros / 1000,
                                "encode slow (encoder wedged?)"
                            );
                        }
                        let out = EncoderOutput {
                            packet,
                            encode_micros,
                            codec_change: encoder.take_codec_change(),
                            codec: encoder.codec_type(),
                            capture_ts_ms: frame.capture_ts_ms,
                            ladder: encoder.ladder_snapshot(),
                            change_ema: encoder.change_ema_fraction(),
                        };
                        if out_tx.send(out).is_err() {
                            return; // session gone
                        }
                    }
                    EncoderCmd::RequestKeyframe => encoder.request_keyframe(),
                    EncoderCmd::SetBitrate(kbps) => {
                        if let Err(e) = encoder.set_bitrate(kbps) {
                            warn!("set_bitrate failed: {e}");
                        }
                    }
                    EncoderCmd::SetContentKnobs {
                        jpeg_quality,
                        vp9_speed,
                    } => {
                        encoder.set_content_knobs(jpeg_quality, vp9_speed);
                    }
                    EncoderCmd::ForceVideoRegime(on) => encoder.force_video_regime(on),
                    EncoderCmd::Swap(new) => {
                        encoder = *new;
                        *thread_codec.lock().expect("encoder codec") = encoder.codec_type();
                    }
                }
            }
        })
        .expect("spawn display-encoder thread");
    (EncoderHandle { cmd_tx }, out_rx)
}

/// Ladder tuning parsed from the `--ladder` spec: the sensitivity policy
/// plus the VP9 encoder knobs (not part of `LadderPolicy`, which is pure
/// switch logic).
#[cfg(feature = "ladder")]
struct LadderKnobs {
    policy: codec::LadderPolicy,
    vp9_cpu: Option<i32>,
    threads: Option<u32>,
}

/// Resolves the ladder tuning: balanced defaults plus `key=value` overrides
/// from `--ladder` / the service config frame (§8.5 sensitivity tuning).
/// Unknown keys and malformed values are rejected — a typo must not silently
/// tune nothing.
#[cfg(feature = "ladder")]
fn ladder_knobs(spec: &str) -> Result<LadderKnobs> {
    let mut knobs = LadderKnobs {
        policy: codec::LadderPolicy::balanced(),
        vp9_cpu: None,
        threads: None,
    };
    let policy = &mut knobs.policy;
    for pair in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .with_context(|| format!("bad ladder override (expected key=value): {pair}"))?;
        match key.trim() {
            "up" => policy.up_threshold_pct = value.parse().context("bad up threshold")?,
            "down" => policy.down_threshold_pct = value.parse().context("bad down threshold")?,
            "hold_up_ms" => {
                policy.hold_up = Duration::from_millis(value.parse().context("bad hold_up_ms")?);
            }
            "hold_down_ms" => {
                policy.hold_down =
                    Duration::from_millis(value.parse().context("bad hold_down_ms")?);
            }
            "min_dwell_ms" => {
                policy.min_dwell =
                    Duration::from_millis(value.parse().context("bad min_dwell_ms")?);
            }
            "backoff" => policy.backoff = value.parse().context("bad backoff")?,
            "dwell_max_ms" => {
                policy.dwell_max =
                    Duration::from_millis(value.parse().context("bad dwell_max_ms")?);
            }
            "ema_alpha" => policy.ema_alpha = value.parse().context("bad ema_alpha")?,
            "vp9_cpu" => knobs.vp9_cpu = Some(value.parse().context("bad vp9_cpu")?),
            "threads" => knobs.threads = Some(value.parse().context("bad threads")?),
            other => bail!("unknown ladder override: {other}"),
        }
    }
    anyhow::ensure!(
        policy.down_threshold_pct < policy.up_threshold_pct,
        "ladder down threshold must be below the up threshold"
    );
    anyhow::ensure!(
        (0.0..=1.0).contains(&policy.ema_alpha) && policy.ema_alpha > 0.0,
        "ladder ema_alpha must be in (0, 1]"
    );
    Ok(knobs)
}

/// Video bitrate ceiling in kbps (§18.69): `--bitrate` wins, then
/// `[quality] video_kbps`, else auto from the **real capture resolution**
/// (§18.71 BUG-B3: in `--agent-config-stdin` mode `args.width/height` stay
/// at their 640×480 defaults and the auto value collapsed to the 1000 clamp
/// regardless of the actual session resolution) — 2000 at ≤1080p, scaling
/// ~sqrt(pixels) above so 4K lands ≈ 4000 (not 4×).
fn video_ceiling_kbps(args: &Args, width: u32, height: u32) -> u32 {
    const BASE_PX: f64 = 1920.0 * 1080.0;
    if let Some(kbps) = args.bitrate.or(args.quality.video_kbps) {
        return kbps;
    }
    let px = f64::from(width) * f64::from(height);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped below
    {
        (2000.0 * (px / BASE_PX).sqrt())
            .round()
            .clamp(1000.0, 16_000.0) as u32
    }
}

/// Builds the display encoder from `--preset`: a named preset from
/// `codec::PRESETS`, the abstract alias `h264` (forced hardware H.264 leg,
/// no ladder), or the codec ladder (`--preset ladder`, feature `ladder`)
/// which starts in rects-JPEG and switches to VP9 on sustained video-like
/// change (§8.5).
///
/// Broker-originated presets are untrusted input (§18.78): anything the
/// session cannot honor (the client advertised no matching decoder, the
/// codec feature is not compiled in, the hardware encoder is missing)
/// degrades to the ladder with a warning — it must never kill the session.
fn build_encoder(args: &Args, width: u32, height: u32, client_h264: bool) -> Result<ServerEncoder> {
    let mut preset = args.preset.as_str();
    if preset == "h264" {
        if !client_h264 {
            warn!("forced h264 but the client advertised no H.264 decoder; using the codec ladder");
            preset = "ladder";
        } else if let Some(encoder) = nvenc_h264(args, width, height) {
            info!(
                width,
                height, "h264 forced by preset: NVENC ready (no ladder: hardware leg)"
            );
            return Ok(ServerEncoder::Simple(encoder));
        } else {
            warn!("forced h264 but no hardware H.264 encoder is available; using the codec ladder");
            preset = "ladder";
        }
    }
    #[cfg(feature = "ladder")]
    if preset == "ladder" {
        return build_ladder(args, width, height, client_h264);
    }
    let named =
        CodecPreset::by_name(preset).with_context(|| format!("unknown preset: {preset}"))?;
    let named = match args.bitrate {
        Some(kbps) => named.with_bitrate(kbps),
        None => named,
    };
    match named.build_encoder(width, height) {
        Ok(encoder) => {
            info!(preset = named.name, codec = ?named.codec, width, height, "display encoder ready");
            Ok(ServerEncoder::Simple(encoder))
        }
        // A broker-forced preset whose codec feature is not compiled in (or
        // whose encoder fails to init) must not kill the session (§18.78).
        Err(err) => {
            warn!(preset = named.name, error = %format!("{err:#}"), "forced preset unavailable; falling back to the codec ladder");
            build_ladder(args, width, height, client_h264)
        }
    }
}

/// NVENC H.264 encoder with the `[quality] h264_rc` rate control (§18.76):
/// "cbr" (hard ceiling), "vbr_hq" (mean = ceiling, peak = 2×) or "quality"
/// (const-QP, fixed quality, floating bandwidth). `None` when the GPU,
/// driver or build does not offer NVENC.
#[cfg(all(windows, feature = "codec-nvenc"))]
fn nvenc_h264(args: &Args, width: u32, height: u32) -> Option<Box<dyn codec::VideoEncoder>> {
    let kbps = video_ceiling_kbps(args, width, height);
    let rc = match args.quality.h264_rc {
        server::config::H264Rc::Cbr => codec::NvencRc::Cbr,
        server::config::H264Rc::VbrHq => codec::NvencRc::VbrHq,
        server::config::H264Rc::Quality => codec::NvencRc::ConstQp(args.quality.h264_qp),
    };
    match codec::NvencEncoder::with_rc(width, height, 30, kbps, rc) {
        Ok(encoder) => Some(Box::new(encoder)),
        Err(err) => {
            warn!(error = %format!("{err:#}"), "NVENC H.264 unavailable");
            None
        }
    }
}

/// No NVENC in this build: the forced-h264 alias always falls back.
#[cfg(not(all(windows, feature = "codec-nvenc")))]
fn nvenc_h264(args: &Args, width: u32, height: u32) -> Option<Box<dyn codec::VideoEncoder>> {
    let _ = (args, width, height);
    None
}

/// The codec ladder (§8.5): rects-JPEG base regime, VP9 (or hardware legs)
/// on sustained video-like change. Hardware legs run WITHOUT the ladder
/// (§18.75.21): jpegrects only pays off as the cheap leg of a CPU-bound
/// regime — a hardware encoder emits near-empty P-frames on static content
/// at ~0 CPU, so the base regime buys nothing and every switch costs a
/// keyframe plus a decoder rebuild on the client.
#[cfg(feature = "ladder")]
fn build_ladder(args: &Args, width: u32, height: u32, client_h264: bool) -> Result<ServerEncoder> {
    // Used only by the NVENC leg (Windows + codec-nvenc).
    #[cfg(not(all(windows, feature = "codec-nvenc")))]
    let _ = client_h264;
    let kbps = video_ceiling_kbps(args, width, height);
    let knobs = ladder_knobs(&args.ladder)?;
    anyhow::ensure!(
        matches!(
            args.encoder.as_str(),
            "" | "auto" | "mf" | "software" | "nvenc"
        ),
        "bad encoder backend {:?} (auto|mf|software|nvenc)",
        args.encoder
    );
    // NVENC H.264 leg (Windows, NVIDIA): only when the client advertised
    // H.264 decode (§18.75.9) — without a decoder the session must stay on
    // VP9. "nvenc" asks for it explicitly (falls back to the normal backend
    // chain with a warning when the GPU, driver or client capability is
    // missing); "auto" prefers it over Media Foundation when everything
    // lines up.
    #[cfg(all(windows, feature = "codec-nvenc"))]
    if matches!(args.encoder.as_str(), "" | "auto" | "nvenc") && client_h264 {
        if let Some(encoder) = nvenc_h264(args, width, height) {
            info!(
                width,
                height, kbps, "h264 via NVENC ready (no ladder: hardware leg)"
            );
            return Ok(ServerEncoder::Simple(encoder));
        }
    }
    // Media Foundation VP9 leg (Windows), hardware MFTs only: the
    // Microsoft Store software MFT measured clearly worse than our
    // tuned libvpx, so it is never used. "" / "auto" tries HW quietly;
    // "mf" asks for it explicitly (same behavior, louder intent);
    // either way an absent/failing HW MFT falls back to libvpx with a
    // warning.
    #[cfg(all(windows, feature = "codec-mf"))]
    if matches!(args.encoder.as_str(), "" | "auto" | "mf") {
        match codec::LadderEncoder::with_mf_vp9(width, height, knobs.policy.clone(), kbps, 80, true)
        {
            Ok(encoder) => {
                info!(
                    width,
                    height, kbps, "codec ladder ready (rects-jpeg <-> vp9 via Media Foundation)"
                );
                return Ok(ServerEncoder::Ladder(Box::new(encoder)));
            }
            Err(err) => {
                warn!(error = %format!("{err:#}"), "Media Foundation VP9 unavailable; falling back to libvpx");
            }
        }
    }
    let mut encoder = match (knobs.vp9_cpu, knobs.threads) {
        (None, None) => codec::LadderEncoder::new(width, height, knobs.policy, kbps, 80)?,
        (cpu, threads) => codec::LadderEncoder::with_tuning(
            width,
            height,
            knobs.policy,
            kbps,
            80,
            cpu.unwrap_or(8),
            threads.unwrap_or(4),
        )?,
    };
    // §18.76: [quality] vp9_aq biases bits toward perceptually complex
    // areas on the software leg (no-op on MF/NVENC legs).
    if args.quality.vp9_aq > 0 {
        encoder.set_vp9_aq(args.quality.vp9_aq);
    }
    info!(width, height, kbps, overrides = %args.ladder, "codec ladder ready (rects-jpeg <-> vp9)");
    Ok(ServerEncoder::Ladder(Box::new(encoder)))
}

/// No ladder feature: a forced preset is the only option, and a forced
/// preset that failed to build has nowhere to fall back to.
#[cfg(not(feature = "ladder"))]
fn build_ladder(args: &Args, width: u32, height: u32, client_h264: bool) -> Result<ServerEncoder> {
    let _ = (args, width, height, client_h264);
    anyhow::bail!("codec ladder not compiled in (feature `ladder`)")
}

/// Frame producer selected by `--source`: the synthetic pattern everywhere,
/// or the real desktop via DXGI on Windows (`windows-capture` feature).
enum Source {
    Synthetic(SyntheticSource),
    #[cfg(all(windows, feature = "windows-capture"))]
    Dxgi {
        source: Box<server::dxgi::DxgiSource>,
        /// Keeps the last captured frame alive so the encoder can borrow it.
        last: Option<server::capture::CapturedFrame>,
    },
    #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
    Wayland {
        source: Box<dyn server::capture::FrameSource + Send>,
        /// Keeps the last captured frame alive so the encoder can borrow it.
        last: Option<server::capture::CapturedFrame>,
    },
}

/// The Wayland portal capture handed from the session setup to the capture
/// thread. Taken once: a restarted capture needs a new portal session.
#[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
type WaylandCapturePart = Box<dyn server::capture::FrameSource + Send>;
#[cfg(not(all(target_os = "linux", any(feature = "wayland", feature = "x11"))))]
type WaylandCapturePart = std::convert::Infallible;

impl Source {
    fn new(
        kind: &str,
        selector: &server::capture::OutputSelector,
        width: u32,
        height: u32,
        stop: &Arc<AtomicBool>,
        wayland: Option<WaylandCapturePart>,
    ) -> Result<Self> {
        let _ = selector; // used only by the Windows DXGI arm
        let _ = stop; // used only by the Windows DXGI arm
        #[cfg(not(all(target_os = "linux", any(feature = "wayland", feature = "x11"))))]
        let _ = wayland; // used only by the Linux Wayland arm
        match kind {
            "synthetic" => Ok(Self::Synthetic(SyntheticSource::new(width, height))),
            #[cfg(all(windows, feature = "windows-capture"))]
            "dxgi" => {
                let mut source = Box::new(server::dxgi::DxgiSource::new(selector)?);
                source.set_stop(Arc::clone(stop));
                Ok(Self::Dxgi { source, last: None })
            }
            #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
            "wayland" | "wayland-headless" | "mutter" | "kwin" | "x11" => match wayland {
                Some(source) => Ok(Self::Wayland { source, last: None }),
                None => bail!(
                    "the Wayland portal session is not open; a restarted capture needs a new one"
                ),
            },
            other => bail!(
                "unknown or unavailable source: {other} (dxgi needs Windows + windows-capture; wayland needs Linux + the wayland feature)"
            ),
        }
    }

    /// Frame geometry `(width, height)` of this source.
    fn dimensions(&self) -> (u32, u32) {
        match self {
            Self::Synthetic(s) => s.dimensions(),
            #[cfg(all(windows, feature = "windows-capture"))]
            Self::Dxgi { source, .. } => {
                use server::capture::FrameSource as _;
                source.dimensions()
            }
            #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
            Self::Wayland { source, .. } => source.dimensions(),
        }
    }

    /// Next frame to encode, or `None` when nothing changed on the desktop.
    ///
    /// May block up to `timeout` (DXGI waits for desktop damage); callers on
    /// an async runtime should use [`tokio::task::block_in_place`].
    // Result is only fallible on the Windows DXGI arm; the synthetic arm never
    // fails, hence the lint allowance for non-Windows builds.
    #[allow(clippy::unnecessary_wraps)]
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<codec::VideoFrame<'_>>> {
        match self {
            Self::Synthetic(s) => {
                let _ = timeout;
                Ok(Some(s.next_frame()))
            }
            #[cfg(all(windows, feature = "windows-capture"))]
            Self::Dxgi { source, last } => {
                use server::capture::FrameSource as _;
                *last = source.next_frame(timeout)?;
                match last {
                    Some(f) if !f.dirty_rects.is_empty() => Ok(Some(codec::VideoFrame {
                        width: f.width,
                        height: f.height,
                        stride: f.stride,
                        data: &f.data,
                    })),
                    _ => Ok(None),
                }
            }
            #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
            Self::Wayland { source, last } => {
                *last = source.next_frame(timeout)?;
                match last {
                    Some(f) if !f.dirty_rects.is_empty() => Ok(Some(codec::VideoFrame {
                        width: f.width,
                        height: f.height,
                        stride: f.stride,
                        data: &f.data,
                    })),
                    _ => Ok(None),
                }
            }
        }
    }

    /// Cursor updates observed since the last call (the synthetic source has
    /// no cursor).
    fn take_cursor_update(&mut self) -> Option<server::capture::CursorUpdate> {
        match self {
            Self::Synthetic(_) => None,
            #[cfg(all(windows, feature = "windows-capture"))]
            Self::Dxgi { source, .. } => {
                use server::capture::FrameSource as _;
                source.take_cursor_update()
            }
            #[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
            Self::Wayland { source, .. } => source.take_cursor_update(),
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // Secure-desktop probe (§18.41): hidden lab mode, synchronous, no
    // `--key` needed — runs before any config parsing.
    #[cfg(all(windows, feature = "windows-capture"))]
    if let Some(code) = server::secure_probe::maybe_run_from_argv() {
        return code;
    }
    // Secure-desktop helper (§18.41): spawned by the service as SYSTEM on
    // the Winlogon desktop while a secure desktop owns the console.
    #[cfg(all(windows, feature = "windows-capture"))]
    if let Some(code) = server::secure_helper::maybe_run_from_argv() {
        return code;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("server: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // Default to `info` when RUST_LOG is unset: the service spawns us with a
    // plain SYSTEM environment and the agent log is the only diagnostics
    // channel (no console with CREATE_NO_WINDOW).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    #[allow(unused_mut)] // `handoff` is taken only on Windows agent builds
    let mut args = parse_args()?;
    // Orchestrated mode (Windows agent): hold the session mutex so the
    // service can watch us and a second agent cannot start. Manual/dev runs
    // without a peer agent are unaffected.
    #[cfg(all(windows, feature = "windows-capture"))]
    let _session_mutex = server::session_mutex::acquire()?;
    let ticket: [u8; protocol::TICKET_LENGTH] = if let Some(t) = args.ticket {
        t
    } else {
        let mut t = [0u8; protocol::TICKET_LENGTH];
        getrandom::fill(&mut t).map_err(|e| anyhow::anyhow!("ticket generation: {e}"))?;
        t
    };
    // A handed-off ticket is a bearer secret: the service's log must not carry it.
    if args.handoff.is_none() {
        println!("ticket: {}", protocol::hex::encode(&ticket));
    }

    // Handoff mode (§18.32): the service already accepted and validated the
    // client connection; we rebuild the socket and serve exactly one
    // session, then exit.
    #[cfg(any(
        all(windows, feature = "windows-capture"),
        all(target_os = "linux", feature = "wayland-headless")
    ))]
    if let Some(handoff) = args.handoff.take() {
        let stream_tokio = server::handoff::reconstruct_tcp(&handoff.socket_info)
            .context("rebuilding the handed-off socket")?;
        let hello_bytes: &[u8; protocol::Hello::ENCODED_LEN] = handoff
            .hello
            .as_slice()
            .try_into()
            .context("handoff hello has wrong length")?;
        let hello = protocol::Hello::decode(hello_bytes).context("decoding the handoff hello")?;
        // The keys MUST derive from the peer's Hello ticket: that is the
        // ticket the service validated the possession proof against, and the
        // one the client derived its own keys from. Using the local config
        // ticket here desynchronizes AEAD from the very first record whenever
        // the two differ (e.g. a client that hashes its ticket differently).
        let ticket = hello.ticket;
        let keys = protocol::crypt::derive_session_keys(&ticket, &handoff.session_salt, &args.key)?;
        let seqs = transport::StreamSeqs {
            send: handoff.send_seq,
            recv: handoff.recv_seq,
        };
        let stream = EncryptedStream::from_handoff_with_salt(
            transport::TcpTransport::new(stream_tokio),
            &keys,
            hello,
            seqs,
            handoff.session_salt,
        );
        info!("serving handed-off connection");
        serve_stream(stream, &ticket, &args.key, &args, args.bind).await?;
        return Ok(());
    }
    #[cfg(not(any(
        all(windows, feature = "windows-capture"),
        all(target_os = "linux", feature = "wayland-headless")
    )))]
    if args.handoff.is_some() {
        anyhow::bail!("socket handoff is only supported on Windows");
    }

    let listener = DirectListener::bind(&args.bind.to_string()).await?;
    info!(bind = %args.bind, "listening");
    loop {
        let (raw, peer) = listener.accept().await?;
        info!(%peer, "client connected");
        if let Err(e) = serve(raw, &ticket, &args.key, &args).await {
            warn!(%peer, "session ended: {e:#}");
        }
    }
}

#[cfg(all(test, feature = "ladder"))]
mod ladder_knobs_tests {
    use super::*;

    #[test]
    fn empty_spec_keeps_defaults() {
        let knobs = ladder_knobs("").unwrap();
        assert_eq!(knobs.vp9_cpu, None);
        assert_eq!(knobs.threads, None);
        let balanced = codec::LadderPolicy::balanced();
        assert_eq!(knobs.policy.up_threshold_pct, balanced.up_threshold_pct);
    }

    #[test]
    fn encoder_knobs_parse() {
        let knobs = ladder_knobs("vp9_cpu=6,threads=2").unwrap();
        assert_eq!(knobs.vp9_cpu, Some(6));
        assert_eq!(knobs.threads, Some(2));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(ladder_knobs("vp9cpu=6").is_err());
        assert!(ladder_knobs("threads=abc").is_err());
    }
}

#[cfg(all(test, feature = "ladder", feature = "vp9", feature = "jpeg"))]
mod encoder_policy_tests {
    use super::*;

    fn test_args(preset: &str) -> Args {
        Args {
            bind: "127.0.0.1:19790".parse().unwrap(),
            key: [0; consts::KEY_LENGTH],
            ticket: None,
            source: "synthetic".to_string(),
            output: server::capture::OutputSelector::Index(0),
            preset: preset.to_string(),
            ladder: String::new(),
            fps_adapt: String::new(),
            bitrate: None,
            width: 640,
            height: 480,
            fixed_resolution: None,
            fps: 30,
            max_frames: None,
            audio: true,
            clipboard: true,
            storage: true,
            smartcard: true,
            smartcard_socket: None,
            smartcard_fd: None,
            audio_preset: "opus-music".to_string(),
            audio_source: "auto".to_string(),
            mic_sink: "null".to_string(),
            cam_sink: "null".to_string(),
            spool: None,
            printer_spool: None,
            stats_csv: None,
            wayland_restore_token: None,
            allow_lock: false,
            wallpaper_off: false,
            handoff: None,
            quality: server::config::QualityConfig::default(),
            encoder: String::new(),
            secure_event: String::new(),
            limits: server::config::LimitsConfig::default(),
        }
    }

    #[test]
    fn forced_h264_without_client_decoder_falls_back_to_ladder() {
        // §18.78: the broker wish must never break the session.
        let args = test_args("h264");
        let enc = build_encoder(&args, 320, 240, false).expect("ladder fallback");
        assert!(matches!(enc, ServerEncoder::Ladder(_)));
    }

    #[cfg(not(all(windows, feature = "codec-nvenc")))]
    #[test]
    fn forced_h264_without_hardware_falls_back_to_ladder() {
        // This build/host has no NVENC: the forced alias degrades too.
        let args = test_args("h264");
        let enc = build_encoder(&args, 320, 240, true).expect("ladder fallback");
        assert!(matches!(enc, ServerEncoder::Ladder(_)));
    }

    #[test]
    fn forced_catalog_preset_builds_a_plain_encoder() {
        let args = test_args("vp9-balanced");
        let enc = build_encoder(&args, 320, 240, false).expect("vp9 encoder");
        assert!(matches!(enc, ServerEncoder::Simple(_)));
    }

    #[test]
    fn unknown_preset_is_an_error() {
        let args = test_args("vp8-balanced"); // removed from the catalog
        assert!(build_encoder(&args, 320, 240, false).is_err());
    }
}

#[cfg(test)]
mod broker_preset_tests {
    use super::broker_preset_or_ladder;

    #[test]
    fn removed_vp8_preset_falls_back_to_ladder() {
        assert_eq!(
            broker_preset_or_ladder("vp8-balanced".to_string()),
            "ladder"
        );
    }

    #[test]
    fn empty_preset_falls_back_to_ladder() {
        assert_eq!(broker_preset_or_ladder(String::new()), "ladder");
    }

    #[test]
    fn ladder_and_h264_aliases_are_kept() {
        assert_eq!(broker_preset_or_ladder("ladder".to_string()), "ladder");
        assert_eq!(broker_preset_or_ladder("h264".to_string()), "h264");
    }

    #[cfg(feature = "vp9")]
    #[test]
    fn catalog_preset_is_kept() {
        assert_eq!(
            broker_preset_or_ladder("vp9-balanced".to_string()),
            "vp9-balanced"
        );
    }
}

#[cfg(test)]
mod channel_policy_tests {
    #[test]
    fn an_empty_mask_disables_every_optional_channel() {
        assert_eq!(super::channel_flags(0), [false; 5]);
    }

    #[test]
    fn the_explicit_default_mask_only_enables_audio_and_clipboard() {
        assert_eq!(
            super::channel_flags(protocol::service_ipc::CHANNELS_DEFAULT),
            [true, true, false, false, false]
        );
    }
}
