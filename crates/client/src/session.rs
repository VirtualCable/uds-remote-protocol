// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Client session: connection, decoding and the event/command pumps (§15.3).
//!
//! A [`Session`] owns the whole protocol side of a connection — handshake,
//! UDP detection, reassembly, decoding, A/V presentation sync, audio and
//! mic pipelines, probing/metrics and input forwarding — and talks to its
//! consumer exclusively through the injected [`flume::Sender<ClientEvent>`]
//! and the returned [`CommandSender`]. Decoded pixels live in the shared
//! [`Displays`] framebuffers; the consumer runs [`Session::run`] on its own
//! task/thread and renders damage rects as they arrive.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use codec::{EncodedPacket, VideoCodecType, VideoDecoder};
use protocol::fragment::Reassembler;
use protocol::{self, ControlMessage, CursorMessage, channel};
use tracing::{debug, info, warn};
use transport::{
    Connector, DirectConnector, EncryptedStream, ReliableTransport, Target, UDP_CONFIRM_WAIT,
    UDP_OFFER_WAIT, UdpLeg, UdpTransport, await_udp_confirmation_ack, confirm_udp,
    udp_detect_with_progress, udp_probe,
};

use crate::audio::{AudioClient, AudioSpec};
use crate::avsync::{self, SyncStats};
use crate::command::{COMMAND_CHANNEL_CAPACITY, ClientCommand, CommandReceiver, CommandSender};
use crate::events::ClientEvent;
use crate::framebuffer::Displays;
use crate::mic::{MicClient, MicMode};
use crate::stats;
use crate::webcam::CamClient;

/// Keyframe requests on unrecoverable frame loss are rate-limited to one
/// per this interval (riesgos §2.1).
const KEYFRAME_REQUEST_MIN_INTERVAL: Duration = Duration::from_millis(500);

/// Dead-server detection (§18.39): with no inbound traffic at all for this
/// long (probes are answered once per second on every leg), the session is
/// declared dead. The server applies the symmetric rule (5 s) to client
/// traffic.
const SERVER_LIVENESS_TIMEOUT: Duration = Duration::from_secs(7);

/// How long a partial frame may sit untouched before it is counted as lost.
/// Fragments of one frame leave the server back-to-back, so 250 ms covers
/// even heavy reordering; the sweep runs on the presentation tick.
const REASM_STALE_AGE: Duration = Duration::from_millis(250);

/// Sliding window for the RTT min filter (§12.2): raw probe samples older
/// than this are forgotten. At 5 probes/s it holds ~15 samples, so a
/// decode/present burst polluting a whole 1 s report period no longer
/// poisons the reported RTT.
const RTT_SAMPLE_WINDOW: Duration = Duration::from_secs(3);

/// Pre-session gate budget (§18.53): covers the worst-case server-side
/// conflict ask (~30 s) plus console eviction and autologon (~60 s) before
/// the `SessionReady`/`UdpOffer` arrives. The normal path answers in one
/// round-trip.
const PRE_SESSION_TIMEOUT: Duration = Duration::from_secs(120);

/// How long the pre-session gate waits for the consumer's
/// `AnswerConflict` after emitting `ClientEvent::ConsoleConflict` — always
/// shorter than the server's ask timeout (default 30 s) so the reply can
/// still reach it. Without an answer the gate denies (fail-closed).
const CONFLICT_ANSWER_TIMEOUT: Duration = Duration::from_secs(25);

/// Presentation-queue pump cadence (§9.1): held frames are presented when
/// the audio clock reaches their timestamp.
const PRESENT_TICK: Duration = Duration::from_millis(8);

/// A/V sync statistics are logged with this cadence.
const SYNC_LOG_INTERVAL: Duration = Duration::from_secs(5);

/// Interactive logon credentials collected from the user by the consumer
/// (launcher's dialog) when the broker did not provide them. Sent once,
/// as the first control message right after the handshake, inside the
/// already-authenticated encrypted channel; the service feeds them to its
/// credential provider exactly like the broker-payload ones.
#[derive(Clone)]
pub struct SessionCredentials {
    /// Username.
    pub user: String,
    /// Domain; empty/"." pins the logon to the local accounts.
    pub domain: String,
    /// Password.
    pub password: String,
}

impl std::fmt::Debug for SessionCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never log the password.
        f.debug_struct("SessionCredentials")
            .field("user", &self.user)
            .field("domain", &self.domain)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Static configuration of one client session.
// A plain bag of independent switches the consumer fills; grouping them
// into sub-structs would only add nesting at every call site.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
pub struct ClientConfig {
    /// Server address (direct, or the launcher's local tunnel endpoint).
    pub addr: SocketAddr,
    /// Local UDP relay port when tunneled; `None` uses the port in `UdpOffer`.
    pub udp_port: Option<u16>,
    /// Session ticket delivered out of band (§6.3.1).
    pub ticket: [u8; protocol::TICKET_LENGTH],
    /// Shared secret delivered out of band (§6.3.1).
    pub key: [u8; 32],
    /// Audio playback (§9); when false, audio packets are dropped.
    pub audio: bool,
    /// Lab aid: dump every decoded audio frame to this file as raw s16le
    /// interleaved PCM (rate/channels from the announced spec).
    pub audio_dump: Option<std::path::PathBuf>,
    /// Mic capture mode (§9.2); off by default.
    pub mic: MicMode,
    /// Ask the server to hide the physical console behind a privacy screen
    /// for the duration of the session (M7; `FLAG_PRIVACY_SCREEN`).
    pub privacy_screen: bool,
    /// Device integrations injected by the consumer (§15.3): webcam,
    /// printer, mic, audio-out and smartcard backends. Each `Some` offers
    /// its channel in the HELLO (§17, §18.57).
    pub integrations: crate::integrations::Integrations,
    /// Preferred remote display resolution (§18.37), sent in the HELLO.
    /// `(0, 0)` means no preference: the server keeps its current mode or
    /// applies its own fixed `resolution` policy.
    pub pref_resolution: (u16, u16),
    /// Interactive logon credentials collected from the user when the
    /// broker did not provide them; sent as the first control message of
    /// the pre-session gate. `None` when the ticket payload already
    /// carried them (or autologon is not wanted).
    pub credentials: Option<SessionCredentials>,
}

/// One client session (§15.3). Build with [`Session::new`], then drive it
/// with [`Session::run`] on a dedicated task.
impl ClientConfig {
    /// The smartcard channel is offered when the consumer injected a
    /// backend (§17).
    fn smartcard_offered(&self) -> bool {
        self.integrations.smartcard.is_some()
    }
}

/// One client session (§15.3). Build with [`Session::new`], then drive it
/// with [`Session::run`] on a dedicated task.
pub struct Session {
    config: ClientConfig,
    events: flume::Sender<ClientEvent>,
    command_rx: CommandReceiver,
    displays: Displays,
}

impl Session {
    /// Creates a session. The consumer injects the (ideally bounded, see
    /// [`crate::events::EVENT_CHANNEL_CAPACITY`]) event channel and receives
    /// the command sender plus the shared framebuffer registry.
    #[must_use]
    pub fn new(
        config: ClientConfig,
        events: flume::Sender<ClientEvent>,
    ) -> (Self, CommandSender, Displays) {
        let (command_tx, command_rx) = flume::bounded(COMMAND_CHANNEL_CAPACITY);
        let displays = Displays::default();
        (
            Self {
                config,
                events,
                command_rx,
                displays: displays.clone(),
            },
            command_tx,
            displays,
        )
    }

    /// Runs the session until it ends (close command, peer disconnect or
    /// fatal error). Always emits [`ClientEvent::Disconnected`] as the last
    /// event (unless the consumer is already gone).
    pub async fn run(mut self) -> Result<()> {
        let result = Box::pin(self.run_inner()).await;
        let _ = self.events.try_send(ClientEvent::Disconnected);
        result
    }

    async fn run_inner(&mut self) -> Result<()> {
        let target = Target::new(self.config.addr, self.config.ticket, self.config.key);
        let (raw, _) = DirectConnector::new().connect(&target).await?;
        let mut flags = 0u8;
        if self.config.privacy_screen {
            flags |= protocol::FLAG_PRIVACY_SCREEN;
        }
        if self.config.smartcard_offered() {
            flags |= protocol::FLAG_SMARTCARD;
        }
        // Webcam (§18.57): the consumer probes the source, so the flag
        // reflects a real capture capability.
        let cam_source = self.config.integrations.webcam.take();
        if cam_source.is_some() {
            flags |= protocol::FLAG_WEBCAM;
        }
        // Printer (§18.57): like the webcam, the flag reflects a real
        // capability (an injected sink).
        let printer = self
            .config
            .integrations
            .printer
            .take()
            .map(crate::printer::PrinterJobs::new);
        if printer.is_some() {
            flags |= protocol::FLAG_PRINTER;
        }
        // H.264 decode (§18.75.8): the server only enables H.264 hardware
        // encoders when we advertise a decoder for them.
        // Lab override: UDSRP_NO_H264=1 hides the capability (A/B vs VP9).
        if codec::h264_decode_available() && std::env::var_os("UDSRP_NO_H264").is_none() {
            flags |= protocol::FLAG_H264_DECODE;
        }
        let mut stream: EncryptedStream<Box<dyn ReliableTransport>> =
            EncryptedStream::client_handshake(
                raw,
                &self.config.ticket,
                &self.config.key,
                flags,
                self.config.pref_resolution,
            )
            .await?;
        info!(
            privacy_screen = self.config.privacy_screen,
            smartcard = self.config.smartcard_offered(),
            "handshake done"
        );

        let clock_start = Instant::now();
        let clock = || micros_since(clock_start);
        // §18.53 pre-session gate: the orchestrator service resolves the
        // console-conflict policy before handing off to the agent. We wait
        // for its `SessionReady` (or an early `UdpOffer` from a lab agent,
        // which doubles as the ready signal), answering conflict asks.
        let early_offer = self.pre_session(&mut stream).await?;
        // The datagram leg derives its keys and its session token from the
        // SAME per-session salt as the stream (§6.1).
        let session_salt = *stream
            .session_salt()
            .ok_or_else(|| anyhow::anyhow!("no session salt from the server"))?;
        let mut leg = match early_offer {
            Some((port, token)) => {
                udp_probe(
                    self.config.addr.ip(),
                    &self.config.ticket,
                    &session_salt,
                    &self.config.key,
                    self.config.udp_port.unwrap_or(port),
                    token,
                    clock,
                    3,
                    Duration::from_millis(500),
                )
                .await?
            }
            None => {
                udp_detect_with_progress(
                    &mut stream,
                    self.config.addr.ip(),
                    &self.config.ticket,
                    &self.config.key,
                    clock,
                    3,
                    Duration::from_millis(500),
                    UDP_OFFER_WAIT,
                    self.config.udp_port,
                    status_reporter(&self.events),
                )
                .await?
            }
        };
        self.confirm_leg(&mut stream, &mut leg).await?;
        log_display_leg(leg.as_ref());
        if !emit(&self.events, ClientEvent::Connected { udp: leg.is_some() }) {
            return Ok(());
        }

        let mut core = Core::new(
            self.events.clone(),
            self.displays.clone(),
            &mut self.config,
            clock_start,
            cam_source,
            printer,
        );
        core.stats.set_udp(leg.is_some());
        // Webcam capabilities (§18.57): the server answers with WebcamConfig
        // (+ WebcamStart) when its policy allows the stream.
        if let Some(caps) = core.cam.caps_message() {
            stream.send(channel::CONTROL, &caps.encode()?).await?;
        }
        match leg {
            Some(leg) => self.udp_loop(leg, stream, clock_start, &mut core).await,
            None => self.tcp_loop(stream, clock_start, &mut core).await,
        }
    }

    /// Waits for the server acknowledgement before entering the UDP loop. An
    /// acknowledgement timeout keeps this client on TCP; a late one is ignored.
    async fn confirm_leg(
        &mut self,
        stream: &mut EncryptedStream<Box<dyn ReliableTransport>>,
        leg: &mut Option<UdpLeg<UdpTransport>>,
    ) -> Result<()> {
        if leg.is_some() {
            confirm_udp(stream).await?;
            if !await_udp_confirmation_ack(stream, UDP_CONFIRM_WAIT).await? {
                *leg = None;
            }
        }
        Ok(())
    }

    /// §18.53 pre-session gate, run right after the handshake: waits for
    /// the service's `SessionReady` (or an early `UdpOffer` from a lab
    /// agent, returned for the caller to probe) and answers
    /// console-conflict asks via the consumer's `AnswerConflict` command.
    /// A `SessionEnd` refusal surfaces as a visible error and ends the
    /// session before any pipeline starts.
    async fn pre_session(
        &mut self,
        stream: &mut EncryptedStream<Box<dyn ReliableTransport>>,
    ) -> Result<Option<(u16, [u8; 16])>> {
        // Interactive credentials (broker did not know them) travel first,
        // inside the authenticated channel, so the service can evaluate the
        // console conflict against the real identity and arm the autologon.
        if let Some(creds) = self.config.credentials.take() {
            info!(user = %creds.user, "sending interactive session credentials");
            let msg = ControlMessage::SessionCredentials {
                user: creds.user,
                domain: creds.domain,
                password: creds.password,
            };
            stream.send(channel::CONTROL, &msg.encode()?).await?;
        }
        let deadline = Instant::now() + PRE_SESSION_TIMEOUT;
        let mut buf = [0u8; 2048];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(!remaining.is_zero(), "pre-session gate timed out");
            let (ch, n) = tokio::time::timeout(remaining, stream.recv_into(&mut buf))
                .await
                .context("pre-session gate timed out")??;
            if ch != channel::CONTROL {
                continue;
            }
            match ControlMessage::decode(&buf[..n]) {
                Ok(ControlMessage::SessionReady) => return Ok(None),
                Ok(ControlMessage::UdpOffer { port, token }) => {
                    // Lab agent (no service): the offer doubles as ready.
                    return Ok(Some((port, token)));
                }
                Ok(ControlMessage::SessionEnd { reason }) => {
                    let text = match reason {
                        protocol::SESSION_END_CONSOLE_BUSY => {
                            "the remote console is busy (owned by another user)".to_string()
                        }
                        protocol::SESSION_END_DENIED_BY_USER => {
                            "console takeover refused".to_string()
                        }
                        protocol::SESSION_END_INVALID_DESKTOP => {
                            "the requested desktop is not available on this server".to_string()
                        }
                        other => format!("session refused by the server (reason {other})"),
                    };
                    let _ = emit(&self.events, ClientEvent::Error(text.clone()));
                    anyhow::bail!("{text}");
                }
                Ok(ControlMessage::ConsoleConflict { user, state }) => {
                    let take_over = self.answer_conflict(user, state).await;
                    let reply = ControlMessage::ConsoleConflictReply { take_over };
                    stream.send(channel::CONTROL, &reply.encode()?).await?;
                    if !take_over {
                        info!("console takeover denied; waiting for the server to close");
                    }
                }
                Ok(ControlMessage::SessionProgress { stage }) => {
                    let _ = emit(&self.events, ClientEvent::Status(progress_text(stage)));
                }
                // Anything else is not part of the pre-session vocabulary.
                _ => {}
            }
        }
    }

    /// Emits the conflict query and waits for the consumer's
    /// `AnswerConflict` command. Fail-closed: timeout, a disconnected
    /// command channel or an undeliverable query event all deny the
    /// takeover.
    async fn answer_conflict(&mut self, user: Option<String>, state: u8) -> bool {
        info!(
            revealed = user.is_some(),
            state, "console conflict; asking the consumer"
        );
        if !emit(&self.events, ClientEvent::ConsoleConflict { user, state }) {
            return false;
        }
        let deadline = Instant::now() + CONFLICT_ANSWER_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                warn!("no AnswerConflict within {CONFLICT_ANSWER_TIMEOUT:?}; denying the takeover");
                return false;
            }
            match tokio::time::timeout(remaining, self.command_rx.recv_async()).await {
                Ok(Ok(ClientCommand::AnswerConflict { take_over })) => return take_over,
                Ok(Ok(other)) => {
                    debug!(?other, "command ignored while waiting for AnswerConflict");
                }
                Ok(Err(_)) => {
                    warn!("command channel closed during the conflict ask; denying");
                    return false;
                }
                Err(_) => {
                    warn!(
                        "no AnswerConflict within {CONFLICT_ANSWER_TIMEOUT:?}; denying the takeover"
                    );
                    return false;
                }
            }
        }
    }

    /// Reliable-stream-only session (§4.1 fallback): control, display,
    /// audio and input all share the encrypted stream. Probes keep running
    /// here too (1/s, §12.1): they are the session keepalive — the server
    /// kills the session after ~5 s without client traffic (§18.39).
    async fn tcp_loop(
        &mut self,
        mut stream: EncryptedStream<Box<dyn ReliableTransport>>,
        clock_start: Instant,
        core: &mut Core,
    ) -> Result<()> {
        // Sized for the largest stream record (~64 KiB): cursor shapes (§10)
        // can be a few KiB; datagrams on this buffer stay MTU-sized anyway.
        let mut buf = vec![0u8; 65_536];
        let clock = || micros_since(clock_start);
        let mut probe_tick = tokio::time::interval(Duration::from_secs(1));
        let mut liveness_tick = tokio::time::interval(Duration::from_secs(1));
        let mut last_recv = Instant::now();
        let mut present_tick = tokio::time::interval(PRESENT_TICK);
        let mut stats_tick = tokio::time::interval(Duration::from_secs(1));
        let mut prev_fps_stats: Option<(u64, Instant)> = None;
        loop {
            tokio::select! {
                res = stream.recv_into(&mut buf) => {
                    let (ch, n) = res?;
                    last_recv = Instant::now();
                    if !core.handle_packet(ch, &buf[..n])? {
                        return Ok(());
                    }
                    Self::flush_out(&mut stream, core).await?;
                    // Nothing else asks for the keyframe a failed decode needs on this leg.
                    Self::maybe_request_keyframe(&mut stream, core).await?;
                }
                _ = probe_tick.tick() => {
                    // Keepalive + RTT sampling on the fallback leg (§18.39).
                    stream
                        .send(channel::CONTROL, &protocol::Probe { t1: clock() }.encode())
                        .await?;
                }
                _ = liveness_tick.tick() => {
                    if last_recv.elapsed() >= SERVER_LIVENESS_TIMEOUT {
                        anyhow::bail!("server silent for {SERVER_LIVENESS_TIMEOUT:?}; session dead");
                    }
                }
                msg = core.mic.recv() => {
                    if let Some(payload) = msg {
                        // TCP fallback session: audio-in goes over the
                        // reliable stream (like the server's audio-out
                        // fallback, §9).
                        stream.send(channel::AUDIO_IN, &payload).await?;
                    } else {
                        warn!("mic thread ended; audio-in disabled for this session");
                        core.mic.disable();
                    }
                }
                msg = core.cam.recv() => {
                    if let Some(payload) = msg {
                        // §18.57: webcam frames are droppable, but with no
                        // UDP leg they share the reliable stream (best
                        // effort, like audio-out on the fallback).
                        stream.send(channel::WEBCAM, &payload).await?;
                    } else {
                        warn!("webcam thread ended; webcam disabled for this session");
                        core.cam.stop();
                    }
                }
                cmd = self.command_rx.recv_async() => {
                    if !Self::handle_command(cmd, &mut stream, core).await? {
                        return Ok(());
                    }
                }
                _ = present_tick.tick() => {
                    Self::maybe_request_keyframe(&mut stream, core).await?;
                    for ev in core.storage.pump() {
                        if !emit(&core.events, ev) {
                            return Ok(());
                        }
                    }
                    Self::flush_out(&mut stream, core).await?;
                }
                _ = stats_tick.tick() => {
                    let snap = core.stats.snapshot();
                    Self::log_present_fps(&mut prev_fps_stats, &snap);
                    stats::write_csv_row(&snap);
                    if !emit(&core.events, ClientEvent::Stats(snap)) {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// UDP display leg session (§4.2): receives display traffic while
    /// running continuous probing (§12.1) — one probe per second; answered
    /// ones feed the RTT/jitter EWMAs, and once per second a MetricsReport
    /// goes to the server over the reliable control stream (§12.2).
    /// Unrecoverable frame loss triggers a rate-limited `RequestKeyframe`.
    ///
    /// The reliable stream is read too: cursor messages always travel on it
    /// (§10 — a lost shape would leave a stale cursor), along with any
    /// reliable S→C control traffic.
    ///
    /// Select loop over display + stream + probing + mic + commands;
    /// splitting it further would only scatter the session state.
    #[allow(clippy::too_many_lines)]
    async fn udp_loop(
        &mut self,
        leg: UdpLeg<UdpTransport>,
        mut stream: EncryptedStream<Box<dyn ReliableTransport>>,
        clock_start: Instant,
        core: &mut Core,
    ) -> Result<()> {
        let clock = || micros_since(clock_start);
        let mut leg = leg;
        let mut buf = vec![0u8; 65_536];
        let mut sbuf = vec![0u8; 65_536];

        // 5 probes/s: the sliding min window (RTT_SAMPLE_WINDOW) gets enough
        // samples to discard self-inflicted pollution (§12.2).
        let mut probe_tick = tokio::time::interval(Duration::from_millis(200));
        let mut report_tick = tokio::time::interval(Duration::from_secs(1));
        let mut rtt_ewma: Option<f64> = None;
        let mut jitter_ewma = 0.0_f64;
        // Sliding window of raw RTT samples (§12.2): acks share the client's
        // recv loop with display decode/present, so under load a sample
        // measures our own queueing delay, not the network's (the max
        // inflates, the min stays the true path RTT). The per-second min over
        // 5 samples still got poisoned whenever a decode burst spanned a whole
        // report period; the min over a 3 s sliding window (~15 samples)
        // survives any short self-inflicted burst. Genuine congestion persists
        // longer than the window, so it still registers — with up to ~3 s of
        // extra detection latency, acceptable next to the server's 2-sample
        // stepping cadence.
        let mut rtt_window: VecDeque<(Instant, f64)> = VecDeque::new();
        // Warm-up: the server's session bring-up (capture thread, encoder
        // init, first keyframe) delays every probe ack for well over a
        // second, so discarding just the first ack is not enough — the
        // poisoned sample (e.g. a 157 ms "RTT" on a LAN) enters the first
        // report and the jitter EWMA needs ~20 s to decay, during which the
        // server's quality controller steps the network level all the way
        // down. No ack feeds the filters until the warm-up window elapsed.
        let warmup_until = Instant::now() + Duration::from_millis(2500);
        let mut prev_lost = 0u64;
        let mut prev_received = 0u64;
        let mut present_tick = tokio::time::interval(PRESENT_TICK);
        let mut stats_tick = tokio::time::interval(Duration::from_secs(1));
        let mut prev_fps_stats: Option<(u64, Instant)> = None;
        let mut liveness_tick = tokio::time::interval(Duration::from_secs(1));
        let mut last_recv = Instant::now();
        // NOTE: the UDSRP_SIM_LOSS lab knob lives in the transport's
        // DatagramSource (§18.77) so the sequence gap is real for the loss
        // estimator; do NOT drop datagrams here (that would hide the gap).
        loop {
            tokio::select! {
                res = leg.dgram.recv_into(&mut buf) => {
                    let (ch, n) = res?;
                    last_recv = Instant::now();
                    if ch == channel::CONTROL
                        && let Ok(ack) = protocol::ProbeAck::decode(&buf[..n])
                    {
                        let rtt = protocol::compute_rtt(ack.t1, ack.t2, ack.t3, clock());
                        #[allow(clippy::cast_precision_loss)] // micros fit in f64
                        let rtt = rtt as f64;
                        let now = Instant::now();
                        if now < warmup_until {
                            continue;
                        }
                        rtt_window.push_back((now, rtt));
                        let cutoff = now.checked_sub(RTT_SAMPLE_WINDOW).unwrap_or(now);
                        while rtt_window.front().is_some_and(|(t, _)| *t < cutoff) {
                            rtt_window.pop_front();
                        }
                        continue;
                    }
                    if !core.handle_packet(ch, &buf[..n])? {
                        return Ok(());
                    }
                    Self::flush_out(&mut stream, core).await?;
                    Self::maybe_request_keyframe(&mut stream, core).await?;
                }
                res = stream.recv_into(&mut sbuf) => {
                    // Reliable S→C traffic while the UDP leg is up: cursor
                    // messages (§10) and any control announcements.
                    let (ch, n) = res?;
                    last_recv = Instant::now();
                    if !core.handle_packet(ch, &sbuf[..n])? {
                        return Ok(());
                    }
                    Self::flush_out(&mut stream, core).await?;
                }
                _ = probe_tick.tick() => {
                    leg.dgram
                        .send(channel::CONTROL, &protocol::Probe { t1: clock() }.encode())
                        .await?;
                }
                _ = liveness_tick.tick() => {
                    if last_recv.elapsed() >= SERVER_LIVENESS_TIMEOUT {
                        anyhow::bail!("server silent for {SERVER_LIVENESS_TIMEOUT:?}; session dead");
                    }
                }
                _ = report_tick.tick() => {
                    // Jitter over min-filtered samples: the raw per-ack
                    // spread is our own scheduling noise, not the link's.
                    // Evict stale samples too (acks may have stopped while
                    // the window still holds pre-silence entries).
                    let cutoff = Instant::now()
                        .checked_sub(RTT_SAMPLE_WINDOW)
                        .unwrap_or_else(Instant::now);
                    while rtt_window.front().is_some_and(|(t, _)| *t < cutoff) {
                        rtt_window.pop_front();
                    }
                    let window_min = rtt_window.iter().map(|(_, r)| *r).reduce(f64::min);
                    if let Some(min) = window_min {
                        let prev = rtt_ewma.unwrap_or(min);
                        jitter_ewma += 0.25 * ((min - prev).abs() - jitter_ewma);
                        rtt_ewma = Some(prev + 0.25 * (min - prev));
                    }
                    let Some(rtt) = window_min.or(rtt_ewma) else { continue };
                    let lost = leg.dgram.lost_estimate();
                    let received = leg.dgram.received();
                    let dlost = lost - prev_lost;
                    let drecv = received - prev_received;
                    prev_lost = lost;
                    prev_received = received;
                    // Swallowed-invalid counters (blind spot of the seq-gap
                    // loss estimate): a rising one explains "no loss on the
                    // wire but frames never complete".
                    let (bad_token, aead_fail, replay, too_old) = leg.dgram.dropped_invalid();
                    let denom = dlost + drecv;
                    #[allow(clippy::cast_precision_loss)] // counters fit in f64
                    let loss_rate = if denom == 0 { 0.0 } else { dlost as f64 / denom as f64 };
                    // Rates and micros are non-negative and small; the casts
                    // cannot lose sign or meaningful precision.
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let report = ControlMessage::MetricsReport {
                        rtt_micros: rtt as u64,
                        jitter_micros: jitter_ewma as u64,
                        loss_permille: (loss_rate * 1000.0) as u16,
                    };
                    debug!(
                        rtt_micros = rtt,
                        jitter_micros = jitter_ewma,
                        loss_permille = loss_rate * 1000.0,
                        dlost,
                        drecv,
                        bad_token,
                        aead_fail,
                        replay,
                        too_old,
                        reasm_dropped = core.reasm.dropped_frames(),
                        "metrics report"
                    );
                    #[allow(clippy::cast_possible_truncation)] // micros→ms fits f32
                    core.stats.set_net(
                        (rtt / 1000.0) as f32,
                        (jitter_ewma / 1000.0) as f32,
                        (loss_rate * 1000.0) as f32,
                        received,
                        lost,
                    );
                    stream.send(channel::CONTROL, &report.encode()?).await?;
                }
                msg = core.mic.recv() => {
                    if let Some(payload) = msg {
                        // Audio-in goes over the UDP leg (lossy is fine: the
                        // server's jitter buffer conceals gaps), like probes
                        // do.
                        leg.dgram.send(channel::AUDIO_IN, &payload).await?;
                    } else {
                        warn!("mic thread ended; audio-in disabled for this session");
                        core.mic.disable();
                    }
                }
                msg = core.cam.recv() => {
                    if let Some(payload) = msg {
                        // §18.57: webcam frames travel on the lossy leg.
                        leg.dgram.send(channel::WEBCAM, &payload).await?;
                    } else {
                        warn!("webcam thread ended; webcam disabled for this session");
                        core.cam.stop();
                    }
                }
                cmd = self.command_rx.recv_async() => {
                    if !Self::handle_command(cmd, &mut stream, core).await? {
                        return Ok(());
                    }
                }
                _ = present_tick.tick() => {
                    // A loss right before a static period produces no newer
                    // frames to trigger the window eviction; sweep by age so
                    // loss detection never depends on future traffic (§12.2).
                    core.reasm.evict_stale(REASM_STALE_AGE);
                    Self::maybe_request_keyframe(&mut stream, core).await?;
                    for ev in core.storage.pump() {
                        if !emit(&core.events, ev) {
                            return Ok(());
                        }
                    }
                    Self::flush_out(&mut stream, core).await?;
                }
                _ = stats_tick.tick() => {
                    let snap = core.stats.snapshot();
                    Self::log_present_fps(&mut prev_fps_stats, &snap);
                    stats::write_csv_row(&snap);
                    if !emit(&core.events, ClientEvent::Stats(snap)) {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Logs the presentation rate every ~5 s of stats ticks. The F3 overlay
    /// shows the same numbers live; the log carries them for offline
    /// analysis (fps deltas of the cumulative `presented` counter).
    fn log_present_fps(prev: &mut Option<(u64, Instant)>, snap: &crate::stats::StatsSnapshot) {
        let now = Instant::now();
        let Some((prev_presented, prev_at)) = *prev else {
            *prev = Some((snap.presented, now));
            return;
        };
        let dt = now.duration_since(prev_at).as_secs_f64();
        if dt >= 4.0 {
            #[expect(clippy::cast_precision_loss, reason = "frame deltas fit an f64")]
            let fps = (snap.presented - prev_presented) as f64 / dt;
            *prev = Some((snap.presented, now));
            tracing::info!(
                fps = format_args!("{fps:.1}"),
                rtt_ms = snap.rtt_ms,
                loss_permille = snap.loss_permille,
                udp = snap.udp,
                queue = snap.present_queue_len,
                held = snap.held,
                dropped_overflow = snap.dropped_overflow,
                dropped_stale = snap.dropped_stale,
                kf_req = snap.keyframe_requests,
                "client presentation rate"
            );
        }
    }

    /// Asks the server for a keyframe when the stream is broken (decode
    /// errors) or a frame was evicted incomplete; the rate limit re-asks
    /// every 500 ms while the stream stays broken. Called after each
    /// datagram or stream packet and on the present tick, in both the UDP and
    /// TCP fallback loops (the stale sweep can evict without new traffic).
    async fn maybe_request_keyframe(
        stream: &mut EncryptedStream<Box<dyn ReliableTransport>>,
        core: &mut Core,
    ) -> Result<()> {
        let dropped = core.reasm.dropped_frames();
        let awaiting = core.recovery_awaiting.load(Ordering::Relaxed);
        if (dropped > core.prev_dropped || awaiting)
            && core
                .last_key_req
                .is_none_or(|t| t.elapsed() >= KEYFRAME_REQUEST_MIN_INTERVAL)
        {
            let chain_dropped = core.chain_dropped.swap(0, Ordering::Relaxed);
            info!(
                dropped,
                awaiting, chain_dropped, "stream broken; requesting keyframe"
            );
            let req = ControlMessage::RequestKeyframe { display_id: 0 };
            stream.send(channel::CONTROL, &req.encode()?).await?;
            core.stats.record_keyframe_request();
            core.last_key_req = Some(Instant::now());
        }
        core.prev_dropped = dropped;
        Ok(())
    }

    /// Flushes queued clipboard, storage and smartcard answers on the
    /// reliable stream (M8, §17).
    async fn flush_out(
        stream: &mut EncryptedStream<Box<dyn ReliableTransport>>,
        core: &mut Core,
    ) -> Result<()> {
        for msg in core.clip_out.drain(..) {
            stream.send(channel::CLIPBOARD, &msg.encode()).await?;
        }
        for msg in core.storage.out.drain(..) {
            stream.send(channel::STORAGE, &msg.encode()).await?;
        }
        for msg in core.scard_out.drain(..) {
            stream.send(channel::SMARTCARD, &msg.encode()).await?;
        }
        if let Some(printer) = &mut core.printer {
            for msg in printer.drain_out() {
                stream.send(channel::PRINTER, &msg.encode()).await?;
            }
        }
        // Smartcard replies produced by the dispatcher threads since the
        // last flush (bounded by the presentation tick, ~8 ms of latency).
        while let Ok(msg) = core.scard_rx.try_recv() {
            stream.send(channel::SMARTCARD, &msg.encode()).await?;
        }
        Ok(())
    }

    /// Applies one consumer command; returns `false` when the session must
    /// end (close requested or command channel shut down).
    async fn handle_command(
        cmd: std::result::Result<ClientCommand, flume::RecvError>,
        stream: &mut EncryptedStream<Box<dyn ReliableTransport>>,
        core: &mut Core,
    ) -> Result<bool> {
        match cmd {
            Ok(ClientCommand::Input(msg)) => {
                let (buf, n) = msg.encode();
                stream.send(channel::INPUT, &buf[..n]).await?;
            }
            Ok(ClientCommand::SetMic(on)) => core.mic.set_allowed(on),
            Ok(ClientCommand::SetWebcam(on)) => {
                // §18.78: local consent for the camera. Revoking stops the
                // capture thread and releases the device.
                core.cam.set_allowed(on);
                let _ = emit(
                    &core.events,
                    ClientEvent::WebcamActive {
                        active: on && core.cam.streaming(),
                    },
                );
            }
            Ok(ClientCommand::WebcamConsent(allow)) => {
                // The consumer answered a `WebcamConsentRequired` query.
                core.cam.set_allowed(allow);
                if allow {
                    core.cam.start();
                }
                let _ = emit(
                    &core.events,
                    ClientEvent::WebcamActive {
                        active: allow && core.cam.streaming(),
                    },
                );
            }
            Ok(ClientCommand::ClipboardChanged(text)) => {
                // Local clipboard changed (M8): announce it; the server will
                // pull the text if it wants it.
                let offer = core.clip.local_text_changed(text.as_bytes());
                stream.send(channel::CLIPBOARD, &offer.encode()).await?;
            }
            Ok(ClientCommand::Resize { width, height }) => {
                // §18.37: ask the server to re-apply its resolution policy
                // with the new preference; the answer is a fresh
                // `DisplayInfo` with the real geometry.
                let msg = ControlMessage::DesktopResize { width, height };
                stream.send(channel::CONTROL, &msg.encode()?).await?;
            }
            Ok(ClientCommand::RequestKeyframe { display_id }) => {
                if core
                    .last_key_req
                    .is_none_or(|t| t.elapsed() >= KEYFRAME_REQUEST_MIN_INTERVAL)
                {
                    let req = ControlMessage::RequestKeyframe { display_id };
                    stream.send(channel::CONTROL, &req.encode()?).await?;
                    core.last_key_req = Some(Instant::now());
                }
            }
            Ok(ClientCommand::StorageList) => core.storage.list(),
            Ok(ClientCommand::StorageUpload { path }) => {
                for ev in core.storage.start_upload(&path) {
                    if !emit(&core.events, ev) {
                        return Ok(false);
                    }
                }
            }
            Ok(ClientCommand::StorageDownload { name, dest }) => {
                for ev in core.storage.start_download(&name, &dest) {
                    if !emit(&core.events, ev) {
                        return Ok(false);
                    }
                }
            }
            Ok(ClientCommand::StorageAbort { transfer_id }) => core.storage.abort(transfer_id),
            Ok(ClientCommand::SmartcardEnable(on)) => core.set_smartcard(on),
            Ok(ClientCommand::SmartcardConsent(allow)) => {
                // §18.78: the consumer decides whether the remote peer may
                // use the user's card.
                core.set_smartcard_consent(allow);
            }
            Ok(ClientCommand::LockRemote) => {
                info!("remote lock requested (Ctrl+Alt+Shift+L)");
                stream
                    .send(channel::CONTROL, &ControlMessage::LockRequest.encode()?)
                    .await?;
            }
            Ok(ClientCommand::AnswerConflict { .. }) => {
                // Only meaningful during the pre-session gate (§18.53).
                debug!("AnswerConflict arrived mid-session; ignored");
            }
            Ok(ClientCommand::Close) => {
                info!("close requested by the consumer");
                return Ok(false);
            }
            Err(_) => {
                info!("command channel closed; ending session");
                return Ok(false);
            }
        }
        // Storage commands queue wire messages instead of sending them
        // (they also emit events); flush anything they produced.
        Self::flush_out(stream, core).await?;
        Ok(true)
    }
}

/// Sends one event without blocking (§15.3): a full channel drops the
/// notification (pixels are never lost, they stay in the framebuffer); a
/// disconnected channel means the consumer is gone and ends the session.
fn emit(tx: &flume::Sender<ClientEvent>, event: ClientEvent) -> bool {
    match tx.try_send(event) {
        Ok(()) => true,
        Err(flume::TrySendError::Full(event)) => {
            debug!(?event, "event channel full; notification dropped");
            true
        }
        Err(flume::TrySendError::Disconnected(_)) => false,
    }
}

fn micros_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Frame ids are a 24-bit counter on the wire that wraps to zero: `frame_id`
/// is newer than `last` when it lies in the half-range after `last`.
fn is_newer_frame(frame_id: u32, last: u32) -> bool {
    const WIRE_ID_MASK: u32 = 0x00FF_FFFF;
    let ahead = frame_id.wrapping_sub(last) & WIRE_ID_MASK;
    ahead != 0 && ahead < 0x0080_0000
}

/// Hold target for a frame that goes out at once: its own timestamp, or the
/// audio cursor when the frame is already ahead of it.
fn due_now(video_ts_ms: u32, audio_now: Option<u32>) -> u32 {
    audio_now.map_or(video_ts_ms, |now| video_ts_ms.min(now))
}

/// A decoded frame waiting for the audio clock (§9.1).
struct HeldFrame {
    display_id: u8,
    /// Present once the audio clock reaches this timestamp (ms).
    hold_until: u32,
    /// Capture timestamp of the frame (ms): what the A/V skew is measured against.
    video_ts_ms: u32,
    /// Decode order of the frame (the server's frame id): the order it goes out in.
    frame_id: u32,
    frame: codec::DecodedFrame,
}

/// Frames waiting for the audio clock (§9.1). Each display's frames stay in
/// decode order, so presenting them front to back never steps back. Due frames
/// leave first; the capacity limit then applies to what still waits (see
/// [`PresentQueue::take_overflow`]).
struct PresentQueue {
    frames: VecDeque<HeldFrame>,
}

/// Maximum frames waiting for presentation. Must cover `MAX_HOLD_MS` at the
/// session frame rate (200 ms at 25 fps ≈ 5 frames) with margin: a shorter
/// queue evicts every held frame right BEFORE its due time once the audio
/// lag exceeds the capacity — the queue churns and video collapses to near
/// zero fps while audio plays on (the 4K-fullscreen freeze).
const MAX_HELD_FRAMES: usize = 8;

impl PresentQueue {
    fn new() -> Self {
        Self {
            frames: VecDeque::new(),
        }
    }

    /// Whether a frame with this id is already waiting for the audio clock.
    fn holds(&self, display_id: u8, frame_id: u32) -> bool {
        self.frames
            .iter()
            .any(|queued| queued.display_id == display_id && queued.frame_id == frame_id)
    }

    /// Queues a frame in decode order among the frames of its display.
    fn push(&mut self, held: HeldFrame) {
        let at = self
            .frames
            .iter()
            .position(|queued| {
                queued.display_id == held.display_id
                    && is_newer_frame(queued.frame_id, held.frame_id)
            })
            .unwrap_or(self.frames.len());
        self.frames.insert(at, held);
    }

    /// Over capacity, the most due of the oldest frames (the first queued for
    /// each display) is EVICTED AND RETURNED so the caller presents it now: it
    /// overtakes nothing of its display, and dropping it would collapse the
    /// frame rate (these are decoded frames — dropping presentation never
    /// breaks the codec's predictive chain).
    fn take_overflow(&mut self) -> Option<HeldFrame> {
        if self.frames.len() > MAX_HELD_FRAMES {
            self.take_most_due_oldest()
        } else {
            None
        }
    }

    /// The oldest frame of a display is the first one queued for it; of those,
    /// the most due goes out.
    fn take_most_due_oldest(&mut self) -> Option<HeldFrame> {
        let mut seen_displays: Vec<u8> = Vec::new();
        let mut best: Option<(usize, u32)> = None;
        for (idx, held) in self.frames.iter().enumerate() {
            if seen_displays.contains(&held.display_id) {
                continue;
            }
            seen_displays.push(held.display_id);
            if best.is_none_or(|(_, due)| held.hold_until < due) {
                best = Some((idx, held.hold_until));
            }
        }
        best.and_then(|(idx, _)| self.frames.remove(idx))
    }
}

/// One work item for the decode thread (§15.3).
enum DecodeJob {
    /// Display announced (`DisplayInfo`): codec for the display.
    Announce {
        display_id: u8,
        codec: VideoCodecType,
    },
    /// One reassembled display frame.
    Frame(protocol::fragment::ReassembledFrame),
}

/// Decode jobs in flight. Bounded: a consumer too slow to decode must drop
/// frames (breaking the predictive chain → keyframe) instead of building
/// presentation latency.
const DECODE_QUEUE_CAPACITY: usize = 4;

/// How long the published audio cursor may stay unchanged (wall clock)
/// before the presentation loop stops gating on it (§9.1 dead-clock guard).
const DEAD_CLOCK_AFTER: Duration = Duration::from_millis(1500);

/// How long an unbroken run of stale drops is tolerated before the stale
/// valve opens and frames present anyway (§18.75.16).
const STALE_VALVE_AFTER: Duration = Duration::from_secs(1);

/// Decode + presentation worker (§15.3): owns the decoders, the recovery
/// state and the A/V presentation queue so video decode and framebuffer
/// writes never block the network task (audio datagrams and probe acks
/// share that task's recv loop; a 20 ms VP9 decode behind a keyframe burst
/// was enough to push them past the audio jitter window).
struct DecodeWorker {
    rx: flume::Receiver<DecodeJob>,
    /// Control jobs (Announce). Unbounded and drained before frames: a
    /// codec switch must never be lost behind a full frame queue.
    ctl_rx: flume::Receiver<DecodeJob>,
    events: flume::Sender<ClientEvent>,
    displays: Displays,
    /// One decoder per (display, codec) pair (§8.3); created from DisplayInfo
    /// announcements or on first frame carrying that codec's tag (§8.5).
    /// Kept alive across ladder switches: in-flight frames of the old codec
    /// legitimately arrive after the new codec starts, and rebuilding the
    /// video decoder per tag flip would wipe its reference state — every
    /// subsequent delta then decodes against nothing (§18.75.9 ghosting).
    decoders: HashMap<(u8, VideoCodecType), Box<dyn VideoDecoder>>,
    /// Codec whose decoder build already failed per (display, codec):
    /// frames are dropped quietly instead of warning/retrying per frame
    /// (a broken build does not fix itself between frames). Cleared when
    /// the codec tag changes — the server may have switched regime.
    decoder_failures: HashMap<(u8, VideoCodecType), VideoCodecType>,
    /// Shared with the network task: it drives the keyframe requests.
    recovery_awaiting: Arc<AtomicBool>,
    /// Predictive packets dropped while awaiting a keyframe (debug aid).
    chain_dropped: Arc<AtomicU64>,
    /// Audio playback cursor (capture-clock ms), for the A/V decisions.
    audio_clock: Arc<AtomicI64>,
    /// Dead-clock guard (§9.1): last published audio cursor and when it
    /// last changed. A frozen cursor (audio announced but the published
    /// position not advancing) must not gate video: after
    /// [`DEAD_CLOCK_AFTER`] without movement the cursor is ignored and
    /// frames present immediately.
    audio_now_last: Option<u32>,
    audio_now_changed_at: Instant,
    /// Whether the guard is currently suppressing the cursor (logged once
    /// per transition, not per frame).
    dead_clock: bool,
    /// Last video timestamp seen, for the periodic avsync log line.
    last_video_ts: Option<u32>,
    present_queue: PresentQueue,
    avsync_stats: SyncStats,
    avsync_log: Instant,
    /// Stale-valve state (§18.75.16): when every decoded frame has been
    /// dropped as stale for [`STALE_VALVE_AFTER`], the sync basis itself is
    /// broken (audio clock ahead, a server-side backlog) and the video
    /// would stay black forever. The valve then presents frames anyway —
    /// a slightly late picture beats a black screen — until a frame
    /// arrives in sync again and normal gating resumes.
    stale_since: Option<Instant>,
    stale_valve_open: bool,
    /// Last frame id that went out, per display: nothing with a lower or equal
    /// id may follow it.
    last_presented_frame: HashMap<u8, u32>,
    /// First byte of every frame that went out, in order (tests only).
    #[cfg(test)]
    presented: Vec<u8>,
    stats: Arc<crate::stats::SessionStats>,
}

impl DecodeWorker {
    fn spawn(
        events: flume::Sender<ClientEvent>,
        displays: Displays,
        audio_clock: Arc<AtomicI64>,
        stats: Arc<crate::stats::SessionStats>,
    ) -> (
        flume::Sender<DecodeJob>,
        flume::Sender<DecodeJob>,
        Arc<AtomicBool>,
        Arc<AtomicU64>,
    ) {
        let (tx, rx) = flume::bounded(DECODE_QUEUE_CAPACITY);
        let (ctl_tx, ctl_rx) = flume::unbounded();
        let recovery_awaiting = Arc::new(AtomicBool::new(false));
        let chain_dropped = Arc::new(AtomicU64::new(0));
        let mut worker = Self {
            rx,
            ctl_rx,
            events,
            displays,
            decoders: HashMap::new(),
            decoder_failures: HashMap::new(),
            recovery_awaiting: Arc::clone(&recovery_awaiting),
            chain_dropped: Arc::clone(&chain_dropped),
            audio_clock,
            audio_now_last: None,
            audio_now_changed_at: Instant::now(),
            dead_clock: false,
            last_video_ts: None,
            present_queue: PresentQueue::new(),
            avsync_stats: SyncStats::default(),
            avsync_log: Instant::now(),
            stale_since: None,
            stale_valve_open: false,
            last_presented_frame: HashMap::new(),
            #[cfg(test)]
            presented: Vec::new(),
            stats,
        };
        std::thread::Builder::new()
            .name("decode-worker".into())
            .spawn(move || worker.run())
            .expect("spawning the decode worker");
        (tx, ctl_tx, recovery_awaiting, chain_dropped)
    }

    fn audio_now_ms(&self) -> Option<u32> {
        let v = self.audio_clock.load(Ordering::Relaxed);
        u32::try_from(v).ok()
    }

    /// Audio cursor with the dead-clock guard applied (§9.1): an announced
    /// but frozen cursor (the publisher stalled, a broken device clock, a
    /// mapping bug) is treated as "no audio clock" after
    /// [`DEAD_CLOCK_AFTER`] without movement, so video can never be
    /// strangled by a dead sync reference.
    fn effective_audio_now(&mut self) -> Option<u32> {
        let Some(v) = self.audio_now_ms() else {
            // Silent desktop path (cursor unpublished): not a dead clock.
            self.audio_now_last = None;
            self.audio_now_changed_at = Instant::now();
            self.dead_clock = false;
            return None;
        };
        if self.audio_now_last != Some(v) {
            self.audio_now_last = Some(v);
            self.audio_now_changed_at = Instant::now();
            if self.dead_clock {
                info!(
                    audio_now = v,
                    "audio clock alive again; resuming audio-master sync"
                );
                self.dead_clock = false;
            }
        } else if !self.dead_clock && self.audio_now_changed_at.elapsed() >= DEAD_CLOCK_AFTER {
            self.dead_clock = true;
            warn!(
                audio_now = v,
                "audio clock frozen; presenting video ungated until it moves"
            );
        }
        if self.dead_clock { None } else { Some(v) }
    }

    /// Main loop: drains decode jobs, then pumps the presentation queue at
    /// the present cadence (§9.1). Ends when the session drops the sender.
    fn run(&mut self) {
        loop {
            // Control jobs first: an Announce lost behind a frame burst
            // would leave every frame undecodable until the next one.
            while let Ok(job) = self.ctl_rx.try_recv() {
                self.apply(job);
            }
            match self.rx.recv_timeout(PRESENT_TICK) {
                Ok(job) => self.apply(job),
                Err(flume::RecvTimeoutError::Timeout) => {}
                Err(flume::RecvTimeoutError::Disconnected) => return,
            }
            // Catch up on queued frames before pumping: decode is the
            // bottleneck this thread exists to absorb.
            while let Ok(job) = self.rx.try_recv() {
                self.apply(job);
            }
            if !self.avsync_pump() {
                return; // consumer gone
            }
        }
    }

    fn apply(&mut self, job: DecodeJob) {
        match job {
            DecodeJob::Announce { display_id, codec } => {
                // Keep an already-built decoder: the announce races the
                // first frames of the new codec (control leg vs UDP), and a
                // rebuild would wipe decoded state — the JpegRects canvas
                // goes black and only later dirty rects paint over it.
                if self.decoders.contains_key(&(display_id, codec)) {
                    return;
                }
                match codec::build_decoder(codec) {
                    Ok(dec) => {
                        self.decoders.insert((display_id, codec), dec);
                    }
                    Err(e) => {
                        warn!(codec = codec.wire_id(), "cannot build decoder: {e}");
                        let _ = emit(
                            &self.events,
                            ClientEvent::Error(format!("cannot build video decoder: {e}")),
                        );
                    }
                }
            }
            DecodeJob::Frame(complete) => self.decode_frame(complete),
        }
    }

    fn decode_frame(&mut self, mut complete: protocol::fragment::ReassembledFrame) {
        // Every frame opens with the wire id (u16 BE) of the codec that
        // produced it (§8.5): the DisplayInfo announce travels on another leg
        // and can lose the race against the first fragments (or the datagram
        // can be lost outright), so the per-frame tag — not the last
        // announce — is authoritative for the decoder choice. Feeding a frame
        // to the wrong decoder is not just a decode error: a VP9 bitstream
        // read as a rects header yields garbage geometry and a multi-GB
        // allocation.
        if complete.data.len() < 2 {
            return;
        }
        let codec_id = u16::from_be_bytes([complete.data[0], complete.data[1]]);
        let payload = complete.data.split_off(2);
        let Some(codec_type) = VideoCodecType::from_wire_id(codec_id) else {
            warn!(codec_id, "frame with unknown codec tag; dropped");
            return;
        };
        let key = (complete.display_id, codec_type);
        // Predictive chain broken and a keyframe already requested: feeding
        // more deltas to the decoder renders ghosts (a delta against a dead
        // reference decodes "fine" into garbage), so drop them until the
        // keyframe lands. Self-contained codecs carry no chain; they decode.
        if self.recovery_awaiting.load(Ordering::Relaxed)
            && matches!(codec_type, VideoCodecType::Vp9 | VideoCodecType::H264)
            && !codec::packet_is_keyframe(codec_type, &payload)
        {
            self.chain_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Lab aid: dump the reassembled H264 payloads exactly as fed to the
        // decoder (after the broken-chain drop), so ffmpeg can validate the
        // wire/reassembly path.
        if codec_type == VideoCodecType::H264 {
            dump_h264_payload(&payload);
        }
        if !self.decoders.contains_key(&key) {
            if self.decoder_failures.get(&key) == Some(&codec_type) {
                return; // already failed for this codec; drop quietly
            }
            match codec::build_decoder(codec_type) {
                Ok(dec) => {
                    info!(
                        display_id = complete.display_id,
                        codec_id, "decoder built from frame tag"
                    );
                    self.decoder_failures.remove(&key);
                    self.decoders.insert(key, dec);
                }
                Err(e) => {
                    warn!(codec_id, "cannot build decoder: {e}");
                    self.decoder_failures.insert(key, codec_type);
                    let _ = emit(
                        &self.events,
                        ClientEvent::Error(format!("cannot build video decoder: {e}")),
                    );
                    return;
                }
            }
        }
        let decoder = self.decoders.get_mut(&key).expect("inserted above");
        match decoder.decode(&EncodedPacket {
            data: payload,
            keyframe: true,
        }) {
            Ok(Some(frame)) => {
                self.recovery_awaiting.store(false, Ordering::Relaxed);
                // Every display is presented into its own framebuffer
                // (§8.3, §15.3); the A/V sync decision (§9.1) decides:
                // present, hold for the audio clock, or drop.
                self.present_or_hold(
                    complete.display_id,
                    complete.frame_id,
                    frame,
                    complete.capture_ts_ms,
                );
            }
            Ok(None) => {
                // Decoder buffering (hardware/OS decoder latency): the
                // packet was accepted, no frame yet — normal flow, the
                // stream is not broken.
            }
            Err(e) => {
                // A lost fragment breaks the predictive chain: tolerate
                // the error and let the network task ask for a keyframe
                // (§12.2).
                if !self.recovery_awaiting.swap(true, Ordering::Relaxed) {
                    warn!("decode failed ({e}); awaiting keyframe");
                    let _ = emit(
                        &self.events,
                        ClientEvent::Error(format!("video decode failed: {e}")),
                    );
                }
            }
        }
    }

    /// Writes one decoded frame into the shared framebuffer and notifies
    /// the consumer (§15.3). `None` when the frame could not be written (the
    /// registry is poisoned); otherwise whether the consumer is still there.
    fn present(&mut self, display_id: u8, frame: &codec::DecodedFrame) -> Option<bool> {
        let display = self.displays.get_or_insert(display_id)?;
        let rect = {
            let mut guard = display
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.write_frame(frame);
            guard.full_rect()
        };
        #[cfg(test)]
        self.presented.push(frame.data[0]);
        self.stats.record_present();
        Some(emit(
            &self.events,
            ClientEvent::FrameDirty {
                display_id,
                rects: vec![rect],
            },
        ))
    }

    /// Presents one frame unless a frame at least as new already went out for
    /// its display. Order follows decode order (the server's frame id), not the
    /// capture timestamp: a refresh can re-send older content with a newer
    /// timestamp, and the capture behind it must still show. The guard and the
    /// stats move only once the frame has been written.
    fn present_in_order(
        &mut self,
        display_id: u8,
        frame_id: u32,
        frame: &codec::DecodedFrame,
        skew_ms: Option<i64>,
    ) -> bool {
        if !self.is_newer_than_presented(display_id, frame_id) {
            self.avsync_stats.record_stale_drop();
            self.stats.record_stale_drop();
            return true;
        }
        let Some(alive) = self.present(display_id, frame) else {
            return true; // registry poisoned: keep the session, lose the frame
        };
        self.last_presented_frame.insert(display_id, frame_id);
        if let Some(skew) = skew_ms {
            self.avsync_stats.record_present(skew);
        }
        alive
    }

    fn is_newer_than_presented(&self, display_id: u8, frame_id: u32) -> bool {
        self.last_presented_frame
            .get(&display_id)
            .is_none_or(|&last| is_newer_frame(frame_id, last))
    }

    /// Queues a frame for the audio clock (§9.1). Due frames leave the queue
    /// first, so the capacity limit only evicts among frames that still wait.
    /// A frame counts as held when it waits and stays queued.
    fn enqueue(&mut self, held: HeldFrame, audio_now: Option<u32>) {
        let waits = audio_now.is_some_and(|now| held.hold_until > now);
        let (display_id, frame_id) = (held.display_id, held.frame_id);
        self.present_queue.push(held);
        let _ = self.release_due(audio_now);
        let evicted = self.present_queue.take_overflow();
        if waits && self.present_queue.holds(display_id, frame_id) {
            self.avsync_stats.record_hold();
            self.stats.record_hold();
        }
        if let Some(evicted) = evicted {
            // Over capacity: the most due of the oldest frames goes out now
            // rather than being dropped.
            let skew = audio_now.map(|now| i64::from(evicted.video_ts_ms) - i64::from(now));
            let _ =
                self.present_in_order(evicted.display_id, evicted.frame_id, &evicted.frame, skew);
        }
    }

    /// Applies the A/V sync decision (§9.1) to one freshly decoded frame.
    fn present_or_hold(
        &mut self,
        display_id: u8,
        frame_id: u32,
        frame: codec::DecodedFrame,
        video_ts_ms: u32,
    ) {
        self.last_video_ts = Some(video_ts_ms);
        let audio_now = self.effective_audio_now();
        // A dead frame, or one already waiting, changes nothing: no valve, no queue.
        if !self.is_newer_than_presented(display_id, frame_id)
            || self.present_queue.holds(display_id, frame_id)
        {
            self.avsync_stats.record_stale_drop();
            self.stats.record_stale_drop();
            // Due frames still go out on time, even when this arrival is discarded.
            let _ = self.release_due(audio_now);
            return;
        }
        match avsync::decide(video_ts_ms, audio_now.unwrap_or(0), audio_now.is_some()) {
            avsync::PresentDecision::PresentNow => {
                self.stale_since = None;
                self.stale_valve_open = false;
                // Due at once: it goes out in decode order with whatever else is due.
                let hold_until = due_now(video_ts_ms, audio_now);
                self.enqueue(
                    HeldFrame {
                        display_id,
                        hold_until,
                        video_ts_ms,
                        frame_id,
                        frame,
                    },
                    audio_now,
                );
            }
            avsync::PresentDecision::HoldUntil(hold_until) => {
                self.stale_since = None;
                self.stale_valve_open = false;
                self.enqueue(
                    HeldFrame {
                        display_id,
                        hold_until,
                        video_ts_ms,
                        frame_id,
                        frame,
                    },
                    audio_now,
                );
            }
            avsync::PresentDecision::Drop => {
                // Stale valve (§18.75.16): an unbroken stale run longer than
                // STALE_VALVE_AFTER means the sync basis itself is broken —
                // present anyway until a frame arrives in sync again.
                let now = Instant::now();
                let since = self.stale_since.get_or_insert(now);
                if self.stale_valve_open || now.duration_since(*since) >= STALE_VALVE_AFTER {
                    if !self.stale_valve_open {
                        self.stale_valve_open = true;
                        warn!("A/V sync broken (all frames stale >1s); presenting ungated");
                    }
                    // Through the queue, so it keeps its place among the due frames.
                    let hold_until = due_now(video_ts_ms, audio_now);
                    self.enqueue(
                        HeldFrame {
                            display_id,
                            hold_until,
                            video_ts_ms,
                            frame_id,
                            frame,
                        },
                        audio_now,
                    );
                } else {
                    self.avsync_stats.record_stale_drop();
                    self.stats.record_stale_drop();
                }
            }
        }
        let _ = self.release_due(audio_now);
    }

    /// Presents every held frame that is due and drops the ones a newer frame
    /// has overtaken, including those overtaken within this same pass. Frames
    /// still waiting stay queued, so a waiting frame never blocks a due one.
    /// An absent audio clock flushes everything so video never stalls. Returns
    /// `false` when the consumer is gone.
    fn release_due(&mut self, audio_now: Option<u32>) -> bool {
        let waiting = std::mem::take(&mut self.present_queue.frames);
        let mut still_waiting = VecDeque::new();
        for held in waiting {
            if !self.is_newer_than_presented(held.display_id, held.frame_id) {
                self.avsync_stats.record_stale_drop();
                self.stats.record_stale_drop();
                continue;
            }
            let due = audio_now.is_none_or(|now| held.hold_until <= now);
            if !due {
                still_waiting.push_back(held);
                continue;
            }
            let skew = audio_now.map(|now| i64::from(held.video_ts_ms) - i64::from(now));
            if !self.present_in_order(held.display_id, held.frame_id, &held.frame, skew) {
                return false;
            }
        }
        for held in still_waiting {
            if self.is_newer_than_presented(held.display_id, held.frame_id) {
                self.present_queue.frames.push_back(held);
            } else {
                self.avsync_stats.record_stale_drop();
                self.stats.record_stale_drop();
            }
        }
        true
    }

    /// Periodic pump from the run loop (§9.1): releases what is due on a fresh
    /// audio sample and logs the sync stats periodically. Returns `false` when
    /// the consumer is gone.
    fn avsync_pump(&mut self) -> bool {
        let audio_now = self.effective_audio_now();
        self.stats.set_avsync(
            u32::try_from(self.present_queue.frames.len()).unwrap_or(u32::MAX),
            audio_now.is_some(),
            i32::try_from(self.avsync_stats.skew_avg_ms()).unwrap_or(i32::MAX),
            i32::try_from(self.avsync_stats.skew_max_abs_ms()).unwrap_or(i32::MAX),
        );
        if self.events.is_disconnected() || !self.release_due(audio_now) {
            return false;
        }
        if self.avsync_log.elapsed() >= SYNC_LOG_INTERVAL {
            info!(
                mode = if audio_now.is_some() {
                    "audio"
                } else {
                    "no-audio"
                },
                presented = self.avsync_stats.presented,
                held = self.avsync_stats.held,
                dropped_stale = self.avsync_stats.dropped_stale,
                dropped_overflow = self.avsync_stats.dropped_overflow,
                skew_avg_ms = self.avsync_stats.skew_avg_ms(),
                skew_max_abs_ms = self.avsync_stats.skew_max_abs_ms(),
                audio_now = self.audio_now_ms(),
                video_ts = self.last_video_ts,
                "avsync"
            );
            self.avsync_stats.reset();
            self.avsync_log = Instant::now();
        }
        true
    }
}

/// Mutable state shared by the two session loops.
struct Core {
    events: flume::Sender<ClientEvent>,
    displays: Displays,
    reasm: Reassembler,
    /// Decode + presentation work goes to the decode thread (§15.3).
    decode_tx: flume::Sender<DecodeJob>,
    /// Unbounded control channel to the decode thread (Announce only);
    /// control jobs are never droppable.
    decode_ctl_tx: flume::Sender<DecodeJob>,
    /// Decode-error recovery flag, owned by the decode thread (§12.2).
    recovery_awaiting: Arc<AtomicBool>,
    /// Predictive packets dropped by the decode thread while awaiting a
    /// keyframe; logged with the keyframe request line.
    chain_dropped: Arc<AtomicU64>,
    audio: AudioClient,
    mic: MicClient,
    /// Webcam streaming endpoint (§18.57).
    cam: CamClient,
    /// Live stats accumulator shared with the audio thread; snapshots go to
    /// the consumer once per second (§15.3 debug aid).
    stats: std::sync::Arc<crate::stats::SessionStats>,
    /// Rate-limit state for keyframe requests (riesgos §2.1).
    last_key_req: Option<Instant>,
    prev_dropped: u64,
    /// Clipboard wire state (M8).
    clip: protocol::ClipboardSession,
    /// Clipboard messages queued for sending (handle_packet is synchronous;
    /// the receive loops drain this after each packet).
    clip_out: Vec<protocol::ClipboardMessage>,
    /// Storage transfers state (M8, model B); its `out` queue is drained
    /// by the receive loops like `clip_out`.
    storage: crate::storage::StorageClient,
    /// Smartcard request dispatcher (§17); `None` while disabled.
    smartcard: Option<crate::smartcard::SmartcardService>,
    /// §18.78: local consent for using the user's smartcard. Closed until
    /// the consumer grants it with `ClientCommand::SmartcardConsent(true)`.
    smartcard_consent: bool,
    /// Injected PC/SC backend, kept to restart the dispatcher on
    /// `ClientCommand::SmartcardEnable`.
    smartcard_backend:
        Option<std::sync::Arc<dyn crate::integrations::smartcard::SmartcardIntegration>>,
    /// Reply channel of the smartcard dispatcher (replies are drained by
    /// `flush_out` onto the reliable stream).
    scard_tx: flume::Sender<protocol::SmartcardMessage>,
    scard_rx: flume::Receiver<protocol::SmartcardMessage>,
    /// Inline smartcard replies produced while the dispatcher is disabled
    /// (`SCARD_E_NO_SERVICE` — a request is never left unanswered).
    scard_out: Vec<protocol::SmartcardMessage>,
    /// Printer job receiver (§18.57 phase 0); `None` while disabled (the
    /// HELLO then carries no `FLAG_PRINTER` and the server stays quiet).
    printer: Option<crate::printer::PrinterJobs>,
}

fn smartcard_consent_required(consent: bool) -> bool {
    !consent
}

impl Core {
    fn new(
        events: flume::Sender<ClientEvent>,
        displays: Displays,
        config: &mut ClientConfig,
        clock_start: Instant,
        cam_source: Option<Box<dyn crate::integrations::webcam::WebcamSource>>,
        printer: Option<crate::printer::PrinterJobs>,
    ) -> Self {
        let (scard_tx, scard_rx) = flume::unbounded();
        let smartcard_backend = config.integrations.smartcard.clone();
        let smartcard = config.smartcard_offered().then(|| {
            crate::smartcard::SmartcardService::start(smartcard_backend.clone(), scard_tx.clone())
        });
        let stats = std::sync::Arc::new(crate::stats::SessionStats::default());
        let audio = AudioClient::new(
            config.audio,
            config.audio_dump.clone(),
            std::sync::Arc::clone(&stats),
            config.integrations.audio_out.take(),
        );
        let (decode_tx, decode_ctl_tx, recovery_awaiting, chain_dropped) = DecodeWorker::spawn(
            events.clone(),
            displays.clone(),
            audio.shared_clock(),
            std::sync::Arc::clone(&stats),
        );
        Self {
            events,
            displays,
            smartcard_backend,
            reasm: Reassembler::new(),
            decode_tx,
            decode_ctl_tx,
            recovery_awaiting,
            chain_dropped,
            audio,
            mic: MicClient::new(config.mic, config.integrations.mic.take(), clock_start),
            cam: CamClient::new(cam_source),
            stats,
            last_key_req: None,
            prev_dropped: 0,
            clip: protocol::ClipboardSession::new(),
            clip_out: Vec::new(),
            storage: crate::storage::StorageClient::new(),
            smartcard,
            smartcard_consent: false,
            scard_tx,
            scard_rx,
            scard_out: Vec::new(),
            printer,
        }
    }

    /// Applies `ClientCommand::SmartcardEnable`: starts or stops the
    /// request dispatcher (§17). Starting with no PC/SC backend still
    /// answers every request, with `SCARD_E_NO_SERVICE`.
    fn set_smartcard(&mut self, on: bool) {
        match (on, self.smartcard.is_some()) {
            (true, false) => {
                info!("smartcard redirection enabled");
                self.smartcard = Some(crate::smartcard::SmartcardService::start(
                    self.smartcard_backend.clone(),
                    self.scard_tx.clone(),
                ));
            }
            (false, true) => {
                info!("smartcard redirection disabled");
                self.smartcard = None;
            }
            _ => {}
        }
    }

    /// §18.78: the smartcard is the user's identity device. A remote peer
    /// asking for it is not consent — the consumer must grant it with
    /// `ClientCommand::SmartcardConsent(true)` before any APDU reaches the
    /// card. The gate is checked in `handle_packet`, in front of the
    /// dispatcher.
    fn set_smartcard_consent(&mut self, allow: bool) {
        if self.smartcard_consent == allow {
            return;
        }
        self.smartcard_consent = allow;
        if allow {
            info!("smartcard use granted by the consumer");
        } else {
            info!("smartcard use revoked by the consumer");
            // Drop the dispatcher too: a revocation must stop the card
            // being used even mid-session.
            self.smartcard = None;
        }
    }

    /// Handles one received packet; returns `false` when the session should
    /// end (consumer gone).
    // One dispatch arm per channel; the packet kinds are the structure.
    #[allow(clippy::too_many_lines)]
    fn handle_packet(&mut self, ch: u16, packet: &[u8]) -> Result<bool> {
        if ch == channel::CURSOR {
            match CursorMessage::decode(packet) {
                Ok(CursorMessage::Visibility { visible }) => {
                    info!(visible, "cursor visibility");
                    if !emit(&self.events, ClientEvent::CursorVisibility { visible }) {
                        return Ok(false);
                    }
                }
                Ok(CursorMessage::Shape {
                    width,
                    height,
                    hot_x,
                    hot_y,
                    pixels,
                    xor_mask,
                }) => {
                    info!(width, height, xor = xor_mask.len(), "cursor shape");
                    if !emit(
                        &self.events,
                        ClientEvent::CursorShape {
                            width,
                            height,
                            hot_x,
                            hot_y,
                            rgba: pixels,
                            xor_mask,
                        },
                    ) {
                        return Ok(false);
                    }
                }
                Err(e) => warn!("bad cursor message: {e}"),
            }
            return Ok(true);
        }
        if ch == channel::CLIPBOARD {
            // Clipboard (M8): offers are pulled automatically; the answers
            // queue in clip_out and the receive loops flush them on the
            // reliable stream after this call.
            use protocol::ClipboardMessage as M;
            match M::decode(packet) {
                Ok(M::Offer { seq, formats }) => {
                    if let Some(req) = self.clip.peer_offer(seq, formats) {
                        self.clip_out.push(req);
                    }
                }
                Ok(M::Request { seq, format }) => {
                    let resp = self.clip.peer_request(seq, format);
                    self.clip_out.push(resp);
                }
                Ok(M::Data {
                    seq,
                    format,
                    payload,
                }) => {
                    if let Some(bytes) = self.clip.peer_data(seq, format, &payload) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            info!(len = text.len(), "clipboard data from remote");
                            if !emit(&self.events, ClientEvent::ClipboardData { text }) {
                                return Ok(false);
                            }
                        } else {
                            warn!("clipboard data is not valid UTF-8");
                        }
                    }
                }
                Ok(M::DataFailed { seq }) => self.clip.peer_data_failed(seq),
                Err(e) => warn!("bad clipboard message: {e}"),
            }
            return Ok(true);
        }
        if ch == channel::STORAGE {
            // Storage (M8, model B): applied to the transfer state; wire
            // answers queue in storage.out and are flushed by the loops.
            match protocol::StorageMessage::decode(packet) {
                Ok(msg) => {
                    for ev in self.storage.handle(&msg) {
                        if !emit(&self.events, ev) {
                            return Ok(false);
                        }
                    }
                }
                Err(e) => warn!("bad storage message: {e}"),
            }
            return Ok(true);
        }
        if ch == channel::PRINTER {
            // Printer (§18.57 phase 0): jobs are written to disk; replies
            // queue in the receiver and are flushed by the loops.
            match protocol::PrinterMessage::decode(packet) {
                Ok(msg) => {
                    if let Some(printer) = &mut self.printer {
                        for ev in printer.handle(&msg) {
                            if !emit(&self.events, ev) {
                                return Ok(false);
                            }
                        }
                    } else {
                        warn!("printer job received with the channel disabled; dropped");
                    }
                }
                Err(e) => warn!("bad printer message: {e}"),
            }
            return Ok(true);
        }
        if ch == channel::SMARTCARD {
            // Smartcard (§17): requests go to the dispatcher service
            // (replies flow back through scard_rx and are flushed by the
            // loops). With no service the request is still answered —
            // SCARD_E_NO_SERVICE — because an unanswered request hangs
            // the server side.
            match protocol::SmartcardMessage::decode(packet) {
                Ok(msg) if msg.is_request() => {
                    // §18.78: the smartcard is the user's identity device.
                    // A remote peer asking for it is not consent: without
                    // the consumer's grant the card is never touched and
                    // the request is answered as if no service existed.
                    if let Some(service) = &self.smartcard
                        && self.smartcard_consent
                    {
                        service.enqueue(msg);
                    } else {
                        if smartcard_consent_required(self.smartcard_consent) {
                            let _ = emit(&self.events, ClientEvent::SmartcardConsentRequired);
                        }
                        self.scard_out.push(protocol::SmartcardMessage::Error {
                            request_id: msg.request_id(),
                            code: crate::integrations::smartcard::SCARD_E_NO_SERVICE,
                        });
                    }
                }
                Ok(msg) => warn!(?msg, "unexpected smartcard reply from the server"),
                Err(e) => warn!("bad smartcard message: {e}"),
            }
            return Ok(true);
        }
        if ch == channel::AUDIO_OUT {
            // Audio (§9): the audio thread owns jitter buffer, decoder and
            // playback; the receive loop only forwards raw payloads.
            self.audio.feed(packet);
            return Ok(true);
        }
        if ch == channel::CONTROL {
            self.handle_control(packet);
            return Ok(true);
        }
        if ch == channel::DISPLAY
            && let Some(complete) = self.reasm.push(packet)?
        {
            // Decode + presentation run on the decode thread (§15.3); this
            // task only reassembles, so audio and probes never wait behind
            // a video decode. A full queue means the consumer cannot keep
            // up: drop the frame and mark the stream broken so the loop
            // asks for a keyframe (same handling as a loss, §12.2). A
            // disconnected queue means the decode worker died (its panic
            // is logged by the panic hook): the session cannot present
            // video ever again, so end it with a visible error instead of
            // leaving a black window.
            match self.decode_tx.try_send(DecodeJob::Frame(complete)) {
                Ok(()) => {}
                Err(flume::TrySendError::Full(_)) => {
                    self.recovery_awaiting.store(true, Ordering::Relaxed);
                    self.stats.record_stale_drop();
                }
                Err(flume::TrySendError::Disconnected(_)) => {
                    anyhow::bail!("decode worker died; ending session");
                }
            }
        }
        Ok(true)
    }

    /// Handles one control-channel message (announcements, §8.4/§9/§9.2).
    #[allow(clippy::too_many_lines)] // a flat dispatch over the control vocabulary
    fn handle_control(&mut self, packet: &[u8]) {
        match ControlMessage::decode(packet) {
            Ok(ControlMessage::DisplayInfo {
                display_id,
                width,
                height,
                codec,
            }) => {
                let codec_type = VideoCodecType::from_wire_id(codec);
                if let Some(codec_type) = codec_type {
                    info!(display_id, width, height, codec, "display announced");
                    // The decoder is built on the decode thread (§15.3);
                    // the framebuffer exists from the announcement on so
                    // the consumer can fetch it immediately.
                    self.displays.get_or_insert(display_id);
                    if self
                        .decode_ctl_tx
                        .send(DecodeJob::Announce {
                            display_id,
                            codec: codec_type,
                        })
                        .is_err()
                    {
                        warn!("decode worker gone; DisplayInfo lost");
                    }
                    let _ = emit(
                        &self.events,
                        ClientEvent::DisplayInfo {
                            display_id,
                            width,
                            height,
                            codec: codec_type,
                        },
                    );
                } else {
                    warn!(codec, "unknown codec id; frames will be dropped");
                    let _ = emit(
                        &self.events,
                        ClientEvent::Error(format!("unknown video codec id {codec}")),
                    );
                }
            }
            Ok(ControlMessage::AudioConfig {
                codec,
                sample_rate,
                channels,
                bitrate_kbps,
                frame_ms,
                fec,
            }) => {
                self.audio.configure(AudioSpec {
                    codec,
                    sample_rate,
                    channels,
                    bitrate_kbps,
                    frame_ms,
                    fec,
                });
            }
            Ok(ControlMessage::AudioInConfig {
                codec,
                sample_rate,
                channels,
                bitrate_kbps,
                frame_ms,
                fec,
            }) => {
                // Audio-in support (§9.2): the server has a real mic sink;
                // capture starts now (no packets are sent before this).
                self.mic.enable(&AudioSpec {
                    codec,
                    sample_rate,
                    channels,
                    bitrate_kbps,
                    frame_ms,
                    fec,
                });
            }
            Ok(ControlMessage::WebcamConfig {
                codec,
                width,
                height,
                fps,
                bitrate_kbps,
            }) => {
                // §18.57: the server picked the webcam wire format.
                info!(
                    codec,
                    width, height, fps, bitrate_kbps, "webcam configured by server"
                );
                self.cam.configure(crate::webcam::CamSpec {
                    codec,
                    width,
                    height,
                    fps,
                    bitrate_kbps,
                });
            }
            Ok(ControlMessage::WebcamStart) => {
                info!("webcam stream requested by server");
                // §18.78: the camera is the user's device. A remote peer
                // asking for the stream is not consent — the camera stays
                // closed until the consumer answers
                // `ClientCommand::WebcamConsent(true)`.
                if self.cam.allowed() {
                    self.cam.start();
                    let _ = emit(&self.events, ClientEvent::WebcamActive { active: true });
                } else {
                    let (width, height, fps) = self.cam.requested_spec();
                    let _ = emit(
                        &self.events,
                        ClientEvent::WebcamConsentRequired { width, height, fps },
                    );
                }
            }
            Ok(ControlMessage::WebcamStop) => {
                info!("webcam stream stopped by server");
                self.cam.stop();
                let _ = emit(&self.events, ClientEvent::WebcamActive { active: false });
            }
            Ok(ControlMessage::WebcamRequestKeyframe) => {
                // §18.57: the server lost webcam fragments; resync the VP9
                // stream (the encoder thread rate-limits via the flag).
                self.cam.request_keyframe();
            }
            Ok(ControlMessage::SecureDesktop { active }) => {
                // §18.41: the console switched to/from a secure desktop
                // (UAC, lock, Winlogon); surface it so the GUI can explain
                // the lower frame rate and sanitized input.
                info!(active, "secure desktop transition");
                let _ = emit(&self.events, ClientEvent::SecureDesktop { active });
            }
            Ok(ControlMessage::SessionProgress { stage }) => {
                // In-session progress notices (§18.53): the display-mode
                // retry announces SESSION_STAGE_DISPLAY while it runs and
                // SESSION_STAGE_READY when it settles.
                let _ = emit(&self.events, ClientEvent::Status(progress_text(stage)));
            }
            _ => {}
        }
    }
}

/// Logs which leg carries the display: UDP when detection succeeded, TCP otherwise.
fn log_display_leg(leg: Option<&UdpLeg<UdpTransport>>) {
    if let Some(leg) = leg {
        info!(rtt_micros = leg.initial_rtt_micros, "display leg: UDP");
    } else {
        warn!("UDP detection failed, display leg: TCP fallback");
    }
}

/// Forwards the server's progress stages to the GUI as status lines.
fn status_reporter(events: &flume::Sender<ClientEvent>) -> impl FnMut(u8) + '_ {
    move |stage| {
        let _ = emit(events, ClientEvent::Status(progress_text(stage)));
    }
}

/// Status line for a server progress stage (§18.53): the one mapping used
/// by the pre-session wait, the in-session control loop and the UDP-offer
/// progress callback. Unknown stages get a generic text so newer servers
/// keep working with older clients.
fn progress_text(stage: u8) -> String {
    match stage {
        protocol::SESSION_STAGE_EVICTING => "cleaning up the previous console session…".to_string(),
        protocol::SESSION_STAGE_AUTOLOGON => "warming up the session (signing in)…".to_string(),
        protocol::SESSION_STAGE_DISPLAY => "adjusting the display resolution…".to_string(),
        protocol::SESSION_STAGE_READY => "session ready".to_string(),
        other => format!("server is preparing the session ({other})…"),
    }
}

/// Lab helper: appends reassembled H264 payloads to the file named by
/// `UDSRP_DUMP_H264` (client side) so ffmpeg can validate what the decoder
/// was actually fed (wire + reassembly path). Lab builds only; unset in
/// production.
fn dump_h264_payload(payload: &[u8]) {
    use std::io::Write as _;
    use std::sync::{Mutex, OnceLock};
    static DUMP: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();
    let file = DUMP.get_or_init(|| {
        std::env::var("UDSRP_DUMP_H264")
            .ok()
            .filter(|p| !p.is_empty())
            .and_then(|p| std::fs::File::create(p).ok())
            .map(Mutex::new)
    });
    if let Some(f) = file
        && let Ok(mut g) = f.lock()
    {
        let _ = g.write_all(payload);
    }
}

#[cfg(test)]
mod presentation_order_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64};

    /// Worker with the audio cursor at `audio_ms`. The receiver is returned so
    /// the event channel stays open while frames go out.
    fn worker_with_audio_at(audio_ms: i64) -> (DecodeWorker, flume::Receiver<ClientEvent>) {
        let (_tx, rx) = flume::bounded(DECODE_QUEUE_CAPACITY);
        let (_ctl_tx, ctl_rx) = flume::unbounded();
        let (events, events_rx) = flume::unbounded();
        let worker = DecodeWorker {
            rx,
            ctl_rx,
            events,
            displays: Displays::default(),
            decoders: HashMap::new(),
            decoder_failures: HashMap::new(),
            recovery_awaiting: Arc::new(AtomicBool::new(false)),
            chain_dropped: Arc::new(AtomicU64::new(0)),
            audio_clock: Arc::new(AtomicI64::new(audio_ms)),
            audio_now_last: None,
            audio_now_changed_at: Instant::now(),
            dead_clock: false,
            last_video_ts: None,
            present_queue: PresentQueue::new(),
            avsync_stats: SyncStats::default(),
            avsync_log: Instant::now(),
            stale_since: None,
            stale_valve_open: false,
            last_presented_frame: HashMap::new(),
            presented: Vec::new(),
            stats: Arc::new(crate::stats::SessionStats::default()),
        };
        (worker, events_rx)
    }

    /// One-pixel frame whose first byte is the low byte of its frame id, so the
    /// presented history names every frame that went out.
    fn frame(frame_id: u32) -> codec::DecodedFrame {
        codec::DecodedFrame {
            width: 1,
            height: 1,
            stride: 4,
            data: vec![
                u8::try_from(frame_id & 0xFF).expect("masked to a byte"),
                0,
                0,
                255,
            ],
        }
    }

    #[test]
    fn due_frame_still_queued_goes_out_before_a_newer_one() {
        let (mut w, _events) = worker_with_audio_at(1_120);
        w.present_or_hold(0, 1, frame(1), 1_220);
        w.audio_clock.store(1_225, Ordering::Relaxed);
        w.present_or_hold(0, 2, frame(2), 1_253);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![1, 2]);
    }

    #[test]
    fn queued_frame_goes_out_before_a_newer_one_when_the_audio_clock_dies() {
        let (mut w, _events) = worker_with_audio_at(1_120);
        w.present_or_hold(0, 1, frame(1), 1_220);
        w.audio_now_changed_at = Instant::now()
            .checked_sub(DEAD_CLOCK_AFTER + Duration::from_secs(1))
            .expect("test clock");
        w.present_or_hold(0, 2, frame(2), 1_253);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![1, 2]);
    }

    #[test]
    fn refresh_with_a_newer_timestamp_does_not_hide_the_capture_behind_it() {
        // A resize re-sends the last frame with a fresh timestamp (1200) while
        // the new capture (1100) is already decoded: the capture must show.
        let (mut w, _events) = worker_with_audio_at(1_100);
        w.present_or_hold(0, 5, frame(5), 1_200);
        w.present_or_hold(0, 6, frame(6), 1_100);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        // A late copy of an older frame must not come back either.
        w.present_or_hold(0, 4, frame(4), 1_090);
        assert_eq!(w.presented, vec![6]);
    }

    #[test]
    fn a_due_frame_is_not_held_back_by_an_earlier_waiting_one() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 11, frame(11), 1_200);
        w.present_or_hold(0, 10, frame(10), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![10]);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![10, 11]);
    }

    #[test]
    fn a_newcomer_older_than_a_due_frame_goes_out_first() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 11, frame(11), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        w.present_or_hold(0, 10, frame(10), 1_090);
        assert_eq!(w.presented, vec![10, 11]);
    }

    #[test]
    fn a_frame_due_at_once_does_not_evict_a_waiting_one() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in 10..=17u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_100 + frame_id - 10);
        }
        w.present_or_hold(0, 18, frame(18), 1_000);
        assert_eq!(w.presented, vec![18]);
        assert_eq!(w.avsync_stats.dropped_overflow, 0);
        assert_eq!(w.avsync_stats.dropped_stale, 8);
    }

    #[test]
    fn a_frame_of_one_display_does_not_wait_for_another() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 11, frame(11), 1_200);
        w.present_or_hold(1, 3, frame(3), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![3]);
    }

    #[test]
    fn a_dead_held_frame_does_not_delay_a_fresh_one() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 5, frame(5), 1_100);
        w.present_or_hold(0, 6, frame(6), 1_000);
        w.present_or_hold(0, 7, frame(7), 1_000);
        assert_eq!(w.presented, vec![6, 7]);
    }

    #[test]
    fn frame_ids_wrap_on_the_24_bit_wire_counter() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in [0xFF_FFFE, 0xFF_FFFF, 0, 1, 0xFF_FFFF] {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_000);
        }
        assert_eq!(w.presented, vec![0xFE, 0xFF, 0x00, 0x01]);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn frame_ids_wrap_inside_the_queue() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 0, frame(0), 1_100);
        w.present_or_hold(0, 0xFF_FFFF, frame(0xFF_FFFF), 1_050);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![0xFF, 0x00]);
    }

    #[test]
    fn a_duplicate_frame_is_not_presented_twice() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 5, frame(5), 1_000);
        w.present_or_hold(0, 5, frame(5), 1_000);
        assert_eq!(w.presented, vec![5]);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn a_duplicate_of_a_queued_frame_changes_nothing() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in 1..=8u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_100 + frame_id);
        }
        w.present_or_hold(0, 8, frame(8), 1_108);
        assert_eq!(w.present_queue.frames.len(), 8);
        assert_eq!(w.avsync_stats.held, 8);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
        assert_eq!(w.presented, [] as [u8; 0]);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, (1..=8).collect::<Vec<u8>>());
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn a_duplicate_due_at_once_is_not_presented_early_and_keeps_the_valve() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 8, frame(8), 1_108);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.audio_clock.store(1_080, Ordering::Relaxed);
        w.present_or_hold(0, 8, frame(8), 1_108);
        assert_eq!(w.presented, [] as [u8; 0]);
        assert!(w.stale_valve_open);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
        w.audio_clock.store(1_108, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![8]);
    }

    #[test]
    fn a_dead_frame_neither_closes_the_stale_valve_nor_gets_queued() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 6, frame(6), 1_000);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.present_or_hold(0, 5, frame(5), 1_300);
        assert!(w.stale_valve_open);
        assert!(w.present_queue.frames.is_empty());
        w.present_or_hold(0, 5, frame(5), 1_000);
        assert!(w.stale_valve_open);
        assert_eq!(w.avsync_stats.held, 0);
        assert_eq!(w.presented, vec![6]);
    }

    #[test]
    fn an_open_stale_valve_presents_a_frame_and_still_drops_older_ones() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.present_or_hold(0, 10, frame(10), 400);
        w.present_or_hold(0, 9, frame(9), 1_000);
        assert_eq!(w.presented, vec![10]);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
        assert_eq!(w.last_presented_frame.get(&0), Some(&10));
    }

    #[test]
    fn a_valve_frame_keeps_its_order_with_due_frames() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 11, frame(11), 1_100);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.audio_clock.store(1_100, Ordering::Relaxed);
        w.present_or_hold(0, 10, frame(10), 400);
        assert_eq!(w.presented, vec![10, 11]);
        assert_eq!(w.avsync_stats.dropped_stale, 0);
    }

    #[test]
    fn a_gone_consumer_stops_the_pump_and_the_written_frame_still_counts() {
        let (mut w, events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 1, frame(1), 1_000);
        drop(events);
        w.present_or_hold(0, 2, frame(2), 1_000);
        assert_eq!(w.presented, vec![1, 2]);
        assert_eq!(w.last_presented_frame.get(&0), Some(&2));
        assert_eq!(w.avsync_stats.presented, 2);
        assert!(!w.avsync_pump());
    }

    #[test]
    fn each_display_keeps_its_own_order() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 5, frame(5), 1_000);
        w.present_or_hold(1, 3, frame(3), 1_000);
        assert_eq!(w.presented, vec![5, 3]);
    }

    #[test]
    fn overflow_presents_the_oldest_frame_of_a_display_and_drops_nothing() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 19, frame(19), 1_200);
        for frame_id in 11..=18u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_000 + 10 * (frame_id - 7));
        }
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, (11..=19).collect::<Vec<u8>>());
        assert_eq!(w.avsync_stats.dropped_overflow, 0);
        assert_eq!(w.avsync_stats.dropped_stale, 0);
    }

    #[test]
    fn overflow_evicts_the_most_due_of_the_oldest_frames() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in 1..=5u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_149 + frame_id);
        }
        w.present_or_hold(1, 9, frame(9), 1_100);
        w.present_or_hold(1, 10, frame(10), 1_101);
        w.present_or_hold(1, 11, frame(11), 1_102);
        w.present_or_hold(0, 7, frame(7), 1_160);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![9, 1, 2, 3, 4, 5, 10, 11, 7]);
    }

    #[test]
    fn overflow_evicts_the_oldest_frame_of_a_display_not_the_most_due_one() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 1, frame(1), 1_150);
        w.present_or_hold(0, 2, frame(2), 1_100);
        w.present_or_hold(1, 9, frame(9), 1_160);
        for frame_id in 10..=14u32 {
            w.present_or_hold(1, frame_id, frame(frame_id), 1_150 + frame_id);
        }
        w.present_or_hold(0, 3, frame(3), 1_170);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![1, 2, 9, 10, 11, 12, 13, 14, 3]);
    }

    #[test]
    fn an_older_frame_arriving_into_a_full_queue_is_not_lost() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in 12..=19u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_050 + 10 * (frame_id - 12));
        }
        w.present_or_hold(0, 11, frame(11), 1_040);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, (11..=19).collect::<Vec<u8>>());
        assert_eq!(w.avsync_stats.dropped_overflow, 0);
        assert_eq!(w.avsync_stats.dropped_stale, 0);
        assert_eq!(w.avsync_stats.held, 8);
    }

    #[test]
    fn a_waiting_frame_overtaken_in_a_pass_is_dropped_in_that_same_pass() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 10, frame(10), 1_200);
        w.present_or_hold(0, 11, frame(11), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![11]);
        assert!(w.present_queue.frames.is_empty());
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn counters_follow_what_leaves_and_what_is_dropped() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 1, frame(1), 1_000);
        w.present_or_hold(0, 2, frame(2), 1_100);
        w.present_or_hold(0, 2, frame(2), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![1, 2]);
        assert_eq!(w.avsync_stats.presented, 2);
        assert_eq!(w.avsync_stats.held, 1);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
        assert_eq!(w.avsync_stats.skew_avg_ms(), 0);
        let snapshot = w.stats.snapshot();
        assert_eq!(snapshot.presented, 2);
        assert_eq!(snapshot.held, 1);
        assert_eq!(snapshot.dropped_stale, 1);
    }

    #[test]
    fn a_live_frame_closes_the_stale_valve() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.present_or_hold(0, 1, frame(1), 1_000);
        assert!(!w.stale_valve_open);
        assert!(w.stale_since.is_none());
        assert_eq!(w.presented, vec![1]);
    }

    #[test]
    fn a_due_newcomer_does_not_pull_a_waiting_frame_forward() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 3, frame(3), 1_150);
        w.present_or_hold(0, 4, frame(4), 1_151);
        for frame_id in 20..=25u32 {
            w.present_or_hold(1, frame_id, frame(frame_id), 1_100 + frame_id - 20);
        }
        w.present_or_hold(0, 5, frame(5), 1_000);
        assert_eq!(w.presented, vec![5]);
        w.audio_clock.store(1_105, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![5, 20, 21, 22, 23, 24, 25]);
    }

    #[test]
    fn a_dead_frame_still_releases_what_is_due() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 11, frame(11), 1_000);
        w.present_or_hold(0, 12, frame(12), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        w.present_or_hold(0, 10, frame(10), 1_090);
        assert_eq!(w.presented, vec![11, 12]);
    }

    #[test]
    fn a_stale_run_opens_the_valve_after_its_limit() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 10, frame(10), 400);
        assert!(!w.stale_valve_open);
        assert!(w.stale_since.is_some());
        assert_eq!(w.avsync_stats.dropped_stale, 1);
        w.stale_since = Instant::now().checked_sub(STALE_VALVE_AFTER + Duration::from_secs(1));
        w.present_or_hold(0, 11, frame(11), 380);
        assert!(w.stale_valve_open);
        assert_eq!(w.presented, vec![11]);
        w.present_or_hold(0, 12, frame(12), 1_000);
        assert!(!w.stale_valve_open);
        assert!(w.stale_since.is_none());
        assert_eq!(w.presented, vec![11, 12]);
    }

    #[test]
    fn a_live_hold_closes_the_stale_valve() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.present_or_hold(0, 1, frame(1), 1_200);
        assert!(!w.stale_valve_open);
        assert!(w.stale_since.is_none());
    }

    #[test]
    fn a_newcomer_overtaken_in_its_own_pass_is_not_counted_as_held() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 12, frame(12), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        w.present_or_hold(0, 10, frame(10), 1_200);
        assert_eq!(w.presented, vec![12]);
        assert_eq!(w.avsync_stats.held, 1);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn a_newcomer_fits_once_a_due_frame_has_left_a_full_queue() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in 1..=8u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_100 + frame_id);
        }
        w.audio_clock.store(1_101, Ordering::Relaxed);
        w.present_or_hold(0, 9, frame(9), 1_200);
        assert_eq!(w.presented, vec![1]);
        assert_eq!(w.present_queue.frames.len(), 8);
        assert_eq!(w.avsync_stats.held, 9);
        assert_eq!(w.avsync_stats.dropped_overflow, 0);
    }

    /// Pixels that differ from `frame`: a copy written by mistake would show.
    fn different_pixels() -> codec::DecodedFrame {
        codec::DecodedFrame {
            width: 1,
            height: 1,
            stride: 4,
            data: vec![0xEE, 0, 0, 255],
        }
    }

    #[test]
    fn a_stale_drop_with_the_valve_closed_still_releases_what_is_due() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 11, frame(11), 1_100);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        w.present_or_hold(0, 12, frame(12), 300);
        assert_eq!(w.presented, vec![11]);
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn a_duplicate_releases_the_original_when_it_comes_due_in_that_call() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 8, frame(8), 1_108);
        w.stale_since = Some(Instant::now());
        w.stale_valve_open = true;
        w.audio_clock.store(1_108, Ordering::Relaxed);
        w.present_or_hold(0, 8, different_pixels(), 1_108);
        assert_eq!(w.presented, vec![8]);
        assert!(w.stale_valve_open);
        assert!(w.stale_since.is_some());
        assert_eq!(w.avsync_stats.dropped_stale, 1);
    }

    #[test]
    fn the_same_frame_id_on_two_displays_is_not_a_duplicate() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 5, frame(5), 1_100);
        w.present_or_hold(1, 5, frame(5), 1_100);
        assert_eq!(w.avsync_stats.held, 2);
        assert_eq!(w.avsync_stats.dropped_stale, 0);
        w.audio_clock.store(1_100, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![5, 5]);
    }

    #[test]
    fn skew_is_measured_against_the_capture_time() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        w.present_or_hold(0, 1, frame(1), 1_020);
        w.present_or_hold(0, 2, frame(2), 3_000);
        w.audio_clock.store(1_200, Ordering::Relaxed);
        let _ = w.avsync_pump();
        assert_eq!(w.presented, vec![1, 2]);
        assert_eq!(w.avsync_stats.skew_avg_ms(), i64::midpoint(20, 1_800));
    }

    #[test]
    fn an_evicted_newcomer_is_presented_without_counting_as_held() {
        let (mut w, _events) = worker_with_audio_at(1_000);
        for frame_id in 1..=8u32 {
            w.present_or_hold(0, frame_id, frame(frame_id), 1_099 + frame_id);
        }
        w.present_or_hold(0, 0, frame(0), 3_000);
        assert_eq!(w.presented, vec![0]);
        assert_eq!(w.avsync_stats.held, 8);
        assert_eq!(w.avsync_stats.skew_avg_ms(), 2_000);
    }
}

#[cfg(test)]
mod smartcard_consent_tests {
    #[test]
    fn consent_is_requested_only_while_it_is_not_granted() {
        assert!(super::smartcard_consent_required(false));
        assert!(!super::smartcard_consent_required(true));
    }
}
