// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Janier Rodríguez, jrodriguez at virtualcable dot es
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! PipeWire loopback capture source (Linux): records the monitor of the
//! session's default sink. A PipeWire thread converts every buffer into a
//! `CaptureRing`; `fill_frame` drains it and turns a starved ring into
//! silence, like the WASAPI source.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use codec::audio_dsp::{CaptureRing, DevicePipeline, SampleFormat};
use pipewire as pw;
use pw::{properties::properties, spa};
use spa::param::audio::{AudioFormat, AudioInfoRaw, MAX_CHANNELS};
use spa::pod::Pod;
use tracing::{debug, info, warn};

use super::audio::AudioSource;

/// One-time PipeWire library init, shared with the Wayland capture.
pub(crate) static PIPEWIRE_INIT: std::sync::Once = std::sync::Once::new();

/// Ring capacity: overflow drops the oldest samples.
const RING_MS: usize = 500;

/// Buffered audio required before draining starts (and again after an
/// underrun). PipeWire delivers whole quanta (~21 ms) while frames are pulled
/// every 20 ms, so without a cushion the ring hovers near empty and frames
/// get spliced with silence.
const PRIME_MS: usize = 60;

/// Underrun warnings at most once per this many synthesized samples.
const UNDERRUN_WARN_SAMPLES: u64 = 480_000;

const UNDERRUN_REPORT_EVERY: Duration = Duration::from_secs(60);

/// Longest wait for a capture thread that has been asked to quit.
const JOIN_TIMEOUT: Duration = Duration::from_secs(1);

/// How long `new` waits for a format. A sink that never negotiates means
/// there is nothing to capture.
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(1);

/// How long `PwWorker::spawn` waits for the loop thread to finish its setup.
const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

/// [`AudioSource`] fed by the monitor of the default PipeWire sink.
pub struct PipeWireLoopbackSource {
    sample_rate: u32,
    channels: u8,
    frame_samples: usize,
    ring: Arc<Mutex<CaptureRing>>,
    capturing: Arc<AtomicBool>,
    prime_samples: usize,
    samples_per_ms: usize,
    /// Ring depth measured at the last [`Self::take_frame`], in milliseconds;
    /// read by `capture_delay_ms` so packets are stamped at capture time.
    last_depth_ms: u32,
    /// Constant pipeline latency the ring cannot see (app buffer → sound
    /// server → monitor), subtracted along with the backlog; see
    /// `QualityConfig::audio_extra_delay_ms`.
    extra_delay_ms: u32,
    pushed_bytes: Arc<AtomicU64>,
    primed: bool,
    underrun_samples: u64,
    last_underrun_warn: u64,
    underruns_since_report: u32,
    last_report: Instant,
    _worker: Option<PwWorker>,
}

impl PipeWireLoopbackSource {
    /// Connects to the session's PipeWire daemon and starts capturing the
    /// default sink. Fails when there is no daemon to talk to (e.g. a headless
    /// session) or when no sink negotiates a format in time.
    pub fn new(sample_rate: u32, channels: u8, frame_samples: usize) -> Result<Self> {
        Self::start(None, sample_rate, channels, frame_samples)
    }

    /// Starts capturing the monitor of the sink named `target`, or of the
    /// default sink when `target` is `None`.
    fn start(
        target: Option<&str>,
        sample_rate: u32,
        channels: u8,
        frame_samples: usize,
    ) -> Result<Self> {
        let detached = Self::detached(sample_rate, channels, frame_samples)?;
        let ring = Arc::clone(&detached.ring);
        let pushed_bytes = Arc::clone(&detached.pushed_bytes);
        let target = target.map(str::to_owned);
        let (negotiated_tx, negotiated_rx) = sync_channel(1);
        let worker = PwWorker::spawn("udsrp-pw-audio", move |mainloop, core| {
            connect_loopback(
                mainloop,
                core,
                ring,
                sample_rate,
                channels,
                target.as_deref(),
                negotiated_tx,
                pushed_bytes,
            )
        })?;
        await_negotiation(&negotiated_rx, NEGOTIATION_TIMEOUT)?;
        info!(sample_rate, channels, "PipeWire loopback capture started");
        Ok(Self {
            capturing: worker.running(),
            _worker: Some(worker),
            ..detached
        })
    }

    fn detached(sample_rate: u32, channels: u8, frame_samples: usize) -> Result<Self> {
        anyhow::ensure!(sample_rate >= 8000, "implausible sample rate {sample_rate}");
        anyhow::ensure!((1..=2).contains(&channels), "channels must be 1 or 2");
        anyhow::ensure!(frame_samples > 0, "empty frames");
        let samples_per_ms = sample_rate as usize * usize::from(channels) / 1000;
        Ok(Self {
            sample_rate,
            channels,
            frame_samples,
            ring: Arc::new(Mutex::new(CaptureRing::new(samples_per_ms * RING_MS))),
            samples_per_ms,
            last_depth_ms: 0,
            extra_delay_ms: 0,
            pushed_bytes: Arc::new(AtomicU64::new(0)),
            capturing: Arc::new(AtomicBool::new(true)),
            prime_samples: samples_per_ms * PRIME_MS,
            primed: false,
            underrun_samples: 0,
            last_underrun_warn: 0,
            underruns_since_report: 0,
            last_report: Instant::now(),
            _worker: None,
        })
    }

    /// Sets the constant pipeline-latency compensation (see
    /// `QualityConfig::audio_extra_delay_ms`).
    #[must_use]
    pub fn with_extra_delay_ms(mut self, ms: u32) -> Self {
        self.extra_delay_ms = ms;
        self
    }

    /// Counts the silence emitted for `missing` samples. Only starvation after
    /// the first priming is worth a warning: the ring filling up at start is
    /// expected.
    fn note_underrun(&mut self, missing: usize, warn: bool) {
        self.underrun_samples += missing as u64;
        if warn
            && (self.last_underrun_warn == 0
                || self.underrun_samples - self.last_underrun_warn >= UNDERRUN_WARN_SAMPLES)
        {
            warn!(
                missing,
                total = self.underrun_samples,
                "PipeWire capture starved; emitting silence"
            );
            self.last_underrun_warn = self.underrun_samples.max(1);
        }
    }

    /// Takes a whole frame from the ring or none: a partial frame padded with
    /// silence is an audible click. Returns false when `out` got silence.
    fn take_frame(&mut self, out: &mut [i16]) -> bool {
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let needed = if self.primed {
            out.len()
        } else {
            self.prime_samples.max(out.len())
        };
        if ring.len() < needed {
            drop(ring);
            out.fill(0);
            if self.primed {
                self.primed = false;
                self.underruns_since_report += 1;
            }
            return false;
        }
        self.last_depth_ms = u32::try_from(ring.len() / self.samples_per_ms).unwrap_or(u32::MAX);
        ring.fill(out);
        self.primed = true;
        true
    }

    fn report_underruns(&mut self) {
        if self.last_report.elapsed() < UNDERRUN_REPORT_EVERY {
            return;
        }
        debug!(
            underruns = self.underruns_since_report,
            "PipeWire capture underruns in the last minute"
        );
        self.underruns_since_report = 0;
        self.last_report = Instant::now();
    }
}

impl AudioSource for PipeWireLoopbackSource {
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn channels(&self) -> u8 {
        self.channels
    }

    fn frame_samples(&self) -> usize {
        self.frame_samples
    }

    fn capture_delay_ms(&self) -> u32 {
        self.last_depth_ms.saturating_add(self.extra_delay_ms)
    }

    fn captured_bytes(&self) -> u64 {
        self.pushed_bytes.load(Ordering::Relaxed)
    }

    fn fill_frame(&mut self, out: &mut [i16]) -> Result<()> {
        let expected = self.frame_samples * usize::from(self.channels);
        anyhow::ensure!(
            out.len() == expected,
            "audio frame buffer must be exactly {expected} samples, got {}",
            out.len()
        );
        self.report_underruns();
        let was_primed = self.primed;
        if !self.take_frame(out) {
            self.note_underrun(out.len(), was_primed);
            if !self.capturing.load(Ordering::Relaxed) {
                bail!("PipeWire capture thread ended");
            }
        }
        Ok(())
    }
}

struct LoopbackData {
    ring: Arc<Mutex<CaptureRing>>,
    pipeline: Option<DevicePipeline>,
    out_rate: u32,
    out_channels: u8,
    negotiated: SyncSender<()>,
    pushed_bytes: Arc<AtomicU64>,
}

#[allow(clippy::too_many_arguments)]
fn connect_loopback(
    mainloop: &pw::main_loop::MainLoopRc,
    core: pw::core::CoreRc,
    ring: Arc<Mutex<CaptureRing>>,
    rate: u32,
    channels: u8,
    target: Option<&str>,
    negotiated: SyncSender<()>,
    pushed_bytes: Arc<AtomicU64>,
) -> Result<StreamGuard<LoopbackData>> {
    let mut props = properties! {
        *pw::keys::MEDIA_TYPE => "Audio",
        *pw::keys::MEDIA_CATEGORY => "Capture",
        *pw::keys::MEDIA_ROLE => "Music",
        *pw::keys::STREAM_CAPTURE_SINK => "true",
    };
    if let Some(target) = target {
        props.insert(*pw::keys::TARGET_OBJECT, target);
    }
    let stream = pw::stream::StreamRc::new(core, "udsrp-audio", props)
        .context("cannot create the PipeWire audio stream")?;
    let data = LoopbackData {
        ring,
        pipeline: None,
        out_rate: rate,
        out_channels: channels,
        negotiated,
        pushed_bytes,
    };
    let listener = stream
        .add_local_listener_with_user_data(data)
        .state_changed(quit_when_lost(mainloop))
        .param_changed(on_loopback_format)
        .process(on_loopback_buffer)
        .register()
        .context("cannot register the PipeWire audio listener")?;
    let format = s16_format_pod(rate, channels)?;
    let mut params = [Pod::from_bytes(&format).context("invalid audio format pod")?];
    stream
        .connect(
            spa::utils::Direction::Input,
            None,
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("cannot connect the PipeWire audio stream")?;
    Ok(StreamGuard {
        _stream: stream,
        _listener: listener,
    })
}

fn on_loopback_format(
    _: &pw::stream::Stream,
    data: &mut LoopbackData,
    id: u32,
    param: Option<&Pod>,
) {
    let Some(param) = param else {
        return;
    };
    if id != spa::param::ParamType::Format.as_raw() {
        return;
    }
    let mut info = AudioInfoRaw::new();
    if info.parse(param).is_err() {
        warn!("cannot parse the negotiated audio format");
        return;
    }
    data.pipeline = negotiated_pipeline(&info, data.out_channels, data.out_rate)
        .inspect_err(|e| warn!("unusable PipeWire audio format: {e:#}"))
        .ok();
    if data.pipeline.is_some() {
        let _ = data.negotiated.try_send(());
    }
}

fn on_loopback_buffer(stream: &pw::stream::Stream, data: &mut LoopbackData) {
    let Some(mut buffer) = stream.dequeue_buffer() else {
        return;
    };
    let Some(pipeline) = data.pipeline.as_mut() else {
        return;
    };
    let Some(plane) = buffer.datas_mut().first_mut() else {
        return;
    };
    let (offset, size) = (plane.chunk().offset(), plane.chunk().size());
    let Some(bytes) = plane.data() else {
        return;
    };
    let packet = chunk_bytes(bytes, offset, size);
    data.pushed_bytes
        .fetch_add(u64::from(size), Ordering::Relaxed);
    let mut ring = data.ring.lock().unwrap_or_else(PoisonError::into_inner);
    pipeline.push_packet(packet, usize::MAX, false, &mut ring);
}

/// The valid bytes of a buffer plane; a corrupt chunk yields what fits.
fn chunk_bytes(bytes: &[u8], offset: u32, size: u32) -> &[u8] {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let len = usize::try_from(size).unwrap_or(usize::MAX);
    &bytes[start..start.saturating_add(len).min(bytes.len())]
}

fn negotiated_pipeline(
    info: &AudioInfoRaw,
    out_channels: u8,
    out_rate: u32,
) -> Result<DevicePipeline> {
    let format = sample_format(info.format())
        .with_context(|| format!("sample format {:?}", info.format()))?;
    let channels = u8::try_from(info.channels()).context("too many channels")?;
    debug!(
        ?format,
        channels,
        rate = info.rate(),
        "PipeWire audio format"
    );
    DevicePipeline::new(format, channels, info.rate(), out_channels, out_rate)
}

fn sample_format(format: AudioFormat) -> Option<SampleFormat> {
    if format == AudioFormat::S16LE {
        Some(SampleFormat::I16)
    } else if format == AudioFormat::F32LE {
        Some(SampleFormat::F32)
    } else {
        None
    }
}

/// `EnumFormat` pod for interleaved S16LE at `rate` with 1 or 2 channels.
pub(crate) fn s16_format_pod(rate: u32, channels: u8) -> Result<Vec<u8>> {
    let mut info = AudioInfoRaw::new();
    info.set_format(AudioFormat::S16LE);
    info.set_rate(rate);
    info.set_channels(u32::from(channels));
    let mut position = [0; MAX_CHANNELS];
    if channels == 1 {
        position[0] = spa::sys::SPA_AUDIO_CHANNEL_MONO;
    } else {
        position[0] = spa::sys::SPA_AUDIO_CHANNEL_FL;
        position[1] = spa::sys::SPA_AUDIO_CHANNEL_FR;
    }
    info.set_position(position);
    let object = spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
        id: spa::param::ParamType::EnumFormat.as_raw(),
        properties: info.into(),
    };
    Ok(spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(object),
    )
    .context("cannot serialize the audio format pod")?
    .0
    .into_inner())
}

/// A state listener that ends the main loop when the stream fails or the
/// daemon drops it, so the owner sees the thread end.
pub(crate) fn quit_when_lost<D>(
    mainloop: &pw::main_loop::MainLoopRc,
) -> impl Fn(&pw::stream::Stream, &mut D, pw::stream::StreamState, pw::stream::StreamState) + 'static
{
    let mainloop = mainloop.clone();
    move |_, _, old, new| {
        debug!(?old, ?new, "PipeWire audio stream state");
        let lost = match new {
            pw::stream::StreamState::Error(message) => {
                warn!(%message, "PipeWire audio stream error");
                true
            }
            pw::stream::StreamState::Unconnected => matches!(
                old,
                pw::stream::StreamState::Paused | pw::stream::StreamState::Streaming
            ),
            _ => false,
        };
        if lost {
            mainloop.quit();
        }
    }
}

/// Keeps a stream and its listener alive for as long as the loop runs. The
/// listener is declared first because fields drop in declaration order: it
/// must be removed before the stream it hooks into is destroyed.
pub(crate) struct StreamGuard<D> {
    pub(crate) _listener: pw::stream::StreamListener<D>,
    pub(crate) _stream: pw::stream::StreamRc,
}

/// A PipeWire main loop on its own thread. Dropping it stops and joins it.
pub(crate) struct PwWorker {
    quit: pw::channel::Sender<()>,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PwWorker {
    /// Connects to the session daemon and runs `setup` on the loop thread;
    /// returns once `setup` has succeeded, or with its error.
    pub(crate) fn spawn<F, G>(name: &str, setup: F) -> Result<Self>
    where
        F: FnOnce(&pw::main_loop::MainLoopRc, pw::core::CoreRc) -> Result<G> + Send + 'static,
    {
        PIPEWIRE_INIT.call_once(pw::init);
        let (quit, quit_rx) = pw::channel::channel();
        let running = Arc::new(AtomicBool::new(true));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let thread_running = Arc::clone(&running);
        let thread = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                serve(setup, quit_rx, &ready_tx);
                thread_running.store(false, Ordering::Relaxed);
            })
            .context("cannot start the PipeWire audio thread")?;
        let worker = Self {
            quit,
            running,
            thread: Some(thread),
        };
        match ready_rx.recv_timeout(SETUP_TIMEOUT) {
            Ok(Ok(())) => Ok(worker),
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => {
                bail!("PipeWire setup did not finish within {SETUP_TIMEOUT:?}")
            }
            Err(RecvTimeoutError::Disconnected) => {
                bail!("the PipeWire audio thread died during setup")
            }
        }
    }

    pub(crate) fn running(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running)
    }
}

/// Joins a capture thread already asked to quit, for at most
/// [`JOIN_TIMEOUT`]: a hung daemon must not hang the session. A thread still
/// running after that is left to finish on its own.
fn join_bounded(thread: JoinHandle<()>) {
    let started = Instant::now();
    while !thread.is_finished() && started.elapsed() < JOIN_TIMEOUT {
        thread::sleep(Duration::from_millis(10));
    }
    if thread.is_finished() {
        let _ = thread.join();
    } else {
        warn!("PipeWire audio thread did not stop within {JOIN_TIMEOUT:?}; leaving it behind");
    }
}

/// Waits for the capture to report a negotiated format, for at most `timeout`.
fn await_negotiation(negotiated: &Receiver<()>, timeout: Duration) -> Result<()> {
    match negotiated.recv_timeout(timeout) {
        Ok(()) => Ok(()),
        Err(RecvTimeoutError::Timeout) => {
            bail!("no audio format negotiated within {timeout:?}; is there a sink to capture?")
        }
        Err(RecvTimeoutError::Disconnected) => bail!("PipeWire audio stream ended during setup"),
    }
}

impl Drop for PwWorker {
    fn drop(&mut self) {
        let _ = self.quit.send(());
        if let Some(thread) = self.thread.take() {
            join_bounded(thread);
        }
    }
}

fn serve<F, G>(setup: F, quit: pw::channel::Receiver<()>, ready: &SyncSender<Result<()>>)
where
    F: FnOnce(&pw::main_loop::MainLoopRc, pw::core::CoreRc) -> Result<G>,
{
    let started = (|| {
        let mainloop = pw::main_loop::MainLoopRc::new(None).context("PipeWire main loop")?;
        let context = pw::context::ContextRc::new(&mainloop, None).context("PipeWire context")?;
        let core = context
            .connect_rc(None)
            .context("cannot connect to the session's PipeWire daemon")?;
        let guard = setup(&mainloop, core)?;
        anyhow::Ok((mainloop, context, guard))
    })();
    let (mainloop, _context, _guard) = match started {
        Ok(parts) => parts,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _quit_watch = quit.attach(mainloop.loop_(), {
        let mainloop = mainloop.clone();
        move |()| mainloop.quit()
    });
    if ready.send(Ok(())).is_ok() {
        mainloop.run();
    }
}

#[cfg(test)]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use std::f64::consts::PI;
    use std::process::Command;

    fn source_with(samples: &[i16]) -> PipeWireLoopbackSource {
        let source = PipeWireLoopbackSource::detached(48_000, 2, 960).unwrap();
        source.ring.lock().unwrap().push(samples);
        source
    }

    /// One second of stereo capture: a PipeWire-like producer delivering
    /// whole `quantum`-frame buffers, pulled in 960-frame frames on the
    /// 20 ms tick. Samples count up from 1, so splices are detectable.
    fn pull_against_quanta(quantum: usize) -> Vec<Vec<i16>> {
        let mut source = PipeWireLoopbackSource::detached(48_000, 2, 960).unwrap();
        let mut delivered = 0usize;
        let mut frames = Vec::new();
        for tick in 1..=50 {
            while delivered + quantum <= tick * 960 {
                let quantum_samples: Vec<i16> = (delivered..delivered + quantum)
                    .flat_map(|i| [i16::try_from(i % 30_000 + 1).unwrap(); 2])
                    .collect();
                source.ring.lock().unwrap().push(&quantum_samples);
                delivered += quantum;
            }
            let mut frame = vec![0i16; 1920];
            source.fill_frame(&mut frame).unwrap();
            frames.push(frame);
        }
        frames
    }

    #[test]
    fn quantum_sized_delivery_never_splices_audio_with_silence() {
        for quantum in [256, 1024, 2048] {
            let frames = pull_against_quanta(quantum);
            let first_audio = frames
                .iter()
                .position(|f| f.iter().any(|&s| s != 0))
                .expect("audio starts within a second");
            let audio: Vec<i16> = frames[first_audio..].concat();
            assert!(
                audio.iter().all(|&s| s != 0),
                "quantum {quantum}: silence spliced into the stream after priming"
            );
            let pairs = audio.as_chunks::<2>().0;
            let continuous = pairs
                .iter()
                .zip(pairs.iter().skip(1))
                .all(|(a, b)| b[0] == a[0] % 30_000 + 1 && a[0] == a[1]);
            assert!(continuous, "quantum {quantum}: discontinuous output");
        }
    }

    #[test]
    fn priming_emits_whole_silent_frames_and_keeps_the_audio() {
        let mut source = source_with(&[7; 100]);
        let mut frame = vec![-1i16; 1920];
        source.fill_frame(&mut frame).unwrap();
        assert!(frame.iter().all(|&s| s == 0));
        assert_eq!(source.ring.lock().unwrap().len(), 100);
        assert_eq!(source.underrun_samples, 1920);
    }

    #[test]
    fn underrun_after_priming_emits_silence_and_reprimes() {
        let mut source = source_with(&[3; 5760 + 1000]);
        let mut frame = vec![0i16; 1920];
        for _ in 0..3 {
            source.fill_frame(&mut frame).unwrap();
            assert!(frame.iter().all(|&s| s == 3));
        }
        source.fill_frame(&mut frame).unwrap();
        assert!(frame.iter().all(|&s| s == 0), "no partial frame");
        assert_eq!(source.underruns_since_report, 1);
        source.ring.lock().unwrap().push(&[3; 1920]);
        source.fill_frame(&mut frame).unwrap();
        assert!(frame.iter().all(|&s| s == 0), "re-priming");
    }

    #[test]
    fn full_ring_yields_exactly_one_frame_per_call() {
        let samples: Vec<i16> = (0..8000).map(|i| i16::try_from(i).unwrap()).collect();
        let mut source = source_with(&samples);
        let mut frame = vec![0i16; 1920];
        source.fill_frame(&mut frame).unwrap();
        assert_eq!(frame, samples[..1920]);
        source.fill_frame(&mut frame).unwrap();
        assert_eq!(frame, samples[1920..3840]);
        assert_eq!(source.underrun_samples, 0);
    }

    #[test]
    fn wrong_frame_size_is_an_error() {
        let mut source = source_with(&[1; 4000]);
        assert!(source.fill_frame(&mut [0i16; 960]).is_err());
        assert!(source.fill_frame(&mut [0i16; 1921]).is_err());
    }

    #[test]
    fn starved_ring_after_capture_ended_fails_the_source() {
        let mut source = source_with(&[1; 5760]);
        source.capturing.store(false, Ordering::Relaxed);
        let mut frame = vec![0i16; 1920];
        for _ in 0..3 {
            source.fill_frame(&mut frame).unwrap();
        }
        assert!(source.fill_frame(&mut frame).is_err());
    }

    #[test]
    fn rejects_unsupported_shapes() {
        assert!(PipeWireLoopbackSource::detached(48_000, 3, 960).is_err());
        assert!(PipeWireLoopbackSource::detached(48_000, 2, 0).is_err());
        assert!(PipeWireLoopbackSource::detached(100, 2, 960).is_err());
    }

    #[test]
    fn chunk_bytes_clamps_corrupt_chunks() {
        let bytes = [1u8, 2, 3, 4, 5, 6];
        assert_eq!(chunk_bytes(&bytes, 2, 3), &[3, 4, 5]);
        assert_eq!(chunk_bytes(&bytes, 4, 100), &[5, 6]);
        assert_eq!(chunk_bytes(&bytes, 100, 2), []);
        assert_eq!(chunk_bytes(&bytes, u32::MAX, u32::MAX), []);
    }

    #[test]
    fn maps_only_the_supported_sample_formats() {
        assert_eq!(sample_format(AudioFormat::S16LE), Some(SampleFormat::I16));
        assert_eq!(sample_format(AudioFormat::F32LE), Some(SampleFormat::F32));
        assert_eq!(sample_format(AudioFormat::S24LE), None);
    }

    fn info(format: AudioFormat, channels: u32, rate: u32) -> AudioInfoRaw {
        let mut info = AudioInfoRaw::new();
        info.set_format(format);
        info.set_channels(channels);
        info.set_rate(rate);
        info
    }

    #[test]
    fn negotiated_f32_mono_becomes_wire_stereo_i16() {
        let mut pipeline = negotiated_pipeline(&info(AudioFormat::F32LE, 1, 48_000), 2, 48_000)
            .expect("f32 mono is supported");
        let packet: Vec<u8> = [0.5f32, -1.0]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let mut ring = CaptureRing::new(16);
        pipeline.push_packet(&packet, usize::MAX, false, &mut ring);
        let mut out = [0i16; 4];
        assert_eq!(ring.fill(&mut out), 0);
        assert_eq!(out, [16384, 16384, i16::MIN, i16::MIN]);
    }

    #[test]
    fn negotiated_surround_folds_to_the_first_channels() {
        let mut pipeline = negotiated_pipeline(&info(AudioFormat::S16LE, 6, 48_000), 2, 48_000)
            .expect("s16 5.1 is supported");
        let packet: Vec<u8> = [1i16, 2, 3, 4, 5, 6, 7]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        let mut ring = CaptureRing::new(16);
        pipeline.push_packet(&packet, usize::MAX, false, &mut ring);
        assert_eq!(ring.len(), 2, "the trailing partial frame is dropped");
        let mut out = [0i16; 2];
        ring.fill(&mut out);
        assert_eq!(out, [1, 2]);
    }

    #[test]
    fn unusable_negotiated_formats_are_rejected() {
        assert!(negotiated_pipeline(&info(AudioFormat::S24LE, 2, 48_000), 2, 48_000).is_err());
        assert!(negotiated_pipeline(&info(AudioFormat::S16LE, 0, 48_000), 2, 48_000).is_err());
        assert!(negotiated_pipeline(&info(AudioFormat::S16LE, 300, 48_000), 2, 48_000).is_err());
    }

    #[test]
    fn format_pod_parses_back_to_the_requested_shape() {
        for channels in [1u8, 2] {
            let bytes = s16_format_pod(48_000, channels).unwrap();
            let pod = Pod::from_bytes(&bytes).unwrap();
            let mut parsed = AudioInfoRaw::new();
            parsed.parse(pod).unwrap();
            assert_eq!(parsed.format(), AudioFormat::S16LE);
            assert_eq!(parsed.rate(), 48_000);
            assert_eq!(parsed.channels(), u32::from(channels));
        }
    }

    /// Runs its closure when dropped, so cleanup survives an early `?`.
    struct OnDrop<F: FnMut()>(F);

    impl<F: FnMut()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// A 2 s stereo WAV with a 440 Hz tone at 30 % of full scale.
    fn tone_wav(rate: u32) -> Vec<u8> {
        let frames = rate as usize * 2;
        let mut pcm = Vec::with_capacity(frames * 4);
        for n in 0..frames {
            let phase = 2.0 * PI * 440.0 * n as f64 / f64::from(rate);
            let sample = (phase.sin() * 0.3 * f64::from(i16::MAX)) as i16;
            pcm.extend_from_slice(&sample.to_le_bytes());
            pcm.extend_from_slice(&sample.to_le_bytes());
        }
        let mut wav = Vec::with_capacity(44 + pcm.len());
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + pcm.len() as u32).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&rate.to_le_bytes());
        wav.extend_from_slice(&(rate * 4).to_le_bytes());
        wav.extend_from_slice(&4u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
        wav.extend_from_slice(&pcm);
        wav
    }

    /// Goertzel power of `freq` in `samples`: large when the tone is there.
    fn goertzel_power(samples: &[f64], rate: u32, freq: f64) -> f64 {
        let coeff = 2.0 * (2.0 * PI * freq / f64::from(rate)).cos();
        let (mut s1, mut s2) = (0.0_f64, 0.0_f64);
        for &x in samples {
            let s0 = x + coeff * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        s1 * s1 + s2 * s2 - coeff * s1 * s2
    }

    /// The default sink's monitor connects (a format is negotiated within the
    /// timeout) and keeps its thread alive while nothing plays.
    #[test]
    #[ignore = "needs a live PipeWire session"]
    fn the_default_sink_monitor_connects_and_stays_up() -> Result<()> {
        let mut source = PipeWireLoopbackSource::new(48_000, 2, 960)?;
        let mut frame = vec![0i16; 960 * 2];
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(1000) {
            source.fill_frame(&mut frame)?;
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!(
            "default monitor: {} underrun samples in 1 s",
            source.underrun_samples
        );
        Ok(())
    }

    #[test]
    fn negotiation_succeeds_once_the_format_is_signalled() {
        let (tx, rx) = sync_channel(1);
        tx.send(()).unwrap();
        assert!(await_negotiation(&rx, Duration::from_millis(50)).is_ok());
    }

    #[test]
    fn negotiation_gives_up_when_no_format_arrives() {
        let (_tx, rx) = sync_channel::<()>(1);
        let started = Instant::now();
        let err = await_negotiation(&rx, Duration::from_millis(50)).unwrap_err();
        assert!(err.to_string().contains("no audio format negotiated"));
        assert!(started.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn negotiation_fails_when_the_stream_is_gone() {
        let (tx, rx) = sync_channel::<()>(1);
        drop(tx);
        assert!(await_negotiation(&rx, Duration::from_millis(50)).is_err());
    }

    /// Plays a 440 Hz tone into a temporary null sink and checks that the
    /// capture of that sink hears it. Needs a live PipeWire session with
    /// `pactl` and `pw-play`; it loads and unloads a module on the way.
    #[test]
    #[ignore = "needs a live PipeWire session with pactl and pw-play"]
    fn captures_a_tone_played_into_a_sink() -> Result<()> {
        const RATE: u32 = 48_000;
        const FRAME: usize = 960;
        let sink = format!("udsrp_probe_{}", std::process::id());
        let loaded = Command::new("pactl")
            .args(["load-module", "module-null-sink"])
            .arg(format!("sink_name={sink}"))
            .output()
            .context("cannot run pactl")?;
        anyhow::ensure!(loaded.status.success(), "pactl could not load a null sink");
        let module_id = String::from_utf8_lossy(&loaded.stdout).trim().to_owned();
        let _unload = OnDrop(|| {
            let _ = Command::new("pactl")
                .args(["unload-module", &module_id])
                .status();
        });

        let dir = tempfile::tempdir()?;
        let wav = dir.path().join("tone.wav");
        std::fs::write(&wav, tone_wav(RATE))?;
        let mut player = Command::new("pw-play")
            .arg("--target")
            .arg(&sink)
            .arg(&wav)
            .spawn()
            .context("cannot run pw-play")?;
        let _stop_player = OnDrop(move || {
            let _ = player.kill();
            let _ = player.wait();
        });

        let mut source = PipeWireLoopbackSource::start(Some(&sink), RATE, 2, FRAME)?;
        let mut frame = vec![0i16; FRAME * 2];
        let mut left = Vec::new();
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(1500) {
            source.fill_frame(&mut frame)?;
            left.extend(frame.as_chunks::<2>().0.iter().map(|s| f64::from(s[0])));
            std::thread::sleep(Duration::from_millis(20));
        }
        let rms = (left.iter().map(|s| s * s).sum::<f64>() / left.len() as f64).sqrt();
        let tone = goertzel_power(&left, RATE, 440.0);
        let other = goertzel_power(&left, RATE, 1000.0);
        eprintln!(
            "captured {} frames, rms {rms:.0}, 440 Hz power {tone:.3e}, 1 kHz power {other:.3e}",
            left.len() / FRAME
        );
        anyhow::ensure!(rms > 500.0, "captured silence (rms {rms:.1})");
        anyhow::ensure!(
            tone > 100.0 * other,
            "the 440 Hz tone is not in the capture"
        );
        Ok(())
    }
}
