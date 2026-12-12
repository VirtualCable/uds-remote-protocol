// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Janier Rodríguez, jrodriguez at virtualcable dot es

//! PipeWire virtual microphone (Linux): a "UDS Mic" source node in the
//! session fed with the decoded client microphone. `write_pcm` only queues;
//! the node pulls from the queue on PipeWire's own clock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context as _, Result};
use codec::audio_dsp::CaptureRing;
use pipewire as pw;
use pw::{properties::properties, spa};
use spa::pod::Pod;
use tracing::{debug, info, warn};

use super::audio_pipewire::{PwWorker, StreamGuard, quit_when_lost, s16_format_pod};
use super::mic::{MicSink, audio_in_preset};

/// Queue capacity: overflow drops the oldest samples, bounding latency.
const QUEUE_MS: usize = 200;

/// Level the queue must reach before (re)starting playback after it ran dry.
const PRIME_MS: usize = 40;

const BYTES_PER_SAMPLE: u8 = 2;

/// One debug line every 5 s of 20 ms frames.
const LOG_EVERY_FRAMES: u64 = 250;

/// [`MicSink`] exposing the client microphone as a PipeWire source node.
pub struct PipeWireMicSink {
    queue: Arc<MicQueue>,
    frames: u64,
    node: NodeWatch,
    _worker: PwWorker,
}

/// Tells whether the node's loop thread still runs, warning once when it
/// stops: without it nothing drains the queue.
struct NodeWatch {
    running: Arc<AtomicBool>,
    loss_reported: bool,
}

impl NodeWatch {
    fn new(running: Arc<AtomicBool>) -> Self {
        Self {
            running,
            loss_reported: false,
        }
    }

    fn is_alive(&mut self) -> bool {
        if self.running.load(Ordering::Relaxed) {
            return true;
        }
        if !self.loss_reported {
            warn!("PipeWire virtual microphone stopped; dropping client audio");
            self.loss_reported = true;
        }
        false
    }
}

impl PipeWireMicSink {
    /// Creates the "UDS Mic" node. Fails when there is no PipeWire daemon.
    pub fn new() -> Result<Self> {
        let preset = audio_in_preset();
        let queue = Arc::new(MicQueue::new(preset.sample_rate));
        let node_queue = Arc::clone(&queue);
        let worker = PwWorker::spawn("udsrp-pw-mic", move |mainloop, core| {
            connect_mic(mainloop, core, node_queue, &preset)
        })?;
        info!("PipeWire virtual microphone created");
        Ok(Self {
            queue,
            frames: 0,
            node: NodeWatch::new(worker.running()),
            _worker: worker,
        })
    }
}

impl MicSink for PipeWireMicSink {
    fn write_pcm(&mut self, pcm: &[i16]) {
        if !self.node.is_alive() {
            return;
        }
        self.queue.push(pcm);
        self.frames += 1;
        if self.frames % LOG_EVERY_FRAMES == 1 {
            debug!(
                frames = self.frames,
                dropped = self.queue.dropped_samples(),
                "PipeWire mic sink"
            );
        }
    }
}

/// Bounded sample queue between the mic thread and the PipeWire node.
struct MicQueue {
    state: Mutex<QueueState>,
    capacity: usize,
    prime_level: usize,
    period: usize,
}

struct QueueState {
    ring: CaptureRing,
    scratch: Vec<i16>,
    primed: bool,
}

impl MicQueue {
    fn new(sample_rate: u32) -> Self {
        let per_ms = sample_rate as usize / 1000;
        let capacity = per_ms * QUEUE_MS;
        Self {
            state: Mutex::new(QueueState {
                ring: CaptureRing::new(capacity),
                scratch: Vec::new(),
                primed: false,
            }),
            capacity,
            prime_level: per_ms * PRIME_MS,
            period: per_ms * audio_in_preset().frame_ms as usize,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, pcm: &[i16]) {
        self.lock().ring.push(pcm);
    }

    fn dropped_samples(&self) -> u64 {
        self.lock().ring.dropped_samples()
    }

    /// Drops the backlog so a consumer that just started hears fresh audio.
    fn reset(&self) {
        let mut state = self.lock();
        state.ring = CaptureRing::new(self.capacity);
        state.primed = false;
    }

    /// Writes at most one period of LE samples into `dst`, silence while the
    /// queue is priming. Returns the bytes written.
    fn render(&self, dst: &mut [u8]) -> usize {
        let sample_bytes = usize::from(BYTES_PER_SAMPLE);
        let samples = (dst.len() / sample_bytes).min(self.period);
        let bytes = samples * sample_bytes;
        let mut state = self.lock();
        if !state.primed && state.ring.len() < self.prime_level {
            dst[..bytes].fill(0);
            return bytes;
        }
        let QueueState {
            ring,
            scratch,
            primed,
        } = &mut *state;
        scratch.resize(samples, 0);
        *primed = ring.fill(scratch) == 0;
        for (out, sample) in dst[..bytes]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(scratch.iter())
        {
            *out = sample.to_le_bytes();
        }
        bytes
    }
}

fn connect_mic(
    mainloop: &pw::main_loop::MainLoopRc,
    core: pw::core::CoreRc,
    queue: Arc<MicQueue>,
    preset: &codec::AudioPreset,
) -> Result<StreamGuard<()>> {
    // No AUTOCONNECT: the session manager would link this source straight to
    // the speakers. It is a device for applications to record from.
    let props = properties! {
        *pw::keys::MEDIA_TYPE => "Audio",
        *pw::keys::MEDIA_CLASS => "Audio/Source",
        *pw::keys::NODE_NAME => "uds_mic",
        *pw::keys::NODE_DESCRIPTION => "UDS Mic",
        *pw::keys::NODE_LATENCY => format!("{}/{}", preset.frame_samples(), preset.sample_rate),
    };
    let stream = pw::stream::StreamRc::new(core, "UDS Mic", props)
        .context("cannot create the PipeWire mic stream")?;
    let quit_on_loss = quit_when_lost(mainloop);
    let state_queue = Arc::clone(&queue);
    let listener = stream
        .add_local_listener()
        .state_changed(move |stream, data, old, new| {
            if matches!(new, pw::stream::StreamState::Streaming) {
                state_queue.reset();
            }
            quit_on_loss(stream, data, old, new);
        })
        .process(move |stream, ()| on_mic_buffer(stream, &queue))
        .register()
        .context("cannot register the PipeWire mic listener")?;
    let format = s16_format_pod(preset.sample_rate, preset.channels)?;
    let mut params = [Pod::from_bytes(&format).context("invalid mic format pod")?];
    stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .context("cannot connect the PipeWire mic stream")?;
    Ok(StreamGuard {
        _stream: stream,
        _listener: listener,
    })
}

fn on_mic_buffer(stream: &pw::stream::Stream, queue: &MicQueue) {
    let Some(mut buffer) = stream.dequeue_buffer() else {
        return;
    };
    let Some(plane) = buffer.datas_mut().first_mut() else {
        return;
    };
    let written = plane.data().map_or(0, |dst| queue.render(dst));
    let chunk = plane.chunk_mut();
    *chunk.offset_mut() = 0;
    *chunk.stride_mut() = i32::from(BYTES_PER_SAMPLE);
    *chunk.size_mut() = u32::try_from(written).unwrap_or(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue() -> MicQueue {
        MicQueue::new(48_000)
    }

    fn samples(bytes: &[u8]) -> Vec<i16> {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| i16::from_le_bytes(*b))
            .collect()
    }

    #[test]
    fn plays_silence_until_primed_then_queued_audio() {
        let q = queue();
        let mut dst = vec![0xAAu8; 960 * 2];
        q.push(&[5; 960]);
        assert_eq!(q.render(&mut dst), 1920);
        assert!(samples(&dst).iter().all(|&s| s == 0), "20 ms < prime level");
        q.push(&[5; 960]);
        q.render(&mut dst);
        assert!(samples(&dst).iter().all(|&s| s == 5));
    }

    #[test]
    fn renders_at_most_one_period_per_call() {
        let q = queue();
        q.push(&[3; 4800]);
        let mut dst = vec![0u8; 8192 * 2];
        assert_eq!(q.render(&mut dst), 960 * 2);
    }

    #[test]
    fn running_dry_reprimes_before_playing_again() {
        let q = queue();
        q.push(&[1; 1920]);
        let mut dst = vec![0u8; 960 * 2];
        q.render(&mut dst);
        q.render(&mut dst);
        q.push(&[2; 100]);
        q.render(&mut dst);
        let out = samples(&dst);
        assert!(out[..100].iter().all(|&s| s == 2) && out[100..].iter().all(|&s| s == 0));
        q.push(&[4; 960]);
        q.render(&mut dst);
        assert!(samples(&dst).iter().all(|&s| s == 0), "re-priming");
    }

    #[test]
    fn overflow_drops_the_oldest_samples_without_blocking() {
        let q = queue();
        let capacity = 48 * QUEUE_MS;
        for i in 0..20 {
            q.push(&[i; 960]);
        }
        assert_eq!(q.dropped_samples(), (20 * 960 - capacity) as u64);
        let mut dst = vec![0u8; 960 * 2];
        q.render(&mut dst);
        assert!(samples(&dst).iter().all(|&s| s == 10), "oldest frames gone");
    }

    #[test]
    fn odd_and_tiny_buffers_never_panic() {
        let q = queue();
        q.push(&[9; 4000]);
        for len in [0usize, 1, 3, 1921] {
            let mut dst = vec![0u8; len];
            assert_eq!(q.render(&mut dst), len / 2 * 2);
        }
        q.push(&[]);
    }

    #[test]
    fn reset_discards_the_backlog() {
        let q = queue();
        q.push(&[8; 4000]);
        q.reset();
        let mut dst = vec![0u8; 960 * 2];
        q.render(&mut dst);
        assert!(samples(&dst).iter().all(|&s| s == 0));
    }

    #[test]
    fn a_running_node_takes_client_audio() {
        let mut node = NodeWatch::new(Arc::new(AtomicBool::new(true)));
        assert!(node.is_alive());
        assert!(!node.loss_reported);
    }

    #[test]
    fn a_stopped_node_is_reported_once_and_stays_stopped() {
        let running = Arc::new(AtomicBool::new(true));
        let mut node = NodeWatch::new(Arc::clone(&running));
        running.store(false, Ordering::Relaxed);

        assert!(!node.is_alive());
        assert!(node.loss_reported);
        assert!(!node.is_alive());
    }
}
