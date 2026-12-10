// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Single-slot handoff between the PipeWire thread and the session loop: the
//! newest frame replaces an untaken one, so a slow encoder never queues stale
//! desktop images.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::capture::CapturedFrame;

/// The producer has stopped; no further frames will arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotClosed;

#[derive(Default)]
struct State {
    frame: Option<CapturedFrame>,
    geometry: Option<(u32, u32)>,
    closed: bool,
}

/// Shared latest-frame slot; clones refer to the same slot.
#[derive(Clone, Default)]
pub struct FrameSlot {
    shared: Arc<(Mutex<State>, Condvar)>,
}

impl FrameSlot {
    /// An empty slot whose producer is still running.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores `frame` as the newest one, replacing an untaken predecessor.
    pub fn publish(&self, frame: CapturedFrame) {
        let (state, ready) = &*self.shared;
        lock(state).frame = Some(frame);
        ready.notify_all();
    }

    /// Records the stream's negotiated pixel size, which is known before the
    /// first frame and may never be followed by one on an idle desktop.
    pub fn set_geometry(&self, width: u32, height: u32) {
        let (state, ready) = &*self.shared;
        lock(state).geometry = Some((width, height));
        ready.notify_all();
    }

    /// The negotiated pixel size, if the stream has negotiated one.
    pub fn geometry(&self) -> Option<(u32, u32)> {
        let (state, _) = &*self.shared;
        lock(state).geometry
    }

    /// Waits up to `timeout` for the negotiated size. `None` on timeout, or
    /// when the producer stops before negotiating.
    pub fn wait_geometry(&self, timeout: Duration) -> Option<(u32, u32)> {
        let (state, ready) = &*self.shared;
        let (guard, _) = ready
            .wait_timeout_while(lock(state), timeout, |s| s.geometry.is_none() && !s.closed)
            .unwrap_or_else(PoisonError::into_inner);
        guard.geometry
    }

    /// Marks the producer as stopped and wakes a waiting taker.
    pub fn close(&self) {
        let (state, ready) = &*self.shared;
        lock(state).closed = true;
        ready.notify_all();
    }

    /// Takes the newest untaken frame, waiting up to `timeout` for one.
    ///
    /// `Ok(None)` means the timeout passed with nothing new. A frame published
    /// before `close` is still delivered; `Err(SlotClosed)` follows it.
    pub fn take(&self, timeout: Duration) -> Result<Option<CapturedFrame>, SlotClosed> {
        let (state, ready) = &*self.shared;
        let (mut guard, _) = ready
            .wait_timeout_while(lock(state), timeout, |s| s.frame.is_none() && !s.closed)
            .unwrap_or_else(PoisonError::into_inner);
        match guard.frame.take() {
            Some(frame) => Ok(Some(frame)),
            None if guard.closed => Err(SlotClosed),
            None => Ok(None),
        }
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use super::{FrameSlot, SlotClosed};
    use crate::capture::{CapturedFrame, Rect};

    /// The tag of a taken frame, so results compare without `CapturedFrame: PartialEq`.
    fn tag_of(taken: Result<Option<CapturedFrame>, SlotClosed>) -> Result<Option<u8>, SlotClosed> {
        taken.map(|frame| frame.map(|f| f.data[0]))
    }

    fn frame(tag: u8) -> CapturedFrame {
        CapturedFrame {
            width: 1,
            height: 1,
            stride: 4,
            data: vec![tag; 4],
            dirty_rects: vec![Rect {
                left: 0,
                top: 0,
                right: 1,
                bottom: 1,
            }],
        }
    }

    #[test]
    fn geometry_is_delivered_without_any_frame() {
        let slot = FrameSlot::new();
        slot.set_geometry(1920, 1080);
        assert_eq!(
            slot.wait_geometry(Duration::from_millis(10)),
            Some((1920, 1080))
        );
        assert_eq!(tag_of(slot.take(Duration::from_millis(10))), Ok(None));
    }

    #[test]
    fn geometry_wait_times_out_when_never_negotiated() {
        let slot = FrameSlot::new();
        assert_eq!(slot.wait_geometry(Duration::from_millis(10)), None);
    }

    #[test]
    fn take_times_out_when_nothing_was_published() {
        let slot = FrameSlot::new();
        assert_eq!(tag_of(slot.take(Duration::from_millis(10))), Ok(None));
    }

    #[test]
    fn newest_frame_replaces_an_untaken_one() {
        let slot = FrameSlot::new();
        slot.publish(frame(1));
        slot.publish(frame(2));
        assert_eq!(tag_of(slot.take(Duration::from_millis(10))), Ok(Some(2)));
        assert_eq!(tag_of(slot.take(Duration::from_millis(10))), Ok(None));
    }

    #[test]
    fn publish_wakes_a_waiting_taker() {
        let slot = FrameSlot::new();
        let producer = slot.clone();
        let handle = thread::spawn(move || producer.publish(frame(7)));
        let taken = tag_of(slot.take(Duration::from_secs(5)));
        handle.join().unwrap();
        assert_eq!(taken, Ok(Some(7)));
    }

    #[test]
    fn close_wakes_a_waiting_taker_with_an_error() {
        let slot = FrameSlot::new();
        let producer = slot.clone();
        let handle = thread::spawn(move || producer.close());
        let taken = tag_of(slot.take(Duration::from_secs(5)));
        handle.join().unwrap();
        assert_eq!(taken, Err(SlotClosed));
    }

    #[test]
    fn frame_published_before_close_is_still_delivered() {
        let slot = FrameSlot::new();
        slot.publish(frame(3));
        slot.close();
        assert_eq!(tag_of(slot.take(Duration::from_millis(10))), Ok(Some(3)));
        assert_eq!(
            tag_of(slot.take(Duration::from_millis(10))),
            Err(SlotClosed)
        );
    }
}
