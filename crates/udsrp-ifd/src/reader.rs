// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! Session connection and card state for one virtual reader.

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use udsscard_proto::{
    CMD_EJECT_CARD, CMD_INJECT_CARD, IO_RESP_ERROR_UNIX, IO_RESP_OK_UNIX, IO_TRANSMIT, read_frame,
    write_frame,
};

use crate::ffi::{
    DWORD, IFD_COMMUNICATION_ERROR, IFD_ICC_NOT_PRESENT, IFD_NOT_SUPPORTED, IFD_POWER_DOWN,
    IFD_POWER_UP, IFD_RESET, IFD_RESPONSE_TIMEOUT, MAX_ATR_SIZE, RESPONSECODE,
};
use crate::rc;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const TRANSMIT_TIMEOUT: Duration = Duration::from_secs(125);
const SCARD_E_UNEXPECTED: u32 = 0x8010_001F;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Default)]
struct CardState {
    present: bool,
    atr: Vec<u8>,
    awaiting_response: bool,
    response: Option<Result<Vec<u8>, u32>>,
}

struct Shared {
    state: Mutex<CardState>,
    changed: Condvar,
    writer: Mutex<Option<UnixStream>>,
    transmit_lock: Mutex<()>,
    stop: AtomicBool,
}

impl Shared {
    fn fail_pending(&self, state: &mut CardState) {
        if state.awaiting_response {
            state.awaiting_response = false;
            state.response = Some(Err(SCARD_E_UNEXPECTED));
            self.changed.notify_all();
        }
    }

    fn disconnect(&self) {
        if let Some(stream) = lock(&self.writer).take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let mut state = lock(&self.state);
        state.present = false;
        state.atr.clear();
        self.fail_pending(&mut state);
    }
}

/// A running reader worker. PC/SC calls never perform connection attempts.
pub(crate) struct Reader {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Reader {
    pub(crate) fn spawn(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let shared = Arc::new(Shared {
            state: Mutex::new(CardState::default()),
            changed: Condvar::new(),
            writer: Mutex::new(None),
            transmit_lock: Mutex::new(()),
            stop: AtomicBool::new(false),
        });
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("udsrp-ifd".to_string())
            .spawn(move || run(&worker_shared, &path))?;
        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    pub(crate) fn is_present(&self) -> bool {
        lock(&self.shared.state).present
    }

    pub(crate) fn atr(&self) -> Option<Vec<u8>> {
        let state = lock(&self.shared.state);
        state.present.then(|| state.atr.clone())
    }

    #[cfg(test)]
    fn is_connected(&self) -> bool {
        lock(&self.shared.writer).is_some()
    }

    pub(crate) fn power(&self, action: DWORD) -> Result<Option<Vec<u8>>, RESPONSECODE> {
        let state = lock(&self.shared.state);
        if !state.present {
            return Err(rc(IFD_ICC_NOT_PRESENT));
        }
        if action == IFD_POWER_DOWN.into() {
            return Ok(None);
        }
        if action == IFD_POWER_UP.into() || action == IFD_RESET.into() {
            return Ok(Some(state.atr.clone()));
        }
        Err(rc(IFD_NOT_SUPPORTED))
    }

    pub(crate) fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, RESPONSECODE> {
        let _serial = lock(&self.shared.transmit_lock);
        {
            let mut state = lock(&self.shared.state);
            if !state.present {
                return Err(rc(IFD_ICC_NOT_PRESENT));
            }
            if state.awaiting_response {
                return Err(rc(IFD_COMMUNICATION_ERROR));
            }
            state.awaiting_response = true;
            state.response = None;
        }

        let write_result = {
            let mut writer = lock(&self.shared.writer);
            match writer.as_mut() {
                Some(stream) => write_frame(stream, IO_TRANSMIT, apdu),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "no session")),
            }
        };
        if write_result.is_err() {
            self.shutdown();
            return Err(rc(IFD_COMMUNICATION_ERROR));
        }

        let deadline = Instant::now() + TRANSMIT_TIMEOUT;
        let mut state = lock(&self.shared.state);
        while state.awaiting_response {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.awaiting_response = false;
                return Err(rc(IFD_RESPONSE_TIMEOUT));
            }
            let (next, timeout) = self
                .shared
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = next;
            if timeout.timed_out() && state.awaiting_response {
                state.awaiting_response = false;
                return Err(rc(IFD_RESPONSE_TIMEOUT));
            }
        }
        match state.response.take() {
            Some(Ok(response)) => Ok(response),
            Some(Err(_)) | None => Err(rc(IFD_COMMUNICATION_ERROR)),
        }
    }

    pub(crate) fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.disconnect();
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(worker) = lock(&self.worker).take() {
            let _ = worker.join();
        }
    }
}

fn run(shared: &Arc<Shared>, path: &std::path::Path) {
    while !shared.stop.load(Ordering::Acquire) {
        if let Ok(mut stream) = UnixStream::connect(path)
            && let Ok(writer) = stream.try_clone()
        {
            *lock(&shared.writer) = Some(writer);
            while let Ok((tag, payload)) = read_frame(&mut stream) {
                if handle_frame(shared, tag, payload).is_err() {
                    break;
                }
            }
        }
        shared.disconnect();
        if !shared.stop.load(Ordering::Acquire) {
            thread::sleep(RECONNECT_DELAY);
        }
    }
}

fn invalid_frame(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn handle_frame(shared: &Shared, tag: u8, payload: Vec<u8>) -> io::Result<()> {
    match tag {
        CMD_INJECT_CARD => {
            if payload.len() < 2 || payload.len() > MAX_ATR_SIZE as usize {
                return Err(invalid_frame("invalid ATR"));
            }
            let mut state = lock(&shared.state);
            shared.fail_pending(&mut state);
            state.atr = payload;
            state.present = true;
            crate::debug("card inserted");
            shared.changed.notify_all();
            Ok(())
        }
        CMD_EJECT_CARD => {
            if !payload.is_empty() {
                return Err(invalid_frame("eject with payload"));
            }
            let mut state = lock(&shared.state);
            state.present = false;
            state.atr.clear();
            crate::debug("card ejected");
            shared.fail_pending(&mut state);
            Ok(())
        }
        IO_RESP_OK_UNIX | IO_RESP_ERROR_UNIX => {
            if tag == IO_RESP_OK_UNIX && payload.len() < 2 {
                return Err(invalid_frame("short APDU response"));
            }
            let response = if tag == IO_RESP_OK_UNIX {
                Ok(payload)
            } else {
                let code = u32::from_le_bytes(
                    payload
                        .as_slice()
                        .try_into()
                        .map_err(|_| invalid_frame("invalid smartcard error"))?,
                );
                Err(code)
            };
            let mut state = lock(&shared.state);
            if !state.awaiting_response {
                return Err(invalid_frame("unsolicited APDU response"));
            }
            state.response = Some(response);
            state.awaiting_response = false;
            shared.changed.notify_all();
            Ok(())
        }
        _ => Err(invalid_frame("unknown frame tag")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{IFD_COMMUNICATION_ERROR, IFD_ICC_NOT_PRESENT, IFD_POWER_UP};
    use crate::rc;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};
    use udsscard_proto::{
        CMD_EJECT_CARD, CMD_INJECT_CARD, IO_RESP_ERROR_UNIX, IO_RESP_OK_UNIX, IO_TRANSMIT,
        MAX_PAYLOAD, read_frame, write_frame,
    };

    const ATR: &[u8] = &[0x3B, 0x85, 0x80, 0x01, 0x55, 0x44, 0x53, 0x00];

    fn listener() -> (tempfile::TempDir, PathBuf, UnixListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reader.sock");
        let listener = UnixListener::bind(&path).unwrap();
        (dir, path, listener)
    }

    fn wait_for(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !condition() {
            assert!(Instant::now() < deadline, "condition timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn no_server_means_no_card_and_no_wait() {
        let dir = tempfile::tempdir().unwrap();
        let reader = Reader::spawn(dir.path().join("absent.sock")).unwrap();
        assert!(!reader.is_present());
        assert_eq!(reader.transmit(&[0x00]), Err(rc(IFD_ICC_NOT_PRESENT)));
    }

    #[test]
    fn injected_card_exposes_atr_and_exchanges_an_apdu() {
        let (_dir, path, listener) = listener();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write_frame(&mut stream, CMD_INJECT_CARD, ATR).unwrap();
            let (tag, apdu) = read_frame(&mut stream).unwrap();
            assert_eq!(tag, IO_TRANSMIT);
            assert_eq!(apdu, [0x00, 0xA4, 0x04, 0x00]);
            write_frame(&mut stream, IO_RESP_OK_UNIX, &[0x90, 0x00]).unwrap();
        });
        let reader = Reader::spawn(path).unwrap();
        wait_for(|| reader.is_present());
        assert_eq!(reader.power(IFD_POWER_UP.into()), Ok(Some(ATR.to_vec())));
        assert_eq!(
            reader.transmit(&[0x00, 0xA4, 0x04, 0x00]),
            Ok(vec![0x90, 0x00])
        );
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn eject_removes_the_card() {
        let (_dir, path, listener) = listener();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (eject_tx, eject_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write_frame(&mut stream, CMD_INJECT_CARD, ATR).unwrap();
            ready_tx.send(()).unwrap();
            eject_rx.recv().unwrap();
            write_frame(&mut stream, CMD_EJECT_CARD, &[]).unwrap();
            thread::sleep(Duration::from_millis(100));
        });
        let reader = Reader::spawn(path).unwrap();
        wait_for(|| reader.is_present());
        ready_rx.recv().unwrap();
        eject_tx.send(()).unwrap();
        wait_for(|| !reader.is_present());
        assert_eq!(
            reader.power(IFD_POWER_UP.into()),
            Err(rc(IFD_ICC_NOT_PRESENT))
        );
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn card_can_be_reinjected_on_the_same_connection() {
        let (_dir, path, listener) = listener();
        let (command_tx, command_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write_frame(&mut stream, CMD_INJECT_CARD, ATR).unwrap();
            for command in command_rx.into_iter().take(2) {
                let tag = if command == "inject" {
                    CMD_INJECT_CARD
                } else {
                    CMD_EJECT_CARD
                };
                write_frame(
                    &mut stream,
                    tag,
                    if tag == CMD_INJECT_CARD { ATR } else { &[] },
                )
                .unwrap();
                thread::sleep(Duration::from_millis(100));
            }
        });
        let reader = Reader::spawn(path).unwrap();
        wait_for(|| reader.is_present());
        command_tx.send("eject").unwrap();
        wait_for(|| !reader.is_present());
        command_tx.send("inject").unwrap();
        wait_for(|| reader.is_present());
        assert_eq!(reader.power(IFD_POWER_UP.into()), Ok(Some(ATR.to_vec())));
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn malformed_error_response_fails_and_disconnects() {
        let (_dir, path, listener) = listener();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write_frame(&mut stream, CMD_INJECT_CARD, ATR).unwrap();
            read_frame(&mut stream).unwrap();
            write_frame(&mut stream, IO_RESP_ERROR_UNIX, &[1, 2]).unwrap();
            thread::sleep(Duration::from_millis(100));
        });
        let reader = Reader::spawn(path).unwrap();
        wait_for(|| reader.is_present());
        assert_eq!(reader.transmit(&[0x00]), Err(rc(IFD_COMMUNICATION_ERROR)));
        wait_for(|| !reader.is_connected());
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn oversized_frame_is_rejected_without_a_card() {
        let (_dir, path, listener) = listener();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (send_tx, send_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            ready_tx.send(()).unwrap();
            send_rx.recv().unwrap();
            let oversized = u32::try_from(MAX_PAYLOAD + 1).unwrap();
            let mut header = vec![CMD_INJECT_CARD];
            header.extend_from_slice(&oversized.to_le_bytes());
            std::io::Write::write_all(&mut stream, &header).unwrap();
            thread::sleep(Duration::from_millis(100));
        });
        let reader = Reader::spawn(path).unwrap();
        ready_rx.recv().unwrap();
        wait_for(|| reader.is_connected());
        send_tx.send(()).unwrap();
        wait_for(|| !reader.is_connected());
        assert!(!reader.is_present());
        drop(reader);
        server.join().unwrap();
    }

    #[test]
    fn disconnect_cancels_an_inflight_apdu() {
        let (_dir, path, listener) = listener();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            write_frame(&mut stream, CMD_INJECT_CARD, ATR).unwrap();
            read_frame(&mut stream).unwrap();
        });
        let reader = Reader::spawn(path).unwrap();
        wait_for(|| reader.is_present());
        let started = Instant::now();
        assert_eq!(reader.transmit(&[0x00]), Err(rc(IFD_COMMUNICATION_ERROR)));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(reader);
        server.join().unwrap();
    }
}
