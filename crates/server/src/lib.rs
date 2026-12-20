// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! # server
//!
//! Server side of the remote desktop protocol.
//!
//! Screen capture and input injection live behind a platform trait
//! (`FrameSource` in `capture`), so the session core stays portable. The
//! reference implementation is Windows (Desktop Duplication API + `SendInput`),
//! behind the `windows-capture` feature; Linux/macOS may be added in the
//! future without touching the core.

pub mod audio;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod audio_endpoint;
#[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
pub mod audio_pipewire;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod audio_uds;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod audio_wasapi;
pub mod cam;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod cam_vcam;
pub mod capture;
pub mod clipboard;
#[cfg(target_os = "linux")]
pub mod cups_backend;
pub mod display_mode;
pub use server_config as config;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod dxgi;
pub mod fps;
#[cfg(any(
    all(windows, feature = "windows-capture"),
    all(target_os = "linux", feature = "wayland-headless")
))]
pub mod handoff;
pub mod input;
#[cfg(target_os = "linux")]
pub mod keymap;
pub mod mic;
#[cfg(all(target_os = "linux", any(feature = "wayland", feature = "x11")))]
pub mod mic_pipewire;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod mic_uds;
pub mod pacer;
#[cfg(target_os = "linux")]
pub(crate) mod pointer;
pub mod printer;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod secure_helper;
pub mod secure_pipe;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod secure_probe;
pub(crate) mod secure_sanitize;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod secure_watch;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod session_mutex;
pub mod sessionfx;
pub mod smartcard;
#[cfg(all(windows, feature = "windows-capture"))]
pub mod smartcard_pipe;
#[cfg(target_os = "linux")]
pub mod smartcard_socket;
pub mod storage;
pub mod synthetic;
#[cfg(all(target_os = "linux", feature = "wayland"))]
pub mod wayland;
#[cfg(all(target_os = "linux", feature = "x11"))]
pub mod x11;
