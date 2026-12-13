// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! PipeWire consumer of the portal's screen stream. It runs its own main loop
//! on a thread and publishes every buffer as a full-frame BGRA image.

use std::os::fd::OwnedFd;
use std::sync::Once;
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use pipewire as pw;
use pw::{properties::properties, spa};
use spa::pod::Pod;
use tracing::{debug, warn};

use super::frame_slot::FrameSlot;
use super::pixels::{self, PixelFormat};
use super::portal::PortalStream;
use crate::capture::{CapturedFrame, Rect};

const FALLBACK_SIZE: (u32, u32) = (1920, 1080);
const MAX_SIZE: u32 = 16384;

pub(crate) static PIPEWIRE_INIT: Once = Once::new();

/// A running PipeWire consumer. Dropping it stops the loop and joins the thread.
pub struct PipeWireCapture {
    quit: pw::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl PipeWireCapture {
    /// Connects over the portal's PipeWire remote and publishes frames to `slot`.
    /// The slot is closed when the stream ends for any reason.
    pub fn start(remote: OwnedFd, stream: PortalStream, slot: FrameSlot) -> Result<Self> {
        Self::spawn(CoreSetup::RemoteFd(remote), stream, slot)
    }

    /// Connects to the user's PipeWire daemon and consumes `node_id` from it.
    /// The compositor streams that announce their node directly (KWin's
    /// zkde_screencast) need no portal remote; the daemon socket the
    /// `XDG_RUNTIME_DIR` points at is enough.
    pub fn start_daemon(node_id: u32, slot: FrameSlot) -> Result<Self> {
        Self::spawn(
            CoreSetup::Daemon,
            PortalStream {
                node_id,
                serial: None,
                size: (0, 0),
            },
            slot,
        )
    }

    fn spawn(setup: CoreSetup, stream: PortalStream, slot: FrameSlot) -> Result<Self> {
        PIPEWIRE_INIT.call_once(pw::init);
        let (quit, quit_rx) = pw::channel::channel();
        let thread = thread::Builder::new()
            .name("udsrp-pipewire".to_owned())
            .spawn(move || {
                if let Err(e) = run(setup, stream, &slot, quit_rx) {
                    warn!(error = %e, "PipeWire screen capture stopped");
                }
                slot.close();
            })
            .context("cannot start the PipeWire thread")?;
        Ok(Self {
            quit,
            thread: Some(thread),
        })
    }
}

impl Drop for PipeWireCapture {
    fn drop(&mut self) {
        let _ = self.quit.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct StreamData {
    format: spa::param::video::VideoInfoRaw,
    slot: FrameSlot,
    warned_dma_buf: bool,
}

/// How the PipeWire core is reached: over the portal's remote, or over the
/// user's own daemon socket.
enum CoreSetup {
    RemoteFd(OwnedFd),
    Daemon,
}

fn run(
    setup: CoreSetup,
    stream: PortalStream,
    slot: &FrameSlot,
    quit: pw::channel::Receiver<()>,
) -> Result<()> {
    let mainloop = pw::main_loop::MainLoopRc::new(None).context("PipeWire main loop")?;
    let context = pw::context::ContextRc::new(&mainloop, None).context("PipeWire context")?;
    let core = match setup {
        CoreSetup::RemoteFd(remote) => context
            .connect_fd_rc(remote, None)
            .context("cannot connect to the portal's PipeWire remote")?,
        CoreSetup::Daemon => context
            .connect_rc(None)
            .context("cannot connect to the user's PipeWire daemon")?,
    };
    let _quit_watch = quit.attach(mainloop.loop_(), {
        let mainloop = mainloop.clone();
        move |()| mainloop.quit()
    });

    let mut props = properties! {
        *pw::keys::MEDIA_TYPE => "Video",
        *pw::keys::MEDIA_CATEGORY => "Capture",
        *pw::keys::MEDIA_ROLE => "Screen",
    };
    let target_node = match stream.serial {
        Some(serial) => {
            props.insert(*pw::keys::TARGET_OBJECT, serial.to_string());
            None
        }
        None => Some(stream.node_id),
    };

    let pipewire_stream = pw::stream::StreamRc::new(core, "udsrp-screen", props)
        .context("cannot create the PipeWire stream")?;
    let data = StreamData {
        format: spa::param::video::VideoInfoRaw::default(),
        slot: slot.clone(),
        warned_dma_buf: false,
    };
    let stream_quit = mainloop.clone();
    let _listener = pipewire_stream
        .add_local_listener_with_user_data(data)
        .state_changed(move |_, _, old, new| {
            debug!(?old, ?new, "screen stream state");
            let lost = match new {
                pw::stream::StreamState::Error(message) => {
                    warn!(%message, "PipeWire stream error; ending the screen capture");
                    true
                }
                pw::stream::StreamState::Unconnected => {
                    let was_streaming = matches!(
                        old,
                        pw::stream::StreamState::Paused | pw::stream::StreamState::Streaming
                    );
                    if was_streaming {
                        warn!("PipeWire stream disconnected; ending the screen capture");
                    }
                    was_streaming
                }
                _ => false,
            };
            if lost {
                stream_quit.quit();
            }
        })
        .param_changed(on_param)
        .process(on_buffer)
        .register()
        .context("cannot register the PipeWire stream listener")?;

    let default_size = match stream.size {
        (0, 0) => FALLBACK_SIZE,
        size => size,
    };
    let format = format_pod(default_size)?;
    let mut params = [Pod::from_bytes(&format).context("invalid format pod")?];
    pipewire_stream
        .connect(
            spa::utils::Direction::Input,
            target_node,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::NO_CONVERT,
            &mut params,
        )
        .context("cannot connect the PipeWire stream")?;

    mainloop.run();
    Ok(())
}

/// Offers BGRx, BGRA, RGBx and RGBA at any size up to `MAX_SIZE`, defaulting to
/// the portal's logical size. No DMA-BUF modifier is offered, so buffers come
/// in CPU-readable memory.
fn format_pod(default_size: (u32, u32)) -> Result<Vec<u8>> {
    let (width, height) = default_size;
    let object = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamFormat,
        spa::param::ParamType::EnumFormat,
        spa::pod::property!(
            spa::param::format::FormatProperties::MediaType,
            Id,
            spa::param::format::MediaType::Video
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::MediaSubtype,
            Id,
            spa::param::format::MediaSubtype::Raw
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoFormat,
            Choice,
            Enum,
            Id,
            spa::param::video::VideoFormat::BGRx,
            spa::param::video::VideoFormat::BGRx,
            spa::param::video::VideoFormat::BGRA,
            spa::param::video::VideoFormat::RGBx,
            spa::param::video::VideoFormat::RGBA,
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoSize,
            Choice,
            Range,
            Rectangle,
            spa::utils::Rectangle { width, height },
            spa::utils::Rectangle {
                width: 1,
                height: 1
            },
            spa::utils::Rectangle {
                width: MAX_SIZE,
                height: MAX_SIZE
            }
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            spa::utils::Fraction { num: 60, denom: 1 },
            spa::utils::Fraction { num: 0, denom: 1 },
            spa::utils::Fraction { num: 240, denom: 1 }
        ),
    );
    serialize_object(object)
}

/// Buffers param for shared memory of `size` bytes with `stride` bytes per row.
/// Sizes are required: without them PipeWire hands out zero-sized buffers.
fn cpu_buffers_pod(stride: i32, size: i32) -> Result<Vec<u8>> {
    serialize_object(spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamBuffers.as_raw(),
        id: spa::param::ParamType::Buffers.as_raw(),
        properties: vec![
            spa::pod::Property::new(spa::sys::SPA_PARAM_BUFFERS_buffers, spa::pod::Value::Int(4)),
            spa::pod::Property::new(spa::sys::SPA_PARAM_BUFFERS_blocks, spa::pod::Value::Int(1)),
            spa::pod::Property::new(spa::sys::SPA_PARAM_BUFFERS_size, spa::pod::Value::Int(size)),
            spa::pod::Property::new(
                spa::sys::SPA_PARAM_BUFFERS_stride,
                spa::pod::Value::Int(stride),
            ),
            cpu_data_types_property()?,
        ],
    })
}

/// The `dataType` property of a Buffers param, limited to `MemPtr` and `MemFd`.
fn cpu_data_types_property() -> Result<spa::pod::Property> {
    let mask =
        i32::try_from((1u32 << spa::sys::SPA_DATA_MemPtr) | (1u32 << spa::sys::SPA_DATA_MemFd))?;
    let data_types = spa::utils::Choice(
        spa::utils::ChoiceFlags::empty(),
        spa::utils::ChoiceEnum::Flags {
            default: mask,
            flags: vec![mask],
        },
    );
    Ok(spa::pod::Property::new(
        spa::sys::SPA_PARAM_BUFFERS_dataType,
        spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(data_types)),
    ))
}

/// Asks the producer for CPU-readable buffers sized for the negotiated frame.
/// A DMA-BUF buffer would otherwise come back unmapped and unusable here.
fn request_cpu_buffers(stream: &pw::stream::Stream, width: u32, height: u32) -> Result<()> {
    let stride = i32::try_from(width.checked_mul(4).context("frame too wide")?)?;
    let size = stride
        .checked_mul(i32::try_from(height)?)
        .context("frame too large")?;
    let bytes = cpu_buffers_pod(stride, size)?;
    let mut params = [Pod::from_bytes(&bytes).context("invalid buffers pod")?];
    stream
        .update_params(&mut params)
        .context("cannot update the buffer parameters")
}

fn serialize_object(object: spa::pod::Object) -> Result<Vec<u8>> {
    let bytes = spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(object),
    )
    .context("cannot serialize a pod")?
    .0
    .into_inner();
    Ok(bytes)
}

fn on_param(stream: &pw::stream::Stream, data: &mut StreamData, id: u32, param: Option<&Pod>) {
    let Some(param) = param else {
        return;
    };
    if id != spa::param::ParamType::Format.as_raw() {
        return;
    }
    let Ok((media_type, media_subtype)) = spa::param::format_utils::parse_format(param) else {
        return;
    };
    if media_type != spa::param::format::MediaType::Video
        || media_subtype != spa::param::format::MediaSubtype::Raw
    {
        return;
    }
    if let Err(e) = data.format.parse(param) {
        warn!(error = ?e, "cannot parse the negotiated video format");
        return;
    }
    let size = data.format.size();
    debug!(
        width = size.width,
        height = size.height,
        "screen stream format negotiated"
    );
    data.slot.set_geometry(size.width, size.height);
    if let Err(e) = request_cpu_buffers(stream, size.width, size.height) {
        warn!(error = %e, "cannot request CPU-readable screen buffers");
    }
}

fn on_buffer(stream: &pw::stream::Stream, data: &mut StreamData) {
    let Some(mut buffer) = stream.dequeue_buffer() else {
        return;
    };
    let size = data.format.size();
    let (width, height) = (size.width, size.height);
    if width == 0 || height == 0 {
        return;
    }
    let Some(format) = pixel_format(data.format.format()) else {
        return;
    };
    let Some(plane) = buffer.datas_mut().first_mut() else {
        return;
    };
    let (offset, stride) = {
        let chunk = plane.chunk();
        // Mutter queues cursor-only frames with an empty CORRUPTED chunk whose
        // pixels are the stale content of the recycled buffer; publishing them
        // shows old frames (the whole screen steps back in time). Skip them,
        // like OBS does, and keep the last good frame on screen.
        if chunk.size() == 0 || chunk.flags().contains(spa::buffer::ChunkFlags::CORRUPTED) {
            return;
        }
        (chunk.offset(), chunk.stride())
    };
    let Some(bytes) = plane.data() else {
        if !data.warned_dma_buf {
            warn!(
                "the compositor sent a buffer without CPU mapping; only shared memory is supported"
            );
            data.warned_dma_buf = true;
        }
        return;
    };
    let Ok(row_bytes) = usize::try_from(width).map(|w| w * 4) else {
        return;
    };
    let stride = usize::try_from(stride)
        .ok()
        .filter(|s| *s >= row_bytes)
        .unwrap_or(row_bytes);
    let Some(src) = usize::try_from(offset).ok().and_then(|o| bytes.get(o..)) else {
        return;
    };
    match pixels::to_bgra(format, width, height, stride, src) {
        Ok(pixels) => data.slot.publish(full_frame(width, height, pixels)),
        Err(e) => warn!(error = %e, "dropping a malformed screen buffer"),
    }
}

fn full_frame(width: u32, height: u32, data: Vec<u8>) -> CapturedFrame {
    let right = i32::try_from(width).unwrap_or(i32::MAX);
    let bottom = i32::try_from(height).unwrap_or(i32::MAX);
    CapturedFrame {
        width,
        height,
        stride: usize::try_from(width).unwrap_or(0) * 4,
        data,
        dirty_rects: vec![Rect {
            left: 0,
            top: 0,
            right,
            bottom,
        }],
    }
}

fn pixel_format(format: spa::param::video::VideoFormat) -> Option<PixelFormat> {
    use spa::param::video::VideoFormat;
    if format == VideoFormat::BGRx {
        Some(PixelFormat::Bgrx)
    } else if format == VideoFormat::BGRA {
        Some(PixelFormat::Bgra)
    } else if format == VideoFormat::RGBx {
        Some(PixelFormat::Rgbx)
    } else if format == VideoFormat::RGBA {
        Some(PixelFormat::Rgba)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::PipeWireCapture;
    use crate::wayland::frame_slot::FrameSlot;
    use crate::wayland::portal::PortalStream;

    /// Reads BGRA frames from a video source already running on the local
    /// PipeWire daemon. Start one, find its node id and pass it in the env var:
    ///
    /// ```text
    /// gst-launch-1.0 videotestsrc ! video/x-raw,format=BGRx,width=640,height=480 ! pipewiresink
    /// pw-cli ls Node        # find the node id of the pipewiresink source
    /// UDSRP_TEST_NODE=<id> cargo test -p server --features wayland -- --ignored
    /// ```
    #[test]
    #[ignore = "needs a PipeWire video source named by UDSRP_TEST_NODE"]
    fn consumer_delivers_bgra_frames_from_a_pipewire_source() {
        let node_id: u32 = std::env::var("UDSRP_TEST_NODE")
            .expect("set UDSRP_TEST_NODE to the node id of a PipeWire video source")
            .parse()
            .expect("UDSRP_TEST_NODE is not a node id");
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR is not set");
        let socket = UnixStream::connect(format!("{runtime_dir}/pipewire-0"))
            .expect("cannot connect to the PipeWire socket");
        let slot = FrameSlot::new();
        let stream = PortalStream {
            node_id,
            serial: None,
            size: (0, 0),
        };
        let capture = PipeWireCapture::start(OwnedFd::from(socket), stream, slot.clone())
            .expect("cannot start the consumer");

        let frame = slot
            .take(Duration::from_secs(10))
            .expect("the stream closed")
            .expect("no frame within 10 s");
        assert!(frame.width > 0 && frame.height > 0);
        assert_eq!(
            frame.data.len(),
            usize::try_from(frame.width * frame.height * 4).unwrap()
        );
        assert!(
            frame.data.chunks_exact(4).all(|pixel| pixel[3] == 0xFF),
            "BGRx sources must come out with opaque alpha"
        );
        drop(capture);
    }
}
