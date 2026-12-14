// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! PipeWire consumer of the portal's screen stream. It runs its own main loop
//! on a thread and publishes every buffer as a full-frame BGRA image.

use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result};
use pipewire as pw;
use pw::{properties::properties, spa};
use spa::buffer::meta::{MetaBitmap, MetaCursor};
use spa::param::video::VideoFormat;
use spa::pod::Pod;
use tracing::{debug, warn};

use super::frame_slot::FrameSlot;
use super::pixels::{self, PixelFormat};
use super::portal::PortalStream;
use crate::audio_pipewire::PIPEWIRE_INIT;
use crate::capture::{CapturedCursor, CapturedFrame, CursorUpdate, Rect};

const FALLBACK_SIZE: (u32, u32) = (1920, 1080);
const MAX_SIZE: u32 = 16384;

/// A running PipeWire consumer. Dropping it stops the loop and joins the thread.
pub struct PipeWireCapture {
    quit: pw::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl PipeWireCapture {
    /// Connects over the portal's PipeWire remote and publishes frames to `slot`.
    /// The slot is closed when the stream ends for any reason.
    pub fn start(
        remote: OwnedFd,
        stream: PortalStream,
        slot: FrameSlot,
        cursor: CursorSlot,
    ) -> Result<Self> {
        Self::spawn(CoreSetup::RemoteFd(remote), stream, slot, cursor)
    }

    /// Connects to the user's PipeWire daemon and consumes `node_id` from it.
    /// The compositor streams that announce their node directly (KWin's
    /// zkde_screencast) need no portal remote; the daemon socket the
    /// `XDG_RUNTIME_DIR` points at is enough.
    pub fn start_daemon(node_id: u32, slot: FrameSlot, cursor: CursorSlot) -> Result<Self> {
        Self::spawn(
            CoreSetup::Daemon,
            PortalStream {
                node_id,
                serial: None,
                size: (0, 0),
            },
            slot,
            cursor,
        )
    }

    fn spawn(
        setup: CoreSetup,
        stream: PortalStream,
        slot: FrameSlot,
        cursor: CursorSlot,
    ) -> Result<Self> {
        PIPEWIRE_INIT.call_once(pw::init);
        let (quit, quit_rx) = pw::channel::channel();
        let thread = thread::Builder::new()
            .name("udsrp-pipewire".to_owned())
            .spawn(move || {
                if let Err(e) = run(setup, stream, &slot, &cursor, quit_rx) {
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

/// Cursor metadata handoff between the PipeWire thread and the session loop.
/// Only streams negotiated with a metadata cursor mode (mutter's
/// `cursor-mode=2`) ever publish; every other producer leaves it empty.
#[derive(Clone, Default)]
pub struct CursorSlot {
    shared: Arc<Mutex<CursorSlotState>>,
    /// KWin writes premultiplied RGBA into the bitmap while tagging it as
    /// straight RGBA; mutter's is straight. Set on the daemon (KWin) path.
    premultiplied: bool,
}

#[derive(Default)]
struct CursorSlotState {
    /// Last published visibility, for change detection.
    visible: Option<bool>,
    /// Accumulated update not yet taken by the consumer.
    update: CursorUpdate,
}

impl CursorSlot {
    /// An empty slot whose producer is still running.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty slot for a producer whose cursor bitmaps are premultiplied
    /// (KWin's zkde_screencast writes `Format_RGBA8888_Premultiplied`).
    pub fn new_premultiplied() -> Self {
        Self {
            premultiplied: true,
            ..Self::default()
        }
    }

    /// Feeds the cursor metadata of one stream buffer.
    ///
    /// Mutter reuses cursor id 1 for every update and attaches the sprite
    /// bitmap only when it changes, so the id cannot deduplicate shapes and a
    /// missing bitmap is a position-only update, not a hidden cursor. Id 0
    /// (or an empty bitmap) is the only "cursor hidden" signal.
    pub fn publish(&self, cursor: &MetaCursor) {
        if !cursor.is_valid() || cursor.id() == 0 {
            lock(&self.shared).set_visible(false);
            return;
        }
        match cursor.bitmap() {
            Some(bitmap) => match cursor_shape(cursor, bitmap, self.premultiplied) {
                Some(shape) => lock(&self.shared).apply_shape(shape),
                None => lock(&self.shared).set_visible(false),
            },
            None => lock(&self.shared).set_visible(true),
        }
    }

    /// The accumulated update, when anything changed since the last take.
    pub fn take(&self) -> Option<CursorUpdate> {
        let update = std::mem::take(&mut lock(&self.shared).update);
        (update.visible.is_some() || update.shape.is_some()).then_some(update)
    }
}

impl CursorSlotState {
    /// Records one visibility change.
    fn set_visible(&mut self, visible: bool) {
        if self.visible != Some(visible) {
            self.visible = Some(visible);
            self.update.visible = Some(visible);
        }
    }

    /// Records a new sprite bitmap; a bitmap always means the cursor is shown.
    fn apply_shape(&mut self, shape: CapturedCursor) {
        self.set_visible(true);
        self.update.shape = Some(shape);
    }
}

fn lock(state: &Mutex<CursorSlotState>) -> MutexGuard<'_, CursorSlotState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Largest cursor shape accepted; a metadata glitch must never allocate more.
const MAX_CURSOR_DIM: u32 = 256;

/// Converts the bitmap of one cursor metadata to a wire cursor shape
/// (tightly packed RGBA8). `None` for empty, oversized, or unsupported
/// bitmaps.
fn cursor_shape(
    cursor: &MetaCursor,
    bitmap: &MetaBitmap,
    premultiplied: bool,
) -> Option<CapturedCursor> {
    let size = bitmap.size();
    let (width, height) = (size.width, size.height);
    if width == 0 || height == 0 || width > MAX_CURSOR_DIM || height > MAX_CURSOR_DIM {
        return None;
    }
    let stride = usize::try_from(bitmap.stride()).ok()?;
    let data = bitmap.bitmap_data()?;
    let row = usize::try_from(width).ok()? * 4;
    if stride < row || data.len() < stride * usize::try_from(height - 1).ok()? + row {
        return None;
    }
    let format = bitmap.format();
    let swap_rb = matches!(format, VideoFormat::BGRA | VideoFormat::BGRx);
    let opaque = matches!(format, VideoFormat::BGRx | VideoFormat::RGBx);
    if !swap_rb && !opaque && format != VideoFormat::RGBA {
        return None;
    }
    let mut rgba = Vec::with_capacity(row * usize::try_from(height).ok()?);
    for y in 0..usize::try_from(height).ok()? {
        for pixel in data[y * stride..y * stride + row].as_chunks::<4>().0 {
            let (mut c0, mut c1, mut c2) = if swap_rb {
                (pixel[2], pixel[1], pixel[0])
            } else {
                (pixel[0], pixel[1], pixel[2])
            };
            let alpha = if opaque { 0xFF } else { pixel[3] };
            if premultiplied && !opaque && alpha > 0 && alpha < 0xFF {
                let unpremultiply = |c: u8| (u16::from(c) * 255 / u16::from(alpha)).min(255) as u8;
                c0 = unpremultiply(c0);
                c1 = unpremultiply(c1);
                c2 = unpremultiply(c2);
            }
            rgba.extend_from_slice(&[c0, c1, c2, alpha]);
        }
    }
    let hotspot = cursor.hotspot();
    Some(CapturedCursor {
        width: u16::try_from(width).ok()?,
        height: u16::try_from(height).ok()?,
        hot_x: u16::try_from(hotspot.x.clamp(0, i32::try_from(width).ok()?)).ok()?,
        hot_y: u16::try_from(hotspot.y.clamp(0, i32::try_from(height).ok()?)).ok()?,
        rgba,
        xor_mask: Vec::new(),
    })
}

struct StreamData {
    format: spa::param::video::VideoInfoRaw,
    slot: FrameSlot,
    cursor: CursorSlot,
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
    cursor: &CursorSlot,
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
        cursor: cursor.clone(),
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
    let cursor_meta = cursor_meta_pod()?;
    let mut params = [
        Pod::from_bytes(&format).context("invalid format pod")?,
        Pod::from_bytes(&cursor_meta).context("invalid cursor meta pod")?,
    ];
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

/// Asks the producer to tag each buffer with `SPA_META_Cursor`. Producers
/// only allocate the cursor meta (position, hotspot, sprite bitmap) when the
/// consumer requests it; without this param `find_meta::<MetaCursor>` never
/// finds anything and the cursor shape never reaches the client.
fn cursor_meta_pod() -> Result<Vec<u8>> {
    let fixed = std::mem::size_of::<spa::sys::spa_meta_cursor>()
        + std::mem::size_of::<spa::sys::spa_meta_bitmap>();
    // The size must be a range: `spa_pod_filter` matches scalar Meta sizes by
    // equality, so offering only our preferred 384x384 silently drops the
    // cursor meta when the producer declares a different one (KWin uses
    // 256x256, mutter 384x384) and `find_meta::<MetaCursor>` then never finds
    // anything on the buffers.
    let max = i32::try_from(fixed + 384 * 384 * 4).unwrap_or(i32::MAX);
    let min = i32::try_from(fixed + 64 * 64 * 4).unwrap_or(0);
    serialize_object(spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamMeta.as_raw(),
        id: spa::param::ParamType::Meta.as_raw(),
        properties: vec![
            spa::pod::Property::new(
                spa::sys::SPA_PARAM_META_type,
                spa::pod::Value::Id(spa::utils::Id(spa::sys::SPA_META_Cursor)),
            ),
            spa::pod::Property::new(
                spa::sys::SPA_PARAM_META_size,
                spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(spa::utils::Choice(
                    spa::utils::ChoiceFlags::empty(),
                    spa::utils::ChoiceEnum::Range {
                        default: max,
                        min,
                        max,
                    },
                ))),
            ),
        ],
    })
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
    if id == spa::param::ParamType::Meta.as_raw() {
        debug!(param_id = id, "meta param negotiated");
        return;
    }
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
    // The cursor metadata rides on every buffer, including the cursor-only
    // frames whose CORRUPTED empty chunk is skipped below — read it first.
    if let Some(cursor) = buffer.find_meta::<MetaCursor>() {
        data.cursor.publish(cursor);
    }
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
        let capture = PipeWireCapture::start(
            OwnedFd::from(socket),
            stream,
            slot.clone(),
            super::CursorSlot::new(),
        )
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
            frame
                .data
                .as_chunks::<4>()
                .0
                .iter()
                .all(|pixel| pixel[3] == 0xFF),
            "BGRx sources must come out with opaque alpha"
        );
        drop(capture);
    }

    fn shape(tag: u8) -> crate::capture::CapturedCursor {
        crate::capture::CapturedCursor {
            width: 1,
            height: 1,
            hot_x: 0,
            hot_y: 0,
            rgba: vec![tag; 4],
            xor_mask: Vec::new(),
        }
    }

    #[test]
    fn every_bitmap_is_a_new_shape() {
        let mut state = super::CursorSlotState::default();
        state.apply_shape(shape(1));
        let update = std::mem::take(&mut state.update);
        assert_eq!(update.visible, Some(true));
        assert_eq!(update.shape.map(|s| s.rgba[0]), Some(1));
        // Mutter reuses the same cursor id, so bitmaps are never deduplicated.
        state.apply_shape(shape(2));
        let update = std::mem::take(&mut state.update);
        assert_eq!(update.visible, None);
        assert_eq!(update.shape.map(|s| s.rgba[0]), Some(2));
    }

    #[test]
    fn cursor_visibility_flips_are_reported() {
        let mut state = super::CursorSlotState::default();
        state.apply_shape(shape(1));
        std::mem::take(&mut state.update);
        state.set_visible(false);
        let update = std::mem::take(&mut state.update);
        assert_eq!(update.visible, Some(false));
        assert_eq!(update.shape, None);
        // Hidden again: nothing new.
        state.set_visible(false);
        let update = std::mem::take(&mut state.update);
        assert_eq!(update.visible, None);
        // Back visible: visibility flips and the shape arrives.
        state.apply_shape(shape(4));
        let update = std::mem::take(&mut state.update);
        assert_eq!(update.visible, Some(true));
        assert_eq!(update.shape.map(|s| s.rgba[0]), Some(4));
    }

    #[test]
    fn cursor_slot_take_drains_the_accumulated_update() {
        let slot = super::CursorSlot::new();
        assert!(slot.take().is_none());
        {
            let mut state = super::lock(&slot.shared);
            state.apply_shape(shape(5));
        }
        let update = slot.take().expect("a pending update");
        assert_eq!(update.visible, Some(true));
        assert!(slot.take().is_none());
    }
}
