// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Andres Schumann, aschumann at virtualcable dot es

//! Conversion of PipeWire 32-bit video rows to the tightly packed BGRA the
//! session encoder reads.

use anyhow::{Result, ensure};

/// 32-bit layouts negotiated with the screen stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// Blue, green, red, unused.
    Bgrx,
    /// Blue, green, red, alpha.
    Bgra,
    /// Red, green, blue, unused.
    Rgbx,
    /// Red, green, blue, alpha.
    Rgba,
}

/// Copies `height` rows of `width` pixels from `src` (rows `src_stride` bytes
/// apart) into a tight BGRA buffer of `width * 4` bytes per row.
pub fn to_bgra(
    format: PixelFormat,
    width: u32,
    height: u32,
    src_stride: usize,
    src: &[u8],
) -> Result<Vec<u8>> {
    let row_bytes = usize::try_from(width)? * 4;
    let rows = usize::try_from(height)?;
    if row_bytes == 0 || rows == 0 {
        return Ok(Vec::new());
    }
    ensure!(
        src_stride >= row_bytes,
        "row stride {src_stride} is shorter than a {row_bytes}-byte row"
    );
    if rows > 0 {
        let needed = src_stride * (rows - 1) + row_bytes;
        ensure!(
            src.len() >= needed,
            "frame buffer holds {} bytes, {needed} needed",
            src.len()
        );
    }
    let mut out = vec![0u8; row_bytes * rows];
    for (src_row, dst_row) in src.chunks(src_stride).zip(out.chunks_exact_mut(row_bytes)) {
        convert_row(format, &src_row[..row_bytes], dst_row);
    }
    Ok(out)
}

fn convert_row(format: PixelFormat, src: &[u8], dst: &mut [u8]) {
    let (src_pixels, _) = src.as_chunks::<4>();
    let (dst_pixels, _) = dst.as_chunks_mut::<4>();
    for (s, d) in src_pixels.iter().zip(dst_pixels) {
        *d = match format {
            PixelFormat::Bgra => *s,
            PixelFormat::Bgrx => [s[0], s[1], s[2], 0xFF],
            PixelFormat::Rgba => [s[2], s[1], s[0], s[3]],
            PixelFormat::Rgbx => [s[2], s[1], s[0], 0xFF],
        };
    }
}

#[cfg(test)]
mod tests {
    use super::{PixelFormat, to_bgra};

    #[test]
    fn bgra_is_copied_unchanged() {
        let src = [1, 2, 3, 4, 5, 6, 7, 8];
        let out = to_bgra(PixelFormat::Bgra, 2, 1, 8, &src).unwrap();
        assert_eq!(out, src);
    }

    #[test]
    fn bgrx_gets_opaque_alpha() {
        let src = [1, 2, 3, 0];
        let out = to_bgra(PixelFormat::Bgrx, 1, 1, 4, &src).unwrap();
        assert_eq!(out, [1, 2, 3, 0xFF]);
    }

    #[test]
    fn rgbx_swaps_red_and_blue() {
        let src = [10, 20, 30, 0];
        let out = to_bgra(PixelFormat::Rgbx, 1, 1, 4, &src).unwrap();
        assert_eq!(out, [30, 20, 10, 0xFF]);
    }

    #[test]
    fn rgba_swaps_red_and_blue_and_keeps_alpha() {
        let src = [10, 20, 30, 40];
        let out = to_bgra(PixelFormat::Rgba, 1, 1, 4, &src).unwrap();
        assert_eq!(out, [30, 20, 10, 40]);
    }

    #[test]
    fn row_padding_is_skipped() {
        // Two pixels per row, stride 12: the last 4 bytes of each row are padding.
        let src = [
            1, 1, 1, 9, 2, 2, 2, 9, 0xEE, 0xEE, 0xEE, 0xEE, //
            3, 3, 3, 9, 4, 4, 4, 9, 0xEE, 0xEE, 0xEE, 0xEE,
        ];
        let out = to_bgra(PixelFormat::Bgrx, 2, 2, 12, &src).unwrap();
        assert_eq!(
            out,
            [1, 1, 1, 0xFF, 2, 2, 2, 0xFF, 3, 3, 3, 0xFF, 4, 4, 4, 0xFF]
        );
    }

    #[test]
    fn stride_shorter_than_a_row_is_rejected() {
        assert!(to_bgra(PixelFormat::Bgra, 2, 1, 4, &[0; 8]).is_err());
    }

    #[test]
    fn short_buffer_is_rejected() {
        assert!(to_bgra(PixelFormat::Bgra, 2, 2, 8, &[0; 15]).is_err());
    }

    #[test]
    fn zero_height_gives_empty_output() {
        assert!(
            to_bgra(PixelFormat::Bgra, 4, 0, 16, &[])
                .unwrap()
                .is_empty()
        );
    }
}
