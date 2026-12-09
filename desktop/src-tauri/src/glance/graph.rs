//! Rasterises the tray / menu-bar miniature traffic graph into an RGBA buffer (no I/O, no state).
//!
//! The newest sample is on the right, one pixel column per second. Download is a filled area,
//! upload a line on top. Columns without a sample stay blank (unknown is not zero); a sample of
//! zero shows as the dim baseline only.

/// Rates below this never fill the icon, so idle background chatter stays a sliver
/// (bytes per second).
pub const SCALE_FLOOR: u64 = 4_000;

pub type Rgba = [u8; 4];

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub background: Rgba,
    pub baseline: Rgba,
    pub download_fill: Rgba,
    pub download_edge: Rgba,
    pub upload: Rgba,
}

/// Windows and Linux: Trinetra's dark tile, ice-blue download, amber upload.
pub const COLOUR: Palette = Palette {
    background: [0x14, 0x1c, 0x2b, 0xff],
    baseline: [0x5a, 0x6b, 0x85, 0xff],
    download_fill: [0x4f, 0x9f, 0xd8, 0xb0],
    download_edge: [0x9f, 0xd8, 0xff, 0xff],
    upload: [0xf2, 0xb2, 0x4c, 0xff],
};

/// macOS menu bar template image: only alpha matters, the system tints it.
pub const TEMPLATE: Palette = Palette {
    background: [0, 0, 0, 0],
    baseline: [0, 0, 0, 0x60],
    download_fill: [0, 0, 0, 0x90],
    download_edge: [0, 0, 0, 0xff],
    upload: [0, 0, 0, 0xff],
};

/// Upper bound of the vertical axis: the largest rate in the visible samples, never below
/// [`SCALE_FLOOR`].
#[must_use]
pub fn scale_max(samples: &[[u64; 2]]) -> u64 {
    samples
        .iter()
        .flat_map(|s| s.iter().copied())
        .max()
        .unwrap_or(0)
        .max(SCALE_FLOOR)
}

/// Height in pixels of `value` on an axis of `max` over `height` pixels; any non-zero rate is
/// at least one pixel tall.
#[must_use]
pub fn bar_height(value: u64, max: u64, height: u32) -> u32 {
    if value == 0 || max == 0 || height == 0 {
        return 0;
    }
    let h = (u128::from(value) * u128::from(height)).div_ceil(u128::from(max));
    u32::try_from(h).unwrap_or(height).clamp(1, height)
}

struct Canvas {
    size: u32,
    pixels: Vec<u8>,
}

impl Canvas {
    fn new(size: u32, palette: &Palette) -> Self {
        let mut c = Self { size, pixels: vec![0; (size * size * 4) as usize] };
        // rounded tile: corners cut by one pixel per 16 pixels of size
        let r = (size / 16).max(1);
        for y in 0..size {
            for x in 0..size {
                let corner = (x < r || x >= size - r) && (y < r || y >= size - r);
                if !corner {
                    c.put(x, y, palette.background);
                }
            }
        }
        c
    }

    fn put(&mut self, x: u32, y: u32, colour: Rgba) {
        if x < self.size && y < self.size {
            let i = ((y * self.size + x) * 4) as usize;
            self.pixels[i..i + 4].copy_from_slice(&colour);
        }
    }

    /// Plot area: (left, top, width, height) inside a margin of one pixel per 16.
    fn area(&self) -> (u32, u32, u32, u32) {
        let m = (self.size / 16).max(1);
        (m, m, self.size - 2 * m, self.size - 2 * m)
    }
}

/// Square RGBA image (`size` × `size` × 4 bytes) of the newest samples of `timeline`
/// (oldest first, `[incoming, outgoing]` bytes per second).
#[must_use]
pub fn render(timeline: &[[u64; 2]], size: u32, palette: &Palette) -> Vec<u8> {
    let size = size.clamp(8, 256);
    let mut c = Canvas::new(size, palette);
    let (left, top, width, height) = c.area();
    let shown = &timeline[timeline.len().saturating_sub(width as usize)..];
    let max = scale_max(shown);
    let bottom = top + height - 1;
    // right-aligned: missing history on the left stays blank
    let first = left + width - u32::try_from(shown.len()).unwrap_or(width);
    for (i, &[down, up]) in shown.iter().enumerate() {
        let x = first + u32::try_from(i).unwrap_or(0);
        c.put(x, bottom, palette.baseline);
        let h = bar_height(down, max, height);
        for dy in 0..h {
            let colour = if dy + 1 == h { palette.download_edge } else { palette.download_fill };
            c.put(x, bottom - dy, colour);
        }
        let h = bar_height(up, max, height);
        if h > 0 {
            // two pixels thick so it reads at 16 px
            c.put(x, bottom + 1 - h, palette.upload);
            if h > 1 {
                c.put(x, bottom + 2 - h, palette.upload);
            }
        }
    }
    c.pixels
}

/// The tile with a pause sign: monitoring is paused, rates are not being measured.
#[must_use]
pub fn render_paused(size: u32, palette: &Palette) -> Vec<u8> {
    let size = size.clamp(8, 256);
    let mut c = Canvas::new(size, palette);
    let (left, top, width, height) = c.area();
    let bar = (width / 5).max(1);
    let (y0, y1) = (top + height / 5, top + height - height / 5);
    for x in [left + width / 2 - bar - bar / 2, left + width / 2 + bar / 2] {
        for dx in 0..bar {
            for y in y0..y1 {
                c.put(x + dx, y, palette.download_edge);
            }
        }
    }
    c.pixels
}

/// The tile with a dotted baseline: no measurement (starting, capture unavailable). Never
/// drawn as a flat zero graph.
#[must_use]
pub fn render_unknown(size: u32, palette: &Palette) -> Vec<u8> {
    let size = size.clamp(8, 256);
    let mut c = Canvas::new(size, palette);
    let (left, top, width, height) = c.area();
    let y = top + height / 2;
    let dot = (size / 16).max(1);
    let mut x = left;
    while x + dot <= left + width {
        for dx in 0..dot {
            for dy in 0..dot {
                c.put(x + dx, y + dy, palette.download_edge);
            }
        }
        x += dot * 3;
    }
    c.pixels
}

/// "1.2 MB/s", in the same decimal units as the UI.
#[must_use]
pub fn format_rate(bytes_per_sec: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    #[allow(clippy::cast_precision_loss)]
    let mut n = bytes_per_sec as f64;
    let mut i = 0;
    while n >= 1000.0 && i < UNITS.len() - 1 {
        n /= 1000.0;
        i += 1;
    }
    if n < 10.0 && i > 0 {
        format!("{n:.1} {}/s", UNITS[i])
    } else {
        format!("{n:.0} {}/s", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(img: &[u8], size: u32, x: u32, y: u32) -> Rgba {
        let i = ((y * size + x) * 4) as usize;
        [img[i], img[i + 1], img[i + 2], img[i + 3]]
    }

    #[test]
    fn size_is_square_rgba() {
        for size in [16, 32, 44] {
            assert_eq!(render(&[], size, &COLOUR).len(), (size * size * 4) as usize);
            assert_eq!(render_paused(size, &TEMPLATE).len(), (size * size * 4) as usize);
            assert_eq!(render_unknown(size, &TEMPLATE).len(), (size * size * 4) as usize);
        }
        // absurd sizes are clamped instead of allocating gigabytes or underflowing
        assert_eq!(render(&[[1, 1]], 0, &COLOUR).len(), 8 * 8 * 4);
        assert_eq!(render(&[[1, 1]], 100_000, &COLOUR).len(), 256 * 256 * 4);
    }

    #[test]
    fn scale_has_a_floor_and_follows_the_peak() {
        assert_eq!(scale_max(&[]), SCALE_FLOOR);
        assert_eq!(scale_max(&[[10, 20]]), SCALE_FLOOR);
        assert_eq!(scale_max(&[[10, 2_000_000], [500_000, 0]]), 2_000_000);
        assert_eq!(bar_height(0, 1000, 30), 0);
        assert_eq!(bar_height(1, 1_000_000, 30), 1, "any traffic is visible");
        assert_eq!(bar_height(1000, 1000, 30), 30);
        assert_eq!(bar_height(500, 1000, 30), 15);
        assert_eq!(bar_height(u64::MAX, u64::MAX, 30), 30, "no overflow");
    }

    #[test]
    fn unknown_columns_stay_blank_zero_shows_baseline() {
        let size = 32;
        let img = render(&[[0, 0]], size, &COLOUR);
        let (left, top, width, height) = (2, 2, 28, 28);
        let bottom = top + height - 1;
        // newest sample (zero) in the rightmost column: baseline only
        assert_eq!(pixel(&img, size, left + width - 1, bottom), COLOUR.baseline);
        assert_eq!(pixel(&img, size, left + width - 1, bottom - 1), COLOUR.background);
        // no sample further left: plain background, not a zero baseline
        assert_eq!(pixel(&img, size, left, bottom), COLOUR.background);
    }

    #[test]
    fn peak_fills_the_column_and_newest_is_rightmost() {
        let size = 32;
        let img = render(&[[0, 0], [100_000, 0]], size, &COLOUR);
        let x = 2 + 28 - 1;
        assert_eq!(pixel(&img, size, x, 2), COLOUR.download_edge, "peak reaches the top");
        assert_eq!(pixel(&img, size, x, 29), COLOUR.download_fill);
        assert_eq!(pixel(&img, size, x - 1, 28), COLOUR.background, "older zero sample is flat");
    }

    #[test]
    fn long_timelines_show_only_the_newest_samples() {
        let mut t = vec![[1_000_000_000, 0]; 100];
        t.extend(std::iter::repeat_n([0, 0], 28));
        let img = render(&t, 32, &COLOUR);
        // the huge old samples scrolled out: everything visible is zero, nothing above baseline
        for x in 2..30 {
            assert_eq!(pixel(&img, 32, x, 28), COLOUR.background);
        }
    }

    #[test]
    fn unknown_paused_and_zero_traffic_look_different() {
        let zero = render(&[[0, 0]; 40], 32, &TEMPLATE);
        let unknown = render_unknown(32, &TEMPLATE);
        let paused = render_paused(32, &TEMPLATE);
        assert_ne!(zero, unknown);
        assert_ne!(zero, paused);
        assert_ne!(unknown, paused);
        // template images must not be fully transparent
        assert!(unknown.chunks(4).any(|p| p[3] == 0xff));
    }

    #[test]
    fn upload_is_drawn_over_download() {
        let img = render(&[[8_000, 8_000]], 32, &COLOUR);
        assert_eq!(pixel(&img, 32, 29, 2), COLOUR.upload);
    }

    #[test]
    fn rates_use_the_ui_units() {
        assert_eq!(format_rate(0), "0 B/s");
        assert_eq!(format_rate(999), "999 B/s");
        assert_eq!(format_rate(1_234), "1.2 KB/s");
        assert_eq!(format_rate(56_000_000), "56 MB/s");
    }
}
