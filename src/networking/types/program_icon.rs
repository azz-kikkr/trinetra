//! UI-independent executable icon (encoded image bytes), converted from `picon` handles.

use std::sync::Arc;

use iced::widget::image;
use picon::IconHandle;

/// Encoded icon image: `image/png` or `image/svg+xml`.
#[derive(Clone, Debug)]
pub struct ProgramIcon {
    pub mime: &'static str,
    pub bytes: Arc<[u8]>,
}

impl ProgramIcon {
    pub fn from_picon(handle: &IconHandle) -> Option<Self> {
        match handle {
            IconHandle::Image(image::Handle::Rgba {
                width,
                height,
                pixels,
                ..
            }) => encode_png(*width, *height, pixels).map(|b| Self::new("image/png", b)),
            IconHandle::Image(image::Handle::Bytes(_, bytes)) => {
                bytes.starts_with(b"\x89PNG").then(|| Self::new("image/png", bytes.to_vec()))
            }
            IconHandle::Image(image::Handle::Path(_, path)) => {
                let bytes = std::fs::read(path).ok()?;
                bytes.starts_with(b"\x89PNG").then(|| Self::new("image/png", bytes))
            }
            IconHandle::Svg(handle) => {
                let bytes = match handle.data() {
                    iced::advanced::svg::Data::Bytes(b) => b.to_vec(),
                    iced::advanced::svg::Data::Path(p) => std::fs::read(p).ok()?,
                };
                // gzip-compressed SVGZ is not usable as-is
                (!bytes.starts_with(&[0x1f, 0x8b])).then(|| Self::new("image/svg+xml", bytes))
            }
        }
    }

    fn new(mime: &'static str, bytes: Vec<u8>) -> Self {
        Self {
            mime,
            bytes: bytes.into(),
        }
    }
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder
        .write_header()
        .ok()?
        .write_image_data(rgba)
        .ok()?;
    Some(out)
}
