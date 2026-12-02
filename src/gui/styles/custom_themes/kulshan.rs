#![allow(clippy::unreadable_literal)]

//! Kulshan theme — the Trinetra default identity.
//! Palette derived from `resources/backgrounds/kulshan-hero.jpg` (Mount Baker / Kulshan at dusk).
//! All Kulshan theme values live here; widgets read them through `StyleType`.
use iced::color;
use iced::widget::image::Handle;

use crate::gui::styles::style_constants::RED_ALERT_COLOR_NIGHTLY;
use crate::gui::styles::types::palette::Palette;
use crate::gui::styles::types::palette_extension::PaletteExtension;

/// Midnight navy: forested foreground shadows.
const MIDNIGHT_NAVY: iced::Color = color!(0x141c2b);
/// Mountain slate: ridge shadows; used for panels, buttons and tooltips.
const MOUNTAIN_SLATE: iced::Color = color!(0x2e3a4d);
/// Glacier blue: the sky band above the summit; incoming traffic and accents.
const GLACIER_BLUE: iced::Color = color!(0x8cc4d4);
/// Warm alpenglow: sunlit snowfields; outgoing traffic.
const ALPENGLOW: iced::Color = color!(0xe6a68c);
/// Alpenglow gold: favourites.
const ALPENGLOW_GOLD: iced::Color = color!(0xeec27e);
/// Snow white: body text.
const SNOW: iced::Color = color!(0xe4e9f0);

/// Bundled dashboard background (no external requests).
const BACKGROUND_BYTES: &[u8] =
    include_bytes!("../../../../resources/backgrounds/kulshan-hero.jpg");
/// Opacity of the midnight-navy overlay drawn over the background photo.
pub const BACKGROUND_OVERLAY_ALPHA: f32 = 0.72;

pub static KULSHAN_BACKGROUND: std::sync::LazyLock<Handle> =
    std::sync::LazyLock::new(|| Handle::from_bytes(BACKGROUND_BYTES));

pub static KULSHAN_DARK_PALETTE: std::sync::LazyLock<Palette> =
    std::sync::LazyLock::new(|| Palette {
        primary: MIDNIGHT_NAVY,
        secondary: GLACIER_BLUE,
        outgoing: ALPENGLOW,
        starred: ALPENGLOW_GOLD,
        text_headers: MIDNIGHT_NAVY,
        text_body: SNOW,
    });

/// Panels are near-opaque slate so tables stay readable over the photograph.
pub static KULSHAN_DARK_PALETTE_EXTENSION: std::sync::LazyLock<PaletteExtension> =
    std::sync::LazyLock::new(|| PaletteExtension {
        is_nightly: true,
        alpha_chart_badge: 0.3,
        alpha_round_borders: 0.35,
        alpha_round_containers: 0.9,
        buttons_color: MOUNTAIN_SLATE,
        red_alert_color: RED_ALERT_COLOR_NIGHTLY,
    });
