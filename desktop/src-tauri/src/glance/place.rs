//! Where Glance windows go, in physical pixels (pure geometry, no window handles).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Area {
    fn right(self) -> i32 {
        self.x + self.width
    }
    fn bottom(self) -> i32 {
        self.y + self.height
    }
    #[must_use]
    pub fn contains(self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }
}

/// Clamp that tolerates a window larger than the space (it then sticks to `lo`).
fn clamp(v: i32, lo: i32, hi: i32) -> i32 {
    v.min(hi).max(lo)
}

/// Top-left corner for a `width` × `height` window next to the tray icon `anchor`, inside
/// `work` (the monitor's work area, i.e. without taskbar / menu bar). With the taskbar at the
/// bottom the window opens above the icon; at the top (macOS menu bar, many Linux panels)
/// below it; at the left or right side, beside it.
#[must_use]
pub fn near_anchor(anchor: Area, width: i32, height: i32, work: Area, margin: i32) -> (i32, i32) {
    let cx = anchor.x + anchor.width / 2;
    let cy = anchor.y + anchor.height / 2;
    let x = clamp(cx - width / 2, work.x + margin, work.right() - width - margin);
    let side_bar = cx < work.x || cx >= work.right();
    let y = if side_bar {
        cy - height / 2
    } else if cy >= work.y + work.height / 2 {
        anchor.y.min(work.bottom()) - height - margin
    } else {
        (anchor.y + anchor.height).max(work.y) + margin
    };
    (x, clamp(y, work.y + margin, work.bottom() - height - margin))
}

/// Corner of the work area nearest the usual tray location: bottom-right on Windows,
/// top-right elsewhere (used when the icon position is unknown, e.g. from the hotkey).
#[must_use]
pub fn corner(width: i32, height: i32, work: Area, margin: i32, bottom: bool) -> (i32, i32) {
    let x = work.right() - width - margin;
    let y = if bottom { work.bottom() - height - margin } else { work.y + margin };
    (x.max(work.x), y.max(work.y))
}

/// A remembered position is reused only if the window's title strip would still be on one of
/// the current monitors (displays get unplugged and rearranged).
#[must_use]
pub fn still_visible(position: (i32, i32), width: i32, monitors: &[Area]) -> bool {
    let (x, y) = position;
    let probe = [(x + 8, y + 8), (x + width / 2, y + 8), (x + width - 8, y + 8)];
    monitors.iter().any(|m| probe.iter().any(|&(px, py)| m.contains(px, py)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: Area = Area { x: 0, y: 0, width: 1920, height: 1040 }; // taskbar 40 px at the bottom

    #[test]
    fn bottom_taskbar_opens_above_the_icon() {
        let icon = Area { x: 1700, y: 1044, width: 32, height: 32 };
        let (x, y) = near_anchor(icon, 360, 500, WORK, 8);
        assert_eq!(y, 1040 - 500 - 8);
        assert_eq!(x, 1716 - 180);
    }

    #[test]
    fn icon_near_the_screen_edge_keeps_window_inside() {
        let icon = Area { x: 1890, y: 1044, width: 24, height: 32 };
        let (x, _) = near_anchor(icon, 360, 500, WORK, 8);
        assert_eq!(x, 1920 - 360 - 8);
    }

    #[test]
    fn top_menu_bar_opens_below_the_icon() {
        let work = Area { x: 0, y: 25, width: 1440, height: 875 };
        let icon = Area { x: 1200, y: 0, width: 24, height: 24 };
        let (_, y) = near_anchor(icon, 360, 500, work, 8);
        assert_eq!(y, 25 + 8);
    }

    #[test]
    fn side_taskbar_centres_vertically() {
        let work = Area { x: 0, y: 0, width: 1860, height: 1080 }; // taskbar on the right
        let icon = Area { x: 1880, y: 500, width: 32, height: 32 };
        let (x, y) = near_anchor(icon, 360, 400, work, 8);
        assert_eq!(x, 1860 - 360 - 8);
        assert_eq!(y, 516 - 200);
    }

    #[test]
    fn second_monitor_with_negative_coordinates() {
        let work = Area { x: -1280, y: 0, width: 1280, height: 984 };
        let icon = Area { x: -100, y: 990, width: 32, height: 32 };
        let (x, y) = near_anchor(icon, 360, 500, work, 8);
        assert!(x >= -1280 && x + 360 <= 0);
        assert_eq!(y, 984 - 500 - 8);
    }

    #[test]
    fn oversized_window_sticks_to_the_top_left_of_the_work_area() {
        let small = Area { x: 0, y: 0, width: 300, height: 300 };
        let icon = Area { x: 280, y: 310, width: 16, height: 16 };
        assert_eq!(near_anchor(icon, 360, 500, small, 8), (8, 8));
    }

    #[test]
    fn corner_placement() {
        assert_eq!(corner(360, 500, WORK, 8, true), (1552, 532));
        assert_eq!(corner(360, 500, WORK, 8, false), (1552, 8));
    }

    #[test]
    fn remembered_positions_on_vanished_monitors_are_dropped() {
        let monitors = [WORK];
        assert!(still_visible((100, 100), 300, &monitors));
        assert!(still_visible((-250, 10), 300, &monitors), "partly off-screen but grabbable");
        assert!(!still_visible((-2000, 100), 300, &monitors));
        assert!(!still_visible((100, 1100), 300, &monitors));
    }
}
