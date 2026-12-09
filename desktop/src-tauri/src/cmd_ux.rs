//! Tauri commands: Glance data, Network Metro graph, Packet River activity.
//! OWNER: UX workstream. Listed in this module's block in main.rs.

use trinetra_core::backend::Monitor;
use trinetra_core::backend::activity::metro::MetroGraph;
use trinetra_core::backend::activity::queries::GlanceSummary;
use trinetra_core::backend::activity::{ActivityWindow, IntervalDetail, TrafficFilter};

/// Groups a caller may expand at once (one per column).
const MAX_EXPAND: usize = 3;

/// Apps → services → networks over the last `window_secs` (10 s … 15 min). `expand` names the
/// "N more" groups to open: "more:app", "more:svc", "more:net".
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn metro_graph(monitor: tauri::State<'_, Monitor>, window_secs: Option<u64>, expand: Option<Vec<String>>) -> MetroGraph {
    let mut expand = expand.unwrap_or_default();
    expand.retain(|e| matches!(e.as_str(), "more:app" | "more:svc" | "more:net"));
    expand.truncate(MAX_EXPAND);
    monitor.metro_graph(window_secs.unwrap_or(900), &expand)
}

/// Per-app lanes of [from, to): per second for the last 15 minutes, 5-minute history buckets
/// for older ranges (the response says which).
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn activity_window(monitor: tauri::State<'_, Monitor>, from: u64, to: u64, filter: Option<TrafficFilter>) -> ActivityWindow {
    monitor.activity_window(from, to, &filter.unwrap_or_default())
}

/// Connections, services, networks and protocols of [from, to).
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn interval_detail(monitor: tauri::State<'_, Monitor>, from: u64, to: u64, filter: Option<TrafficFilter>) -> IntervalDetail {
    monitor.interval_detail(from, to, &filter.unwrap_or_default())
}

/// Rates, the last minute, the busiest apps and totals since `since` (local midnight).
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn glance_summary(monitor: tauri::State<'_, Monitor>, since: u64) -> GlanceSummary {
    monitor.glance_summary(since)
}
