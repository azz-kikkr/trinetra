//! Tauri commands: Packet Laboratory, capture modes, rolling capture, Wireshark tools.
//! OWNER: Packet engineering workstream. Add commands here and list them in this module's block in main.rs.

use trinetra_core::backend::Monitor;
use trinetra_core::backend::packets::analysis::FlowSummary;
use trinetra_core::backend::packets::capture::{Limits, Segment};
use trinetra_core::backend::packets::tools::{self, Tools};
use trinetra_core::backend::packets::{self, FlowDetail, LabStatus, Mode, PacketDetail, PacketPage, PacketQuery};

/// Runs blocking work (file copies, subprocesses with timeouts) off the main thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_status(monitor: tauri::State<'_, Monitor>) -> LabStatus {
    monitor.lab_status()
}

/// `consent` must be true for `full`; the UI shows the privacy warning first.
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_set_mode(monitor: tauri::State<'_, Monitor>, mode: Mode, consent: bool, limits: Option<Limits>) -> Result<LabStatus, String> {
    packets::set_mode(mode, consent, limits)?;
    Ok(monitor.lab_status())
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_set_capture_filter(filter: Option<String>) -> Result<(), String> {
    packets::set_capture_filter(filter)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_check_filter(filter: String) -> Result<(), String> {
    packets::filter::parse(&filter).map(|_| ())
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_packets(monitor: tauri::State<'_, Monitor>, query: PacketQuery) -> Result<PacketPage, String> {
    monitor.lab_packets(&query)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_packet(monitor: tauri::State<'_, Monitor>, id: u64) -> Option<PacketDetail> {
    monitor.lab_packet(id)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_flows(monitor: tauri::State<'_, Monitor>) -> Vec<FlowSummary> {
    monitor.lab_flows()
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_flow(monitor: tauri::State<'_, Monitor>, id: String) -> Option<FlowDetail> {
    monitor.lab_flow(&id)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_clear() {
    packets::clear();
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_segments() -> Vec<Segment> {
    packets::segments()
}

#[tauri::command]
pub async fn lab_save_recent() -> Result<usize, String> {
    blocking(packets::save_recent).await
}

#[tauri::command]
pub async fn lab_delete_history() -> Result<usize, String> {
    blocking(packets::delete_history).await
}

/// Asks where to export (a file for one segment, a folder for several) and copies there.
/// Returns the destination, or `None` when the dialog was cancelled.
#[tauri::command]
pub async fn lab_export(names: Vec<String>) -> Result<Option<String>, String> {
    if names.is_empty() {
        return Err("Choose at least one capture".into());
    }
    for n in &names {
        packets::segment_file(n)?;
    }
    let dest = packets::ask_export_destination(&names).await;
    let Some(dest) = dest else {
        return Ok(None);
    };
    let shown = dest.display().to_string();
    blocking(move || packets::export(&names, &dest)).await?;
    Ok(Some(shown))
}

#[tauri::command]
pub async fn lab_tools() -> Result<Tools, String> {
    blocking(|| Ok(tools::detect())).await
}

#[tauri::command]
pub async fn lab_tshark_dissect(name: String, filter: Option<String>, count: u32) -> Result<tools::Json, String> {
    blocking(move || tools::dissect(&packets::segment_file(&name)?, filter.as_deref(), count)).await
}

#[tauri::command]
pub async fn lab_tshark_conversations(name: String, kind: String) -> Result<String, String> {
    blocking(move || tools::conversations(&packets::segment_file(&name)?, &kind)).await
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn lab_open_wireshark(name: String) -> Result<(), String> {
    tools::open_in_wireshark(&packets::segment_file(&name)?)
}
