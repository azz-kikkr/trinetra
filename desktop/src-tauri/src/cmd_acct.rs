//! Tauri commands: bandwidth accounting (interface byte counters) for the History page, and
//! start at login. All run off the main thread.

use tauri_plugin_autostart::ManagerExt as _;
use trinetra_core::backend::accounting::{self, Status, report, store::Retention};

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[tauri::command(async)]
pub fn acct_report(request: report::Request) -> Result<report::Report, String> {
    accounting::with_store(|s| report::build(s, &request, now())).ok_or("Bandwidth history isn't available yet")?
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcctSettings {
    status: Status,
    retention: Option<Retention>,
    /// Trinetra starts at login (to the tray, without opening the window)
    autostart: bool,
    autostart_error: Option<String>,
}

#[tauri::command(async)]
pub fn acct_settings(app: tauri::AppHandle) -> AcctSettings {
    let (autostart, autostart_error) = match app.autolaunch().is_enabled() {
        Ok(v) => (v, None),
        Err(e) => (false, Some(e.to_string())),
    };
    AcctSettings {
        status: accounting::status(),
        retention: accounting::with_store(|s| s.retention()),
        autostart,
        autostart_error,
    }
}

#[tauri::command(async)]
pub fn acct_set_enabled(enabled: bool) -> Result<(), String> {
    accounting::set_enabled(enabled)
}

#[tauri::command(async)]
pub fn acct_set_retention(retention: Retention) -> Result<Retention, String> {
    accounting::set_retention(retention)
}

/// Start at login: a per-user entry (Windows Run key, macOS LaunchAgent, Linux XDG autostart);
/// no administrator rights or system service.
#[tauri::command(async)]
pub fn acct_set_autostart(app: tauri::AppHandle, enabled: bool) -> Result<bool, String> {
    let l = app.autolaunch();
    if enabled { l.enable() } else { l.disable() }.map_err(|e| e.to_string())?;
    l.is_enabled().map_err(|e| e.to_string())
}

/// Saves the report as CSV where the user chooses; returns the path, or nothing if cancelled.
#[tauri::command(async)]
pub fn acct_export_csv(request: report::Request) -> Result<Option<String>, String> {
    accounting::export_csv(&request).map(|p| p.map(|p| p.display().to_string()))
}
