//! Trinetra desktop shell: the real capture backend exposed over Tauri's in-process IPC.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cmd_acct;
mod cmd_atlas;
mod cmd_lab;
mod cmd_ux;
mod glance;

use base64::Engine as _;
use tauri::Manager as _;
use trinetra_core::backend::browser::{self, BrowserSnapshot};
use trinetra_core::backend::history::{NetworkTotal, ServiceTotal};
use trinetra_core::backend::intel::{self, Measurement, Routing};
use trinetra_core::backend::{AppDetail, HistorySnapshot, LocalIntel, Monitor, NowSnapshot, ServiceDetail, Summary};

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn now(monitor: tauri::State<'_, Monitor>) -> NowSnapshot {
    monitor.now()
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn services(monitor: tauri::State<'_, Monitor>) -> Vec<ServiceTotal> {
    monitor.services()
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn service_detail(monitor: tauri::State<'_, Monitor>, name: String) -> Option<ServiceDetail> {
    monitor.service_detail(&name)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn networks(monitor: tauri::State<'_, Monitor>) -> Vec<NetworkTotal> {
    monitor.networks()
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn history(monitor: tauri::State<'_, Monitor>) -> HistorySnapshot {
    monitor.history()
}

/// Per-app traffic fingerprints for sigils, from local history only.
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn app_fingerprints(monitor: tauri::State<'_, Monitor>, hours: Option<u64>) -> Vec<trinetra_core::backend::history::Fingerprint> {
    monitor.fingerprints(hours.unwrap_or(4))
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn set_history_retention(monitor: tauri::State<'_, Monitor>, hours: u64) {
    monitor.set_history_retention(hours);
}

fn native_messaging_dir(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|d| d.join("native-messaging"))
        .map_err(|e| e.to_string())
}

/// The browser companion is retired: remove the native-messaging registrations an earlier
/// version made for this user (Windows registry keys, Linux/macOS host manifests), so browsers
/// no longer try to start a helper that isn't shipped any more. Only Trinetra's own entries.
fn remove_companion_registration(app: &tauri::AppHandle) {
    // Windows: an in-place upgrade keeps files the new installer no longer ships; remove the
    // retired helper, but only from an installer-managed folder (it holds uninstall.exe).
    #[cfg(windows)]
    if let Ok(exe) = std::env::current_exe() {
        let stale = exe.with_file_name("trinetra-browser-host.exe");
        if stale.is_file() && exe.with_file_name("uninstall.exe").is_file() {
            let _ = std::fs::remove_file(stale);
        }
    }
    let Ok(dir) = native_messaging_dir(app) else { return };
    // the manifests a registration wrote are the marker: nothing to do on fresh installs
    if dir.join("firefox.json").is_file() || dir.join("chromium.json").is_file() {
        let _ = std::thread::Builder::new()
            .name("companion-cleanup".into())
            .spawn(move || browser::unregister_hosts(&dir));
    }
}


#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn summary(monitor: tauri::State<'_, Monitor>, since: u64) -> Summary {
    monitor.summary(since)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn set_paused(monitor: tauri::State<'_, Monitor>, paused: bool) {
    monitor.set_paused(paused);
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn delete_history(monitor: tauri::State<'_, Monitor>) {
    monitor.delete_history();
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn local_intel(monitor: tauri::State<'_, Monitor>, address: std::net::IpAddr) -> LocalIntel {
    monitor.intel(address)
}

/// Queries RIPEstat; the UI calls this only when the user asks.
#[tauri::command]
async fn routing(address: std::net::IpAddr) -> Result<Routing, String> {
    intel::routing(address).await
}

/// Sends probes to `address`; the UI calls this only when the user asks.
#[tauri::command]
async fn measure(address: std::net::IpAddr, port: Option<u16>) -> Result<Measurement, String> {
    tauri::async_runtime::spawn_blocking(move || intel::measure(address, port))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn browser(monitor: tauri::State<'_, Monitor>) -> BrowserSnapshot {
    monitor.browser()
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn app_detail(monitor: tauri::State<'_, Monitor>, id: String) -> Option<AppDetail> {
    monitor.app_detail(&id)
}

/// Executable icon as a data URL.
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
fn app_icon(monitor: tauri::State<'_, Monitor>, key: String) -> Option<String> {
    let icon = monitor.icon(&key)?;
    let data = base64::engine::general_purpose::STANDARD.encode(&icon.bytes);
    Some(format!("data:{};base64,{data}", icon.mime))
}

/// Logs a lifecycle problem to the diagnostics log.
pub(crate) fn trinetra_core_diag(what: &str) {
    trinetra_core::backend::diag::event(what);
}

/// Responsiveness reports from the web pages (event-loop stalls, IPC calls still pending).
/// Async, so it never waits for the main thread itself. Bounded: text is truncated.
#[tauri::command]
async fn diag_report(window: tauri::WebviewWindow, what: String) {
    let what: String = what.chars().take(300).collect();
    trinetra_core::backend::diag::event(&format!("frontend {}: {what}", window.label()));
}

/// Main-thread heartbeat: every 500 ms the main thread is asked to run a no-op. A reply later
/// than 1 s is logged with the locks held at that moment, and again when the thread resumes.
/// This separates a blocked main thread (backend or window work) from a busy web view.
fn start_heartbeat(app: tauri::AppHandle) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    let base = Instant::now();
    let ms = move || u64::try_from(base.elapsed().as_millis()).unwrap_or(u64::MAX).max(1);
    // when the outstanding probe was sent (0 = none outstanding)
    let sent = Arc::new(AtomicU64::new(0));
    // a stall was logged for the outstanding probe
    let stalled = Arc::new(AtomicBool::new(false));
    let _ = std::thread::Builder::new().name("diag-heartbeat".into()).spawn(move || {
        let mut reported_holds: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut silent_reported = false;
        let mut beat: u64 = 0;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            beat += 1;
            if beat.is_multiple_of(10) {
                // locks held for seconds: a deadlock never finishes a wait, so it is caught here
                let long = trinetra_core::backend::diag::long_holders(Duration::from_secs(5));
                reported_holds.retain(|k| long.iter().any(|(id, _)| id == k));
                for (id, text) in long {
                    if reported_holds.insert(id) {
                        trinetra_core::backend::diag::event(&format!("long lock hold: {text}"));
                    }
                }
                // capture delivered nothing while monitoring runs (data stops, UI may be fine)
                match trinetra_core::backend::diag::capture_silence() {
                    Some(d) if d >= Duration::from_secs(15) && !silent_reported => {
                        silent_reported = true;
                        trinetra_core::backend::diag::event(&format!("capture delivered no update for {} s", d.as_secs()));
                    }
                    Some(d) if d < Duration::from_secs(15) && silent_reported => {
                        silent_reported = false;
                        trinetra_core::backend::diag::event("capture updates resumed");
                    }
                    _ => {}
                }
            }
            let pending = sent.load(Ordering::Acquire);
            if pending != 0 {
                let late = ms().saturating_sub(pending);
                if late >= 1000 && !stalled.swap(true, Ordering::AcqRel) {
                    let holders = trinetra_core::backend::diag::holders();
                    trinetra_core::backend::diag::event(&format!(
                        "main thread unresponsive for {late} ms; locks held: {}",
                        if holders.is_empty() { "none" } else { &holders }
                    ));
                }
                continue;
            }
            sent.store(ms(), Ordering::Release);
            let (done, was_stalled) = (Arc::clone(&sent), Arc::clone(&stalled));
            let probe = app.run_on_main_thread(move || {
                let started = done.load(Ordering::Acquire);
                if was_stalled.swap(false, Ordering::AcqRel) {
                    trinetra_core::backend::diag::event(&format!(
                        "main thread resumed after {} ms",
                        ms().saturating_sub(started)
                    ));
                }
                done.store(0, Ordering::Release);
            });
            if probe.is_err() {
                return; // the event loop is gone: the app is exiting
            }
        }
    });
}

/// Shrink the default window when it would not fit the screen (small displays at 125–150% scaling).
fn fit_to_work_area(w: &tauri::WebviewWindow) {
    let (Ok(Some(monitor)), Ok(size)) = (w.current_monitor(), w.outer_size()) else {
        return;
    };
    // without a window manager (some Linux sessions) the work area is reported as empty
    let area = monitor.work_area().size;
    let area = if area.width < 320 || area.height < 240 { *monitor.size() } else { area };
    if area.width < 320 || area.height < 240 {
        return; // geometry unknown: keep the configured size and position
    }
    // never below the window's minimum size (640 x 440 logical pixels)
    let scale = monitor.scale_factor();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (min_width, min_height) = ((640.0 * scale) as u32, (440.0 * scale) as u32);
    let width = size.width.min(area.width * 9 / 10).max(min_width);
    let height = size.height.min(area.height * 9 / 10).max(min_height);
    if (width, height) != (size.width, size.height) {
        let _ = w.set_size(tauri::PhysicalSize::new(width, height));
        let _ = w.center();
    }
}

/// Makes Npcap's DLL folder findable before the delay-loaded `wpcap.dll` is first used.
#[cfg(windows)]
fn add_npcap_to_dll_path() {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let npcap = std::path::Path::new(&root).join("System32").join("Npcap");
    if npcap.join("wpcap.dll").is_file() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![npcap];
        dirs.extend(std::env::split_paths(&path));
        if let Ok(joined) = std::env::join_paths(dirs) {
            // SAFETY: called first thing in main, before any other thread exists.
            unsafe { std::env::set_var("PATH", joined) };
        }
    }
}

fn main() {
    #[cfg(windows)]
    add_npcap_to_dll_path();
    tauri::Builder::default()
        // must be the first plugin: a second launch hands over to the running instance and exits
        // before creating windows, a tray icon, capture or database writers of its own
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // a login-time start while Trinetra already runs changes nothing; any other launch
            // (Start menu, taskbar, desktop, Dock, launcher) brings the existing window forward
            if !args.iter().any(|a| a == "--background") {
                glance::reopen_main(app);
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--background"]),
        ))
        .setup(|app| {
            // history database lives in the app's local data folder
            app.manage(Monitor::start(app.path().app_local_data_dir().ok()));
            if let Some(w) = app.get_webview_window("main") {
                fit_to_work_area(&w);
            }
            glance::setup(app)?;
            // started at login: run in the tray without opening (or keeping) a window
            if std::env::args().any(|a| a == "--background") && glance::has_tray(app.handle())
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.destroy();
            }
            glance::mark_started(app.handle());
            start_heartbeat(app.handle().clone());
            remove_companion_registration(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            now,
            app_detail,
            app_icon,
            browser,
            services,
            service_detail,
            networks,
            history,
            set_history_retention,
            app_fingerprints,
            local_intel,
            routing,
            measure,
            summary,
            set_paused,
            delete_history,
            diag_report,
            // --- UX workstream (cmd_ux) ---
            cmd_ux::metro_graph,
            cmd_ux::activity_window,
            cmd_ux::interval_detail,
            cmd_ux::glance_summary,
            // --- end UX ---
            // --- Internet intelligence workstream (cmd_atlas) ---
            cmd_atlas::atlas_overview,
            cmd_atlas::atlas_local,
            cmd_atlas::atlas_routing,
            cmd_atlas::atlas_as_routing,
            cmd_atlas::atlas_routing_history,
            cmd_atlas::atlas_neighbours,
            cmd_atlas::atlas_rdap,
            cmd_atlas::atlas_whois,
            cmd_atlas::atlas_dns,
            cmd_atlas::atlas_resolvers,
            cmd_atlas::atlas_trace,
            cmd_atlas::atlas_bootstrap_info,
            cmd_atlas::atlas_bootstrap_refresh,
            cmd_atlas::atlas_city_status,
            cmd_atlas::atlas_city_download,
            cmd_atlas::atlas_city_remove,
            // --- end Internet intelligence ---
            // --- Packet engineering workstream (cmd_lab) ---
            cmd_lab::lab_status,
            cmd_lab::lab_set_mode,
            cmd_lab::lab_set_capture_filter,
            cmd_lab::lab_check_filter,
            cmd_lab::lab_packets,
            cmd_lab::lab_packet,
            cmd_lab::lab_flows,
            cmd_lab::lab_flow,
            cmd_lab::lab_clear,
            cmd_lab::lab_segments,
            cmd_lab::lab_save_recent,
            cmd_lab::lab_delete_history,
            cmd_lab::lab_export,
            cmd_lab::lab_tools,
            cmd_lab::lab_tshark_dissect,
            cmd_lab::lab_tshark_conversations,
            cmd_lab::lab_open_wireshark,
            // --- end Packet engineering ---
            // --- Platform workstream (glance) ---
            glance::glance_settings,
            glance::glance_set_hotkey,
            glance::glance_open_main,
            glance::glance_set_widget,
            glance::glance_set_hud,
            glance::glance_quit,
            glance::glance_dismiss,
            glance::glance_fit,
            // --- end Platform ---
            cmd_acct::acct_report,
            cmd_acct::acct_settings,
            cmd_acct::acct_set_enabled,
            cmd_acct::acct_set_retention,
            cmd_acct::acct_set_autostart,
            cmd_acct::acct_export_csv,
        ])
        .build(tauri::generate_context!())
        .map(|app| {
            app.run(|handle, event| {
                glance::on_run_event(handle, &event);
                if let tauri::RunEvent::Exit = event {
                    // save what is pending: detailed history and bandwidth accounting
                    if let Some(m) = handle.try_state::<Monitor>() {
                        m.flush_history();
                    }
                    trinetra_core::backend::shutdown();
                }
            });
        })
        .unwrap_or_else(|e| eprintln!("failed to start: {e}"));
}
