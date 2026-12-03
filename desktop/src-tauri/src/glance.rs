//! Trinetra Glance: tray / menu-bar icon with a live miniature graph, the flyout, the optional
//! always-on-top HUD and pinned widget windows, the global hotkey, and close-to-tray behaviour.
//! OWNER: Platform engineering workstream (native mechanics). The flyout and HUD *pages* are
//! React routes owned by UX: `index.html#/flyout`, `index.html#/hud`.

/// Called once from `main`'s setup.
pub fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let _ = app;
    Ok(())
}

/// Placeholder so the module's handler block exists; replace with real commands.
#[tauri::command]
pub fn glance_ready() -> bool {
    false
}
