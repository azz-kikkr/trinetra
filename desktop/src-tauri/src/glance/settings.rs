//! Glance settings: a small JSON file in the app's local data folder (`glance.json`).
//! A missing, oversized or corrupt file falls back to defaults; saving is write-then-rename.

use std::io::Read as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tauri_plugin_global_shortcut::{Modifiers, Shortcut};

/// Ctrl+Alt+Shift+T (Cmd+Option+Shift+T on macOS): three modifiers make a clash with
/// applications and system shortcuts unlikely.
pub const DEFAULT_HOTKEY: &str = "CommandOrControl+Alt+Shift+T";
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_ACCELERATOR_LEN: usize = 64;
pub const FILE_NAME: &str = "glance.json";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct WindowPrefs {
    /// Reopen at start-up
    pub open: bool,
    /// Last outer position in physical pixels
    pub position: Option<(i32, i32)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Global shortcut that toggles the flyout; empty disables it
    pub hotkey: String,
    /// The "still monitoring in the tray" notice was shown once
    pub close_notice_shown: bool,
    pub widget: WindowPrefs,
    pub hud: WindowPrefs,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hotkey: DEFAULT_HOTKEY.to_string(),
            close_notice_shown: false,
            widget: WindowPrefs::default(),
            hud: WindowPrefs::default(),
        }
    }
}

/// Settings from `path`, or defaults plus the reason the file was not usable (`None` reason
/// when the file simply doesn't exist yet).
#[must_use]
pub fn load(path: &Path) -> (Settings, Option<String>) {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Settings::default(), None),
        Err(e) => return (Settings::default(), Some(format!("can't read Glance settings: {e}"))),
    };
    let mut text = String::new();
    if let Err(e) = file.take(MAX_FILE_BYTES + 1).read_to_string(&mut text) {
        return (Settings::default(), Some(format!("can't read Glance settings: {e}")));
    }
    if text.len() as u64 > MAX_FILE_BYTES {
        return (Settings::default(), Some("Glance settings file is too large; using defaults".into()));
    }
    match serde_json::from_str::<Settings>(&text) {
        Ok(mut s) => {
            // a hand-edited invalid shortcut is reported at registration, but keep it bounded
            if s.hotkey.len() > MAX_ACCELERATOR_LEN {
                s.hotkey = DEFAULT_HOTKEY.to_string();
            }
            (s, None)
        }
        Err(e) => (Settings::default(), Some(format!("Glance settings were unreadable ({e}); using defaults"))),
    }
}

/// Writes atomically (temporary file, then rename) so a crash never leaves half a file.
pub fn save(path: &Path, settings: &Settings) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(settings).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

/// Parses a global shortcut such as `CommandOrControl+Alt+Shift+T`. Empty means "no shortcut".
/// A shortcut must use Ctrl, Alt, Super/Cmd or Meta, so it never swallows ordinary typing.
pub fn validate_hotkey(accelerator: &str) -> Result<Option<Shortcut>, String> {
    let accelerator = accelerator.trim();
    if accelerator.is_empty() {
        return Ok(None);
    }
    if accelerator.len() > MAX_ACCELERATOR_LEN {
        return Err("That shortcut is too long.".into());
    }
    let shortcut: Shortcut = accelerator
        .parse()
        .map_err(|e| format!("\"{accelerator}\" is not a valid shortcut ({e})."))?;
    let strong = Modifiers::CONTROL | Modifiers::ALT | Modifiers::SUPER | Modifiers::META;
    if !shortcut.mods.intersects(strong) {
        return Err("Use at least one of Ctrl, Alt or Cmd/Super, so the shortcut never captures ordinary typing.".into());
    }
    Ok(Some(shortcut))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("trinetra-glance-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join(FILE_NAME)
    }

    #[test]
    fn missing_file_gives_defaults_without_error() {
        let (s, err) = load(&temp("missing"));
        assert_eq!(s, Settings::default());
        assert!(err.is_none());
    }

    #[test]
    fn round_trip() {
        let path = temp("roundtrip");
        let s = Settings {
            hotkey: "Ctrl+Alt+G".into(),
            close_notice_shown: true,
            widget: WindowPrefs { open: true, position: Some((-1200, 40)) },
            hud: WindowPrefs { open: false, position: None },
        };
        save(&path, &s).unwrap();
        assert_eq!(load(&path), (s, None));
        assert!(!path.with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn corrupt_or_huge_file_falls_back_to_defaults() {
        let path = temp("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{\"hotkey\": 12, ").unwrap();
        let (s, err) = load(&path);
        assert_eq!(s, Settings::default());
        assert!(err.unwrap().contains("unreadable"));

        std::fs::write(&path, vec![b' '; 70 * 1024]).unwrap();
        let (s, err) = load(&path);
        assert_eq!(s, Settings::default());
        assert!(err.unwrap().contains("too large"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn partial_file_keeps_defaults_for_missing_fields() {
        let path = temp("partial");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, br#"{"closeNoticeShown": true, "unknownField": 1}"#).unwrap();
        let (s, err) = load(&path);
        assert!(err.is_none());
        assert!(s.close_notice_shown);
        assert_eq!(s.hotkey, DEFAULT_HOTKEY);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn hotkey_validation() {
        assert!(validate_hotkey(DEFAULT_HOTKEY).unwrap().is_some());
        assert!(validate_hotkey("Ctrl+Shift+F9").unwrap().is_some());
        assert!(validate_hotkey("  ").unwrap().is_none(), "empty disables");
        assert!(validate_hotkey("T").is_err(), "no modifier");
        assert!(validate_hotkey("Shift+T").is_err(), "shift alone captures typing");
        assert!(validate_hotkey("Ctrl+Banana").is_err());
        assert!(validate_hotkey(&"Ctrl+".repeat(40)).is_err());
    }
}
