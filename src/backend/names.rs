//! Recognizable application names: the product name an executable declares in its version
//! information, well-known Windows components, and the file name as a last resort.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppName {
    pub name: String,
    /// Part of Windows: in the Windows directory, or a well-known component whose path Windows
    /// doesn't disclose
    pub windows: bool,
}

/// Windows components that commonly run without a readable path. Names describe the host
/// process only, never which of the services inside it made a connection.
const WINDOWS_COMPONENTS: [(&str, &str); 12] = [
    ("svchost", "Windows services (svchost)"),
    ("system", "Windows (System)"),
    ("[system process]", "Windows (closing connections)"),
    ("services", "Windows services"),
    ("lsass", "Windows sign-in (lsass)"),
    ("spoolsv", "Windows print spooler"),
    ("dashost", "Windows device association"),
    ("wudfhost", "Windows driver host"),
    ("searchhost", "Windows Search"),
    ("msmpeng", "Microsoft Defender"),
    ("mpdefendercoreservice", "Microsoft Defender"),
    ("nissrv", "Microsoft Defender"),
];

static CACHE: LazyLock<Mutex<HashMap<(String, String), AppName>>> = LazyLock::new(Mutex::default);

/// File name without `.exe` or an updater's `.exe.old.<n>` suffix.
#[must_use]
pub fn stem(file_name: &str) -> &str {
    let lower = file_name.to_ascii_lowercase();
    match lower.find(".exe") {
        Some(i) => &file_name[..i],
        None => file_name,
    }
}

/// Recognizable name of the program `file_name` at `path` (which may be empty when Windows
/// doesn't disclose it).
#[must_use]
pub fn app_name(file_name: &str, path: &str) -> AppName {
    let key = (file_name.to_string(), path.to_string());
    if let Some(n) = CACHE.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return n;
    }
    let stem = stem(file_name);
    let lower = stem.to_ascii_lowercase();
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()).to_lowercase();
    let in_windows_dir = !path.is_empty() && path.to_lowercase().starts_with(&system_root);
    let name = if let Some((_, n)) = WINDOWS_COMPONENTS.iter().find(|(k, _)| *k == lower) {
        AppName {
            name: (*n).to_string(),
            windows: true,
        }
    } else {
        let hidden_system32 = path.is_empty()
            && std::path::Path::new(&system_root).join("System32").join(format!("{stem}.exe")).is_file();
        AppName {
            name: product_name(path).unwrap_or_else(|| stem.to_string()),
            windows: in_windows_dir || hidden_system32,
        }
    };
    if let Ok(mut c) = CACHE.lock() {
        c.insert(key, name.clone());
    }
    name
}

/// `ProductName` from the executable's version resource, if it is a usable app name.
fn product_name(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let map = pelite::FileMap::open(path).ok()?;
    let file = pelite::PeFile::from_bytes(&map).ok()?;
    let info = file.resources().ok()?.version_info().ok()?;
    let lang = *info.translation().first()?;
    clean_product_name(&info.value(lang, "ProductName")?)
}

/// Drops trademark signs and rejects names that describe a platform rather than an app.
fn clean_product_name(raw: &str) -> Option<String> {
    let name: String = raw.trim_end_matches('\0').replace(['®', '™'], "").split_whitespace().collect::<Vec<_>>().join(" ");
    let generic = name.is_empty() || name.len() > 40 || name.contains("Operating System") || name.eq_ignore_ascii_case("node.js");
    (!generic).then_some(name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn names_windows_components_without_claiming_a_service() {
        let n = app_name("svchost.exe", "");
        assert_eq!(n, AppName { name: "Windows services (svchost)".into(), windows: true });
        assert!(app_name("[System Process]", "").windows);
        assert_eq!(stem("claude.exe.old.1796086139580"), "claude");
        assert_eq!(clean_product_name("Microsoft® Windows® Operating System"), None);
        assert_eq!(clean_product_name("Microsoft® Visual Studio®").unwrap(), "Microsoft Visual Studio");
    }

    #[cfg(windows)]
    #[test]
    fn reads_product_names_from_version_info() {
        let root = std::env::var("SystemRoot").unwrap();
        let notepad = format!("{root}\\System32\\notepad.exe");
        // Windows' own binaries declare the platform as product, so the file name is used
        let n = app_name("notepad.exe", &notepad);
        assert!(n.windows);
        assert_eq!(n.name, "notepad");
    }
}
