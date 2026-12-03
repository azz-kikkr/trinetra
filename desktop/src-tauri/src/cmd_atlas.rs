//! Tauri commands: Internet Atlas investigations (RDAP, WHOIS, DNS, geolocation, routing).
//! OWNER: Internet intelligence workstream. Add commands here and list them in this module's block in main.rs.
//!
//! Offline commands (`atlas_overview`, `atlas_local`, `atlas_*_info`, `atlas_city_status`) never
//! touch the network. Every other command is called only from an explicit button and refuses
//! private/special targets in the backend.

use std::path::PathBuf;

use tauri::Manager as _;
use trinetra_core::backend::Monitor;
use trinetra_core::backend::atlas::bootstrap::{self, BootstrapInfo};
use trinetra_core::backend::atlas::dns::{self, Dns};
use trinetra_core::backend::atlas::geo::{self, CityDbStatus};
use trinetra_core::backend::atlas::rdap::{self, Rdap};
use trinetra_core::backend::atlas::whois::{self, Whois};
use trinetra_core::backend::atlas::{AtlasLocal, AtlasOverview, RawTarget, Target};
use trinetra_core::backend::intel::{self, AsRouting, Measurement, Neighbours, Routing, RoutingHistory};

fn data_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path().app_local_data_dir().ok()
}

fn required_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    data_dir(app).ok_or_else(|| "The app data folder is unavailable".to_string())
}

fn external(target: &RawTarget) -> Result<Target, String> {
    let t = Target::parse(target)?;
    t.external_allowed()?;
    Ok(t)
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn atlas_overview(monitor: tauri::State<'_, Monitor>) -> AtlasOverview {
    monitor.atlas_overview()
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn atlas_local(app: tauri::AppHandle, monitor: tauri::State<'_, Monitor>, target: RawTarget) -> Result<AtlasLocal, String> {
    let t = Target::parse(&target)?;
    Ok(monitor.atlas_local(&t, data_dir(&app).as_deref()))
}

/// RIPEstat: prefix overview, RPKI and AS paths (address/prefix) or holder and announced prefixes (ASN).
#[tauri::command]
pub async fn atlas_routing(target: RawTarget) -> Result<Routing, String> {
    match external(&target)? {
        Target::Ip(ip) => intel::routing(ip).await,
        Target::Prefix(n) => intel::routing_resource(&n.to_string()).await,
        _ => Err("Routing overview applies to addresses and prefixes; use atlas_as_routing for ASNs".into()),
    }
}

#[tauri::command]
pub async fn atlas_as_routing(asn: u32) -> Result<AsRouting, String> {
    external(&RawTarget { kind: "asn".into(), value: asn.to_string() })?;
    intel::as_routing(asn).await
}

#[tauri::command]
pub async fn atlas_routing_history(target: RawTarget) -> Result<RoutingHistory, String> {
    let t = external(&target)?;
    if matches!(t, Target::Domain(_)) {
        return Err("Routing history applies to addresses, prefixes and ASNs".into());
    }
    intel::routing_history(&t.label()).await
}

#[tauri::command]
pub async fn atlas_neighbours(asn: u32) -> Result<Neighbours, String> {
    external(&RawTarget { kind: "asn".into(), value: asn.to_string() })?;
    intel::asn_neighbours(asn).await
}

#[tauri::command]
pub async fn atlas_rdap(app: tauri::AppHandle, target: RawTarget) -> Result<Rdap, String> {
    let t = external(&target)?;
    rdap::lookup(&t, data_dir(&app).as_deref()).await
}

#[tauri::command]
pub async fn atlas_whois(target: RawTarget) -> Result<Whois, String> {
    let t = external(&target)?;
    whois::lookup(&t).await
}

#[tauri::command]
pub async fn atlas_dns(target: RawTarget) -> Result<Dns, String> {
    let t = external(&target)?;
    dns::lookup(&t).await
}

/// The system's configured DNS resolvers (offline; shown before a DNS lookup).
#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn atlas_resolvers() -> Vec<std::net::IpAddr> {
    dns::system_resolvers()
}

/// TCP handshake timing and traceroute; public addresses only.
#[tauri::command]
pub async fn atlas_trace(address: std::net::IpAddr, port: Option<u16>) -> Result<Measurement, String> {
    let t = external(&RawTarget { kind: "ip".into(), value: address.to_string() })?;
    let Target::Ip(ip) = t else {
        return Err("Not an address".into());
    };
    tauri::async_runtime::spawn_blocking(move || intel::measure(ip, port))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn atlas_bootstrap_info(app: tauri::AppHandle) -> BootstrapInfo {
    bootstrap::info(data_dir(&app).as_deref())
}

#[tauri::command]
pub async fn atlas_bootstrap_refresh(app: tauri::AppHandle) -> Result<BootstrapInfo, String> {
    bootstrap::refresh(&required_dir(&app)?).await
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn atlas_city_status(app: tauri::AppHandle) -> Result<CityDbStatus, String> {
    Ok(geo::city_status(&required_dir(&app)?))
}

#[tauri::command]
pub async fn atlas_city_download(app: tauri::AppHandle) -> Result<CityDbStatus, String> {
    geo::city_download(required_dir(&app)?).await
}

#[tauri::command(async)] // off the main thread: may lock the monitor or touch files
pub fn atlas_city_remove(app: tauri::AppHandle) -> Result<CityDbStatus, String> {
    geo::city_remove(&required_dir(&app)?)
}
