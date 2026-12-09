//! Estimated IP geolocation, offline: the bundled DB-IP IP to Country Lite database, and the
//! optional DB-IP IP to City Lite database the user may download explicitly (CC BY 4.0,
//! about 120 MB compressed — too large to bundle).
//!
//! These are estimates of where an address is used, from DB-IP; they are not registration
//! records and not the location of any particular server or person.

use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use maxminddb::Reader;
use serde::Serialize;

use super::fetch;
use super::guard::clean_line;
use crate::mmdb::asn::ASN_MMDB;
use crate::mmdb::country::COUNTRY_MMDB;

pub const ATTRIBUTION: &str = "IP Geolocation by DB-IP (db-ip.com), CC BY 4.0";
pub const COUNTRY_SOURCE: &str = "DB-IP IP to Country Lite (bundled)";
pub const CITY_SOURCE: &str = "DB-IP IP to City Lite (downloaded)";
const CITY_FILE: &str = "dbip-city-lite.mmdb";
/// Compressed and decompressed size limits for the City Lite download
const MAX_GZ: u64 = 250 * 1024 * 1024;
const MAX_MMDB: u64 = 600 * 1024 * 1024;
const DOWNLOAD_DEADLINE: Duration = Duration::from_mins(20);
const STALL: Duration = Duration::from_secs(15);

static COUNTRY_DB: LazyLock<Option<Reader<&'static [u8]>>> =
    LazyLock::new(|| Reader::from_source(COUNTRY_MMDB).ok());
static ASN_DB: LazyLock<Option<Reader<&'static [u8]>>> = LazyLock::new(|| Reader::from_source(ASN_MMDB).ok());

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Geo {
    pub country_code: String,
    pub country_name: String,
    /// Only with the City Lite database
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub source: &'static str,
    pub attribution: &'static str,
}

/// Estimated country from the bundled database.
#[must_use]
pub fn country(ip: IpAddr) -> Option<Geo> {
    let r = COUNTRY_DB.as_ref()?.lookup(ip).ok()?;
    let c: maxminddb::geoip2::Country<'_> = r.decode().ok()??;
    let code = c.country.iso_code?;
    Some(Geo {
        country_code: code.to_string(),
        country_name: c.country.names.english.unwrap_or(code).to_string(),
        source: COUNTRY_SOURCE,
        attribution: ATTRIBUTION,
        ..Geo::default()
    })
}

/// Build date of a database, `YYYY-MM-DD` (UTC).
fn build_date<S: AsRef<[u8]>>(r: &Reader<S>) -> String {
    i64::try_from(r.metadata().build_epoch)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(String::new, |t| t.strftime("%Y-%m-%d").to_string())
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseInfo {
    pub name: &'static str,
    pub built: String,
}

/// The bundled databases and their build dates.
#[must_use]
pub fn bundled_info() -> Vec<DatabaseInfo> {
    let mut v = Vec::new();
    if let Some(r) = COUNTRY_DB.as_ref() {
        v.push(DatabaseInfo { name: "DB-IP IP to Country Lite", built: build_date(r) });
    }
    if let Some(r) = ASN_DB.as_ref() {
        v.push(DatabaseInfo { name: "DB-IP IP to ASN Lite", built: build_date(r) });
    }
    v
}

// --- optional City Lite database -------------------------------------------------------------

fn city_path(data_dir: &Path) -> PathBuf {
    data_dir.join("atlas").join(CITY_FILE)
}

type CityReader = Arc<Reader<Vec<u8>>>;
static CITY: LazyLock<Mutex<Option<CityReader>>> = LazyLock::new(Mutex::default);
static DOWNLOADING: AtomicBool = AtomicBool::new(false);
static PROGRESS: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static LAST_ERROR: LazyLock<Mutex<Option<String>>> = LazyLock::new(Mutex::default);

fn city_reader(data_dir: Option<&Path>) -> Option<Arc<Reader<Vec<u8>>>> {
    let mut c = CITY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if c.is_none() {
        let path = city_path(data_dir?);
        if path.is_file() {
            *c = open_city(&path).ok().map(Arc::new);
        }
    }
    c.clone()
}

fn open_city(path: &Path) -> Result<Reader<Vec<u8>>, String> {
    let r = Reader::open_readfile(path).map_err(|e| e.to_string())?;
    let kind = r.metadata().database_type.to_ascii_lowercase();
    if !kind.contains("city") {
        return Err(format!("not a city database ({kind})"));
    }
    // sanity check: a well-known public address must have a country
    let probe: Option<maxminddb::geoip2::City<'_>> =
        r.lookup("1.1.1.1".parse().map_err(|_| "probe")?).ok().and_then(|l| l.decode().ok().flatten());
    if probe.and_then(|c| c.country.iso_code).is_none() {
        return Err("the database failed a sanity lookup".into());
    }
    Ok(r)
}

/// Estimated location: region and city when the City Lite database is present, else country.
#[must_use]
pub fn locate(ip: IpAddr, data_dir: Option<&Path>) -> Option<Geo> {
    if let Some(r) = city_reader(data_dir)
        && let Some(c) = r
            .lookup(ip)
            .ok()
            .and_then(|l| l.decode::<maxminddb::geoip2::City<'_>>().ok().flatten())
        && let Some(code) = c.country.iso_code
    {
        let name = |n: Option<&str>| n.map(|s| clean_line(s, 120)).filter(|s| !s.is_empty());
        return Some(Geo {
            country_code: code.to_string(),
            country_name: c.country.names.english.unwrap_or(code).to_string(),
            region: c.subdivisions.first().and_then(|s| name(s.names.english)),
            city: name(c.city.names.english),
            latitude: c.location.latitude,
            longitude: c.location.longitude,
            source: CITY_SOURCE,
            attribution: ATTRIBUTION,
        });
    }
    country(ip)
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CityDbStatus {
    pub present: bool,
    pub size_bytes: u64,
    pub built: String,
    pub downloading: bool,
    pub progress_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
    /// Where the file comes from and what the download sends
    pub source_url: String,
    pub approx_download_mb: u32,
    pub licence: &'static str,
}

/// `https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz` for this and last month
/// (a month's file appears early in that month).
fn candidate_urls() -> Vec<String> {
    let now = jiff::Zoned::now().with_time_zone(jiff::tz::TimeZone::UTC);
    let this = now.date();
    let last = this.first_of_month().yesterday().unwrap_or(this);
    [this, last]
        .iter()
        .map(|d| format!("https://download.db-ip.com/free/dbip-city-lite-{}.mmdb.gz", d.strftime("%Y-%m")))
        .collect()
}

#[must_use]
pub fn city_status(data_dir: &Path) -> CityDbStatus {
    let path = city_path(data_dir);
    let size = std::fs::metadata(&path).map_or(0, |m| m.len());
    // only report the build date when already loaded: loading costs the file's size in memory
    let built = CITY
        .lock()
        .ok()
        .and_then(|c| c.as_ref().map(|r| build_date(r)))
        .unwrap_or_default();
    CityDbStatus {
        present: size > 0,
        size_bytes: size,
        built,
        downloading: DOWNLOADING.load(Ordering::Relaxed),
        progress_bytes: PROGRESS.load(Ordering::Relaxed),
        total_bytes: TOTAL.load(Ordering::Relaxed),
        error: LAST_ERROR.lock().ok().and_then(|e| e.clone()),
        source_url: candidate_urls().into_iter().next().unwrap_or_default(),
        approx_download_mb: 120,
        licence: "CC BY 4.0 — attribution to DB-IP is shown wherever its data appears",
    }
}

/// Deletes the downloaded database and releases its memory.
///
/// # Errors
/// When the file can't be removed.
pub fn city_remove(data_dir: &Path) -> Result<CityDbStatus, String> {
    *CITY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let path = city_path(data_dir);
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    Ok(city_status(data_dir))
}

/// Downloads DB-IP IP to City Lite (explicit user action): one HTTPS GET to download.db-ip.com
/// (which sees this computer's public address and the time, nothing else), decompresses it with
/// size limits, verifies it opens as a city database and passes a sanity lookup, then installs it.
///
/// # Errors
/// When a download is already running, the download fails or the file doesn't verify.
pub async fn city_download(data_dir: PathBuf) -> Result<CityDbStatus, String> {
    if DOWNLOADING.swap(true, Ordering::SeqCst) {
        return Err("A download is already running".into());
    }
    PROGRESS.store(0, Ordering::Relaxed);
    TOTAL.store(0, Ordering::Relaxed);
    let result = fetch::with_deadline(DOWNLOAD_DEADLINE, download_and_install(data_dir.clone())).await;
    DOWNLOADING.store(false, Ordering::SeqCst);
    if let Ok(mut e) = LAST_ERROR.lock() {
        e.clone_from(&result.as_ref().err().cloned());
    }
    result.map(|()| city_status(&data_dir))
}

async fn download_and_install(data_dir: PathBuf) -> Result<(), String> {
    let dir = data_dir.join("atlas");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let gz = dir.join("dbip-city-lite.mmdb.gz.part");
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() > fetch::MAX_REDIRECTS || !fetch::redirect_allowed(a.url(), Some(".mmdb.gz")) {
                a.error("redirect refused")
            } else {
                a.follow()
            }
        }))
        .connect_timeout(STALL)
        .read_timeout(STALL)
        .user_agent(format!("Trinetra/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let mut last_err = String::from("no download location");
    for url in candidate_urls() {
        match fetch_to_file(&client, &url, &gz).await {
            Ok(()) => {
                last_err.clear();
                break;
            }
            Err(e) => last_err = format!("{url}: {e}"),
        }
    }
    if !last_err.is_empty() {
        let _ = std::fs::remove_file(&gz);
        return Err(last_err);
    }
    let target = city_path(&data_dir);
    let tmp = dir.join("dbip-city-lite.mmdb.tmp");
    let (gz2, tmp2) = (gz.clone(), tmp.clone());
    let verified = tokio::task::spawn_blocking(move || -> Result<Reader<Vec<u8>>, String> {
        gunzip_capped(&gz2, &tmp2, MAX_MMDB)?;
        open_city(&tmp2)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    let _ = std::fs::remove_file(&gz);
    let reader = match verified {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("verification failed: {e}"));
        }
    };
    *CITY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    std::fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
    *CITY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(reader));
    Ok(())
}

async fn fetch_to_file(client: &reqwest::Client, url: &str, path: &Path) -> Result<(), String> {
    use tokio::io::AsyncWriteExt as _;
    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let total = resp.content_length().unwrap_or(0);
    if total > MAX_GZ {
        return Err("file larger than expected; refused".into());
    }
    TOTAL.store(total, Ordering::Relaxed);
    let mut file = tokio::fs::File::create(path).await.map_err(|e| e.to_string())?;
    let mut written = 0u64;
    let started = Instant::now();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        written += chunk.len() as u64;
        if written > MAX_GZ {
            return Err("file larger than expected; refused".into());
        }
        file.write_all(&chunk).await.map_err(|e| e.to_string())?;
        PROGRESS.store(written, Ordering::Relaxed);
        if started.elapsed() > DOWNLOAD_DEADLINE {
            return Err("download took too long".into());
        }
    }
    file.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

/// Decompresses `src` into `dst`, refusing output larger than `max` bytes.
fn gunzip_capped(src: &Path, dst: &Path, max: u64) -> Result<(), String> {
    let f = std::fs::File::open(src).map_err(|e| e.to_string())?;
    let mut dec = flate2::read::GzDecoder::new(std::io::BufReader::new(f)).take(max + 1);
    let mut out = std::fs::File::create(dst).map_err(|e| e.to_string())?;
    let n = std::io::copy(&mut dec, &mut out).map_err(|e| format!("not a valid gzip file: {e}"))?;
    if n > max {
        drop(out);
        let _ = std::fs::remove_file(dst);
        return Err("decompressed file larger than expected; refused".into());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn bundled_country() {
        let g = country("8.8.8.8".parse().unwrap()).unwrap();
        assert_eq!(g.country_code, "US");
        assert!(g.city.is_none() && g.attribution.contains("DB-IP"));
        assert!(country("10.0.0.1".parse().unwrap()).is_none());
        assert_eq!(bundled_info().len(), 2);
    }

    #[test]
    fn country_only_without_city_db() {
        let dir = std::env::temp_dir().join(format!("trinetra-atlas-geo-{}", std::process::id()));
        let g = locate("1.1.1.1".parse().unwrap(), Some(&dir)).unwrap();
        assert_eq!(g.source, COUNTRY_SOURCE);
        assert!(!city_status(&dir).present);
        // an invalid file is not accepted as a city database
        std::fs::create_dir_all(&dir).unwrap();
        let bogus = dir.join("x.mmdb");
        std::fs::write(&bogus, b"not a database").unwrap();
        assert!(open_city(&bogus).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gunzip_is_capped() {
        let dir = std::env::temp_dir().join(format!("trinetra-atlas-gz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (src, dst) = (dir.join("a.gz"), dir.join("a"));
        let mut enc = flate2::write::GzEncoder::new(std::fs::File::create(&src).unwrap(), flate2::Compression::fast());
        enc.write_all(&vec![0u8; 100_000]).unwrap();
        enc.finish().unwrap();
        assert!(gunzip_capped(&src, &dst, 1000).is_err());
        assert!(!dst.exists());
        assert!(gunzip_capped(&src, &dst, 200_000).is_ok());
        std::fs::write(&src, b"garbage").unwrap();
        assert!(gunzip_capped(&src, &dst, 1000).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_urls_are_https_db_ip() {
        let u = candidate_urls();
        assert_eq!(u.len(), 2);
        assert!(u.iter().all(|x| x.starts_with("https://download.db-ip.com/free/dbip-city-lite-") && x.ends_with(".mmdb.gz")));
    }
}
