//! Reports over the accounting store: periods (5-minute … year) for one interface or for the
//! internet estimate, each saying whether its bytes were measured, recovered or unavailable.

use super::store::{Store, Tier, bucket_end, bucket_start};
use super::{MEASURED_S, REC_RX, REC_TX, RX, TX};
use jiff::Timestamp;
use jiff::civil::Weekday;
use std::collections::HashMap;
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Granularity {
    FiveMin,
    Hour,
    Day,
    Week,
    Month,
    Year,
}

/// What to total. `None` = the internet estimate: physical interfaces only (Ethernet, Wi-Fi,
/// cellular). VPN and virtual adapters carry traffic that also crosses a physical interface, so
/// adding them would count it twice; they are reported individually instead.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub from: i64,
    pub to: i64,
    pub granularity: Granularity,
    pub interface: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    pub start: i64,
    pub end: i64,
    /// Measured by sampling the counters
    pub rx: u64,
    pub tx: u64,
    /// Recovered from counter changes while not sampling (exact bytes; timing within the gap
    /// estimated, spread evenly)
    pub rec_rx: u64,
    pub rec_tx: u64,
    /// Seconds of the period that were sampled
    pub measured_secs: u64,
    /// "measured" (≥ 90 % sampled), "partial", "recovered" (only recovered bytes), "unavailable"
    pub state: &'static str,
}

impl Period {
    fn total(&self) -> u64 {
        self.rx + self.tx + self.rec_rx + self.rec_tx
    }
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub detail: String,
    pub last_seen: i64,
    /// Counted in the internet estimate
    pub internet: bool,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub granularity: Granularity,
    /// The stored resolution actually used (coarser than asked when finer data has expired)
    pub resolution: &'static str,
    pub periods: Vec<Period>,
    pub total: Period,
    /// Busiest period (combined in + out), if any traffic
    pub peak: Option<Period>,
    pub interfaces: Vec<InterfaceInfo>,
    /// Interfaces included in this report
    pub included: Vec<String>,
    /// When recording began (earliest stored month), unix seconds
    pub recording_since: Option<i64>,
    pub notes: Vec<String>,
}

fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::FiveMin => "5 minutes",
        Tier::Hour => "hour",
        Tier::Day => "day",
        Tier::Month => "month",
    }
}

/// Period boundaries for `g` covering `[from, to)`.
fn boundaries(store: &Store, g: Granularity, from: i64, to: i64) -> Vec<(i64, i64)> {
    let tz = store.time_zone();
    let mut out = Vec::new();
    let (tier, mut t) = match g {
        Granularity::FiveMin => (Tier::FiveMin, bucket_start(Tier::FiveMin, from, tz)),
        Granularity::Hour => (Tier::Hour, bucket_start(Tier::Hour, from, tz)),
        Granularity::Day | Granularity::Week => (Tier::Day, bucket_start(Tier::Day, from, tz)),
        Granularity::Month | Granularity::Year => (Tier::Month, bucket_start(Tier::Month, from, tz)),
    };
    if g == Granularity::Week {
        // back to Monday
        while let Ok(ts) = Timestamp::from_second(t) {
            if ts.to_zoned(tz.clone()).weekday() == Weekday::Monday {
                break;
            }
            t = bucket_start(Tier::Day, t - 3_600, tz);
        }
    }
    if g == Granularity::Year {
        while let Ok(ts) = Timestamp::from_second(t) {
            if ts.to_zoned(tz.clone()).month() == 1 {
                break;
            }
            t = bucket_start(Tier::Month, t - 86_400, tz);
        }
    }
    // bounded: at most ~5 years of days or 2 weeks of 5-minute periods are ever asked for
    while t < to && out.len() < 20_000 {
        let mut end = bucket_end(tier, t, tz);
        if g == Granularity::Week {
            for _ in 0..6 {
                end = bucket_end(Tier::Day, end, tz);
            }
        } else if g == Granularity::Year {
            for _ in 0..11 {
                end = bucket_end(Tier::Month, end, tz);
            }
        }
        out.push((t, end));
        t = end;
    }
    out
}

/// Builds a report.
///
/// # Errors
/// When SQLite fails.
#[allow(clippy::too_many_lines)] // one linear pass: tier choice, periods, states, notes
pub fn build(store: &Store, req: &Request, now: i64) -> Result<Report, String> {
    let to = req.to.min(now + 1).max(req.from + 1);
    let series = store.series();
    let interfaces: Vec<InterfaceInfo> = series
        .iter()
        .map(|s| InterfaceInfo {
            id: s.id.clone(),
            name: s.label.clone(),
            kind: s.kind.clone(),
            detail: s.detail.clone(),
            last_seen: s.last_seen,
            internet: s.kind == "physical",
        })
        .collect();
    let included: Vec<String> = match &req.interface {
        Some(id) => vec![id.clone()],
        None => interfaces.iter().filter(|i| i.internet).map(|i| i.id.clone()).collect(),
    };
    let mut notes = Vec::new();
    // finest stored tier that serves the granularity and still covers `from`
    let wanted = match req.granularity {
        Granularity::FiveMin => Tier::FiveMin,
        Granularity::Hour => Tier::Hour,
        Granularity::Day | Granularity::Week => Tier::Day,
        Granularity::Month | Granularity::Year => Tier::Month,
    };
    let retention = store.retention();
    let kept_from = |t: Tier| -> i64 {
        let days = match t {
            Tier::FiveMin => Some(retention.five_min_days),
            Tier::Hour => Some(retention.hour_days),
            Tier::Day => Some(retention.day_days),
            Tier::Month => retention.month_days,
        };
        days.map_or(i64::MIN, |d| now - i64::try_from(d).unwrap_or(i64::MAX / 86_400) * 86_400)
    };
    let mut tier = wanted;
    for t in Tier::ALL.into_iter().filter(|t| *t >= wanted) {
        tier = t;
        if kept_from(t) <= req.from {
            break;
        }
    }
    let granularity = if tier == wanted {
        req.granularity
    } else {
        notes.push(format!(
            "Data this old is kept per {}, so periods are shown at that resolution.",
            tier_name(tier)
        ));
        match tier {
            Tier::FiveMin => Granularity::FiveMin,
            Tier::Hour => Granularity::Hour,
            Tier::Day => Granularity::Day,
            Tier::Month => Granularity::Month,
        }
    };
    let bounds = boundaries(store, granularity, req.from, to);
    let (lo, hi) = (bounds.first().map_or(req.from, |b| b.0), bounds.last().map_or(to, |b| b.1));
    let rows = store.query(tier, lo, hi, &included)?;
    // sum rows into periods (rows are bucket starts of `tier`; periods may span several)
    let mut by_start: HashMap<i64, HashMap<&str, u64>> = HashMap::new();
    for r in &rows {
        *by_start.entry(r.start).or_default().entry(r.metric.as_str()).or_default() += r.value;
    }
    let mut starts: Vec<i64> = by_start.keys().copied().collect();
    starts.sort_unstable();
    let mut periods: Vec<Period> = bounds
        .iter()
        .map(|&(start, end)| {
            let mut p = Period { start, end, ..Period::default() };
            for s in starts.iter().filter(|s| **s >= start && **s < end) {
                let m = &by_start[s];
                let g = |k: &str| m.get(k).copied().unwrap_or(0);
                p.rx += g(RX);
                p.tx += g(TX);
                p.rec_rx += g(REC_RX);
                p.rec_tx += g(REC_TX);
                // coverage is per interface; with several interfaces use the best covered one
                p.measured_secs += g(MEASURED_S);
            }
            p
        })
        .collect();
    let n = u64::try_from(included.len().max(1)).unwrap_or(1);
    for p in &mut periods {
        let len = u64::try_from((p.end.min(now) - p.start).max(1)).unwrap_or(1);
        // measured seconds were summed over the included interfaces
        let covered = (p.measured_secs / n).min(len);
        p.measured_secs = covered;
        p.state = if covered * 10 >= len * 9 {
            "measured"
        } else if covered > 0 {
            "partial"
        } else if p.rec_rx + p.rec_tx > 0 {
            "recovered"
        } else {
            "unavailable"
        };
    }
    let mut total = Period { start: req.from, end: to, ..Period::default() };
    for p in &periods {
        total.rx += p.rx;
        total.tx += p.tx;
        total.rec_rx += p.rec_rx;
        total.rec_tx += p.rec_tx;
        total.measured_secs += p.measured_secs;
    }
    total.state = if periods.iter().all(|p| p.state == "measured") { "measured" } else { "partial" };
    let peak = periods.iter().filter(|p| p.total() > 0).max_by_key(|p| p.total()).cloned();
    if req.interface.is_none() && interfaces.iter().any(|i| !i.internet) {
        notes.push(
            "Internet estimate: physical interfaces only. VPN and virtual adapters are listed separately; their traffic also crosses a physical interface."
                .into(),
        );
    }
    if periods.iter().any(|p| p.rec_rx + p.rec_tx > 0) {
        notes.push(
            "Some traffic was recovered from the system counters while Trinetra wasn't sampling (closed, asleep, restarted). The amounts are exact; when within the gap they happened is estimated."
                .into(),
        );
    }
    Ok(Report {
        granularity,
        resolution: tier_name(tier),
        periods,
        total,
        peak,
        interfaces,
        included,
        recording_since: store.earliest(Tier::Month),
        notes,
    })
}

/// CSV of a report (one row per period), for spreadsheets.
#[must_use]
pub fn csv(r: &Report) -> String {
    let mut out = String::from(
        "period_start,period_end,download_bytes,upload_bytes,recovered_download_bytes,recovered_upload_bytes,total_bytes,measured_seconds,state\n",
    );
    let iso = |t: i64| Timestamp::from_second(t).map_or_else(|_| t.to_string(), |ts| ts.to_string());
    for p in &r.periods {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{}",
            iso(p.start),
            iso(p.end),
            p.rx,
            p.tx,
            p.rec_rx,
            p.rec_tx,
            p.total(),
            p.measured_secs,
            p.state
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::accounting::store::SeriesInfo;
    use jiff::tz::TimeZone;

    const T: i64 = 1_772_913_600; // 2026-03-07 12:00 America/Vancouver

    fn store() -> Store {
        let mut s = Store::in_memory(TimeZone::get("America/Vancouver").unwrap()).unwrap();
        for (id, kind) in [("wifi", "physical"), ("vpn", "tunnel")] {
            s.note_series(SeriesInfo { id: id.into(), label: id.into(), kind: kind.into(), detail: String::new(), first_seen: T, last_seen: T });
        }
        s
    }

    #[test]
    fn internet_estimate_excludes_tunnels_and_states_are_honest() {
        let mut s = store();
        s.add("wifi", RX, T, T + 300, 1_000);
        s.add("wifi", MEASURED_S, T, T + 300, 300);
        s.add("vpn", RX, T, T + 300, 900); // also crossed wifi: must not be added
        s.add("wifi", REC_RX, T + 3_600, T + 3_900, 50);
        s.flush(&[]).unwrap();
        let r = build(&s, &Request { from: T, to: T + 7_200, granularity: Granularity::Hour, interface: None }, T + 7_200).unwrap();
        assert_eq!(r.included, vec!["wifi".to_string()]);
        assert_eq!(r.total.rx, 1_000);
        assert_eq!(r.total.rec_rx, 50);
        assert_eq!(r.periods.len(), 2);
        assert_eq!(r.periods[0].state, "partial", "5 of 60 minutes sampled");
        assert_eq!(r.periods[1].state, "recovered");
        let vpn = build(&s, &Request { from: T, to: T + 7_200, granularity: Granularity::Hour, interface: Some("vpn".into()) }, T + 7_200).unwrap();
        assert_eq!(vpn.total.rx, 900);
    }

    #[test]
    fn weeks_start_on_monday_and_years_in_january() {
        let s = store();
        let w = boundaries(&s, Granularity::Week, T, T + 1);
        let tz = s.time_zone().clone();
        assert_eq!(Timestamp::from_second(w[0].0).unwrap().to_zoned(tz.clone()).weekday(), Weekday::Monday);
        assert_eq!(w[0].1 - w[0].0, 7 * 86_400 - 3_600, "this week contains the DST change");
        let y = boundaries(&s, Granularity::Year, T, T + 1);
        assert_eq!(Timestamp::from_second(y[0].0).unwrap().to_zoned(tz).month(), 1);
    }

    #[test]
    fn old_ranges_fall_back_to_coarser_tiers() {
        let mut s = store();
        s.add("wifi", RX, T, T + 60, 7);
        s.flush(&[]).unwrap();
        let now = T + 30 * 86_400; // 5-minute data is kept 7 days
        let r = build(&s, &Request { from: T, to: T + 86_400, granularity: Granularity::FiveMin, interface: None }, now).unwrap();
        assert_eq!(r.resolution, "hour");
        assert_eq!(r.total.rx, 7);
        assert!(!r.notes.is_empty());
    }

    #[test]
    fn csv_has_one_row_per_period() {
        let mut s = store();
        s.add("wifi", TX, T, T + 60, 42);
        s.flush(&[]).unwrap();
        let r = build(&s, &Request { from: T, to: T + 3_600, granularity: Granularity::Hour, interface: None }, T + 3_600).unwrap();
        let c = csv(&r);
        assert_eq!(c.lines().count(), 2);
        assert!(c.lines().nth(1).unwrap().contains(",42,"));
    }
}
