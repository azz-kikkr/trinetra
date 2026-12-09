//! Turns cumulative interface byte counters into traffic per time span (pure logic, no I/O).
//!
//! Every delta says how it was obtained:
//! - **measured**: between two samples taken by the running collector, a few seconds apart;
//! - **recovered**: the counters advanced while the collector wasn't sampling (app closed,
//!   machine asleep, a reboot, an interface reset). The bytes are exact (or, after a reset, a
//!   lower bound), but *when* within the span they happened is unknown.
//!
//! A first sight of an interface only sets a baseline: traffic from before Trinetra started
//! recording is not back-filled.

use std::time::Instant;

/// Last known counters of one interface, persisted across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterState {
    /// Interface instance (see `trinetra_ifstats::IfCounters::instance`)
    pub instance: u64,
    pub rx: u64,
    pub tx: u64,
    /// Unix seconds of the sample
    pub at: u64,
    /// Machine boot time (unix seconds) when the sample was taken; 0 if unknown
    pub boot: u64,
}

/// One sample of one interface.
#[derive(Clone, Debug)]
pub struct Reading {
    pub instance: u64,
    pub rx: u64,
    pub tx: u64,
    /// Unix seconds now
    pub at: u64,
    /// Machine boot time now (unix seconds; 0 if unknown)
    pub boot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Measured,
    Recovered,
}

/// Why a delta was recovered rather than measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Contiguous samples
    None,
    /// The collector wasn't sampling (app closed, sleep, missed samples)
    Gap,
    /// The machine restarted: counters since boot
    Reboot,
    /// The interface counters went backwards or the interface was recreated
    Reset,
}

impl Cause {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Cause::None => "measured",
            Cause::Gap => "gap",
            Cause::Reboot => "reboot",
            Cause::Reset => "reset",
        }
    }
}

/// Traffic over a span of time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delta {
    pub rx: u64,
    pub tx: u64,
    /// Unix seconds, `from < to`
    pub from: u64,
    pub to: u64,
    pub origin: Origin,
    pub cause: Cause,
}

/// Samples further apart than this many expected intervals count as a gap.
pub const GAP_FACTOR: u64 = 3;
/// Boot times that differ by less than this are the same boot (boot time is derived from uptime
/// and the wall clock, so it jitters).
pub const BOOT_TOLERANCE_SECS: u64 = 120;
/// More than this many bytes per second, sustained over a span, is not real traffic (a counter
/// glitch): 50 Gbit/s, well above any consumer link.
pub const MAX_BYTES_PER_SEC: u64 = 50_000_000_000 / 8;

/// What became of a sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// First sight (or nothing usable to compare with): only the baseline is stored
    Baseline,
    /// Traffic to record
    Delta(Delta),
    /// Discarded: the counters moved implausibly (reason for the log)
    Rejected(String),
}

/// Compares `cur` with the previous state of the same interface. `interval` is the expected
/// sampling interval in seconds; `mono_elapsed` is the monotonic time since `prev` when the
/// previous sample was taken by this same process (it overrides the wall clock, which can jump).
#[must_use]
pub fn step(prev: Option<&CounterState>, cur: &Reading, interval: u64, mono_elapsed: Option<u64>) -> Step {
    let Some(p) = prev else { return Step::Baseline };
    let same_boot = p.boot != 0 && cur.boot != 0 && p.boot.abs_diff(cur.boot) <= BOOT_TOLERANCE_SECS;
    // span start: the previous sample, unless the wall clock disagrees with the monotonic clock
    let from = match mono_elapsed {
        Some(e) if cur.at.abs_diff(p.at.saturating_add(e)) > 60 => cur.at.saturating_sub(e),
        _ => p.at,
    };
    let went_down = cur.rx < p.rx || cur.tx < p.tx;
    // A reboot restarts the counters. Boot time is derived from the wall clock and uptime, so a
    // clock change also moves it: only counters that went down confirm a reboot. (If they grew
    // past their old values after a reboot, the difference is counted: an undercount, never a
    // double count.)
    let rebooted = !same_boot && p.boot != 0 && cur.boot != 0 && went_down;
    let (rx, tx, from, cause) = if rebooted {
        // traffic since boot; the boot time bounds when it happened (never before the last sample)
        (cur.rx, cur.tx, cur.boot.clamp(p.at, cur.at), Cause::Reboot)
    } else if cur.instance != p.instance || went_down {
        // interface recreated, or its counters were reset: count what is there since (lower bound)
        let rx = if cur.instance != p.instance || cur.rx < p.rx { cur.rx } else { cur.rx - p.rx };
        let tx = if cur.instance != p.instance || cur.tx < p.tx { cur.tx } else { cur.tx - p.tx };
        (rx, tx, from, Cause::Reset)
    } else {
        // measured only between two samples of this same running collector: a previous sample
        // from an earlier run (no monotonic reading) means nothing sampled the span in between
        let gap = mono_elapsed.is_none() || cur.at.saturating_sub(from) > interval.saturating_mul(GAP_FACTOR).max(1);
        (cur.rx - p.rx, cur.tx - p.tx, from, if gap { Cause::Gap } else { Cause::None })
    };
    let to = cur.at.max(from + 1);
    let secs = to - from;
    if rx.max(tx) > MAX_BYTES_PER_SEC.saturating_mul(secs) {
        return Step::Rejected(format!(
            "counters moved {rx} B in / {tx} B out in {secs} s ({}): above any plausible link speed",
            cause.as_str()
        ));
    }
    Step::Delta(Delta {
        rx,
        tx,
        from,
        to,
        origin: if cause == Cause::None { Origin::Measured } else { Origin::Recovered },
        cause,
    })
}

/// The monotonic clock of the running process, for [`step`]'s `mono_elapsed`.
#[derive(Default)]
pub struct Clock {
    started: Option<Instant>,
}

impl Clock {
    /// Seconds since this clock's first reading (0 the first time).
    pub fn now(&mut self) -> u64 {
        self.started.get_or_insert_with(Instant::now).elapsed().as_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: u64 = 1_800_000_000; // boot
    fn st(rx: u64, tx: u64, at: u64) -> CounterState {
        CounterState { instance: 1, rx, tx, at, boot: B }
    }
    fn rd(rx: u64, tx: u64, at: u64) -> Reading {
        Reading { instance: 1, rx, tx, at, boot: B }
    }
    fn delta(s: Step) -> Delta {
        match s {
            Step::Delta(d) => d,
            other => panic!("expected a delta, got {other:?}"),
        }
    }

    #[test]
    fn first_sight_is_only_a_baseline() {
        assert_eq!(step(None, &rd(5_000, 9_000, B + 100), 15, None), Step::Baseline);
    }

    #[test]
    fn contiguous_samples_are_measured() {
        let d = delta(step(Some(&st(1_000, 2_000, B + 100)), &rd(1_500, 2_300, B + 115), 15, Some(15)));
        assert_eq!((d.rx, d.tx, d.from, d.to, d.origin, d.cause), (500, 300, B + 100, B + 115, Origin::Measured, Cause::None));
    }

    #[test]
    fn a_long_pause_is_recovered_not_measured() {
        // app closed for an hour, same boot: exact bytes, unknown timing
        let d = delta(step(Some(&st(1_000, 2_000, B + 100)), &rd(901_000, 52_000, B + 3_700), 15, None));
        assert_eq!((d.rx, d.tx, d.from, d.to), (900_000, 50_000, B + 100, B + 3_700));
        assert_eq!((d.origin, d.cause), (Origin::Recovered, Cause::Gap));
    }

    #[test]
    fn a_short_restart_is_recovered_not_measured() {
        // quit and relaunched 25 s later: the previous sample came from the earlier run
        let d = delta(step(Some(&st(1_000, 2_000, B + 100)), &rd(20_001_000, 2_500, B + 125), 15, None));
        assert_eq!((d.rx, d.origin, d.cause), (20_000_000, Origin::Recovered, Cause::Gap));
    }

    #[test]
    fn a_reboot_counts_traffic_since_boot() {
        let prev = st(10_000_000, 2_000_000, B + 100);
        let after = Reading { instance: 1, rx: 4_000, tx: 1_000, at: B + 9_000, boot: B + 8_000 };
        let d = delta(step(Some(&prev), &after, 15, None));
        assert_eq!((d.rx, d.tx, d.from, d.to, d.cause), (4_000, 1_000, B + 8_000, B + 9_000, Cause::Reboot));
        assert_eq!(d.origin, Origin::Recovered);
    }

    #[test]
    fn a_clock_change_that_moves_boot_time_is_not_a_reboot() {
        // the clock was set 3 h forward: derived boot time jumps, counters keep growing
        let mut cur = rd(1_600, 2_100, B + 100 + 15 + 3 * 3_600);
        cur.boot = B + 3 * 3_600;
        let d = delta(step(Some(&st(1_000, 2_000, B + 100)), &cur, 15, Some(15)));
        assert_eq!((d.rx, d.tx, d.cause), (600, 100, Cause::None), "counted once, as measured");
    }

    #[test]
    fn a_reboot_is_bounded_by_the_last_sample() {
        // boot time (from a skewed clock) earlier than the last sample: the span starts there
        let prev = st(10_000_000, 2_000_000, B + 5_000);
        let after = Reading { instance: 1, rx: 4_000, tx: 1_000, at: B + 9_000, boot: B + 4_000 };
        let d = delta(step(Some(&prev), &after, 15, None));
        assert_eq!((d.rx, d.from, d.cause), (4_000, B + 5_000, Cause::Reboot));
    }

    #[test]
    fn boot_jitter_is_the_same_boot() {
        let mut cur = rd(1_500, 2_300, B + 115);
        cur.boot = B + 30; // uptime-derived boot time drifts by seconds
        assert_eq!(delta(step(Some(&st(1_000, 2_000, B + 100)), &cur, 15, Some(15))).cause, Cause::None);
    }

    #[test]
    fn a_counter_reset_counts_what_is_there_since_and_never_goes_negative() {
        let d = delta(step(Some(&st(9_000_000, 2_000, B + 100)), &rd(3_000, 2_500, B + 115), 15, Some(15)));
        assert_eq!((d.rx, d.tx, d.cause, d.origin), (3_000, 500, Cause::Reset, Origin::Recovered));
    }

    #[test]
    fn a_recreated_interface_starts_from_zero() {
        let mut cur = rd(7_000, 8_000, B + 115);
        cur.instance = 2;
        let d = delta(step(Some(&st(1_000, 2_000, B + 100)), &cur, 15, Some(15)));
        assert_eq!((d.rx, d.tx, d.cause), (7_000, 8_000, Cause::Reset));
    }

    #[test]
    fn a_wall_clock_jump_uses_the_monotonic_interval() {
        // the clock was set back an hour between two samples 15 s apart
        let d = delta(step(Some(&st(1_000, 2_000, B + 7_200)), &rd(1_600, 2_100, B + 3_615), 15, Some(15)));
        assert_eq!((d.from, d.to, d.cause), (B + 3_600, B + 3_615, Cause::None));
    }

    #[test]
    fn implausible_jumps_are_rejected() {
        assert!(matches!(
            step(Some(&st(0, 0, B + 100)), &rd(10_000_000_000_000, 0, B + 115), 15, Some(15)),
            Step::Rejected(_)
        ));
    }

    #[test]
    fn unchanged_counters_are_a_measured_zero() {
        let d = delta(step(Some(&st(1_000, 2_000, B + 100)), &rd(1_000, 2_000, B + 115), 15, Some(15)));
        assert_eq!((d.rx, d.tx, d.origin), (0, 0, Origin::Measured));
    }
}
