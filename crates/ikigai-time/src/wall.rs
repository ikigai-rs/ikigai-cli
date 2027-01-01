//! Wall-clock schedules: `at=` (once, at a local time) and `cron=` (the five standard fields),
//! in a named IANA zone (ledger #4518).
//!
//! **A run is a local time, placed each time.** The next run is worked out from the wall
//! clock every time it is needed, never by adding a day to the last one: the rule is matched
//! against LOCAL wall times (cron's own matching, by the [`croner`] crate, over floating
//! `NaiveDateTime`s), and each match is placed in the zone by ikigai-tz's
//! [`resolve_local`], which applies RFC 5545's rule for the two local times that need one:
//!
//! - a local time the clock skips (a spring-forward gap) runs at the instant `resolve_local`
//!   names, with the offset in effect before the gap: 02:30 on the day New York springs
//!   forward runs at 03:30 EDT;
//! - a local time that happens twice (a fall-back overlap) runs ONCE, the first time.
//!
//! Two matches that place at the same instant (02:00 and 03:00 on a spring-forward day, say)
//! run once: a run is always strictly after the one before it.

use std::time::Duration;

use chrono::{DateTime, FixedOffset, Months, NaiveDateTime, SecondsFormat, Utc};
use chrono_tz::Tz;
use croner::parser::{CronParser, Seconds};
use croner::Cron;
use ikigai_core::{Error, Time};
use ikigai_tz::expand::resolve_local;

/// How often a wall-clock job's timer wakes to compare the wall clock with the run it waits
/// for. Its timer never sleeps until the run: a clock that is set back or forward while it
/// waits would make a long sleep end at the wrong local time.
pub const WALL_CLOCK_POLL: Duration = Duration::from_secs(1);

/// How late a run may be noticed and still count as on time. A run noticed later than this
/// was MISSED (the machine slept, or the host was not running), and `missed=` decides whether
/// it runs once on waking or waits for the next. A browser throttles a background tab's timers
/// to one a minute, so the grace is several of those.
pub const MISSED_GRACE: Duration = Duration::from_secs(5 * 60);

/// How far ahead the next run of a `cron=` rule is looked for. A rule with no run in this many
/// years is refused when it is registered (`0 0 31 2 *` never runs). Ten years covers the
/// longest gap a real rule has: 29 February, which skips 2100.
pub const CRON_HORIZON_YEARS: u32 = 10;

/// The most matches one search for the next run walks past because they place at or before
/// the instant it starts from. Only a fall-back overlap does that, one match a minute at most:
/// this is a day of them.
const MAX_PLACED_BEHIND: usize = 1500;

/// What a run that was missed while the machine slept (or the host was down) does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missed {
    /// Run it once on waking, however many runs were missed.
    Run,
    /// Skip it and wait for the next run.
    Skip,
}

impl Missed {
    fn parse(raw: &str) -> Result<Self, Error> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "run" => Ok(Missed::Run),
            "skip" => Ok(Missed::Skip),
            _ => Err(invalid("missed", "expected run or skip")),
        }
    }

    /// `run` or `skip`, as `missed=` spells it.
    pub fn label(self) -> &'static str {
        match self {
            Missed::Run => "run",
            Missed::Skip => "skip",
        }
    }
}

#[derive(Clone, Debug)]
enum Rule {
    At(DateTime<Utc>),
    Cron(Box<Cron>),
}

/// A wall-clock schedule: `at=` (once) or `cron=` (recurring), its zone and its `missed=`
/// policy. Built by [`WallClock::at`] or [`WallClock::cron`], which refuse a malformed rule,
/// time or zone by the argument's name.
#[derive(Clone, Debug)]
pub struct WallClock {
    written: String,
    rule: Rule,
    zone: Option<Tz>,
    /// The offset an `at=` was written with, when it carried one and no zone was given:
    /// what its run is shown in.
    offset: Option<FixedOffset>,
    missed: Missed,
}

impl PartialEq for WallClock {
    fn eq(&self, other: &Self) -> bool {
        self.written == other.written
            && self.is_once() == other.is_once()
            && self.zone == other.zone
            && self.offset == other.offset
            && self.missed == other.missed
    }
}

impl Eq for WallClock {}

fn invalid(name: &str, detail: impl Into<String>) -> Error {
    Error::InvalidArgument {
        name: name.to_string(),
        detail: detail.into(),
    }
}

fn parse_zone(raw: &str) -> Result<Tz, Error> {
    let raw = raw.trim();
    raw.parse::<Tz>().map_err(|_| {
        invalid(
            "zone",
            format!("unknown IANA time zone `{raw}` (e.g. America/New_York, UTC)"),
        )
    })
}

/// An `at=` that carries its own offset (`2027-02-01T09:00:00-05:00`, `2027-02-01T09:00Z`).
fn parse_instant(s: &str) -> Option<DateTime<FixedOffset>> {
    let s = s.trim();
    let normalized = match s.strip_suffix('Z').or_else(|| s.strip_suffix('z')) {
        Some(rest) => format!("{rest}+00:00"),
        None => s.to_string(),
    };
    ["%Y-%m-%dT%H:%M:%S%:z", "%Y-%m-%dT%H:%M%:z"]
        .iter()
        .find_map(|fmt| DateTime::parse_from_str(&normalized, fmt).ok())
}

/// An `at=` written as a local wall time (`2027-02-01T09:00`, `2027-02-01T09:00:00`).
fn parse_local(s: &str) -> Option<NaiveDateTime> {
    let s = s.trim();
    ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"]
        .iter()
        .find_map(|fmt| NaiveDateTime::parse_from_str(s, fmt).ok())
}

/// A host [`Time`] as a UTC instant.
pub(crate) fn to_utc(t: Time) -> DateTime<Utc> {
    i64::try_from(t.as_millis())
        .ok()
        .and_then(DateTime::from_timestamp_millis)
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// A UTC instant as a host [`Time`] (never before the epoch).
pub(crate) fn to_time(at: DateTime<Utc>) -> Time {
    Time::from_millis(u64::try_from(at.timestamp_millis()).unwrap_or(0))
}

impl WallClock {
    /// `at=<time>`: once. A time with its own offset or `Z` needs no zone; a local wall time
    /// needs `zone=`, and is placed there by [`resolve_local`]. `missed` defaults to `run`.
    ///
    /// Whether the time is already past is the registry's to decide, against its own clock.
    pub fn at(written: &str, zone: Option<&str>, missed: Option<&str>) -> Result<Self, Error> {
        let zone = zone.map(parse_zone).transpose()?;
        let missed = missed
            .map(Missed::parse)
            .transpose()?
            .unwrap_or(Missed::Run);
        let (at, offset) = if let Some(instant) = parse_instant(written) {
            (instant.with_timezone(&Utc), Some(*instant.offset()))
        } else if let Some(local) = parse_local(written) {
            let Some(tz) = zone else {
                return Err(invalid(
                    "zone",
                    format!(
                        "at={} is a local time, so it needs zone=<IANA zone> (e.g. \
                         America/New_York), or an offset of its own (2027-02-01T09:00-05:00)",
                        written.trim()
                    ),
                ));
            };
            (resolve_local(tz, local).with_timezone(&Utc), None)
        } else {
            return Err(invalid(
                "at",
                format!(
                    "unreadable time `{}`: want 2027-02-01T09:00 with zone=, or \
                     2027-02-01T09:00-05:00",
                    written.trim()
                ),
            ));
        };
        Ok(WallClock {
            written: written.trim().to_string(),
            rule: Rule::At(at),
            offset: if zone.is_some() { None } else { offset },
            zone,
            missed,
        })
    }

    /// `cron=<five fields>` in `zone=` (required): minute, hour, day of month, month, day of
    /// week, read by [`croner`]. `missed` defaults to `skip`.
    ///
    /// A rule that never runs is the registry's to refuse, against its own clock (see
    /// [`CRON_HORIZON_YEARS`]).
    pub fn cron(written: &str, zone: Option<&str>, missed: Option<&str>) -> Result<Self, Error> {
        let written = written.trim();
        let fields = written.split_whitespace().count();
        if fields != 5 || written.contains('@') {
            return Err(invalid(
                "cron",
                format!(
                    "`{written}` is not the five standard fields (minute hour day-of-month \
                     month day-of-week), e.g. 0 9 * * 1-5"
                ),
            ));
        }
        let cron = CronParser::builder()
            .seconds(Seconds::Disallowed)
            .build()
            .parse(written)
            .map_err(|e| invalid("cron", format!("`{written}` is not a cron rule: {e}")))?;
        let Some(zone) = zone else {
            return Err(invalid(
                "zone",
                "cron= needs zone=<IANA zone> (e.g. America/New_York): a rule runs at a local time",
            ));
        };
        let zone = parse_zone(zone)?;
        let missed = missed
            .map(Missed::parse)
            .transpose()?
            .unwrap_or(Missed::Skip);
        Ok(WallClock {
            written: written.to_string(),
            rule: Rule::Cron(Box::new(cron)),
            zone: Some(zone),
            offset: None,
            missed,
        })
    }

    /// Whether this runs once (`at=`) rather than by a rule (`cron=`).
    pub fn is_once(&self) -> bool {
        matches!(self.rule, Rule::At(_))
    }

    /// `at` or `cron`: the argument this schedule was given as.
    pub fn kind(&self) -> &'static str {
        if self.is_once() {
            "at"
        } else {
            "cron"
        }
    }

    /// The rule or time as it was written.
    pub fn rule(&self) -> &str {
        &self.written
    }

    /// The zone its runs are local to, if one was named.
    pub fn zone(&self) -> Option<Tz> {
        self.zone
    }

    /// What a missed run does.
    pub fn missed(&self) -> Missed {
        self.missed
    }

    /// The first run strictly after `after`, or `None` if there is none: an `at=` already
    /// past, or a `cron=` rule with no run within [`CRON_HORIZON_YEARS`]. Worked out from the
    /// wall clock every time (see the module docs), and bounded.
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match &self.rule {
            Rule::At(at) => (*at > after).then_some(*at),
            Rule::Cron(cron) => {
                let tz = self.zone?;
                let start = after.with_timezone(&tz).naive_local();
                let horizon = start.checked_add_months(Months::new(12 * CRON_HORIZON_YEARS))?;
                let mut wall = start;
                for _ in 0..MAX_PLACED_BEHIND {
                    let next: NaiveDateTime = cron.find_next_occurrence(&wall, false).ok()?;
                    if next > horizon {
                        return None;
                    }
                    let placed = resolve_local(tz, next).with_timezone(&Utc);
                    if placed > after {
                        return Some(placed);
                    }
                    wall = next;
                }
                None
            }
        }
    }

    /// `at` as RFC 3339 with the offset it has in this schedule's zone (or the offset the
    /// `at=` was written with, or UTC).
    pub fn show(&self, at: DateTime<Utc>) -> String {
        match (self.zone, self.offset) {
            (Some(tz), _) => at
                .with_timezone(&tz)
                .to_rfc3339_opts(SecondsFormat::Secs, false),
            (None, Some(offset)) => at
                .with_timezone(&offset)
                .to_rfc3339_opts(SecondsFormat::Secs, false),
            (None, None) => at.to_rfc3339_opts(SecondsFormat::Secs, true),
        }
    }

    /// The gap between the run due at `due` and the one after it: the cadence a health
    /// report judges a `cron=` job against. Zero for an `at=`, which has none.
    pub(crate) fn cadence_from(&self, due: DateTime<Utc>) -> Duration {
        self.next_after(due)
            .and_then(|after| (after - due).to_std().ok())
            .unwrap_or(Duration::ZERO)
    }

    /// ` in America/New_York`, or nothing when no zone was named.
    pub(crate) fn zone_suffix(&self) -> String {
        self.zone
            .map(|tz| format!(" in {}", tz.name()))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    fn cron(rule: &str, zone: &str) -> WallClock {
        WallClock::cron(rule, Some(zone), None).expect("a valid rule")
    }

    fn refused(result: Result<WallClock, Error>) -> (String, String) {
        match result {
            Err(Error::InvalidArgument { name, detail }) => (name, detail),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }

    /// New York springs forward at 02:00 on 14 March 2027: 02:30 does not happen that day,
    /// and runs at the instant ikigai-tz's `resolve_local` names, 03:30 EDT.
    #[test]
    fn a_skipped_time_runs_at_the_instant_ikigai_tz_names_in_new_york() {
        let rule = cron("30 2 * * *", "America/New_York");
        let next = rule.next_after(utc(2027, 3, 14, 5, 0)).unwrap(); // 00:00 EST
        assert_eq!(next, utc(2027, 3, 14, 7, 30));
        assert_eq!(rule.show(next), "2027-03-14T03:30:00-04:00");
        let at = WallClock::at("2027-03-14T02:30", Some("America/New_York"), None).unwrap();
        assert_eq!(
            at.next_after(utc(2027, 3, 1, 0, 0)),
            Some(utc(2027, 3, 14, 7, 30))
        );
        // The next day it is 02:30 EDT again.
        assert_eq!(rule.next_after(next), Some(utc(2027, 3, 15, 6, 30)));
    }

    /// New York falls back at 02:00 on 7 November 2027: 01:00–01:59 happens twice. A run in
    /// it runs ONCE, the first time (EDT), from either half.
    #[test]
    fn a_repeated_time_runs_once_the_first_time_in_new_york() {
        let daily = cron("30 1 * * *", "America/New_York");
        let first = daily.next_after(utc(2027, 11, 7, 4, 0)).unwrap(); // 00:00 EDT
        assert_eq!(first, utc(2027, 11, 7, 5, 30));
        assert_eq!(daily.show(first), "2027-11-07T01:30:00-04:00");
        // Not again at 01:30 EST, an hour later: the next run is the next day's.
        assert_eq!(daily.next_after(first), Some(utc(2027, 11, 8, 6, 30)));

        let half_hourly = cron("*/30 * * * *", "America/New_York");
        // After 01:30 EDT, the repeated 01:00 and 01:30 EST are skipped: next is 02:00 EST.
        assert_eq!(half_hourly.next_after(first), Some(utc(2027, 11, 7, 7, 0)));
        // And from inside the second half (01:10 EST) too.
        assert_eq!(
            half_hourly.next_after(utc(2027, 11, 7, 6, 10)),
            Some(utc(2027, 11, 7, 7, 0))
        );
        let at = WallClock::at("2027-11-07T01:30", Some("America/New_York"), None).unwrap();
        assert_eq!(at.next_after(utc(2027, 11, 1, 0, 0)), Some(first));
    }

    /// America/Santiago changes its clocks AT midnight: forward on 6 September 2026 (00:00
    /// -04 becomes 01:00 -03, so 00:30 does not happen), back on 4 April 2027 (00:00 -03
    /// becomes 23:00 -04 on the 3rd, so 23:30 on 3 April happens twice).
    #[test]
    fn a_zone_that_changes_at_midnight_santiago() {
        let gap = cron("30 0 * * *", "America/Santiago");
        let skipped = gap.next_after(utc(2026, 9, 5, 12, 0)).unwrap();
        assert_eq!(skipped, utc(2026, 9, 6, 4, 30));
        assert_eq!(gap.show(skipped), "2026-09-06T01:30:00-03:00");
        assert_eq!(gap.next_after(skipped), Some(utc(2026, 9, 7, 3, 30)));

        let overlap = cron("30 23 * * *", "America/Santiago");
        let first = overlap.next_after(utc(2027, 4, 3, 12, 0)).unwrap();
        assert_eq!(first, utc(2027, 4, 4, 2, 30));
        assert_eq!(overlap.show(first), "2027-04-03T23:30:00-03:00");
        // Once: the second 23:30 (-04, 03:30Z) is not run; the next is 4 April's.
        assert_eq!(overlap.next_after(first), Some(utc(2027, 4, 5, 3, 30)));
    }

    /// The next run is placed from the wall clock, not by adding 24 hours: 09:00 on the day
    /// New York springs forward is 23 hours after 09:00 the day before.
    #[test]
    fn the_next_run_is_the_next_local_time_not_a_day_later() {
        let daily = cron("0 9 * * *", "America/New_York");
        let before = utc(2027, 3, 13, 14, 0); // 09:00 EST
        let next = daily.next_after(before).unwrap();
        assert_eq!(next, utc(2027, 3, 14, 13, 0)); // 09:00 EDT
        assert_eq!((next - before).num_hours(), 23);
    }

    /// `0 0 31 2 *` never runs: there is no next run, and the search ends.
    #[test]
    fn an_impossible_rule_has_no_next_run_and_the_search_is_bounded() {
        let never = cron("0 0 31 2 *", "UTC");
        assert_eq!(never.next_after(utc(2027, 1, 1, 0, 0)), None);
        // A rare but real rule still finds its run: 29 February, across 2100.
        let leap = cron("0 0 29 2 *", "UTC");
        assert_eq!(
            leap.next_after(utc(2097, 3, 1, 0, 0)),
            Some(utc(2104, 2, 29, 0, 0))
        );
    }

    #[test]
    fn malformed_rules_times_and_zones_are_refused_by_name() {
        for bad in [
            "0 9 * * 1-5 2027",
            "0 0 9 * * *",
            "@daily",
            "0 9 * *",
            "61 9 * * *",
        ] {
            assert_eq!(
                refused(WallClock::cron(bad, Some("UTC"), None)).0,
                "cron",
                "{bad}"
            );
        }
        assert_eq!(refused(WallClock::cron("0 9 * * *", None, None)).0, "zone");
        assert_eq!(
            refused(WallClock::cron("0 9 * * *", Some("Mars/Olympus"), None)).0,
            "zone"
        );
        assert_eq!(
            refused(WallClock::cron("0 9 * * *", Some("UTC"), Some("maybe"))).0,
            "missed"
        );
        assert_eq!(
            refused(WallClock::at("2027-02-01T09:00", None, None)).0,
            "zone"
        );
        assert_eq!(
            refused(WallClock::at("next tuesday", Some("UTC"), None)).0,
            "at"
        );
    }

    /// An `at=` with its own offset or `Z` needs no zone, and is shown in that offset.
    #[test]
    fn an_at_with_its_own_offset_needs_no_zone() {
        let z = WallClock::at("2027-02-01T14:00Z", None, None).unwrap();
        assert_eq!(
            z.next_after(utc(2027, 1, 1, 0, 0)),
            Some(utc(2027, 2, 1, 14, 0))
        );
        let offset = WallClock::at("2027-02-01T09:00-05:00", None, None).unwrap();
        let at = offset.next_after(utc(2027, 1, 1, 0, 0)).unwrap();
        assert_eq!(at, utc(2027, 2, 1, 14, 0));
        assert_eq!(offset.show(at), "2027-02-01T09:00:00-05:00");
        assert_eq!(offset.missed(), Missed::Run, "at= defaults to missed=run");
        assert_eq!(
            cron("0 9 * * *", "UTC").missed(),
            Missed::Skip,
            "cron= to skip"
        );
        // Past its time, an at= has nothing ahead.
        assert_eq!(offset.next_after(at), None);
    }
}
