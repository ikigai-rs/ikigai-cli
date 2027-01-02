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
//! Every match is placed, and the next run is the EARLIEST placed instant after the last
//! one, not the first match: the search starts a day (and two hours) of wall time before it,
//! so a match the clock skipped, placed after the gap, is never behind the search. Two matches
//! that place at the same instant (02:00 and 03:00 on a spring-forward day, say) run once: a
//! run is always strictly after the one before it.
//!
//! On Lord Howe Island, whose clock moves 30 minutes (02:00 +10:30 to 02:30 +11), `20,40 2 * *
//! *` runs 02:40 +11 and then the skipped 02:20, placed with the offset before the gap at 02:50
//! +11: both run, the later wall time first. Samoa (`Pacific/Apia`) skipped all of 30 December
//! 2011; `0 */6 30 * *` runs four times, at 00:00, 06:00, 12:00 and 18:00 +14 on the 31st.

use std::time::Duration;

use chrono::{
    DateTime, Datelike, FixedOffset, Months, NaiveDateTime, Offset, TimeDelta, Timelike, Utc,
};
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
/// was MISSED (the machine slept, or the process was stopped: a late poll does not say which),
/// and `missed=` decides whether it runs once on waking or waits for the next. What is judged
/// is the LAST run due by the poll: one within the grace runs. A browser throttles a background tab's timers
/// to one a minute, so the grace is several of those.
pub const MISSED_GRACE: Duration = Duration::from_secs(5 * 60);

/// How far ahead the next run of a `cron=` rule is looked for. A rule with no run in this many
/// years is refused when it is registered (`0 0 31 2 *` never runs). Ten years covers the
/// longest gap a real rule has: 29 February, which skips 2100.
pub const CRON_HORIZON_YEARS: u32 = 10;

/// How far before `after` (in local wall time) the search for the next run starts, and how far
/// past the first candidate it keeps looking. A match the clock skipped is placed LATER than
/// its wall time (by the length of the gap), so it may land after `after` although its wall
/// time is before it; and a later match may place earlier than an earlier one. No change of
/// offset in the tz database is larger than a day (Samoa skipped 2011-12-30), so 26 hours on
/// each side covers every one.
const SEARCH_MARGIN_HOURS: i64 = 26;

/// The most matches one search for the next run walks. An every-minute rule has 60 an hour,
/// and the search covers the margin on both sides: about 3,100 of them.
const MAX_MATCHES_WALKED: usize = 10_000;

/// The longest `cron=` accepted, in bytes.
pub const MAX_CRON_BYTES: usize = 256;

/// The longest `at=` or `zone=` accepted, in bytes.
pub const MAX_AT_BYTES: usize = 64;

/// The first year a wall-clock time may be in, and the last. A time outside these is refused
/// before it is placed, and every instant this crate computes or shows (a clock reading
/// included) is held inside them, so nothing shown under the registry's lock can overflow.
pub const FIRST_YEAR: i32 = 1970;
/// See [`FIRST_YEAR`].
pub const LAST_YEAR: i32 = 9999;

/// The earliest instant this crate computes with: 1970-01-01T00:00:00Z.
fn first_instant() -> DateTime<Utc> {
    DateTime::from_timestamp(0, 0).expect("the epoch")
}

/// The latest instant this crate computes with: 9999-12-31T23:59:59Z.
fn last_instant() -> DateTime<Utc> {
    DateTime::from_timestamp(253_402_300_799, 0).expect("9999-12-31T23:59:59Z")
}

/// At most the first 64 characters of what was sent, with control characters left out: what
/// a refusal may repeat.
pub(crate) fn echo(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// Refuse a value longer than `limit` bytes, naming the limit.
fn bounded(name: &str, raw: &str, limit: usize) -> Result<(), Error> {
    if raw.len() > limit {
        return Err(invalid(
            name,
            format!(
                "{name}= is {} bytes; the limit is {limit} (it began `{}`)",
                raw.len(),
                echo(raw)
            ),
        ));
    }
    Ok(())
}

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
    bounded("zone", raw, MAX_AT_BYTES)?;
    let raw = raw.trim();
    raw.parse::<Tz>().map_err(|_| {
        invalid(
            "zone",
            format!(
                "unknown IANA time zone `{}` (e.g. America/New_York, UTC)",
                echo(raw)
            ),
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

/// A host [`Time`] (a clock reading) as a UTC instant, held inside [`FIRST_YEAR`] to
/// [`LAST_YEAR`]: a clock that reads the year 300,000 is shown as the last second of 9999,
/// never placed in a zone where it would overflow.
pub(crate) fn to_utc(t: Time) -> DateTime<Utc> {
    i64::try_from(t.as_millis())
        .ok()
        .and_then(DateTime::from_timestamp_millis)
        .unwrap_or_else(last_instant)
        .clamp(first_instant(), last_instant())
}

/// A wall time is inside the years this crate works in.
fn year_in_range(local: NaiveDateTime) -> bool {
    (FIRST_YEAR..=LAST_YEAR).contains(&local.year())
}

/// Refuse an `at=` outside [`FIRST_YEAR`] to [`LAST_YEAR`], before it is placed.
fn out_of_range(written: &str) -> Error {
    invalid(
        "at",
        format!(
            "`{}` is outside the years {FIRST_YEAR} to {LAST_YEAR}",
            echo(written)
        ),
    )
}

/// RFC 3339 for a wall time and its offset, written out by hand: no formatter that can fail
/// or panic is called under the registry's lock.
fn rfc3339(local: NaiveDateTime, offset_secs: i32, z: bool) -> String {
    let date = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        local.year(),
        local.month(),
        local.day(),
        local.hour(),
        local.minute(),
        local.second()
    );
    if z && offset_secs == 0 {
        return format!("{date}Z");
    }
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    format!("{date}{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
}

/// A UTC instant as a host [`Time`] (never before the epoch).
pub(crate) fn to_time(at: DateTime<Utc>) -> Time {
    Time::from_millis(u64::try_from(at.timestamp_millis()).unwrap_or(0))
}

/// One of the five standard fields, as this crate reads them: numbers, `*`, ranges (`1-5`),
/// steps (`*/15`, `0-30/10`), lists (`1,15`), three-letter names for months (`JAN`) and days
/// of the week (`MON`), and `7` for Sunday. croner also reads `L`, `W`, `#`, `?` and `+`, which
/// are not standard: they are refused here.
fn standard_field(index: usize, field: &str) -> Result<(), String> {
    const MONTHS: [&str; 12] = [
        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
    ];
    const DAYS: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    let names: &[&str] = match index {
        3 => &MONTHS,
        4 => &DAYS,
        _ => &[],
    };
    for atom in field.split([',', '-', '/']) {
        let ok = atom == "*"
            || (!atom.is_empty() && atom.bytes().all(|b| b.is_ascii_digit()))
            || names.iter().any(|n| n.eq_ignore_ascii_case(atom));
        if !ok {
            let which = ["minute", "hour", "day-of-month", "month", "day-of-week"][index];
            return Err(format!(
                "the {which} field `{}` is not standard cron (numbers, *, ranges, steps, lists{})",
                echo(field),
                match index {
                    3 => " and JAN-DEC",
                    4 => " and SUN-SAT",
                    _ => "",
                }
            ));
        }
    }
    Ok(())
}

impl WallClock {
    /// `at=<time>`: once. A time with its own offset or `Z` needs no zone; a local wall time
    /// needs `zone=`, and is placed there by [`resolve_local`]. `missed` defaults to `run`.
    ///
    /// Whether the time is already past is the registry's to decide, against its own clock.
    pub fn at(written: &str, zone: Option<&str>, missed: Option<&str>) -> Result<Self, Error> {
        bounded("at", written, MAX_AT_BYTES)?;
        if written.chars().any(char::is_control) {
            return Err(invalid(
                "at",
                format!(
                    "`{}` holds a control character (a line break?)",
                    echo(written)
                ),
            ));
        }
        let zone = zone.map(parse_zone).transpose()?;
        let missed = missed
            .map(Missed::parse)
            .transpose()?
            .unwrap_or(Missed::Run);
        let (at, offset) = if let Some(instant) = parse_instant(written) {
            let at = instant.with_timezone(&Utc);
            if !year_in_range(instant.naive_local()) || at < first_instant() || at > last_instant()
            {
                return Err(out_of_range(written));
            }
            (at, Some(*instant.offset()))
        } else if let Some(local) = parse_local(written) {
            // Before it is placed: ikigai-tz cannot place the year 262,142.
            if !year_in_range(local) {
                return Err(out_of_range(written));
            }
            let Some(tz) = zone else {
                return Err(invalid(
                    "zone",
                    format!(
                        "at={} is a local time, so it needs zone=<IANA zone> (e.g. \
                         America/New_York), or an offset of its own (2027-02-01T09:00-05:00)",
                        echo(written.trim())
                    ),
                ));
            };
            let at = resolve_local(tz, local).with_timezone(&Utc);
            if at < first_instant() || at > last_instant() {
                return Err(out_of_range(written));
            }
            (at, None)
        } else {
            return Err(invalid(
                "at",
                format!(
                    "unreadable time `{}`: want 2027-02-01T09:00 with zone=, or \
                     2027-02-01T09:00-05:00",
                    echo(written.trim())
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
        bounded("cron", written, MAX_CRON_BYTES)?;
        // Stored as its five fields joined by single spaces: a line break or a tab between
        // them never reaches the one-line job list.
        let fields: Vec<&str> = written.split_whitespace().collect();
        let written = fields.join(" ");
        if fields.len() != 5 {
            return Err(invalid(
                "cron",
                format!(
                    "`{}` is not the five standard fields (minute hour day-of-month \
                     month day-of-week), e.g. 0 9 * * 1-5",
                    echo(&written)
                ),
            ));
        }
        for (index, field) in fields.iter().enumerate() {
            standard_field(index, field)
                .map_err(|detail| invalid("cron", format!("`{}`: {detail}", echo(&written))))?;
        }
        let cron = CronParser::builder()
            .seconds(Seconds::Disallowed)
            .build()
            .parse(&written)
            .map_err(|e| {
                invalid(
                    "cron",
                    format!("`{}` is not a cron rule: {e}", echo(&written)),
                )
            })?;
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
            written,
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
        if after >= last_instant() {
            return None;
        }
        let after = after.max(first_instant() - TimeDelta::seconds(1));
        match &self.rule {
            Rule::At(at) => (*at > after).then_some(*at),
            Rule::Cron(cron) => {
                let tz = self.zone?;
                let margin = TimeDelta::hours(SEARCH_MARGIN_HOURS);
                let local_after = after.with_timezone(&tz).naive_local();
                // Start far enough back that a match the clock skipped, placed after the gap,
                // is still ahead of the search; stop at the horizon, or the last year.
                let horizon = local_after
                    .checked_add_months(Months::new(12 * CRON_HORIZON_YEARS))?
                    .min(last_instant().naive_utc() - margin);
                let mut wall = local_after - margin;
                let mut stop = horizon;
                let mut best: Option<DateTime<Utc>> = None;
                for _ in 0..MAX_MATCHES_WALKED {
                    let Ok(next) = cron.find_next_occurrence(&wall, false) else {
                        break;
                    };
                    if next > stop {
                        break;
                    }
                    // Each match is placed, and the EARLIEST placed instant after `after`
                    // wins: not the first match.
                    let placed = resolve_local(tz, next).with_timezone(&Utc);
                    if placed > after && best.is_none_or(|b| placed < b) {
                        best = Some(placed);
                        stop = stop.min(next + margin);
                    }
                    wall = next;
                }
                best.filter(|b| *b <= last_instant())
            }
        }
    }

    /// `at` as RFC 3339 with the offset it has in this schedule's zone (or the offset the
    /// `at=` was written with, or UTC).
    pub fn show(&self, at: DateTime<Utc>) -> String {
        // Held inside the years this crate works in, so placing it in a zone cannot overflow.
        let at = at.clamp(first_instant(), last_instant());
        match (self.zone, self.offset) {
            (Some(tz), _) => {
                let local = at.with_timezone(&tz);
                rfc3339(
                    local.naive_local(),
                    local.offset().fix().local_minus_utc(),
                    false,
                )
            }
            (None, Some(offset)) => rfc3339(
                at.with_timezone(&offset).naive_local(),
                offset.local_minus_utc(),
                false,
            ),
            (None, None) => rfc3339(at.naive_utc(), 0, true),
        }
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

    // ── Second round (ledger #4518): the faults the first tests could not see ──

    /// Every run of `rule` in `zone` in (from, to], by `next_after`.
    fn runs(rule: &WallClock, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = from;
        while let Some(next) = rule.next_after(at) {
            if next > to {
                break;
            }
            out.push(rule.show(next));
            at = next;
        }
        out
    }

    /// A time outside 1970 to 9999 is refused before it is placed: with its own `Z` (which
    /// `show` used to panic on) and as a local time (which ikigai-tz panicked placing).
    #[test]
    fn a_time_outside_1970_to_9999_is_refused_before_it_is_placed() {
        for (at, zone) in [
            ("+262142-12-31T23:59Z", Some("Asia/Tokyo")),
            ("+262142-12-31T23:59", Some("America/New_York")),
            ("+262142-12-31T23:59Z", None),
            ("1969-12-31T23:59Z", None),
            ("1969-12-31T18:00", Some("America/New_York")),
        ] {
            let (name, detail) = refused(WallClock::at(at, zone, None));
            assert_eq!(name, "at", "{at}");
            assert!(
                detail.contains("outside the years 1970 to 9999"),
                "{detail}"
            );
        }
        // The edges are kept, and shown without a panic in a zone east of them.
        let last = WallClock::at("9999-12-31T23:59Z", None, None).unwrap();
        let tokyo = WallClock::cron("0 9 * * *", Some("Asia/Tokyo"), None).unwrap();
        let at = last.next_after(utc(2027, 1, 1, 0, 0)).unwrap();
        assert_eq!(tokyo.show(at), "10000-01-01T08:59:00+09:00");
        // A clock reading past 9999 is held at its last second, never overflowed.
        let far = to_utc(Time::from_millis(u64::MAX));
        assert_eq!(far, last_instant());
        assert_eq!(tokyo.show(far), "10000-01-01T08:59:59+09:00");
        assert_eq!(tokyo.next_after(far), None);
        assert_eq!(
            tokyo.show(DateTime::<Utc>::MAX_UTC),
            "10000-01-01T08:59:59+09:00"
        );
        let kiritimati = cron("0 0 * * *", "Pacific/Kiritimati");
        assert_eq!(kiritimati.next_after(utc(9999, 12, 31, 12, 0)), None);
    }

    /// ★ No run is lost where the clock skips: `*/15 2 * * *` in New York on the spring
    /// change runs four times, at the instants the skipped 02:00–02:45 are placed at.
    #[test]
    fn every_skipped_match_runs_at_its_placed_instant_new_york() {
        let rule = cron("*/15 2 * * *", "America/New_York");
        assert_eq!(
            runs(&rule, utc(2027, 3, 14, 5, 0), utc(2027, 3, 15, 4, 0)),
            [
                "2027-03-14T03:00:00-04:00",
                "2027-03-14T03:15:00-04:00",
                "2027-03-14T03:30:00-04:00",
                "2027-03-14T03:45:00-04:00",
            ]
        );
        // Asked at 03:10 EDT, the skipped 02:30 (placed at 03:30 EDT) is still ahead.
        let half = cron("30 2 * * *", "America/New_York");
        assert_eq!(
            half.next_after(utc(2027, 3, 14, 7, 10)),
            Some(utc(2027, 3, 14, 7, 30))
        );
    }

    /// `*/15 1-3 * * *` across both New York changes: 8 runs in spring (02:00–02:45 land on
    /// 03:00–03:45, once each), 12 in autumn (the repeated 01:00–01:45 EST place on their
    /// first, EDT, instants and do not run again).
    #[test]
    fn both_new_york_changes_every_fifteen_minutes() {
        let rule = cron("*/15 1-3 * * *", "America/New_York");
        assert_eq!(
            runs(&rule, utc(2027, 3, 14, 5, 0), utc(2027, 3, 15, 4, 0)),
            [
                "2027-03-14T01:00:00-05:00",
                "2027-03-14T01:15:00-05:00",
                "2027-03-14T01:30:00-05:00",
                "2027-03-14T01:45:00-05:00",
                "2027-03-14T03:00:00-04:00",
                "2027-03-14T03:15:00-04:00",
                "2027-03-14T03:30:00-04:00",
                "2027-03-14T03:45:00-04:00",
            ]
        );
        assert_eq!(
            runs(&rule, utc(2027, 11, 7, 4, 0), utc(2027, 11, 8, 5, 0)),
            [
                "2027-11-07T01:00:00-04:00",
                "2027-11-07T01:15:00-04:00",
                "2027-11-07T01:30:00-04:00",
                "2027-11-07T01:45:00-04:00",
                "2027-11-07T02:00:00-05:00",
                "2027-11-07T02:15:00-05:00",
                "2027-11-07T02:30:00-05:00",
                "2027-11-07T02:45:00-05:00",
                "2027-11-07T03:00:00-05:00",
                "2027-11-07T03:15:00-05:00",
                "2027-11-07T03:30:00-05:00",
                "2027-11-07T03:45:00-05:00",
            ]
        );
    }

    /// America/Santiago skips midnight on 6 September 2026: `0,30 0 * * *` runs twice, at
    /// 01:00 and 01:30 -03.
    #[test]
    fn santiago_skipped_midnight_runs_both() {
        let rule = cron("0,30 0 * * *", "America/Santiago");
        assert_eq!(
            runs(&rule, utc(2026, 9, 5, 12, 0), utc(2026, 9, 6, 12, 0)),
            ["2026-09-06T01:00:00-03:00", "2026-09-06T01:30:00-03:00"]
        );
    }

    /// Australia/Lord_Howe moves 30 minutes, 02:00 +10:30 to 02:30 +11, on 4 October 2026.
    /// 02:40 exists and runs. 02:20 is skipped and placed at 02:50 +11 (the offset before
    /// the gap), so it runs ten minutes AFTER 02:40: both run, 02:40 first.
    #[test]
    fn lord_howe_half_hour_change() {
        let rule = cron("20,40 2 * * *", "Australia/Lord_Howe");
        assert_eq!(
            runs(&rule, utc(2026, 10, 3, 12, 0), utc(2026, 10, 4, 12, 0)),
            ["2026-10-04T02:40:00+11:00", "2026-10-04T02:50:00+11:00"]
        );
    }

    /// Pacific/Apia skipped all of 30 December 2011 (-10 to +14). `0 */6 30 * *` runs four
    /// times: 00:00, 06:00, 12:00 and 18:00 on the 30th do not happen, and each is placed with
    /// the offset before the gap (-10), which lands on the same wall times of the 31st +14.
    #[test]
    fn apia_skipped_day() {
        let rule = cron("0 */6 30 * *", "Pacific/Apia");
        assert_eq!(
            runs(&rule, utc(2011, 12, 29, 0, 0), utc(2012, 1, 2, 0, 0)),
            [
                "2011-12-31T00:00:00+14:00",
                "2011-12-31T06:00:00+14:00",
                "2011-12-31T12:00:00+14:00",
                "2011-12-31T18:00:00+14:00",
            ]
        );
    }

    /// The slow, obvious version: walk every minute from a day before `after` to three days
    /// after, keep the ones the rule matches, place each, and take the earliest after `after`.
    fn brute_next(rule: &WallClock, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        use chrono::TimeZone;
        let Rule::Cron(cron) = &rule.rule else {
            unreachable!()
        };
        let tz = rule.zone.unwrap();
        let local = after.with_timezone(&tz).naive_local();
        let mut m = (local - TimeDelta::hours(30))
            .with_second(0)
            .unwrap()
            .with_nanosecond(0)
            .unwrap();
        let end = local + TimeDelta::days(3);
        let mut best: Option<DateTime<Utc>> = None;
        while m <= end {
            if cron.is_time_matching(&Utc.from_utc_datetime(&m)).unwrap() {
                let placed = resolve_local(tz, m).with_timezone(&Utc);
                if placed > after && best.is_none_or(|b| placed < b) {
                    best = Some(placed);
                }
            }
            m += TimeDelta::minutes(1);
        }
        best
    }

    /// `next_after` agrees with the slow version for rules and instants around each change
    /// in several zones.
    #[test]
    fn next_after_agrees_with_walking_every_minute() {
        let rules = [
            "*/15 * * * *",
            "30 2 * * *",
            "0,30 0 * * *",
            "20,40 2 * * *",
            "*/7 1-3 * * *",
            "45 1 * * *",
            "0 */6 * * *",
            "5 0,23 * * *",
        ];
        // (zone, a UTC instant near a change)
        let changes = [
            ("America/New_York", utc(2027, 3, 14, 7, 0)),
            ("America/New_York", utc(2027, 11, 7, 6, 0)),
            ("America/Santiago", utc(2026, 9, 6, 4, 0)),
            ("America/Santiago", utc(2027, 4, 4, 3, 0)),
            ("Australia/Lord_Howe", utc(2026, 10, 3, 15, 30)),
            ("Australia/Lord_Howe", utc(2027, 4, 3, 15, 0)),
            ("Pacific/Apia", utc(2011, 12, 30, 10, 0)),
        ];
        let mut checked = 0;
        for (zone, change) in changes {
            for rule in rules {
                let wall = cron(rule, zone);
                for offset_min in (-180..=180).step_by(37) {
                    let after = change + TimeDelta::minutes(offset_min);
                    assert_eq!(
                        wall.next_after(after),
                        brute_next(&wall, after),
                        "{rule} in {zone} after {after}"
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked >= 500, "{checked}");
    }

    /// The rule is stored as its five fields joined by single spaces; a control character in
    /// `at=` is refused.
    #[test]
    fn the_rule_is_one_line() {
        let rule = WallClock::cron("0\n9\t*  * 1-5", Some("UTC"), None).unwrap();
        assert_eq!(rule.rule(), "0 9 * * 1-5");
        let (name, detail) = refused(WallClock::at("2027-02-01T09:00\nZ", Some("UTC"), None));
        assert_eq!(name, "at");
        assert!(!detail.contains('\n'), "{detail}");
    }

    /// Over the limits is refused, naming the limit, and a refusal repeats at most the first
    /// 64 characters of what was sent, with control characters left out.
    #[test]
    fn the_rule_is_bounded() {
        let long = format!("0 9 * * {}", "1,".repeat(200));
        let (name, detail) = refused(WallClock::cron(&long, Some("UTC"), None));
        assert_eq!(name, "cron");
        assert!(detail.contains("the limit is 256"), "{detail}");
        assert!(!detail.contains(&long[..80]), "{detail}");
        let long_at = format!("2027-02-01T09:00{}", "\u{7}x".repeat(40));
        let (name, detail) = refused(WallClock::at(&long_at, Some("UTC"), None));
        assert_eq!(name, "at");
        assert!(detail.contains("the limit is 64"), "{detail}");
        assert!(!detail.contains('\u{7}'), "{detail}");
        let (name, detail) = refused(WallClock::cron(
            "0 9 * * *",
            Some(&"Europe/".repeat(20)),
            None,
        ));
        assert_eq!(name, "zone");
        assert!(detail.contains("the limit is 64"), "{detail}");
        assert_eq!(echo(&"\u{1b}[31mx".repeat(100)).chars().count(), 64);
        assert!(!echo("a\u{1b}b").contains('\u{1b}'));
    }

    /// Only the five standard fields: croner's `L`, `W`, `#`, `?` and `+` are refused;
    /// names, steps, lists, ranges and `7` for Sunday stay.
    #[test]
    fn only_standard_cron_is_read() {
        for bad in [
            "0 9 L * *",
            "0 9 15W * *",
            "0 9 * * 5#3",
            "0 9 ? * 1",
            "0 9 * * 5L",
            "+0 9 * * 1",
            "0 9 * MON *",
            "0 9 * * JAN",
            "0 9 JAN * *",
        ] {
            assert_eq!(
                refused(WallClock::cron(bad, Some("UTC"), None)).0,
                "cron",
                "{bad}"
            );
        }
        for good in [
            "0 9 * * MON-FRI",
            "0 9 1 JAN,jul *",
            "*/15 9-17 * * 1-5",
            "0-30/10 * * * *",
            "0 9 * * 7",
        ] {
            WallClock::cron(good, Some("UTC"), None).unwrap_or_else(|e| panic!("{good}: {e:?}"));
        }
        // 7 is Sunday: 3 January 2027 is a Sunday.
        assert_eq!(
            cron("0 9 * * 7", "UTC").next_after(utc(2027, 1, 1, 0, 0)),
            Some(utc(2027, 1, 3, 9, 0))
        );
    }

    /// Day of month and day of week are joined by OR when both are given, and `*/2` in
    /// one of them counts as given (only a field that starts with a plain `*` is "any"):
    /// `0 0 */2 * 1` runs on odd days of the month AND on every Monday.
    #[test]
    fn day_of_month_or_day_of_week() {
        let both = cron("0 0 13 * 5", "UTC");
        // Friday 1 January 2027 (a Friday, not the 13th) runs; so does Wednesday 13th.
        assert_eq!(
            runs(&both, utc(2026, 12, 31, 12, 0), utc(2027, 1, 14, 0, 0)),
            [
                "2027-01-01T00:00:00+00:00",
                "2027-01-08T00:00:00+00:00",
                "2027-01-13T00:00:00+00:00",
            ]
        );
        let step = cron("0 0 */2 * 1", "UTC");
        assert_eq!(
            runs(&step, utc(2027, 1, 1, 12, 0), utc(2027, 1, 7, 12, 0)),
            [
                "2027-01-03T00:00:00+00:00",
                "2027-01-04T00:00:00+00:00",
                "2027-01-05T00:00:00+00:00",
                "2027-01-07T00:00:00+00:00",
            ]
        );
    }
}
