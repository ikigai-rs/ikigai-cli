//! The **time transport** — a standalone transport that *originates* kernel
//! resource-requests on a timer.
//!
//! The embedded/IPC/QUIC transports are *inbound*: a request arrives and they drive
//! the kernel. The time transport is the inverse — it *holds* a [`Resolver`] handle
//! and issues a request on its own schedule, like a cron job that fires a resource
//! invocation when its timer elapses. A job is `(target IRI, verb, interval,
//! recurring?)`; recurring jobs re-fire every interval, one-shot jobs fire once.
//!
//! The timing backend is **injected** (the same pattern as the kernel's `Spawner`,
//! `Clock`, and the HTTP transport): native hosts supply [`ThreadTimer`] (a
//! `std::thread` that sleeps); the browser supplies a `setInterval`-backed one. The
//! registry, the schedule parser, and the `urn:time:*` control resources are all
//! environment-agnostic.
//!
//! The job registry surfaces through three resources the host mounts:
//! - `source urn:time:schedule target=<iri> every=<dur>` (or `after=<dur>` for a
//!   one-shot, `at=`/`cron=` with `zone=` for a local time (below), `method=<verb>` to
//!   pick the verb, `timeout=<dur>` to override the one-minute awake-time deadline) —
//!   registers a job, returns its id;
//! - `source urn:time:cancel id=<n>` — stops a job (or `id=all` for every
//!   non-persistent job, or `target=<iri>` for every job firing that resource);
//! - `source urn:time:jobs` — the live job list (id, target, interval, runs, last
//!   output), which the Control page composes alongside the scheduler and cache;
//!   `as=text/turtle` states it as a graph, each job a node with its next run due.
//!
//! `every=`/`after=` take a simple duration (`500ms`, `1s`, `10s`, `1m`, `2h`).
//!
//! ## Wall-clock jobs: `at=` and `cron=` (ledger #4518)
//!
//! Beside `every=` and `after=`, `urn:time:schedule` takes two ways to say when at a LOCAL
//! time in a named IANA zone; exactly one of the four is given, and none or two is refused
//! by name:
//! - `at=2027-02-01T09:00 zone=America/New_York` runs once. An `at=` with its own offset or
//!   `Z` (`2027-02-01T09:00-05:00`) needs no zone. One already past when it is registered is
//!   refused, with the time the host believes it is.
//! - `cron=0 9 * * 1-5 zone=America/New_York` runs by the five standard cron fields, read by
//!   the [`croner`] crate. A rule with no run in [`CRON_HORIZON_YEARS`] (`0 0 31 2 *`) is
//!   refused when it is registered.
//!
//! Each run is a local time placed in its zone by ikigai-tz's
//! [`resolve_local`](ikigai_tz::expand::resolve_local): a time the clock skips runs at the
//! instant that names (02:30 on a New York spring-forward day runs at 03:30 EDT), and a time
//! that happens twice runs ONCE, the first time. The next run is worked out from the wall
//! clock each time, never by adding a day. The timer polls every [`WALL_CLOCK_POLL`] rather
//! than sleeping until the run, so a clock set back or forward while a job waits still runs
//! it at its local time, once. `missed=run` runs a run missed while the machine slept (noticed
//! more than [`MISSED_GRACE`] late) once on waking, however many were missed; `missed=skip`
//! waits for the next. The default is `skip` for `cron=` and `run` for `at=`.
//!
//! A wall-clock job is registered with [`JobRegistry::schedule_wall_clock`], which takes a
//! [`WallClock`]; [`Schedule`] is unchanged.
//!
//! **The cron rule** is the five standard fields: numbers, `*`, ranges (`1-5`), steps
//! (`*/15`), lists (`1,15`), the names `JAN`–`DEC` and `SUN`–`SAT`, and `7` for Sunday.
//! croner's extensions (`L`, `W`, `#`, `?`, a leading `+`) and the `@daily` shorthands are
//! refused. When both day of month and day of week are given, a day matches EITHER (OR, as
//! in Vixie cron). A field counts as "not given" only when it starts with a plain `*`: so
//! `*/2` in one of them is a given field, and `0 0 */2 * 1` runs on odd days of the month
//! and on every Monday. A rule is refused over [`MAX_CRON_BYTES`], an `at=` or `zone=` over
//! [`MAX_AT_BYTES`], and a time outside [`FIRST_YEAR`] to [`LAST_YEAR`].
//!
//! **Where the clock skips or repeats.** Every match of the rule is placed, and the earliest
//! placed instant after the last run is the next: `*/15 2 * * *` on New York's spring change
//! runs four times, at 03:00, 03:15, 03:30 and 03:45 EDT, and two matches that place at one
//! instant (02:00 and 03:00 that day) run once. In autumn a match in the repeated hour runs
//! once, the first time: an every-15-minutes rule does NOT run during the repeated hour (01:00
//! to 01:59 EST in New York), which is the same wall times again.
//!
//! **A clock that is set back.** A job remembers the clock at each poll. Back by less than
//! [`CLOCK_BACK_LIMIT`] (three hours), no run repeats. By that or more, the clock is taken to
//! have been wrong before: the next run is the first after now, and **a run may happen
//! again**. An `at=` that has run never runs again.
//!
//! **A late poll** (the machine slept, or the process was stopped) looks for the last run due
//! by now: one within [`MISSED_GRACE`] runs, once. Otherwise `missed=run` runs once and
//! `missed=skip` skips, said beside the last output in `urn:time:jobs` with how late the poll
//! was, or that the last run was still going. A late poll does not show why it was late.
//!
//! **Jobs live in memory.** A host that restarts has lost every job, wall-clock ones
//! included; a "missed" run is one missed while the host was running but asleep.
//!
//! ## Authority
//!
//! **A job fires under the authority that scheduled it — never more.** Each job records
//! the [`Capability`] it was scheduled with (the invocation's, through `urn:time:schedule`;
//! an explicit argument through [`JobRegistry::schedule`]), and every tick resolves under
//! `ceiling.clamp(&recorded)` — the strongest capability BOTH the registry's ceiling and
//! the scheduler grant. The ceiling defaults to root, which clamps to exactly what the
//! scheduler held; [`JobRegistry::with_capability`] narrows it for every job at once.
//! Deferring a request to later is therefore never a way to borrow authority: a caller
//! that cannot Sink an IRI cannot schedule a Sink of it that succeeds either.
//!
//! The control plane is gated three ways, each declared on its action so the manifold
//! offers exactly what the kernel admits:
//! - [`CAP_SCHEDULE`] for `urn:time:schedule` — a job costs the host a timer (a thread,
//!   natively), so registering one is an authority of its own even though the job itself
//!   borrows nothing;
//! - [`CAP_CANCEL`] for `urn:time:cancel` — and beyond the token, a caller cancels only jobs
//!   whose recorded capability its own COVERS (holds every scope of): stopping work you
//!   could not have scheduled is not yours to do;
//! - [`CAP_READ`] for `urn:time:jobs` — every job's existence (id, verb, target, cadence,
//!   runs) is listed to the holder, but a job's last output only to a caller that covers
//!   the job's authority, because that output is what the job's authority READ.

use std::collections::BTreeMap;
// Only the native `ThreadTimer` flips an atomic; on wasm these would be unused imports, which
// `clippy --target wasm32-unknown-unknown -D warnings` refuses.
#[cfg(not(target_family = "wasm"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ikigai_core::{
    escape_iri_fragment, ArgSpec, Capability, Clock, Description, EndpointSpace, Error, Exact,
    FnEndpoint, Invocation, Iri, ReprType, Representation, Request, Time, Verb,
};
use ikigai_resolve::Resolver;

mod wall;
use wall::{to_time, to_utc};
pub use wall::{
    Missed, WallClock, CRON_HORIZON_YEARS, FIRST_YEAR, LAST_YEAR, MAX_AT_BYTES, MAX_CRON_BYTES,
    MISSED_GRACE, WALL_CLOCK_POLL,
};

/// How far back a wall clock may be set and still be taken as a small correction: a wall-clock
/// job whose clock reads earlier than at its last poll by less than this repeats no run. By
/// this or more, the clock was wrong before: the next run is the first after now, and a run
/// may happen again.
pub const CLOCK_BACK_LIMIT: Duration = Duration::from_secs(3 * 60 * 60);

/// Register a job on `urn:time:schedule`. The job itself fires under the scheduler's own
/// capability; this token gates only the act of adding a timer to the host.
pub const CAP_SCHEDULE: &str = "urn:cap:time:schedule";
/// Stop jobs on `urn:time:cancel` — only those whose authority the caller covers.
pub const CAP_CANCEL: &str = "urn:cap:time:cancel";
/// Read the job list on `urn:time:jobs` — a job's last output only where the caller covers
/// the job's authority.
pub const CAP_READ: &str = "urn:cap:time:read";

/// Whether `holder` COVERS `recorded` — grants every scope `recorded` grants, so anything a
/// job under `recorded` could do, `holder` could have done itself. Root covers everything;
/// only root covers root.
///
/// Stated through [`Capability::clamp`] rather than by walking scope sets: clamping `recorded`
/// to `holder` leaves it unchanged exactly when `holder` already grants all of it. Matching is
/// exact, as `Capability::allows` is — a held wildcard is not unfolded here, which errs toward
/// "not covered".
fn covers(holder: &Capability, recorded: &Capability) -> bool {
    holder.clamp(recorded) == *recorded
}

/// The capability a job's tick fires under: `recorded` clamped to the registry's `ceiling`,
/// with `recorded`'s PRINCIPAL re-minted after the clamp (ledger #1077).
///
/// Core's `clamp` keeps the CEILING's principal, which is right for a capability a peer
/// presents and wrong for this one: `recorded` is the capability the scheduler held when it
/// scheduled the job, which this registry recorded itself, so the name in it is the party
/// the job runs for. Without the re-mint a narrowing ceiling would fire every job
/// anonymous (or as the ceiling's own name). The re-mint adds no authority: a principal
/// scope grants only that name, and the scopes are the clamp's. A clamp that comes out ROOT
/// (root ceiling, root job) names nobody, as root never does.
fn fire_capability(ceiling: &Capability, recorded: &Capability) -> Capability {
    let clamped = ceiling.clamp(recorded);
    match recorded.principal() {
        Some(principal) if clamped.principal() != Some(principal) => {
            clamped.with_principal(principal).unwrap_or(clamped)
        }
        _ => clamped,
    }
}

/// A resource IRI — what `target=` is, on both `urn:time:schedule` and `urn:time:cancel`.
const XSD_ANY_URI: &str = "http://www.w3.org/2001/XMLSchema#anyURI";
/// A duration spelling (`1s`, `10m`) or a job id: a string on the wire.
///
/// ⚠ **Not** `xsd:duration`. `every=1m` / `after=5s` are this module's own compact grammar,
/// not ISO 8601 (`PT1M`), so declaring the XSD duration type would tell
/// `urn:kernel:validate` that every value this endpoint actually accepts is malformed —
/// a class that is a lie in the direction that breaks callers. `xsd:string` is what the
/// wire carries; the summary carries the grammar (conformance PENDING #14/#15).
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// When a fixed-interval job fires (`every=`/`after=`). A job at a local wall time (`at=`,
/// `cron=`) is not a `Schedule`: it is registered with
/// [`JobRegistry::schedule_wall_clock`], which takes a [`WallClock`]. Keeping this enum as it
/// was keeps that addition out of every host that matches on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Schedule {
    /// Fire every `Duration` (or once after it, for a one-shot).
    Every(Duration),
}

impl Schedule {
    /// The delay until the next (or only) fire.
    pub fn interval(&self) -> Duration {
        match self {
            Schedule::Every(d) => *d,
        }
    }
}

/// Default per-attempt deadline: one minute of awake time. Native hosts without
/// sleep evidence use their monotonic clock; a browser uses elapsed wall time.
pub const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(60);

// This function cannot be compiled into the browser face. Native monotonic time
// bounds waits when the host cannot supply paired sleep readings, and test cleanup.
#[cfg(not(target_family = "wasm"))]
#[allow(clippy::disallowed_methods)]
fn native_monotonic_now() -> std::time::Instant {
    std::time::Instant::now()
}

/// Parse a schedule string: a bare duration — `500ms`, `1s`, `10s`, `1m`, `2h` (a unitless
/// number is seconds). A cron rule is not read here: it is a [`WallClock`], built by
/// [`WallClock::cron`] with its zone.
pub fn parse_schedule(s: &str) -> std::result::Result<Schedule, String> {
    Ok(Schedule::Every(parse_duration(s)?))
}

/// Parse `<n><unit>` into a [`Duration`]. Units: `ms`, `s` (default), `m`, `h`.
fn parse_duration(s: &str) -> std::result::Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration '{s}' (expected e.g. 1s, 10s, 1m)"))?;
    // A caller-supplied count times a unit must not overflow: unchecked, a debug build
    // panicked the whole CLI on `every=307445734561825861m` and a release build WRAPPED it
    // into a 44-second interval (ledger #733, finding T1). Too long is refused instead.
    let secs = |per: u64| {
        n.checked_mul(per)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration '{s}' is too long"))
    };
    let d = match unit.trim() {
        "ms" => Duration::from_millis(n),
        "s" | "" => Duration::from_secs(n),
        "m" => secs(60)?,
        "h" => secs(3600)?,
        other => return Err(format!("unknown time unit '{other}' (use ms, s, m, h)")),
    };
    if d.is_zero() {
        return Err("duration must be greater than zero".to_string());
    }
    Ok(d)
}

fn optional_duration<T>(
    inv: &Invocation<'_>,
    name: &str,
    parse: impl FnOnce(&str) -> Result<T, String>,
) -> Result<Option<T>, Error> {
    inv.optional_str(name)?
        .map(|value| {
            parse(value).map_err(|detail| Error::InvalidArgument {
                name: name.to_string(),
                detail,
            })
        })
        .transpose()
}

fn parse_verb(s: &str) -> Result<Verb, Error> {
    match s.trim().to_ascii_lowercase().as_str() {
        "source" => Ok(Verb::Source),
        "sink" => Ok(Verb::Sink),
        "exists" => Ok(Verb::Exists),
        "delete" => Ok(Verb::Delete),
        "meta" => Ok(Verb::Meta),
        _ => Err(Error::InvalidArgument {
            name: "method".to_string(),
            detail: "expected source, sink, exists, delete, or meta".to_string(),
        }),
    }
}

fn verb_label(v: Verb) -> &'static str {
    match v {
        Verb::Source => "source",
        Verb::Sink => "sink",
        Verb::Exists => "exists",
        Verb::Delete => "delete",
        Verb::Meta => "meta",
    }
}

fn fmt_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms != 0 && ms.is_multiple_of(3_600_000) {
        format!("{}h", ms / 3_600_000)
    } else if ms != 0 && ms.is_multiple_of(60_000) {
        format!("{}m", ms / 60_000)
    } else if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{ms}ms")
    }
}

/// A handle to a running timer; calling [`TimerHandle::cancel`] (or dropping it)
/// stops future ticks.
#[derive(Clone)]
pub struct TimerHandle {
    cancel: Arc<dyn Fn() + Send + Sync>,
}

impl TimerHandle {
    /// Build a handle from a cancel closure.
    pub fn new(cancel: impl Fn() + Send + Sync + 'static) -> Self {
        TimerHandle {
            cancel: Arc::new(cancel),
        }
    }

    /// Stop future ticks.
    pub fn cancel(&self) {
        (self.cancel)();
    }
}

/// The injected timing backend: arrange for `on_tick` to be called every `interval`
/// (once if `!recurring`), out of band. Native = a sleeping thread; browser =
/// `setInterval`. Returns a [`TimerHandle`] that cancels it.
pub trait TimerBackend: Send + Sync {
    fn start(
        &self,
        interval: Duration,
        recurring: bool,
        on_tick: Arc<dyn Fn() + Send + Sync>,
    ) -> TimerHandle;
}

/// Native timing backend: each job gets a `std::thread` that sleeps for the interval,
/// fires, and (if recurring) loops. Cancellation flips an atomic the loop checks.
#[cfg(not(target_family = "wasm"))]
pub struct ThreadTimer;

#[cfg(not(target_family = "wasm"))]
impl TimerBackend for ThreadTimer {
    fn start(
        &self,
        interval: Duration,
        recurring: bool,
        on_tick: Arc<dyn Fn() + Send + Sync>,
    ) -> TimerHandle {
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        std::thread::spawn(move || loop {
            std::thread::sleep(interval);
            if flag.load(Ordering::Relaxed) {
                break;
            }
            on_tick();
            if !recurring {
                break;
            }
        });
        TimerHandle::new(move || cancelled.store(true, Ordering::Relaxed))
    }
}

struct JobRecord {
    id: u64,
    target: String,
    verb: Verb,
    schedule: Schedule,
    timeout: Duration,
    recurring: bool,
    /// A persistent job is skipped by [`cancel_all`](JobRegistry::cancel_all) — a
    /// blanket "cancel all" leaves it running. For host-registered background timers
    /// (e.g. the nav clock) that a demo's cancel-all shouldn't stop. Still cancellable
    /// explicitly by id or target.
    persistent: bool,
    /// The authority this job was scheduled with — what every tick fires under, clamped to
    /// the registry's ceiling. Recorded at schedule time and never widened.
    capability: Capability,
    runs: u64,
    last_output: String,
    /// A wall-clock job's rule (`at=`, `cron=`); `None` for an `every=`/`after=` job, whose
    /// `schedule` is its interval. A wall-clock job's `schedule` is its poll,
    /// [`WALL_CLOCK_POLL`].
    wall: Option<WallClock>,
    /// A wall-clock job's next run, worked out from the wall clock when it was scheduled and
    /// again at each run; `None` once it has nothing left to run (an `at=` that ran or was
    /// skipped). Always `None` for an `every=`/`after=` job.
    due: Option<Time>,
    /// The clock at a wall-clock job's last poll (or its scheduling): a clock that reads
    /// earlier than this was set back, and `due` is worked out again.
    last_poll: Option<Time>,
    /// The last due time a wall-clock job ran or skipped.
    last_done: Option<Time>,
    /// Runs a wall-clock job skipped (missed=skip), and of those, how many because its last
    /// run was still going.
    skipped: u64,
    skipped_busy: u64,
    /// The sentence saying why the last skip happened, shown beside the last output (which a
    /// skip does not replace).
    last_skip: Option<String>,
    /// When this job was scheduled, on the same injected [`Clock`] as `last_run`: what a job
    /// that has not run yet is due from.
    scheduled_at: Time,
    /// When this job last COMPLETED a fire, stamped from the kernel's injected
    /// [`Clock`]. The fact staleness is computed from: a recurring job that declares
    /// its own cadence can be judged against it without anyone configuring a threshold.
    ///
    /// **This is WALL-CLOCK time, not monotonic.** `std::time::Instant` — the obvious
    /// monotonic choice — is unimplemented on `wasm32-unknown-unknown`: it compiles and
    /// panics at runtime, and this line is where it did. Wall-clock is what the kernel's
    /// clock seam offers and it is good enough for staleness reporting, but the trade is
    /// real: a backwards clock adjustment between a fire and a [`JobRegistry::health`]
    /// read makes `now` earlier than this stamp. That case clamps to zero rather than
    /// underflowing — see `since_last` on [`JobHealth`].
    last_run: Option<Time>,
    /// The [`SleepClock`] reading taken with `last_run` — how long the machine had been
    /// asleep, cumulatively, when this job last completed. `None` without a sleep clock.
    asleep_at_last_run: Option<Duration>,
    /// When this job last completed a fire that did NOT fail, on the same wall clock.
    last_success: Option<Time>,
    /// Consecutive completed fires that failed; any success resets it.
    failures_in_a_row: u64,
    handle: TimerHandle,
    /// A timed-out synchronous call cannot be killed safely. Keep at most one
    /// outstanding call per job; subsequent attempts fail until it returns.
    #[cfg(not(target_family = "wasm"))]
    resolving: Arc<AtomicBool>,
}

/// Cumulative time this machine has spent **asleep** (suspended), measured from a fixed
/// origin such as boot — the evidence that separates a job that was LATE from a machine
/// that was not running at all.
///
/// A second injected seam beside the kernel's [`Clock`], not a replacement for it. `Clock`
/// is wall time, and wall time keeps moving while a laptop or a sleepy Mac mini is
/// suspended, so "overdue by three cadences" measured on it calls every job stale after
/// every nap. Two readings of this clock bracket a window: their difference is the part of
/// that window spent asleep, which a health report can discount and say it discounted.
///
/// Only DIFFERENCES are meaningful, so the origin is the implementor's. Return `None` when
/// the platform cannot tell; the registry then reports no discount, which errs toward
/// calling a sleeping machine's jobs stale — the behavior before this seam existed —
/// rather than toward excusing a job that really stopped.
pub trait SleepClock: Send + Sync {
    /// Total time asleep since this clock's origin, or `None` if it cannot be measured.
    fn asleep(&self) -> Option<Duration>;
}

struct Inner {
    next_id: u64,
    jobs: BTreeMap<u64, JobRecord>,
    resolver: Option<Arc<dyn Resolver>>,
    /// The CEILING every job is clamped to — never the authority a job fires under by
    /// itself. Root by default (clamping to root yields the job's own capability), narrowed
    /// only by [`JobRegistry::with_capability`].
    ceiling: Capability,
    backend: Arc<dyn TimerBackend>,
}

/// One job's liveness, as [`JobRegistry::health`] reports it.
#[derive(Clone, Debug)]
pub struct JobHealth {
    pub id: u64,
    pub target: String,
    /// The cadence the job DECLARED. Staleness is judged against this, so no threshold
    /// has to be configured anywhere.
    pub interval: std::time::Duration,
    pub recurring: bool,
    pub persistent: bool,
    pub runs: u64,
    /// How long since the job last completed, measured on the injected wall clock.
    /// `None` means exactly one thing: **it has never completed a run** — so a
    /// backwards clock adjustment reports `Some(0)` ("just now"), never `None`.
    /// Conflating the two would tell a health report that a job which has run 400
    /// times has never run at all.
    pub since_last: Option<std::time::Duration>,
    /// How much of `since_last` the machine spent asleep, from the registry's
    /// [`SleepClock`]. `None` when there is no evidence — no sleep clock installed, the
    /// platform cannot measure it, or the job has never completed — and never a guess:
    /// `None` means "count all of `since_last` as lateness".
    pub asleep_since_last: Option<std::time::Duration>,
    /// How long since the job last completed a run that did not fail, on the wall clock.
    /// `None` means it has never succeeded (it may still have run and failed).
    pub since_last_success: Option<std::time::Duration>,
    /// Consecutive completed runs that failed. A job can run exactly on time and fail every
    /// time; `since_last` alone reads that as healthy.
    pub failures_in_a_row: u64,
    pub last_output: String,
}

/// The registry of timed jobs — shared (cheaply cloneable) between the `urn:time:*`
/// control endpoints and the timer backend. A job fires a kernel request through the
/// installed [`Resolver`] under the capability it was scheduled with, clamped to the
/// registry's ceiling (see the crate docs, *Authority*).
///
/// Holding a `JobRegistry` is holding the HOST's handle: [`cancel`](Self::cancel),
/// [`cancel_all`](Self::cancel_all), [`cancel_target`](Self::cancel_target) and
/// [`health`](Self::health) act on every job, because only host code can reach them. Callers
/// arriving through the kernel reach the registry only through `urn:time:*`, which gates each
/// of those by the caller's own capability.
#[derive(Clone)]
pub struct JobRegistry {
    inner: Arc<Mutex<Inner>>,
    /// The kernel's injected clock, held deliberately OUTSIDE the mutex. Reading it
    /// runs host code (a browser clock calls into JS), and host code must not run
    /// inside this critical section: a panic there is not a lost tick but a dead
    /// registry — native poisons the mutex, and wasm's `no_threads` mutex fails every
    /// later acquisition, so every `urn:time:*` read afterwards panics too. Keeping
    /// the clock outside the lock makes "stamp before you lock" structural instead of
    /// a rule someone has to remember.
    clock: Arc<dyn Clock>,
    /// Evidence of machine sleep, read beside `clock` and for the same reason outside the
    /// mutex. Optional: a browser host has none to offer, and a registry without it reports
    /// lateness in wall time exactly as it always did.
    sleep: Option<Arc<dyn SleepClock>>,
}

impl JobRegistry {
    /// A registry driven by `backend` and stamped by `clock`. Its ceiling starts at root, so
    /// each job fires under exactly the capability it was scheduled with until
    /// [`with_capability`](Self::with_capability) narrows every job at once. The
    /// [`Resolver`] must be installed with [`set_resolver`](Self::set_resolver) before
    /// any job is scheduled (the host does this once the kernel is built).
    ///
    /// `clock` is the same [`Clock`] the host injects into its kernel: a native host
    /// passes [`ikigai_core::SystemClock`], a browser host passes its `Date.now()`-backed
    /// one. It is a **required** argument rather than a defaulted one on purpose —
    /// the obvious default, `SystemClock`, reads `std::time::SystemTime`, which panics
    /// on `wasm32-unknown-unknown` exactly like the `Instant` it replaced. A default
    /// would move the wasm landmine rather than remove it; a required argument makes a
    /// clockless registry a compile error in the host that forgot.
    pub fn new(backend: Arc<dyn TimerBackend>, clock: Arc<dyn Clock>) -> Self {
        JobRegistry {
            inner: Arc::new(Mutex::new(Inner {
                next_id: 1,
                jobs: BTreeMap::new(),
                resolver: None,
                ceiling: Capability::root(),
                backend,
            })),
            clock,
            sleep: None,
        }
    }

    /// Install a [`SleepClock`], so [`health`](Self::health) can report how much of each
    /// job's lateness the machine spent asleep. Install it before scheduling: a job that
    /// completed without one has no reading to difference against until it runs again.
    pub fn with_sleep_clock(mut self, sleep: Arc<dyn SleepClock>) -> Self {
        self.sleep = Some(sleep);
        self
    }

    /// Whether this registry can currently measure machine sleep — a sleep clock is
    /// installed AND it answers. A health report says so when it cannot, because then a
    /// late job may only have been asleep.
    pub fn measures_sleep(&self) -> bool {
        self.sleep.as_ref().and_then(|s| s.asleep()).is_some()
    }

    /// Narrow the CEILING every job fires under: each tick resolves under
    /// `ceiling.clamp(&job's capability)`, so a host can bound every job — root-scheduled or
    /// not — to `capability` without knowing who scheduled what.
    ///
    /// Only ever narrows. The new ceiling is the old one clamped to `capability`, so calling
    /// this twice keeps the intersection and passing root changes nothing: there is no call
    /// that widens a ceiling, the same structural non-escalation `Capability` itself keeps.
    /// It is not, and never was, the authority a job fires under by itself — that is the
    /// capability passed to [`schedule`](Self::schedule).
    pub fn with_capability(self, capability: Capability) -> Self {
        {
            let mut inner = self.inner.lock().expect("time registry lock");
            inner.ceiling = inner.ceiling.clamp(&capability);
        }
        self
    }

    /// Install the kernel handle jobs fire requests on. Called once by the host after
    /// the kernel is built (the endpoints are bound into that same kernel).
    pub fn set_resolver(&self, resolver: Arc<dyn Resolver>) {
        self.inner.lock().expect("time registry lock").resolver = Some(resolver);
    }

    /// Register a job that fires under `capability` (clamped to the registry's ceiling) and
    /// start its timer. Uses [`DEFAULT_JOB_TIMEOUT`]; see [`Self::schedule_with_timeout`]
    /// for deadline behavior. Returns an error if no resolver is installed yet.
    ///
    /// `capability` is a **required** argument rather than a defaulted one on purpose, for the
    /// reason [`new`](Self::new) requires a `Clock`: every default moves the hazard rather
    /// than removing it. The obvious default — the registry's own authority — is what made
    /// every job fire at root whoever scheduled it (ledger #79). A required argument makes
    /// "fires at some ambient authority" a compile error in the host that forgot, and makes
    /// every host job state the authority it fires under at the call site.
    ///
    /// Pass the authority the job NEEDS, not the host's: a job that only reads a clock needs
    /// no scopes at all (`Capability::scoped(Vec::<String>::new())`).
    pub fn schedule(
        &self,
        target: String,
        verb: Verb,
        schedule: Schedule,
        recurring: bool,
        capability: Capability,
    ) -> std::result::Result<u64, String> {
        self.schedule_with_timeout(
            target,
            verb,
            schedule,
            recurring,
            capability,
            DEFAULT_JOB_TIMEOUT,
        )
    }

    /// Register a job with an explicit positive per-attempt awake-time limit.
    ///
    /// Native hosts stop waiting even if the synchronous resolver blocks. The
    /// outstanding call cannot be killed safely: its result is discarded, and later
    /// attempts fail without starting more calls until it returns. Browser hosts
    /// cannot preempt synchronous JavaScript and check the deadline on return only.
    /// For persistent jobs, use [`Self::schedule_persistent_with_timeout`].
    pub fn schedule_with_timeout(
        &self,
        target: String,
        verb: Verb,
        schedule: Schedule,
        recurring: bool,
        capability: Capability,
        timeout: Duration,
    ) -> std::result::Result<u64, String> {
        self.schedule_inner(
            target, verb, schedule, None, recurring, false, capability, timeout,
        )
    }

    /// Like [`schedule`](Self::schedule), but the job is **persistent** —
    /// [`cancel_all`](Self::cancel_all) skips it. For host-registered background timers
    /// (the nav clock) that a demo's "cancel all" button shouldn't stop. Cancel it
    /// explicitly with [`cancel`](Self::cancel) or [`cancel_target`](Self::cancel_target).
    /// Uses [`DEFAULT_JOB_TIMEOUT`]; override it with
    /// [`Self::schedule_persistent_with_timeout`].
    /// `capability` is required for the reason [`schedule`](Self::schedule) gives.
    pub fn schedule_persistent(
        &self,
        target: String,
        verb: Verb,
        schedule: Schedule,
        recurring: bool,
        capability: Capability,
    ) -> std::result::Result<u64, String> {
        self.schedule_persistent_with_timeout(
            target,
            verb,
            schedule,
            recurring,
            capability,
            DEFAULT_JOB_TIMEOUT,
        )
    }

    /// Like [`Self::schedule_with_timeout`], but persistent: [`Self::cancel_all`]
    /// skips the job. The timeout must be positive and applies to each attempt,
    /// with the same awake-time and native/browser behavior as that method.
    pub fn schedule_persistent_with_timeout(
        &self,
        target: String,
        verb: Verb,
        schedule: Schedule,
        recurring: bool,
        capability: Capability,
        timeout: Duration,
    ) -> std::result::Result<u64, String> {
        self.schedule_inner(
            target, verb, schedule, None, recurring, true, capability, timeout,
        )
    }

    /// Register a job at a local wall time: an `at=` runs once, a `cron=` by its rule (see
    /// [`WallClock`] and the crate docs). Its timer polls every [`WALL_CLOCK_POLL`], and each
    /// poll compares the wall clock with the run it waits for. One with no run ahead (an
    /// `at=` already past, a rule that never runs) is refused, with the time this host's
    /// clock reads. `capability` is required for the reason [`schedule`](Self::schedule)
    /// gives. Uses [`DEFAULT_JOB_TIMEOUT`].
    pub fn schedule_wall_clock(
        &self,
        target: String,
        verb: Verb,
        wall: WallClock,
        capability: Capability,
    ) -> std::result::Result<u64, String> {
        self.schedule_wall_clock_with_timeout(target, verb, wall, capability, DEFAULT_JOB_TIMEOUT)
    }

    /// Like [`Self::schedule_wall_clock`], with an explicit positive per-attempt awake-time
    /// limit, as [`Self::schedule_with_timeout`] describes.
    pub fn schedule_wall_clock_with_timeout(
        &self,
        target: String,
        verb: Verb,
        wall: WallClock,
        capability: Capability,
        timeout: Duration,
    ) -> std::result::Result<u64, String> {
        let recurring = !wall.is_once();
        self.schedule_inner(
            target,
            verb,
            Schedule::Every(WALL_CLOCK_POLL),
            Some(wall),
            recurring,
            false,
            capability,
            timeout,
        )
    }

    #[allow(clippy::too_many_arguments)] // Public scheduling variants share one registration path.
    fn schedule_inner(
        &self,
        target: String,
        verb: Verb,
        schedule: Schedule,
        wall: Option<WallClock>,
        recurring: bool,
        persistent: bool,
        capability: Capability,
        timeout: Duration,
    ) -> std::result::Result<u64, String> {
        if timeout.is_zero() {
            return Err("job timeout must be greater than zero".into());
        }
        // Stamp before locking, as `fire` does: the clock is host-injected code.
        let scheduled_at = self.clock.now();
        // A wall-clock job's first run is placed now, from the wall clock; one with no run
        // ahead of it (an `at=` already past, a `cron=` rule that never runs) is refused.
        let due = match &wall {
            None => None,
            Some(wall) => match wall.next_after(to_utc(scheduled_at)) {
                Some(first) => Some(to_time(first)),
                None => return Err(no_run_ahead(wall, scheduled_at)),
            },
        };
        let wall_clock = wall.is_some();
        // Reserve an id and grab the backend handle under a *short* lock, then release
        // it before calling into the backend. `start()` runs injected code that ticks
        // out of band, and every tick re-acquires this same lock in `fire()`; holding
        // it across `start()` would deadlock any backend that ticks eagerly (the trap
        // the synchronous test backend originally fell into).
        let (id, backend) = {
            let mut inner = self.inner.lock().expect("time registry lock");
            if inner.resolver.is_none() {
                return Err("time transport not ready (no kernel handle installed)".to_string());
            }
            let id = inner.next_id;
            inner.next_id += 1;
            (id, Arc::clone(&inner.backend))
        };

        // The per-fire action: issue the request through the kernel, then record the
        // outcome. `fire` reads the job's target, verb and authority from its RECORD under a
        // short lock and resolves with the lock released, so a slow resolve never holds it.
        let reg = self.clone();
        let on_tick: Arc<dyn Fn() + Send + Sync> = if wall_clock {
            Arc::new(move || reg.wall_tick(id))
        } else {
            Arc::new(move || reg.fire(id))
        };

        // Start the timer with the lock released. A tick that somehow fires before we
        // insert the record below finds no job and is dropped (benign — it has no recorded
        // authority to fire under); real backends wait a full interval first, so this
        // window never matters in practice.
        // A wall-clock job's timer POLLS (recurring, at `WALL_CLOCK_POLL`) even for a once-only
        // `at=`: its tick decides from the wall clock whether the run is due.
        let handle = backend.start(schedule.interval(), recurring || wall_clock, on_tick);

        self.inner.lock().expect("time registry lock").jobs.insert(
            id,
            JobRecord {
                id,
                target,
                verb,
                schedule,
                timeout,
                recurring,
                persistent,
                capability,
                runs: 0,
                last_output: String::new(),
                wall,
                due,
                last_poll: wall_clock.then_some(scheduled_at),
                last_done: None,
                skipped: 0,
                skipped_busy: 0,
                last_skip: None,
                scheduled_at,
                last_run: None,
                asleep_at_last_run: None,
                last_success: None,
                failures_in_a_row: 0,
                handle,
                #[cfg(not(target_family = "wasm"))]
                resolving: Arc::new(AtomicBool::new(false)),
            },
        );
        Ok(id)
    }

    /// Stop and remove a job. Returns whether it existed.
    ///
    /// The record is dropped from the map under the lock; the timer is cancelled with
    /// the lock RELEASED. [`TimerHandle::cancel`] runs injected host code (the
    /// browser's `clearInterval`), and injected code may panic or re-enter the
    /// registry — either of which, under the lock, kills the registry permanently.
    /// This is the same hazard `schedule_inner` already avoids around `start()`; it
    /// applies just as much on the way out.
    pub fn cancel(&self, id: u64) -> bool {
        let removed = self
            .inner
            .lock()
            .expect("time registry lock")
            .jobs
            .remove(&id);
        match removed {
            Some(job) => {
                job.handle.cancel();
                true
            }
            None => false,
        }
    }

    /// Stop and remove every **non-persistent** job. Returns how many were cancelled —
    /// persistent jobs are left running (cancel those explicitly by id or target). Ids
    /// keep incrementing — a later schedule still gets a fresh id.
    pub fn cancel_all(&self) -> usize {
        self.remove_and_cancel(|job| !job.persistent)
    }

    /// Stop and remove every job whose target IRI is `target` (persistent or not — an
    /// explicit target is deliberate). Returns how many were cancelled.
    pub fn cancel_target(&self, target: &str) -> usize {
        self.remove_and_cancel(|job| job.target == target)
    }

    /// The kernel-facing cancel: stop job `id` only if `caller` covers the authority it was
    /// scheduled with. A job the caller could not have scheduled is left running and
    /// reported as withheld, not as absent — its existence is already public to any
    /// `urn:time:jobs` reader, so pretending otherwise would hide nothing and mislead.
    fn cancel_as(&self, id: u64, caller: &Capability) -> CancelOutcome {
        let removed = {
            let mut inner = self.inner.lock().expect("time registry lock");
            match inner.jobs.get(&id) {
                None => return CancelOutcome::NotFound,
                Some(job) if !covers(caller, &job.capability) => return CancelOutcome::Withheld,
                Some(_) => inner.jobs.remove(&id),
            }
        };
        // Host code (the backend's cancel) runs with the lock released — see `cancel`.
        if let Some(job) = removed {
            job.handle.cancel();
        }
        CancelOutcome::Cancelled
    }

    /// The kernel-facing bulk cancel: every job matching `predicate` AND covered by `caller`
    /// is stopped. Returns `(cancelled, withheld)` — how many matched but were left running
    /// because `caller` does not cover their authority, so a reply can say so rather than
    /// let "cancelled 0" read as "there was nothing".
    fn cancel_matching_as(
        &self,
        caller: &Capability,
        predicate: impl Fn(&JobRecord) -> bool,
    ) -> (usize, usize) {
        // Count and remove in ONE critical section, so the two numbers describe the same
        // registry; the timers are cancelled after it, with the lock released (see `cancel`).
        let (handles, withheld) = {
            let mut inner = self.inner.lock().expect("time registry lock");
            let mut withheld = 0;
            let mut ids = Vec::new();
            for (id, job) in inner.jobs.iter().filter(|(_, job)| predicate(job)) {
                if covers(caller, &job.capability) {
                    ids.push(*id);
                } else {
                    withheld += 1;
                }
            }
            let handles: Vec<TimerHandle> = ids
                .iter()
                .filter_map(|id| inner.jobs.remove(id))
                .map(|job| job.handle)
                .collect();
            (handles, withheld)
        };
        for handle in &handles {
            handle.cancel();
        }
        (handles.len(), withheld)
    }

    /// Drop every job matching `predicate` from the map under the lock, then cancel
    /// their timers with the lock RELEASED — see [`cancel`](Self::cancel) for why the
    /// second half must not happen inside the critical section. Returns how many.
    fn remove_and_cancel(&self, predicate: impl Fn(&JobRecord) -> bool) -> usize {
        let handles: Vec<TimerHandle> = {
            let mut inner = self.inner.lock().expect("time registry lock");
            let ids: Vec<u64> = inner
                .jobs
                .iter()
                .filter(|(_, job)| predicate(job))
                .map(|(id, _)| *id)
                .collect();
            ids.iter()
                .filter_map(|id| inner.jobs.remove(id))
                .map(|job| job.handle)
                .collect()
        };
        for handle in &handles {
            handle.cancel();
        }
        handles.len()
    }

    /// One poll of a wall-clock job's timer. Nothing happens until the wall clock reaches the
    /// run it waits for, so a clock that is set back or forward while it waits still runs it
    /// at its local time. At the run, the NEXT run is worked out from the wall clock (never by
    /// adding a day), strictly after both this run and now, so a run happens once however
    /// the clock moves afterwards.
    ///
    /// **A clock that reads earlier than at the last poll** was set back, and the next run is
    /// worked out again: back by less than [`CLOCK_BACK_LIMIT`], no run repeats (the next is
    /// the first after the later of now and the last run run or skipped); by that or more,
    /// the clock was wrong before, the next run is the first after now, and a run may happen
    /// again. An `at=` that has run never runs again; one that has not keeps its time.
    ///
    /// **A late poll** looks for the LAST run due by now. One within [`MISSED_GRACE`] runs
    /// once, and the ones before it are missed. If none is, `missed=run` runs once and
    /// `missed=skip` records the skip (beside the last output, which it does not replace)
    /// and waits for the next.
    fn wall_tick(&self, id: u64) {
        // The clock is host code: read it before locking, as `fire` does.
        let now = self.clock.now();
        let (run, finished) = {
            let mut inner = self.inner.lock().expect("time registry lock");
            let Some(job) = inner.jobs.get_mut(&id) else {
                return;
            };
            let Some(wall) = job.wall.clone() else {
                return;
            };
            if let Some(previous) = job.last_poll.replace(now) {
                if now < previous && !wall.is_once() {
                    let back = Duration::from_millis(previous.as_millis() - now.as_millis());
                    let from = if back < CLOCK_BACK_LIMIT {
                        job.last_done.map_or(now, |done| done.max(now))
                    } else {
                        now
                    };
                    job.due = wall.next_after(to_utc(from)).map(to_time);
                }
            }
            let Some(due) = job.due else {
                return;
            };
            if now < due {
                return;
            }
            let grace = u64::try_from(MISSED_GRACE.as_millis()).unwrap_or(u64::MAX);
            // The last run due by now, within the grace: walked from whichever is later, the
            // run this job waited for or the start of the grace. At most a grace's worth of
            // runs (one a minute), so the walk is short.
            let lower = due
                .as_millis()
                .saturating_sub(1)
                .max(now.as_millis().saturating_sub(grace));
            let mut latest = None;
            let mut cursor = to_utc(Time::from_millis(lower));
            while let Some(n) = wall.next_after(cursor) {
                if n > to_utc(now) {
                    break;
                }
                latest = Some(n);
                cursor = n;
            }
            let run = latest.is_some() || wall.missed() == Missed::Run;
            if !run {
                // The last run COMPLETED after this due time: it was still going.
                let busy = job.last_run.is_some_and(|end| end >= due);
                job.skipped += 1;
                let why = if busy {
                    job.skipped_busy += 1;
                    "the last run was still going".to_string()
                } else {
                    format!(
                        "this host noticed it {} late, past the {} grace",
                        fmt_duration(Duration::from_millis(now.as_millis() - due.as_millis())),
                        fmt_duration(MISSED_GRACE)
                    )
                };
                job.last_skip = Some(format!(
                    "skipped the run due {}: {why} (missed=skip)",
                    wall.show(to_utc(due))
                ));
            }
            let done = latest.map_or(now, to_time);
            job.last_done = Some(done);
            let next = wall.next_after(to_utc(now.max(done)));
            job.due = next.map(to_time);
            (run, next.is_none().then(|| job.handle.clone()))
        };
        if run {
            self.fire(id);
        }
        // Nothing left to run: stop polling. Host code, so with the lock released.
        if let Some(handle) = finished {
            handle.cancel();
        }
    }

    /// Fire one tick of a job: resolve its request and fold the outcome into the
    /// record. A one-shot's timer won't tick again; we leave the record listed (runs
    /// = 1) so the result is visible.
    ///
    /// ★ The request resolves under `ceiling.clamp(&job.capability)` — the job's RECORDED
    /// authority, bounded by the registry's ceiling — and never under the ceiling alone, with
    /// the recorded principal re-minted after the clamp ([`fire_capability`]).
    /// That one line is the whole of ledger #79: this used to pass the registry's own
    /// capability, which was root, so every job fired at root whoever scheduled it. A tick
    /// for a job no longer in the map (cancelled, or not yet inserted) has no recorded
    /// authority and does not fire at all.
    fn fire(&self, id: u64) {
        // Copy what the tick needs out under a short lock; resolve without holding it.
        let (resolver, target, verb, capability, timeout) = {
            let inner = self.inner.lock().expect("time registry lock");
            let (Some(resolver), Some(job)) = (&inner.resolver, inner.jobs.get(&id)) else {
                return;
            };
            (
                Arc::clone(resolver),
                job.target.clone(),
                job.verb,
                fire_capability(&inner.ceiling, &job.capability),
                job.timeout,
            )
        };
        let (outcome, succeeded) = match Iri::parse(&target) {
            Ok(iri) => {
                match self.issue_job(id, resolver, Request::new(verb, iri), capability, timeout) {
                    Ok((rep, _status)) => (one_line(&String::from_utf8_lossy(&rep.bytes)), true),
                    Err(e) => (format!("error: {}", one_line(&e.to_string())), false),
                }
            }
            Err(e) => (format!("error: bad target: {e}"), false),
        };
        // Stamp BEFORE locking. The clocks are host-injected code; reading one inside the
        // critical section is what turned one panic into a permanently dead registry.
        let at = self.clock.now();
        let asleep = self.sleep.as_ref().and_then(|s| s.asleep());
        let mut inner = self.inner.lock().expect("time registry lock");
        if let Some(job) = inner.jobs.get_mut(&id) {
            job.runs += 1;
            job.last_output = outcome;
            job.last_run = Some(at);
            job.asleep_at_last_run = asleep;
            if succeeded {
                job.last_success = Some(at);
                job.failures_in_a_row = 0;
            } else {
                job.failures_in_a_row += 1;
            }
        }
    }

    /// A synchronous resolver is not cancellable. Isolate it on one worker per job,
    /// stop waiting at the deadline, and discard any late result. Never start another
    /// worker while that call is still outstanding (including after a timeout).
    #[cfg(not(target_family = "wasm"))]
    fn issue_job(
        &self,
        id: u64,
        resolver: Arc<dyn Resolver>,
        request: Request,
        capability: Capability,
        timeout: Duration,
    ) -> Result<(Representation, ikigai_resolve::CacheStatus), Error> {
        let resolving = {
            let inner = self.inner.lock().expect("time registry lock");
            let Some(job) = inner.jobs.get(&id) else {
                return Err(Error::Endpoint("job cancelled".into()));
            };
            Arc::clone(&job.resolving)
        };
        if resolving.swap(true, Ordering::SeqCst) {
            return Err(Error::Timeout(
                "previous job attempt is still running".into(),
            ));
        }
        // Capture both clocks before dispatch, so time spent inside issue_as counts.
        let started = self.clock.now();
        let asleep = self.sleep.as_ref().and_then(|s| s.asleep());
        let monotonic_start = native_monotonic_now();
        let elapsed = || {
            if asleep.is_some() && self.sleep.as_ref().and_then(|s| s.asleep()).is_some() {
                self.awake_since(started, asleep)
            } else {
                // Native monotonic clocks exclude suspend on Darwin and Linux. In
                // particular, lack of sleep evidence must not turn this into a wall
                // deadline that expires as soon as the machine wakes.
                monotonic_start.elapsed()
            }
        };
        let (send, recv) = std::sync::mpsc::sync_channel(1);
        let busy = Arc::clone(&resolving);
        let spawned = std::thread::Builder::new()
            .name(format!("time-job-{id}"))
            .spawn(move || {
                // Release the slot even if injected resolver code panics.
                struct Release(Arc<AtomicBool>);
                impl Drop for Release {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let release = Release(busy);
                let result = resolver.issue_as(request, &capability);
                drop(release);
                let _ = send.send(result);
            });
        if let Err(error) = spawned {
            resolving.store(false, Ordering::SeqCst);
            return Err(Error::Endpoint(format!("could not start job: {error}")));
        }
        loop {
            let used = elapsed();
            if used >= timeout {
                return Err(Error::Timeout(format!(
                    "job exceeded {} of awake time",
                    fmt_duration(timeout)
                )));
            }
            // Poll the injected clocks: a single wall-time recv_timeout would expire
            // immediately after suspend. Short waits also honor small overrides.
            match recv.recv_timeout((timeout - used).min(Duration::from_millis(50))) {
                Ok(result) => {
                    if elapsed() >= timeout {
                        return Err(Error::Timeout(format!(
                            "job exceeded {} of awake time",
                            fmt_duration(timeout)
                        )));
                    }
                    return result;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Endpoint(
                        "job resolver exited without a result".into(),
                    ));
                }
            }
        }
    }

    // A browser cannot preempt synchronous JavaScript or start native threads. Retain
    // its synchronous dispatch, but reject a result that used up the awake deadline.
    #[cfg(target_family = "wasm")]
    fn issue_job(
        &self,
        _id: u64,
        resolver: Arc<dyn Resolver>,
        request: Request,
        capability: Capability,
        timeout: Duration,
    ) -> Result<(Representation, ikigai_resolve::CacheStatus), Error> {
        let started = self.clock.now();
        let asleep = self.sleep.as_ref().and_then(|s| s.asleep());
        let result = resolver.issue_as(request, &capability);
        if self.awake_since(started, asleep) >= timeout {
            Err(Error::Timeout(format!(
                "job exceeded {} of awake time",
                fmt_duration(timeout)
            )))
        } else {
            result
        }
    }

    fn awake_since(&self, started: Time, asleep: Option<Duration>) -> Duration {
        let elapsed = Duration::from_millis(
            self.clock
                .now()
                .as_millis()
                .saturating_sub(started.as_millis()),
        );
        let discount = match (asleep, self.sleep.as_ref().and_then(|s| s.asleep())) {
            (Some(then), Some(now)) => now.saturating_sub(then),
            _ => Duration::ZERO,
        };
        elapsed.saturating_sub(discount)
    }

    /// A wall-clock job's next run, or `None` for a job with none ahead (or an
    /// `every=`/`after=` job, or no such job).
    pub fn next_run(&self, id: u64) -> Option<Time> {
        self.inner
            .lock()
            .expect("time registry lock")
            .jobs
            .get(&id)
            .and_then(|job| job.due)
    }

    /// A machine-readable snapshot of every job's liveness, for a health report.
    ///
    /// Deliberately reports FACTS, not a verdict: how often the job is meant to run, how
    /// long since it did, and what it last said. Whether that is "stale" belongs to the
    /// caller, because the answer depends on what the job is for.
    pub fn health(&self) -> Vec<JobHealth> {
        // Read the clock before locking, for the same reason `fire` does.
        let now = self.clock.now().as_millis();
        let asleep_now = self.sleep.as_ref().and_then(|s| s.asleep());
        let inner = self.inner.lock().expect("time registry lock");
        // `saturating_sub`: a wall clock can step BACKWARDS between the fire and this read,
        // and an age of zero ("just now") is the honest answer there. Underflowing would
        // report ~584 million years, and reporting `None` would claim a job that has run
        // has never run.
        let age = |at: Time| Duration::from_millis(now.saturating_sub(at.as_millis()));
        inner
            .jobs
            .values()
            .map(|job| {
                let since_last = job.last_run.map(age);
                // Evidence needs BOTH readings. A sleep clock that answered at the fire but
                // not now (or the reverse) proves nothing, and no discount is taken. The
                // discount can never exceed the window it is taken from.
                let asleep_since_last = match (job.asleep_at_last_run, asleep_now, since_last) {
                    (Some(then), Some(latest), Some(window)) => {
                        Some(latest.saturating_sub(then).min(window))
                    }
                    _ => None,
                };
                JobHealth {
                    id: job.id,
                    target: job.target.clone(),
                    // A wall-clock job's cadence is the gap it is waiting out: from the last run
                    // that was due (or its scheduling) to the next. Never the gap between its
                    // NEXT two runs, which calls a weekday job stale every night.
                    interval: match (&job.wall, job.due) {
                        (Some(_), Some(due)) => {
                            Duration::from_millis(due.as_millis().saturating_sub(
                                job.last_done.unwrap_or(job.scheduled_at).as_millis(),
                            ))
                        }
                        (Some(_), None) => Duration::ZERO,
                        (None, _) => job.schedule.interval(),
                    },
                    recurring: job.recurring,
                    persistent: job.persistent,
                    runs: job.runs,
                    since_last,
                    asleep_since_last,
                    since_last_success: job.last_success.map(age),
                    failures_in_a_row: job.failures_in_a_row,
                    last_output: job.last_output.clone(),
                }
            })
            .collect()
    }

    /// Render the job list as the `urn:time:jobs` readout, as `caller` may see it: every job's
    /// existence, but a job's last output only where `caller` covers the job's authority.
    /// A withheld output is SAID to be withheld — an absent `last:` line already means "has
    /// not run yet", and the two must not read the same.
    fn render(&self, caller: &Capability) -> String {
        let inner = self.inner.lock().expect("time registry lock");
        let mut s = String::from("time jobs\n");
        if inner.jobs.is_empty() {
            s.push_str("  (none scheduled)\n");
            return s;
        }
        for job in inner.jobs.values() {
            let when = if job.recurring { "every" } else { "after" };
            let tag = if job.persistent { "  (persistent)" } else { "" };
            if let Some(wall) = &job.wall {
                let next = job
                    .due
                    .map(|due| wall.show(to_utc(due)))
                    .unwrap_or_else(|| "none".to_string());
                s.push_str(&format!(
                    "  #{}  {} {}  {} {}{}  next {}  missed={}  runs {}{}\n",
                    job.id,
                    verb_label(job.verb),
                    job.target,
                    wall.kind(),
                    wall.rule(),
                    wall.zone_suffix(),
                    next,
                    wall.missed().label(),
                    job.runs,
                    tag,
                ));
            } else {
                s.push_str(&format!(
                    "  #{}  {} {}  {} {}  runs {}{}\n",
                    job.id,
                    verb_label(job.verb),
                    job.target,
                    when,
                    fmt_duration(job.schedule.interval()),
                    job.runs,
                    tag,
                ));
            }
            // Never run: no line, as before — nothing to show or to withhold.
            if !job.last_output.is_empty() {
                let last = if covers(caller, &job.capability) {
                    job.last_output.as_str()
                } else {
                    "(withheld: scheduled under authority you do not hold)"
                };
                s.push_str(&format!("       last: {last}\n"));
            }
            // A skip is said beside the last output, never in place of it.
            if let Some(skip) = &job.last_skip {
                let skip = if covers(caller, &job.capability) {
                    skip.as_str()
                } else {
                    "(withheld: scheduled under authority you do not hold)"
                };
                s.push_str(&format!(
                    "       skipped {} ({} while the last run was still going); last: {skip}\n",
                    job.skipped, job.skipped_busy
                ));
            }
        }
        s
    }

    /// Render the job list as the `text/turtle` face of `urn:time:jobs`, from the same records
    /// and under the same rule as [`render`](Self::render): every job's existence, its last
    /// output only where `caller` covers the job's authority.
    ///
    /// ★ Skolemized, no blank nodes: the list is the resource itself, `<urn:time:jobs> a
    /// ik:JobList`, and each job is `<urn:ikigai:time:job:{id}> a ik:Job`. Ids are never
    /// reused by a registry, so a job keeps its node for its whole life.
    ///
    /// `ik:nextRunAt` is when the next fire is DUE, not a promise: one interval after the last
    /// completed fire, or after the scheduling for a job that has not run. A native
    /// [`ThreadTimer`] sleeps that interval from the end of each fire, so it fires then; a
    /// `setInterval` backend keeps its own cadence and may fire sooner. A one-shot that has
    /// fired has nothing due, and the property is absent.
    ///
    /// A wall-clock job (`at=`, `cron=`) states `ik:at` or `ik:cron`, `ik:zone` (when it has
    /// one) and `ik:missed` in place of `ik:interval`, and its `ik:nextRunAt` is the run it
    /// waits for, with the offset its zone has then.
    ///
    /// ⚠ The `ik:` terms here other than `ik:verb` are NOT yet defined in `ikigai-vocab`;
    /// defining them is a `vocabulary.ttl` change in `ikigai-core` (beside `ik:Scheduler`)
    /// plus a deploy of <https://ikigai-rs.dev/ns>, neither of which belongs to this repo.
    /// `ikigai-embedded`'s conformance test `the_jobs_graph_uses_exactly_thirteen_undefined_terms`
    /// pins the set an `every=`/`after=` job emits: it schedules no wall-clock job, so
    /// `ik:at`, `ik:cron`, `ik:zone` and `ik:missed` are undefined too and NOT in that pinned
    /// set.
    fn render_turtle(&self, caller: &Capability) -> String {
        let inner = self.inner.lock().expect("time registry lock");
        let mut out = String::from(
            "@prefix ik: <https://ikigai-rs.dev/ns#> .\n\
             @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n\
             <urn:time:jobs> a ik:JobList",
        );
        for id in inner.jobs.keys() {
            out.push_str(&format!(" ;\n    ik:job <{JOB_NODE}{id}>"));
        }
        out.push_str(" .\n");
        for job in inner.jobs.values() {
            let interval = job.schedule.interval();
            out.push_str(&format!(
                "\n<{JOB_NODE}{id}> a ik:Job ;\n    \
                 ik:jobId \"{id}\"^^xsd:nonNegativeInteger ;\n    \
                 ik:verb \"{verb}\" ;\n    \
                 ik:jobTarget <{target}> ;\n    ",
                id = job.id,
                verb = verb_name(job.verb),
                target = escape_iri_fragment(&job.target),
            ));
            // A wall-clock job states its rule, zone and `missed=` policy in place of a fixed
            // interval; an `every=`/`after=` job's triples are exactly as before.
            match &job.wall {
                None => out.push_str(&format!(
                    "ik:interval \"{}\"^^xsd:duration ;\n    ",
                    xsd_duration(interval)
                )),
                Some(wall) => {
                    out.push_str(&format!(
                        "ik:{} \"{}\" ;\n    ",
                        wall.kind(),
                        turtle_literal(wall.rule())
                    ));
                    if let Some(zone) = wall.zone() {
                        out.push_str(&format!("ik:zone \"{}\" ;\n    ", zone.name()));
                    }
                    out.push_str(&format!("ik:missed \"{}\" ;\n    ", wall.missed().label()));
                }
            }
            out.push_str(&format!(
                "ik:recurring \"{recurring}\"^^xsd:boolean ;\n    \
                 ik:persistent \"{persistent}\"^^xsd:boolean ;\n    \
                 ik:runs \"{runs}\"^^xsd:nonNegativeInteger",
                recurring = job.recurring,
                persistent = job.persistent,
                runs = job.runs,
            ));
            if let Some(at) = job.last_run {
                out.push_str(&format!(
                    " ;\n    ik:lastRunAt \"{}\"^^xsd:dateTime",
                    xsd_date_time(at)
                ));
            }
            if let Some(wall) = &job.wall {
                // The next run as the job's zone reads it, with its offset.
                if let Some(due) = job.due {
                    out.push_str(&format!(
                        " ;\n    ik:nextRunAt \"{}\"^^xsd:dateTime",
                        wall.show(to_utc(due))
                    ));
                }
            } else if job.recurring || job.runs == 0 {
                let from = job.last_run.unwrap_or(job.scheduled_at);
                let millis = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
                out.push_str(&format!(
                    " ;\n    ik:nextRunAt \"{}\"^^xsd:dateTime",
                    xsd_date_time(from.plus_millis(millis))
                ));
            }
            // Never run: no output to show or to withhold, as on the text face.
            if !job.last_output.is_empty() {
                if covers(caller, &job.capability) {
                    out.push_str(&format!(
                        " ;\n    ik:lastOutput \"{}\"",
                        turtle_literal(&job.last_output)
                    ));
                } else {
                    out.push_str(" ;\n    ik:lastOutputWithheld \"true\"^^xsd:boolean");
                }
            }
            out.push_str(" .\n");
        }
        out
    }
}

/// Where a job's node is skolemized in the `text/turtle` face: `{JOB_NODE}{id}`.
const JOB_NODE: &str = "urn:ikigai:time:job:";

/// A verb as the vocabulary spells `ik:verb`: `Source`, `Sink`, `Exists`, `Delete`, `Meta`.
fn verb_name(v: Verb) -> &'static str {
    match v {
        Verb::Source => "Source",
        Verb::Sink => "Sink",
        Verb::Exists => "Exists",
        Verb::Delete => "Delete",
        Verb::Meta => "Meta",
    }
}

/// `d` as an `xsd:duration` in seconds, exact to the millisecond: `PT1S`, `PT1.5S`, `PT90S`.
fn xsd_duration(d: Duration) -> String {
    let millis = d.subsec_millis();
    if millis == 0 {
        format!("PT{}S", d.as_secs())
    } else {
        let fraction = format!("{millis:03}");
        format!("PT{}.{}S", d.as_secs(), fraction.trim_end_matches('0'))
    }
}

/// `at` (milliseconds since the Unix epoch) as a UTC `xsd:dateTime`, with milliseconds only
/// when there are any: `2026-01-01T00:00:02Z`, `2026-01-01T00:00:01.500Z`.
fn xsd_date_time(at: Time) -> String {
    let millis = at.as_millis();
    let secs = millis / 1000;
    let (days, of_day) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's `civil_from_days`), unsigned:
    // a `Time` is never before the epoch.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (h, m, s) = (of_day / 3600, of_day % 3600 / 60, of_day % 60);
    let mut out = format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}");
    if !millis.is_multiple_of(1000) {
        out.push_str(&format!(".{:03}", millis % 1000));
    }
    out.push('Z');
    out
}

/// Escape `text` for a Turtle string literal. A job's last output is whatever its target
/// answered, so a quote or a backslash in it must not be able to end the literal.
fn turtle_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

/// Why a wall-clock schedule has no run ahead of `now`, in a sentence that states the time
/// the host believes it is: an `at=` already past, or a `cron=` rule that never runs.
fn no_run_ahead(wall: &WallClock, now: Time) -> String {
    let now = wall.show(to_utc(now));
    if wall.is_once() {
        let at = wall
            .next_after(chrono::DateTime::<chrono::Utc>::MIN_UTC)
            .map(|at| format!(" ({})", wall.show(at)))
            .unwrap_or_default();
        format!(
            "at={}{at} is already past: this host's clock reads {now}",
            wall.rule()
        )
    } else {
        format!(
            "cron={} has no run in the {CRON_HORIZON_YEARS} years from {now} (a date that \
             never comes, such as 31 February?)",
            wall.rule()
        )
    }
}

/// What a kernel-facing cancel of one job id did.
enum CancelOutcome {
    Cancelled,
    NotFound,
    /// The job exists and the caller does not cover its authority; it was left running.
    Withheld,
}

/// Collapse a (possibly multi-line) body to a single trimmed line, capped, for the
/// jobs readout.
fn one_line(s: &str) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > 80 {
        let cut: String = flat.chars().take(77).collect();
        format!("{cut}…")
    } else {
        flat
    }
}

fn text(body: String) -> Representation {
    Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body.into_bytes(),
    )
}

fn turtle(body: String) -> Representation {
    Representation::new(
        ReprType::new("text/turtle").with_param("charset", "utf-8"),
        body.into_bytes(),
    )
}

/// Whether `urn:time:jobs` was asked for its Turtle face: `as=text/turtle`, or the default
/// text face when `as` is absent or `text/plain`. Anything else is refused, not guessed.
fn wants_turtle(inv: &Invocation<'_>) -> Result<bool, Error> {
    let Some(face) = inv.optional_str("as")? else {
        return Ok(false);
    };
    match face.split(';').next().unwrap_or("").trim() {
        "text/plain" => Ok(false),
        "text/turtle" => Ok(true),
        other => Err(Error::InvalidArgument {
            name: "as".to_string(),
            detail: format!("`{other}` is not a face of urn:time:jobs (text/plain, text/turtle)"),
        }),
    }
}

/// The `urn:time:*` control plane bound against `registry`. Mount this in the host's
/// root space; install the kernel handle with [`JobRegistry::set_resolver`] once the
/// kernel is built.
pub fn space(registry: JobRegistry) -> EndpointSpace {
    let schedule_reg = registry.clone();
    let cancel_reg = registry.clone();
    let jobs_reg = registry;

    EndpointSpace::new()
        .bind(
            Exact::new("urn:time:schedule"),
            FnEndpoint::new("time-schedule", move |inv: &Invocation<'_>| {
                let target = inv.inline_str("target")?;
                let every = optional_duration(inv, "every", parse_schedule)?;
                let after = optional_duration(inv, "after", parse_schedule)?;
                let at = inv.optional_str("at")?;
                let cron = inv.optional_str("cron")?;
                let zone = inv.optional_str("zone")?;
                let missed = inv.optional_str("missed")?;
                // Exactly one of the four ways to say when; none or two is refused by name.
                let given: Vec<&str> = [
                    ("every", every.is_some()),
                    ("after", after.is_some()),
                    ("at", at.is_some()),
                    ("cron", cron.is_some()),
                ]
                .into_iter()
                .filter_map(|(name, present)| present.then_some(name))
                .collect();
                if given.len() > 1 {
                    return Err(Error::InvalidArgument {
                        name: given[1].to_string(),
                        detail: format!(
                            "give exactly one of every=, after=, at= or cron=; this call gave {}",
                            given.iter().map(|n| format!("{n}=")).collect::<Vec<_>>().join(" and ")
                        ),
                    });
                }
                if every.is_some() || after.is_some() {
                    for (name, value) in [("zone", zone), ("missed", missed)] {
                        if value.is_some() {
                            return Err(Error::InvalidArgument {
                                name: name.to_string(),
                                detail: format!(
                                    "{name}= applies to at= and cron= only, not to every= or after="
                                ),
                            });
                        }
                    }
                }
                let (schedule, recurring, wall) = if let Some(every) = every {
                    (every, true, None)
                } else if let Some(after) = after {
                    (after, false, None)
                } else if let Some(at) = at {
                    let wall = WallClock::at(at, zone, missed)?;
                    (Schedule::Every(WALL_CLOCK_POLL), false, Some(wall))
                } else if let Some(cron) = cron {
                    let wall = WallClock::cron(cron, zone, missed)?;
                    (Schedule::Every(WALL_CLOCK_POLL), true, Some(wall))
                } else {
                    return Err(Error::Endpoint(
                        "urn:time:schedule needs one of every=<dur> (recurring), after=<dur> \
                         (one-shot), at=<time> with zone=<zone> (once) or cron=<five fields> \
                         with zone=<zone>, e.g. every=1s"
                            .to_string(),
                    ));
                };
                // A wall-clock schedule with no run ahead is a malformed time or rule, refused
                // by its name, with the time this host believes it is.
                if let Some(wall) = &wall {
                    let now = schedule_reg.clock.now();
                    if wall.next_after(to_utc(now)).is_none() {
                        return Err(Error::InvalidArgument {
                            name: wall.kind().to_string(),
                            detail: no_run_ahead(wall, now),
                        });
                    }
                }
                let timeout = optional_duration(inv, "timeout", parse_duration)?
                    .unwrap_or(DEFAULT_JOB_TIMEOUT);
                let verb = inv.optional_str("method")?
                    .map(parse_verb)
                    .transpose()?
                    .unwrap_or(Verb::Source);
                // Validate the IRI before registering, so a bad target fails the call
                // rather than every silent tick.
                Iri::parse(target)
                    .map_err(|e| Error::InvalidArgument {
                        name: "target".to_string(),
                        detail: format!("expected a resource IRI: {e}"),
                    })?;
                let interval = schedule.interval();
                // The job fires under THIS invocation's capability — the caller's own, as the
                // kernel handed it here — clamped to the registry's ceiling at every tick.
                if let Some(wall) = wall {
                    let id = schedule_reg
                        .schedule_wall_clock_with_timeout(
                            target.to_string(),
                            verb,
                            wall.clone(),
                            inv.capability.clone(),
                            timeout,
                        )
                        .map_err(Error::Endpoint)?;
                    let next = schedule_reg
                        .next_run(id)
                        .map(|due| wall.show(to_utc(due)))
                        .unwrap_or_else(|| "none".to_string());
                    return Ok(text(format!(
                        "scheduled job #{id}: {} {target} {} {}{}, next {next}, missed={}\n",
                        verb_label(verb),
                        wall.kind(),
                        wall.rule(),
                        wall.zone_suffix(),
                        wall.missed().label(),
                    )));
                }
                let id = schedule_reg
                    .schedule_with_timeout(
                        target.to_string(),
                        verb,
                        schedule,
                        recurring,
                        inv.capability.clone(),
                        timeout,
                    )
                    .map_err(Error::Endpoint)?;
                let when = if recurring { "every" } else { "after" };
                Ok(text(format!(
                    "scheduled job #{id}: {} {target} {when} {}\n",
                    verb_label(verb),
                    fmt_duration(interval),
                )))
            })
            .with_description(
                Description::new("time-schedule")
                    .title("Schedule a timed request")
                    .summary(
                        "Register a job that fires a resource-request on a timer, under the \
                         caller's own capability. Exactly one of: every=<dur> recurs; \
                         after=<dur> is one-shot; at=<time> runs once at a local time in \
                         zone=<IANA zone>; cron=<five fields> runs by rule in zone=. A time \
                         the clock skips runs at the instant after the gap; a time that \
                         happens twice runs once, the first time. missed=run|skip says what a \
                         run missed while the host slept does (default skip for cron=, run \
                         for at=). method=<verb> picks the verb. timeout=<dur> bounds each \
                         attempt in awake time (default 1m on native hosts). Jobs live in \
                         memory only: a host that restarts has lost them.",
                    )
                    .verb(Verb::Source)
                    .requires(CAP_SCHEDULE)
                    .input(ArgSpec::new("target")
                            .summary("the resource IRI to invoke")
                            .class(XSD_ANY_URI))
                    .input(
                        ArgSpec::new("every")
                            .summary("recurring interval, e.g. 1s, 10s, 1m")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("after")
                            .summary("one-shot delay, e.g. 5s")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("at")
                            .summary("once, at a local time: 2027-02-01T09:00 with zone=, or with its own offset (2027-02-01T09:00-05:00, ...Z); a time already past is refused")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("cron")
                            .summary("the five standard cron fields, e.g. 0 9 * * 1-5, in zone=; a rule that never runs is refused")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("zone")
                            .summary("the IANA zone at= and cron= are local to, e.g. America/New_York")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("missed")
                            .summary("a run missed while the host slept: run (once on waking) or skip (wait for the next); default skip for cron=, run for at=")
                            .class(XSD_STRING)
                            .one_of(["run", "skip"])
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("timeout")
                            .summary("per-attempt awake-time limit, e.g. 30s; default 1m; native hosts can time out blocked calls")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new("method")
                            .summary("verb to invoke (source|sink|exists|delete|meta); default source")
                            .class(XSD_STRING)
                            .one_of(["source", "sink", "exists", "delete", "meta"])
                            .default_value("source")
                            .optional(),
                    )
                    .output("text/plain;charset=utf-8"),
            ),
        )
        .bind(
            Exact::new("urn:time:cancel"),
            FnEndpoint::new("time-cancel", move |inv: &Invocation<'_>| {
                let plural = |n: usize| if n == 1 { "" } else { "s" };
                let caller = inv.capability;
                // Jobs the caller does not cover are left running and COUNTED, so a reply of
                // "cancelled 0" can never be mistaken for "there was nothing to cancel".
                let withheld = |n: usize| {
                    if n == 0 {
                        String::new()
                    } else {
                        format!(
                            " ({n} left running: scheduled under authority you do not hold)"
                        )
                    }
                };
                // `target=<iri>` cancels every job firing that resource — precise, and
                // leaves other timers (e.g. the nav clock on urn:time:now) alone.
                let id_str = inv.optional_str("id")?;
                if let Some(target) = inv.optional_str("target")? {
                    let target = target.trim();
                    Iri::parse(target).map_err(|e| Error::InvalidArgument {
                        name: "target".to_string(),
                        detail: format!("expected a resource IRI: {e}"),
                    })?;
                    let (n, kept) = cancel_reg.cancel_matching_as(caller, |job| job.target == target);
                    return Ok(text(format!(
                        "cancelled {n} job{} for {target}{}\n",
                        plural(n),
                        withheld(kept)
                    )));
                }
                let id_str = id_str.ok_or_else(|| {
                    Error::Endpoint(
                        "urn:time:cancel needs id=<n>, id=all, or target=<iri>".to_string(),
                    )
                })?;
                let id_str = id_str.trim();
                // `id=all` cancels every non-persistent job — a demo "stop" button that
                // can't know the running job's id (ids increment and never reuse); it
                // leaves persistent jobs (the nav clock) running.
                if id_str.eq_ignore_ascii_case("all") {
                    let (n, kept) = cancel_reg.cancel_matching_as(caller, |job| !job.persistent);
                    return Ok(text(format!(
                        "cancelled {n} job{}{}\n",
                        plural(n),
                        withheld(kept)
                    )));
                }
                let id: u64 = id_str.parse().map_err(|_| {
                    Error::InvalidArgument {
                        name: "id".to_string(),
                        detail: "expected a job number or 'all'".to_string(),
                    }
                })?;
                match cancel_reg.cancel_as(id, caller) {
                    CancelOutcome::Cancelled => Ok(text(format!("cancelled job #{id}\n"))),
                    CancelOutcome::NotFound => Ok(text(format!("no job #{id}\n"))),
                    // Typed, so a caller can tell "not yours" from "not there" without
                    // parsing prose — and so a trace records it as the refusal it is.
                    CancelOutcome::Withheld => Err(Error::Denied(
                        format!(
                            "job #{id} was scheduled under authority you do not hold; \
                             cancelling it needs a capability that covers it"
                        )
                        .into(),
                    )),
                }
            })
            .with_description(
                Description::new("time-cancel")
                    .title("Cancel a timed job")
                    .summary(
                        "Stop and remove a timed job: id=<n> (one), id=all (every \
                         non-persistent job), or target=<iri> (every job firing that resource) \
                         — only jobs whose authority the caller's capability covers.",
                    )
                    .verb(Verb::Source)
                    .requires(CAP_CANCEL)
                    .input(ArgSpec::new("id")
                            .summary("the job id to cancel, or 'all'")
                            .class(XSD_STRING)
                            .optional())
                    .input(
                        ArgSpec::new("target")
                            .summary("cancel every job firing this target IRI")
                            .class(XSD_ANY_URI)
                            .optional(),
                    )
                    .output("text/plain;charset=utf-8"),
            ),
        )
        .bind(
            Exact::new("urn:time:jobs"),
            FnEndpoint::new("time-jobs", move |inv: &Invocation<'_>| {
                if wants_turtle(inv)? {
                    Ok(turtle(jobs_reg.render_turtle(inv.capability)))
                } else {
                    Ok(text(jobs_reg.render(inv.capability)))
                }
            })
            .with_description(
                Description::new("time-jobs")
                    .title("Scheduled timed jobs")
                    .summary(
                        "The live list of time-transport jobs: target, interval (for an at= or \
                         cron= job, its rule, zone and next run with its offset), runs, and last \
                         output where the caller's capability covers the job's. The Turtle face \
                         states the list as one ik:JobList and each job as an ik:Job node \
                         (urn:ikigai:time:job:{id}) with its target, interval, run count, and \
                         last and next run.",
                    )
                    .verb(Verb::Source)
                    .requires(CAP_READ)
                    .input(
                        ArgSpec::new("as")
                            .summary("the representation to return (default text/plain)")
                            .class(XSD_STRING)
                            .one_of(["text/plain", "text/turtle"])
                            .default_value("text/plain")
                            .optional(),
                    )
                    .output("text/plain;charset=utf-8")
                    .output("text/turtle;charset=utf-8"),
            ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikigai_core::{SpaceEntry, SystemClock};
    use ikigai_resolve::CacheStatus;
    use std::sync::atomic::AtomicU64;

    /// A count times a unit that overflows `u64` seconds is REFUSED: unchecked, a debug
    /// build panicked (killing the CLI on a caller-supplied `every=`) and a release build
    /// wrapped `307445734561825861m` into a 44-second interval (ledger #733, finding T1).
    #[test]
    fn a_duration_too_long_to_represent_is_refused() {
        for s in [
            "307445734561825861m",
            "18446744073709551615h",
            "5124095576030432h",
        ] {
            let parsed = std::panic::catch_unwind(|| parse_schedule(s));
            match parsed {
                Err(_) => panic!("parse_schedule({s:?}) panicked"),
                Ok(Ok(schedule)) => panic!("parse_schedule({s:?}) accepted {schedule:?}"),
                Ok(Err(message)) => assert!(message.contains("too long"), "{s}: {message}"),
            }
        }
        // The largest that fits still parses, and to the right value.
        let most = u64::MAX / 3600;
        assert_eq!(
            parse_duration(&format!("{most}h")).unwrap(),
            Duration::from_secs(most * 3600)
        );
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("1s").unwrap(), Duration::from_secs(1));
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("1m").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("5").unwrap(), Duration::from_secs(5)); // unitless = seconds
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("1w").is_err());
    }

    #[test]
    fn formats_durations_round_trip() {
        assert_eq!(fmt_duration(Duration::from_secs(1)), "1s");
        assert_eq!(fmt_duration(Duration::from_secs(60)), "1m");
        assert_eq!(fmt_duration(Duration::from_secs(7200)), "2h");
        assert_eq!(fmt_duration(Duration::from_millis(500)), "500ms");
    }

    /// A backend that *captures* each job's tick closure instead of firing it. The
    /// test fires the ticks itself via [`ManualBackend::fire_all`] — out of band,
    /// after `schedule()` has returned and released the registry lock, exactly the way
    /// the real thread/`setInterval` backends do. Firing in-band from inside `start()`
    /// (which runs while `schedule()` holds the lock) would re-enter the registry mutex
    /// and deadlock.
    #[derive(Default)]
    struct ManualBackend {
        ticks: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
        /// Each `start`'s interval and whether it recurs, in order.
        starts: Mutex<Vec<(Duration, bool)>>,
        /// How many times a handle this backend gave out was cancelled.
        cancelled: Arc<AtomicU64>,
    }
    impl ManualBackend {
        /// Fire every captured job's tick `times` times.
        fn fire_all(&self, times: usize) {
            let ticks = self.ticks.lock().expect("ticks lock").clone();
            for tick in ticks {
                for _ in 0..times {
                    tick();
                }
            }
        }
    }
    impl TimerBackend for ManualBackend {
        fn start(
            &self,
            interval: Duration,
            recurring: bool,
            on_tick: Arc<dyn Fn() + Send + Sync>,
        ) -> TimerHandle {
            self.ticks.lock().expect("ticks lock").push(on_tick);
            self.starts
                .lock()
                .expect("starts lock")
                .push((interval, recurring));
            let cancelled = Arc::clone(&self.cancelled);
            TimerHandle::new(move || {
                cancelled.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    /// A stub resolver that echoes a fixed body, counting how many times it's issued.
    struct StubResolver {
        issued: Arc<AtomicU64>,
    }
    impl Resolver for StubResolver {
        fn issue(
            &self,
            _request: Request,
        ) -> std::result::Result<(Representation, CacheStatus), Error> {
            self.issued.fetch_add(1, Ordering::SeqCst);
            Ok((text("Hello, World".to_string()), CacheStatus::Uncacheable))
        }
        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }
        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            None
        }
    }

    #[test]
    fn schedules_fires_and_renders() {
        let issued = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock));
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::clone(&issued),
        }));

        let id = reg
            .schedule(
                "urn:demo:greeter".to_string(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .expect("scheduled");
        assert_eq!(id, 1);

        // Fire out of band — after schedule() released the registry lock, the way the
        // real thread/setInterval backends tick. Firing inside start() would deadlock.
        backend.fire_all(3);
        assert_eq!(issued.load(Ordering::SeqCst), 3);

        let rendered = reg.render(&Capability::root());
        assert!(rendered.contains("#1"));
        assert!(rendered.contains("urn:demo:greeter"));
        assert!(rendered.contains("runs 3"));
        assert!(rendered.contains("last: Hello, World"));

        assert!(reg.cancel(1));
        assert!(!reg.cancel(1));
        assert!(reg.render(&Capability::root()).contains("(none scheduled)"));
    }

    #[test]
    fn schedule_without_resolver_errors() {
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let err = reg
            .schedule(
                "urn:demo:greeter".to_string(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .unwrap_err();
        assert!(err.contains("not ready"));
    }

    #[test]
    fn cancel_all_clears_every_job() {
        let issued = Arc::new(AtomicU64::new(0));
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::clone(&issued),
        }));
        let sched = |t: &str| {
            reg.schedule(
                t.to_string(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .expect("scheduled")
        };
        sched("urn:demo:a");
        sched("urn:demo:b");
        sched("urn:demo:c");
        assert_eq!(reg.cancel_all(), 3);
        assert!(reg.render(&Capability::root()).contains("(none scheduled)"));
        // Idempotent, and ids keep advancing (the next schedule is #4, not #1).
        assert_eq!(reg.cancel_all(), 0);
        assert_eq!(sched("urn:demo:d"), 4);
    }

    #[test]
    fn cancel_all_skips_persistent_but_target_and_id_still_remove_it() {
        let issued = Arc::new(AtomicU64::new(0));
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::clone(&issued),
        }));
        let every = || Schedule::Every(Duration::from_secs(1));
        // A persistent clock + two cancelable demo jobs.
        let clock = reg
            .schedule_persistent(
                "urn:time:now".to_string(),
                Verb::Source,
                every(),
                true,
                Capability::root(),
            )
            .expect("scheduled");
        reg.schedule(
            "urn:demo:greeter".to_string(),
            Verb::Source,
            every(),
            true,
            Capability::root(),
        )
        .unwrap();
        reg.schedule(
            "urn:demo:greeter".to_string(),
            Verb::Source,
            every(),
            true,
            Capability::root(),
        )
        .unwrap();

        // cancel_all removes the two greeters, leaves the persistent clock.
        assert_eq!(reg.cancel_all(), 2);
        let rendered = reg.render(&Capability::root());
        assert!(
            rendered.contains("urn:time:now"),
            "clock survives: {rendered}"
        );
        assert!(rendered.contains("(persistent)"), "marked: {rendered}");
        assert!(!rendered.contains("urn:demo:greeter"));

        // cancel_target removes the persistent clock explicitly (an explicit target
        // is deliberate, so it overrides persistence).
        assert_eq!(reg.cancel_target("urn:time:now"), 1);
        assert!(reg.render(&Capability::root()).contains("(none scheduled)"));
        // It's gone now, so a follow-up cancel by id finds nothing.
        assert!(!reg.cancel(clock));
    }

    #[test]
    fn cancel_target_removes_only_matching_jobs() {
        let issued = Arc::new(AtomicU64::new(0));
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::clone(&issued),
        }));
        let every = || Schedule::Every(Duration::from_secs(1));
        reg.schedule(
            "urn:demo:greeter".to_string(),
            Verb::Source,
            every(),
            true,
            Capability::root(),
        )
        .unwrap();
        reg.schedule(
            "urn:demo:greeter".to_string(),
            Verb::Source,
            every(),
            true,
            Capability::root(),
        )
        .unwrap();
        reg.schedule(
            "urn:time:now".to_string(),
            Verb::Source,
            every(),
            true,
            Capability::root(),
        )
        .unwrap();
        assert_eq!(reg.cancel_target("urn:demo:greeter"), 2);
        let rendered = reg.render(&Capability::root());
        assert!(rendered.contains("urn:time:now"));
        assert!(!rendered.contains("urn:demo:greeter"));
        assert_eq!(reg.cancel_target("urn:nope:missing"), 0);
    }

    /// A clock the test drives by hand, standing in for the host's injected one.
    struct FixedClock(Arc<AtomicU64>);
    impl Clock for FixedClock {
        fn now(&self) -> Time {
            Time::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    struct BlockedResolver {
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl Resolver for BlockedResolver {
        fn issue(&self, _: Request) -> Result<(Representation, CacheStatus), Error> {
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
            Ok((text("late success".into()), CacheStatus::Uncacheable))
        }
        fn is_cached(&self, _: &Request, _: &Capability) -> bool {
            false
        }
        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            None
        }
    }

    /// A blocked peer must produce a failed attempt without waiting for that peer.
    #[test]
    fn hung_job_records_timeout_before_resolver_returns() {
        check_blocked_job(None, false);
    }

    #[test]
    fn job_deadline_discounts_sleep_and_honors_override() {
        check_blocked_job(Some(Duration::from_secs(2)), true);
    }

    #[test]
    fn persistent_job_honors_longer_timeout() {
        let millis = Arc::new(AtomicU64::new(1_000));
        let reg = JobRegistry::new(
            Arc::new(ManualBackend::default()),
            Arc::new(FixedClock(millis.clone())),
        )
        .with_sleep_clock(Arc::new(ManualSleep(Arc::new(AtomicU64::new(0)))));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        reg.set_resolver(Arc::new(BlockedResolver {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        }));
        let id = reg
            .schedule_persistent_with_timeout(
                "urn:test:backup".into(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
                Duration::from_secs(150),
            )
            .unwrap();
        let worker_reg = reg.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            worker_reg.fire(id);
            done_tx.send(()).unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        millis.store(
            1_000 + DEFAULT_JOB_TIMEOUT.as_millis() as u64,
            Ordering::SeqCst,
        );
        let survived_default = done_rx.recv_timeout(Duration::from_millis(150)).is_err();
        let runs_at_default = reg.health()[0].runs;
        millis.store(152_000, Ordering::SeqCst);
        let timed_out = !survived_default || done_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        let health = reg.health();
        // Release the resolver even when the regression assertions will fail.
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert!(
            survived_default,
            "persistent job failed at the default timeout"
        );
        assert_eq!(runs_at_default, 0);
        assert!(timed_out, "persistent job exceeded its own timeout");
        assert_eq!(health[0].runs, 1);
        assert_eq!(health[0].failures_in_a_row, 1);
        assert!(health[0].last_output.contains("timeout"));
        assert_eq!(reg.cancel_all(), 0);
        assert!(reg.cancel(id));
    }

    fn check_blocked_job(timeout: Option<Duration>, nap: bool) {
        let millis = Arc::new(AtomicU64::new(1_000));
        let slept = Arc::new(AtomicU64::new(0));
        let reg = JobRegistry::new(
            Arc::new(ManualBackend::default()),
            Arc::new(FixedClock(millis.clone())),
        )
        .with_sleep_clock(Arc::new(ManualSleep(slept.clone())));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        reg.set_resolver(Arc::new(BlockedResolver {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        }));
        let id = reg
            .schedule_with_timeout(
                "urn:test:blocked".into(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
                timeout.unwrap_or(DEFAULT_JOB_TIMEOUT),
            )
            .unwrap();
        let worker_reg = reg.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            worker_reg.fire(id);
            done_tx.send(()).unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        if nap {
            // Publish the sleep evidence first to avoid an inconsistent test reading.
            slept.store(3_600, Ordering::SeqCst);
            millis.store(3_601_000, Ordering::SeqCst);
            assert!(
                done_rx.recv_timeout(Duration::from_millis(150)).is_err(),
                "an hour asleep must not consume the awake deadline"
            );
            assert_eq!(reg.health()[0].runs, 0);
        }
        let elapsed = timeout.unwrap_or(DEFAULT_JOB_TIMEOUT).as_millis() as u64;
        millis.store(
            1_000 + if nap { 3_600_000 } else { 0 } + elapsed,
            Ordering::SeqCst,
        );
        let returned = done_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        let health = reg.health();
        if returned {
            reg.fire(id);
            reg.fire(id);
            assert_eq!(reg.health()[0].failures_in_a_row, 3);
            assert!(
                entered_rx.try_recv().is_err(),
                "no duplicate outstanding calls"
            );
            // An unrelated job still completes while this one is blocked.
            reg.set_resolver(Arc::new(StubResolver {
                issued: Arc::new(AtomicU64::new(0)),
            }));
            let sibling = reg
                .schedule(
                    "urn:test:sibling".into(),
                    Verb::Source,
                    Schedule::Every(Duration::from_secs(1)),
                    true,
                    Capability::root(),
                )
                .unwrap();
            reg.fire(sibling);
            assert_eq!(reg.health()[1].runs, 1);
        }
        // Always release and join, even on the unfixed implementation.
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert!(
            returned,
            "hung fire did not return after 120 seconds of awake time"
        );
        assert_eq!(health[0].runs, 1);
        assert_eq!(health[0].failures_in_a_row, 1);
        assert!(health[0].last_output.contains("timeout"));
        assert_eq!(health[0].since_last_success, None);
        let resolving = reg.inner.lock().unwrap().jobs[&id].resolving.clone();
        let until = native_monotonic_now() + Duration::from_secs(5);
        while resolving.load(Ordering::SeqCst) {
            assert!(native_monotonic_now() < until, "resolver did not finish");
            std::thread::yield_now();
        }
        assert_eq!(
            reg.health()[0].failures_in_a_row,
            3,
            "late success is discarded"
        );
        reg.fire(id);
        let recovered = reg.health();
        assert_eq!(recovered[0].runs, 4);
        assert_eq!(recovered[0].failures_in_a_row, 0);
        assert_eq!(recovered[0].since_last_success, Some(Duration::ZERO));
    }

    #[test]
    fn since_last_is_measured_on_the_injected_clock() {
        let millis = Arc::new(AtomicU64::new(1_000_000));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(
            backend.clone(),
            Arc::new(FixedClock(Arc::clone(&millis))) as Arc<dyn Clock>,
        );
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::new(AtomicU64::new(0)),
        }));
        reg.schedule(
            "urn:demo:greeter".to_string(),
            Verb::Source,
            Schedule::Every(Duration::from_secs(1)),
            true,
            Capability::root(),
        )
        .expect("scheduled");

        // Never fired: `None` means never, and nothing else ever means it.
        let health = reg.health();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].runs, 0);
        assert_eq!(health[0].since_last, None);

        backend.fire_all(1);
        millis.store(1_005_000, Ordering::SeqCst); // five seconds later
        let health = reg.health();
        assert_eq!(health[0].runs, 1);
        assert_eq!(health[0].since_last, Some(Duration::from_secs(5)));

        // A backwards clock adjustment (NTP step, a laptop waking in another timezone)
        // must clamp to zero — not underflow into ~584 million years, and not report
        // `None`, which would claim a job that has run has never run.
        millis.store(1, Ordering::SeqCst);
        let health = reg.health();
        assert_eq!(health[0].runs, 1);
        assert_eq!(health[0].since_last, Some(Duration::ZERO));
    }

    /// A sleep clock the test drives by hand; `u64::MAX` stands for "cannot measure".
    struct ManualSleep(Arc<AtomicU64>);
    impl SleepClock for ManualSleep {
        fn asleep(&self) -> Option<Duration> {
            match self.0.load(Ordering::SeqCst) {
                u64::MAX => None,
                secs => Some(Duration::from_secs(secs)),
            }
        }
    }

    /// A resolver whose every issue fails while `failing` is set.
    struct FlakyResolver {
        failing: Arc<AtomicBool>,
    }
    impl Resolver for FlakyResolver {
        fn issue(
            &self,
            _request: Request,
        ) -> std::result::Result<(Representation, CacheStatus), Error> {
            if self.failing.load(Ordering::SeqCst) {
                Err(Error::Endpoint("drain refused".to_string()))
            } else {
                Ok((text("drained".to_string()), CacheStatus::Uncacheable))
            }
        }
        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }
        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            None
        }
    }

    /// The asleep part of a job's lateness is measured from two sleep-clock readings — one
    /// taken when the job completed, one when health is read — and never exceeds the window.
    #[test]
    fn asleep_since_last_differences_the_sleep_clock_across_the_window() {
        let millis = Arc::new(AtomicU64::new(1_000_000));
        let asleep = Arc::new(AtomicU64::new(40));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(
            backend.clone(),
            Arc::new(FixedClock(Arc::clone(&millis))) as Arc<dyn Clock>,
        )
        .with_sleep_clock(Arc::new(ManualSleep(Arc::clone(&asleep))));
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::new(AtomicU64::new(0)),
        }));
        reg.schedule(
            "urn:booking:drain".to_string(),
            Verb::Source,
            Schedule::Every(Duration::from_secs(30)),
            true,
            Capability::root(),
        )
        .expect("scheduled");
        assert!(reg.measures_sleep());
        assert_eq!(
            reg.health()[0].asleep_since_last,
            None,
            "never ran: no window"
        );

        backend.fire_all(1);
        // A 300s nap, then 20s awake: 320s of wall clock, 300 of it asleep.
        millis.store(1_320_000, Ordering::SeqCst);
        asleep.store(340, Ordering::SeqCst);
        let health = reg.health();
        assert_eq!(health[0].since_last, Some(Duration::from_secs(320)));
        assert_eq!(health[0].asleep_since_last, Some(Duration::from_secs(300)));

        // A sleep clock that cannot answer now proves nothing: no discount, not a stale one.
        asleep.store(u64::MAX, Ordering::SeqCst);
        assert!(!reg.measures_sleep());
        assert_eq!(reg.health()[0].asleep_since_last, None);

        // Readings that disagree with the wall clock are clamped to the window.
        asleep.store(10_000, Ordering::SeqCst);
        assert_eq!(
            reg.health()[0].asleep_since_last,
            Some(Duration::from_secs(320))
        );
    }

    /// Without a sleep clock nothing changes: no evidence, and no claim of any.
    #[test]
    fn a_registry_without_a_sleep_clock_reports_no_evidence() {
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        assert!(!reg.measures_sleep());
    }

    /// LATE IS NOT FAILING. A job that completes on time and fails every time used to read
    /// as healthy; the run of failures and the last SUCCESS are now facts of their own.
    #[test]
    fn failures_in_a_row_and_last_success_are_tracked_apart_from_last_run() {
        let millis = Arc::new(AtomicU64::new(1_000_000));
        let failing = Arc::new(AtomicBool::new(false));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(
            backend.clone(),
            Arc::new(FixedClock(Arc::clone(&millis))) as Arc<dyn Clock>,
        );
        reg.set_resolver(Arc::new(FlakyResolver {
            failing: Arc::clone(&failing),
        }));
        reg.schedule(
            "urn:booking:drain".to_string(),
            Verb::Source,
            Schedule::Every(Duration::from_secs(30)),
            true,
            Capability::root(),
        )
        .expect("scheduled");
        let health = reg.health();
        assert_eq!(health[0].since_last_success, None);
        assert_eq!(health[0].failures_in_a_row, 0);

        backend.fire_all(1); // succeeds at t=1000s
        failing.store(true, Ordering::SeqCst);
        millis.store(1_030_000, Ordering::SeqCst);
        backend.fire_all(3); // three failures at t=1030s
        millis.store(1_035_000, Ordering::SeqCst);
        let health = reg.health();
        assert_eq!(health[0].runs, 4);
        assert_eq!(health[0].failures_in_a_row, 3);
        assert_eq!(health[0].since_last, Some(Duration::from_secs(5)));
        assert_eq!(health[0].since_last_success, Some(Duration::from_secs(35)));
        assert!(health[0].last_output.starts_with("error"));

        failing.store(false, Ordering::SeqCst);
        backend.fire_all(1);
        let health = reg.health();
        assert_eq!(health[0].failures_in_a_row, 0, "a success resets the run");
        assert_eq!(health[0].since_last_success, Some(Duration::ZERO));
    }

    // ── Authority: a job fires under the capability that scheduled it (ledger #79) ──
    //
    // These drive the REAL kernel, not a stub resolver: the defect lived in which capability
    // a tick hands the kernel, and only a kernel enforces a declared `requires`. The engine is
    // not involved (every argument is named), so a meta-less `Kernel::new` hides nothing here.

    /// A Sink/Delete endpoint at `urn:x` gated on `urn:cap:x:write`, counting every entry —
    /// the counter proves a denial happened BEFORE dispatch, not merely that an error came back.
    fn gated_target(entered: Arc<AtomicU64>) -> FnEndpoint {
        FnEndpoint::new("x", move |_inv: &Invocation<'_>| {
            entered.fetch_add(1, Ordering::SeqCst);
            Ok(text("written".to_string()))
        })
        .with_description(
            Description::new("x")
                .verb(Verb::Sink)
                .verb(Verb::Delete)
                .requires("urn:cap:x:write"),
        )
    }

    /// A registry and a kernel that binds the `urn:time:*` plane beside `urn:x`, with the
    /// registry's resolver set to that same kernel — the shape every host builds.
    fn kernel_with_time(
        registry: &JobRegistry,
        entered: Arc<AtomicU64>,
    ) -> Arc<ikigai_core::Kernel> {
        let space = space(registry.clone()).bind(Exact::new("urn:x"), gated_target(entered));
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Arc::new(ikigai_core::Kernel::new(Arc::new(space)));
        registry.set_resolver(Arc::clone(&kernel) as Arc<dyn Resolver>);
        kernel
    }

    /// Issue `source <iri> k=v…` through the kernel under `capability`.
    fn call(
        kernel: &ikigai_core::Kernel,
        iri: &str,
        args: &[(&str, &str)],
        capability: &Capability,
    ) -> std::result::Result<String, Error> {
        let mut request = Request::new(Verb::Source, Iri::parse(iri).expect("valid IRI"));
        for (k, v) in args {
            request = request.with_arg(*k, ikigai_core::ArgRef::Inline(v.as_bytes().to_vec()));
        }
        Resolver::issue_as(kernel, request, capability)
            .map(|(rep, _)| String::from_utf8_lossy(&rep.bytes).into_owned())
    }

    fn assert_invalid_option(
        kernel: &ikigai_core::Kernel,
        base: &Request,
        name: &str,
        malformed: &str,
    ) {
        use ikigai_core::{ArgRef, ContentId};
        for (arg, reason) in [
            (ArgRef::Inline(vec![0xff]), "not valid UTF-8"),
            (
                ArgRef::Content(ContentId::of(b"body")),
                "expected an inline value",
            ),
            (ArgRef::Inline(malformed.as_bytes().to_vec()), ""),
        ] {
            let result = Resolver::issue_as(
                kernel,
                base.clone().with_arg(name, arg),
                &Capability::root(),
            );
            assert!(
                matches!(&result, Err(Error::InvalidArgument { name: actual, detail })
                    if actual == name && !detail.is_empty() && detail.contains(reason)),
                "{name}: {result:?}"
            );
        }
    }

    #[test]
    fn unreadable_schedule_options_do_not_register_a_job() {
        use ikigai_core::ArgRef;
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::new(AtomicU64::new(0)));
        let base = Request::new(Verb::Source, Iri::parse("urn:time:schedule").unwrap())
            .with_arg("target", ArgRef::Inline(b"urn:x".to_vec()))
            .with_arg("after", ArgRef::Inline(b"1s".to_vec()));
        for (name, malformed) in [
            ("every", "bad delay"),
            ("after", "bad delay"),
            ("timeout", "0s"),
            ("method", "bad verb"),
        ] {
            assert_invalid_option(&kernel, &base, name, malformed);
        }
        assert!(reg.render(&Capability::root()).contains("(none scheduled)"));
        let default = Resolver::issue_as(&*kernel, base, &Capability::root())
            .unwrap()
            .0;
        assert!(String::from_utf8_lossy(&default.bytes).contains("source urn:x after"));
        let explicit = call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:x"),
                ("every", "1s"),
                ("timeout", "2s"),
                ("method", "sink"),
            ],
            &Capability::root(),
        )
        .unwrap();
        assert!(explicit.contains("sink urn:x every"), "{explicit}");
    }

    #[test]
    fn unreadable_cancel_target_does_not_fall_back_to_cancel_all() {
        use ikigai_core::ArgRef;
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::new(AtomicU64::new(0)));
        let root = Capability::root();
        let schedule = || {
            call(
                &kernel,
                "urn:time:schedule",
                &[("target", "urn:x"), ("after", "1s")],
                &root,
            )
            .unwrap()
        };
        schedule();
        let base = Request::new(Verb::Source, Iri::parse("urn:time:cancel").unwrap())
            .with_arg("id", ArgRef::Inline(b"all".to_vec()));
        assert_invalid_option(&kernel, &base, "target", "not an IRI");
        assert!(reg.render(&root).contains("urn:x"));
        assert!(
            call(&kernel, "urn:time:cancel", &[("target", "urn:x")], &root)
                .unwrap()
                .contains("cancelled 1")
        );
        schedule();
        let answer = Resolver::issue_as(&*kernel, base, &root).unwrap().0;
        assert!(String::from_utf8_lossy(&answer.bytes).contains("cancelled 1"));
    }

    #[test]
    fn the_jobs_face_defaults_only_when_absent() {
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::new(AtomicU64::new(0)));
        let root = Capability::root();
        let base = Request::new(Verb::Source, Iri::parse("urn:time:jobs").unwrap());
        assert_eq!(jobs_face(&kernel, &[], &root).0, "text/plain;charset=utf-8");
        assert_eq!(
            jobs_face(&kernel, &[("as", "text/turtle")], &root).0,
            "text/turtle;charset=utf-8"
        );
        assert_invalid_option(&kernel, &base, "as", "image/jpeg");
    }

    #[test]
    fn schedule_control_accepts_only_positive_timeout_overrides() {
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::new(AtomicU64::new(0)));
        for invalid in ["0s", "no", "18446744073709551615h"] {
            assert!(call(
                &kernel,
                "urn:time:schedule",
                &[("target", "urn:x"), ("every", "1s"), ("timeout", invalid)],
                &Capability::root()
            )
            .is_err());
        }
        assert!(reg.health().is_empty());
        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("timeout", "250ms")],
            &Capability::root(),
        )
        .unwrap();
        assert_eq!(
            reg.inner.lock().unwrap().jobs[&1].timeout,
            Duration::from_millis(250)
        );
        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("after", "1s")],
            &Capability::root(),
        )
        .unwrap();
        assert_eq!(
            reg.inner.lock().unwrap().jobs[&2].timeout,
            DEFAULT_JOB_TIMEOUT
        );
        assert!(reg
            .schedule_with_timeout(
                "urn:x".into(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
                Duration::ZERO
            )
            .is_err());
    }

    #[test]
    fn persistent_job_rejects_zero_timeout() {
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend, Arc::new(SystemClock));
        reg.set_resolver(Arc::new(StubResolver {
            issued: Arc::new(AtomicU64::new(0)),
        }));
        assert_eq!(
            reg.schedule_persistent_with_timeout(
                "urn:x".into(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
                Duration::ZERO,
            ),
            Err("job timeout must be greater than zero".into())
        );
        assert!(reg.health().is_empty());
        let id = reg
            .schedule_persistent(
                "urn:x".into(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .unwrap();
        assert_eq!(
            reg.inner.lock().unwrap().jobs[&id].timeout,
            DEFAULT_JOB_TIMEOUT
        );
    }

    /// A caller that may schedule and read jobs but holds NO authority over `urn:x`.
    fn attenuated() -> Capability {
        Capability::scoped(["urn:cap:time:schedule", "urn:cap:time:read"])
    }

    /// ★ THE ESCALATION, reproduced: a caller that cannot Sink `urn:x` schedules a Sink of
    /// `urn:x`, and the tick must be DENIED — the endpoint never entered — rather than fired
    /// at the registry's root.
    #[test]
    fn a_scheduled_sink_fires_under_the_scheduler_capability_not_root() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));

        // The caller cannot sink urn:x directly — the premise.
        let direct = Resolver::issue_as(
            &*kernel,
            Request::new(Verb::Sink, Iri::parse("urn:x").unwrap()),
            &attenuated(),
        );
        assert!(matches!(direct, Err(Error::Denied(_))), "{direct:?}");

        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &attenuated(),
        )
        .expect("scheduling is within the caller's authority");
        backend.fire_all(1);

        assert_eq!(
            entered.load(Ordering::SeqCst),
            0,
            "the tick must not reach an endpoint its scheduler could not"
        );
        let health = reg.health();
        assert_eq!(health[0].runs, 1);
        assert_eq!(health[0].failures_in_a_row, 1);
        assert!(
            health[0].last_output.contains("denied"),
            "the job records the Denied: {}",
            health[0].last_output
        );
    }

    /// The same hole through the other mutating verb.
    #[test]
    fn a_scheduled_delete_fires_under_the_scheduler_capability_not_root() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));

        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("after", "1s"), ("method", "delete")],
            &attenuated(),
        )
        .expect("scheduled");
        backend.fire_all(1);

        assert_eq!(entered.load(Ordering::SeqCst), 0);
        assert!(reg.health()[0].last_output.contains("denied"));
    }

    /// The REPL's normal case is unchanged: a job scheduled at root fires at root.
    #[test]
    fn a_job_scheduled_at_root_still_fires() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));

        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &Capability::root(),
        )
        .expect("scheduled");
        backend.fire_all(2);

        assert_eq!(entered.load(Ordering::SeqCst), 2);
        let health = reg.health();
        assert_eq!(health[0].failures_in_a_row, 0);
        assert_eq!(health[0].last_output, "written");
    }

    /// Attenuation is not a ban: a caller that DOES hold `urn:x`'s authority schedules a
    /// Sink that succeeds — the job carries exactly what its scheduler held.
    #[test]
    fn a_job_scheduled_by_a_holder_of_the_target_authority_fires() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));
        let writer = Capability::scoped([CAP_SCHEDULE, "urn:cap:x:write"]);

        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &writer,
        )
        .expect("scheduled");
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
    }

    /// The registry's capability is a CEILING: a root-scheduled job fires under it.
    #[test]
    fn the_registry_ceiling_narrows_a_root_scheduled_job() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock))
            .with_capability(Capability::scoped(["urn:cap:other"]));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));

        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &Capability::root(),
        )
        .expect("scheduled");
        backend.fire_all(1);
        assert_eq!(
            entered.load(Ordering::SeqCst),
            0,
            "root clamped to the ceiling"
        );
        assert!(reg.health()[0].last_output.contains("denied"));

        // A ceiling that grants the target's authority lets the same job through.
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock))
            .with_capability(Capability::scoped(["urn:cap:x:write"]));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));
        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &Capability::root(),
        )
        .expect("scheduled");
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
    }

    /// ledger #1077: a tick keeps the name of the party that scheduled it. Core's clamp keeps
    /// the CEILING's principal, so a narrowing ceiling used to fire every job anonymous; the
    /// recorded principal is re-minted after the clamp, and the scopes stay the clamp's.
    #[test]
    fn a_tick_fires_under_the_scheduling_principal_after_the_clamp() {
        let alice = Capability::scoped(["urn:cap:x:write", "urn:cap:x:read"])
            .with_principal("urn:example:alice")
            .unwrap();
        // A narrowing ceiling with no name of its own.
        let ceiling = Capability::scoped(["urn:cap:x:write"]);
        assert_eq!(
            ceiling.clamp(&alice).principal(),
            None,
            "core's clamp sheds it"
        );
        let fired = fire_capability(&ceiling, &alice);
        assert_eq!(fired.principal(), Some("urn:example:alice"));
        assert!(fired.allows("urn:cap:x:write") && !fired.allows("urn:cap:x:read"));
        // A ceiling naming the host: the job still runs for alice.
        let host = ceiling.with_principal("urn:example:host").unwrap();
        assert_eq!(
            fire_capability(&host, &alice).principal(),
            Some("urn:example:alice")
        );
        // A root ceiling passes the recorded capability whole, name included.
        assert_eq!(fire_capability(&Capability::root(), &alice), alice);
        // A job scheduled anonymously stays as core's clamp leaves it, and root stays root.
        let anonymous = Capability::scoped(["urn:cap:x:write"]);
        assert_eq!(fire_capability(&ceiling, &anonymous).principal(), None);
        assert_eq!(
            fire_capability(&Capability::root(), &Capability::root()),
            Capability::root()
        );
    }

    /// `with_capability` only narrows: a later root (or broader) ceiling cannot undo an
    /// earlier narrowing, so no host code path can widen what every job fires under.
    #[test]
    fn the_ceiling_never_widens() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock))
            .with_capability(Capability::scoped(["urn:cap:other"]))
            .with_capability(Capability::root())
            .with_capability(Capability::scoped(["urn:cap:other", "urn:cap:x:write"]));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));
        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &Capability::root(),
        )
        .expect("scheduled");
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 0);
    }

    /// Declared = enforced, for all three: without the token the kernel refuses before
    /// dispatch — nothing is registered, cancelled, or read.
    #[test]
    fn each_control_resource_requires_its_declared_token() {
        let entered = Arc::new(AtomicU64::new(0));
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, entered);
        let nothing = Capability::scoped(Vec::<String>::new());

        let scheduled = call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s")],
            &nothing,
        );
        assert!(matches!(scheduled, Err(Error::Denied(_))), "{scheduled:?}");
        assert!(reg.health().is_empty(), "denied before dispatch: no job");

        reg.schedule(
            "urn:x".to_string(),
            Verb::Source,
            Schedule::Every(Duration::from_secs(1)),
            true,
            nothing.clone(),
        )
        .expect("host schedules");
        let cancelled = call(&kernel, "urn:time:cancel", &[("id", "all")], &nothing);
        assert!(matches!(cancelled, Err(Error::Denied(_))), "{cancelled:?}");
        assert_eq!(reg.health().len(), 1, "nothing cancelled");

        let listed = call(&kernel, "urn:time:jobs", &[], &nothing);
        assert!(matches!(listed, Err(Error::Denied(_))), "{listed:?}");

        // And each is declared where the manifold reads it — on the action, per verb.
        let root = space(reg.clone());
        for (iri, token) in [
            ("urn:time:schedule", CAP_SCHEDULE),
            ("urn:time:cancel", CAP_CANCEL),
            ("urn:time:jobs", CAP_READ),
        ] {
            let request = Request::new(Verb::Source, Iri::parse(iri).unwrap());
            let ikigai_core::Resolution::Hit(found) =
                ikigai_core::Space::resolve(&root, &request, &ikigai_core::Scope::empty())
            else {
                panic!("{iri} is bound");
            };
            let specs = found.endpoint.describe().action_specs();
            let source = specs
                .iter()
                .find(|spec| spec.verb == Verb::Source)
                .expect("a Source action");
            assert_eq!(source.requires, vec![token.to_string()], "{iri}");
        }
    }

    /// Cancel reaches only what the caller covers. A job scheduled at root (the host's) is
    /// withheld from an attenuated caller by id — typed Denied, left running — and by
    /// `id=all`, which says how many it left; the caller's own job is its to cancel, and root
    /// can cancel anything.
    #[test]
    fn a_caller_cancels_only_jobs_its_capability_covers() {
        let entered = Arc::new(AtomicU64::new(0));
        let reg = JobRegistry::new(Arc::new(ManualBackend::default()), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, entered);
        let agent = Capability::scoped([CAP_SCHEDULE, CAP_CANCEL, CAP_READ]);
        let every = || Schedule::Every(Duration::from_secs(1));

        let host_job = reg
            .schedule(
                "urn:x".to_string(),
                Verb::Source,
                every(),
                true,
                Capability::root(),
            )
            .unwrap();
        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s")],
            &agent,
        )
        .expect("the agent schedules its own");

        let by_id = call(
            &kernel,
            "urn:time:cancel",
            &[("id", &host_job.to_string())],
            &agent,
        );
        assert!(matches!(by_id, Err(Error::Denied(_))), "{by_id:?}");
        assert_eq!(reg.health().len(), 2, "the host job is still running");

        let all = call(&kernel, "urn:time:cancel", &[("id", "all")], &agent).unwrap();
        assert!(all.starts_with("cancelled 1 job ("), "{all}");
        assert!(all.contains("1 left running"), "{all}");
        let left = reg.health();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, host_job);

        let by_target = call(&kernel, "urn:time:cancel", &[("target", "urn:x")], &agent).unwrap();
        assert!(
            by_target.starts_with("cancelled 0 jobs for urn:x (1 left"),
            "{by_target}"
        );

        // Root covers everything.
        let root = call(
            &kernel,
            "urn:time:cancel",
            &[("id", &host_job.to_string())],
            &Capability::root(),
        )
        .unwrap();
        assert_eq!(root, format!("cancelled job #{host_job}\n"));
        assert!(reg.health().is_empty());
    }

    /// The listing shows every job's EXISTENCE to a reader, but a job's last output only to
    /// a caller that covers its authority — that output is what the job's authority read.
    #[test]
    fn the_job_list_withholds_output_the_reader_could_not_have_read() {
        let entered = Arc::new(AtomicU64::new(0));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(SystemClock));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));
        let agent = attenuated();

        reg.schedule(
            "urn:x".to_string(),
            Verb::Sink,
            Schedule::Every(Duration::from_secs(1)),
            true,
            Capability::root(),
        )
        .unwrap();
        call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("every", "1s"), ("method", "sink")],
            &agent,
        )
        .unwrap();
        backend.fire_all(1);

        let seen = call(&kernel, "urn:time:jobs", &[], &agent).unwrap();
        assert!(
            seen.contains("#1  sink urn:x"),
            "existence is listed: {seen}"
        );
        assert!(
            !seen.contains("last: written"),
            "the root job's output is withheld: {seen}"
        );
        assert!(seen.contains("last: (withheld"), "and says so: {seen}");
        assert!(
            seen.contains("last: error: denied"),
            "the agent's own job's output is its to read: {seen}"
        );

        let all = call(&kernel, "urn:time:jobs", &[], &Capability::root()).unwrap();
        assert!(all.contains("last: written"), "{all}");
        assert!(!all.contains("withheld"), "{all}");
    }

    /// `covers` is "grants everything the recorded capability grants".
    #[test]
    fn covers_is_scope_containment_and_only_root_covers_root() {
        let ab = Capability::scoped(["a", "b"]);
        let a = Capability::scoped(["a"]);
        let none = Capability::scoped(Vec::<String>::new());
        assert!(covers(&Capability::root(), &Capability::root()));
        assert!(covers(&Capability::root(), &ab));
        assert!(!covers(&ab, &Capability::root()));
        assert!(covers(&ab, &a));
        assert!(!covers(&a, &ab));
        assert!(covers(&a, &none));
        assert!(covers(&none, &none));
    }

    /// A backend whose cancel closure re-enters the registry — the shape of real
    /// injected host code (`clearInterval` calling back into the page).
    struct ReentrantBackend {
        reg: Arc<std::sync::OnceLock<JobRegistry>>,
        seen: Arc<Mutex<Vec<String>>>,
    }
    impl TimerBackend for ReentrantBackend {
        fn start(
            &self,
            _interval: Duration,
            _recurring: bool,
            _on_tick: Arc<dyn Fn() + Send + Sync>,
        ) -> TimerHandle {
            let reg = Arc::clone(&self.reg);
            let seen = Arc::clone(&self.seen);
            TimerHandle::new(move || {
                if let Some(reg) = reg.get() {
                    seen.lock()
                        .expect("seen lock")
                        .push(reg.render(&Capability::root()));
                }
            })
        }
    }

    #[test]
    fn cancel_runs_host_code_with_the_registry_lock_released() {
        // `TimerHandle::cancel` runs INJECTED host code. Running it inside the critical
        // section is a latent brick: a panic there poisons the mutex natively and makes
        // wasm's `no_threads` mutex fail every later acquisition, so every `urn:time:*`
        // read afterwards dies too — which is exactly how one bad tick took out the
        // browser demo's whole Control panel. Re-entry is the observable half of the
        // same property, so test that.
        //
        // Run it on a worker with a deadline: a regression DEADLOCKS, and a test that
        // hangs until CI's six-hour timeout is not a signal.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let cell = Arc::new(std::sync::OnceLock::new());
            let seen = Arc::new(Mutex::new(Vec::new()));
            let backend = Arc::new(ReentrantBackend {
                reg: Arc::clone(&cell),
                seen: Arc::clone(&seen),
            });
            let reg = JobRegistry::new(backend, Arc::new(SystemClock));
            let _ = cell.set(reg.clone());
            reg.set_resolver(Arc::new(StubResolver {
                issued: Arc::new(AtomicU64::new(0)),
            }));
            reg.schedule(
                "urn:demo:greeter".to_string(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .expect("scheduled");
            assert!(reg.cancel(1));
            // cancel_all and cancel_target take the same path.
            reg.schedule(
                "urn:demo:greeter".to_string(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .expect("scheduled");
            assert_eq!(reg.cancel_all(), 1);
            reg.schedule(
                "urn:demo:greeter".to_string(),
                Verb::Source,
                Schedule::Every(Duration::from_secs(1)),
                true,
                Capability::root(),
            )
            .expect("scheduled");
            assert_eq!(reg.cancel_target("urn:demo:greeter"), 1);
            let seen = seen.lock().expect("seen lock").clone();
            let _ = tx.send(seen);
        });

        let seen = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("cancel re-entered the registry without deadlocking");
        assert_eq!(
            seen.len(),
            3,
            "all three cancel paths ran host code: {seen:?}"
        );
        for rendered in &seen {
            // The record is gone before the host code runs, and the lock is free.
            assert!(
                rendered.contains("(none scheduled)"),
                "cancel removed the job before calling host code: {rendered}"
            );
        }
    }

    /// Issue `source urn:time:jobs` with `args` under `capability`, keeping the media type.
    fn jobs_face(
        kernel: &ikigai_core::Kernel,
        args: &[(&str, &str)],
        capability: &Capability,
    ) -> (String, String) {
        let mut request = Request::new(Verb::Source, Iri::parse("urn:time:jobs").unwrap());
        for (k, v) in args {
            request = request.with_arg(*k, ikigai_core::ArgRef::Inline(v.as_bytes().to_vec()));
        }
        let (rep, _) = Resolver::issue_as(kernel, request, capability).expect("jobs resolves");
        (
            rep.repr_type.to_string(),
            String::from_utf8_lossy(&rep.bytes).into_owned(),
        )
    }

    /// ★ Ledger #2142: `urn:time:jobs` has a Turtle face. Each job is a skolemized node
    /// carrying its target, cadence, run count and last/next run, stamped on the injected
    /// clock, and the text face is unchanged beside it.
    #[test]
    fn the_job_list_has_a_turtle_face() {
        let millis = Arc::new(AtomicU64::new(1_767_225_600_000)); // 2026-01-01T00:00:00Z
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(FixedClock(Arc::clone(&millis))));
        let kernel = kernel_with_time(&reg, Arc::new(AtomicU64::new(0)));
        reg.schedule(
            "urn:x".to_string(),
            Verb::Sink,
            Schedule::Every(Duration::from_millis(1500)),
            true,
            Capability::root(),
        )
        .unwrap();
        reg.schedule(
            "urn:x".to_string(),
            Verb::Source,
            Schedule::Every(Duration::from_secs(90)),
            false,
            Capability::root(),
        )
        .unwrap();

        let (media, before) = jobs_face(&kernel, &[("as", "text/turtle")], &Capability::root());
        assert_eq!(media, "text/turtle;charset=utf-8");
        assert!(
            before.contains("<urn:time:jobs> a ik:JobList ;\n    ik:job <urn:ikigai:time:job:1> ;\n    ik:job <urn:ikigai:time:job:2> ."),
            "{before}"
        );
        assert!(
            before.contains(
                "<urn:ikigai:time:job:1> a ik:Job ;\n    \
                 ik:jobId \"1\"^^xsd:nonNegativeInteger ;\n    \
                 ik:verb \"Sink\" ;\n    \
                 ik:jobTarget <urn:x> ;\n    \
                 ik:interval \"PT1.5S\"^^xsd:duration ;\n    \
                 ik:recurring \"true\"^^xsd:boolean ;\n    \
                 ik:persistent \"false\"^^xsd:boolean ;\n    \
                 ik:runs \"0\"^^xsd:nonNegativeInteger ;\n    \
                 ik:nextRunAt \"2026-01-01T00:00:01.500Z\"^^xsd:dateTime ."
            ),
            "a job that has not run is due one interval after it was scheduled: {before}"
        );
        assert!(!before.contains("ik:lastRunAt"), "{before}");

        millis.store(1_767_225_600_000 + 2_000, Ordering::SeqCst);
        backend.fire_all(1);
        let (_, after) = jobs_face(&kernel, &[("as", "text/turtle")], &Capability::root());
        assert!(
            after.contains(
                "ik:runs \"1\"^^xsd:nonNegativeInteger ;\n    \
                 ik:lastRunAt \"2026-01-01T00:00:02Z\"^^xsd:dateTime ;\n    \
                 ik:nextRunAt \"2026-01-01T00:00:03.500Z\"^^xsd:dateTime ;\n    \
                 ik:lastOutput \"written\" ."
            ),
            "a recurring job is due one interval after its last run: {after}"
        );
        // The one-shot has fired once and has nothing more due.
        let one_shot = after
            .split("\n<urn:ikigai:time:job:2> a ik:Job")
            .nth(1)
            .unwrap();
        assert!(
            one_shot.contains("ik:interval \"PT90S\"^^xsd:duration"),
            "{after}"
        );
        assert!(
            one_shot.contains("ik:recurring \"false\"^^xsd:boolean"),
            "{after}"
        );
        assert!(!one_shot.contains("ik:nextRunAt"), "{after}");

        // A reader that does not cover the jobs' authority sees them, not their output.
        let reader = Capability::scoped([CAP_READ]);
        let (_, withheld) = jobs_face(&kernel, &[("as", "text/turtle")], &reader);
        assert!(!withheld.contains("written"), "{withheld}");
        assert!(
            withheld.contains("ik:lastOutputWithheld \"true\"^^xsd:boolean"),
            "{withheld}"
        );

        // The default face is still the text readout.
        let (media, plain) = jobs_face(&kernel, &[], &Capability::root());
        assert_eq!(media, "text/plain;charset=utf-8");
        assert!(plain.starts_with("time jobs\n"), "{plain}");
        let (_, explicit) = jobs_face(&kernel, &[("as", "text/plain")], &Capability::root());
        assert_eq!(explicit, plain);
    }

    #[test]
    fn xsd_lexical_forms() {
        assert_eq!(xsd_date_time(Time::from_millis(0)), "1970-01-01T00:00:00Z");
        // A leap day, with milliseconds.
        assert_eq!(
            xsd_date_time(Time::from_millis(1_709_210_096_789)),
            "2024-02-29T12:34:56.789Z"
        );
        assert_eq!(
            xsd_date_time(Time::from_millis(1_767_225_599_999)),
            "2025-12-31T23:59:59.999Z"
        );
        assert_eq!(xsd_duration(Duration::from_millis(500)), "PT0.5S");
        assert_eq!(xsd_duration(Duration::from_millis(1250)), "PT1.25S");
        assert_eq!(xsd_duration(Duration::from_secs(3600)), "PT3600S");
    }

    /// A job's output is whatever its target answered: it must not be able to end the
    /// literal and write triples of its own.
    #[test]
    fn a_last_output_cannot_escape_its_literal() {
        assert_eq!(
            turtle_literal(r#"x" ; ik:evil "y\"#),
            r#"x\" ; ik:evil \"y\\"#
        );
    }

    // ── Wall-clock jobs: at= and cron= in a zone (ledger #4518) ──
    //
    // Driven on the injected clock (`FixedClock`) and the injected timer (`ManualBackend`):
    // the test moves the clock and delivers the timer's polls itself, and nothing sleeps.

    /// Milliseconds since the epoch for a UTC wall time.
    fn ms(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> u64 {
        use chrono::TimeZone;
        chrono::Utc
            .with_ymd_and_hms(y, mo, d, h, mi, s)
            .unwrap()
            .timestamp_millis() as u64
    }

    /// A registry on a clock the test sets, a manual timer, and a kernel with `urn:x`.
    fn wall_fixture(
        start: u64,
    ) -> (
        Arc<AtomicU64>,
        Arc<ManualBackend>,
        JobRegistry,
        Arc<ikigai_core::Kernel>,
        Arc<AtomicU64>,
    ) {
        let millis = Arc::new(AtomicU64::new(start));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(FixedClock(Arc::clone(&millis))));
        let entered = Arc::new(AtomicU64::new(0));
        let kernel = kernel_with_time(&reg, Arc::clone(&entered));
        (millis, backend, reg, kernel, entered)
    }

    fn refusal(result: std::result::Result<String, Error>) -> (String, String) {
        match result {
            Err(Error::InvalidArgument { name, detail }) => (name, detail),
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }

    /// ★ A clock set forward or back while a job waits: it still runs at 09:00 local, once,
    /// and the run after it is the next weekday's 09:00, placed from the wall clock.
    #[test]
    fn a_cron_job_runs_at_its_local_time_once_however_the_clock_moves() {
        // Monday 4 January 2027, 08:00 EST.
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        let reply = call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:x"),
                ("cron", "0 9 * * 1-5"),
                ("zone", "America/New_York"),
                ("method", "sink"),
            ],
            &Capability::root(),
        )
        .expect("scheduled");
        assert_eq!(
            reply,
            "scheduled job #1: sink urn:x cron 0 9 * * 1-5 in America/New_York, \
             next 2027-01-04T09:00:00-05:00, missed=skip\n"
        );
        let poll = |at: u64| {
            millis.store(at, Ordering::SeqCst);
            backend.fire_all(1);
            entered.load(Ordering::SeqCst)
        };
        assert_eq!(poll(ms(2027, 1, 4, 13, 0, 1)), 0, "08:00: not yet");
        assert_eq!(poll(ms(2027, 1, 4, 13, 30, 0)), 0, "set forward to 08:30");
        assert_eq!(poll(ms(2027, 1, 4, 12, 30, 0)), 0, "set back to 07:30");
        assert_eq!(poll(ms(2027, 1, 4, 14, 0, 0)), 1, "09:00: runs");
        assert_eq!(poll(ms(2027, 1, 4, 14, 0, 1)), 1, "once");
        assert_eq!(
            poll(ms(2027, 1, 4, 13, 59, 0)),
            1,
            "set back to 08:59: not again"
        );
        assert_eq!(
            poll(ms(2027, 1, 4, 14, 0, 30)),
            1,
            "09:00:30 again: still once"
        );
        assert_eq!(
            reg.next_run(1),
            Some(Time::from_millis(ms(2027, 1, 5, 14, 0, 0))),
            "the next run is Tuesday's 09:00"
        );
        assert_eq!(poll(ms(2027, 1, 5, 14, 0, 0)), 2, "Tuesday 09:00 runs");
    }

    /// A cron job's next run across New York's spring-forward is 09:00 EDT, 23 hours after
    /// 09:00 EST: worked out from the wall clock, not by adding a day.
    #[test]
    fn a_cron_job_keeps_its_local_time_across_a_clock_change() {
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 3, 13, 13, 0, 0));
        call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:x"),
                ("cron", "0 9 * * *"),
                ("zone", "America/New_York"),
                ("method", "sink"),
            ],
            &Capability::root(),
        )
        .unwrap();
        millis.store(ms(2027, 3, 13, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        assert_eq!(
            reg.next_run(1),
            Some(Time::from_millis(ms(2027, 3, 14, 13, 0, 0)))
        );
    }

    /// An at= in a spring-forward gap runs at the instant ikigai-tz names; one in a fall-back
    /// overlap runs once, the first time.
    #[test]
    fn an_at_job_in_a_gap_or_an_overlap_runs_once() {
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 3, 1, 0, 0, 0));
        let reply = call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:x"),
                ("at", "2027-03-14T02:30"),
                ("zone", "America/New_York"),
                ("method", "sink"),
            ],
            &Capability::root(),
        )
        .unwrap();
        assert!(reply.contains("next 2027-03-14T03:30:00-04:00"), "{reply}");
        millis.store(ms(2027, 3, 14, 7, 30, 0), Ordering::SeqCst);
        backend.fire_all(3);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        assert_eq!(reg.next_run(1), None, "nothing left to run");

        let reply = call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:x"),
                ("at", "2027-11-07T01:30"),
                ("zone", "America/New_York"),
                ("method", "sink"),
            ],
            &Capability::root(),
        )
        .unwrap();
        assert!(reply.contains("next 2027-11-07T01:30:00-04:00"), "{reply}");
        for at in [ms(2027, 11, 7, 5, 30, 0), ms(2027, 11, 7, 6, 30, 0)] {
            millis.store(at, Ordering::SeqCst);
            backend.fire_all(1);
        }
        assert_eq!(
            entered.load(Ordering::SeqCst),
            2,
            "the overlap's 01:30 ran once"
        );
    }

    /// Runs missed while the machine slept: a cron job skips them by default and waits for
    /// the next; with missed=run it runs ONCE on waking however many were missed. An at=
    /// runs on waking by default, and missed=skip skips it.
    #[test]
    fn missed_runs_are_run_once_or_skipped_as_asked() {
        type Args = &'static [(&'static str, &'static str)];
        let cases: [(Args, u64, &str); 4] = [
            (
                &[("cron", "0 9 * * *")],
                0,
                "skipped the run due 2027-01-04T09:00:00-05:00",
            ),
            (&[("cron", "0 9 * * *"), ("missed", "run")], 1, "written"),
            (&[("at", "2027-01-04T09:00")], 1, "written"),
            (
                &[("at", "2027-01-04T09:00"), ("missed", "skip")],
                0,
                "skipped",
            ),
        ];
        for (args, runs, output) in cases {
            let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
            let mut all = vec![
                ("target", "urn:x"),
                ("zone", "America/New_York"),
                ("method", "sink"),
            ];
            all.extend_from_slice(args);
            call(&kernel, "urn:time:schedule", &all, &Capability::root()).unwrap();
            // The machine slept through three 09:00s and wakes on Thursday at 10:00.
            millis.store(ms(2027, 1, 7, 15, 0, 0), Ordering::SeqCst);
            backend.fire_all(3);
            assert_eq!(entered.load(Ordering::SeqCst), runs, "{args:?}");
            // A skip is said beside the last output, which it does not replace.
            let (_, list) = jobs_face(&kernel, &[], &Capability::root());
            assert!(list.contains(output), "{args:?}: {list}");
            let next = reg.next_run(1);
            if args[0].0 == "cron" {
                assert_eq!(
                    next,
                    Some(Time::from_millis(ms(2027, 1, 8, 14, 0, 0))),
                    "{args:?}: waits for Friday's 09:00"
                );
            } else {
                assert_eq!(next, None, "{args:?}");
            }
        }
    }

    /// An at= already past is refused with the time the host believes it is; an impossible
    /// cron rule is refused when it is registered. Neither registers a job.
    #[test]
    fn a_past_at_and_an_impossible_cron_are_refused_at_registration() {
        let (_millis, _backend, reg, kernel, _entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        let (name, detail) = refusal(call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:x"),
                ("at", "2027-01-04T07:00"),
                ("zone", "America/New_York"),
            ],
            &Capability::root(),
        ));
        assert_eq!(name, "at");
        assert!(
            detail.contains("already past: this host's clock reads 2027-01-04T08:00:00-05:00"),
            "{detail}"
        );
        let (name, detail) = refusal(call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x"), ("cron", "0 0 31 2 *"), ("zone", "UTC")],
            &Capability::root(),
        ));
        assert_eq!(name, "cron");
        assert!(detail.contains("no run in the 10 years"), "{detail}");
        assert!(reg.health().is_empty());
        // The host API refuses them too.
        let never = WallClock::cron("0 0 31 2 *", Some("UTC"), None).unwrap();
        assert!(reg
            .schedule_wall_clock("urn:x".into(), Verb::Source, never, Capability::root())
            .is_err());
    }

    /// Exactly one of every=, after=, at= and cron=: none, or two, is refused by name, and
    /// zone=/missed= do not apply to every=/after=.
    #[test]
    fn exactly_one_way_to_say_when() {
        let (_millis, _backend, reg, kernel, _entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        let none = call(
            &kernel,
            "urn:time:schedule",
            &[("target", "urn:x")],
            &Capability::root(),
        );
        assert!(
            matches!(&none, Err(Error::Endpoint(m)) if m.contains("every=") && m.contains("after=") && m.contains("at=") && m.contains("cron=")),
            "{none:?}"
        );
        for (args, second) in [
            (&[("every", "1s"), ("after", "1s")][..], "after"),
            (&[("every", "1s"), ("at", "2027-02-01T09:00Z")][..], "at"),
            (
                &[("at", "2027-02-01T09:00Z"), ("cron", "0 9 * * *")][..],
                "cron",
            ),
            (&[("after", "1s"), ("cron", "0 9 * * *")][..], "cron"),
        ] {
            let mut all = vec![("target", "urn:x"), ("zone", "UTC")];
            all.extend_from_slice(args);
            let (name, detail) = refusal(call(
                &kernel,
                "urn:time:schedule",
                &all,
                &Capability::root(),
            ));
            assert_eq!(name, second, "{args:?}");
            assert!(detail.contains("exactly one of"), "{detail}");
        }
        for extra in [("zone", "UTC"), ("missed", "run")] {
            let (name, _) = refusal(call(
                &kernel,
                "urn:time:schedule",
                &[("target", "urn:x"), ("every", "1s"), extra],
                &Capability::root(),
            ));
            assert_eq!(name, extra.0);
        }
        assert!(reg.health().is_empty(), "nothing registered");
    }

    /// `urn:time:jobs` shows a wall-clock job's rule, zone and next run with its offset, as
    /// text and as Turtle; an every= job's line and triples are unchanged beside it.
    #[test]
    fn the_job_list_shows_rule_zone_and_next_run_with_offset() {
        let (_millis, _backend, _reg, kernel, _entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        for args in [
            &[("every", "1s")][..],
            &[("cron", "0 9 * * 1-5"), ("zone", "America/New_York")][..],
            &[("at", "2027-02-01T09:00"), ("zone", "America/Santiago")][..],
            &[("at", "2027-02-01T14:00Z")][..],
        ] {
            let mut all = vec![("target", "urn:x")];
            all.extend_from_slice(args);
            call(&kernel, "urn:time:schedule", &all, &Capability::root()).unwrap();
        }
        let (_, text) = jobs_face(&kernel, &[], &Capability::root());
        assert!(
            text.contains("  #1  source urn:x  every 1s  runs 0\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "  #2  source urn:x  cron 0 9 * * 1-5 in America/New_York  \
                 next 2027-01-04T09:00:00-05:00  missed=skip  runs 0\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "  #3  source urn:x  at 2027-02-01T09:00 in America/Santiago  \
                 next 2027-02-01T09:00:00-03:00  missed=run  runs 0\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  #4  source urn:x  at 2027-02-01T14:00Z  next 2027-02-01T14:00:00+00:00  missed=run  runs 0\n"),
            "{text}"
        );

        let (_, ttl) = jobs_face(&kernel, &[("as", "text/turtle")], &Capability::root());
        assert!(
            ttl.contains(
                "<urn:ikigai:time:job:1> a ik:Job ;\n    \
                 ik:jobId \"1\"^^xsd:nonNegativeInteger ;\n    \
                 ik:verb \"Source\" ;\n    \
                 ik:jobTarget <urn:x> ;\n    \
                 ik:interval \"PT1S\"^^xsd:duration ;\n    \
                 ik:recurring \"true\"^^xsd:boolean ;\n    \
                 ik:persistent \"false\"^^xsd:boolean ;\n    \
                 ik:runs \"0\"^^xsd:nonNegativeInteger ;\n    \
                 ik:nextRunAt \"2027-01-04T13:00:01Z\"^^xsd:dateTime ."
            ),
            "{ttl}"
        );
        assert!(
            ttl.contains(
                "<urn:ikigai:time:job:2> a ik:Job ;\n    \
                 ik:jobId \"2\"^^xsd:nonNegativeInteger ;\n    \
                 ik:verb \"Source\" ;\n    \
                 ik:jobTarget <urn:x> ;\n    \
                 ik:cron \"0 9 * * 1-5\" ;\n    \
                 ik:zone \"America/New_York\" ;\n    \
                 ik:missed \"skip\" ;\n    \
                 ik:recurring \"true\"^^xsd:boolean ;\n    \
                 ik:persistent \"false\"^^xsd:boolean ;\n    \
                 ik:runs \"0\"^^xsd:nonNegativeInteger ;\n    \
                 ik:nextRunAt \"2027-01-04T09:00:00-05:00\"^^xsd:dateTime ."
            ),
            "{ttl}"
        );
        assert!(
            ttl.contains(
                "ik:at \"2027-02-01T09:00\" ;\n    \
                 ik:zone \"America/Santiago\" ;\n    \
                 ik:missed \"run\" ;\n    \
                 ik:recurring \"false\"^^xsd:boolean"
            ),
            "{ttl}"
        );
    }

    /// ★ Ledger #79 for the two new kinds: an at= or cron= job scheduled by a caller that
    /// cannot Sink `urn:x` is DENIED when it runs (the endpoint never entered), and the same
    /// job scheduled by a holder of that authority runs.
    #[test]
    fn a_wall_clock_job_runs_under_the_scheduler_capability_not_root() {
        let holder = Capability::scoped([
            "urn:cap:time:schedule",
            "urn:cap:time:read",
            "urn:cap:x:write",
        ]);
        for when in [
            &[("at", "2027-01-04T09:00"), ("zone", "America/New_York")][..],
            &[("cron", "0 9 * * *"), ("zone", "America/New_York")][..],
        ] {
            for (capability, expect_entered) in [(attenuated(), 0), (holder.clone(), 1)] {
                let (millis, backend, reg, kernel, entered) =
                    wall_fixture(ms(2027, 1, 4, 13, 0, 0));
                let mut all = vec![("target", "urn:x"), ("method", "sink")];
                all.extend_from_slice(when);
                call(&kernel, "urn:time:schedule", &all, &capability)
                    .expect("scheduling is within the caller's authority");
                millis.store(ms(2027, 1, 4, 14, 0, 0), Ordering::SeqCst);
                backend.fire_all(1);
                assert_eq!(entered.load(Ordering::SeqCst), expect_entered, "{when:?}");
                let health = reg.health();
                assert_eq!(health[0].runs, 1, "{when:?}");
                if expect_entered == 0 {
                    assert!(health[0].last_output.contains("denied"), "{health:?}");
                } else {
                    assert_eq!(health[0].last_output, "written");
                }
            }
        }
    }

    // ── Second round (ledger #4518) ──

    fn schedule_wall(kernel: &ikigai_core::Kernel, args: &[(&str, &str)]) -> String {
        let mut all = vec![("target", "urn:x"), ("method", "sink")];
        all.extend_from_slice(args);
        call(kernel, "urn:time:schedule", &all, &Capability::root()).expect("scheduled")
    }

    /// ★ A time past 9999 is refused, in both spellings the review found, and nothing is
    /// stored; a clock that reads past 9999 does not make the job list panic under its lock.
    #[test]
    fn a_time_past_9999_is_refused_and_a_far_clock_reading_is_shown() {
        let (millis, backend, reg, kernel, _entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        for (at, zone) in [
            ("+262142-12-31T23:59Z", "Asia/Tokyo"),
            ("+262142-12-31T23:59", "America/New_York"),
        ] {
            let (name, _) = refusal(call(
                &kernel,
                "urn:time:schedule",
                &[("target", "urn:x"), ("at", at), ("zone", zone)],
                &Capability::root(),
            ));
            assert_eq!(name, "at", "{at} {zone}");
        }
        assert!(reg.health().is_empty(), "nothing stored");
        schedule_wall(&kernel, &[("cron", "0 9 * * *"), ("zone", "Asia/Tokyo")]);
        millis.store(u64::MAX, Ordering::SeqCst);
        backend.fire_all(2);
        let (_, text) = jobs_face(&kernel, &[], &Capability::root());
        assert!(text.contains("cron 0 9 * * * in Asia/Tokyo"), "{text}");
        let (_, ttl) = jobs_face(&kernel, &[("as", "text/turtle")], &Capability::root());
        assert!(ttl.contains("ik:cron"), "{ttl}");
        // The registry still works: another job is scheduled and listed.
        millis.store(ms(2027, 1, 4, 13, 0, 0), Ordering::SeqCst);
        schedule_wall(&kernel, &[("every", "1s")]);
        assert_eq!(reg.health().len(), 2);
    }

    /// ★ A clock that jumps to 2030 for one poll and comes back: the job due tomorrow at
    /// 09:00 still runs tomorrow at 09:00, not in 2030.
    #[test]
    fn a_clock_that_jumps_to_2030_and_back_keeps_tomorrows_run() {
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 1, 4, 15, 0, 0));
        schedule_wall(
            &kernel,
            &[("cron", "0 9 * * *"), ("zone", "America/New_York")],
        );
        let tomorrow = Time::from_millis(ms(2027, 1, 5, 14, 0, 0));
        assert_eq!(reg.next_run(1), Some(tomorrow));
        millis.store(ms(2030, 6, 1, 12, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        millis.store(ms(2027, 1, 4, 15, 0, 2), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(reg.next_run(1), Some(tomorrow), "worked out again from now");
        millis.store(ms(2027, 1, 5, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1, "ran tomorrow at 09:00");
    }

    /// A clock one day ahead when the job is scheduled, then corrected: the job runs at the
    /// next 09:00 after the corrected time, not a day late.
    #[test]
    fn a_clock_a_day_ahead_at_scheduling_then_corrected() {
        // The clock reads Tuesday 10:00 EST; it is really Monday 10:00.
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 1, 5, 15, 0, 0));
        schedule_wall(
            &kernel,
            &[("cron", "0 9 * * *"), ("zone", "America/New_York")],
        );
        assert_eq!(
            reg.next_run(1),
            Some(Time::from_millis(ms(2027, 1, 6, 14, 0, 0)))
        );
        millis.store(ms(2027, 1, 4, 15, 0, 1), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(
            reg.next_run(1),
            Some(Time::from_millis(ms(2027, 1, 5, 14, 0, 0))),
            "Tuesday 09:00, the first after the corrected now"
        );
        millis.store(ms(2027, 1, 5, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
    }

    /// Ten minutes back across a run: the run does not repeat.
    #[test]
    fn ten_minutes_back_across_a_run_does_not_repeat_it() {
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        schedule_wall(
            &kernel,
            &[("cron", "0 9 * * *"), ("zone", "America/New_York")],
        );
        millis.store(ms(2027, 1, 4, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        millis.store(ms(2027, 1, 4, 14, 5, 0), Ordering::SeqCst);
        backend.fire_all(1);
        millis.store(ms(2027, 1, 4, 13, 55, 0), Ordering::SeqCst);
        backend.fire_all(1);
        for at in [ms(2027, 1, 4, 14, 0, 0), ms(2027, 1, 4, 14, 0, 30)] {
            millis.store(at, Ordering::SeqCst);
            backend.fire_all(1);
        }
        assert_eq!(entered.load(Ordering::SeqCst), 1, "09:00 ran once");
        assert_eq!(
            reg.next_run(1),
            Some(Time::from_millis(ms(2027, 1, 5, 14, 0, 0)))
        );
        // An at= that has run never runs again, however far the clock goes back.
        schedule_wall(
            &kernel,
            &[("at", "2027-01-04T09:30"), ("zone", "America/New_York")],
        );
        millis.store(ms(2027, 1, 4, 14, 30, 0), Ordering::SeqCst);
        backend.fire_all(1);
        millis.store(ms(2027, 1, 4, 9, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        millis.store(ms(2027, 1, 4, 14, 30, 0), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(reg.next_run(2), None);
        assert_eq!(reg.health()[1].runs, 1);
    }

    /// ★ missed=skip judges the LATEST due run: an hourly job asleep from 09:30 to 11:00:01
    /// runs 11:00 once (one second late) and skips 10:00; the list keeps its last output and
    /// says the skip beside it.
    #[test]
    fn missed_skip_judges_the_latest_due_run() {
        let (millis, backend, reg, kernel, entered) = wall_fixture(ms(2027, 1, 4, 14, 30, 0));
        schedule_wall(
            &kernel,
            &[("cron", "0 * * * *"), ("zone", "America/New_York")],
        );
        millis.store(ms(2027, 1, 4, 16, 0, 1), Ordering::SeqCst); // 11:00:01 EST
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1, "11:00 ran");
        assert_eq!(
            reg.next_run(1),
            Some(Time::from_millis(ms(2027, 1, 4, 17, 0, 0)))
        );
        // Asleep from 11:00:01 to 13:30: 12:00 and 13:00 are late, and skipped.
        millis.store(ms(2027, 1, 4, 18, 30, 0), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        let (_, text) = jobs_face(&kernel, &[], &Capability::root());
        assert!(text.contains("       last: written\n"), "{text}");
        assert!(
            text.contains(
                "       skipped 1 (0 while the last run was still going); last: skipped the run \
                 due 2027-01-04T12:00:00-05:00: this host noticed it 90m late, past the 5m \
                 grace (missed=skip)\n"
            ),
            "{text}"
        );
        assert!(!text.contains("not running"), "{text}");
    }

    /// A run that lasts longer than the grace: the next run, due while it was going, is
    /// skipped, and the skip says so and is counted.
    #[test]
    fn a_skip_because_the_last_run_was_still_going_is_said_and_counted() {
        let millis = Arc::new(AtomicU64::new(ms(2027, 1, 4, 13, 50, 0)));
        let backend = Arc::new(ManualBackend::default());
        let reg = JobRegistry::new(backend.clone(), Arc::new(FixedClock(Arc::clone(&millis))));
        let slow_clock = Arc::clone(&millis);
        let slow = FnEndpoint::new("slow", move |_inv: &Invocation<'_>| {
            // The run takes 20 minutes, past the 09:15 run and its grace.
            slow_clock.fetch_add(20 * 60 * 1000, Ordering::SeqCst);
            Ok(text("slow done".to_string()))
        });
        let space = space(reg.clone()).bind(Exact::new("urn:slow"), slow);
        #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel
        let kernel = Arc::new(ikigai_core::Kernel::new(Arc::new(space)));
        reg.set_resolver(Arc::clone(&kernel) as Arc<dyn Resolver>);
        call(
            &kernel,
            "urn:time:schedule",
            &[
                ("target", "urn:slow"),
                ("cron", "*/15 * * * *"),
                ("zone", "America/New_York"),
            ],
            &Capability::root(),
        )
        .unwrap();
        millis.store(ms(2027, 1, 4, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1); // 09:00 runs, and ends at 09:20
        backend.fire_all(1); // 09:20: 09:15 is past its grace, and the last run was going
        let (_, text) = jobs_face(&kernel, &[], &Capability::root());
        assert!(
            text.contains(
                "skipped 1 (1 while the last run was still going); last: skipped the run due \
                 2027-01-04T09:15:00-05:00: the last run was still going (missed=skip)"
            ),
            "{text}"
        );
        assert!(text.contains("       last: slow done\n"), "{text}");
    }

    /// The staleness rule of `urn:host:health` (ikigai-embedded's `job_is_stale`): stale when
    /// the awake time since the last run passes three of the job's intervals.
    fn stale_by_the_health_rule(job: &JobHealth, uptime: Duration) -> bool {
        let limit = job.interval.saturating_mul(3);
        match job.since_last {
            Some(age) => age.saturating_sub(job.asleep_since_last.unwrap_or_default()) > limit,
            None => uptime > limit,
        }
    }

    /// ★ A weekday job is not stale at night or over the weekend; one that has stopped
    /// running becomes stale.
    #[test]
    fn a_waiting_weekday_job_is_not_stale_and_a_stopped_one_is() {
        // Friday 8 January 2027, 16:50 EST.
        let (millis, backend, reg, kernel, _entered) = wall_fixture(ms(2027, 1, 8, 21, 50, 0));
        schedule_wall(
            &kernel,
            &[("cron", "*/15 9-17 * * 1-5"), ("zone", "America/New_York")],
        );
        for (h, m) in [(22, 0), (22, 15), (22, 30), (22, 45)] {
            millis.store(ms(2027, 1, 8, h, m, 0), Ordering::SeqCst);
            backend.fire_all(1);
        }
        assert_eq!(
            reg.health()[0].runs,
            4,
            "17:45 was the last run of the week"
        );
        for (when, label) in [
            (ms(2027, 1, 9, 4, 0, 0), "Friday 23:00"),
            (ms(2027, 1, 10, 17, 0, 0), "Sunday 12:00"),
            (ms(2027, 1, 11, 13, 59, 0), "Monday 08:59"),
        ] {
            millis.store(when, Ordering::SeqCst);
            backend.fire_all(1);
            let job = &reg.health()[0];
            assert!(
                !stale_by_the_health_rule(job, Duration::from_secs(3600 * 24 * 3)),
                "{label}: {job:?}"
            );
        }
        // The timer stops (no more polls) on Monday morning, after the 09:00 run.
        millis.store(ms(2027, 1, 11, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        millis.store(ms(2027, 1, 11, 15, 0, 0), Ordering::SeqCst); // 10:00, no polls
        let job = &reg.health()[0];
        assert!(
            stale_by_the_health_rule(job, Duration::from_secs(3600 * 24 * 3)),
            "{job:?}"
        );
    }

    /// The timer a wall-clock job starts POLLS: recurring, every WALL_CLOCK_POLL, for an at=
    /// as for a cron=; and a finished at= stops its timer.
    #[test]
    fn a_wall_clock_timer_polls_every_second_and_a_finished_at_stops_it() {
        let (millis, backend, _reg, kernel, _entered) = wall_fixture(ms(2027, 1, 4, 13, 0, 0));
        schedule_wall(
            &kernel,
            &[("cron", "0 9 * * *"), ("zone", "America/New_York")],
        );
        schedule_wall(
            &kernel,
            &[("at", "2027-01-04T09:00"), ("zone", "America/New_York")],
        );
        assert_eq!(
            *backend.starts.lock().unwrap(),
            [
                (Duration::from_secs(1), true),
                (Duration::from_secs(1), true)
            ]
        );
        assert_eq!(backend.cancelled.load(Ordering::SeqCst), 0);
        millis.store(ms(2027, 1, 4, 14, 0, 0), Ordering::SeqCst);
        backend.fire_all(1);
        assert_eq!(
            backend.cancelled.load(Ordering::SeqCst),
            1,
            "the at= stopped its timer; the cron= did not"
        );
    }
}
