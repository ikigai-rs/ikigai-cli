//! In-process transport: composes a kernel directly in the host process.
//!
//! This is the simplest "attach to a kernel instance" binding — no network, no
//! IPC. The kernel, its endpoints, and its cache all live in the calling process.
//! Other transports (IPC, QUIC) front the same `Issuer` interface over a wire.
//!
//! The reusable function endpoints (`toUpper`, `reverseList`, `wrap`, `split`,
//! `greet`, `echo`, `compose`) are not defined here — they come from the linked
//! [`ikigai_fn`] module crate, mounted via [`ikigai_fn::space`]. This host adds
//! only its own endpoints: the demo `page` shape and `urn:host:info`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use ikigai_core::{
    ActionSpec, AliasTable, ArgRef, ArgSpec, Description, Endpoint, EndpointSpace, Error, Exact,
    Fallback, FnEndpoint, Invocation, Iri, Kernel, Limit, MetaRenderer, ReprType, Representation,
    Request, Resolution, Result, Scope, Space, SpaceEntry, SystemClock, UriTemplate, Verb,
};
/// The process scheduler and how it was configured — `--scheduler`, the config home's
/// `scheduler` key, then the deprecated `IKIGAI_SCHEDULER`. Re-exported at the crate
/// root because every host in the workspace already calls `ikigai_embedded::scheduler()`.
pub use scheduling::{
    scheduler, set_scheduler_spec, set_width_routing, width_routing, width_routing_source,
    RoutingSource, SchedulerSource,
};

/// The XSD datatype IRIs this host's own endpoints declare their scalar inputs with.
///
/// One place, because "every input has a class" is only as good as the class being TRUE, and
/// the arguable cases are the ones worth deciding once rather than per call site:
///
/// * [`XSD_STRING`] is what the WIRE carries, and it is the honest class for a value whose
///   grammar is this host's own (a token, a signature, an id, a `yes`/`no` flag). A narrower
///   class that the endpoint does not actually parse would tell `urn:kernel:validate` to
///   reject values the endpoint accepts — a lie in the direction that breaks callers.
/// * [`XSD_INTEGER`] only where an integer is genuinely parsed (a unix second, an hour).
/// * [`XSD_BOOLEAN`] only where `true`/`false` is the accepted spelling. `yes`/`no` is NOT
///   the XSD boolean lexical space, so those stay strings with a `one_of`.
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
/// See [`XSD_STRING`].
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
/// See [`XSD_STRING`].
const XSD_BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";

// The local root as a declared arrangement (`--arrangement`, ledger #637): the registry
// harvested from the root's own constructor list, the declaration read through a bootstrap
// kernel, and `urn:iki:host:arrangement`, the root's arrangement as a declaration.
pub mod agents;
pub mod arrangement;
pub mod authority;
#[cfg(all(feature = "ipc", unix))]
pub mod socket;
// The spam filter (`urn:bayes:*`, ledger #1512): bound in the local root when the binary arms it
// with a state directory and named models. One writer per state directory, so one open per
// process; see the module note.
pub mod bayes;
mod booking;
// The contact-inquiry edge half (`urn:iki:inquiry:*`, ledger #3836): bound when the config home
// has an `inquiry.json`; the local root binds all of it, the served kernel the block set and apply.
mod browse;
pub mod cache;
pub mod clients;
pub mod config;
pub mod contactblock;
pub mod decide;
pub mod decisions;
// Which durable stores this build can open, and what it found when the config asks for one
// it cannot (ledger #5146).
pub mod durable;
pub mod foaf;
pub mod inquiry;
pub mod inquiry_holding;
mod intakes;
pub mod jsonl;
pub mod layers;
pub mod lisp;
pub mod names;
#[cfg(test)]
mod optional_arguments_tests;
mod orgfile;
pub mod passkey;
pub mod people;
mod prg;
mod startup_jobs;
mod ui;
// `urn:host:posture` — what THIS PROCESS composed at startup (mounts, trusted client
// certificates, surface, ceiling), and the one place the startup banner's mount and client
// lines are rendered. A module rather than another block in this file because the doors in
// `ikigai-cli` build its value and print from it: the banner and the resource are two faces
// of one recorded fact, which is what keeps them from drifting into two spellings of it.
pub mod posture;
pub mod retention;
pub mod retry;
pub mod scheduling;
pub mod secrets;
#[cfg(unix)]
pub mod space_seal;
pub mod spill;
// The durable RDF store (`urn:iki:store:*`) and — with it — the work ledger. Behind the
// `store` feature because a host that does not want a dataset should not carry one, and
// opt-in from the config home on top of that: see the module note for the one-writer
// topology the whole thing hangs on.
#[cfg(feature = "store")]
pub mod store;
pub mod tenant;
pub mod tokens;
use ikigai_time::JobRegistry;
use ikigai_vocab::TurtleRenderer;
use notify::{RecursiveMode, Watcher};

/// The `Meta` renderer used by the CLI kernel.
///
/// Adds an `application/json` projection of the [`Description`] — which the REPL
/// reads to learn an endpoint's parameter contract — on top of the Turtle and
/// plain-text rendering provided by [`TurtleRenderer`]. Going through `Meta` (a
/// resource request) rather than a direct call keeps the lookup transport-agnostic:
/// a future remote frontend learns the contract the same way.
struct CliRenderer;

impl MetaRenderer for CliRenderer {
    fn render(&self, description: &Description, target: &ReprType) -> Result<Representation> {
        if target.media_type == "application/json" {
            let json = serde_json::to_vec(description)
                .map_err(|e| Error::Endpoint(format!("describe as json: {e}")))?;
            return Ok(Representation::new(ReprType::new("application/json"), json));
        }
        TurtleRenderer.render(description, target)
    }
}

/// `urn:data:page`: a demo *shape* for `compose`. A text template whose
/// `$a{<iri>}` markers transclude other resources in this space; resolving
/// `source urn:iki:fn:compose src=urn:data:page` assembles the whole thing in one
/// pull. The escaped `$$a{…}` shows a literal marker surviving expansion.
fn page_impl(_inv: &Invocation<'_>) -> Result<Representation> {
    let body = "ikigai compose demo — one pull, recursively assembled\n\n  \
        toUpper : $a{urn:iki:fn:toUpper?in=\"resource oriented computing\"}\n  \
        wrap    : $a{urn:demo:wrap?text=hello}\n  \
        greet   : $a{urn:demo:greet?greeting=Hi&name=World}\n  \
        nested  : $a{urn:data:about}\n\n\
        literal marker (escaped, not expanded): $$a{urn:iki:fn:toUpper?in=x}\n";
    Ok(Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body.as_bytes().to_vec(),
    )
    .cacheable())
}

/// `urn:data:alias-demo`: a Lisp program that PULLS ITS OWN PRELUDE.
///
/// The point of the transclusion marker here: each `urn:lisp:eval` is isolated, so
/// definitions never survive from one evaluation to the next — a prelude has to be IN the
/// program. `$a{urn:lisp:aliases}` splices in the generated alias definitions by REFERENCE,
/// so what is stored is a pointer to the live manifold rather than a copy that goes stale
/// the moment an endpoint changes.
fn alias_demo_impl(_inv: &Invocation<'_>) -> Result<Representation> {
    let body = "$a{urn:lisp:aliases}\n\n\
        ;; The prelude above is generated from THIS kernel's manifold, under YOUR\n\
        ;; capability. Everything below is an ordinary call to a named verb.\n\
        (fn-toUpper \"named verbs, generated from the manifold\")\n";
    Ok(Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body.as_bytes().to_vec(),
    ))
}

fn alias_demo() -> FnEndpoint {
    FnEndpoint::new("alias-demo", alias_demo_impl).with_description(
        Description::new("alias-demo")
            .title("Alias demo program")
            .summary(
                "a Lisp program that transcludes the generated alias prelude and then calls \
                 one of its verbs — compose it, then pipe it to urn:lisp:eval",
            )
            .verb(Verb::Source)
            .output("text/plain"),
    )
}

fn page() -> FnEndpoint {
    FnEndpoint::new("page", page_impl).with_description(
        Description::new("page")
            .title("Demo page")
            .summary("A compose shape: a text template with `$a{<iri>}` transclusion markers.")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8"),
    )
}

/// `urn:data:control`: the **Control** page as one composed resource. The three
/// `$a{}` markers are sub-requests `compose` resolves and inlines —
/// `urn:kernel:scheduler` (the host work backend + live task counts),
/// `urn:kernel:cache` (what's cached), and `urn:time:jobs` (the time transport's
/// timed jobs). So `source urn:iki:fn:compose src=urn:data:control` is "a composite
/// resource pulling three sub-requests," its cache validity folding all three — the
/// text analog of the browser demo's Control page.
fn control_impl(_inv: &Invocation<'_>) -> Result<Representation> {
    let body = "ikigai control plane — one composed resource\n\
        three sub-requests: urn:kernel:scheduler + urn:kernel:cache + urn:time:jobs\n\n\
        $a{urn:kernel:scheduler}\n\
        $a{urn:kernel:cache}\n\
        $a{urn:time:jobs}";
    Ok(Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body.as_bytes().to_vec(),
    )
    .cacheable())
}

fn control() -> FnEndpoint {
    FnEndpoint::new("control", control_impl).with_description(
        Description::new("control")
            .title("Control page")
            .summary("A compose shape: the kernel control plane (scheduler + cache + time jobs) as three transcluded sub-requests.")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8"),
    )
}

/// `urn:data:about`: a nested shape the demo page transcludes — which itself
/// transcludes another resource, so `compose` (and the `trace` tree) recurses.
fn about_impl(_inv: &Invocation<'_>) -> Result<Representation> {
    let body = "a shape within a shape: \
        $a{urn:iki:fn:toUpper?in=\"composed within a composed shape\"}";
    Ok(Representation::new(
        ReprType::new("text/plain").with_param("charset", "utf-8"),
        body.as_bytes().to_vec(),
    )
    .cacheable())
}

fn about() -> FnEndpoint {
    FnEndpoint::new("about", about_impl).with_description(
        Description::new("about")
            .title("About (nested shape)")
            .summary("A compose shape the demo page transcludes, which itself transcludes another resource.")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8"),
    )
}

/// `urn:host:info` — reports the host's *nature* and its runtime, so `source urn:host:info`
/// says which situation answered it. The nature is a label the code that COMPOSES the kernel
/// passes in, one per situation:
///
/// | situation                                   | composed by                                  | nature              |
/// |---------------------------------------------|----------------------------------------------|---------------------|
/// | in process: the REPL, `-c`, `--daemon`, MCP | [`kernel`], [`watched_kernel_with_mounts`] … | `Embedded (Native)` |
/// | a same-user socket: `ikigai serve <path>`   | [`trusted_kernel_with_mounts`]               | `Remote (IPC)`      |
/// | `ikigai serve quic://…`                     | [`served_kernel_hosting`]                    | `Remote (QUIC)`     |
/// | `ikigai serve --http …`                     | [`kernel_for_with_mounts`]                   | `Remote (HTTP)`     |
///
/// ⚠ A client that `--connect`s to a socket is answered by the SERVING kernel, so it reads
/// `Remote (IPC)`, never `Embedded (Native)`: the nature describes the kernel that resolved
/// the read, not the process that asked. (Until ledger #430 the socket door discarded its
/// label and reported `Embedded (Native)`.) The body is `text/plain`, three indented
/// `key value` lines under an `ikigai host` heading; `host_info_names_the_nature_it_was_given`
/// pins it. Deliberately **uncacheable** — a live host fact, not a pure function — which also
/// demonstrates the `uncacheable` cache outcome.
fn host_info(nature: &'static str) -> FnEndpoint {
    FnEndpoint::new("host-info", move |_inv: &Invocation<'_>| {
        let runtime = format!(
            "native · {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let body = format!(
            "ikigai host\n  nature    {nature}\n  runtime   {runtime}\n  \
             space     ikigai-fn (toUpper · reverseList · wrap · split · greet · echo · compose)\n"
        );
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            body.into_bytes(),
        ))
    })
    .with_description(
        Description::new("host-info")
            .title("Host info")
            .summary("Reports the kernel host's nature (embedded/remote + transport) and runtime.")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8"),
    )
}

/// Process-global registry of time-transport jobs — the `urn:time:schedule` /
/// `urn:time:cancel` / `urn:time:jobs` control plane, driven by the native
/// [`ThreadTimer`](ikigai_time::ThreadTimer). Built once and shared (a clone shares
/// the same `Arc`-backed registry), so the `urn:time:*` endpoints bound in
/// `root_space` and the kernel handle installed in [`watched_kernel`] act on one
/// registry. The kernel handle is set *after* the kernel is built, since the
/// endpoints are bound into that same kernel.
pub fn time_registry() -> JobRegistry {
    static REGISTRY: OnceLock<JobRegistry> = OnceLock::new();
    REGISTRY
        .get_or_init(|| {
            // The registry stamps `last_run` from this clock — the SAME seam the kernel
            // uses. A native host passes the system clock; the browser host passes its
            // `Date.now()`-backed one.
            // Beside it, the host's sleep evidence, so `urn:host:health` measures lateness
            // in AWAKE time: a job is not late for the minutes its machine was suspended.
            JobRegistry::new(Arc::new(ikigai_time::ThreadTimer), Arc::new(SystemClock))
                .with_sleep_clock(Arc::new(HostSleepClock))
        })
        .clone()
}

/// This machine's cumulative sleep, as the difference of two kernel clocks that share an
/// origin and differ ONLY in whether suspended time counts.
///
/// - **Darwin:** `CLOCK_MONOTONIC_RAW` (backed by `mach_continuous_time`, which keeps
///   counting while asleep) minus `CLOCK_UPTIME_RAW` (`mach_absolute_time`, which stops).
///   Both are raw: neither is slewed by NTP, so the difference is sleep and nothing else.
/// - **Linux:** `CLOCK_BOOTTIME` (counts suspend) minus `CLOCK_MONOTONIC` (does not). Both
///   are slewed identically, so the slew cancels in the difference.
/// - **Anything else:** `None`. The registry then takes no discount and the health report
///   says sleep is not measurable — failing toward the old wall-clock verdict, which can
///   call a sleeping machine stale but can never excuse a stopped job.
///
/// Chosen over `kern.monotonicclock_usecs` (what `health-watch.sh` reads) because it is one
/// syscall pair with no parsing, the same shape on both platforms, and immune to wall-clock
/// steps — `SystemTime` minus uptime would count every NTP correction as sleep.
struct HostSleepClock;

impl ikigai_time::SleepClock for HostSleepClock {
    fn asleep(&self) -> Option<std::time::Duration> {
        #[cfg(target_os = "macos")]
        let (counts_sleep, excludes_sleep) = (libc::CLOCK_MONOTONIC_RAW, libc::CLOCK_UPTIME_RAW);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (counts_sleep, excludes_sleep) = (libc::CLOCK_BOOTTIME, libc::CLOCK_MONOTONIC);
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
        {
            // The excluding clock is read FIRST, so the pair can only overstate sleep by the
            // nanoseconds between the two calls, never read negative.
            let awake = clock_reading(excludes_sleep)?;
            let total = clock_reading(counts_sleep)?;
            Some(total.saturating_sub(awake))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
        None
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
fn clock_reading(clock: libc::clockid_t) -> Option<std::time::Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call, and
    // `clock_gettime` writes only through that pointer.
    let rc = unsafe { libc::clock_gettime(clock, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return None;
    }
    Some(std::time::Duration::new(
        ts.tv_sec as u64,
        ts.tv_nsec as u32,
    ))
}

/// Process-global flag: is the interactive runbook (`urn:runbook:*`) active? OFF by
/// default — the CLI is a tool, not a demo. `--demo` sets it at startup; `sink
/// urn:host:demo on|off` (the `demo` command) flips it at runtime. One source of
/// truth, read by the `Gated` runbook space and (later) the TUI's tab bar.
pub fn demo_flag() -> Arc<AtomicBool> {
    static DEMO: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    DEMO.get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

/// A space mounted only while its flag is set. When off it resolves and enumerates
/// nothing, so the runbook is absent from `list` and `urn:runbook:*` is unresolved
/// until the demo is turned on — without rebuilding the kernel.
struct Gated {
    inner: EndpointSpace,
    on: Arc<AtomicBool>,
}

impl Space for Gated {
    fn resolve(&self, request: &Request, scope: &Scope) -> Resolution {
        if self.on.load(Ordering::Relaxed) {
            self.inner.resolve(request, scope)
        } else {
            Resolution::Miss
        }
    }
    fn entries(&self) -> Option<Vec<SpaceEntry>> {
        if self.on.load(Ordering::Relaxed) {
            self.inner.entries()
        } else {
            Some(Vec::new())
        }
    }
}

/// `urn:host:demo` — the demo toggle as a resource. `source urn:host:demo` reports
/// `on`/`off`; `sink urn:host:demo on|off` (lenient: also true/false/enable/disable)
/// flips it, mounting/unmounting the runbook (and, in the TUI, the demo tabs). The
/// `demo` command is sugar over these.
fn host_demo() -> FnEndpoint {
    FnEndpoint::new("host-demo", move |inv: &Invocation<'_>| {
        let flag = demo_flag();
        if let Some(on) = toggle_write(inv, CAP_HOST_WRITE_DEMO)? {
            flag.store(on, Ordering::SeqCst);
        }
        let state = if flag.load(Ordering::SeqCst) {
            "on"
        } else {
            "off"
        };
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            format!("demo {state}\n").into_bytes(),
        ))
    })
    .with_description(toggle_description(
        "host-demo",
        "Demo toggle",
        "The interactive runbook on/off — source reports it, `sink … on|off` flips it.",
        CAP_HOST_WRITE_DEMO,
    ))
}

/// The capability that flips `urn:host:demo` (a Sink). The flag is PROCESS-global and `base_space` is
/// bound into every served kernel, so without it an anonymous HTTP or QUIC client could
/// mount the runbook (and its timer) inside the server.
pub const CAP_HOST_WRITE_DEMO: &str = "urn:cap:host:write:demo";

/// The capability that flips `urn:host:history` (a Sink). Flipping it writes or removes a marker in
/// the SERVING user's `~/.ikigai`, so it is never anonymous.
pub const CAP_HOST_WRITE_HISTORY: &str = "urn:cap:host:write:history";

/// The new state a toggle's Sink carries, or `None` for a read.
///
/// Only a SINK mutates: a Source that happens to carry `content` (a GET with `?content=on`)
/// reports, it never flips. And the Sink is checked against `cap` here as well as by the
/// kernel's pre-dispatch check on the declared `requires` (declared = enforced).
fn toggle_write(inv: &Invocation<'_>, cap: &str) -> ikigai_core::Result<Option<bool>> {
    if inv.request.verb != Verb::Sink {
        return Ok(None);
    }
    if !inv.capability.allows(cap) {
        return Err(Error::Denied(
            format!("changing this host's setting requires `{cap}`").into(),
        ));
    }
    let value = inv.inline_str("content")?;
    Ok(Some(matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "on" | "true" | "enable" | "enabled" | "yes" | "1"
    )))
}

/// The contract shared by the host's on/off toggles: reading is open, writing requires
/// `cap`. Per-verb `ActionSpec`s, because the two verbs differ in authority.
fn toggle_description(
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    cap: &'static str,
) -> Description {
    Description::new(id)
        .title(title)
        .summary(summary)
        .verb(Verb::Meta)
        .action(
            ActionSpec::new(Verb::Source)
                .summary("report the setting: `on` or `off`")
                .output("text/plain;charset=utf-8"),
        )
        .action(
            ActionSpec::new(Verb::Sink)
                .summary("turn the setting on or off")
                .requires(cap)
                .input(
                    ArgSpec::new("content")
                        .class(crate::XSD_STRING)
                        .summary("on|off (also true/false, enable/disable, yes/no, 1/0)"),
                )
                .output("text/plain;charset=utf-8"),
        )
}

/// `$HOME/.ikigai` — the ikigai-owned config/state directory. ([`file_root`] nests
/// `workspace/` beneath it; command history persists here too.)
///
/// ⚠ NOT created here. A READ (is the history marker there? what history is saved?) must
/// not write the home: `history_flag()` is seeded through this, so every caller of the flag,
/// a test included, created `~/.ikigai` as a side effect and failed `just hermetic` (ledger
/// #1264). The two writers create it: [`ikigai_home_for_writing`].
///
/// `None` with no usable home ([`config::user_home`]): nothing is kept then, rather than
/// kept under the working directory.
fn ikigai_home() -> Option<PathBuf> {
    Some(config::user_home()?.join(".ikigai"))
}

/// [`ikigai_home`], created, for the paths that are about to write into it.
fn ikigai_home_for_writing() -> Option<PathBuf> {
    let dir = ikigai_home()?;
    let _ = std::fs::create_dir_all(&dir);
    Some(dir)
}

/// Process-global flag: persist command history across invocations? Mirrors
/// [`demo_flag`], but seeded from the on-disk marker so `history on` is **sticky** —
/// a session enabled in a prior run starts with persistence already on (and its
/// history loaded). `sink urn:host:history on|off` (the `history` command) flips it.
pub fn history_flag() -> Arc<AtomicBool> {
    static HISTORY: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    HISTORY
        .get_or_init(|| {
            Arc::new(AtomicBool::new(
                history_marker().is_some_and(|m| m.exists()),
            ))
        })
        .clone()
}

/// The marker whose presence means persistence is on, so the toggle survives across
/// invocations (the flag is seeded from it). Kept separate from the history file, so
/// turning persistence off never discards the lines already recorded.
fn history_marker() -> Option<PathBuf> {
    Some(ikigai_home()?.join("history.on"))
}

/// The history file within a given config dir — one line per command. Split from
/// [`ikigai_home`] so the round-trip is testable without touching `$HOME`.
fn history_file(dir: &Path) -> PathBuf {
    dir.join("history")
}

/// Read the command history from `dir`, oldest first; empty if absent/unreadable.
fn read_history(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(history_file(dir))
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Append a (trimmed, non-blank) command to the history file in `dir`.
fn write_history(dir: &Path, line: &str) {
    let line = line.trim();
    if line.is_empty() {
        return;
    }
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(history_file(dir))
    {
        let _ = writeln!(file, "{line}");
    }
}

/// The persisted command history, oldest first — what a fresh session preloads into
/// its line recall. Empty if nothing has been saved (or the file can't be read).
pub fn load_history() -> Vec<String> {
    ikigai_home().map_or_else(Vec::new, |home| read_history(&home))
}

/// Append one command to the persisted history — a no-op when persistence is off or
/// the line is blank, so a frontend can call it unconditionally on every submit.
pub fn append_history(line: &str) {
    if !history_flag().load(Ordering::Relaxed) {
        return;
    }
    if let Some(home) = ikigai_home_for_writing() {
        write_history(&home, line);
    }
}

/// Turn history persistence on or off, updating both the live flag and the on-disk
/// marker that makes the choice stick across invocations. Turning it off leaves the
/// recorded lines in place.
pub fn set_history(on: bool) {
    // With no home there is nowhere to persist to, so the flag stays off and says so.
    let Some(marker) = history_marker() else {
        history_flag().store(false, Ordering::SeqCst);
        return;
    };
    history_flag().store(on, Ordering::SeqCst);
    if on {
        ikigai_home_for_writing();
        let _ = std::fs::File::create(&marker); // presence is the signal; empty is fine
    } else {
        let _ = std::fs::remove_file(&marker);
    }
}

/// `urn:host:history` — the history-persistence toggle as a resource, the same
/// convention as [`host_demo`]. `source urn:host:history` reports `on`/`off` (with the
/// entry count when on); `sink urn:host:history on|off` (lenient) flips it. The
/// `history` command is sugar over these.
fn host_history() -> FnEndpoint {
    FnEndpoint::new("host-history", move |inv: &Invocation<'_>| {
        if let Some(on) = toggle_write(inv, CAP_HOST_WRITE_HISTORY)? {
            set_history(on);
        }
        let body = if history_flag().load(Ordering::SeqCst) {
            format!("history on ({} entries)\n", load_history().len())
        } else {
            "history off\n".to_string()
        };
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            body.into_bytes(),
        ))
    })
    .with_description(toggle_description(
        "host-history",
        "History toggle",
        "Persist command history across runs — source reports it, `sink … on|off` flips it.",
        CAP_HOST_WRITE_HISTORY,
    ))
}

/// `urn:host:identity` — reports the identity the current session resolves under, read
/// from the invocation capability (the capability *is* the identity). Over QUIC this is
/// the principal minted from the client certificate, so a connected peer can `source
/// urn:host:identity` to see the `ws/<id>` segment its cert scoped it to — capability-on-
/// the-wire, made observable. Only the ROOT capability reports `root`; see [`identity_of`].
///
/// When the capability carries a principal (core's `urn:cap:principal:<iri>`, minted by a
/// QUIC door per connection since ledger #1179, `urn:iki:host:{name}:client:<fp>` unless
/// the enrolment names the client), a second line says WHO: `principal <iri>`. The first
/// line is unchanged, so a reader of it is unaffected.
fn host_identity() -> FnEndpoint {
    FnEndpoint::new("host-identity", move |inv: &Invocation<'_>| {
        let who = identity_of(inv.capability);
        let mut text = format!("identity {who}\n");
        if let Some(principal) = inv.capability.principal() {
            text.push_str(&format!("principal {principal}\n"));
        }
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            text.into_bytes(),
        ))
    })
    .with_description(
        Description::new("host-identity")
            .title("Identity")
            .summary("Reports the identity the session resolves under (the session capability).")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8"),
    )
}

/// The words `urn:host:identity` reports for a capability.
///
/// `root` is said ONLY of the root capability. An anonymous caller (the public HTTP door's
/// empty capability) holds nothing and is told so; it used to be told `root (full
/// authority)`, because "no workspace segment" and "root" took the same fallback. A scoped
/// session with no workspace segment reports its scope count rather than a name it does
/// not have.
fn identity_of(capability: &ikigai_core::Capability) -> String {
    let Some(scopes) = capability.scopes() else {
        return "root (full authority)".to_string();
    };
    if let Some(id) = scopes
        .iter()
        .find_map(|sc| sc.strip_prefix("urn:cap:fs:read:"))
        .and_then(|path| path.rsplit(['/', '\\']).next())
    {
        return id.to_string();
    }
    // A principal scope names the caller and grants nothing, so it is not counted as one
    // of the session's scopes (it is reported on its own line by `host_identity`).
    let granted = scopes
        .iter()
        .filter(|scope| !scope.starts_with(ikigai_core::PRINCIPAL_SCOPE_PREFIX))
        .count();
    match granted {
        0 => "anonymous (no authority)".to_string(),
        1 => "scoped (1 scope, no workspace)".to_string(),
        n => format!("scoped ({n} scopes, no workspace)"),
    }
}

/// `urn:style:catalog` — a **text-output** XSLT (a resource) that renders the catalog
/// RDF/XML into terminal-friendly text "cards", one per endpoint. The TUI Docs tab pipes
/// `urn:kernel:catalog | urn:rdf:transrept as=application/rdf+xml | urn:xslt:transform
/// stylesheet=urn:style:catalog as=text/plain` through it — the same XSLT styling the
/// browser uses for HTML cards, here producing text. The `id`-fallback + omit-empty
/// guards keep an under-described endpoint from rendering a hollow card.
// Note on the whitespace: xrust strips *whitespace-only* text nodes, but preserves
// whitespace embedded in a text node that also carries a visible character. So every
// newline here rides with the `│` card-border glyph (`&#10;│ …`) — which both keeps the
// line break and draws a tidy left border on each card. (The HTML stylesheet in the web
// demo doesn't need this — element structure carries the layout there.)
const CATALOG_CARDS_TEXT_XSL: &str = r#"<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
  xmlns:ik="https://ikigai-rs.dev/ns#">
  <xsl:output method="text"/>
  <xsl:template match="/"><xsl:apply-templates select="//ik:Endpoint"/></xsl:template>
  <xsl:template match="ik:Endpoint"><xsl:text>&#10;│&#10;│ </xsl:text><xsl:choose><xsl:when test="ik:title"><xsl:value-of select="ik:title"/></xsl:when><xsl:otherwise><xsl:value-of select="ik:id"/></xsl:otherwise></xsl:choose><xsl:text>  ·  </xsl:text><xsl:value-of select="ik:id"/><xsl:if test="ik:summary"><xsl:text>&#10;│   </xsl:text><xsl:value-of select="ik:summary"/></xsl:if><xsl:if test="ik:verb or ik:output"><xsl:text>&#10;│   </xsl:text><xsl:for-each select="ik:verb"><xsl:text>[</xsl:text><xsl:value-of select="."/><xsl:text>] </xsl:text></xsl:for-each><xsl:if test="ik:output"><xsl:text>&#8594; </xsl:text><xsl:value-of select="ik:output"/></xsl:if></xsl:if><xsl:text>&#10;</xsl:text></xsl:template>
</xsl:stylesheet>"#;

fn catalog_cards_xsl() -> FnEndpoint {
    FnEndpoint::new("catalog-cards-xsl", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("application/xslt+xml").with_param("charset", "utf-8"),
            CATALOG_CARDS_TEXT_XSL.as_bytes().to_vec(),
        )
        .cacheable())
    })
    .with_description(
        Description::new("catalog-cards-xsl")
            .title("Catalog cards stylesheet (text)")
            .summary(
                "XSLT that renders the catalog RDF/XML into terminal text cards for the Docs tab.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("application/xslt+xml"),
    )
}

/// `urn:demo:greeter` — a tiny endpoint that returns a greeting. It's the target the
/// **Timer** runbook fires on a schedule (`source urn:time:schedule
/// target=urn:demo:greeter every=1s`), the same command the browser demo uses, so the
/// timed-job demo reads identically in the REPL and in both frontends' runbooks.
fn greeter() -> FnEndpoint {
    FnEndpoint::new("greeter", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            b"Hello from the ikigai kernel.\n".to_vec(),
        ))
    })
    .with_description(
        Description::new("greeter")
            .title("Greeter")
            .summary("Returns a greeting — the target the Timer runbook fires on a schedule.")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8"),
    )
}

fn invalid_argument(name: &str, detail: impl Into<String>) -> Error {
    Error::InvalidArgument {
        name: name.to_string(),
        detail: detail.into(),
    }
}

/// Read one of two declared media types, ignoring case and media-type parameters.
fn optional_face(
    inv: &Invocation<'_>,
    default: &'static str,
    alternate: &'static str,
) -> Result<&'static str> {
    let Some(raw) = inv.optional_str("as")? else {
        return Ok(default);
    };
    let face = raw.split(';').next().unwrap_or(raw).trim();
    if face.eq_ignore_ascii_case(default) {
        Ok(default)
    } else if face.eq_ignore_ascii_case(alternate) {
        Ok(alternate)
    } else {
        Err(invalid_argument(
            "as",
            format!("expected {default} or {alternate}"),
        ))
    }
}

/// `urn:time:now` — the current **OS-local** time as `HH:MM`, **cacheable** until the
/// next minute boundary (`Expiry::At`, honoured by the injected `SystemClock`). The
/// REPL tab-bar clock sources it every render tick, but within the minute every request
/// is a cache HIT returning the same value — it only recomputes on the minute. Default
/// is plain `HH:MM`; `html=true` wraps the colon in a span (the browser nav's blink).
/// The same resource + demo as the web nav clock.
///
/// "Current" is the INVOCATION's time ([`ikigai_tz::read_now`]), so a temporal corridor
/// (`as-of=`) pins it — and the pinned answer is `Never`, a pure function of the corridor's
/// name. It read `chrono::Local::now()` directly until 0.1.29: the same hole as `urn:tz:now`
/// (ledger #532), in the one clock every face displays.
fn clock_now() -> FnEndpoint {
    FnEndpoint::new("clock-now", |inv: &Invocation<'_>| {
        use chrono::Timelike;
        // The VALUE decides, not the presence: the kernel fills the declared default
        // `html=false` before this runs (core 0.1.105, ledger #19), and a presence test read
        // that as `true` and served the HTML face to every plain read.
        let html = match inv.optional_str("html")? {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(invalid_argument("html", "expected true or false")),
        };
        let (instant, source) = ikigai_tz::read_now(inv)?;
        let now = instant.with_timezone(&chrono::Local);
        let (h, m) = (now.hour(), now.minute());
        let (body, media) = if html {
            (
                format!("{h:02}<span class=\"ik-clock-colon\">:</span>{m:02}"),
                "text/html",
            )
        } else {
            (format!("{h:02}:{m:02}"), "text/plain")
        };
        Ok(ikigai_tz::fresh(
            Representation::new(
                ReprType::new(media).with_param("charset", "utf-8"),
                body.into_bytes(),
            ),
            instant,
            source,
        ))
    })
    .with_description(
        Description::new("clock-now")
            .title("Clock")
            .summary(
                "The current local time (HH:MM), cacheable until the next minute boundary — \
                 sourced every render tick but recomputes once a minute. \"Current\" is the \
                 invocation's clock: a temporal corridor's pinned instant (as-of) when the \
                 request carries one, and then cacheable for as long as the corridor's name; \
                 only a kernel with no clock at all falls back to the OS clock.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .input(
                ArgSpec::new("html")
                    .summary("html=true wraps the colon in a span (default: plain HH:MM)")
                    .class(XSD_BOOLEAN)
                    .one_of(["true", "false"])
                    .default_value("false")
                    .optional(),
            )
            .output("text/plain;charset=utf-8"),
    )
}

/// The doors a **temporal corridor** binds — what the engine's `as-of=<instant>` injects,
/// under the name `urn:ctx:time:<instant>` and with the clock derived from that instant
/// (`Scope::with_named_at`, ledger #517/#532): `urn:time:now` and `urn:tz:now`.
///
/// ★ The pairing core cannot verify ("the time this corridor binds is the time its clock
/// reads") holds here BY CONSTRUCTION: both doors read [`ikigai_tz::read_now`], which reads
/// the chain's clock — so the corridor's time and its clock are one reading, not two values
/// that happen to agree. The same endpoints are bound in the root; the corridor rebinds them
/// so a chain states its time doors explicitly and answers them even over a root that lacks
/// them (a served surface, a test kernel).
///
/// Anonymous on purpose: a corridor's identity is its INSTANT, which the engine names it by.
/// A self-named space here would be refused at injection (core 0.1.78's `check_claim`).
pub fn time_doors() -> Arc<dyn Space> {
    Arc::new(
        EndpointSpace::new()
            .bind(Exact::new("urn:time:now"), clock_now())
            .bind(Exact::new("urn:tz:now"), ikigai_tz::now()),
    )
}

/// `urn:runbook:timer` — a **Timer** runbook tab for the TUI, mirroring the browser
/// demo's tab. Sourced `as=application/json` by the TUI's `load_demos`, it returns the
/// `{label, intro, steps}` shape the runbook renders: start a one-second job that fires
/// the greeter through the time transport, list the jobs, and stop it. The job lives in
/// the kernel's registry, so it keeps ticking when you switch to the Control tab and
/// watch it there. Each step's `cmd` is exactly what you'd type in the REPL.
fn runbook_timer_demo() -> FnEndpoint {
    FnEndpoint::new("runbook-timer", |_inv: &Invocation<'_>| {
        let json = serde_json::json!({
            "label": "Timer",
            "intro": "The time transport fires a resource-request on a timer. Start a one-second \
                      job that sources urn:demo:greeter on every tick, then switch to the Control \
                      tab and watch it tick live in the time-jobs readout — the job runs in the \
                      kernel, so it keeps firing while you're on another tab. Come back to stop it.",
            "steps": [
                {
                    "label": "start a 1-second greeter timer",
                    "cmd": "source urn:time:schedule target=urn:demo:greeter every=1s",
                    "note": "schedules urn:demo:greeter every 1s — persists across tabs"
                },
                {
                    "label": "list the timed jobs",
                    "cmd": "source urn:time:jobs",
                    "note": "id · interval · run count · last greeting"
                },
                {
                    "label": "stop the greeter timer",
                    "cmd": "source urn:time:cancel target=urn:demo:greeter",
                    "note": "cancels every greeter timer by target — leaves the clock running"
                }
            ]
        });
        Ok(Representation::new(
            ReprType::new("application/json"),
            serde_json::to_vec(&json).unwrap_or_default(),
        ))
    })
    .with_description(
        Description::new("runbook-timer")
            .title("Timer")
            .summary("A runbook tab: start/stop a recurring time job that fires the greeter every second.")
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("application/json"),
    )
}

/// The base demo space: the linked [`ikigai_fn`] function library plus this host's
/// own resources (the `page`/`about` shapes, `urn:host:info`, the `urn:host:demo` /
/// `urn:host:history` toggles, and `urn:host:identity`). Used as-is for a *served*
/// kernel — it deliberately omits the personal space, which must not be exposed over the
/// wire until capability-on-the-wire lands.
fn base_space(nature: &'static str) -> EndpointSpace {
    ikigai_fn::space()
        .bind(Exact::new("urn:data:page"), page())
        .bind(Exact::new("urn:data:control"), control())
        .bind(Exact::new("urn:data:about"), about())
        .bind(Exact::new("urn:data:alias-demo"), alias_demo())
        .bind(Exact::new("urn:demo:greeter"), greeter())
        .bind(Exact::new("urn:time:now"), clock_now())
        .bind(Exact::new("urn:tz:convert"), ikigai_tz::convert())
        .bind(Exact::new("urn:tz:expand"), ikigai_tz::expand())
        .bind(Exact::new("urn:tz:now"), ikigai_tz::now())
        .bind(Exact::new("urn:style:catalog"), catalog_cards_xsl())
        .bind(Exact::new("urn:host:info"), host_info(nature))
        .bind(Exact::new("urn:host:demo"), host_demo())
        .bind(Exact::new("urn:host:history"), host_history())
        .bind(Exact::new("urn:host:identity"), host_identity())
        // What THIS PROCESS composed at startup. On EVERY surface, not just the owner's,
        // and capability-gated rather than withheld — which is the opposite call from
        // `urn:peer:list` next door, on purpose. The reason is that the question only has
        // an answer worth having when it is asked of the RUNNING SERVER: a one-shot CLI
        // asked about its own posture re-composes from the config home, so it reports what
        // the FILE says, which is exactly the lie this resource exists to avoid (ledger
        // #428). The peer that cost plasma a 120s manifold (#408) could only be
        // interrogated over the door it was serving on.
        .bind(Exact::new("urn:host:posture"), posture::host_posture())
}

/// The directory the local file module is jailed to: the host's `--files` flag (through
/// [`set_file_root`]), else the config home's `<instance>.files` / `files`, else
/// `$IKIGAI_FILES`, else `$HOME/.ikigai/workspace` (see [`file_root_from`]). Created `0700`
/// if missing (see `create_workspace`).
///
/// Deliberately a dedicated, ikigai-owned sandbox — *not* the user's home or
/// documents — so the owner's root capability grants files only within this tree.
/// The CLI mints `read-only`/`write`/`delete` `cap` profiles against this root,
/// and the file endpoint's jail makes it the hard floor regardless of capability.
///
/// **A test must never land on the real workspace**, and two mechanisms keep it off:
/// [`set_file_root`] for callers outside this crate, and — for this crate's own unit
/// tests, which cannot call a setter before the harness starts — a throwaway per-thread
/// directory substituted under `cfg(test)`.
///
/// Twelve of the bindings in `root_space` reach this function, so a test that merely
/// builds a kernel — the case that looks like nothing at the call site — would otherwise
/// create the developer's real `~/.ikigai/workspace`, bind the file module to it, and load
/// whatever `*.scm` handlers happen to sit there. Nothing fails when it does: the test
/// passes, and what it exercised depends on the machine it ran on. The substitution lives
/// here rather than in each test because the call sites are what make it invisible.
pub fn file_root() -> PathBuf {
    if let Some(root) = FILE_ROOT_OVERRIDE.lock().expect("file root lock").clone() {
        create_workspace(&root);
        return root;
    }
    #[cfg(test)]
    let root = tests::thread_file_root();
    #[cfg(not(test))]
    let root = {
        configured_file_root()
            // The config home's other refusals stop the process the same way (`browse.root`,
            // `store`): a file root nobody meant is worse than no start, and the kernel build
            // reaches this before any request does.
            .unwrap_or_else(|e| panic!("ikigai: {e} — fix the config"))
    };
    create_workspace(&root);
    root
}

/// The config-home key naming the file root (`files = "<dir>"`, or `<instance>.files`).
pub const FILES_KEY: &str = "files";

/// [`file_root`]'s precedence below the `--files` flag (which arrives through
/// [`set_file_root`]), with every input passed in so it is testable without the process
/// environment (ledger #1285):
///
/// 1. `configured`: the config home's `<instance>.files`, else `files`. A relative path is
///    resolved against the config home and a leading `~` against `home`, as `layers.state`
///    is, by the workspace's one rule ([`ikigai_resolve::expand_home`], ledger #1379): a `~`
///    it cannot expand (`~bob/ws`, or any `~` with no `home`) is an `Err` naming the key.
/// 2. `env`: `$IKIGAI_FILES`, the fallback it always was.
/// 3. `<home>/.ikigai/workspace`, or an `Err` with no `home`: the root is never relative to
///    the working directory by default.
///
/// ⚠ The config home is SHARED by every process on the machine, so an unscoped `files` line
/// moves the root of every one of them (the daemon, a served door, the REPL); scope it to
/// one instance as `<name>.files` unless that is what is meant.
///
/// ```
/// use std::path::{Path, PathBuf};
/// use ikigai_embedded::file_root_from;
///
/// let (cfg, home) = (Some(Path::new("/c/ikigai")), Some(Path::new("/h")));
/// assert_eq!(file_root_from(Some("ws"), Some("/env".as_ref()), cfg, home), Ok(PathBuf::from("/c/ikigai/ws")));
/// assert_eq!(file_root_from(Some("~/ws"), None, cfg, home), Ok(PathBuf::from("/h/ws")));
/// assert_eq!(file_root_from(Some("~"), None, cfg, home), Ok(PathBuf::from("/h")));
/// assert!(file_root_from(Some("~bob/ws"), None, cfg, home).is_err());
/// assert!(file_root_from(Some("~/ws"), None, cfg, None).is_err());
/// assert_eq!(file_root_from(None, Some("/env".as_ref()), cfg, home), Ok(PathBuf::from("/env")));
/// assert_eq!(file_root_from(None, None, cfg, home), Ok(PathBuf::from("/h/.ikigai/workspace")));
/// assert!(file_root_from(None, None, cfg, None).unwrap_err().contains("--files"));
/// ```
pub fn file_root_from(
    configured: Option<&str>,
    env: Option<&std::ffi::OsStr>,
    config_home: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
) -> std::result::Result<PathBuf, String> {
    if let Some(value) = configured.map(str::trim).filter(|v| !v.is_empty()) {
        let path = ikigai_resolve::expand_home(value, home)
            .map_err(|e| format!("`{FILES_KEY}` in the config home: {e}"))?;
        return Ok(match config_home {
            Some(base) if path.is_relative() => base.join(path),
            _ => path,
        });
    }
    if let Some(env) = env.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env));
    }
    match home {
        Some(home) => Ok(home.join(".ikigai").join("workspace")),
        None => Err(NO_FILE_ROOT.to_string()),
    }
}

/// Why [`file_root_from`] has no default root.
const NO_FILE_ROOT: &str = "no file root: HOME and USERPROFILE are each unset, empty or not an \
     absolute path, so there is no default workspace; set one to an absolute path, or name the \
     root with --files <dir>";

/// Stop before a kernel is built when it would have no file root and none was named.
pub fn check_file_root() -> std::result::Result<(), String> {
    if FILE_ROOT_OVERRIDE.lock().expect("file root lock").is_some() {
        return Ok(());
    }
    configured_file_root().map(drop)
}

/// [`file_root_from`] over this process's config home and environment.
fn configured_file_root() -> std::result::Result<PathBuf, String> {
    let instance = instance_name();
    let configured =
        config::get(&format!("{instance}.{FILES_KEY}")).or_else(|| config::get(FILES_KEY));
    file_root_from(
        configured.as_deref(),
        std::env::var_os("IKIGAI_FILES").as_deref(),
        config::config_home().as_deref(),
        config::user_home().as_deref(),
    )
}

/// Create the workspace directory PRIVATE (`0700`) if it does not exist yet, whatever the
/// umask (ledger #868).
///
/// `create_dir_all` follows the umask, so under `umask 002` a new install got a `0775`
/// workspace, and the passkey store's directory check (`judge_directory`, ledger #850)
/// refused it at `serve --http` startup. The leaf is created with mode `0700` and then
/// set to exactly that, since a umask can also strip owner bits. An EXISTING directory is
/// left as it is: it is the operator's, and the passkey check judges it (and says how to
/// fix it) rather than this function rewriting it silently. Missing parents are created
/// as before, following the umask. Errors are ignored here as they always were: the
/// endpoints that use the root report a missing or unusable directory themselves.
fn create_workspace(root: &std::path::Path) {
    if let Some(parent) = root.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        // Non-recursive on purpose: `Ok` means THIS call created the leaf, so the
        // tightening below can never reach a directory someone else made.
        if std::fs::DirBuilder::new().mode(0o700).create(root).is_ok() {
            let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::create_dir(root);
    }
}

static FILE_ROOT_OVERRIDE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Point [`file_root`] somewhere other than what the config home, `$IKIGAI_FILES` or
/// `~/.ikigai/workspace` would say: the host's `--files <dir>` flag (ledger #1285), and the
/// channel an **integration test** uses to stay hermetic. `cfg(test)` does not reach
/// them: a `tests/` binary links this crate compiled without it, so `calendar_server_kernel*`
/// and `trusted_kernel_for` resolve the developer's real data home from a call that reads as
/// ordinary setup — which is precisely how this class of bug hides. A typed setter rather
/// than another environment variable, matching [`set_code_signers_dir`] and the rule that
/// configuration arrives by flag or config home, not by ambient env.
///
/// Process-global, so one test binary's tests must not each set a different root — the same
/// constraint `set_code_signers_dir` and [`set_eval_timeout_secs`] already carry.
pub fn set_file_root(dir: PathBuf) {
    *FILE_ROOT_OVERRIDE.lock().expect("file root lock") = Some(dir);
}

/// The consolidated-view calendar config: `IKIGAI_CALENDAR_CONFIG`, else
/// `calendar.json` in the config home. An absent file is normal (the config
/// resource then guides you to create it); a bad file warns and is ignored.
fn calendar_config() -> Option<ikigai_personal::CalendarConfig> {
    let path = calendar_config_path()?;
    let json = std::fs::read_to_string(&path).ok()?;
    match ikigai_personal::CalendarConfig::from_json(&json) {
        Ok(config) => Some(config),
        Err(e) => {
            eprintln!(
                "ikigai: calendar config ({}) parse error: {e:?} — ignoring",
                path.display()
            );
            None
        }
    }
}

/// Where `calendar.json` is read from: `$IKIGAI_CALENDAR_CONFIG` else the
/// [config home](crate::config::config_home).
///
/// FOUR readers want this one file — the calendar sources, the org agenda, the
/// per-source projection, and the derive interval — and each used to spell the
/// lookup out for itself. Four copies of a rule is four chances to fix three of
/// them: they are one function now, and the file stays ONE hand-editable config.
fn calendar_config_path() -> Option<PathBuf> {
    std::env::var_os("IKIGAI_CALENDAR_CONFIG")
        .map(PathBuf::from)
        .or_else(|| crate::config::config_home().map(|dir| dir.join("calendar.json")))
}

/// The org agenda config from the same calendar.json: `org_dir` (the jail root
/// for the org-file space) and `org_files` (which files carry date-fixed
/// events). Parsed independently of CalendarConfig so the file stays ONE
/// hand-editable config.
fn org_config() -> Option<(PathBuf, Vec<String>)> {
    let path = calendar_config_path()?;
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    // The workspace's one `~` rule (ledger #1379). A `~` it cannot expand gives no org
    // config, the failure this function already had for an unset HOME.
    let home = config::user_home();
    let dir = ikigai_resolve::expand_home(v["org_dir"].as_str()?, home.as_deref()).ok()?;
    let files = v["org_files"]
        .as_array()?
        .iter()
        .filter_map(|f| f.as_str().map(|f| format!("urn:orgfile:{f}")))
        .collect::<Vec<_>>();
    Some((dir, files))
}

/// Where grants are read from: `--grants` else `grants.json` in the
/// [config home](crate::config::config_home). Exposed so a host can WATCH it (the
/// live grant-swap: edit the file, the connected client's tool list morphs).
///
/// A watcher makes the config home's ONE spelling load-bearing: watch the path a
/// second spelling produced and the edit that should have re-scoped a live session
/// lands in a directory nobody is reading.
///
/// # Errors
///
/// A set `IKIGAI_GRANTS` is refused, including an empty value. Unset it and
/// pass `--grants <file>` instead; it must never silently select another file.
pub fn grants_path() -> std::result::Result<Option<PathBuf>, String> {
    if std::env::var_os("IKIGAI_GRANTS").is_some() {
        return Err(
            "IKIGAI_GRANTS is no longer supported; move its path to --grants <file>.".into(),
        );
    }
    if let Some(path) = GRANTS_PATH_OVERRIDE
        .lock()
        .expect("grants path lock")
        .clone()
    {
        return Ok(Some(path));
    }
    Ok(crate::config::config_home().map(|dir| dir.join("grants.json")))
}

static GRANTS_PATH_OVERRIDE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Point [`grants_path`] at `path`, ahead of the config home: the
/// `ikigai mcp --grants <file>` flag (ledger #1830), which an agent session needs because its
/// grants file must live where its user cannot write ([`agents::check_protected`]), and the
/// config home is that user's. Process-global, like [`set_file_root`].
pub fn set_grants_path(path: PathBuf) {
    *GRANTS_PATH_OVERRIDE.lock().expect("grants path lock") = Some(path);
}

/// Refuse a `--grants` that names a file that is not there. Every host reads the flag, so a
/// host started with one checks it before it serves: a missing explicit file is a mistyped path,
/// not "no grants", and serving as though no file was named would hide it.
///
/// # Errors
///
/// The refusal from [`grants_path`], or a `--grants` naming a file that does not exist.
pub fn check_grants_flag() -> std::result::Result<(), String> {
    let path = grants_path()?;
    if !grants_path_is_explicit() {
        return Ok(());
    }
    match path.map(std::fs::metadata) {
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(missing_grants_flag(&grants_path()?.unwrap_or_default()))
        }
        _ => Ok(()),
    }
}

/// Whether [`grants_path`] is the file `--grants` named rather than the config home's.
pub(crate) fn grants_path_is_explicit() -> bool {
    GRANTS_PATH_OVERRIDE
        .lock()
        .expect("grants path lock")
        .is_some()
}

/// The refusal for a `--grants` that names a file that is not there.
pub(crate) fn missing_grants_flag(path: &std::path::Path) -> String {
    format!(
        "--grants names a file that does not exist: {}",
        path.display()
    )
}

/// The exec scopes no facade serves any more, each with what to write instead (ledger #3828).
/// ikigai-repo 0.6.0 (the exec split, ledger #3818) serves git and gh under
/// `urn:cap:exec:read:git` / `urn:cap:exec:read:gh` and grants nothing for the old spellings;
/// nothing has served `urn:cap:exec:cargo` or `urn:cap:exec:just` since ikigai-repo 0.3.0.
const RETIRED_EXEC_SCOPES: [(&str, &str); 4] = [
    (
        "urn:cap:exec:git",
        "replace it with `urn:cap:exec:read:git`",
    ),
    ("urn:cap:exec:gh", "replace it with `urn:cap:exec:read:gh`"),
    ("urn:cap:exec:cargo", "remove it; nothing serves it"),
    ("urn:cap:exec:just", "remove it; nothing serves it"),
];

/// What to do about `scope` if it is a retired exec scope: `None` for any other scope.
///
/// ```
/// use ikigai_embedded::retired_scope_advice;
///
/// assert_eq!(
///     retired_scope_advice("urn:cap:exec:git"),
///     Some("replace it with `urn:cap:exec:read:git`")
/// );
/// assert_eq!(retired_scope_advice("urn:cap:exec:read:git"), None);
/// ```
#[must_use]
pub fn retired_scope_advice(scope: &str) -> Option<&'static str> {
    RETIRED_EXEC_SCOPES
        .iter()
        .find(|(retired, _)| *retired == scope)
        .map(|(_, advice)| *advice)
}

/// Refuse a scope list that names a retired exec scope. `whose` says where the list came
/// from (a file and a grant, or a flag), and the refusal names it, the scope and the
/// replacement. A retired scope grants nothing, so a list still naming one would lose what it
/// meant to grant without a word; the list is refused instead, and never rewritten.
///
/// ```
/// use ikigai_embedded::check_retired_scopes;
///
/// let refused = check_retired_scopes("--scope", ["urn:cap:exec:gh"]).unwrap_err();
/// assert!(refused.contains("`urn:cap:exec:read:gh`"));
/// assert!(check_retired_scopes("--scope", ["urn:cap:exec:read:gh"]).is_ok());
/// ```
///
/// # Errors
///
/// One line per retired scope in `scopes`.
pub fn check_retired_scopes<S: AsRef<str>>(
    whose: &str,
    scopes: impl IntoIterator<Item = S>,
) -> std::result::Result<(), String> {
    let refusals: Vec<String> = scopes
        .into_iter()
        .filter_map(|scope| {
            let scope = scope.as_ref();
            retired_scope_advice(scope)
                .map(|advice| format!("{whose} names the retired exec scope `{scope}`: {advice}"))
        })
        .collect();
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals.join("\n"))
    }
}

/// Refuse a parsed grants document any of whose grants names a retired exec scope
/// ([`check_retired_scopes`]), naming `path` and each grant.
pub(crate) fn check_retired_grants(
    path: &std::path::Path,
    document: &serde_json::Value,
) -> std::result::Result<(), String> {
    let Some(grants) = document.as_object() else {
        return Ok(());
    };
    let refusals: Vec<String> = grants
        .iter()
        .filter(|(name, _)| name.as_str() != agents::PRINCIPALS_KEY)
        .filter_map(|(name, entry)| {
            check_retired_scopes(
                &format!("{}: grant `{name}`", path.display()),
                grant_entry_scopes(entry),
            )
            .err()
        })
        .collect();
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals.join("\n"))
    }
}

/// Refuse to start on a grants file any of whose grants names a retired exec scope. Every host
/// checks it at start, beside [`check_grants_flag`]. A file that is absent, unreadable or not
/// JSON is left to the readers that already refuse it.
///
/// # Errors
///
/// The refusal from [`grants_path`], or one naming the file, each grant, its retired scope and
/// the replacement.
pub fn check_grants_retired_scopes() -> std::result::Result<(), String> {
    let Some(path) = grants_path()? else {
        return Ok(());
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(());
    };
    let Ok(document) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Ok(());
    };
    check_retired_grants(&path, &document)
}

/// The grants file, parsed: `Ok(None)` when the config home has none. A door that serves from
/// it reads it whole once at start, so a file it could not use stops the door rather than
/// leaving every grant it names quietly empty ([`grant_scopes`] reads an unusable file as no
/// grants).
///
/// # Errors
///
/// The refusal from [`grants_path`]; a `--grants` naming a file that does not exist; a file
/// that cannot be read, does not parse as JSON, or is not an object of grant name to scopes.
pub fn grants_document() -> std::result::Result<Option<serde_json::Value>, String> {
    let Some(path) = grants_path()? else {
        return Ok(None);
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if grants_path_is_explicit() {
                return Err(missing_grants_flag(&path));
            }
            return Ok(None);
        }
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let document = serde_json::from_str::<serde_json::Value>(&text)
        .map_err(|e| format!("{} does not parse as JSON: {e}", path.display()))?;
    if !document.is_object() {
        return Err(format!(
            "{} is not a grants file: it must be a JSON object of grant name → scopes",
            path.display()
        ));
    }
    check_retired_grants(&path, &document)?;
    Ok(Some(document))
}

/// The scopes of one grant entry of a parsed grants document (either shape); empty for
/// anything else. The reader [`grant_scopes`] and [`agents`] share.
pub(crate) fn grant_entry_scopes(entry: &serde_json::Value) -> Vec<String> {
    if entry.is_null() {
        return Vec::new();
    }
    scopes_of(entry)
}

/// The scopes of a named MCP grant, from `~/.config/ikigai/grants.json`
/// (override with `--grants <file>`). A grant is a NAMED UNION of capability scopes —
/// the union of affordances an MCP session may see. Two shapes are accepted, so a
/// grant can also carry a *visibility* profile (see [`grant_visibility`]): the
/// original scopes-only array `"<grant>": ["urn:cap:…", …]`, or an object
/// `"<grant>": { "scopes": ["urn:cap:…", …], "show": […], "hide": […] }`.
/// Unknown grant / no file / neither shape ⇒ empty.
///
/// # Errors
///
/// Returns the configuration refusal from [`grants_path`], or a grant naming a retired exec
/// scope ([`check_retired_scopes`]).
pub fn grant_scopes(name: &str) -> std::result::Result<Vec<String>, String> {
    let scopes = grant_entry(name)?
        .map(|e| scopes_of(&e))
        .unwrap_or_default();
    if let Some(path) = grants_path()? {
        check_retired_scopes(&format!("{}: grant `{name}`", path.display()), &scopes)?;
    }
    Ok(scopes)
}

/// The visibility profile of a named MCP grant — the `show`/`hide` glob lists from
/// the object form (empty for the scopes-only array form). Distinct from the
/// grant's *authority* ([`grant_scopes`]): visibility narrows the projected tool
/// list to what's worth showing, without changing what the session may call.
/// Returns `(show, hide)`.
///
/// # Errors
///
/// Returns the configuration refusal from [`grants_path`].
pub fn grant_visibility(name: &str) -> std::result::Result<(Vec<String>, Vec<String>), String> {
    Ok(grant_entry(name)?
        .map(|e| visibility_of(&e))
        .unwrap_or_default())
}

/// Scopes of one grant entry: the object form nests them under `"scopes"`; the
/// array form IS the scopes.
fn scopes_of(entry: &serde_json::Value) -> Vec<String> {
    string_array(entry.get("scopes").unwrap_or(entry))
}

/// `(show, hide)` visibility globs of one grant entry (both empty for the array
/// form, which carries no visibility keys).
fn visibility_of(entry: &serde_json::Value) -> (Vec<String>, Vec<String>) {
    (string_array(&entry["show"]), string_array(&entry["hide"]))
}

/// Read one grant's JSON value from the grants file. `None` if there is no file,
/// it doesn't parse, or the grant is absent.
fn grant_entry(name: &str) -> std::result::Result<Option<serde_json::Value>, String> {
    // Refuse retired configuration even for reserved or absent grant names.
    let path = grants_path()?;
    // The principals table is not a grant (ledger #1830).
    if name == agents::PRINCIPALS_KEY {
        return Ok(None);
    }
    let entry = (|| {
        let text = std::fs::read_to_string(path?).ok()?;
        let v = serde_json::from_str::<serde_json::Value>(&text).ok()?;
        let entry = &v[name];
        (!entry.is_null()).then(|| entry.clone())
    })();
    Ok(entry)
}

/// The string members of a JSON array value (non-arrays and non-strings dropped).
fn string_array(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The per-source detail projection from calendar.json: `"project":
/// {"Bosatsu": "busy"}` renders that source's events into the view as
/// `Busy (Bosatsu)` with the location withheld — the freebusy capability idea
/// applied at derivation time. UIDs are untouched, so flipping a source's mode
/// UPDATES its events in place (the diff sees changed titles, not new events).
fn projection_config() -> std::collections::BTreeMap<String, String> {
    let Some(path) = calendar_config_path() else {
        return Default::default();
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return Default::default();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Default::default();
    };
    v["project"]
        .as_object()
        .map(|map| {
            map.iter()
                .filter_map(|(source, mode)| mode.as_str().map(|m| (source.clone(), m.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// The resolved [`ikigai_view::ViewConfig`] the view endpoints run against —
/// this host's calendar/org/projection config, merged into the plain value the
/// (personal-agnostic) ikigai-view crate consumes. `None` when calendar.json is
/// absent, so the endpoints report the missing config exactly as before. The
/// org files come from [`org_config`] (their `urn:orgfile:` IRIs; the directory
/// is used elsewhere, for the file-space jail).
fn view_config() -> Option<ikigai_view::ViewConfig> {
    let cal = calendar_config()?;
    Some(ikigai_view::ViewConfig {
        view: cal.view,
        sources: cal.sources,
        inbox: cal.inbox,
        org_files: org_config().map(|(_, files)| files).unwrap_or_default(),
        projections: projection_config(),
    })
}

/// A local-time stamp (`YYYY-MM-DD HH:MM:SS`) prefixed on every daemon-log derive
/// report, so the heartbeat in `/tmp/ikigai-daemon.log` doubles as a freshness clock —
/// you can see *when* the last sync ran, not just that one did.
fn stamp() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// One candidate parsed back out of the `urn:kernel:actions` Turtle face.
#[derive(Debug, Clone)]
struct SelectCandidate {
    /// The match's OWN IRI, `urn:ikigai:match:{verb}:{door}` — one per door and verb
    /// (core 0.1.91, ledger #948). Never the endpoint id: a mounted copy and a second
    /// door share that.
    action: String,
    /// The content-addressed contract the match satisfies (`ik:contract`,
    /// `urn:ikigai:contract:{id}:{verb}:b3:{hex}`) — the join to the catalog, and the
    /// only place the endpoint id travels ([`ikigai_core::parse_contract_iri`]).
    contract: String,
    /// The exact endpoint IRI (`ik:endpoint`) or, when `template` is set, the
    /// URI-template pattern (`ik:template`, e.g. `urn:demo:echo/{message}`) —
    /// a pattern is not a legal IRI, so the two travel as different predicates.
    endpoint: String,
    template: bool,
    verb: String,
    requires: Vec<String>,
    missing_optional: u32,
}

/// Parse the `ik:ActionMatch` nodes of a manifold graph.
///
/// Keyed on the TYPE, not on the shape of the subject: a node is a candidate because it
/// says `a ik:ActionMatch`, and each one is its own subject (one per door and verb), so two
/// doors onto one endpoint and a mounted copy beside the local one stay two candidates.
fn parse_action_matches(turtle: &str) -> Vec<SelectCandidate> {
    use std::collections::{BTreeMap, BTreeSet};
    const IK: &str = "https://ikigai-rs.dev/ns#";
    const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    let mut by_subject: BTreeMap<String, SelectCandidate> = BTreeMap::new();
    let mut typed: BTreeSet<String> = BTreeSet::new();
    for quad in
        oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle).for_slice(turtle.as_bytes())
    {
        let Ok(quad) = quad else { continue };
        let oxrdf::NamedOrBlankNode::NamedNode(subject) = &quad.subject else {
            continue;
        };
        let entry = by_subject
            .entry(subject.as_str().to_string())
            .or_insert_with(|| SelectCandidate {
                action: subject.as_str().to_string(),
                contract: String::new(),
                endpoint: String::new(),
                template: false,
                verb: String::new(),
                requires: Vec::new(),
                missing_optional: 0,
            });
        let pred = quad.predicate.as_str();
        match &quad.object {
            oxrdf::Term::NamedNode(n)
                if pred == RDF_TYPE && n.as_str() == format!("{IK}ActionMatch") =>
            {
                typed.insert(subject.as_str().to_string());
            }
            oxrdf::Term::NamedNode(n) if pred == format!("{IK}contract") => {
                entry.contract = n.as_str().to_string();
            }
            oxrdf::Term::NamedNode(n) if pred == format!("{IK}endpoint") => {
                entry.endpoint = n.as_str().to_string();
            }
            // A template-bound action: the pattern is a LITERAL (`{path}` makes
            // it no legal IRI), under ik:template instead of ik:endpoint.
            oxrdf::Term::Literal(l) if pred == format!("{IK}template") => {
                entry.endpoint = l.value().to_string();
                entry.template = true;
            }
            oxrdf::Term::NamedNode(n) if pred == format!("{IK}requires") => {
                entry.requires.push(n.as_str().to_string());
            }
            oxrdf::Term::Literal(l) if pred == format!("{IK}verb") => {
                entry.verb = l.value().to_string();
            }
            oxrdf::Term::Literal(l) if pred == format!("{IK}requires") => {
                entry.requires.push(l.value().to_string());
            }
            oxrdf::Term::Literal(l) if pred == format!("{IK}missingOptional") => {
                entry.missing_optional = l.value().parse().unwrap_or(0);
            }
            _ => {}
        }
    }
    let mut candidates: Vec<SelectCandidate> = by_subject
        .into_iter()
        .filter(|(subject, c)| typed.contains(subject) && !c.verb.is_empty())
        .map(|(_, c)| c)
        .collect();
    candidates
        .sort_by(|a, b| (a.missing_optional, &a.action).cmp(&(b.missing_optional, &b.action)));
    candidates
}

/// The 1-based number the residual chose, read from its reply.
///
/// The declared form ("CHOICE: 5 — …") is parsed first: a model that ignores it and emits
/// list formatting ("1. Action 5 …") would otherwise have its FORMATTING read as its choice.
/// And the form counts only where the number FOLLOWS the word, separated by nothing but
/// whitespace and punctuation (`CHOICE: 3`, `**CHOICE:** 3`): reading the first number
/// anywhere after "choice" took "choices 1 and 3 fit; CHOICE: 3" as 1.
fn parse_choice(text: &str) -> Option<usize> {
    let number = |t: &str| -> Option<usize> {
        t.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .ok()
    };
    let upper = text.to_ascii_uppercase();
    upper
        .match_indices("CHOICE")
        .find_map(|(i, word)| {
            number(
                upper[i + word.len()..]
                    .trim_start_matches(|c: char| c.is_whitespace() || c.is_ascii_punctuation()),
            )
        })
        // No declared form: the first number anywhere, as before.
        .or_else(|| number(text.trim_start_matches(|c: char| !c.is_ascii_digit())))
}

/// Render candidates back out as the selection graph. The chosen one (if any)
/// leads and carries the rationale as `rdfs:comment`; the rest follow, marked
/// considered. (Proper ik:selected/ik:rationale terms can join the vocabulary
/// in a later window; rdfs:comment keeps this vocab-neutral for now.)
fn selection_turtle(
    candidates: &[SelectCandidate],
    chosen: Option<usize>,
    rationale: Option<&str>,
) -> String {
    let mut ttl = String::from(
        "@prefix ik: <https://ikigai-rs.dev/ns#> .\n@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n",
    );
    let order: Vec<usize> = match chosen {
        Some(i) => std::iter::once(i)
            .chain((0..candidates.len()).filter(|j| *j != i))
            .collect(),
        None => (0..candidates.len()).collect(),
    };
    for (rank, i) in order.iter().enumerate() {
        let c = &candidates[*i];
        // A template pattern is not a legal IRI — round-trip it as the
        // ik:template literal it arrived as, never as `ik:endpoint <…>`.
        let named = if c.template {
            format!("ik:template {}", turtle_string(&c.endpoint))
        } else {
            format!("ik:endpoint <{}>", c.endpoint)
        };
        ttl.push_str(&format!(
            "\n<{}> a ik:ActionMatch ;\n    {named} ;\n    ik:verb \"{}\"",
            c.action, c.verb
        ));
        // The join to the catalog travels with every match, chosen or considered: without
        // it a reader of the selection cannot tell which contract a door serves, and two
        // doors with one id but different contracts read as the same action.
        if !c.contract.is_empty() {
            ttl.push_str(&format!(" ;\n    ik:contract <{}>", c.contract));
        }
        for r in &c.requires {
            ttl.push_str(&format!(" ;\n    ik:requires <{r}>"));
        }
        let comment = match (chosen, rank) {
            (Some(_), 0) => rationale.unwrap_or("chosen").to_string(),
            (Some(_), _) => "considered, not chosen".to_string(),
            // No pick. `rationale` distinguishes WHY: absent = no goal was given
            // (the funnel wants disambiguation); present = a goal WAS given but the
            // residual could not choose (unreachable / capability-denied / unparseable)
            // and it degraded to the deterministic list — surfaced so the reason (e.g.
            // a denied urn:llm:ask) is visible in the graph, not silently a "give goal=".
            (None, _) => rationale
                .unwrap_or("candidate — give goal= to disambiguate")
                .to_string(),
        };
        ttl.push_str(&format!(
            " ;\n    rdfs:comment {} .\n",
            turtle_string(&comment)
        ));
    }
    ttl
}

/// `urn:agent:select` — the tool-selection funnel as one resource: the
/// deterministic narrowing (capability, verb=, want=, types=) runs first via
/// `urn:kernel:actions`; the LLM is the RESIDUAL, consulted only when several
/// authorized actions survive AND a goal= is given. Zero survivors is a clean
/// answer; one survivor never wakes the model. The decision comes back as a
/// graph — chosen action, rationale, and the also-rans — so "why did the
/// agent pick that tool" stays auditable.
struct AgentSelectEndpoint;

const AGENT_SELECT_VERBS: [&str; 4] = ["source", "sink", "exists", "delete"];

#[async_trait::async_trait]
impl Endpoint for AgentSelectEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let mut request = Request::new(
            Verb::Source,
            Iri::parse("urn:kernel:actions").expect("valid IRI"),
        )
        .with_arg("as", ikigai_core::ArgRef::Inline(b"text/turtle".to_vec()));
        let goal = inv.optional_str("goal")?;
        for axis in ["types", "verb", "want"] {
            if let Some(value) = inv.optional_str(axis)? {
                if axis == "verb"
                    && !AGENT_SELECT_VERBS
                        .iter()
                        .any(|v| value.eq_ignore_ascii_case(v))
                {
                    return Err(invalid_argument(
                        "verb",
                        "expected source, sink, exists, or delete",
                    ));
                }
                request =
                    request.with_arg(axis, ikigai_core::ArgRef::Inline(value.as_bytes().to_vec()));
            }
        }
        let manifold = inv.issue(request).await?;
        let candidates = parse_action_matches(&String::from_utf8_lossy(&manifold.bytes));

        if candidates.is_empty() {
            return Ok(Representation::new(
                ReprType::new("text/plain").with_param("charset", "utf-8"),
                b"no authorized action fits: the manifold under your capability is empty for this query
"
                    .to_vec(),
            ));
        }
        if candidates.len() == 1 {
            let ttl = selection_turtle(
                &candidates,
                Some(0),
                Some("the only authorized fit — no disambiguation needed"),
            );
            return Ok(Representation::new(
                ReprType::new("text/turtle").with_param("charset", "utf-8"),
                ttl.into_bytes(),
            ));
        }
        let Some(goal) = goal else {
            let ttl = selection_turtle(&candidates, None, None);
            return Ok(Representation::new(
                ReprType::new("text/turtle").with_param("charset", "utf-8"),
                ttl.into_bytes(),
            ));
        };

        // The residual: several authorized fits and a stated goal. The model
        // picks ONE and says why; if it is unreachable or unparseable the
        // ranked list comes back instead — the resource degrades to
        // deterministic, it never fails because inference did.
        let mut prompt = format!(
            "Goal: {goal}

Authorized candidate actions:
"
        );
        for (i, c) in candidates.iter().enumerate() {
            prompt.push_str(&format!(
                "{}. {} — {} on <{}>
",
                i + 1,
                c.action,
                c.verb,
                c.endpoint
            ));
        }
        prompt.push_str("\nRespond EXACTLY as: CHOICE: <number> — <one-sentence rationale>");
        let ask = Request::new(Verb::Source, Iri::parse("urn:llm:ask").expect("valid IRI"))
            .with_arg(
                "system",
                ikigai_core::ArgRef::Inline(
                    b"You select exactly one action from a numbered list. Terse.".to_vec(),
                ),
            )
            .with_arg("prompt", ikigai_core::ArgRef::Inline(prompt.into_bytes()));
        // A goal WAS given, so any non-pick here is a residual *failure*, not a
        // missing goal — capture WHY (unreachable / capability-denied / unparseable)
        // so the degraded graph says so instead of the misleading "give goal=".
        let outcome: std::result::Result<(usize, String), String> = match inv.issue(ask).await {
            Ok(reply) => {
                let text = String::from_utf8_lossy(&reply.bytes).to_string();
                parse_choice(&text)
                    .and_then(|n| n.checked_sub(1))
                    .filter(|i| *i < candidates.len())
                    .map(|index| (index, format!("goal: {goal} — {}", text.trim())))
                    .ok_or_else(|| {
                        "goal set, but the residual returned no parseable choice — \
                         deterministic ranked list"
                            .to_string()
                    })
            }
            Err(e) => Err(format!(
                "goal set, but the residual was unavailable ({e}) — deterministic ranked list"
            )),
        };
        let ttl = match outcome {
            Ok((index, rationale)) => selection_turtle(&candidates, Some(index), Some(&rationale)),
            Err(reason) => selection_turtle(&candidates, None, Some(&reason)),
        };
        Ok(Representation::new(
            ReprType::new("text/turtle").with_param("charset", "utf-8"),
            ttl.into_bytes(),
        ))
    }

    fn name(&self) -> &str {
        "agent-select"
    }

    fn describe(&self) -> Description {
        Description::new("agent-select")
            .title("Select an action for a goal")
            .summary(
                "The tool-selection funnel as one resource: deterministic narrowing first                  (your capability, verb=, want=, types= via urn:kernel:actions), the LLM as                  the RESIDUAL — consulted only when several authorized actions survive and                  a goal= is given. Returns the decision as a graph: chosen action,                  rationale, and the also-rans. One survivor never wakes the model;                  inference failure degrades to the ranked list, never to an error.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .input(
                ArgSpec::new("goal")
                    .summary("natural-language intent for the residual")
                    .class(XSD_STRING)
                    .optional(),
            )
            // ⚠ A LIST of class IRIs, comma- or space-separated — so `xsd:anyURI` would tell
            // `urn:kernel:validate` that `a, b` is malformed, which it is not. There is no
            // ArgSpec spelling for cardinality (conformance PENDING #15); the class states
            // what the wire carries and the summary states the grammar.
            .input(
                ArgSpec::new("types")
                    .summary("present RDF class IRIs, comma- or space-separated")
                    .class(XSD_STRING)
                    .optional(),
            )
            .input(
                ArgSpec::new("verb")
                    .summary("only actions answering this verb")
                    .class(XSD_STRING)
                    .one_of(AGENT_SELECT_VERBS)
                    .optional(),
            )
            .input(
                ArgSpec::new("want")
                    .summary("only actions producing this media type")
                    .class(XSD_STRING)
                    .optional(),
            )
            .output("text/turtle")
            .output("text/plain;charset=utf-8")
    }
}

/// The base space plus the spaces a *trusted* principal drives (the local owner,
/// or an IPC peer the OS verified is the same user): the personal space
/// (`urn:personal:*`) and the local file module (`urn:file:{path}`), jailed to
/// [`file_root`]. Omitted from [`base_space`] (the QUIC-served space) until remote
/// auth + capability-on-the-wire land.
fn local_space(nature: &'static str) -> EndpointSpace {
    // ONE calendar and ONE availability endpoint, each bound at two doors (the exact name and
    // the period grammar below). Two constructor calls built two endpoints that shared a name,
    // and a declared arrangement binds a door BY NAME: a registry can hold one endpoint under
    // `calendar`, never two (ledger #637). Same config, same behavior — one value, two doors.
    let calendar: Arc<dyn Endpoint> = Arc::new(ikigai_personal::calendar(calendar_config()));
    let availability: Arc<dyn Endpoint> =
        Arc::new(ikigai_personal::availability(calendar_config()));
    base_space(nature)
        .bind(
            Exact::new("urn:personal:contacts"),
            ikigai_personal::contacts(),
        )
        .bind_arc(Exact::new("urn:personal:calendar"), Arc::clone(&calendar))
        .bind_arc(
            Exact::new("urn:personal:availability"),
            Arc::clone(&availability),
        )
        .bind(
            Exact::new("urn:personal:calendars"),
            ikigai_personal::calendars(calendar_config()),
        )
        .bind(
            Exact::new("urn:personal:calendar:config"),
            ikigai_personal::calendar_config(calendar_config()),
        )
        // The consolidated-view derivation lives in ikigai-view; this host binds
        // its endpoints, injecting the resolved calendar config (loaded here, from
        // calendar.json). The CLI daemon/timer/watcher just issue these through the
        // kernel — untouched by the extraction.
        .bind(
            Exact::new("urn:view:derive"),
            ikigai_view::DeriveEndpoint::new(view_config()),
        )
        .bind(
            Exact::new("urn:view:derive:tick"),
            ikigai_view::DeriveTickEndpoint::new(),
        )
        .bind(Exact::new("urn:agent:select"), AgentSelectEndpoint)
        // The Lisp evaluator — bound into the LOCAL (embedded/native) space only,
        // never `base_space`/`served_space`: it runs arbitrary code, so it stays off
        // served/remote transports and is gated by `urn:cap:lisp` (the embedded REPL's
        // default session is root, which covers it; a `cap`/`login`-narrowed session
        // must hold `urn:cap:lisp` explicitly). Governed at the root by a wall-clock
        // `Timeout` (`lisp::govern`, ledger #920), which is what stops a runaway: the binding
        // here stays plain so a declared arrangement can still name it.
        .bind(Exact::new("urn:lisp:eval"), ikigai_lisp::eval())
        .bind(
            Exact::new("urn:view:ingest"),
            ikigai_view::IngestEndpoint::new(view_config()),
        )
        // AFTER the exact binds: the period grammar must not shadow
        // urn:personal:calendar:config (first grammar match wins).
        .bind_arc(
            UriTemplate::parse("urn:personal:calendar:{period}").expect("valid template"),
            calendar,
        )
        .bind_arc(
            UriTemplate::parse("urn:personal:availability:{period}").expect("valid template"),
            availability,
        )
        .bind(
            // The org files, jailed to the configured org_dir and read THROUGH
            // the kernel by urn:org:agenda (capability-gated; its dependencies recorded).
            UriTemplate::parse("urn:orgfile:{path}").expect("valid template"),
            orgfile::OrgFileEndpoint::new(org_config().map(|(dir, _)| dir).unwrap_or_default()),
        )
        .bind(
            UriTemplate::parse(ikigai_fs::FILE_TEMPLATE).expect("FILE_TEMPLATE is valid"),
            // Cacheable: reads of the workspace cache under the file's dependency, and a
            // `sink`/`delete` through the kernel auto-cuts it (so a write
            // invalidates the cached read, and any compose over it). The workspace
            // is written through ikigai; out-of-band editor changes are caught by
            // the filesystem watcher behind [`watched_kernel`].
            ikigai_fs::FileEndpoint::new(file_root()).cacheable(),
        )
}

/// The space a remote (QUIC) kernel serves: the base demo space **plus** the file
/// module (`urn:file:{path}`, jailed to [`file_root`]). Files are exposed over the wire
/// now that capability-on-the-wire scopes each connection to its own `<file_root>/<id>`
/// segment (the client cert's principal), so a remote peer gets an **isolated** workspace
/// and the capability path-ACL refuses any other segment. The personal space stays OFF
/// the wire — owner-only, no per-tenant story yet.
fn served_space(nature: &'static str) -> impl Space {
    let mut members: Vec<Arc<dyn Space>> =
        vec![Arc::new(ui::space()), Arc::new(served_endpoints(nature))];
    // Only what a configured intake (the block set's `Exists`) and the airlock (apply) reach,
    // when the config home has an `inquiry.json`; never a route of the HTTP door.
    if let Some(space) = inquiry::served_space() {
        members.push(space);
    }
    Fallback::new(members)
}

fn served_endpoints(nature: &'static str) -> EndpointSpace {
    intakes::bind(base_space(nature))
        .bind(
            UriTemplate::parse(ikigai_fs::FILE_TEMPLATE).expect("FILE_TEMPLATE is valid"),
            // Cacheable, so a file changed on disk outside the kernel is seen only through
            // a watcher cutting its thread: the serving host starts one with
            // [`watch_workspace`] (ledger #246). A kernel built from this space with no
            // watch keeps serving the first bytes it read until the process restarts.
            ikigai_fs::FileEndpoint::new(file_root()).cacheable(),
        )
        // The PUBLIC front doors: a contact enquiry and a booking request. These are the
        // only new things a stranger can name, and all they can do is drop a validated
        // tuple into a space.
        //
        // The privileged half deliberately is NOT here: the reactor that emails an enquiry
        // (and runs schedule.scm against the real calendar) lives in the DAEMON's kernel,
        // not this internet-facing one. So this process never holds `email:send` and never
        // touches EventKit — the TUPLESPACE IS THE AIRLOCK between them.
        //
        // The space binding below is what lets an intake complete its drop. It is reachable
        // only through a declared route: run the public edge with `--routes-only` so an
        // un-routed path (a direct POST to some other space) is a 404, and grant a ceiling
        // of exactly {contact:submit, booking:submit, space:out}. Route table = the surface
        // allowlist, capability = the authority ceiling; a bug in one still leaves the other.
        .bind(Exact::new("urn:booking:submit"), booking_submit())
        .bind(
            UriTemplate::parse(ikigai_intray::SPACE_TEMPLATE).expect("SPACE_TEMPLATE is valid"),
            space_seal::endpoint(file_root().join("spaces")),
        )
        // The emailed decision links: /calendar-request/{approve,decline}. Public — the
        // signed token IS the authorisation, and this host only RECORDS the decision into a
        // space. It reads a public key from a file and needs no secret authority at all.
        .bind(
            UriTemplate::parse("urn:calendar-request:{action}").expect("valid template"),
            decide::CalendarRequest {
                key_path: decide::public_key_path(),
            },
        )
        // The emailed "block this sender" link: /contact-block. Same public shape as the
        // calendar-request links — the signed token IS the authorisation, GET shows and POST
        // RECORDS into a space. It reads only the contact-block PUBLIC key from a file and, like
        // the decision links, holds no `decisions:write`: writing the blocklist is the daemon's
        // apply reactor, never this internet-facing face (Phase 1's ceiling stays read-only).
        .bind(
            Exact::new("urn:contact-block"),
            contactblock::ContactBlock {
                key_path: contactblock::public_key_path(),
            },
        )
        // The emailed spam-filter label links ("not spam", "spam after all"): /contact-label.
        // The block link's shape exactly, and the same public key: GET shows, POST RECORDS a
        // label into the same contact-blocks airlock. It never touches the model — training is
        // the daemon's apply reactor, under `urn:cap:bayes:train:contact`, which this
        // internet-facing ceiling never holds (ledger #1513).
        .bind(
            Exact::new("urn:contact-label"),
            contactblock::ContactLabel {
                key_path: contactblock::public_key_path(),
            },
        )
        // The passkey second factor's PUBLIC face: `urn:passkey:challenge` mints a login
        // challenge, `urn:passkey:register` shows the enrolment page and stores a credential
        // (only while a window opened at the box is live). Both read/verify against the edge's
        // own credential + challenge stores; neither holds a signing key or `decisions:write`.
        // The gate itself (`passkey::require_passkey`) is called inside the contact-block and
        // calendar-request POSTs, and is inert until a credential is enrolled.
        // Each DECLARES its capability (`urn:cap:passkey:challenge`, `urn:cap:passkey:register`),
        // so only a ceiling that grants it reaches them: the edge's HTTP face lists both.
        .bind(
            Exact::new("urn:passkey:challenge"),
            passkey::PasskeyChallenge,
        )
        .bind(Exact::new("urn:passkey:register"), passkey::PasskeyRegister)
        // The ceremony script, served same-origin so the strict edge CSP (`default-src 'self'`,
        // which forbids inline scripts) admits it — the decision + register pages carry only a
        // `<script src="/passkey/app.js">` tag.
        .bind(Exact::new("urn:passkey:js"), passkey::PasskeyJs)
        // The pages' stylesheet, served same-origin for the same reason (ledger #1834): the
        // decision, contact-block, label and passkey pages carry no inline style, only a
        // `<link rel=stylesheet href="/decide/css">`, so a `style-src 'self'` CSP admits them.
        .bind(Exact::new(decide::PAGE_CSS_IRI), decide::PageCss)
        // Attribution for handed-out links. The edge grants `urn:cap:client:read` and
        // nothing filesystem-shaped, so this can name a client and do nothing else.
        .bind(
            UriTemplate::parse(CLIENT_TEMPLATE).expect("CLIENT_TEMPLATE is valid"),
            ClientRegistry::new(file_root()),
        )
        // The blocklist, EDGE-LOCAL. The public intake reads it (`blocked=<email>`) to reject a
        // blocked sender at the door on either channel; recording a block is cap-gated
        // (`urn:cap:decisions:write` — not in the public ceiling), so a stranger can never add
        // one. Same `log_path` as the host root, so a manual `sink urn:decisions …` run on the
        // box (under root) is the same file the served intake reads.
        .bind(
            Exact::new("urn:decisions"),
            decisions::DecisionLog {
                path: decisions::log_path(),
            },
        )
}

/// A purpose-built kernel for a calendar-federation server (`ikigai serve quic://…
/// --cap urn:cap:personal:calendar:read:freebusy`): the base host resources PLUS the
/// calendar endpoints ONLY — `urn:personal:availability`, `urn:personal:calendar`,
/// and its period grammar — and deliberately NOTHING else. No contacts, no filesystem
/// (`served_space`'s `urn:file:` is omitted), no exec, no org. So the entire surface a
/// remote client can even name is the calendar, and the connection's clamped capability
/// (a free/busy ceiling → free/busy, a detail/write grant → detail/write) governs what
/// of that it may actually resolve. Defense-in-depth: authority is clamped AND the
/// manifold is minimal, so a bug in one still leaves the other. The endpoints read
/// EventKit directly through the configured calendar, so this kernel is only useful on
/// the machine holding the calendar (with its TCC grant).
pub fn calendar_server_space(nature: &'static str) -> EndpointSpace {
    base_space(nature)
        .bind(
            Exact::new("urn:personal:availability"),
            ikigai_personal::availability(calendar_config()),
        )
        .bind(
            Exact::new("urn:personal:calendar"),
            ikigai_personal::calendar(calendar_config()),
        )
        // AFTER the exact bind: the period grammar (`urn:personal:calendar:this-week`)
        // must not shadow the bare `urn:personal:calendar` (first grammar match wins).
        .bind(
            UriTemplate::parse("urn:personal:calendar:{period}").expect("valid template"),
            ikigai_personal::calendar(calendar_config()),
        )
        .bind(
            UriTemplate::parse("urn:personal:availability:{period}").expect("valid template"),
            ikigai_personal::availability(calendar_config()),
        )
}

/// The one constructor for a kernel that issues USER requests: the REPL's, a `-c` run's, a
/// door's, a `--connect` client's. Every such kernel needs the host's Meta renderer, which
/// answers `Meta` as `application/json`: the engine reads a target's parameter contract that
/// way to route a named, piped or positional argument, and a kernel built with bare
/// `Kernel::new` has no renderer, so every named argument is routed as text or refused
/// (ledger #4037). Both constructors compile and only this one routes arguments, so
/// `Kernel::new` is a disallowed method in the workspace's `clippy.toml` (ledger #4038).
///
/// `cache` is the caller's cache policy: the host surfaces take the configured LRU (see
/// [`cache::configure`]), a `--connect` issuer one that admits nothing.
pub fn user_kernel(root: Arc<dyn Space>, cache: Arc<dyn ikigai_core::CachePolicy>) -> Kernel {
    Kernel::with_meta_renderer(root, Arc::new(CliRenderer)).with_cache_policy(cache)
}

// Every host surface uses the same representation cache policy. Keep configuration here so
// new surfaces cannot accidentally inherit a different capacity.
fn host_kernel(root: Arc<dyn Space>) -> Kernel {
    user_kernel(root, cache::policy())
}

/// The kernel a calendar-federation server runs. See [`calendar_server_space`].
pub fn calendar_server_kernel() -> Kernel {
    host_kernel(Arc::new(calendar_server_space("Calendar (QUIC)")))
        // Built over `base_space`, so it binds `urn:iki:fn:*` and a remote caller holding the
        // old spelling needs the rewrite. See [`base_alias_table`].
        .with_aliases(base_alias_table())
}

/// The wire-eval L1 posture: `urn:lisp:eval` behind the wall-clock [`Timeout`]
/// governor, composed IN FRONT of a base surface (`Fallback` — first hit wins, so
/// the governed binding shadows any ungoverned one beneath). The governor bounds
/// how long a shipped program may hold the CALLER (typed transient `Timeout` at
/// the budget; `--eval-timeout <secs>`, default 10); the worker ceiling in
/// ikigai-lisp bounds how many runaway workers can ever exist; the kernel's
/// declared-`requires` floor enforces `urn:cap:lisp`; and on QUIC the
/// connection's minted ceiling must GRANT that cap for eval to be visible or
/// invocable at all. Together: cert-gated, cap-clamped, thread-bounded,
/// time-boxed remote evaluation — the transport for portable code.
fn with_wire_eval(base: Arc<dyn ikigai_core::Space>) -> Arc<dyn ikigai_core::Space> {
    let budget = eval_timeout_secs();
    let mut governed_space =
        EndpointSpace::new().bind(Exact::new("urn:lisp:eval"), ikigai_lisp::eval());
    let mut spaces: Vec<Arc<dyn ikigai_core::Space>> = Vec::new();

    // The signed-program door (wire-eval L1.5): configured by `--code-signer`
    // (repeatable) — public-key resource IRIs, conventionally `urn:codekey:<file>`
    // served from the code-signers directory below. None declared ⇒ `urn:lisp:run`
    // is NOT bound: the feature is absent, never defaulted to an empty-but-present
    // trust set. The signature gates what may run; the connection's clamped
    // capability still gates what it touches; the same Timeout governor fronts it.
    if let Some(signers) = code_signers() {
        governed_space =
            governed_space.bind(Exact::new("urn:lisp:run"), ikigai_lisp::run_signed(signers));
        // The signer public keys as resources: `urn:codekey:{file}` from the
        // code-signers directory (`--code-signers-dir`, default
        // `~/.config/ikigai/code-signers`) — via a dedicated OPEN endpoint, not
        // the fs module: public keys are public (that's the point of them), and
        // an fs-capped binding would demand an fs grant from a signed-only
        // ceiling just to VERIFY (the kernel's requires-floor rightly refused
        // exactly that in testing). Single path segment only; no traversal. The
        // sign module mounts too, so `urn:lisp:run`'s kernel-issued
        // `urn:sign:verify` resolves on served surfaces (verify is open + pure;
        // `urn:sign:sign` stays gated by `urn:cap:sign`, which no served ceiling
        // grants by default).
        spaces.push(Arc::new(EndpointSpace::new().bind(
            UriTemplate::parse("urn:codekey:{path}").expect("valid template"),
            CodeKey {
                dir: code_signers_dir(),
            },
        )));
        spaces.push(Arc::new(ikigai_sign::space()));
    }

    spaces.insert(
        0,
        Arc::new(ikigai_throttle::Timeout::new(
            governed_space,
            std::time::Duration::from_secs(budget),
        )),
    );
    spaces.push(base);
    Arc::new(ikigai_core::Fallback::new(spaces))
}

/// The code-signing trust set: public-key resource IRIs the host accepts
/// signatures from, set by the CLI's `--code-signer` flag (repeatable) via
/// [`set_code_signers`]. Empty ⇒ `None` ⇒ the signed-run door simply doesn't
/// exist (a feature is absent, never silently defaulted).
fn code_signers() -> Option<Vec<String>> {
    let signers = CODE_SIGNERS.lock().expect("code signers lock").clone();
    if signers.is_empty() {
        None
    } else {
        Some(signers)
    }
}

/// The trust set + its key directory, as configured by the host process before
/// it builds a kernel. Process-global like the demo flag and the instance name:
/// the CLI sets it while parsing `serve`'s flags, and the kernel builders read
/// it. (Configuration arrives as flags — not environment variables.)
static CODE_SIGNERS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
/// Wall-clock ceiling for a served eval, in seconds (`--eval-timeout`).
/// 0 = UNSET, so the config can be consulted. A concrete value here means `--eval-timeout`
/// was given, and an explicit flag beats a config file.
static EVAL_TIMEOUT_SECS: AtomicU64 = AtomicU64::new(0);

/// The wall-clock budget for `urn:lisp:eval`, in seconds.
///
/// Precedence: `--eval-timeout` (posture, set per server) → `lisp.timeout` in the host
/// config → 10s.
///
/// Ten seconds is right for its original purpose — bounding a program a STRANGER shipped
/// over QUIC, where a runaway must not pin the server. It is wrong for the same-user IPC
/// host, because every `ikigai-invoke` from Emacs wraps its call in Lisp: asking a 70B model
/// a question is one `urn:lisp:eval`, and it was being cut off at 10s as though it were
/// hostile. The threat differs by transport, so the budget has to be settable rather than
/// fixed — and a wire-facing server should state its own with `--eval-timeout` (bug's peer
/// plist already does).
///
/// ⚠ This is the budget of the wire-eval layer ([`with_wire_eval`]) only. The root's own Lisp
/// doors — the REPL's `urn:lisp:eval` and the stored programs ([`PROGRAMS`]) — have their own
/// governor, `lisp::host_timeout` (`lisp.timeout` → 300 s, ledger #920). With `lisp.timeout`
/// set the two agree; without it a kernel built over [`with_wire_eval`] answers its eval at
/// 10 s here, ahead of the root's 300.
fn eval_timeout_secs() -> u64 {
    let flag = EVAL_TIMEOUT_SECS.load(Ordering::Relaxed);
    if flag > 0 {
        return flag;
    }
    // Validated once (`lisp::configure`): an invalid `lisp.timeout` stops the binary at
    // start-up instead of reading as 10 here.
    lisp::configured_timeout()
        .map(|budget| budget.as_secs())
        .unwrap_or(10)
}
static CODE_SIGNERS_DIR: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// Declare the code-signing trust set: the public-key resource IRIs whose
/// signatures this host will run programs for (`--code-signer`, repeatable).
/// Call before building a served kernel; with none set, `urn:lisp:run` is not
/// bound at all.
pub fn set_code_signers(signers: Vec<String>) {
    *CODE_SIGNERS.lock().expect("code signers lock") = signers;
}

/// Whether a code-signing trust set was declared (`--code-signer`) — what the
/// serve banner reports as the `signed-run` surface.
pub fn code_signers_configured() -> bool {
    code_signers().is_some()
}

/// Point `urn:codekey:{file}` at a directory other than the default
/// `~/.config/ikigai/code-signers` (`--code-signers-dir`).
pub fn set_code_signers_dir(dir: std::path::PathBuf) {
    *CODE_SIGNERS_DIR.lock().expect("code signers dir lock") = Some(dir);
}

/// Set the wall-clock ceiling a served eval may run for (`--eval-timeout`,
/// seconds; minimum 1). Default 10.
pub fn set_eval_timeout_secs(secs: u64) {
    EVAL_TIMEOUT_SECS.store(secs.max(1), Ordering::Relaxed);
}

/// Where the code-signing public keys live (`urn:codekey:{file}` resolves here):
/// `--code-signers-dir` if given, else `code-signers` in the
/// [config home](crate::config::config_home).
///
/// With no config home at all this stays RELATIVE, as it always has — the trust root
/// for portable code should fail to find keys, not silently resolve to `/code-signers`.
fn code_signers_dir() -> std::path::PathBuf {
    if let Some(dir) = CODE_SIGNERS_DIR
        .lock()
        .expect("code signers dir lock")
        .clone()
    {
        return dir;
    }
    crate::config::config_home()
        .unwrap_or_else(|| std::path::PathBuf::from(".config/ikigai"))
        .join("code-signers")
}

/// `urn:codekey:{file}` — a code-signing PUBLIC key, served openly from the
/// operator-curated signers directory. Open by design: a public key's job is to
/// be read (a signed-only ceiling must resolve it just to verify), and the
/// operator placing a file in this one directory is the act of publication.
/// Exactly one plain file name ([`ikigai_resolve::is_plain_file_name`]): separators,
/// traversal, drive prefixes and Windows device names are refused on every platform,
/// so nothing outside the directory is nameable.
struct CodeKey {
    dir: std::path::PathBuf,
}

#[async_trait::async_trait]
impl Endpoint for CodeKey {
    async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
        let name = inv.bindings.get("path").ok_or_else(|| {
            ikigai_core::Error::MissingArgument("path (the key file name)".to_string())
        })?;
        // The Windows rule on every platform (ledger #1307): a drive prefix (`C:x`) joined
        // on Windows REPLACES the directory, so refusing `/`, `\` and `..` was not enough.
        if !ikigai_resolve::is_plain_file_name(name) {
            return Err(ikigai_core::Error::Endpoint(format!(
                "urn:codekey: `{name}` is not a plain file name"
            )));
        }
        let path = self.dir.join(name);
        let bytes = std::fs::read(&path)
            .map_err(|e| ikigai_core::Error::NotFound(format!("code-signing key `{name}`: {e}")))?;
        Ok(Representation::new(
            ReprType::new("application/x-pem-file"),
            bytes,
        ))
    }

    fn name(&self) -> &str {
        "codekey"
    }

    fn describe(&self) -> Description {
        Description::new("codekey")
            .title("Code-signing public key")
            .summary(
                "A code-signing PUBLIC key from the operator's signers directory \
                 (`--code-signers-dir`). Open — a public key exists to be read; placing a \
                 file in the directory is the act of publication. One plain file name, no \
                 traversal.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("application/x-pem-file")
    }
}

#[cfg(test)]
mod codekey_tests {
    use super::*;
    use futures::executor::block_on;
    use ikigai_core::{Capability, Kernel, Request};

    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn kernel(dir: &Path) -> Kernel {
        Kernel::new(Arc::new(EndpointSpace::new().bind(
            UriTemplate::parse("urn:codekey:{path}").expect("valid template"),
            CodeKey {
                dir: dir.to_path_buf(),
            },
        )))
    }

    fn source(kernel: &Kernel, name: &str) -> ikigai_core::Result<Representation> {
        let iri = Iri::parse(format!("urn:codekey:{name}")).expect("valid IRI");
        block_on(kernel.issue(Request::new(Verb::Source, iri), &Capability::root()))
    }

    /// Ledger #1307: on Windows `dir.join("C:x")` REPLACES `dir`, so a key name with a drive
    /// prefix would read a file outside the signers directory. The name is refused as not a
    /// plain file name on EVERY platform, before any path is built; on macOS and Linux the
    /// same names used to reach the disk and come back NotFound.
    #[test]
    fn a_key_name_that_would_escape_on_windows_is_refused() {
        let dir = std::env::temp_dir().join(format!("ikigai-codekey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("signers dir");
        std::fs::write(dir.join("k1.pub"), b"a public key").expect("write key");
        let kernel = kernel(&dir);

        assert_eq!(
            source(&kernel, "k1.pub")
                .expect("a plain name resolves")
                .bytes,
            b"a public key"
        );
        for name in [
            "C:x",
            "C:k1.pub",
            "k1.pub:stream",
            "CON",
            "nul.pub",
            "k1.pub.",
        ] {
            match source(&kernel, name) {
                Err(ikigai_core::Error::Endpoint(why)) => {
                    assert!(why.contains("not a plain file name"), "{name}: {why}")
                }
                other => panic!("urn:codekey:{name} must be refused, got {other:?}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// [`calendar_server_kernel`] plus the governed wire-eval binding — the posture a
/// personal-ceiling server runs when its `--cap` ceiling ALSO grants
/// `urn:cap:lisp`: a trusted peer ships s-exprs that compose with this machine's
/// calendar resources, under the clamp, the governor, and the worker ceiling.
pub fn calendar_server_kernel_with_eval() -> Kernel {
    host_kernel(with_wire_eval(Arc::new(calendar_server_space(
        "Calendar (QUIC)",
    ))))
    .with_aliases(base_alias_table())
}

/// [`kernel_for`] plus the governed wire-eval binding — the default served
/// surface for an operator whose `--cap` ceiling grants `urn:cap:lisp`.
pub fn kernel_for_with_eval(nature: &'static str) -> Kernel {
    host_kernel(with_wire_eval(Arc::new(served_space(nature)))).with_aliases(base_alias_table())
}

/// Which optional faces a served kernel carries. Each is decided by the
/// connection ceiling the operator set (`--cap`), not by a separate switch: the
/// GRANT DECIDES THE SURFACE, so a capability that could never be exercised
/// doesn't put the endpoints on the wire in the first place.
///
/// Since 0.1.29 a face the grant does NOT open is also carved out by STRUCTURE: the served
/// root puts a [`Limit`] over its family ahead of everything else (`served_root`), so no
/// mount, alias or future binding can put it back on the wire. See `personal` and `llm`.
#[derive(Clone, Copy, Default, Debug)]
pub struct ServedSurface {
    /// A `urn:cap:personal:*` ceiling ⇒ the minimal calendar-only space instead
    /// of the general served space. Without one, `urn:personal:` is LIMITED on the served
    /// root: every name in it answers `Unresolved`, byte-identical to a name bound nowhere,
    /// and the catalog and `urn:kernel:actions` subtract it — including a family a `--mount`
    /// would otherwise have brought in from a peer.
    pub personal: bool,
    /// `urn:cap:lisp` / `urn:cap:lisp:run` ⇒ the governed eval + signed-run door.
    pub wire_eval: bool,
    /// A `urn:cap:net:*` ceiling ⇒ `urn:llm:*` is servable: a peer may spend THIS
    /// machine's inference. Bounded by construction — the llm module only reaches
    /// its configured providers, and `require_net` still checks the provider host
    /// against the grant, so `--cap urn:cap:net:localhost` means "use my local
    /// models, nothing else". A provider naming an API-key secret also requires
    /// `urn:cap:llm:use:<provider>`. The general HTTP client stays embedded-only, so this
    /// grants no arbitrary outbound access. (`urn:llm:config` redacts API keys.)
    ///
    /// Without one, `urn:llm:` is LIMITED on the served root, like `urn:personal:` — AND the
    /// llm space is still not constructed. Both halves, deliberately: the limiter is what
    /// makes "no net grant, no inference" hold for a MOUNTED `urn:llm:` too (before 0.1.29 a
    /// `--mount urn:llm:=peer` re-served a peer's inference on a surface that granted none);
    /// the conditional construction is what keeps a surface that serves no inference from
    /// reading `llm.json`, building the provider registry and logging its annotation overrides
    /// at startup. A limiter subtracts what a space answers, never what it costs to build.
    pub llm: bool,
}

/// The served root's own name — the entry `urn:kernel:topology` shows first on a served
/// surface, under the alias wrap.
pub const SERVED_ROOT: &str = "urn:ikigai:space:served";
/// The limiter over `urn:personal:` on a served surface whose grant opens no personal face.
pub const SERVED_PERSONAL_LIMIT: &str = "urn:ikigai:space:served:limit:personal";
/// The limiter over `urn:llm:` on a served surface whose grant opens no net face.
pub const SERVED_LLM_LIMIT: &str = "urn:ikigai:space:served:limit:llm";

/// The served root: `Fallback([Limit(urn:personal:)?, Limit(urn:llm:)?, inner])`, named, with a
/// limiter for each family the surface's grant does NOT open (ledger #536).
///
/// ★ The switch from DECISION to STRUCTURE, and where it stops. Before core 0.1.76 the only way
/// to keep `urn:personal:` off the wire was to build a space that did not bind it, and that is
/// still how the surfaces differ — calendar-only vs host + fs is a construction choice, because
/// collapsing `served_space` and `local_space` into one object would construct the owner's
/// whole space (EventKit, Steel, the view derivation, the org files) inside an internet-facing
/// process only to carve fifteen families back out of it. What the limiter adds is the part a
/// construction choice cannot say: nothing composed INTO the root afterwards — a mount, an
/// alias, a binding someone adds to `served_space` next year — reaches the family either.
///
/// Placed FIRST, so it is consulted before the eval door and every mount. The kernel's alias
/// wrap sits OUTSIDE it (`with_aliases` wraps the root), so an alias rewrites before the
/// limiter sees the name: an alias INTO the family is limited under its canonical name, and
/// an alias OUT of it resolves. Both are pinned in this crate's tests.
///
/// Every layer is named, so `urn:kernel:topology` says `ik:Limit ik:family "urn:personal:"`
/// about `<urn:ikigai:space:served:limit:personal>` rather than a skolem, and a trace's
/// `answered-by` note names WHICH limiter carved a name out.
fn served_root(surface: ServedSurface, inner: Arc<dyn Space>) -> Arc<dyn Space> {
    let name = |iri: &str| Iri::parse(iri).expect("a served-surface space name is an IRI");
    let mut layers: Vec<Arc<dyn Space>> = Vec::new();
    if !surface.personal {
        layers.push(Arc::new(
            Limit::new("urn:personal:").named(name(SERVED_PERSONAL_LIMIT)),
        ));
    }
    if !surface.llm {
        layers.push(Arc::new(
            Limit::new("urn:llm:").named(name(SERVED_LLM_LIMIT)),
        ));
    }
    layers.push(inner);
    Arc::new(Fallback::new(layers).named(name(SERVED_ROOT)))
}

/// Build the served kernel for `surface`. One composer instead of a kernel
/// function per combination.
pub fn served_kernel(nature: &'static str, surface: ServedSurface) -> Kernel {
    served_kernel_with_mounts(nature, surface, Vec::new())
}

/// [`served_kernel`], composing remote kernels into the served surface — the QUIC
/// face of THE HOST OWNS THE TOPOLOGY ([`trusted_kernel_with_mounts`] is the IPC
/// face). A mount widens REACH, never authority: a client resolves through it
/// under its own clamped capability, which travels to the mounted peer.
pub fn served_kernel_with_mounts(
    nature: &'static str,
    surface: ServedSurface,
    mounts: Vec<MountSpec>,
) -> Kernel {
    served_kernel_hosting(nature, surface, mounts, None)
}

/// [`served_kernel_with_mounts`], hosting a layer host when one is given (ledger #1188).
///
/// ★ **A door that hosts layers serves ONLY the layers.** With `Some(host)` the kernel binds
/// [`layers::spaces`] (the layers under `urn:layer:`, the host-wide reads under `urn:layers:`,
/// `urn:layers:me` among them, and the collaborations under `urn:collab:`) and nothing of the
/// general served surface: no `served_space` (the intake doors, the airlock spaces, the
/// decision and block/label links, the passkey endpoints, the client registry, the blocklist,
/// the file module), no host or demo resources from `base_space`, and no optional face (the
/// calendar, inference, the governed eval), whatever `surface` asks for. A layer door's
/// principals are collaborators whose grants name layer verbs, and a binding they were never
/// granted is still a binding: an endpoint that declares no capability answers every one of
/// them. So the surface is decided by STRUCTURE, as `served_root`'s limiters decide the personal
/// and inference families: a name this door does not bind resolves nowhere, under every grant.
/// Both limiters stay on, so nothing composed in later reaches those families either.
///
/// `mounts` are still composed after the layers (the caller's own topology); `ikigai serve`
/// refuses to start a layer door with a mount or a face-opening ceiling, so from the cli a
/// layer door is exactly its layers. The kernel gets a clock, which a layer needs to stamp a
/// write.
///
/// With `None` this serves the general surface with the system clock.
pub fn served_kernel_hosting(
    nature: &'static str,
    surface: ServedSurface,
    mounts: Vec<MountSpec>,
    layers: Option<&Arc<ikigai_layers::Host>>,
) -> Kernel {
    let (spaces, surface) = match layers {
        Some(host) => (layers::spaces(host), ServedSurface::default()),
        None => (served_spaces(nature, surface), surface),
    };
    let composed = compose_mounts(spaces, mounts);
    let root = if surface.wire_eval {
        with_wire_eval(composed)
    } else {
        composed
    };
    let kernel = host_kernel(served_root(surface, root))
        // ⚠ Same ordering caveat as `build_watched`: `with_aliases` wraps the ROOT and the
        // mounts were composed into it above, so a `--prefer urn:fn:=…` mount sits INSIDE
        // the alias and never sees a `urn:fn:` request again — the rewrite happens first.
        // A served mount over this family must name `urn:iki:fn:`.
        .with_aliases(base_alias_table());
    match layers {
        Some(_) => kernel.with_clock(layers::clock()),
        None => kernel.with_clock(Arc::new(SystemClock)),
    }
}

/// The general served surface for `surface`: the inference face when the grant opens it, then
/// the calendar-only space or the general `served_space`. Never composed on a layer door.
fn served_spaces(nature: &'static str, surface: ServedSurface) -> Vec<Arc<dyn Space>> {
    let mut spaces: Vec<Arc<dyn Space>> = Vec::new();
    // The LLM face sits in front of the base surface (it binds its own namespace;
    // order only matters for a prefix collision, and there is none).
    if surface.llm {
        spaces.push(Arc::new(llm_space()) as Arc<dyn Space>);
    }
    spaces.push(if surface.personal {
        Arc::new(calendar_server_space(nature)) as Arc<dyn Space>
    } else {
        Arc::new(served_space(nature)) as Arc<dyn Space>
    });
    spaces
}

/// The native HTTP transport backing the `urn:http*` endpoints: a blocking `ureq`
/// client. Runtime-free, so it runs under the CLI's `futures::block_on` without
/// pulling in Tokio — the executor stays chosen at the edge.
struct UreqTransport {
    max_response_bytes: usize,
    /// The `User-Agent` sent when the caller names none: `http.user_agent`, else
    /// `ikigai/<version>`. A `User-Agent` in the request's own headers still wins.
    user_agent: String,
    /// How long connecting, and each read or write on the socket, may wait: `http.timeout`,
    /// else [`DEFAULT_HTTP_TIMEOUT`]. A server that accepts and never answers is refused as
    /// `Timeout` instead of holding the caller (ledger #2692).
    timeout: std::time::Duration,
}

const DEFAULT_HTTP_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// The transport's wait bound when `http.timeout` is unset.
const DEFAULT_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl Default for UreqTransport {
    fn default() -> Self {
        Self {
            max_response_bytes: http_response_budget(
                config::get("http.max_response_bytes").as_deref(),
            ),
            user_agent: http_user_agent(config::get("http.user_agent").as_deref()),
            timeout: configured_http_timeout(),
        }
    }
}

/// `http.timeout` read as a whole number of seconds, at least 1, with TOML's `_` separators
/// allowed; absent, [`DEFAULT_HTTP_TIMEOUT`]. Anything else is an error, never the default.
fn http_timeout(setting: Option<&str>) -> std::result::Result<std::time::Duration, String> {
    let Some(value) = setting else {
        return Ok(DEFAULT_HTTP_TIMEOUT);
    };
    let digits: String = value.chars().filter(|c| *c != '_').collect();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "`http.timeout = {value}` is not a whole number (the value is a count of seconds)"
        ));
    }
    match digits.parse::<u64>() {
        Ok(0) => Err(format!(
            "`http.timeout = {value}`: the least it can be is 1"
        )),
        Ok(secs) => Ok(std::time::Duration::from_secs(secs)),
        Err(_) => Err(format!("`http.timeout = {value}` is too large")),
    }
}

/// `http.timeout` from the config home, its error naming the file.
fn http_timeout_setting() -> std::result::Result<std::time::Duration, String> {
    http_timeout(config::get("http.timeout").as_deref()).map_err(|e| {
        format!(
            "{e} (in {}; see `http.timeout` in ikigai-cli's README)",
            config::config_path_shown()
        )
    })
}

/// **Check the config home's `http.timeout`.** The binary calls this before any mode runs and
/// exits on an error, so a bad line stops the host at start-up rather than reading as the
/// default.
pub fn configure_http() -> std::result::Result<(), String> {
    http_timeout_setting().map(drop)
}

/// The transport's bound. A host that embeds this crate without the binary's start-up check
/// cannot be stopped here, so an invalid `http.timeout` is reported once on stderr and the
/// default stands (as `lisp::host_timeout` does for `lisp.*`).
fn configured_http_timeout() -> std::time::Duration {
    http_timeout_setting().unwrap_or_else(|e| {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| eprintln!("ikigai: {e}; the default of 30 s stands"));
        DEFAULT_HTTP_TIMEOUT
    })
}

// A malformed setting keeps the finite default; zero permits only an empty body.
fn http_response_budget(setting: Option<&str>) -> usize {
    setting
        .and_then(|value| value.replace('_', "").parse().ok())
        .unwrap_or(DEFAULT_HTTP_MAX_RESPONSE_BYTES)
}

/// The host's own name for itself on the wire, in place of the library's `ureq/<version>`.
fn default_user_agent() -> String {
    format!("ikigai/{}", env!("CARGO_PKG_VERSION"))
}

// The operator's string, trimmed. A blank one, or one that is not printable ASCII (a
// CR or LF would split the header), keeps the default rather than reaching the wire.
fn http_user_agent(setting: Option<&str>) -> String {
    setting
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.bytes().all(|b| (b' '..=b'~').contains(&b)))
        .map_or_else(default_user_agent, str::to_string)
}

/// What one HTTP exchange brings back: the status, the headers and the body.
type Exchanged = (u16, Vec<(String, String)>, Vec<u8>);

impl UreqTransport {
    /// Keep the endpoint collector and native reader on the same configured budget.
    fn into_space(self) -> impl Space {
        let max_response_bytes = self.max_response_bytes;
        ikigai_http::space_with(Arc::new(self), max_response_bytes)
    }

    /// One blocking exchange: the method as its token, the URL, the headers and the body
    /// out; the status, headers and body back. The `HttpTransport` impl below is the one
    /// caller; it carries these into the structs ikigai-http, ikigai-llm and ikigai-meeting
    /// share.
    fn exchange(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Exchanged> {
        // The HttpTransport contract (ikigai-http ≥ 0.1.7) forbids following
        // redirects here: the ENDPOINT follows them, re-running the net-capability
        // ACL against every hop — an auto-following agent would let a granted
        // host 302 the request to an ungranted one. `redirects(0)` returns the
        // 3xx as-is.
        // No wait is unbounded: connecting, and every read or write on the socket, gives up
        // after `timeout`, and ureq reports that as an io `TimedOut`.
        let agent = ureq::builder()
            .redirects(0)
            .user_agent(&self.user_agent)
            .timeout_connect(self.timeout)
            .timeout_read(self.timeout)
            .timeout_write(self.timeout)
            .build();
        let mut req = agent.request(method, url);
        for (name, value) in headers {
            req = req.set(name, value);
        }
        let outcome = if body.is_empty() {
            req.call()
        } else {
            req.send_bytes(body)
        };
        // A 4xx/5xx is still a response (with a body), not a transport failure.
        let resp = match outcome {
            Ok(resp) => resp,
            Err(ureq::Error::Status(_, resp)) => resp,
            Err(e) => {
                let detail = e.to_string();
                if timed_out(&e) {
                    return Err(Error::Timeout(detail));
                }
                return Err(ikigai_http::status::transport_error(&detail, url, &detail));
            }
        };
        let status = resp.status();
        let response_headers = resp
            .headers_names()
            .into_iter()
            .filter_map(|name| resp.header(&name).map(|v| (name.clone(), v.to_string())))
            .collect();
        // A HEAD response carries headers only — no body to read.
        let response_body = if method == "HEAD" {
            Vec::new()
        } else {
            read_http_body(resp.into_reader(), self.max_response_bytes).map_err(
                |error| match error {
                    Error::OverBudget { .. } | Error::Timeout(_) => error,
                    other => {
                        let detail = other.to_string();
                        ikigai_http::status::transport_error(&detail, url, &detail)
                    }
                },
            )?
        };
        Ok((status, response_headers, response_body))
    }
}

/// Whether a ureq failure is one of the transport's own timeouts, by the io error beneath it
/// rather than by its wording.
fn timed_out(error: &ureq::Error) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        {
            return true;
        }
        source = cause.source();
    }
    false
}

/// Bound the decoded body, regardless of Content-Length or transfer encoding. Reading
/// one extra byte distinguishes EOF at the bound from excess; excess is never returned
/// as a successful, truncated representation. No allocation uses an origin's length.
fn read_http_body(mut reader: impl std::io::Read, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut body = Vec::new();
    reader
        .by_ref()
        .take(limit as u64)
        .read_to_end(&mut body)
        .map_err(body_read_error)?;
    let mut extra = [0];
    loop {
        match reader.read(&mut extra) {
            Ok(0) => return Ok(body),
            Ok(_) => {
                return Err(Error::OverBudget {
                    detail: format!("HTTP response body exceeds the {limit}-byte limit"),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(body_read_error(e)),
        }
    }
}

/// A body that stops arriving is a `Timeout`, and the bytes read so far are dropped with it.
fn body_read_error(e: std::io::Error) -> Error {
    let detail = format!("reading response body: {e}");
    if e.kind() == std::io::ErrorKind::TimedOut {
        Error::Timeout(detail)
    } else {
        Error::Unavailable(detail)
    }
}

#[async_trait::async_trait]
impl ikigai_http::HttpTransport for UreqTransport {
    async fn send(
        &self,
        request: ikigai_http::HttpRequest,
    ) -> std::result::Result<ikigai_http::HttpResponse, String> {
        let (status, headers, body) = match self.exchange(
            request.method.as_str(),
            &request.url,
            &request.headers,
            &request.body,
        ) {
            Ok(response) => response,
            // HttpTransport 0.3 can only return String errors, which its callers classify
            // as transient network faults. Carry a local budget refusal through their
            // shared 413 -> OverBudget status table instead. Discard ALL origin headers
            // and bytes (including redirects, cache directives and partial body data).
            Err(Error::OverBudget { detail }) => (
                413,
                vec![
                    ("content-type".into(), "text/plain; charset=utf-8".into()),
                    (
                        "x-ikigai-local-refusal".into(),
                        "response-body-budget".into(),
                    ),
                ],
                detail.into_bytes(),
            ),
            Err(error) => return Err(error.to_string()),
        };
        // ikigai-http 0.4 takes an `HttpBody`. This transport still reads the body itself, inside
        // its own `http.max_response_bytes` bound, so the buffer it hands over is never unbounded;
        // the HTTP space collects it under the same configured limit.
        Ok(ikigai_http::HttpResponse {
            status,
            headers,
            body: body.into(),
        })
    }
}

/// The HTTP-client module space (`urn:http:get`…`urn:http:delete`) on the native
/// transport — mounted only on the *local* kernel for now, alongside the personal
/// space, since outbound HTTP from a wire-served kernel awaits capability-on-the-wire.
///
/// Since ikigai-http 0.2 this is core's `Alias` overlay over the six bindings, so the
/// deprecated `urn:httpGet`…`urn:httpDelete` IRIs still resolve, to the same cache entry
/// and dependency as the new names, until ikigai-http 0.3 removes them.
fn http_space() -> impl Space {
    UreqTransport::default().into_space()
}

/// The LLM module (`urn:llm:ask` + `urn:llm:<provider>:ask`) on the native ureq
/// transport, defaulting to a local Ollama. Named provider keys are read through
/// [`HostSecrets`] on the host's authority; callers need the provider's
/// `urn:cap:llm:use:<provider>` scope, never raw-secret read access.
///
/// Its transport waits at least [`LLM_HTTP_TIMEOUT_FLOOR`]: a non-streamed answer arrives in
/// one piece after the whole generation, so the 30 s `http.timeout` default would refuse a
/// legitimate one (the booking handler's `urn:llm:ask` path has taken 37 s). A longer
/// `http.timeout` raises it.
fn llm_space() -> EndpointSpace {
    let mut transport = UreqTransport::default();
    transport.timeout = transport.timeout.max(LLM_HTTP_TIMEOUT_FLOOR);
    ikigai_llm::space_with_secrets(
        Arc::new(transport),
        Arc::new(HostSecrets(secrets::routing())),
        llm_registry(),
    )
}

/// The least the LLM transport waits: the 300 s default of `lisp.timeout`, the governor its
/// slowest caller (a stored handler) already runs under.
const LLM_HTTP_TIMEOUT_FLOOR: std::time::Duration = std::time::Duration::from_secs(300);

/// The meeting module (`urn:meeting:schedule` + `urn:meeting:zoom:schedule`) on the native ureq
/// transport. Reads the Zoom Server-to-Server OAuth credentials from the keystore through a
/// [`HostSecrets`] reader (the same stores the `urn:secret:*` space uses), so the crate
/// links neither an HTTP client nor the keystore. Embedded-root only (not served over the wire),
/// alongside the secret/sign/encrypt family.
fn meeting_space() -> EndpointSpace {
    ikigai_meeting::space(
        Arc::new(UreqTransport::default()),
        Arc::new(HostSecrets(secrets::routing())),
        ikigai_meeting::ZoomConfig::default(),
    )
}

/// An endpoint's summary, positional inputs by verb, and the group pipe slots among them.
type DescribedEndpoint = (
    String,
    Vec<(String, Vec<String>)>,
    std::collections::BTreeMap<String, Vec<String>>,
);

/// One endpoint, as the alias generator needs it: the IRI you resolve, a name, and the
/// arguments each verb declares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AliasTarget {
    /// The RESOLVABLE IRI — from the space entry, not the catalog. The catalog names
    /// endpoints by a skolem IRI (`urn:ikigai:endpoint:toUpper`), which is a description,
    /// not an address; `urn:iki:fn:toUpper` is what you can actually call.
    iri: String,
    summary: String,
    /// (verb, positional inputs: required inputs followed by group pipe slots).
    actions: Vec<(String, Vec<String>)>,
    /// Pipe slots can be omitted to name another member of their group.
    group_pipes: std::collections::BTreeMap<String, Vec<String>>,
}

/// Reading the manifold IS inspection, so the alias generator needs the same grant
/// `urn:kernel:actions` and `urn:kernel:catalog` do. DECLARED, not merely enforced by the
/// inner resolutions: an action that enforces a cap it does not declare makes the manifold
/// over-offer, and the denial then surfaces from a nested call instead of the door.
const CAP_KERNEL_INSPECT: &str = "urn:cap:kernel:inspect";

/// `urn:lisp:aliases` — the manifold projected as callable Lisp.
///
/// Named verbs instead of URIs: `(fn-toUpper "hi")` rather than
/// `source urn:iki:fn:toUpper in=hi`. GENERATED, never hand-written — every endpoint already
/// declares its ArgSpecs, and the same projection that turns the manifold into MCP tools
/// turns it into functions. So the alias surface cannot drift from what the server accepts
/// (the property that makes a booking form build itself from `?description`), and a new
/// endpoint gets a verb for free. Hand-maintained aliases would rot in a week.
struct LispAliases;

#[async_trait::async_trait]
impl Endpoint for LispAliases {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let prefix = inv.optional_str("prefix")?.unwrap_or("");
        let face = optional_face(inv, "text/x-scheme", "text/x-emacs-lisp")?;
        // THE MANIFOLD, not the raw catalog: `urn:kernel:actions` is already narrowed to
        // what THIS capability may invoke, already carries the RESOLVABLE IRI
        // (`ik:endpoint <urn:iki:fn:toUpper>`, not the skolem description IRI), and already
        // omits templates. So capability filtering is not a filter bolted on here — it is
        // the surface the kernel says you have. A scoped session gets a smaller prelude,
        // not a full one that fails at call time.
        let mut request = Request::new(
            Verb::Source,
            Iri::parse("urn:kernel:actions").expect("a constant IRI"),
        );
        request = request.with_arg("as", ArgRef::Inline(b"text/turtle".to_vec()));
        let manifold = inv.issue(request).await?;
        let candidates = parse_action_matches(&String::from_utf8_lossy(&manifold.bytes));
        // The catalog supplies summaries, required inputs, and group pipe slots, which
        // become positional parameters rather than riding in `rest`.
        let catalog = inv
            .issue(Request::new(
                Verb::Source,
                Iri::parse("urn:kernel:catalog").expect("a constant IRI"),
            ))
            .await?;
        let described = catalog_descriptions(&String::from_utf8_lossy(&catalog.bytes));
        let targets = alias_targets(&candidates, &described);
        // Two representations of the same projection, one for each Lisp.
        let body = if face == "text/x-emacs-lisp" {
            aliases_elisp(&targets, prefix)
        } else {
            aliases_scheme(&targets, prefix)
        };
        Ok(Representation::new(ReprType::new(face), body.into_bytes()))
    }

    fn name(&self) -> &str {
        "lisp-aliases"
    }

    fn describe(&self) -> Description {
        Description::new("lisp-aliases")
            .summary(
                "this kernel's resources as callable Lisp definitions, generated from the manifold",
            )
            .verb(Verb::Source)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("the alias prelude — one definition per resolvable endpoint")
                    .input(
                        ArgSpec::new("as")
                            .optional()
                            .class(XSD_STRING)
                            .one_of(["text/x-scheme", "text/x-emacs-lisp"])
                            .default_value("text/x-scheme")
                            .summary("which lisp to emit (default Scheme, for urn:lisp:eval)"),
                    )
                    .input(
                        ArgSpec::new("prefix")
                            .optional()
                            // An IRI PREFIX, not an IRI: `urn:iki:fn:` is not itself a
                            // well-formed absolute IRI reference, so `xsd:anyURI` would be
                            // false of every value this accepts.
                            .class(XSD_STRING)
                            .summary(
                                "only endpoints whose IRI starts with this (e.g. \
                                 `urn:iki:fn:`), for a prelude scoped to one family",
                            ),
                    )
                    // Both dialects `as=` offers: the prelude is emitted as one or the
                    // other and nothing else. Declared on the ACTION, which is what
                    // `action_specs()` hands a consumer — a flat `.output()` beside an
                    // explicit `.action()` is discarded.
                    .output("text/x-scheme")
                    .output("text/x-emacs-lisp")
                    .requires(CAP_KERNEL_INSPECT),
            )
    }
}

/// Join the capability-scoped manifold (which knows WHAT MAY BE CALLED and its resolvable
/// IRI) with the catalog (which knows the arguments), on the endpoint's id.
///
/// The id comes from the match's `ik:contract`
/// (`urn:ikigai:contract:{id}:{verb}:b3:{hex}`), parsed by core. Until core 0.1.91 it was
/// read out of the match's own subject, `urn:ikigai:endpoint:{id}:action:{verb}`; that
/// subject is now `urn:ikigai:match:{verb}:{door}` and names no id, and parsing it as the
/// old shape matched NOTHING, so every action was skipped and the prelude came back empty
/// without an error (ledger #948).
fn alias_targets(
    candidates: &[SelectCandidate],
    described: &std::collections::BTreeMap<String, DescribedEndpoint>,
) -> Vec<AliasTarget> {
    use std::collections::BTreeMap;
    let mut by_iri: BTreeMap<String, AliasTarget> = BTreeMap::new();
    for candidate in candidates {
        // A family is not a callable: a template IRI has nothing sensible to pass. The
        // manifold does not currently surface them; belt and braces, since one appearing
        // would otherwise emit a verb nobody can call.
        if candidate.endpoint.contains('{') || candidate.endpoint.is_empty() {
            continue;
        }
        // A match whose contract does not parse is still an AUTHORIZED action: it gets an
        // argument-less verb below, like an undescribed one, rather than being dropped.
        // Dropping is how a manifold shape this parser did not know about once emptied the
        // whole prelude with no error.
        let id = ikigai_core::parse_contract_iri(&candidate.contract).map(|(id, _, _)| id);
        let (summary, actions, group_pipes) = match id.and_then(|id| described.get(&id)) {
            Some(described) => described.clone(),
            // Described nowhere: still callable, just undocumented and with no declared
            // inputs — emit it argument-less rather than dropping an authorized action.
            None => (String::new(), Vec::new(), Default::default()),
        };
        let required = actions
            .iter()
            .find(|(verb, _)| *verb == candidate.verb)
            .map(|(_, required)| required.clone())
            .unwrap_or_default();
        let entry = by_iri
            .entry(candidate.endpoint.clone())
            .or_insert_with(|| AliasTarget {
                iri: candidate.endpoint.clone(),
                summary,
                actions: Vec::new(),
                group_pipes,
            });
        entry.actions.push((candidate.verb.clone(), required));
    }
    let mut targets: Vec<AliasTarget> = by_iri.into_values().collect();
    for target in &mut targets {
        target.actions.sort();
        target.actions.dedup();
    }
    // Deterministic output: a prelude that reorders itself between runs is an unreadable
    // diff, and these get committed.
    targets.sort_by(|a, b| a.iri.cmp(&b.iri));
    targets
}

/// Parse the catalog's Turtle into summaries, positional inputs and group pipe slots by verb.
///
/// Two shapes have to survive here. Inputs may be SKOLEMIZED
/// (`<…endpoint:toUpper:input:in>`) or BLANK (`ik:input [ ik:inputName "in" ; … ]`), so
/// subjects are keyed as strings either way rather than filtering to named nodes — doing
/// the latter silently produced zero arguments for every endpoint. Per-verb `ik:Action`
/// nodes are used when present; older catalogs fall back to the endpoint's flat contract.
fn catalog_descriptions(turtle: &str) -> std::collections::BTreeMap<String, DescribedEndpoint> {
    use std::collections::BTreeMap;
    const IK: &str = "https://ikigai-rs.dev/ns#";

    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    let mut summaries: BTreeMap<String, String> = BTreeMap::new();
    let mut verbs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut inputs_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut input_name: BTreeMap<String, String> = BTreeMap::new();
    let mut input_required: BTreeMap<String, bool> = BTreeMap::new();
    let mut input_source: BTreeMap<String, String> = BTreeMap::new();
    let mut actions_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut groups_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut members_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pipes: BTreeMap<String, String> = BTreeMap::new();
    let mut kinds: BTreeMap<String, String> = BTreeMap::new();

    // Blank and named subjects alike, as a plain key.
    let key = |t: &oxrdf::NamedOrBlankNode| match t {
        oxrdf::NamedOrBlankNode::NamedNode(n) => n.as_str().to_string(),
        oxrdf::NamedOrBlankNode::BlankNode(b) => format!("_:{}", b.as_str()),
    };
    let obj_key = |t: &oxrdf::Term| match t {
        oxrdf::Term::NamedNode(n) => Some(n.as_str().to_string()),
        oxrdf::Term::BlankNode(b) => Some(format!("_:{}", b.as_str())),
        _ => None,
    };

    for quad in
        oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle).for_slice(turtle.as_bytes())
    {
        let Ok(quad) = quad else { continue };
        let subject = key(&quad.subject);
        let pred = quad.predicate.as_str().to_string();
        if let oxrdf::Term::Literal(l) = &quad.object {
            let value = l.value().to_string();
            match pred.strip_prefix(IK) {
                Some("id") => {
                    ids.insert(subject, value);
                }
                Some("summary") => {
                    summaries.entry(subject).or_insert(value);
                }
                Some("verb") => verbs.entry(subject).or_default().push(value),
                Some("source") => {
                    input_source.insert(subject, value);
                }
                Some("groupKind") => {
                    kinds.insert(subject, value);
                }
                Some("inputName") => {
                    input_name.insert(subject, value);
                }
                Some("required") => {
                    input_required.insert(subject, value == "true");
                }
                _ => {}
            }
        } else if let Some(object) = obj_key(&quad.object) {
            match pred.strip_prefix(IK) {
                Some("input") => inputs_of.entry(subject).or_default().push(object),
                Some("action") => actions_of.entry(subject).or_default().push(object),
                Some("group") => groups_of.entry(subject).or_default().push(object),
                Some("member") => members_of.entry(subject).or_default().push(object),
                Some("pipe") => {
                    pipes.insert(subject, object);
                }
                _ => {}
            }
        }
    }

    let mut out = BTreeMap::new();
    for (endpoint, id) in ids {
        let summary = summaries.get(&endpoint).cloned().unwrap_or_default();
        let mut actions = Vec::new();
        let mut group_pipes = BTreeMap::new();
        let mut flat_required = Vec::new();
        for input in inputs_of.get(&endpoint).into_iter().flatten() {
            if input_required.get(input).copied().unwrap_or(false) {
                if let Some(name) = input_name.get(input) {
                    if !flat_required.contains(name) {
                        flat_required.push(name.clone());
                    }
                }
            }
        }
        // Modern catalogs carry normalized per-action contracts. Older catalogs have only
        // the flat endpoint view; retain that fallback for them.
        let owners = actions_of
            .get(&endpoint)
            .filter(|a| !a.is_empty())
            .cloned()
            .unwrap_or_else(|| vec![endpoint.clone()]);
        for owner in owners {
            let mut required = Vec::new();
            for input in inputs_of.get(&owner).into_iter().flatten() {
                if input_required.get(input).copied().unwrap_or(false)
                    && input_source
                        .get(input)
                        .is_none_or(|source| source == "argument")
                {
                    if let Some(name) = input_name.get(input) {
                        if !required.contains(name) {
                            required.push(name.clone());
                        }
                    }
                }
            }
            let mut spec = ActionSpec::new(Verb::Source);
            for group in groups_of.get(&owner).into_iter().flatten() {
                let members: Vec<String> = members_of
                    .get(group)
                    .into_iter()
                    .flatten()
                    .filter_map(|node| input_name.get(node).cloned())
                    .collect();
                let mut parsed = match kinds.get(group).map(String::as_str) {
                    Some("exactly-one") => ikigai_core::InputGroup::exactly_one(members),
                    Some("at-least-one") => ikigai_core::InputGroup::at_least_one(members),
                    Some("at-most-one") => ikigai_core::InputGroup::at_most_one(members),
                    _ => continue,
                };
                if let Some(pipe) = pipes.get(group).and_then(|node| input_name.get(node)) {
                    parsed = parsed.pipe(pipe);
                }
                spec = spec.group(parsed);
            }
            let named: Vec<&str> = required.iter().map(String::as_str).collect();
            let slots: Vec<String> = spec
                .pipe_slots(&named)
                .into_iter()
                .filter(|slot| !required.iter().any(|r| r == slot))
                .map(str::to_string)
                .collect();
            if slots.is_empty() {
                // Preserve the pre-group projection for actions with no pipe slot.
                required = flat_required.clone();
            } else {
                required.extend(slots.iter().cloned());
            }
            for verb in verbs.get(&owner).into_iter().flatten() {
                if verb == "Meta" || actions.iter().any(|(v, _)| v == verb) {
                    continue;
                }
                actions.push((verb.clone(), required.clone()));
                group_pipes.insert(verb.clone(), slots.clone());
            }
        }
        if !actions.is_empty() {
            out.insert(id, (summary, actions, group_pipes));
        }
    }
    out
}

/// Scheme identifiers a generated binder OR definition must not shadow.
///
/// Two families, both of which produced real breakage: SYNTACTIC KEYWORDS — `urn:iki:fn:conditional`
/// declares an argument literally named `if`, and `(define (fn-conditional if …) …)` fails to
/// parse — and the identifiers the generated BODY itself uses, which a parameter of the same
/// name would shadow out from under it. The wire name is unaffected: only the binder is
/// renamed, so `"if"` still travels as `"if"`.
const SCHEME_RESERVED: &[&str] = &[
    // R7RS syntactic keywords
    "and",
    "begin",
    "case",
    "cond",
    "define",
    "define-syntax",
    "delay",
    "do",
    "else",
    "if",
    "lambda",
    "let",
    "let*",
    "letrec",
    "letrec*",
    "or",
    "quasiquote",
    "quote",
    "set!",
    "syntax-rules",
    "unless",
    "unquote",
    "when",
    // used by the generated body — shadowing these breaks the call itself
    "apply",
    "cons",
    "invoke",
    "rest",
];

/// Names the Steel PRELUDE defines that a generated *definition* must not take over.
///
/// Kept apart from [`SCHEME_RESERVED`] because the two hazards live in different scopes,
/// and collapsing them would be wrong in both directions. A binder is lexical to one
/// body — and that body calls `%verb-args`, not `source` — so an argument named `source`
/// shadows nothing that matters and is left alone. A `define` is global and permanent:
/// `urn:source` would REPLACE the prelude's `(source iri . rest)` for every later
/// expression in the session, including hand-written ones. Same mechanism, two sets.
const SCHEME_PRELUDE: &[&str] = &["source", "sink", "exists", "delete"];

/// The one charset every generated lisp identifier passes through — a WHITELIST, because
/// a blacklist can only exclude the characters whoever wrote it thought of, and this
/// function's output is `load`ed by the user's Emacs.
///
/// ASCII, deliberately: an R7RS `<identifier>` is ASCII-only (anything else needs
/// `|vertical bars|`), and elisp symbols are a superset — so the ASCII intersection is
/// legal in both target lisps and needs no per-face charset.
fn ident_chars(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Whether `s` is a legal R7RS `<identifier>` — the grammar Steel READS this back in.
///
/// ★ Filtering the INPUT does not prove the OUTPUT parses. That is the lesson core #99
/// paid for in the RDF projection (percent-encoding produced a legal `IRIREF` that was
/// not a legal IRI, and `oxttl` then rejected the whole document); the same shape applies
/// here, because one unreadable `define` fails the whole prelude, not one alias. So the
/// generator checks its result against the target grammar and emits nothing it cannot
/// certify — see [`aliases_scheme`].
///
/// The cases that actually bite after [`ident_chars`]: a leading digit (`urn:3d:render`
/// → `3d-render`, which reads as a NUMBER), and the peculiar-identifier rule that makes
/// `-foo` legal but `-3d` not.
fn is_scheme_identifier(s: &str) -> bool {
    fn initial(c: char) -> bool {
        c.is_ascii_alphabetic() || "!$%&*/:<=>?^_~".contains(c)
    }
    fn subsequent(c: char) -> bool {
        initial(c) || c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | '@')
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if initial(first) {
        return chars.all(subsequent);
    }
    // <peculiar identifier>: an explicit sign alone, or followed by a <sign subsequent>.
    // The leading-dot forms are legal Scheme and never generated here, so they are not
    // accepted — a generator may be stricter than its reader, never looser.
    if matches!(first, '+' | '-') {
        let Some(second) = chars.next() else {
            return true;
        };
        return (initial(second) || matches!(second, '+' | '-' | '@')) && chars.all(subsequent);
    }
    false
}

/// Whether `s` reads back as a plain elisp SYMBOL, with no escaping required.
///
/// Conservative on purpose: it accepts a strict subset of what elisp's reader would take.
/// The asymmetry is the point — a false reject costs one shortcut (the resource is still
/// reachable through `ikigai-invoke`), a false accept writes a broken form into a file
/// `ikigai-refresh-aliases` hands to `load`, which breaks the user's whole Emacs session.
fn is_elisp_symbol(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let constituent = |c: char| c.is_ascii_alphanumeric() || "-+*/_~!@$%^&=:<>?".contains(c);
    if !constituent(first) || !chars.all(constituent) {
        return false;
    }
    // A token the reader would take for a number or a character literal is not a symbol.
    !first.is_ascii_digit() && first != '?'
}

/// A parameter name that is safe to bind. `if` → `if*`.
fn safe_param(name: &str) -> String {
    let clean = ident_chars(name);
    if SCHEME_RESERVED.contains(&clean.as_str()) || clean.is_empty() {
        format!("{clean}*")
    } else {
        clean
    }
}

/// `urn:iki:fn:toUpper` + Source → `fn-toUpper`; a Sink gets the Scheme mutation `!`.
///
/// ## ★ Why `urn:iki:` is stripped as well as `urn:`
///
/// The mechanical derivation would give `iki-fn-toUpper`. It does not, and the reason is
/// not ergonomics (though `(fn-toUpper "hi")` is plainly better than
/// `(iki-fn-toUpper "hi")`): it is that **`iki` is the new `urn`**. The consolidation moves
/// all 98 namespaces under one prefix, so once it finishes `iki-` is on the front of every
/// alias in the prelude and distinguishes nothing — the same reason `urn:` was already
/// stripped.
///
/// The load-bearing half is what happens DURING the consolidation. A resource keeps its old
/// IRI working through [`alias_table`]; a Scheme identifier has no such table. Deriving the
/// alias from the un-stripped IRI would rename every verb in the prelude on the day its
/// namespace migrates — `llm-ask` → `iki-llm-ask`, `repo-list` → `iki-repo-list` — 96 times,
/// each one silently breaking every `.scm` that named it, with nothing to alias it back.
/// Stripping makes the whole migration invisible to the prelude.
///
/// ⚠ The cost, stated: `urn:fn:toUpper` and `urn:iki:fn:toUpper` now collide on
/// `fn-toUpper`, and two `define`s of one name means the last silently wins. They cannot
/// meet here — the prelude is projected from `urn:kernel:actions`, and the catalog
/// advertises only the CANONICAL name (core's alias decision 4), so a migrated namespace
/// appears exactly once. That is a property of the catalog, not of this function, which is
/// why it is written down.
/// ## ★ Why this is a whitelist, and why the guard runs on the DECORATED name
///
/// It used to replace exactly `:`, `/`, `.` and space and pass everything else through
/// raw — a blacklist, thirty lines below [`safe_param`], which is a whitelist. One file,
/// one purpose, opposite strategies, and the unsafe one names the function. An IRI
/// carrying `(`, `"` or `;` produced a syntactically broken `defun`, and
/// `ikigai-refresh-aliases` `load`s that file: the blast radius was the user's Emacs
/// session, not one call. It shares [`ident_chars`] with [`safe_param`] now.
///
/// The reserved check runs AFTER the verb decoration, because the decoration is what
/// decides: `urn:if` + Source is the bare `if` and must become `if*`, while `urn:if` +
/// Sink is `if!`, which shadows nothing and is left exactly as it reads.
fn alias_name(iri: &str, verb: &str) -> String {
    let stem = ident_chars(
        iri.strip_prefix("urn:iki:")
            .or_else(|| iri.strip_prefix("urn:"))
            .unwrap_or(iri),
    );
    let name = match verb {
        "Sink" => format!("{stem}!"),
        "Delete" => format!("{stem}-delete!"),
        "Exists" => format!("{stem}?"),
        _ => stem,
    };
    if SCHEME_RESERVED.contains(&name.as_str()) || SCHEME_PRELUDE.contains(&name.as_str()) {
        format!("{name}*")
    } else {
        name
    }
}

/// The verbs an alias may be generated for. `Meta` is every endpoint's self-description
/// and is filtered upstream; anything else is not a kernel verb at all.
///
/// This is a check on a different axis from the name projections, and it is here because
/// the verb is not only interpolated into a string — the elisp face emits it as a quoted
/// SYMBOL (`(apply #'ikigai-invoke 'source …)`), where escaping is not even the right
/// tool. The value arrives as an `ik:verb` literal from the manifold, which for a mounted
/// peer means it arrives over the wire, so an unrecognized one is refused rather than
/// written into a file Emacs will `load`.
const ALIAS_VERBS: &[&str] = &["Source", "Sink", "Exists", "Delete"];

/// Escape a value for a lisp STRING LITERAL. Scheme and elisp agree on both escapes.
///
/// ★ THE FIFTH PROJECTION, and it was invisible until Steel itself read the output back.
/// The four everyone counted are all NAMES; this one is the IRI and the wire argument
/// names, which are interpolated verbatim into the generated body — `(%verb-args "sink"
/// "urn:demo:a"b" args)`. A name projection sanitizes because a name has a grammar; a
/// string literal has a grammar too, and nothing was enforcing it. A quote in the value
/// closes the string and everything after it is read as code.
///
/// It is also the reason the whitelist alone was never going to be enough: the name
/// carried a hostile IRI safely and the SAME IRI, three tokens later, ended the string.
/// Only reading the emitted file back in the target grammar finds that.
fn lisp_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Flatten a value into something that cannot escape a `;;` COMMENT. A newline would put
/// the remainder of the text on a live code line.
fn lisp_comment(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

/// Why a generated definition must not be emitted, or `None` if it is safe to write.
///
/// `legal` is the target grammar's own reader test — [`is_scheme_identifier`] or
/// [`is_elisp_symbol`]. Three refusals, and the third is not a syntax problem at all:
/// two DIFFERENT IRIs projecting to one name is a silent last-wins redefinition, the
/// same non-injectivity the MCP tool-name projection carries. A name is an identity, so
/// two of them under one spelling is a defect that must surface rather than merge.
fn unemittable(
    name: &str,
    binders: &[String],
    defined: &[String],
    legal: fn(&str) -> bool,
) -> Option<String> {
    if !legal(name) {
        return Some(format!("`{name}` does not read back as an identifier"));
    }
    if let Some(bad) = binders.iter().find(|b| !legal(b)) {
        return Some(format!(
            "argument binder `{bad}` does not read back as an identifier"
        ));
    }
    if defined.contains(&name.to_string()) {
        return Some(format!(
            "`{name}` is already defined above — two IRIs, one name"
        ));
    }
    None
}

/// A refused alias is a COMMENT, never a gap.
///
/// The shortcut is all that is lost: `reach` names the generic call that still resolves
/// the resource, so the manifold stays whole. The trade is the whole point — one form
/// that does not read takes the ENTIRE generated file down with it (`load` in Emacs,
/// one prelude eval in Steel), exactly as one bad IRIREF took down a whole Turtle
/// document in core #99.
fn skip_note(iri: &str, verb: &str, reason: &str, reach: &str) -> String {
    format!(
        ";; SKIPPED {} ({verb}): {reason}.\n;; Still reachable as {}.\n\n",
        lisp_comment(iri),
        lisp_comment(reach)
    )
}

/// Emit the prelude. Pure, so the shape is testable without a kernel.
fn aliases_scheme(targets: &[AliasTarget], prefix: &str) -> String {
    let mut out = String::from(
        ";; GENERATED from this kernel's manifold — do not edit.\n\
         ;; Every definition here comes from an endpoint's own declared arguments, so this\n\
         ;; surface cannot drift from what the kernel accepts. Regenerate with\n\
         ;; `source urn:lisp:aliases`.\n\n",
    );
    let mut emitted = 0;
    let mut skipped = 0;
    let mut defined: Vec<String> = Vec::new();
    for target in targets {
        if !prefix.is_empty() && !target.iri.starts_with(prefix) {
            continue;
        }
        for (verb, required) in &target.actions {
            let name = alias_name(&target.iri, verb);
            let binders: Vec<String> = required.iter().map(|r| safe_param(r)).collect();
            // ★ CERTIFY THE OUTPUT, not the input. `alias_name` filters characters, which
            // proves nothing about whether the result reads as an identifier — a stem
            // beginning with a digit passes every charset test and is a NUMBER to the
            // reader. Nothing legal is emitted on faith.
            if let Some(reason) = (!ALIAS_VERBS.contains(&verb.as_str()))
                .then(|| format!("`{verb}` is not a kernel verb"))
                .or_else(|| unemittable(&name, &binders, &defined, is_scheme_identifier))
            {
                let reach = format!("({} \"{}\" …)", verb.to_lowercase(), target.iri);
                out.push_str(&skip_note(&target.iri, verb, &reason, &reach));
                skipped += 1;
                continue;
            }
            defined.push(name.clone());
            let params = binders.join(" ");
            // Build the flat name→value list as a CONS CHAIN ending in `rest`, bound with
            // `let` before the call. Three Steel constraints force this exact shape, each
            // found by running it:
            //   * `(apply invoke …)` fails — applying to a PRELUDE-defined variadic across
            //     the clone-per-eval boundary errors with `FreeIdentifier: ##rest2`.
            //   * `(append (list …) rest)` fails the same way; `cons` is fine.
            //   * passing the cons chain DIRECTLY to the native `%verb-args` fails too;
            //     binding it with `let` first materializes it and works.
            // So this calls the fixed-arity primitive with a let-bound list. Less pretty
            // than `(apply invoke …)`, and the only version that actually runs.
            let mut args = "rest".to_string();
            for (wire, binder) in required.iter().zip(&binders).rev() {
                let pair = format!("(cons \"{}\" (cons {binder} {args}))", lisp_string(wire));
                args = if target
                    .group_pipes
                    .get(verb)
                    .is_some_and(|p| p.contains(wire))
                {
                    format!("(if {binder} {pair} {args})")
                } else {
                    pair
                };
            }
            if !target.summary.is_empty() {
                out.push_str(&format!(
                    ";; {}\n",
                    lisp_comment(&first_line(&target.summary))
                ));
            }
            if let Some(pipes) = target.group_pipes.get(verb).filter(|p| !p.is_empty()) {
                out.push_str(&format!(
                    ";; Pass #f for {} to omit it and name another group member in rest.\n",
                    ikigai_fn::escape_markers(&lisp_comment(&pipes.join(", ")))
                ));
            }
            // The trailing `. rest` keeps OPTIONAL arguments reachable — a generated verb
            // is a shortcut for the common call, never a narrowing of the endpoint:
            // `(fn-toUpper "hi" "as" "text/plain")` still works.
            out.push_str(&format!(
                "(define ({name}{}{} . rest)\n  (let ((args {args}))\n    (%verb-args \"{}\" \"{}\" args)))\n\n",
                if params.is_empty() { "" } else { " " },
                params,
                verb.to_lowercase(),
                lisp_string(&target.iri),
            ));
            emitted += 1;
        }
    }
    if emitted == 0 && skipped == 0 {
        out.push_str(";; (no endpoints matched)\n");
    }
    out
}

/// The header of a generated elisp file.
///
/// There is deliberately NO bundled runtime. `ikigai-emacs`'s `ikigai.el` already owns the
/// transport (`--connect` vs embedded `--mount`s), the mount-alias rewriting, the quoting,
/// and the stderr split that keeps cache tags out of stdout — and it defines
/// `ikigai-invoke`, which is exactly the primitive these need. Shipping a second runtime
/// would duplicate all of that AND collide on `ikigai-connect`/`ikigai-program`.
const ELISP_HEADER: &str = ";;; -*- lexical-binding: t -*-\n\
     ;;; Generated from an ikigai kernel's manifold — do not edit.\n\
     ;;;\n\
     ;;; One function per resource this capability may invoke, with the arguments that\n\
     ;;; resource declares. Regenerate with:\n\
     ;;;   ikigai -c 'source urn:lisp:aliases as=text/x-emacs-lisp' < /dev/null\n\
     ;;;\n\
     ;;; Transport, mounts and quoting come from ikigai.el.\n\n\
     (require 'ikigai)\n\n";

/// Emit the elisp face. Same targets, same rules — a different lisp.
fn aliases_elisp(targets: &[AliasTarget], prefix: &str) -> String {
    let mut out = String::from(ELISP_HEADER);
    let mut emitted = 0;
    let mut skipped = 0;
    let mut defined: Vec<String> = Vec::new();
    for target in targets {
        if !prefix.is_empty() && !target.iri.starts_with(prefix) {
            continue;
        }
        for (verb, required) in &target.actions {
            // `ikigai-` namespaces the whole surface. Guarded against the handful of names
            // ikigai.el already owns — `urn:eval:*` would otherwise generate `ikigai-eval`
            // and redefine the function everything else here calls through.
            let stem = alias_name(&target.iri, verb);
            let name = elisp_defun_name(&stem);
            let binders: Vec<String> = required.iter().map(|r| safe_elisp_param(r)).collect();
            // Same certification as the Scheme face, in elisp's grammar — and this is the
            // face with the blast radius: `ikigai-refresh-aliases` writes this file and
            // `load`s it, so an unreadable form breaks the user's Emacs, not one call.
            // The extra empty-stem clause is the one thing the grammar cannot catch here:
            // `ikigai-` alone READS fine, so only the projection knows it names nothing.
            if let Some(reason) = (!ALIAS_VERBS.contains(&verb.as_str()))
                .then(|| format!("`{verb}` is not a kernel verb"))
                .or_else(|| unemittable(&name, &binders, &defined, is_elisp_symbol))
                .or_else(|| {
                    stem.is_empty()
                        .then(|| "the IRI projects to an empty name".to_string())
                })
            {
                let reach = format!(
                    "(ikigai-invoke '{} \"{}\")",
                    verb.to_lowercase(),
                    target.iri
                );
                out.push_str(&skip_note(&target.iri, verb, &reason, &reach));
                skipped += 1;
                continue;
            }
            defined.push(name.clone());
            let params = if binders.is_empty() {
                "&rest args".to_string()
            } else {
                format!("{} &rest args", binders.join(" "))
            };
            let pipes = target.group_pipes.get(verb);
            let mut args_expr = "args".to_string();
            for (wire, binder) in required.iter().zip(&binders).rev() {
                let pair = format!(
                    "(cons \"{}\" (cons {binder} {args_expr}))",
                    lisp_string(wire)
                );
                args_expr = if pipes.is_some_and(|p| p.contains(wire)) {
                    format!("(if {binder} {pair} {args_expr})")
                } else {
                    pair
                };
            }
            let mut doc = if target.summary.is_empty() {
                format!(
                    "Issue {} on `{}'.",
                    verb.to_lowercase(),
                    lisp_string(&target.iri)
                )
            } else {
                lisp_string(&first_line(&target.summary))
            };
            if let Some(pipes) = pipes.filter(|p| !p.is_empty()) {
                doc.push_str(&format!(
                    "\nPass nil for {} to omit it and name another group member in args.",
                    lisp_string(&ikigai_fn::escape_markers(&pipes.join(", ")))
                ));
            }
            let passed = if pipes.is_some_and(|p| !p.is_empty()) {
                format!(" {args_expr}")
            } else {
                let pairs: String = required
                    .iter()
                    .zip(&binders)
                    .map(|(wire, binder)| format!(" \"{}\" {binder}", lisp_string(wire)))
                    .collect();
                format!("{pairs} args")
            };
            out.push_str(&format!(
                "(defun {name} ({params})\n  \"{doc}\"\n  (apply #'ikigai-invoke '{} \"{}\"{passed}))\n\n",
                verb.to_lowercase(),
                lisp_string(&target.iri),
            ));
            emitted += 1;
        }
    }
    if emitted == 0 && skipped == 0 {
        out.push_str(";; (no endpoints matched)\n");
    }
    out.push_str("(provide 'ikigai-aliases)\n");
    out
}

/// Public names `ikigai.el` already defines. A generated defun must not redefine them —
/// `ikigai-eval` in particular is what every alias calls through.
const ELISP_TAKEN: &[&str] = &[
    "ikigai-eval",
    "ikigai-invoke",
    "ikigai-repl",
    "ikigai-eval-dwim",
    "ikigai-schedule-zoom",
    "ikigai-org-schedule-zoom",
    "ikigai-org-email-invite",
];

/// `fn-toUpper` → `ikigai-fn-toUpper`, avoiding names ikigai.el owns.
fn elisp_defun_name(stem: &str) -> String {
    let name = format!("ikigai-{stem}");
    if ELISP_TAKEN.contains(&name.as_str()) {
        format!("{name}-resource")
    } else {
        name
    }
}

/// A parameter name safe to bind in elisp. Unlike Scheme, elisp is a lisp-2, so `if` is a
/// perfectly good VARIABLE name — only the constants cannot be rebound.
fn safe_elisp_param(name: &str) -> String {
    let clean = ident_chars(name);
    if matches!(clean.as_str(), "nil" | "t" | "args") || clean.is_empty() {
        format!("{clean}-value")
    } else {
        clean
    }
}

fn first_line(text: &str) -> String {
    // ESCAPE compose markers. An endpoint's summary can contain one literally —
    // `urn:iki:fn:compose` documents itself with `$a{<iri>}`, `$r{<iri>}` and `$h{<iri>}`,
    // and says "A literal `$` is written `$$`" — and the moment that text lands in a generated
    // comment, composing the prelude tries to expand the EXAMPLE inside its own documentation
    // ("bad IRI in marker `<iri>`"). ikigai-fn's own escape (0.4.1, ledger #646) is built from
    // compose's parser, so a marker letter compose learns later is escaped here without an
    // edit, and composing the result gives back exactly the summary: a `$$` survives as `$$`.
    ikigai_fn::escape_markers(text.lines().next().unwrap_or("").trim())
}

/// How often the daemon refreshes its heartbeat file.
///
/// A minute: frequent enough that a watcher checking every few minutes can call the file
/// stale with confidence, cheap enough to be invisible.
const HEARTBEAT_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Where a host leaves its heartbeat: `~/.ikigai/health/<instance>.txt`.
///
/// A file, because the watcher must not depend on the watched process being alive to
/// answer. The writer daemon serves no socket — its jobs live inside it — so an external
/// checker cannot ask it anything. It can, however, notice that a file stopped changing,
/// which is the one signal a dead process still emits.
fn heartbeat_path() -> Option<std::path::PathBuf> {
    Some(
        ikigai_home()?
            .join("health")
            .join(format!("{}.txt", instance_name())),
    )
}

/// `urn:host:heartbeat` — write this host's health where a watcher can find it.
///
/// Sourcing it returns the same report as `urn:host:health` AND leaves it on disk. Made an
/// endpoint rather than a background thread so the existing time transport can fire it on a
/// schedule like anything else, and so it can be tested and inspected by hand.
struct HostHeartbeat;

#[async_trait::async_trait]
impl Endpoint for HostHeartbeat {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows(CAP_KERNEL_INSPECT) {
            return Err(Error::Denied(
                format!("writing a heartbeat requires `{CAP_KERNEL_INSPECT}`").into(),
            ));
        }
        let jobs = time_registry().health();
        let peers = BROWSER
            .get()
            .and_then(|browser| browser.as_ref().ok())
            .map(|browser| browser.peers())
            .unwrap_or_default();
        let report = health_text(&jobs, &peers, &HealthContext::now());
        let path = heartbeat_path().ok_or_else(|| {
            Error::Endpoint("heartbeat: HOME is not an absolute path".to_string())
        })?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| Error::Endpoint(format!("heartbeat dir: {e}")))?;
        }
        // Write via a temp file + rename: a watcher reading mid-write must never see a
        // half-written report and conclude something is wrong.
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, report.as_bytes())
            .map_err(|e| Error::Endpoint(format!("heartbeat write: {e}")))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| Error::Endpoint(format!("heartbeat rename: {e}")))?;
        Ok(Representation::new(
            ReprType::new("text/plain"),
            report.into_bytes(),
        ))
    }

    fn name(&self) -> &str {
        "host-heartbeat"
    }

    fn describe(&self) -> Description {
        Description::new("host-heartbeat")
            .summary("write this host's health report to ~/.ikigai/health/<instance>.txt")
            .verb(Verb::Source)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("the health report, also left on disk for an external watcher")
                    .output("text/plain")
                    .requires(CAP_KERNEL_INSPECT),
            )
    }
}

/// How many missed cadences before a recurring job is called STALE.
///
/// Three, not one: a single missed tick is noise (a slow resolution, a laptop that slept
/// through one), three in a row is a pattern. The threshold is a MULTIPLE of the job's own
/// declared interval, so nothing has to be configured — a 5-minute derive is stale at 15
/// minutes, a 30-second drain at 90 seconds.
const STALE_CADENCES: u32 = 3;

/// `urn:host:health` — is this HOST doing what it said it would?
///
/// Named for the host, not the kernel, for two reasons. The facts are the host's — its timed
/// jobs, its peers — and the kernel is a resolution engine that has no daemons. And
/// `urn:kernel:*` is intercepted by core as intrinsics before any space sees it, so a
/// binding there would never be reached.
///
/// SELF-STALENESS IS ALARMABLE; PEER ABSENCE IS NOT. "My derive has not run in 16 hours" is
/// wrong wherever the machine is. "plasma is not here" is a laptop that went travelling, and
/// a health check that pages about it is a health check nobody reads. So peers are REPORTED
/// with their presence and never counted against the verdict.
///
/// The one peer condition that IS a fault — announcing but not answering — is distinguishable
/// only because discovery separates Present from Withdrawn/Unknown, and is left to a caller
/// that wants to dial.
struct KernelHealth;

#[async_trait::async_trait]
impl Endpoint for KernelHealth {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows(CAP_KERNEL_INSPECT) {
            return Err(Error::Denied(
                format!("reading kernel health requires `{CAP_KERNEL_INSPECT}`").into(),
            ));
        }
        let face = optional_face(inv, "text/plain", "text/turtle")?;
        let jobs = time_registry().health();
        // Peers only if a browse is ALREADY running: health must not start a background
        // multicast listener as a side effect, and on a machine whose peers are away the
        // honest answer is "not watching" rather than a 1.2s wait for silence.
        let peers = BROWSER
            .get()
            .and_then(|browser| browser.as_ref().ok())
            .map(|browser| browser.peers())
            .unwrap_or_default();

        let context = HealthContext::now();
        let body = if face == "text/turtle" {
            health_turtle(&jobs, &peers, &context)
        } else {
            health_text(&jobs, &peers, &context)
        };
        Ok(Representation::new(ReprType::new(face), body.into_bytes()))
    }

    fn name(&self) -> &str {
        "kernel-health"
    }

    fn describe(&self) -> Description {
        Description::new("kernel-health")
            .summary(
                "whether this kernel's own periodic work is running at the cadence it \
                 declared, plus the peers it can currently hear",
            )
            .verb(Verb::Source)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("ok | stale — judged against each job's OWN declared interval")
                    .input(
                        ArgSpec::new("as")
                            .optional()
                            .class(XSD_STRING)
                            .one_of(["text/plain", "text/turtle"])
                            .default_value("text/plain")
                            .summary("the representation to return (default text/plain)"),
                    )
                    // Both faces `as=` offers. ⚠ Declaring `text/turtle` brings this
                    // endpoint's graph face under the conformance RDF checks, which is the
                    // point: an announced face is one somebody may rely on.
                    .output("text/plain")
                    .output("text/turtle")
                    .requires(CAP_KERNEL_INSPECT),
            )
    }
}

/// The facts a health verdict is judged against besides the jobs themselves. Passed in, not
/// read inside the renderers, so a test can state an uptime without waiting for one.
struct HealthContext {
    /// How long this process has been up, in awake time (see [`process_uptime`]).
    uptime: std::time::Duration,
    /// Whether the job registry could measure machine sleep. When it cannot, a late job
    /// may only have been asleep, and the report says so rather than implying it checked.
    sleep_measured: bool,
    /// Every reactive space in the workspace with what sits in its `error/` stage. Any dead
    /// letter makes the verdict FAILING (ledger #638: every booking dead-lettered for eight
    /// days and the heartbeat said `ok` throughout).
    dead_letters: Vec<ikigai_intray::SpaceDeadLetters>,
    /// The wall clock the dead letters' ages are measured against.
    wall: std::time::SystemTime,
}

impl HealthContext {
    fn now() -> HealthContext {
        HealthContext {
            uptime: process_uptime(),
            sleep_measured: time_registry().measures_sleep(),
            dead_letters: {
                let root = file_root().join("spaces");
                ikigai_intray::dead_letters_of(
                    &root,
                    reported_spaces(&root, space_handler_dir().as_deref()),
                )
            },
            wall: dead_letter_wall_clock(),
        }
    }

    /// How many tuples are dead-lettered across every reactive space.
    fn dead_letter_count(&self) -> usize {
        self.dead_letters.iter().map(|s| s.count).sum()
    }
}

// Native-only, like the rest of the heartbeat: a dead letter's age is measured against a
// FILE's modification time, which is a `SystemTime` from the filesystem, so the comparable
// clock is the wall clock rather than the injected kernel Clock (this context has no kernel).
// A dedicated fn because the call is a trailing expression, and an attribute on an expression
// is not stable.
#[allow(clippy::disallowed_methods)]
fn dead_letter_wall_clock() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

/// A health verdict's word: STALE outranks FAILING, and FAILING is any job failing
/// [`STALE_CADENCES`] runs in a row OR any dead letter in a reactive space.
fn health_verdict(stale: usize, failing: usize, dead_letters: usize) -> &'static str {
    if stale > 0 {
        "STALE"
    } else if failing > 0 || dead_letters > 0 {
        "FAILING"
    } else {
        "ok"
    }
}

/// Collapse a reason onto one line: every run of whitespace, newlines included, becomes one
/// space. A dead letter's `.err` note can span lines, and both the heartbeat and the daemon
/// log are read a line at a time.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The daemon-log line for one dead letter, printed at the moment it happens:
///
/// ```text
/// ikigai: dead letter: space=bookings tuple=<64 hex> reason=<the .err note, on one line>
/// ```
///
/// (prefixed by the usual `YYYY-MM-DD HH:MM:SS` stamp). `space=` and `tuple=` never contain
/// spaces, so everything after `reason=` is the reason.
fn dead_letter_line(space: &str, tuple: &str, reason: &str) -> String {
    format!(
        "ikigai: dead letter: space={space} tuple={tuple} reason={}",
        one_line(reason)
    )
}

/// The heartbeat's reactive-spaces section: one status line per reactive space, and under a
/// FAILING one a ten-space-indented line with the newest dead letter. Empty when the
/// workspace has no reactive spaces.
///
/// The status line's shape is the job line's (`  STATUS  <IRI>  …`), so a watcher keys an
/// episode on status + space IRI exactly as it keys a job on status + job IRI; the count sits
/// after the IRI and the changing evidence (age, tuple, reason) on the continuation line.
fn dead_letter_section(context: &HealthContext) -> String {
    if context.dead_letters.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\nreactive spaces (a dead letter is a tuple its handler could not handle; any one counts against the verdict):\n",
    );
    for space in &context.dead_letters {
        let status = if space.count > 0 { "FAILING" } else { "ok" };
        out.push_str(&format!(
            "  {:<7} {:<34} dead-letters {}\n",
            status,
            format!("urn:space:{}", space.space),
            space.count
        ));
        if let Some(newest) = space.newest.as_ref().filter(|_| space.count > 0) {
            let when = newest
                .at
                .and_then(|at| context.wall.duration_since(at).ok())
                .map(|age| format!("{} ago", fmt_secs(age)))
                .unwrap_or_else(|| "at an unknown time".to_string());
            out.push_str(&format!(
                "          newest {when}  ·  tuple {}  ·  {}\n",
                newest.tuple,
                one_line(&newest.reason)
            ));
        }
    }
    out
}

/// Is a recurring job overdue by more than [`STALE_CADENCES`] of its own interval, counted in
/// AWAKE time?
///
/// The time since its last run has the machine's measured sleep over that window taken off
/// first: a Mac that napped for six minutes did not make its 30-second drain late by six
/// minutes. The bound itself is unchanged — three cadences of awake lateness is stale however
/// much sleep surrounds it. With no sleep evidence nothing is discounted (see
/// [`ikigai_time::SleepClock`]), which is the wall-clock verdict this replaced.
///
/// A job that has NEVER run is not yet stale — it may simply be younger than its first
/// tick; it becomes stale once more than that many intervals of process life have passed.
/// Process uptime is already awake time: `std::time::Instant` reads `CLOCK_UPTIME_RAW` on
/// Darwin and `CLOCK_MONOTONIC` on Linux, neither of which counts suspend.
/// Non-recurring jobs are never stale: they were meant to fire once.
fn job_is_stale(job: &ikigai_time::JobHealth, uptime: std::time::Duration) -> bool {
    if !job.recurring {
        return false;
    }
    // Saturating: `Duration * u32` PANICS on overflow in every profile, and an interval
    // parsing cleanly (`every=5000000000000000h`) made `urn:host:health` panic on every
    // read (ledger #733, finding H4). A limit past `Duration::MAX` is never reached anyway.
    let limit = job.interval.saturating_mul(STALE_CADENCES);
    match job.since_last {
        Some(age) => age.saturating_sub(job.asleep_since_last.unwrap_or_default()) > limit,
        None => uptime > limit,
    }
}

/// Has a job failed [`STALE_CADENCES`] runs in a row? Late and failing are different faults:
/// a job that fires exactly on time and errors every time is not stale, and used to read ok.
fn job_is_failing(job: &ikigai_time::JobHealth) -> bool {
    job.failures_in_a_row >= u64::from(STALE_CADENCES)
}

/// One job's status word. STALE outranks FAILING: a job that has stopped completing runs at
/// all cannot also be judged on how its runs went.
fn job_status(job: &ikigai_time::JobHealth, uptime: std::time::Duration) -> &'static str {
    if job_is_stale(job, uptime) {
        "STALE"
    } else if job_is_failing(job) {
        "FAILING"
    } else {
        "ok"
    }
}

fn health_text(
    jobs: &[ikigai_time::JobHealth],
    peers: &[ikigai_discovery::Peer],
    context: &HealthContext,
) -> String {
    let uptime = context.uptime;
    let stale = jobs.iter().filter(|j| job_is_stale(j, uptime)).count();
    let failing = jobs
        .iter()
        .filter(|j| job_status(j, uptime) == "FAILING")
        .count();
    // The verdict word leads the file, and `health-watch.sh` keys on `^STALE`: that word
    // keeps its meaning, and FAILING is only the verdict when nothing is stale.
    let dead = context.dead_letter_count();
    let verdict = health_verdict(stale, failing, dead);
    let mut out = format!(
        "{verdict}  ·  {} up  ·  {} job(s), {stale} stale, {failing} failing",
        fmt_secs(uptime),
        jobs.len(),
    );
    if dead > 0 {
        let spaces = context.dead_letters.iter().filter(|s| s.count > 0).count();
        out.push_str(&format!(
            "  ·  {dead} dead letter(s) in {spaces} reactive space(s)"
        ));
    }
    out.push('\n');
    if !context.sleep_measured {
        out.push_str(
            "  (sleep not measurable here: lateness includes any time this machine was asleep)\n",
        );
    }
    out.push('\n');
    for job in jobs {
        let age = match job.since_last {
            Some(age) => fmt_secs(age),
            None => "never".to_string(),
        };
        // The column order up to `last` is what health-watch.sh parses; evidence is appended.
        let mut line = format!(
            "  {:<7} {:<34} every {:<7} runs {:<5} last {}",
            job_status(job, uptime),
            job.target,
            fmt_secs(job.interval),
            job.runs,
            age
        );
        if job.runs > 0 {
            let success = job
                .since_last_success
                .map(fmt_secs)
                .unwrap_or_else(|| "never".to_string());
            line.push_str(&format!("  ·  success {success}"));
        }
        if job.failures_in_a_row > 0 {
            line.push_str(&format!("  ·  {} failed in a row", job.failures_in_a_row));
        }
        // The sleep this verdict DISCOUNTED, so a reader can see why a job whose last run
        // was long ago is not called stale.
        if let Some(asleep) = job.asleep_since_last.filter(|a| a.as_secs() > 0) {
            line.push_str(&format!("  ·  asleep {} of that", fmt_secs(asleep)));
        }
        out.push_str(&line);
        out.push('\n');
        // The last thing it SAID, when it failed — a job can run on time and still be
        // doing nothing useful, which is the failure that hid for sixteen hours.
        if job.last_output.starts_with("error") {
            out.push_str(&format!("          {}\n", job.last_output));
        }
    }
    out.push_str(&dead_letter_section(context));
    // Peers are INFORMATION. A travelling laptop is not a fault, so this section never
    // affects the verdict above.
    out.push_str("\npeers (not counted against health — an absent peer is normal):\n");
    if peers.is_empty() {
        out.push_str("  none heard (or no browse running here)\n");
    } else {
        for peer in peers {
            out.push_str(&format!(
                "  {:<12} {:<22} {}\n",
                peer.name,
                peer.socket_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "(no address)".to_string()),
                peer.surface.as_deref().unwrap_or("")
            ));
        }
    }
    out
}

fn health_turtle(
    jobs: &[ikigai_time::JobHealth],
    peers: &[ikigai_discovery::Peer],
    context: &HealthContext,
) -> String {
    let uptime = context.uptime;
    let stale = jobs.iter().filter(|j| job_is_stale(j, uptime)).count();
    let failing = jobs
        .iter()
        .filter(|j| job_status(j, uptime) == "FAILING")
        .count();
    let mut out = String::from(
        "@prefix ik: <https://ikigai-rs.dev/ns#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n",
    );
    out.push_str(&format!(
        "<urn:host:health> a ik:Health ;\n    ik:verdict \"{}\" ;\n    ik:uptimeSeconds {} ;\n    ik:staleJobs {stale} .\n\n",
        // The same verdict as the text face, dead letters included. The per-space counts are
        // on the text face only: this node's undefined-term set is pinned by the conformance
        // suite, and a new term belongs in the vocabulary first.
        health_verdict(stale, failing, context.dead_letter_count()).to_lowercase(),
        uptime.as_secs()
    ));
    // Sleep evidence rides on each JOB (`ik:asleepSeconds`), never as a new term on this
    // node: its undefined-term set is pinned at exactly four by the conformance suite. A job
    // that has run and carries no `ik:asleepSeconds` had no sleep measurement to discount.
    for job in jobs {
        out.push_str(&format!(
            "<urn:host:health:job:{}> a ik:Job ;\n    ik:target <{}> ;\n    ik:intervalSeconds {} ;\n    ik:runs {} ;\n    ik:stale \"{}\"^^xsd:boolean ;\n    ik:failuresInARow {}",
            job.id,
            job.target,
            job.interval.as_secs(),
            job.runs,
            job_is_stale(job, uptime),
            job.failures_in_a_row
        ));
        if let Some(age) = job.since_last {
            out.push_str(&format!(" ;\n    ik:sinceLastSeconds {}", age.as_secs()));
        }
        if let Some(age) = job.since_last_success {
            out.push_str(&format!(
                " ;\n    ik:sinceLastSuccessSeconds {}",
                age.as_secs()
            ));
        }
        if let Some(asleep) = job.asleep_since_last {
            out.push_str(&format!(" ;\n    ik:asleepSeconds {}", asleep.as_secs()));
        }
        out.push_str(" .\n\n");
    }
    for peer in peers {
        // The name was announced on the LAN: escaped, like `peers_turtle`.
        out.push_str(&format!(
            "<{}> a ik:Peer ;\n    ik:peerName {} ;\n    ik:heard \"true\"^^xsd:boolean .\n\n",
            peer_iri(&peer.name),
            turtle_string(&peer.name)
        ));
    }
    out
}

/// `s` as a complete Turtle string literal, quotes included, with every character Turtle
/// requires escaped (`"`, `\\`, and the line breaks). The one helper for text that did not
/// come from this process — an mDNS announcement, a mounted peer's catalog — because a
/// hand-rolled `"{}"` around such text lets it close the literal and write its own triples.
/// The exact output is pinned by `turtle_string_escapes_what_turtle_forbids_raw`.
fn turtle_string(s: &str) -> String {
    // oxrdf's N-Triples serialization of a simple literal is valid Turtle and escapes
    // exactly what the grammar requires.
    oxrdf::Literal::new_simple_literal(s).to_string()
}

/// The skolem IRI `urn:peer:{name}` for an ANNOUNCED peer name, with every byte outside
/// the RFC 3986 unreserved set percent-encoded, so a name carrying `>` or a space cannot
/// end the IRI. An ordinary name (`plasma`, `bug-2`) is unchanged.
fn peer_iri(name: &str) -> String {
    format!("urn:peer:{}", urlencode(name))
}

/// How long this process has been up — the denominator for "has a job that never ran had
/// time to run yet?".
///
/// The clock must be STARTED at kernel construction, not at first read: a `OnceLock`
/// initialized lazily begins when health is first asked, which reported `0s up` on a host
/// that had been running for hours, and would have called every never-run job healthy
/// forever. [`start_uptime_clock`] is called while the kernel is being built.
fn process_uptime() -> std::time::Duration {
    uptime_start().elapsed()
}

// Native-only: the embedded host is a threaded, filesystem-backed process; it is
// the thing a wasm build replaces rather than something wasm compiles. Process
// uptime is measured from a monotonic baseline the injected Clock does not offer.
// The attribute is on the fn because the call is a trailing expression, and an
// attribute on an expression is not stable.
#[allow(clippy::disallowed_methods)]
fn uptime_start() -> std::time::Instant {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *START.get_or_init(std::time::Instant::now)
}

/// Start the uptime clock. Idempotent; called from every kernel constructor.
fn start_uptime_clock() {
    let _ = uptime_start();
}

fn fmt_secs(d: std::time::Duration) -> String {
    let s = d.as_secs();
    if s < 90 {
        format!("{s}s")
    } else if s < 5400 {
        format!("{}m", s / 60)
    } else {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    }
}

/// The capability a peer listing needs. Discovery is local-network reconnaissance — who is
/// out there, and what they claim to serve — so it is gated, not free.
const CAP_NET_DISCOVER: &str = "urn:cap:net:discover";

/// The process's mDNS browse, started ON FIRST USE and then kept.
///
/// Explicitly lazy: a background multicast listener is a daemon-ish thing, and "every
/// process that builds a kernel silently starts one" is the pattern removed from the
/// reactor. Resolving `urn:peer:*` IS the request for it, so starting it there is the
/// honest trigger.
static BROWSER: BrowseSlot = std::sync::OnceLock::new();

/// A browse slot: the started browser, or WHY it could not start. A failure is kept like a
/// success (one start attempt per process), so its cause has to be kept with it, or every
/// later listing can only say that the browse is not running.
type BrowseSlot = std::sync::OnceLock<std::result::Result<ikigai_discovery::Browser, String>>;

/// The browse in `slot`, started with `start` on first use; `true` beside it when THIS call
/// started it (the caller then waits [`FIRST_LISTEN`] for announcements).
fn browse_in(
    slot: &BrowseSlot,
    start: impl FnOnce() -> std::io::Result<ikigai_discovery::Browser>,
) -> Result<(&ikigai_discovery::Browser, bool)> {
    let mut fresh = false;
    let started = slot.get_or_init(|| {
        fresh = true;
        start().map_err(|e| e.to_string())
    });
    match started {
        Ok(browser) => Ok((browser, fresh)),
        Err(cause) => Err(Error::Endpoint(format!(
            "could not start an mDNS browse on this machine: {cause}"
        ))),
    }
}

/// How long the FIRST listing waits for announcements to arrive. Multicast replies are not
/// instant, so a browse started microseconds ago legitimately knows nothing; without this a
/// first call would report an empty network and look like a broken feature. Later calls read
/// the warm cache and return immediately.
const FIRST_LISTEN: std::time::Duration = std::time::Duration::from_millis(1200);

/// `urn:peer:list` — the ikigai kernels announcing themselves on this network.
///
/// Uncacheable: it is live platform state, and the answer changes when a laptop closes.
struct PeerList;

/// Does this machine hold a pinned server certificate for `name`?
///
/// The deployed convention is one directory per peer — `<config home>/quic-<name>/` holds
/// that peer's `server.crt` plus our client identity (plasma has `quic-bug`, bug has
/// `quic-plasma`). Holding one means "I could try": the peer must ALSO trust our client
/// cert, and only a dial proves that. The narrower claim is the one worth reporting.
///
/// This ORACLE and the writer must agree on where the directory is. They did not: the
/// CLI's `quic::dir` resolved the config home through the XDG-honouring spelling while
/// this one hardcoded `$HOME/.config/ikigai`, so on a machine setting `XDG_CONFIG_HOME`
/// a peer whose certificate had just been written still reported as unheld. Both now
/// resolve through [`config::peer_cert_dir_in`](crate::config::peer_cert_dir_in), which
/// also refuses an announced name that is not one path segment (ledger #741).
fn holds_cert_for(name: &str) -> bool {
    crate::config::config_home().is_some_and(|dir| holds_cert_for_in(&dir, name))
}

/// [`holds_cert_for`] under an explicit config home, so it is testable without touching
/// the process environment.
fn holds_cert_for_in(home: &std::path::Path, name: &str) -> bool {
    crate::config::peer_cert_dir_in(home, name).is_some_and(|dir| dir.join("server.crt").exists())
}

#[async_trait::async_trait]
impl Endpoint for PeerList {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows(CAP_NET_DISCOVER) {
            return Err(Error::Denied(
                format!("listing peers requires `{CAP_NET_DISCOVER}`").into(),
            ));
        }
        list_peers(inv, || {
            let (browser, fresh) = browse_in(&BROWSER, ikigai_discovery::Browser::start)?;
            if fresh {
                std::thread::sleep(FIRST_LISTEN);
            }
            let mut peers = browser.peers();
            for peer in &mut peers {
                peer.trusted = holds_cert_for(&peer.name);
            }
            Ok(peers)
        })
    }

    fn name(&self) -> &str {
        "peer-list"
    }

    fn describe(&self) -> Description {
        Description::new("peer-list")
            .summary("the ikigai kernels announcing themselves on this local network")
            .verb(Verb::Source)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("list — who is out there, and what they claim to serve")
                    .input(
                        ArgSpec::new("trusted")
                            .optional()
                            // `yes`/`no`, which is not the `xsd:boolean` lexical space.
                            .class(XSD_STRING)
                            .one_of(["yes", "no"])
                            .summary(
                                "yes = only peers this machine holds a pinned certificate \
                                 for (i.e. could dial)",
                            ),
                    )
                    .input(
                        ArgSpec::new("as")
                            .optional()
                            .class(XSD_STRING)
                            .one_of(["text/plain", "text/turtle"])
                            .default_value("text/plain")
                            .summary("the representation to return (default text/plain)"),
                    )
                    .requires(CAP_NET_DISCOVER),
            )
    }
}

fn list_peers(
    inv: &Invocation<'_>,
    read_peers: impl FnOnce() -> Result<Vec<ikigai_discovery::Peer>>,
) -> Result<Representation> {
    let trusted = match inv.optional_str("trusted")? {
        None | Some("no") => false,
        Some("yes") => true,
        Some(_) => return Err(invalid_argument("trusted", "expected yes or no")),
    };
    let face = optional_face(inv, "text/plain", "text/turtle")?;
    let mut peers = read_peers()?;
    // Unenrolled peers are visible unless the caller asks for only trusted peers.
    // Seeing a peer does not grant permission to dial it.
    if trusted {
        peers.retain(|p| p.trusted);
    }
    let body = if face == "text/turtle" {
        peers_turtle(&peers)
    } else {
        peers_text(&peers)
    };
    // Uncacheable: peers can come and go at any time.
    Ok(Representation::new(ReprType::new(face), body.into_bytes()))
}

fn peers_text(peers: &[ikigai_discovery::Peer]) -> String {
    if peers.is_empty() {
        // An empty network and a browse that has heard nothing YET look identical, and
        // saying so is more honest than an empty list that reads as "nobody is there".
        return "no peers heard announcing on this network\n".to_string();
    }
    peers
        .iter()
        .map(|p| {
            let addr = p
                .socket_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "(no address)".to_string());
            format!(
                "{}  {}  {}  {}\n",
                p.name,
                addr,
                if p.trusted { "trusted" } else { "unenrolled" },
                p.surface.as_deref().unwrap_or("(surface not advertised)")
            )
        })
        .collect()
}

fn peers_turtle(peers: &[ikigai_discovery::Peer]) -> String {
    let mut out = String::from(
        "@prefix ik: <https://ikigai-rs.dev/ns#> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n",
    );
    for p in peers {
        // Skolemized, per the house rule: a stable IRI per peer name, never a blank node.
        // ⚠ Every string below except `trusted` was ANNOUNCED by whatever is on the LAN, so
        // each one goes through `turtle_string`/`peer_iri` — unescaped, a `"` in a TXT
        // record closed the literal and asserted any triple it liked (ledger #733, H5).
        out.push_str(&format!("<{}> a ik:Peer ;\n", peer_iri(&p.name)));
        out.push_str(&format!("    ik:peerName {} ;\n", turtle_string(&p.name)));
        if let Some(addr) = p.socket_addr() {
            out.push_str(&format!(
                "    ik:peerAddress {} ;\n",
                turtle_string(&addr.to_string())
            ));
        }
        if let Some(surface) = &p.surface {
            out.push_str(&format!(
                "    ik:peerSurface {} ;\n",
                turtle_string(surface)
            ));
        }
        if let Some(ceiling) = &p.ceiling {
            out.push_str(&format!(
                "    ik:peerCeiling {} ;\n",
                turtle_string(ceiling)
            ));
        }
        // `trusted` is OURS, not the peer's: whether this machine holds a cert for it. An
        // announcement can claim anything; only the pinned cert decides who it is.
        out.push_str(&format!(
            "    ik:pinnedHere \"{}\"^^xsd:boolean .\n\n",
            p.trusted
        ));
    }
    out
}

/// Bridges the keystore to the LLM and meeting readers, using the same routing backend as
/// `urn:secret:*` ([`secrets::routing`]), so a name routed to another store is read from there.
/// A reader only, not a `Backend` wrapper: it has no writes to forward. The LLM checks `urn:cap:llm:use:<provider>` before calling the reader.
/// The meeting endpoint is embedded-only and checks its net capability.
struct HostSecrets(Arc<dyn ikigai_secret::Backend>);

impl ikigai_llm::SecretReader for HostSecrets {
    fn read(&self, name: &str) -> ikigai_core::Result<Vec<u8>> {
        self.0.get(name)?.ok_or_else(|| {
            ikigai_core::Error::NotFound(format!("secret `{name}` is not in the keystore"))
        })
    }
}

impl ikigai_meeting::SecretReader for HostSecrets {
    fn read(&self, name: &str) -> ikigai_core::Result<Vec<u8>> {
        self.0.get(name)?.ok_or_else(|| {
            ikigai_core::Error::Endpoint(format!("secret `{name}` is not in the keystore"))
        })
    }
}

/// The LLM provider registry: a hand-editable JSON file pointed at by
/// `IKIGAI_LLM_CONFIG` (see ikigai-llm's `Registry::from_json`), else the config
/// home's `llm.json`, else a local Ollama default. Load-time — a config edit needs a
/// restart; live-reload (the config as a golden-thread resource) is a follow-up.
///
/// A set `IKIGAI_LLM_CONFIG` that names no readable file is an error: the `ikigai` binary
/// refuses to start on it ([`check_llm_config`]) before any kernel is built. A host that
/// skips that check gets the error on stderr here and the built-in default, never the
/// config home's `llm.json`. JSON that does not parse warns and falls back rather than
/// failing the kernel build.
fn llm_registry() -> ikigai_llm::Registry {
    let mut registry = llm_declared_registry();
    // The annotation graph (IKIGAI_LLM_ANNOTATIONS, Turtle) completes or CORRECTS
    // the declared descriptions — annotations are authoritative, but an override
    // is never silent: every conflict is logged.
    for c in registry.apply_annotations(&llm_annotation_facts()) {
        eprintln!(
            "ikigai: llm annotation overrides {}.{}: {} -> {}",
            c.provider, c.trait_name, c.declared, c.annotated
        );
    }
    registry
}

/// Where the LLM registry may be declared, in precedence order: the env var (an override
/// for CI and containers), then the config home — the same place `calendar.json` and
/// `config.toml` live, so a machine's LLM setup is configured like everything else.
fn llm_config_candidates() -> Vec<(String, &'static str)> {
    let mut candidates = Vec::new();
    if let Ok(path) = std::env::var("IKIGAI_LLM_CONFIG") {
        candidates.push((path, "IKIGAI_LLM_CONFIG"));
    }
    if let Some(dir) = crate::config::config_home() {
        let path = dir.join("llm.json");
        candidates.push((path.display().to_string(), "llm.json"));
    }
    candidates
}

/// The declared registry: the config-home `llm.json` (or `IKIGAI_LLM_CONFIG`), else the
/// Ollama default.
fn llm_declared_registry() -> ikigai_llm::Registry {
    // The CONFIG HOME first, the environment variable only as an override.
    //
    // This used to be env-var ONLY, with no default path — so `~/.config/ikigai/llm.json`
    // sat there being ignored, and a daemon (whose plist sets no environment) silently ran
    // the built-in single-provider default. The failure was invisible until a `provider=`
    // that plainly existed in the file resolved to nothing: `no endpoint resolved for
    // urn:llm:big:ask`. `calendar.json` has always loaded from the config home; llm.json
    // was the odd one out.
    for (path, source) in llm_config_candidates() {
        let json = match std::fs::read_to_string(&path) {
            Ok(json) => json,
            // A set variable names the file to use; one that is not there is an error, never
            // a cue to try the next place.
            Err(e) if source == "IKIGAI_LLM_CONFIG" => {
                eprintln!("ikigai: {}", llm_config_unreadable(&path, &e));
                return ikigai_llm::Registry::single(ollama_default());
            }
            Err(_) => continue,
        };
        match ikigai_llm::Registry::from_json(&json) {
            Ok(registry) => return registry,
            // LOUD: a config that exists but does not parse must never look like a config
            // that is not there. Silently falling back to the default is how you end up
            // debugging a provider you can see in the file.
            Err(e) => eprintln!("ikigai: {source} ({path}) parse error: {e:?} — using the default"),
        }
    }
    ikigai_llm::Registry::single(ollama_default())
}

/// The built-in provider when nothing declares one: a local Ollama.
fn ollama_default() -> ikigai_llm::OpenAiConfig {
    let mut ollama = ikigai_llm::OpenAiConfig::ollama("llama3.2:3b");
    // The declared trait profile urn:llm:models reports (and selection reasons
    // over): a 3B text model with a 128k window. vendor "ollama" (set by the
    // constructor) opts into /api/show discovery, which fills what's left.
    ollama.caps.context = Some(131_072);
    ollama.caps.modalities = vec!["text".to_string()];
    ollama.caps.params = Some("3B".to_string());
    ollama
}

/// Refuses a set `IKIGAI_LLM_CONFIG` that names no readable file, including an empty value.
/// Unset, the config home's `llm.json` (or the built-in default) is used as before.
///
/// # Errors
///
/// The message names the variable, the path it holds and why it could not be read.
pub fn check_llm_config() -> std::result::Result<(), String> {
    let Some(path) = std::env::var_os("IKIGAI_LLM_CONFIG") else {
        return Ok(());
    };
    let path = std::path::PathBuf::from(path);
    match std::fs::File::open(&path).and_then(|f| f.metadata()) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(format!(
            "IKIGAI_LLM_CONFIG names something that is not a file: {}. Point it at an LLM \
             registry JSON file, or unset it to use the config home's llm.json.",
            path.display()
        )),
        Err(e) => Err(llm_config_unreadable(&path.display().to_string(), &e)),
    }
}

/// The refusal for a set `IKIGAI_LLM_CONFIG` whose file cannot be read.
fn llm_config_unreadable(path: &str, e: &std::io::Error) -> String {
    let what = if path.is_empty() {
        "IKIGAI_LLM_CONFIG is set but empty".to_string()
    } else {
        format!("IKIGAI_LLM_CONFIG names a file that cannot be read: {path} ({e})")
    };
    format!("{what}. Point it at an LLM registry JSON file, or unset it to use the config home's llm.json.")
}

/// Facts from the `IKIGAI_LLM_ANNOTATIONS` Turtle file, as `(subject, predicate,
/// object)` strings — literal objects lose their datatype here;
/// `Registry::apply_annotations` re-parses values per trait. Missing env is
/// normal (no annotations); an unreadable/unparseable file warns and yields
/// nothing rather than failing the kernel build.
fn llm_annotation_facts() -> Vec<(String, String, String)> {
    let Ok(path) = std::env::var("IKIGAI_LLM_ANNOTATIONS") else {
        return Vec::new();
    };
    let ttl = match std::fs::read_to_string(&path) {
        Ok(ttl) => ttl,
        Err(e) => {
            eprintln!("ikigai: cannot read IKIGAI_LLM_ANNOTATIONS ({path}): {e} — ignoring");
            return Vec::new();
        }
    };
    let mut facts = Vec::new();
    for quad in
        oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle).for_slice(ttl.as_bytes())
    {
        let Ok(quad) = quad else { continue };
        let oxrdf::NamedOrBlankNode::NamedNode(subject) = &quad.subject else {
            continue;
        };
        let object = match &quad.object {
            oxrdf::Term::NamedNode(n) => n.as_str().to_string(),
            oxrdf::Term::Literal(l) => l.value().to_string(),
            _ => continue,
        };
        facts.push((
            subject.as_str().to_string(),
            quad.predicate.as_str().to_string(),
            object,
        ));
    }
    facts
}

/// The `urn:iki:fn:compose` shape behind the Jury runbook tab: one question, two
/// `urn:llm:ollama:ask` markers — built against what's ACTUALLY installed. Sources
/// `urn:llm:ollama:installed` with `supports=completion` (an embedder is often
/// the smallest model installed, and a juror must be able to chat) and forks to
/// the first two distinct models (two personas of one model when only one is
/// pulled), so the demo is portable: no hardcoded model name. If the list can't
/// be read the markers carry no `model=` and the backend's own
/// default-resolution (and the gated conditional's offline note) take over.
///
/// ★ The markers ask `urn:llm:ollama:ask`, the provider the jurors were LISTED from, never
/// the `urn:llm:ask` facade: the facade routes to the configured DEFAULT provider, and a
/// default that is not Ollama (an mlx-lm server, say) receives an Ollama tag such as
/// `qwen3-coder:30b-a3b-q8_0` and refuses it as a model name. The installed list, the
/// liveness gate and the ask must all name the same provider.
struct JuryShape;

/// Total physical memory, best-effort — the machine attribute the jury's
/// co-load budget is computed from. None on platforms we don't know how to ask.
fn total_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }
    #[cfg(target_os = "linux")]
    {
        mem_total_bytes(&std::fs::read_to_string("/proc/meminfo").ok()?)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// `MemTotal` from the text of `/proc/meminfo`, in bytes. The kernel writes every line of
/// that file as a padded label, the value and ` kB` (`fs/proc/meminfo.c`, `show_val_kb`:
/// `MemTotal:       16384000 kB`), so the second whitespace-separated token is the number.
/// Anything else reads as `None`, which the jury takes as "no machine facts, no machine
/// policy" ([`empanel`]) rather than as a size; and a value no machine has (past
/// `u64::MAX / 1024` kB) is `None` too, never an overflow (ledger #1905).
#[cfg(any(target_os = "linux", test))]
fn mem_total_bytes(meminfo: &str) -> Option<u64> {
    let kb: u64 = meminfo
        .lines()
        .find(|line| line.starts_with("MemTotal:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    kb.checked_mul(1024)
}

/// Pick the jurors under a co-load budget. `installed` is smallest-first with
/// sizes where known. Juror A = the smallest model that fits alone (≤ ~50% of
/// RAM); juror B = the next distinct model ONLY if both together fit the pair
/// budget (≤ ~60% of RAM) — otherwise A again (two personas), with a note
/// explaining the decision. Unknown sizes or unknown RAM are assumed to fit
/// (no machine facts = no machine policy).
fn empanel(
    installed: &[(String, Option<u64>)],
    ram: Option<u64>,
) -> (Option<String>, Option<String>, Option<String>) {
    let gb = |bytes: u64| format!("{:.1} GB", bytes as f64 / 1e9);
    let Some((first, first_size)) = installed.first() else {
        return (None, None, None);
    };
    let Some(ram) = ram else {
        let b = installed.get(1).map(|(m, _)| m.clone());
        return (Some(first.clone()), b.or_else(|| Some(first.clone())), None);
    };
    let solo_budget = ram / 2;
    let pair_budget = ram / 5 * 3;
    let ram_display = format!("{} GB", ram >> 30);

    // Juror A: smallest that fits alone (the list is smallest-first).
    let Some((a, a_size)) = installed
        .iter()
        .find(|(_, size)| size.unwrap_or(0) <= solo_budget)
    else {
        // Nothing fits comfortably; use the smallest anyway rather than refuse.
        return (
            Some(first.clone()),
            Some(first.clone()),
            Some(format!(
                "jury note: no installed model fits comfortably on a {ram_display} machine; \
                 using {first} ({}) twice",
                first_size.map(gb).unwrap_or_else(|| "size unknown".into())
            )),
        );
    };

    // Juror B: the next distinct model that CO-LOADS with A.
    let b = installed
        .iter()
        .find(|(m, size)| m != a && a_size.unwrap_or(0) + size.unwrap_or(0) <= pair_budget);
    if let Some((b, _)) = b {
        return (Some(a.clone()), Some(b.clone()), None);
    }

    // A second model exists but won't co-load: two personas, and say why.
    let note = installed.iter().find(|(m, _)| m != a).map(|(m, size)| {
        format!(
            "jury note: {m} ({}) not empaneled — won't co-load with {a} within a \
             {} budget on a {ram_display} machine; using two personas of {a} instead",
            size.map(gb).unwrap_or_else(|| "size unknown".into()),
            gb(pair_budget),
        )
    });
    (Some(a.clone()), Some(a.clone()), note)
}

#[async_trait::async_trait]
impl Endpoint for JuryShape {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        // The installed list, smallest-first, with sizes where the provider
        // reports them (the as=json face of urn:llm:ollama:installed).
        let installed: Vec<(String, Option<u64>)> = match inv
            .issue(
                Request::new(
                    Verb::Source,
                    Iri::parse("urn:llm:ollama:installed").expect("valid IRI"),
                )
                .with_arg(
                    "as",
                    ikigai_core::ArgRef::Inline(b"application/json".to_vec()),
                )
                .with_arg(
                    "supports",
                    ikigai_core::ArgRef::Inline(b"completion".to_vec()),
                ),
            )
            .await
        {
            Ok(repr) => serde_json::from_slice::<serde_json::Value>(&repr.bytes)
                .ok()
                .and_then(|v| {
                    v.as_array().map(|models| {
                        models
                            .iter()
                            .filter_map(|m| {
                                m["model"]
                                    .as_str()
                                    .map(|name| (name.to_string(), m["size"].as_u64()))
                            })
                            .collect()
                    })
                })
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let (juror_a, juror_b, jury_note) = empanel(&installed, total_memory_bytes());
        let marker = |system: &str, model: &Option<String>| {
            let model_arg = model
                .as_ref()
                .map(|m| format!("&model={m}"))
                .unwrap_or_default();
            format!(
                "$a{{urn:llm:ollama:ask?system={system}&prompt=What is resource-oriented computing, \
                 in plain terms{model_arg}}}"
            )
        };
        let label = |model: &Option<String>| {
            model
                .as_ref()
                .map(|m| format!(" · {m}"))
                .unwrap_or_default()
        };
        let mut shape = format!(
            "QUESTION: What is resource-oriented computing, in plain terms?\n\n\
             --- Candidate A (concise{}) ---\n{}\n\n\
             --- Candidate B (analogy{}) ---\n{}\n",
            label(&juror_a),
            marker("Answer in exactly one concise sentence.", &juror_a),
            label(&juror_b),
            marker(
                "Answer with one vivid everyday analogy, at most two sentences.",
                &juror_b
            ),
        );
        if let Some(note) = jury_note {
            shape.push_str(&format!("\n({note})\n"));
        }
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            shape.into_bytes(),
        ))
    }

    fn name(&self) -> &str {
        "jury-shape"
    }

    fn describe(&self) -> Description {
        Description::new("jury-shape")
            .title("Jury shape")
            .summary(
                "The best-of-two compose shape, built against what's actually installed: \
                 forks to the first two distinct models the provider serves (two personas \
                 of one model if only one is pulled).",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("text/plain;charset=utf-8")
    }
}

fn jury_shape() -> JuryShape {
    JuryShape
}

/// The friendly degraded branch for LLM demos: what `urn:iki:fn:conditional` returns
/// when `urn:llm:ollama:up` says the model server is down.
fn ollama_offline() -> FnEndpoint {
    const NOTE: &str = "\
(the model server is not running)

This demo forks a question to a local LLM, but urn:llm:ollama:up reports it
down. To bring it up:

    ollama serve                 # or launch the Ollama app
    ollama pull llama3.2:3b      # once, to fetch the model

then re-run this step — no restart needed, liveness is a live fact.
";
    FnEndpoint::new("ollama-offline", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            NOTE.as_bytes().to_vec(),
        ))
    })
}

/// The gracefully-degrading Jury: ONE compose marker invoking `urn:iki:fn:conditional`
/// on the liveness resource. When Ollama is up the conditional returns the jury
/// shape and compose recursively expands its two `urn:llm:ollama:ask` markers (the fork);
/// when it's down the offline note is spliced in instead — the LLM branch is never
/// invoked, so nothing errors. compose + conditional + up + ask, zero glue code.
fn jury_gated_shape() -> FnEndpoint {
    const GATED: &str = "\
$a{urn:iki:fn:conditional?if=urn:llm:ollama:up&then=urn:demo:jury&else=urn:data:ollama-offline}";
    FnEndpoint::new("jury-gated-shape", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            GATED.as_bytes().to_vec(),
        ))
    })
}

/// A native-only runbook tab (like [`runbook_timer_demo`]): best-of-two-models as
/// pure composition. Forks one question to two `urn:llm:ollama:ask` personas concurrently
/// via `urn:iki:fn:compose` fan-out, then pipes both candidates into a third
/// `urn:llm:ollama:ask` that judges. Needs a local Ollama (LLM is mounted natively). Cross-frontend
/// promotion into the shared runbook awaits the browser LLM face.
fn runbook_jury_demo() -> FnEndpoint {
    FnEndpoint::new("runbook-jury", |_inv: &Invocation<'_>| {
        let json = serde_json::json!({
            "label": "Jury",
            "intro": "Best-of-two, as pure composition. urn:demo:jury is a urn:iki:fn:compose shape \
                      with two urn:llm:ollama:ask markers — two personas of your local model. Sourcing \
                      it forks both concurrently (fan-out) and inlines both answers; pipe that \
                      into a third urn:llm:ollama:ask and it judges which is better. Watch the \
                      [N uncacheable] tag: the verdict depends on both upstream generations, so \
                      the cache-dependency graph propagates across compose AND the pipe. The \
                      gated form degrades gracefully: urn:iki:fn:conditional branches on the \
                      urn:llm:ollama:up liveness resource, so if Ollama is down you get a \
                      friendly note instead of an error.",
            "steps": [
                {
                    "label": "is the model server up?",
                    "cmd": "source urn:llm:ollama:up",
                    "note": "a boolean liveness resource — a cheap ping, uncacheable (a live fact)"
                },
                {
                    "label": "who are the jurors? (whatever is installed)",
                    "cmd": "source urn:llm:ollama:installed",
                    "note": "the models this machine can actually serve — the jury forks to the \
                             first two distinct ones (two personas of one model if only one is \
                             pulled). No hardcoded model names."
                },
                {
                    "label": "fork the question to two jurors (gracefully)",
                    "cmd": "source urn:iki:fn:compose src=urn:demo:jury-gated",
                    "note": "ONE marker: conditional branches on :up — Ollama up = the jury shape \
                             (built against the installed list, whose markers then fork), down = a \
                             friendly note. The LLM branch is never touched when down."
                },
                {
                    "label": "let a third model pick the winner",
                    "cmd": "source urn:iki:fn:compose src=urn:demo:jury | urn:llm:ollama:ask system=\"You are judging two candidate answers, A and B, to the question shown. Reply with the winner (A or B) and one short sentence why.\"",
                    "note": "pipes both candidates into a judge; [2 uncacheable] = the verdict's two upstream deps (needs Ollama up)"
                },
                {
                    "label": "what models do I have, as data?",
                    "cmd": "source urn:llm:models as=text/turtle",
                    "note": "the annotated inventory as a queryable trait graph (context/modalities/cost/vendor) — selection's substrate"
                },
                {
                    "label": "pick a backend by capability, not by name",
                    "cmd": "source urn:llm:select needs=\"cost<=local, ctx>=32k, vendor!=openai\"",
                    "note": "resolves requirements over the trait profiles: cheapest-that-fits wins; vendor!= is a \
                             governance exclusion (an undeclared vendor fails it — it might BE that vendor). The \
                             facade takes the same needs= directly: urn:llm:ask needs=\"…\" prompt=\"…\""
                }
            ]
        });
        Ok(Representation::new(
            ReprType::new("application/json"),
            serde_json::to_vec(&json).unwrap_or_default(),
        ))
    })
    .with_description(
        Description::new("runbook-jury")
            .title("Jury")
            .summary(
                "A runbook tab: fork a question to two LLM personas and let a third judge \
                 — compose fan-out + pipe.",
            )
            .verb(Verb::Source)
            .verb(Verb::Meta)
            .output("application/json"),
    )
}

/// The rewrite rules for the namespaces **[`base_space`]** binds — so: every kernel this
/// crate builds, served or embedded, because every space graph here is built over
/// `base_space`. Readable at `urn:kernel:aliases`.
///
/// `ikigai-fn` 0.2.0 renamed the namespace it owns, `urn:fn:*` → `urn:iki:fn:*`
/// (`toUpper`, `reverseList`, `compose`, `conditional`). The library moved atomically and
/// the HOST carries the old spelling, which is what makes the migration incremental — the
/// catalog advertises only the new name (so catalog-driven consumers migrate themselves),
/// while anything still holding the old name keeps resolving, against one cache entry and
/// one dependency.
///
/// `urn:fn:` has **no resolvable bare root**, so unlike the annotation family below it
/// needs only the prefix rule. That was checked, not assumed: `grep 'urn:fn\([^:]\|$\)'`
/// over the whole repo is empty, and `ikigai_fn::space()` binds four exact IRIs, all with
/// a segment after the prefix.
///
/// ## ★ Why this is a SEPARATE table from [`alias_table`]
///
/// The recipe's rule is *install the table only on kernels that bind under the prefix* —
/// elsewhere a rule can only rewrite a name ahead of mount matching (aliases wrap the
/// ROOT, mounts sit inside), which is no upside and one downside. For `urn:annotation:`
/// that split the constructors cleanly in two: only `root_space*` carries the browse
/// family, so the served surfaces got no table at all.
///
/// **`urn:fn:` does not split the same way.** `ikigai_fn::space()` is the first thing
/// `base_space` composes, and `served_space` and `calendar_server_space` are both built
/// over `base_space` — so `ikigai serve quic://…` binds `urn:iki:fn:toUpper` just as the
/// REPL does, and a QUIC client that still says `urn:fn:toUpper` needs the rewrite exactly
/// as much as a local one. Withholding the table there would have made the bump a silent
/// flag day on the wire.
///
/// So the tables are per-SPACE-GRAPH, not per-repo: this one carries what `base_space`
/// binds and goes everywhere; [`alias_table`] adds what only `root_space*` binds. The
/// alternative — one global table installed everywhere — would put the annotation rules on
/// a served kernel that binds no annotation, which is the case the recipe warns about.
fn base_alias_table() -> Arc<AliasTable> {
    static TABLE: std::sync::OnceLock<Arc<AliasTable>> = std::sync::OnceLock::new();
    Arc::clone(TABLE.get_or_init(|| Arc::new(base_rules(AliasTable::new()))))
}

/// The base rules as a FUNCTION over a partially-built table, so [`alias_table`] extends
/// this set rather than restating it. Two tables listing the same rule by hand is how one
/// of them silently stops carrying a namespace the other does; a test below pins that the
/// root table is a superset.
fn base_rules(table: AliasTable) -> AliasTable {
    // ikigai-fn 0.2.0: the function library's own namespace.
    table
        .prefix("urn:fn:", "urn:iki:fn:")
        // ★ ONE rule, and the inverse of the annotation case below: `urn:foaf` is a BARE
        // root with no children at all — no `urn:foaf:<anything>` is bound, and none is
        // planned — so the `exact` rule is the whole namespace and a prefix rule would
        // match nothing that exists. The general shape from [`alias_table`]'s note still
        // holds; this is the other end of it (check what a namespace actually binds before
        // writing either line).
        //
        // The canonical name is [`foaf::RESOURCE`] and the binding lives in
        // [`kernel_for`], which installs THIS table. The rule is in `base_rules` rather
        // than beside that binding so the two tables cannot disagree about it; in the
        // embedded root it rewrites a name nothing binds to a name nothing binds, which is
        // a no-op with a counter rather than the "rewrite before mount matching" hazard the
        // annotation rules carry (nothing mounts `urn:foaf` either).
        //
        // ⚠ The live edge routes `/foaf` at `urn:foaf` (`edge-routes.json`, owned by
        // ikigai-devtools and deployed by hand). This rule is what keeps that route working
        // across the rename, so it outlives the route-table edit rather than being retired
        // with it.
        .exact("urn:foaf", foaf::RESOURCE)
}

/// The host's URN **rewrite table** — the transition window for the `urn:iki:`
/// namespace consolidation, installed on every kernel this crate builds over
/// [`root_space_with_mounts`] and readable at `urn:kernel:aliases`.
///
/// [`base_alias_table`]'s rules PLUS the ones only the embedded root binds. Two namespaces
/// have moved so far; the `urn:fn:` half is documented there.
///
/// `ikigai-browse` 0.3.0 renamed its Web Annotation family `urn:annotation:*` →
/// `urn:iki:annotation:*`; the library moved atomically and the HOST carries the old
/// spelling, which is what makes the migration incremental — the catalog advertises only
/// the new name (so catalog-driven consumers migrate themselves), while anything still
/// holding the old name keeps resolving, against one cache entry and one dependency.
///
/// ## ★ TWO rules for one namespace, and the second is not redundant
///
/// ```text
/// prefix  urn:annotation:  urn:iki:annotation:
/// exact   urn:annotation   urn:iki:annotation
/// ```
///
/// A prefix rule matches on the literal prefix **including its trailing colon**, so
/// `prefix urn:annotation:` does not match the bare `urn:annotation` — and the bare IRI
/// is not a spare synonym here: it is the **minting** form (`Sink urn:annotation` with no
/// id mints a uuid), and minting is the only write path the annotation family has. Drop
/// the `exact` rule as duplicated-looking noise and reads keep working perfectly while
/// every *new* annotation fails — an `Unresolved` on the bare name, from a table whose
/// counters show it never fired. A test below ablates exactly that rule.
///
/// The general shape, for the 96 namespaces still to move: **a namespace with a
/// resolvable bare root needs both rules.** Check for one before writing the prefix line.
///
/// ## Where the ANNOTATION rules are not installed, deliberately
///
/// The served surfaces ([`kernel_for`], [`served_kernel_with_mounts`],
/// [`calendar_server_kernel`]) get [`base_alias_table`] instead of this one:
/// [`served_space`] binds no browse family, so the annotation rules there could only
/// rewrite a name nothing binds — and they would rewrite it *before* mount matching, since
/// `with_aliases` wraps the ROOT and mounts sit inside it. No upside, one downside. The
/// `urn:fn:` rule does not have that problem there, which is exactly why it lives in the
/// other table.
///
/// ## ⚠ The consequence operators must sequence by hand
///
/// Because the alias wraps the root, a `mount = "prefer urn:annotation=…"` line in the
/// config home sits INSIDE it and sees the **canonical** name: it stops matching the
/// instant this table ships, and no alias can save it — the rewrite happens first. Route
/// gates outside the kernel move the opposite way and must accept both spellings. The
/// mount lines are live routing state on the hosts, owned by nothing in this repo; adding
/// `mount = "prefer urn:iki:annotation=<same socket>"` beside the existing line is a step
/// in the deploy window, not a code change.
fn alias_table() -> Arc<AliasTable> {
    static TABLE: std::sync::OnceLock<Arc<AliasTable>> = std::sync::OnceLock::new();
    Arc::clone(TABLE.get_or_init(|| {
        Arc::new(
            base_rules(AliasTable::new())
                // ikigai-browse 0.3.0: the Web Annotation family.
                .prefix("urn:annotation:", "urn:iki:annotation:")
                // ★ NOT redundant with the line above — see the module note. This is the
                // bare mint IRI (`Sink urn:annotation` with no id), which the prefix rule
                // cannot match because it carries no trailing colon.
                .exact("urn:annotation", "urn:iki:annotation"),
        )
    }))
}

/// The embedded kernel's root space: the local space, the HTTP module, and the
/// interactive runbook (`urn:runbook:*`) — the last **gated** by [`demo_flag`], so it
/// only resolves while the demo is on (OFF by default; `--demo` or `demo on` turns it
/// on at runtime, no kernel rebuild). The CLI thus reads as a tool by default.
fn root_space() -> Arc<dyn Space> {
    root_space_with_mounts(Vec::new())
}

/// The nature the in-process kernels report through `urn:host:info`: the REPL, `-c`, the
/// `--daemon` writer and MCP over stdio all run the embedded root in this process. A DOOR
/// that serves the same root to another process passes its own label to
/// [`root_space_for`] instead (`serve_ipc` passes `Remote (IPC)`).
const EMBEDDED_NATURE: &str = "Embedded (Native)";

/// The embedded root space, plus a `MountedRemote` per `(prefix, origin, resolver)`
/// — each tried after every local space, so a resource the local kernel lacks under
/// `prefix` forwards to the remote, and the remote's catalog appears re-prefixed and
/// tagged with `origin`.
///
/// ## The arrangement, and what the host layers around it (ledger #637)
///
/// The root is `[arrangement, urn:iki:host:arrangement, the demo runbook]` plus the mounts.
/// The ARRANGEMENT is the built-in default — a [`Fallback`] over [`root_members`], in order —
/// unless this process [armed](arrangement::arm) a declaration, in which case it is built
/// from that declaration over the endpoints [harvested](arrangement::harvest) from the same
/// members: one constructor list, two uses, no second list to drift. A declaration that does
/// not build stops the process here, with core's message: never a silent fall back to the
/// default. See [`arrangement`] for why the process EXITS rather than panics.
fn root_space_with_mounts(mounts: Vec<MountSpec>) -> Arc<dyn Space> {
    root_space_for(EMBEDDED_NATURE, mounts)
}

/// [`root_space_with_mounts`], reporting `nature` through `urn:host:info` (ledger #430). The
/// root is the same for every caller; only the label differs, because the same embedded root
/// is served IN process and, by [`trusted_kernel_with_mounts`], over a same-user socket, and
/// `urn:host:info` exists to tell those situations apart.
fn root_space_for(nature: &'static str, mounts: Vec<MountSpec>) -> Arc<dyn Space> {
    let members = root_members(nature);
    let harvest = arrangement::harvest(&members);
    let (arranged, origin): (Arc<dyn Space>, String) = match arrangement::active() {
        None => (
            Arc::new(Fallback::new(members)),
            "the built-in default".to_string(),
        ),
        Some(declared) => match arrangement::arrange(&harvest, &declared.topology) {
            Ok(space) => {
                let origin = format!(
                    "`{}` (from the {})",
                    declared.path.display(),
                    declared.source.as_str()
                );
                // Said once per process, on stderr, and only once it is TRUE: the operator
                // asked for a declaration, and this is the line that says they got it.
                static ANNOUNCED: std::sync::Once = std::sync::Once::new();
                ANNOUNCED.call_once(|| {
                    eprintln!(
                        "ikigai: local root arranged from {origin}; `source {}` shows it",
                        arrangement::RESOURCE
                    );
                });
                (space, origin)
            }
            // EXIT, not panic: a kernel may be built inside a runtime's task, where a panic
            // is caught and the process carries on without the root it was asked to run.
            Err(e) => {
                eprintln!(
                    "ikigai: the declared arrangement `{}` cannot be built: {e}",
                    declared.path.display()
                );
                std::process::exit(2);
            }
        },
    };
    let dump = arrangement::dump(&arranged.topology(), &origin, &harvest);
    // The wall-clock governor in front of every Lisp door the host runs for itself (ledger
    // #920): without it nothing drops a runaway eval, and ikigai-lisp interrupts only on a
    // drop. Around the ARRANGED root, so a declared arrangement is governed too, and after the
    // dump, which describes the arrangement rather than this host layer.
    let governed = lisp::govern(arranged, lisp::host_timeout(), lisp_doors());
    let root = compose_mounts(
        vec![
            governed,
            Arc::new(arrangement::dump_space(dump)) as Arc<dyn Space>,
            demo_runbook(),
        ],
        mounts,
    );
    // The names layer (ledger #2515), when the REPL armed one: LAST, after the mounts too, so
    // a binding adds names and never changes one the host serves. A host layer, like the
    // runbook, and not part of the arrangement: its bindings change while the process runs.
    match names::active() {
        Some(layer) => layer.over(root),
        None => root,
    }
}

/// The interactive runbook (`urn:runbook:*`), **gated** by [`demo_flag`]: it resolves only
/// while the demo is on. A host LAYER, not part of the arrangement: the gate is a runtime
/// switch, which no declaration can state, and a core builder would rebuild the space without
/// it. Nothing it binds overlaps a member of the root, so layering it after the arrangement
/// (it used to sit among the members) changes no answer.
fn demo_runbook() -> Arc<dyn Space> {
    Arc::new(Gated {
        // The shared runbook demos, plus a local Timer tab (urn:runbook:timer) — the
        // native mirror of the browser demo's tab. The TUI's load_demos enumerates
        // every urn:runbook:* here, so binding it locally is all it takes.
        inner: ikigai_runbook::space()
            .bind(Exact::new("urn:runbook:timer"), runbook_timer_demo())
            .bind(Exact::new("urn:runbook:jury"), runbook_jury_demo())
            .bind(Exact::new("urn:demo:jury"), jury_shape())
            .bind(Exact::new("urn:demo:jury-gated"), jury_gated_shape())
            .bind(Exact::new("urn:data:ollama-offline"), ollama_offline()),
        on: demo_flag(),
    })
}

/// A stored Lisp program this host binds as an endpoint, when the workspace provides its file.
pub struct Program {
    /// The door it is bound at.
    pub iri: &'static str,
    /// The endpoint's id (`ikigai_lisp::program`'s name), what a declared arrangement names.
    pub id: &'static str,
    /// Its file under the workspace ([`file_root`]).
    pub file: &'static str,
}

/// **Every stored program the root binds** — ONE list, read by the bindings in
/// `root_members` and by the Lisp governor in `root_space_with_mounts`, so a program added
/// here is governed by construction (ledger #920). In resolution order. Each reaches its
/// request as DATA via `(input)`, never as code.
///
/// - `urn:booking:handle` (`booking-handler.scm`, from `schedule.scm`): the reactive
///   `bookings` space fires it on each dropped request, under that space's host-owned
///   authority.
/// - `urn:contact:handle` (`contact-handler.scm`): the reactive `contact` space fires it on
///   each dropped enquiry, and it emails the enquiry on via `urn:email:send`.
/// - `urn:contactblock:apply` (`contactblock-apply.scm`): the public `urn:contact-block` and
///   `urn:contact-label` links RECORD a verified block or label into `urn:space:contact-blocks`;
///   the reactive `contact-blocks` space fires this on each drop, under that space's authority
///   (`urn:cap:decisions:write`, and since ledger #1513 `urn:cap:space:read:contact` and
///   `urn:cap:bayes:train:contact`), and it writes the block into the edge-local
///   `urn:decisions` and trains the spam filter on the enquiry the drop names. Keeping the write here — off
///   the internet-facing HTTP ceiling — is the whole point of the airlock.
/// - `urn:booking:confirm` (`confirm.scm`): the human step. It reads the confirmations space,
///   and on approval writes the calendar and emails the requester. NO space fires it — it is
///   invoked by hand, or by `urn:decide:accept` for a decision signed on the edge, because
///   deciding to give someone your time is the one step that is meant to wait for a person.
///   Host kernel only: it reaches the calendar, which never leaves this machine. ⚠ Invoked with
///   SOURCE: a program door serves Source only since ikigai-lisp 0.2 (ledger #903, C-B9), so the
///   `sink urn:booking:confirm …` its own header still documents is refused.
/// - `urn:contact:record` (`contact-record.scm`): takes a person tuple the edge dropped (the
///   contact handler runs on the edge, which has no people ledger) and sinks it into
///   `urn:people`. The drain delivers to it. Host-only, beside confirm — it reaches the ledger,
///   which never leaves this machine. ⚠ `drain.scm` delivers with `(sink to tuple)`, which
///   ikigai-lisp 0.2 refuses on a program door, so the people leg of the drain fails — quietly:
///   `deliver` reads the refusal as a passing fault and leaves the tuple on the edge — until
///   ikigai-programs' drain issues a Source.
/// - `urn:booking:drain` (`drain.scm`): reads the EDGE's bookings space (mounted here at
///   `urn:edge:` — see `--mount`) and delivers each tuple into the LOCAL bookings space, where
///   dropping it fires `urn:booking:handle`. Bound here and scheduled by the host's standing
///   drain job (`drain_every`); the edge itself never runs it (the edge is the airlock — it
///   only accepts and holds). No mount → the drain finds nothing to read and reports zero.
pub const PROGRAMS: &[Program] = &[
    Program {
        iri: "urn:booking:handle",
        id: "booking",
        file: "booking-handler.scm",
    },
    Program {
        iri: "urn:contact:handle",
        id: "contact",
        file: "contact-handler.scm",
    },
    Program {
        iri: "urn:contactblock:apply",
        id: "contactblock-apply",
        file: "contactblock-apply.scm",
    },
    Program {
        iri: "urn:booking:confirm",
        id: "confirm",
        file: "confirm.scm",
    },
    Program {
        iri: "urn:contact:record",
        id: "contact-record",
        file: "contact-record.scm",
    },
    Program {
        iri: "urn:booking:drain",
        id: "drain",
        file: "drain.scm",
    },
];

/// A stored program bound as its endpoint. The contact handler is wrapped so the block and
/// label links it mints name its enquiry by the id the contact space stores it under, which
/// under a sealed space is not the hash of the text the program reads (ledger #3713, see
/// [`contactblock::HandlerTupleIds`]).
fn stored_program(program: &Program, text: String) -> ikigai_core::EndpointSpace {
    let lisp = ikigai_lisp::program(program.id, text);
    let space = ikigai_core::EndpointSpace::new();
    if program.iri == CONTACT_HANDLER {
        space.bind(
            Exact::new(program.iri),
            contactblock::HandlerTupleIds::new(lisp),
        )
    } else {
        space.bind(Exact::new(program.iri), lisp)
    }
}

/// The program the reactive `contact` space fires on each enquiry ([`PROGRAMS`]).
const CONTACT_HANDLER: &str = "urn:contact:handle";

/// The doors the root's Lisp governor fronts: the evaluator, the signed-run door, and every
/// stored program ([`PROGRAMS`]).
fn lisp_doors() -> Vec<String> {
    lisp::DOORS
        .iter()
        .copied()
        .chain(PROGRAMS.iter().map(|p| p.iri))
        .map(str::to_string)
        .collect()
}

/// The spaces the embedded root's built-in arrangement is composed of, in resolution order —
/// and the ONE list the endpoint registry for a declared arrangement is harvested from.
fn root_members(nature: &'static str) -> Vec<Arc<dyn Space>> {
    // The browse family (urn:repo:{root}:tree/file/state/hash/explain/… +
    // urn:iki:annotation:*), opt-in via `browse.root` config lines — see the
    // `browse` module for the grammar. Wired here, before the space list, so
    // its persistent store handle can decide which sparql space binds below.
    let browse = browse::setup();
    // urn:sparql:*. Two regimes, decided by configuration — the shared store
    // ACCOMPANIES the default space in the code, and configuration picks which
    // one this host binds:
    //
    // - browse unconfigured: `space()` as always — private per-query store,
    //   vocab pre-seeded, `graph=` loads kernel-resolved sources per query,
    //   results cacheable under the sources' dependencies.
    // - browse configured: `space_with_store` over the SAME `Arc<Store>` the
    //   explanation archive and annotations write — one shared graph, so
    //   `urn:sparql:select` joins ik:Explanation + oa:Annotation live. The
    //   vocabulary is loaded into the shared store (browse::setup), so schema
    //   joins keep working; what changes is `graph=` (not offered — loading
    //   into a shared persistent store would mutate it for good) and
    //   cacheability (live store, no golden thread — uncacheable).
    //
    // Both bind the same four IRIs, so they cannot coexist in one kernel; the
    // per-query-federation regime is the default, the shared-graph regime is
    // what you opted into by configuring a browse store.
    let sparql_space: Arc<dyn Space> = match &browse {
        Some(b) => Arc::new(ikigai_sparql::space_with_store(Arc::clone(&b.store))),
        None => Arc::new(ikigai_sparql::space()),
    };
    let mut spaces: Vec<Arc<dyn Space>> = vec![
        Arc::new(local_space(nature)) as Arc<dyn Space>,
        Arc::new(ui::space()) as Arc<dyn Space>,
        Arc::new(http_space()) as Arc<dyn Space>,
        Arc::new(llm_space()) as Arc<dyn Space>,
        // Video-conference scheduling (urn:meeting:schedule + urn:meeting:zoom:schedule). Reads
        // the Zoom creds from the keystore; embedded-root only (not served over the wire).
        Arc::new(meeting_space()) as Arc<dyn Space>,
        // Who else is on this network (urn:peer:list). Embedded-root only, like the
        // meeting endpoints: telling a remote caller what else is reachable from here is
        // reconnaissance, and a served kernel has no business answering it.
        Arc::new(
            EndpointSpace::new()
                .bind(Exact::new("urn:peer:list"), PeerList)
                // The manifold as callable Lisp. Embedded-only: it describes THIS kernel's
                // reachable surface, which is the local operator's business.
                .bind(Exact::new("urn:lisp:aliases"), LispAliases)
                // Is this kernel doing what it said it would? Embedded-only, like its
                // neighbours: a served kernel reporting its own liveness to a remote
                // caller is a different question, with a different answer.
                .bind(Exact::new("urn:host:health"), KernelHealth)
                .bind(Exact::new("urn:host:heartbeat"), HostHeartbeat),
        ) as Arc<dyn Space>,
        // The org agenda (urn:org:agenda[:{period}]) over the configured org
        // files, which it reads through the kernel via urn:orgfile:*.
        Arc::new(ikigai_org::space(
            org_config().map(|(_, files)| files).unwrap_or_default(),
        )) as Arc<dyn Space>,
        // The Linked Data toolkit: RDF transreption (urn:rdf:*) + SPARQL (urn:sparql:*)
        // + XSLT styling (urn:xslt:*). Linked natively — no module-loading machinery in
        // the native binary (that's a browser/WASI concern).
        Arc::new(ikigai_rdf::space()) as Arc<dyn Space>,
        // Unix-like text endpoints (urn:text:*) — pure, cacheable pipeline citizens;
        // compose with | and .. over the newline-list convention. First module built
        // by a satellite session.
        Arc::new(ikigai_text::space()) as Arc<dyn Space>,
        // Semantic-CMS transreptors (urn:cms:*): personal content (org bookmarks/
        // notes, library metadata) into one RDF graph on the dc:subject tag axis.
        Arc::new(ikigai_cms::space()) as Arc<dyn Space>,
        // Dev-tooling platform seam (urn:repo:*; no low-level exec since ikigai-repo 0.3) — git/gh/cargo
        // as capability-gated resources. Native subprocess seam; ikigai using the
        // tools that build ikigai.
        Arc::new(ikigai_repo::space()) as Arc<dyn Space>,
        sparql_space,
        // The intray / tuplespace (urn:space:{name}: out=Sink, rd=Source) — a dir-backed
        // space under file_root/spaces/. The scheduling booking-inbox drops into it; the
        // reactive/sealed slices land on top. Cap-gated (urn:cap:space:out / :read).
        // Sealed at rest when a space key is configured (ledger #3686, see [`space_seal`]).
        Arc::new(EndpointSpace::new().bind(
            UriTemplate::parse(ikigai_intray::SPACE_TEMPLATE).expect("SPACE_TEMPLATE is valid"),
            space_seal::endpoint(file_root().join("spaces")),
        )) as Arc<dyn Space>,
        // Outbound mail (urn:email:send) — a cap-gated Sink submitting to the LOCAL MTA,
        // which relays onward through a transactional service (so DKIM/SPF and relay
        // credentials stay in the MTA, not here). The contact-request handler and the
        // scheduling confirm-link both reach you through this. Its `attach` needs
        // `urn:cap:email:attach` too, which the contact space's handler is never granted
        // (`without_mail_attach`), so the public contact path cannot mail a resource out.
        Arc::new({
            let config = email_config();
            let transport = Arc::new(ikigai_email::SmtpSubmission::new(
                config.host.clone(),
                config.port,
            ));
            ikigai_email::space(config, transport)
        }) as Arc<dyn Space>,
        // Configured contact front doors: validate an untrusted body, append fixed fields,
        // and drop escaped data into the configured space. The first row keeps the legacy
        // urn:contact:submit alias; an absent config file retains the built-in contact form.
        Arc::new(intakes::bind(EndpointSpace::new())) as Arc<dyn Space>,
        // The booking front door (urn:booking:submit): the visitor offers THEIR hours and
        // zone; the reactive `bookings` space fires schedule.scm, which finds a mutually
        // free slot. Brian's freebusy never leaves the machine — the visitor never sees a
        // calendar, only proposes availability. These field summaries are what a generated
        // form renders as labels, so the UI and the validation cannot drift apart.
        Arc::new(
            ikigai_core::EndpointSpace::new()
                .bind(Exact::new("urn:booking:submit"), booking_submit()),
        ) as Arc<dyn Space>,
        // Neutral s-expr → SPARQL transreptor (urn:sparql:from-sexpr, text/x-sexpr →
        // application/sparql-query): pipe an s-expr query in, feed the emitted SPARQL to
        // urn:sparql:select. A pure transreptor (no lisp engine); safe in the shared space.
        Arc::new(ikigai_sexpr::space()) as Arc<dyn Space>,
        // A kernel's arrangement as a picture (urn:diagram:kernel — needs
        // `urn:cap:kernel:inspect`, as urn:kernel:topology does — and urn:diagram:arrangement
        // of=<iri>, under the caller's own capability). LOCAL root only, never in a served
        // posture: the served kernels are minimal by design, and the picture of this host's
        // arrangement is the local operator's business, as `urn:iki:host:arrangement` is.
        Arc::new(ikigai_diagram::space()) as Arc<dyn Space>,
        // Signing + verification (urn:sign:sign — cap-gated `urn:cap:sign` — and
        // urn:sign:verify): sign any representation, verify it later; a signature is
        // an RDF graph, keys are kernel-resolved resources (urn:file:*, urn:secret:*).
        Arc::new(ikigai_sign::space()) as Arc<dyn Space>,
        // Public-key encryption (urn:encrypt:encrypt — open — and urn:encrypt:decrypt —
        // cap `urn:cap:decrypt`): the dual of sign, age/X25519. Keys are kernel-resolved
        // resources (urn:secret:<id>.enc / .enc.pub). Embedded-only, with the crypto family.
        Arc::new(ikigai_encrypt::space()) as Arc<dyn Space>,
        // Secrets custody (urn:secret:{name} cap-gated read + urn:secret:generate/unlock
        // — Ed25519 keygen behind `urn:cap:secret:generate` + Touch ID). The stores are the
        // config home's `[secret]` section's (ledger #4487), else the platform default (the
        // Keychain on a Mac, the file store elsewhere): see `secrets`. Mounted in the embedded
        // root only (this list is not in `served_space`), so keys are owner-only and never
        // reachable over the wire. `key=urn:secret:<name>` then feeds `urn:sign:sign`.
        Arc::new(secrets::space()) as Arc<dyn Space>,
        Arc::new(ikigai_xslt::space()) as Arc<dyn Space>,
        // JSON-LD operators (urn:jsonld:expand/compact/flatten) — linked natively (the heavy
        // json-ld tree is a browser-wasm concern, lazy-loaded there; native links it).
        Arc::new(ikigai_jsonld::space()) as Arc<dyn Space>,
        // jq and CSV as resources (ledger #2481): `urn:json:query` runs a jq program over
        // `src`, read through the kernel under the CALLER's capability, so binding it grants
        // nothing a caller could not already read; `urn:json:from-csv`/`to-csv` are pure
        // transreptors. Compose's `$j{<src> <program>}` is sugar for `urn:json:query`, so this
        // is also what makes that marker resolve here. LOCAL root only, as decided at the hub
        // (2026-10-28): the served doors serve what their routes and grants name, unchanged.
        Arc::new(ikigai_json::space()) as Arc<dyn Space>,
        // SHACL validation (urn:shacl:validate) — rudof's validator, linked natively here.
        // The browser uses ikigai-shacl's lazy-loaded wasm module by default, or
        // shacl-engine (JS) behind `?shacl=js`.
        Arc::new(ikigai_shacl::space()) as Arc<dyn Space>,
        // Plans as resources (ledger #956): `urn:plan:eval` runs an ik:Process graph with
        // every step a sub-request under the CALLER's capability, `urn:plan:validate` applies
        // the published shapes through `urn:shacl:validate` just above (plus the cycle check
        // the shapes cannot make), and `urn:plan:requires` derives what a plan needs from its
        // steps' contracts. None declares authority of its own, so binding them grants
        // nothing a caller could not already do one request at a time. Local root only for
        // now: the HTTP door and the served kernels are minimal by design, and a plan is a
        // request AMPLIFIER (one request, many steps, a map over a list) — whether a public
        // or peer surface should offer that is a posture decision, not a default.
        Arc::new(ikigai_engine::plan_space::space()) as Arc<dyn Space>,
        // Content sniffing + sniff-and-dispatch: `urn:sniff` classifies opaque bytes,
        // `urn:transrept:auto` sniffs then routes them to the matching transreptor — so a
        // mislabeled fetch or a file read transrepts without asserting its input type.
        Arc::new(ikigai_sniff::space()) as Arc<dyn Space>,
        // Bytes that are not text: `urn:compress:{gzip,zlib}` and `urn:decompress:{gzip,zlib}`,
        // as endpoints and as transreptors, so `urn:transrept:auto` above routes a sniffed
        // `application/gzip` to its decompressor. Decompression is bounded (`max-bytes`, 64 MiB
        // by default, 1 GiB ceiling; the reader stops one byte past the limit), so a bomb costs
        // its bound and never its expansion. The runbook's Bytes tab runs on these; without
        // them its steps did not resolve, since the runbook links the module and the host
        // did not. Local root only, like `urn:json:*`.
        Arc::new(ikigai_compress::space()) as Arc<dyn Space>,
        // OWL 2 RL forward chaining: `urn:reason:closure` (input plus entailments) and
        // `urn:reason:inferred` (entailments only), pure and cacheable on their graphs'
        // threads, so an edit to one input recomputes only the closures that read it. Bounded
        // at 1,000 input triples and 100,000 closure triples, refused as OverBudget past either,
        // never truncated. The runbook's OWL 2 RL pages (Selection's reasoned steps, Two
        // vocabularies, Domain & range, Topics, The thread, Reasoner bounds) run on these; the
        // runbook links the module only for its own tests. Local root only, like compress.
        Arc::new(ikigai_reason::space()) as Arc<dyn Space>,
        // The ikigai vocabulary as a resolvable resource (urn:ikigai:vocab): the ns#
        // ontology Turtle (ik:Transreptor rdfs:subClassOf ik:Endpoint + property defs),
        // the same bytes served at https://ikigai-rs.dev/ns. Lists in the catalog.
        Arc::new(ikigai_vocab::space()) as Arc<dyn Space>,
        // The time transport's control plane: urn:time:schedule (target=/every=/after=/
        // method=) registers a job that fires a kernel request on a timer, urn:time:cancel
        // (id=) stops one, urn:time:jobs is the live readout (also the Control composite's
        // third marker). The registry's kernel handle is installed in watched_kernel().
        Arc::new(ikigai_time::space(time_registry())) as Arc<dyn Space>,
    ];
    // The browse family, when `browse.root` lines configured it (see above): repository
    // browsing (urn:repo:{root}:tree/file/state/hash), the persistent explanation
    // archive (…:explain[:{path}] — derived once per content version, then answered
    // from the store forever), and Web Annotations (urn:iki:annotation:* — Sink gated
    // by urn:cap:annotate; the old `urn:annotation:*` spelling keeps resolving through
    // `alias_table`). Its grammar only ever matches configured root names — an
    // unknown {root} is a clean miss — so it composes with ikigai-repo's urn:repo:*
    // Exacts without shadowing (reserved names are refused at setup).
    if let Some(b) = browse {
        spaces.push(Arc::new(b.space) as Arc<dyn Space>);
    }
    // The durable RDF store (urn:iki:store:{select,ask,construct,describe,info,update,
    // load}), when `store = true` (or `<instance>.store = true`) configured it — see the
    // `store` module for the switch, the topology and what a held directory prints.
    //
    // Open the dataset once per process, but bind a fresh space for each kernel so the
    // store can count their independent caches. Build them before the first store read;
    // a late binding refuses requests beneath an existing cached read.
    //
    // NOT in `served_space` and not in the HTTP door: the dataset holds whatever this
    // host ever put in it, and a remote caller with `urn:cap:store:write` holds
    // `DROP ALL`. A peer reaches it the way every other exclusive resource here is
    // reached — by mounting this kernel over IPC, under that connection's own ceiling.
    #[cfg(feature = "store")]
    if let Some(space) = store::setup() {
        spaces.push(space as Arc<dyn Space>);
    }
    // The spam filter (urn:bayes:{model}:score/train/untrain/stats + urn:bayes:models), when
    // the binary ARMED it (`--bayes-state` + `--bayes-model`, or the config home's `bayes.*`
    // keys) — see the `bayes` module. An `Arc` of ONE space, opened once per process, for the
    // store's reason above: the state directory admits one writer, and a second open refuses
    // even inside this process. A process that never armed it (a served door, a test binary)
    // binds nothing here. NOT in `served_space`: the public face must never hold the model.
    if let Some(space) = bayes::space() {
        spaces.push(space);
    }
    // The contact-inquiry edge half (`urn:iki:inquiry:*`), when the config home has an
    // `inquiry.json` — see the `inquiry` module. Without the file nothing is bound here.
    if let Some(space) = inquiry::local_space() {
        spaces.push(space);
    }
    if let Some(space) = inquiry_holding::local_space() {
        spaces.push(space);
    }
    // The stored programs (`PROGRAMS`): each bound as an endpoint — the program IS the
    // endpoint — IF the workspace provides its file. Absent the file, the endpoint simply
    // isn't bound. One space per program, in table order, as they always were.
    for program in PROGRAMS {
        if let Ok(text) = std::fs::read_to_string(file_root().join(program.file)) {
            spaces.push(Arc::new(stored_program(program, text)) as Arc<dyn Space>);
        }
    }
    // The two halves of the decision loop that must stay on this machine: minting a link
    // (it signs, so it touches the private key) and acting on a decision that came back
    // (it re-verifies, then writes the calendar). Never in `served_space`.
    spaces.push(Arc::new(
        ikigai_core::EndpointSpace::new()
            .bind(Exact::new("urn:decide:link"), decide::DecideLink)
            // Minting a block link signs with the edge-local `contact-block.key`, so like the
            // decision links above it is bound HERE (the daemon) and never in `served_space` —
            // the internet-facing face gets the verify-only public half, never the signing one.
            .bind(
                Exact::new("urn:contactblock:link"),
                contactblock::ContactBlockLink::default(),
            )
            // And its sibling, the spam-filter label link: same key, same grant, same reason to
            // live only here (ledger #1513).
            .bind(
                Exact::new("urn:contactlabel:link"),
                contactblock::ContactLabelLink::default(),
            )
            // Opening a passkey enrollment window is a deliberate act at the box: cap-gated
            // (`urn:cap:passkey:enroll`) and bound here, off the public face, so only
            // `ikigai -c` on the machine can start the few-minute window in which a device
            // may register. The register endpoint itself is public (it needs a browser), but
            // it accepts a credential only while this window is open.
            .bind(
                Exact::new("urn:passkey:enroll-open"),
                passkey::PasskeyEnrollOpen,
            )
            // Lifting the passkey requirement is as deliberate (ledger #4545): the same cap,
            // the same box-only binding.
            .bind(
                Exact::new("urn:passkey:unrequire"),
                passkey::PasskeyUnrequire,
            )
            .bind(
                Exact::new("urn:decide:accept"),
                decide::DecideAccept {
                    key_path: decide::public_key_path(),
                },
            )
            .bind(
                Exact::new("urn:decisions"),
                decisions::DecisionLog {
                    path: decisions::log_path(),
                },
            )
            // The people ledger: a durable roster captured at ingestion. Host-only, like the
            // decision log beside it — a private contact list never belongs on the served edge.
            .bind(
                Exact::new("urn:people"),
                people::PeopleLedger {
                    path: people::ledger_path(),
                },
            ),
    ) as Arc<dyn Space>);
    // Issuing a client link is a HOST action, so it is bound here and deliberately NOT in
    // `served_space`: the public edge may name a client (`urn:cap:client:read`), but only
    // this side may mint one. The registry is bound here too, so an issued link can be
    // read back locally without going through the edge.
    spaces.push(Arc::new(
        ikigai_core::EndpointSpace::new()
            .bind(
                Exact::new("urn:client:issue"),
                ClientIssue { root: file_root() },
            )
            .bind(
                UriTemplate::parse(CLIENT_TEMPLATE).expect("CLIENT_TEMPLATE is valid"),
                ClientRegistry::new(file_root()),
            ),
    ) as Arc<dyn Space>);
    spaces
}

/// Compose remote mounts around a list of local spaces — the shared tail of every
/// mounted kernel builder ([`root_space_with_mounts`] for the embedded root,
/// [`served_kernel_with_mounts`] for the QUIC-served surface). Alias mounts join
/// the local list; overrides and prefers front it, most specific prefix first.
fn compose_mounts(mut spaces: Vec<Arc<dyn Space>>, mounts: Vec<MountSpec>) -> Arc<dyn Space> {
    // Guardrail for a real footgun: mounts are tried AFTER every local space, so a
    // mount prefix that a local space already serves is silently shadowed — requests
    // under it resolve locally and never reach the remote (e.g. `--mount urn:personal:=…`
    // on a machine that has its own `urn:personal:*`). Warn and point at the fix: an
    // alias prefix the local kernel doesn't serve (`urn:cal:…`) forces the remote.
    let local_patterns: Vec<String> = spaces
        .iter()
        .filter_map(|s| s.entries())
        .flatten()
        .map(|e| e.pattern)
        .collect();
    // Only ALIAS mounts can be silently shadowed by a local binding; an override
    // is *supposed* to claim a locally-served namespace, so warning would be noise.
    for mount in mounts.iter().filter(|m| m.kind == MountKind::Alias) {
        let prefix = &mount.prefix;
        if local_patterns
            .iter()
            .any(|p| p.starts_with(prefix.as_str()))
        {
            eprintln!(
                "ikigai: warning: --mount prefix `{prefix}` is also served locally, so requests under it resolve LOCALLY, not via the mount; use an alias prefix the local kernel does not serve (e.g. `urn:cal:`), or `--override {prefix}=<target>` (remote wins) / `--prefer {prefix}=<target>` (remote when reachable, else local)."
            );
        }
    }
    // ALIAS mounts are tried after every local space. `MountedRemote` rewrites
    // `<prefix>rest` → `urn:rest` (a first-segment prefix; a deeper one forwards the IRI
    // unchanged, below) before forwarding (so the remote, which serves
    // `urn:*`, resolves it and a `trace` stitches its execution under this mount
    // node) AND surfaces the remote's catalog back re-prefixed + tagged with its
    // origin, so a federated `list` shows where each mounted resource resolves.
    //
    // OVERRIDE mounts are the other half of the story: they forward the IRI
    // unchanged and are composed BEFORE the local spaces, so `urn:llm:` really can
    // live on a peer even though this kernel binds it too. Precedence is what makes
    // the override an override — the rewrite mode alone would still lose to a local
    // binding (`Fallback` = first hit wins).
    // Alias mounts join the local list; overrides/prefers go in FRONT of it, so
    // the local spaces must be sealed into one space first — that sealed space is
    // also what a `--prefer` mount falls back TO.
    //
    // One health record per PEER across this kernel's mounts (`PeerHealth`): silence is a
    // property of the peer process, not of the local prefix we gave it, so a peer mounted
    // twice — plasma mounts `ikigai-gonk` under `urn:iki:store:` and `urn:iki:ledger:` —
    // costs one describe deadline on a manifold read rather than one per mount.
    let peers = ikigai_resolve::PeerHealth::default();
    // ★ …and ONE CLOCK for every mount sharing that record (ikigai-resolve 0.2). Since 0.2 a
    // mount stamps the silence it records on its own clock, and by default each mount makes
    // its own, anchored at the wall clock to the millisecond when it is built. Two mounts built
    // a moment apart can read a millisecond apart, and a reading EARLIER than the record's
    // stamp counts as "not within the cooldown": the second mount forgot the first one's
    // verdict and asked the silent peer again, one more describe deadline on a manifold read
    // (3 of 120 isolated runs of ikigai-ipc's
    // `two_mounts_of_one_silent_peer_cost_one_deadline_and_still_name_both`). One shared clock
    // makes every stamp comparable. It is the wall clock, as this host gives its kernels: a
    // step backward forgets the record and asks the peer, the direction that cannot go stale.
    let clock: Arc<dyn ikigai_core::Clock> = Arc::new(SystemClock);
    // A DEEPER alias mount (`urn:quakes:near:`, ledger #2735) forwards the IRI unchanged,
    // so it is the override-mode space, still tried after every local one; and it goes
    // ahead of every first-segment alias, longest prefix first, so for a name under both
    // it wins whatever the declaration order. First-segment aliases keep their declared
    // order among themselves, as before. (No first-segment prefix can sit under a deeper
    // one, so putting every deeper mount first never takes a name from one.)
    let mut fronting: Vec<MountSpec> = Vec::new();
    let mut deeper: Vec<MountSpec> = Vec::new();
    let mut first_segment: Vec<MountSpec> = Vec::new();
    for mount in mounts {
        if mount.kind != MountKind::Alias {
            fronting.push(mount);
        } else if alias_forwards_unchanged(&mount.prefix) {
            deeper.push(mount);
        } else {
            first_segment.push(mount);
        }
    }
    deeper.sort_by_key(|mount| std::cmp::Reverse(mount.prefix.len()));
    // Ordered by prefix LENGTH, so the most specific mount wins regardless of
    // declaration order: `--override urn:llm:=peerA --override urn:llm:ask=peerB`
    // sends `urn:llm:ask` to peerB and the rest of `urn:llm:*` to peerA. A whole
    // IRI is simply the most specific prefix there is, which is what makes
    // single-RESOURCE overrides work.
    fronting.sort_by_key(|mount| std::cmp::Reverse(mount.prefix.len()));
    // Every remote space, built before any is placed, so the `connect.retry.*` policy can
    // govern them all with ONE breaker (ledger #3383).
    let fronting: Vec<(String, MountKind, Arc<dyn Space>)> = fronting
        .into_iter()
        .map(
            |MountSpec {
                 prefix,
                 origin,
                 resolver,
                 kind,
             }| {
                let remote = Arc::new(
                    ikigai_resolve::MountedRemote::overriding(resolver, prefix.clone(), origin)
                        .sharing(&peers)
                        .with_clock(Arc::clone(&clock)),
                ) as Arc<dyn Space>;
                (prefix, kind, remote)
            },
        )
        .collect();
    let mut aliases: Vec<Arc<dyn Space>> = Vec::new();
    for mount in deeper {
        aliases.push(Arc::new(
            ikigai_resolve::MountedRemote::overriding(mount.resolver, mount.prefix, mount.origin)
                .sharing(&peers)
                .with_clock(Arc::clone(&clock)),
        ));
    }
    for mount in first_segment {
        // The peer answers in its own namespace; its `Unresolved` for the stripped name is
        // reported under the name the caller asked for (ledger #3168).
        let resolver: Arc<dyn ikigai_resolve::Resolver> = Arc::new(AliasUnresolved {
            inner: mount.resolver,
            prefix: mount.prefix.clone(),
        });
        aliases.push(Arc::new(
            ikigai_resolve::MountedRemote::new(resolver, mount.prefix, mount.origin)
                .sharing(&peers)
                .with_clock(Arc::clone(&clock)),
        ));
    }
    // The retry policy (ledger #3383): override and alias mounts resolve through one shared
    // Retry and CircuitBreaker, combined in the order this composition tries them, so the
    // mount a request reaches is the one that answers it. A `--prefer` mount is left as it
    // was: it already falls back to the local space on a transient failure, and retrying
    // first would only delay that answer.
    let (fronting, aliases) = match retry::RetryPolicy::from_config().ok().flatten() {
        None => (fronting, aliases),
        Some(policy) => {
            let governed = policy.govern(
                fronting
                    .iter()
                    .filter(|(_, kind, _)| *kind != MountKind::Prefer)
                    .map(|(_, _, remote)| Arc::clone(remote))
                    .chain(aliases.iter().cloned())
                    .collect(),
            );
            (
                fronting
                    .into_iter()
                    .map(|(prefix, kind, remote)| match kind {
                        MountKind::Prefer => (prefix, kind, remote),
                        _ => (prefix, kind, governed.slot(remote)),
                    })
                    .collect(),
                aliases
                    .into_iter()
                    .map(|space| governed.slot(space))
                    .collect(),
            )
        }
    };
    spaces.extend(aliases);
    if fronting.is_empty() {
        return Arc::new(Fallback::new(spaces));
    }
    let local: Arc<dyn Space> = Arc::new(Fallback::new(spaces));
    let mut ordered: Vec<Arc<dyn Space>> = Vec::new();
    for (prefix, kind, remote) in fronting {
        ordered.push(match kind {
            // The failover pair must stay INSIDE the prefix. `Failover` resolves
            // every target, so an unguarded `[remote, local]` would also answer
            // for IRIs the local spaces bind but this mount never claimed —
            // hitting before a less-specific override behind it and defeating it.
            MountKind::Prefer => Arc::new(PrefixGuard {
                prefix,
                inner: Arc::new(ikigai_throttle::Failover::new(vec![
                    Arc::clone(&remote),
                    Arc::clone(&local),
                ])),
                catalog: remote,
            }) as Arc<dyn Space>,
            _ => remote,
        });
    }
    ordered.push(local);
    Arc::new(Fallback::new(ordered))
}

/// Whether an ALIAS mount at `prefix` forwards the IRI UNCHANGED (ledger #2735).
///
/// A prefix that takes one whole segment after `urn:` (`urn:quakes:`) is a local name for
/// a remote namespace: `<prefix>rest` is rewritten to `urn:rest` before forwarding, as it
/// always was. A prefix DEEPER than one segment (`urn:quakes:near:`) names a family inside
/// the reader's own namespace, so the peer receives the name the reader used
/// (`urn:quakes:near:37.5:137.2`) and serves that same name. Deeper means: after `urn:`
/// and without its trailing colons, the prefix still holds a colon. A prefix outside
/// `urn:` keeps the rewrite.
pub fn alias_forwards_unchanged(prefix: &str) -> bool {
    prefix
        .strip_prefix("urn:")
        .is_some_and(|rest| rest.trim_end_matches(':').contains(':'))
}

/// The resolver under a first-segment ALIAS mount: the peer's own, except that its
/// `Unresolved` for the name the mount forwarded is reported under the name the CALLER asked
/// for (ledger #3168).
///
/// `MountedRemote` strips the alias (`urn:clj:greet` → `urn:greet`) and forwards; a peer that
/// binds nothing there answers `Unresolved(urn:greet)`, and that came back to the caller as
/// "no endpoint resolved for urn:greet", a name it never sent. Here the forwarded name gets
/// its prefix back, so the caller reads the same words an unbound local name gets. Only the
/// FORWARDED name is rewritten: an `Unresolved` for another name, one the peer's endpoint
/// asked for in turn, names something in the peer's namespace and passes through unchanged.
/// (A `Meta` already reported the caller's name, since the mount answers it with a local
/// bottom, so this only changes what an invoke reports.)
struct AliasUnresolved {
    inner: Arc<dyn ikigai_resolve::Resolver>,
    /// The alias prefix, `urn:clj:`, that the mount stripped to `urn:`.
    prefix: String,
}

impl AliasUnresolved {
    fn local<T>(
        &self,
        forwarded: &Iri,
        result: std::result::Result<T, ikigai_core::Error>,
    ) -> std::result::Result<T, ikigai_core::Error> {
        match result {
            Err(ikigai_core::Error::Unresolved(iri)) if iri == *forwarded => {
                let local = iri
                    .as_str()
                    .strip_prefix("urn:")
                    .and_then(|rest| Iri::parse(format!("{}{rest}", self.prefix)).ok());
                Err(ikigai_core::Error::Unresolved(local.unwrap_or(iri)))
            }
            other => other,
        }
    }
}

#[async_trait::async_trait]
impl ikigai_resolve::Resolver for AliasUnresolved {
    fn issue(
        &self,
        request: Request,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        self.local(&target, self.inner.issue(request))
    }

    fn issue_as(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        self.local(&target, self.inner.issue_as(request, capability))
    }

    async fn issue_as_async(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        let result = self.inner.issue_as_async(request, capability).await;
        self.local(&target, result)
    }

    fn issue_as_in_run(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
        run: &ikigai_resolve::RunContext,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        self.local(
            &target,
            self.inner.issue_as_in_run(request, capability, run),
        )
    }

    async fn issue_body_as_in_run(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
        run: &ikigai_resolve::RunContext,
    ) -> std::result::Result<
        (
            Representation<ikigai_core::Body>,
            ikigai_resolve::CacheStatus,
        ),
        ikigai_core::Error,
    > {
        let target = request.target.clone();
        let result = self
            .inner
            .issue_body_as_in_run(request, capability, run)
            .await;
        self.local(&target, result)
    }

    async fn issue_as_async_with_incoming(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
        incoming: ikigai_core::Provenance,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        let result = self
            .inner
            .issue_as_async_with_incoming(request, capability, incoming)
            .await;
        self.local(&target, result)
    }

    async fn issue_as_async_in(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
        incoming: Option<ikigai_core::Provenance>,
        scope: Scope,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        let result = self
            .inner
            .issue_as_async_in(request, capability, incoming, scope)
            .await;
        self.local(&target, result)
    }

    async fn issue_attached_in(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
        incoming: Option<ikigai_core::Provenance>,
        scope: Scope,
        attach: Option<(String, ikigai_core::Body)>,
    ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
    {
        let target = request.target.clone();
        let result = self
            .inner
            .issue_attached_in(request, capability, incoming, scope, attach)
            .await;
        self.local(&target, result)
    }

    async fn issue_body_attached_in(
        &self,
        request: Request,
        capability: &ikigai_core::Capability,
        incoming: Option<ikigai_core::Provenance>,
        scope: Scope,
        attach: Option<(String, ikigai_core::Body)>,
    ) -> std::result::Result<
        (
            Representation<ikigai_core::Body>,
            ikigai_resolve::CacheStatus,
        ),
        ikigai_core::Error,
    > {
        let target = request.target.clone();
        let result = self
            .inner
            .issue_body_attached_in(request, capability, incoming, scope, attach)
            .await;
        self.local(&target, result)
    }

    fn is_cached_in(
        &self,
        request: &Request,
        capability: &ikigai_core::Capability,
        scope: &Scope,
    ) -> bool {
        self.inner.is_cached_in(request, capability, scope)
    }

    fn set_tracer(&self, tracer: Arc<dyn ikigai_core::Tracer>) {
        self.inner.set_tracer(tracer)
    }

    fn clear_tracer(&self) {
        self.inner.clear_tracer()
    }

    fn is_cached(&self, request: &Request, capability: &ikigai_core::Capability) -> bool {
        self.inner.is_cached(request, capability)
    }

    fn entries(&self) -> Option<Vec<SpaceEntry>> {
        self.inner.entries()
    }

    fn try_entries(&self) -> std::result::Result<Option<Vec<SpaceEntry>>, ikigai_core::Error> {
        self.inner.try_entries()
    }

    fn transport(&self) -> String {
        self.inner.transport()
    }
}

/// One remote mount: where it binds, a label for the catalog, the connected
/// resolver, and whether it OVERRIDES the local namespace.
#[derive(Clone)]
pub struct MountSpec {
    /// The IRI prefix this mount claims.
    pub prefix: String,
    /// A human label for the catalog (`origin`), usually the target string.
    pub origin: String,
    pub resolver: Arc<dyn ikigai_resolve::Resolver>,
    pub kind: MountKind,
}

/// Confines a composed space to one IRI prefix.
///
/// Used for `--prefer`, whose inner space pairs a remote with the WHOLE local
/// space; without this, that pair would claim every IRI the local kernel binds.
/// The catalog comes from `catalog` alone, so a prefer-mount lists the remote's
/// bindings rather than re-listing all of local under the mount's origin.
struct PrefixGuard {
    prefix: String,
    inner: Arc<dyn Space>,
    catalog: Arc<dyn Space>,
}

impl Space for PrefixGuard {
    fn resolve(&self, request: &Request, scope: &Scope) -> Resolution {
        if !request.target.as_str().starts_with(&self.prefix) {
            return Resolution::Miss;
        }
        self.inner.resolve(request, scope)
    }

    fn entries(&self) -> Option<Vec<SpaceEntry>> {
        self.catalog.entries()
    }
}

/// The three relationships a mount can have with the local namespace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MountKind {
    /// `--mount`: the prefix is a LOCAL ALIAS for a remote namespace. IRIs are
    /// rewritten (`<prefix>rest` → `urn:rest`) and the mount is tried AFTER the
    /// local spaces, so it only ever catches what this kernel lacks. A prefix deeper
    /// than one segment (`urn:quakes:near:`) forwards the IRI unchanged instead, and
    /// wins over a shallower alias for names under it (see [`alias_forwards_unchanged`]).
    Alias,
    /// `--override`: the SAME namespace, served remotely. IRIs forward unchanged
    /// and the mount is composed BEFORE the local spaces. If the remote is down,
    /// the resolution FAILS — that is the point: you asked for that machine.
    Override,
    /// `--prefer`: like an override, but wrapped in a [`Failover`](ikigai_throttle::Failover) over the local
    /// spaces — the remote when it answers, this machine when it doesn't. Only
    /// TRANSIENT failures fall through (a capability denial still propagates, and
    /// a mutating verb is never replayed), so "graceful" never means "silently
    /// ignored the answer the peer actually gave".
    Prefer,
}

/// `rdfs:subClassOf` axioms for type-aware action selection — parsed from the runbook's RDFS
/// alignment graph (`foaf:Person ⊑ schema:Person`) so `urn:kernel:actions` reasons over the
/// hierarchy (a `foaf:Person` entity satisfies a `schema:Person` action). See
/// [`ikigai_runbook::ALIGNMENT_TTL`].
fn subclass_axioms() -> Vec<(String, String)> {
    ikigai_rdf::subclass_axioms(ikigai_runbook::ALIGNMENT_TTL)
}

/// The embedded kernel.
///
/// Build the **local** embedded kernel (nature `Embedded (Native)`), including
/// the personal space and the HTTP-client module. The running user *is* the owner,
/// so it resolves under their identity — the engine's default root capability. The
/// REPL's `cap` command attenuates it reversibly (`cap reset` widens back); before
/// handing the session to an agent, `cap seal` makes the narrowing the session's floor,
/// so the agent cannot widen it again.
///
/// With the `store` feature and a configured dataset, build all store-bearing kernels
/// before the first store read. Each kernel has its own store space and cache; later
/// bindings refuse store requests after a cached read. See the `store` module.
///
/// A [`SystemClock`] is injected so the HTTP module's `Cache-Control: max-age`
/// deadlines (`Expiry::At`) are honoured; without a clock those reads would stay
/// uncacheable. The root is a [`Fallback`] over the local space then the HTTP space.
pub fn kernel() -> Kernel {
    kernel_with_root().0
}

/// [`kernel`], and the root space it was built from: the same `Arc`, before the kernel's
/// alias table wraps it.
///
/// Core keeps a kernel's root private, and `ikigai-conformance`'s BODIES check (0.12.0) calls
/// each endpoint's `invoke` and `invoke_body` directly, so it needs the space the kernel
/// resolves in (`Suite::body_space`). This is how `tests/conformance.rs` hands it over.
pub fn kernel_with_root() -> (Kernel, Arc<dyn Space>) {
    let root = root_space();
    let kernel = host_kernel(Arc::clone(&root))
        .with_clock(Arc::new(SystemClock))
        .with_subclass_axioms(subclass_axioms())
        .with_aliases(alias_table());
    (kernel, root)
}

/// The local embedded kernel as a shared `Arc`, with a filesystem **watcher** over
/// [`file_root`] running behind it.
///
/// The watcher is the first *external* source of cuts: when a
/// workspace file changes out of band (an editor, `git checkout`, another
/// process), it cuts that file's dependency, so the kernel's cached `Source` — and any
/// composite over it — recompute, exactly as a `Sink` through the kernel already
/// does. The returned `Arc` is what the engine drives, so the watcher and the
/// engine share one kernel and one cache.
pub fn watched_kernel() -> Arc<Kernel> {
    watched_kernel_with_mounts(Vec::new())
}

/// A watched kernel that ALSO runs the space reactor — the writer's kernel.
///
/// Reacting is a privilege, not a side effect of building a kernel. A reactive process
/// CLAIMS tuples from the shared workspace (atomic rename, exactly-once) and executes
/// them, so every reactive process is a worker competing for the same production queue.
/// That must be a deliberate role — `--daemon`, or `--react` for a session that means it —
/// never the incidental consequence of starting a REPL.
pub fn reactive_kernel_with_mounts(mounts: Vec<MountSpec>) -> Arc<Kernel> {
    build_watched(mounts, true)
}

/// Like [`watched_kernel`], but composing one or more **remote kernels** into the
/// local resolution graph. Each `(prefix, resolver)` mounts a `RemoteSpace` at
/// `prefix` (rewriting `<prefix>rest` → `urn:rest` before forwarding), so a resource
/// under the mount resolves on the remote kernel — and a `trace` stitches the
/// remote execution under the mount node. Drives the `--mount` flag.
pub fn watched_kernel_with_mounts(mounts: Vec<MountSpec>) -> Arc<Kernel> {
    build_watched(mounts, false)
}

/// The shared constructor. `reactive` decides whether this process claims and runs the
/// workspace's tuples; everything else (file/org/store watchers, scheduler, timed jobs)
/// is the same either way.
fn build_watched(mounts: Vec<MountSpec>, reactive: bool) -> Arc<Kernel> {
    start_uptime_clock();
    // Inject the process scheduler so re-entrant fan-out (e.g. `compose`'s `$a{}`
    // markers) runs concurrently on it; single-threaded by default, a pool under
    // `--scheduler pool[:N]` or `scheduler = "pool:N"` in the config home (see
    // [`scheduling`]). The reporter injected alongside it surfaces the same scheduler's
    // live state through `urn:kernel:scheduler`, PLUS the channel that set it — without
    // that row the fan-out width is invisible from outside the process, and a serialized
    // run is indistinguishable from a slow server. The runbook is mounted but gated by
    // `demo_flag()` (off by default).
    let sched = Arc::new(scheduler());
    let kernel = host_kernel(root_space_with_mounts(mounts))
        .with_clock(Arc::new(SystemClock))
        .with_subclass_axioms(subclass_axioms())
        // ⚠ Order of composition, not of calls: `with_aliases` wraps the ROOT, and
        // `mounts` were composed into that root above — so the mounts sit INSIDE the
        // alias and match against the CANONICAL name. A `mount = "prefer
        // urn:annotation=…"` line stops matching the moment this table ships. See
        // [`alias_table`].
        .with_aliases(alias_table())
        .with_scheduler_reporter(Arc::new(scheduling::reporter()));
    // The spill `urn:stream:spill` writes through, when the REPL armed one (ledger #2724).
    #[cfg(unix)]
    let kernel = match spill::active() {
        Some(spill) => kernel
            .with_spill(spill)
            .with_stream_spill(0, ikigai_core::DEFAULT_STREAM_SPILL),
        None => kernel,
    };
    let kernel = kernel.into_scheduled(sched);
    watch_root(Arc::clone(&kernel), file_root());
    // Bind the names file's bindings and watch the file, when the REPL armed a names layer.
    if let Some(layer) = names::active() {
        layer.attach(&kernel);
    }
    watch_org(Arc::clone(&kernel));
    watch_store(Arc::clone(&kernel));
    // Install the kernel handle the time transport fires its timed requests on, now
    // that the kernel exists (its urn:time:* endpoints are bound into this same
    // kernel). A scheduled job re-enters here under the registry's capability.
    // Path-qualify the trait rather than `use` it: ikigai_resolve::Resolver has a
    // 1-arg `issue` that would collide with the inherent async `Kernel::issue` in this
    // module's tests if brought into scope.
    let registry = time_registry();
    registry.set_resolver(Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>);
    if let Err(e) = startup_jobs::start(registry.clone()) {
        eprintln!("ikigai: {e}");
        std::process::exit(2);
    }
    // The reactive tuplespace: watch file_root/spaces and fire each reactive space's handler
    // on a drop (inbox → outbox/error). Like the scheduler, it holds the kernel as a Resolver
    // installed now that the kernel exists. What each handler runs under is decided by the
    // HOST, per space, from `<config home>/space-authority/<space>` — see [`space_reactor`]
    // for the whole rule and ledger #638 for the outage that made it necessary. NEVER root,
    // NEVER the dropper's cap, and never a file in the tree a dropper writes into.
    // A space with no `handler` file is left alone, so this is safe over the whole tree.
    //
    // ONLY when this process is the designated worker. Before that was true, EVERY entry
    // point that built a local kernel — a one-shot `ikigai -c`, an open REPL, an MCP
    // server — silently enlisted as a worker on the writer's queue. On 2026-07-31 an idle
    // REPL claimed a real booking out from under the daemon, ran the handler under the
    // TERMINAL's TCC identity (where the calendar grant belongs to the terminal app, not
    // the signed daemon), failed the freebusy read, and dead-lettered it. Exactly-once
    // claiming meant the daemon — the one process that could have handled it — never saw
    // it. A read-only query destroyed a booking.
    if reactive {
        let authority_dir = space_authority_dir();
        let reactor = space_reactor(
            file_root().join("spaces"),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            config::config_home(),
        );
        for line in inert_cap_file_lines(
            &reactor,
            &file_root().join("spaces"),
            authority_dir.as_deref(),
        ) {
            eprintln!("{} {line}", stamp());
        }
        // What each space fires, wherever it is not yet the host's decision alone: a space
        // still firing its drop-tree `handler` file (with the exact command that pins it), a
        // host entry the file disagrees with, and a host entry that names no usable handler
        // (ledger #887). The hub migrates live machines from these lines.
        for line in space_handler_lines(&file_root().join("spaces"), space_handler_dir().as_deref())
        {
            eprintln!("{} {line}", stamp());
        }
        // A tuple a stopped writer left mid-pass is dead-lettered by the first drain, and the
        // dead-letter hook says so; what that hook cannot say is that recovery was SKIPPED
        // (another live reactor shares the tree), which leaves such a tuple where it is.
        if let Err(why) = reactor.recover_interrupted() {
            eprintln!(
                "{} ikigai: interrupted tuples not recovered: {why}",
                stamp()
            );
        }
        Arc::new(reactor).watch();
        // Outbox retention (ledger #3687): each space with a `space-retention/<space>` entry
        // in the config home has its handled tuples and their notes deleted that long after
        // the handler's receipt. Off for every other space. See [`retention`].
        if let Some(dir) =
            config::config_home().map(|home| home.join(retention::SPACE_RETENTION_DIR))
        {
            watch_retention(file_root().join("spaces"), dir);
        }
    }
    // ★ Every host job below NAMES the authority it fires under (ledger #79). A job fires
    // under exactly the capability passed here, so each one states what it resolves — see
    // `host_job_authority` for the per-target reasoning, including the two that keep root
    // and why that is a stated limit rather than a default.
    //
    // Register the tab-bar clock's 1s timer as a PERSISTENT time-transport job, so it
    // shows on the Control tab's Time-jobs readout (the cache demo, live) and a demo
    // cancel-all leaves it running. Mirrors the browser nav clock.
    let _ = registry.schedule_persistent(
        "urn:time:now".to_string(),
        Verb::Source,
        ikigai_time::Schedule::Every(std::time::Duration::from_secs(1)),
        true,
        host_job_authority(HostJob::Clock),
    );
    // The standing sync: when calendar.json sets `derive_every` (e.g. "300s",
    // "5m"), register the consolidated-view derivation as a PERSISTENT job —
    // the clock pattern. Any long-running session (REPL, --daemon) then keeps
    // Brian-Busy fresh; it shows on the Control tab's Time-jobs readout.
    if let Some(every) = derive_every() {
        let _ = registry.schedule_persistent(
            "urn:view:derive:tick".to_string(),
            Verb::Source,
            ikigai_time::Schedule::Every(every),
            true,
            host_job_authority(HostJob::Derive),
        );
    }
    // The standing drain: when `IKIGAI_DRAIN_EVERY` is set (e.g. "30s"), pull bookings from
    // the mounted edge on that cadence. Same clock pattern as the derive tick, and it shows
    // on the Control tab's Time-jobs readout. Only meaningful with the edge mounted at
    // `urn:edge:` and `drain.scm` in the workspace; absent either, the job is harmless.
    if let Some(every) = drain_every() {
        let _ = registry.schedule_persistent(
            "urn:booking:drain".to_string(),
            Verb::Source,
            ikigai_time::Schedule::Every(every),
            true,
            host_job_authority(HostJob::Drain),
        );
    }
    // The heartbeat: leave this host's health where a watcher can read it, whether or not
    // this process is still alive to be asked. Only in a REACTIVE kernel — the daemon —
    // because that is the process holding the derive and drain jobs whose staleness is
    // worth noticing, and because a REPL writing the file would make a short-lived session
    // look like the daemon.
    if reactive {
        let _ = registry.schedule_persistent(
            "urn:host:heartbeat".to_string(),
            Verb::Source,
            ikigai_time::Schedule::Every(HEARTBEAT_EVERY),
            true,
            host_job_authority(HostJob::Heartbeat),
        );
    }
    kernel
}

/// Sweep the reactive spaces' outboxes now and then every [`retention::SWEEP_EVERY`], for the
/// life of the process, saying on stderr what each sweep deleted (a count per space) and any
/// retention entry it could not act on.
fn watch_retention(spaces: PathBuf, retention_dir: PathBuf) {
    let spawned = std::thread::Builder::new()
        .name("ikigai-retention".to_string())
        .spawn(move || loop {
            let swept = retention::sweep(&spaces, &retention_dir, dead_letter_wall_clock());
            for line in retention::sweep_lines(&swept) {
                eprintln!("{} {line}", stamp());
            }
            std::thread::sleep(retention::SWEEP_EVERY);
        });
    if let Err(e) = spawned {
        eprintln!("{} ikigai: outbox retention not started: {e}", stamp());
    }
}

/// Where the host keeps each reactive space's handler authority:
/// `<config home>/space-authority/`, one file per space, named for the space.
///
/// ★ In the CONFIG home, never the workspace. A space's own directory holds the `inbox` a
/// dropper writes into, so anything stored beside it is only as trustworthy as the least
/// trusted dropper (ledger #445); the config home is the operator's. `None` when there is no
/// config home at all, and then every space runs under [`tuplespace_verbs`].
fn space_authority_dir() -> Option<PathBuf> {
    config::config_home().map(|home| home.join(SPACE_AUTHORITY_DIR))
}

/// The directory name under the config home that holds per-space handler authority.
const SPACE_AUTHORITY_DIR: &str = "space-authority";

/// Where the host keeps each reactive space's handler TARGET, beside the authority it runs
/// under: `<config home>/space-handler/`, one file per space, named for the space, holding the
/// one IRI that space's tuples fire at (ledger #887).
///
/// ★ Same reason as [`space_authority_dir`]: the space's own `handler` file sits beside the
/// `inbox` a dropper writes into, so anyone who can write the workspace could point every tuple
/// at any bound IRI, under the authority the host granted that space. The config home is the
/// operator's. See [`decide_space_handler`] for the whole rule.
fn space_handler_dir() -> Option<PathBuf> {
    config::config_home().map(|home| home.join(SPACE_HANDLER_DIR))
}

/// The directory name under the config home that holds per-space handler targets.
const SPACE_HANDLER_DIR: &str = "space-handler";

/// What the host's `space-handler/<space>` entry says, read FRESH per tuple (an edit takes
/// effect on the next tuple, like the authority file).
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostHandlerEntry {
    /// No entry: the host has not decided this space yet (see [`decide_space_handler`]).
    Absent,
    /// The entry names exactly this one IRI.
    Names(String),
    /// An entry exists and names no usable handler: none, several, one that is not an IRI, or
    /// a file that cannot be read. Says why.
    Invalid(String),
}

/// Read the host's handler entry for `space` under `dir`.
///
/// The format is the `handler` file's own (one IRI), plus `#` comment lines and blank lines, so
/// migrating a space is a copy of its `handler` file. Anything but exactly one IRI is
/// [`HostHandlerEntry::Invalid`], never [`Absent`](HostHandlerEntry::Absent): an operator who
/// wrote an entry meant to decide, and falling back to the drop tree on a typo would undo the
/// pin silently.
fn host_space_handler(dir: &Path, space: &str) -> HostHandlerEntry {
    if !is_single_segment(space) {
        return HostHandlerEntry::Invalid(format!(
            "`{space}` is not a single path segment, so it has no entry"
        ));
    }
    let path = dir.join(space);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HostHandlerEntry::Absent,
        Err(e) => return HostHandlerEntry::Invalid(format!("cannot read {}: {e}", path.display())),
    };
    let named: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    match named.as_slice() {
        [one] => match Iri::parse(*one) {
            Ok(_) => HostHandlerEntry::Names((*one).to_string()),
            Err(e) => HostHandlerEntry::Invalid(format!(
                "{} names `{one}`, which is not an IRI: {e}",
                path.display()
            )),
        },
        [] => HostHandlerEntry::Invalid(format!("{} names no handler", path.display())),
        many => HostHandlerEntry::Invalid(format!(
            "{} names {} handlers; it must name exactly one",
            path.display(),
            many.len()
        )),
    }
}

/// What a space's tuple fires, decided by the host.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HandlerDecision {
    /// The host's entry names it (and the `handler` file, if any, agrees).
    Fire(String),
    /// MIGRATION: no host entry, so the drop-tree `handler` file still decides — today's
    /// behavior, said out loud at start-up and on the first tuple (see
    /// [`space_handler_lines`]).
    Fallback(String),
    /// Nothing fires; a tuple is dead-lettered when the space has a `handler` file (the
    /// reactor's refusal), and left alone when it has none. Says why.
    Refuse(String),
    /// Neither a host entry nor a `handler` file: not a reactive space.
    NotReactive,
}

/// ★ The rule for what a space fires (ledger #887), given the host's entry and the target the
/// space's `handler` file names:
///
/// | host entry       | `handler` file    | fires                                         |
/// |------------------|-------------------|-----------------------------------------------|
/// | names `H`        | absent, or `H`    | `H`                                           |
/// | names `H`        | names `F` ≠ `H`   | nothing: REFUSED, dead-lettered with a note naming `F` |
/// | invalid          | any               | nothing (refused when there is a file)        |
/// | absent           | names `F`         | `F`: the MIGRATION fallback, named at start-up |
/// | absent           | absent            | nothing: not reactive                         |
///
/// A disagreement is refused rather than resolved in the host's favor because a file that no
/// longer matches its pin means the drop tree was rewritten, or the operator changed one and
/// not the other — either way somebody should look, and a dead letter is the loud place (the
/// hook logs it, the heartbeat fails on it, `retry=` re-runs it once the two agree).
///
/// The fallback, rather than refusing an unpinned space: the writer runs live booking and
/// contact spaces off `handler` files, and refusing would dead-letter every booking from the
/// deploy until someone migrated — ledger #638's eight silent days, made loud but not avoided.
/// Instead start-up names every unpinned space with the exact command that pins it, and the
/// first tuple each one fires under the fallback is logged too (a space created after start-up,
/// or retargeted, is said out loud). ⚠ Until a space is pinned the file still decides, so the
/// hole stays open on that space; pinning closes it.
fn decide_space_handler(entry: &HostHandlerEntry, file: Option<&str>) -> HandlerDecision {
    match (entry, file) {
        (HostHandlerEntry::Names(host), None) => HandlerDecision::Fire(host.clone()),
        (HostHandlerEntry::Names(host), Some(file)) if file == host => {
            HandlerDecision::Fire(host.clone())
        }
        (HostHandlerEntry::Names(host), Some(file)) => HandlerDecision::Refuse(format!(
            "its `handler` file names `{file}` but the host's entry names `{host}`"
        )),
        (HostHandlerEntry::Invalid(why), _) => HandlerDecision::Refuse(why.clone()),
        (HostHandlerEntry::Absent, Some(file)) => HandlerDecision::Fallback(file.to_string()),
        (HostHandlerEntry::Absent, None) => HandlerDecision::NotReactive,
    }
}

/// The host entry for `space`, or [`HostHandlerEntry::Absent`] when there is no config home.
fn host_handler_entry(handler_dir: Option<&Path>, space: &str) -> HostHandlerEntry {
    handler_dir.map_or(HostHandlerEntry::Absent, |dir| {
        host_space_handler(dir, space)
    })
}

/// A path quoted for a POSIX shell, so a printed command survives a space in a path.
fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// The start-up lines for [`decide_space_handler`]: one per space whose target is NOT the
/// host's decision alone — every space on the migration fallback (with the command that pins
/// it), every space whose file disagrees with its pin, and every invalid entry. A space the host
/// has pinned and whose file agrees (or is absent) says nothing. Sorted by space.
fn space_handler_lines(root: &Path, handler_dir: Option<&Path>) -> Vec<String> {
    let mut lines = Vec::new();
    for space in space_dirs(root) {
        let file_path = root.join(&space).join("handler");
        let file = read_handler_file(&file_path);
        let entry = host_handler_entry(handler_dir, &space);
        match decide_space_handler(&entry, file.as_deref()) {
            HandlerDecision::Fallback(target) => lines.push(match handler_dir {
                Some(dir) => format!(
                    "ikigai: space `{space}`: fires `{target}` from {}, a file in the drop tree \
                     anyone who can write the workspace can retarget, because the host entry {} \
                     is ABSENT (the migration fallback, ledger #887). If `{target}` is right, pin \
                     it: mkdir -p {} && cp {} {}",
                    file_path.display(),
                    dir.join(&space).display(),
                    shell_quote(dir),
                    shell_quote(&file_path),
                    shell_quote(&dir.join(&space)),
                ),
                None => format!(
                    "ikigai: space `{space}`: fires `{target}` from {}, a file in the drop tree, \
                     and there is no config home to hold {SPACE_HANDLER_DIR}/{space} (the \
                     migration fallback, ledger #887)",
                    file_path.display()
                ),
            }),
            HandlerDecision::Refuse(why) => lines.push(format!(
                "ikigai: space `{space}`: REFUSED, nothing fires: {why}; {}",
                if file.is_some() {
                    "each tuple is dead-lettered until the host entry and the `handler` file agree"
                } else {
                    "its tuples wait in the inbox"
                }
            )),
            HandlerDecision::Fire(_) | HandlerDecision::NotReactive => {}
        }
    }
    lines
}

/// The space directories under `root`, sorted.
fn space_dirs(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = match std::fs::read_dir(root) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// A space's `handler` file's target, read the way the reactor reads it (trimmed; empty = none).
fn read_handler_file(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let uri = raw.trim();
    (!uri.is_empty()).then(|| uri.to_string())
}

/// The spaces the heartbeat reports: every space with a `handler` file (as
/// [`ikigai_intray::dead_letters`] counts them) AND every space the host has an entry for, so
/// a pinned space whose `handler` file was removed still has its dead letters counted.
fn reported_spaces(root: &Path, handler_dir: Option<&Path>) -> Vec<String> {
    space_dirs(root)
        .into_iter()
        .filter(|space| {
            read_handler_file(&root.join(space).join("handler")).is_some()
                || host_handler_entry(handler_dir, space) != HostHandlerEntry::Absent
        })
        .collect()
}

/// The default handler authority: the three tuplespace verbs, so a handler can compose within
/// the fabric (drop results, read and take from spaces) and touch nothing else.
fn tuplespace_verbs() -> ikigai_core::Capability {
    ikigai_core::Capability::scoped(vec![
        ikigai_intray::CAP_OUT.to_string(),
        ikigai_intray::CAP_READ.to_string(),
        ikigai_intray::CAP_TAKE.to_string(),
    ])
}

/// Is `name` usable as ONE path segment? The reactor hands the host a space name, and the
/// host turns it into a filename under [`space_authority_dir`]; a name that could climb out
/// of that directory must never get that far. Space names come from directory entries today,
/// which already cannot contain `/`, but that is a property of the caller: this check makes
/// the non-escalation hold whatever produced the name. The rule is the workspace's one rule
/// for a joined name ([`ikigai_resolve::is_plain_file_name`]), so a drive prefix (`C:x`) or a
/// Windows device name is refused here too (ledger #1307).
fn is_single_segment(name: &str) -> bool {
    ikigai_resolve::is_plain_file_name(name)
}

/// The HOST's answer to "what does this space's handler run under?", read FRESH from
/// `<dir>/<space>` on every call — so an edit takes effect on the next tuple with no restart,
/// exactly as the old in-tree `cap` file did.
///
/// The file is the `cap` format ([`ikigai_intray::parse_scopes`]: one scope IRI per line,
/// blank lines and `#` comments ignored), and its scopes are MINTED as they stand: the host
/// is the authority, which is the point of keeping the file out of the drop tree. `None`
/// (no file, a file listing no scopes, an unreadable file, or a name that is not a single
/// path segment) means "no host grant": the reactor falls back to [`tuplespace_verbs`].
fn host_space_authority(dir: &Path, space: &str) -> Option<ikigai_core::Capability> {
    if !is_single_segment(space) {
        return None;
    }
    let path = dir.join(space);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            let mut scopes = ikigai_intray::parse_scopes(&raw);
            if space == contactblock::CONTACT_SPACE {
                scopes = without_mail_attach(scopes);
            }
            (!scopes.is_empty()).then(|| ikigai_core::Capability::scoped(scopes))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        // Present but unreadable is an operator's mistake worth a line: the handler is about
        // to be denied, and the `.err` note will name a scope, not this file.
        Err(e) => {
            eprintln!(
                "{} ikigai: space authority: cannot read {} ({e}); space `{space}` runs under the tuplespace verbs only",
                stamp(),
                path.display()
            );
            None
        }
    }
}

/// The public contact path never attaches: its handler mails an inquiry a stranger wrote,
/// so `urn:email:send`'s `attach` (which reads a named resource and mails it out) stays out
/// of its reach whatever the operator's `space-authority/contact` file lists. A host file
/// mints a SCOPED capability, whose grants are exact (`Capability::allows`), so dropping the
/// one scope [`ikigai_email::CAP_ATTACH`] is the whole of it; `urn:cap:email:send` stays.
fn without_mail_attach(scopes: Vec<String>) -> Vec<String> {
    scopes
        .into_iter()
        .filter(|scope| scope != ikigai_email::CAP_ATTACH)
        .collect()
}

/// The host's space reactor over `root`, firing handlers through `resolver`.
///
/// Every space's handler authority comes from the HOST ([`host_space_authority`] over
/// `authority_dir`), never from the space tree: the reactor is built with
/// [`SpaceReactor::with_host_authority`](ikigai_intray::SpaceReactor::with_host_authority),
/// so it never reads a space's `cap` file at all. A space the host has no file for runs under
/// [`tuplespace_verbs`].
///
/// ★ Ledger #638: PR #347 (ledger #445) correctly stopped a `cap` file from MINTING authority
/// and made it attenuate this reactor's ceiling instead — but the ceiling was the three
/// tuplespace verbs and nothing widened it for any space, so every handler that needed more
/// (the bookings handler needs lisp, calendar, mail, secrets, net) was denied before it
/// started. Every web booking dead-lettered for eight days and nothing said so.
///
/// WHAT each space fires is the host's too (ledger #887): the reactor is built with
/// [`SpaceReactor::with_host_handler`](ikigai_intray::SpaceReactor::with_host_handler) over
/// `<config home>/space-handler/`, by the rule in [`decide_space_handler`].
fn space_reactor(
    root: PathBuf,
    resolver: Arc<dyn ikigai_resolve::Resolver>,
    config_home: Option<PathBuf>,
) -> ikigai_intray::SpaceReactor {
    let authority_dir = config_home
        .as_ref()
        .map(|home| home.join(SPACE_AUTHORITY_DIR));
    let handler_dir = config_home.map(|home| home.join(SPACE_HANDLER_DIR));
    // Each (space, line) is said once per process: the first tuple a space fires under the
    // fallback, or the first one refused for a given reason. Per-tuple refusals are already
    // loud through the dead-letter hook.
    let said = std::sync::Mutex::new(std::collections::HashSet::<String>::new());
    let reactor = ikigai_intray::SpaceReactor::new(root, resolver, tuplespace_verbs());
    // The same codec as every `out` over this root (ledger #3686, see [`space_seal`]).
    let reactor = match space_seal::space_codec() {
        Some(codec) => reactor.with_codec(codec),
        None => reactor,
    };
    reactor
        .with_host_authority(move |space| {
            authority_dir
                .as_deref()
                .and_then(|dir| host_space_authority(dir, space))
        })
        .with_host_handler(move |space, file| {
            let entry = host_handler_entry(handler_dir.as_deref(), space);
            let (fire, line) = match decide_space_handler(&entry, file) {
                HandlerDecision::Fire(uri) => (Some(uri), None),
                HandlerDecision::Fallback(uri) => {
                    let line = format!(
                        "ikigai: space `{space}`: firing `{uri}` from its drop-tree `handler` \
                         file, because the host has no {SPACE_HANDLER_DIR}/{space} entry (the \
                         migration fallback, ledger #887)"
                    );
                    (Some(uri), Some(line))
                }
                HandlerDecision::Refuse(why) => (
                    None,
                    Some(format!(
                        "ikigai: space `{space}`: REFUSED, nothing fires: {why}"
                    )),
                ),
                HandlerDecision::NotReactive => (None, None),
            };
            if let Some(line) = line {
                let mut said = said.lock().unwrap_or_else(|p| p.into_inner());
                if said.insert(line.clone()) {
                    eprintln!("{} {line}", stamp());
                }
            }
            fire
        })
        // Loud at the moment it happens, so the daemon log shows it (ledger #638). The
        // heartbeat reports the standing count; this is the event.
        .on_dead_letter(|space, tuple, reason| {
            eprintln!("{} {}", stamp(), dead_letter_line(space, tuple, reason));
        })
}

/// One start-up line per space whose `cap` file the host reactor will NOT read, naming the
/// space, the inert file, and where its scopes belong now. Not a refusal: refusing to start
/// would take the writer daemon down on the deploy that fixes it.
fn inert_cap_file_lines(
    reactor: &ikigai_intray::SpaceReactor,
    root: &Path,
    authority_dir: Option<&Path>,
) -> Vec<String> {
    reactor
        .ignored_cap_files()
        .into_iter()
        .map(|space| {
            let inert = root.join(&space).join("cap");
            match authority_dir {
                Some(dir) => {
                    let home = dir.join(&space);
                    // A space with a `cap` file and no `handler` (bug's `contacts`, today) is
                    // named too — the file is still inert — but must not claim a handler runs.
                    let state = if !root.join(&space).join("handler").is_file() {
                        "the space has no handler, so nothing runs under either file today"
                    } else if home.is_file() {
                        "present, and it is what the handler runs under"
                    } else {
                        "ABSENT, so the handler runs under the tuplespace verbs only"
                    };
                    format!(
                        "ikigai: space `{space}`: {} is INERT (the host decides handler authority); its scopes belong in {} ({state})",
                        inert.display(),
                        home.display()
                    )
                }
                None => format!(
                    "ikigai: space `{space}`: {} is INERT (the host decides handler authority), and there is no config home to hold {SPACE_AUTHORITY_DIR}/{space}: the handler runs under the tuplespace verbs only",
                    inert.display()
                ),
            }
        })
        .collect()
}

/// The persistent jobs this host registers on its own time registry.
#[derive(Clone, Copy, Debug)]
enum HostJob {
    /// `urn:time:now`, the tab-bar clock.
    Clock,
    /// `urn:view:derive:tick`, the standing calendar sync.
    Derive,
    /// `urn:booking:drain`, the edge drain (`drain.scm`).
    Drain,
    /// `urn:host:heartbeat`, the health file a watcher reads.
    Heartbeat,
}

/// The capability each host job fires under — what it RESOLVES, not what the host holds.
///
/// A job fires under exactly this (clamped to the registry's ceiling, which is root here), so
/// this is where "the host scheduled it" stops meaning "it runs at root":
///
/// - **Clock** — `urn:time:now` declares no `requires` and reads nothing else, so it gets the
///   EMPTY capability: it can resolve the one public resource it needs and nothing more.
/// - **Heartbeat** — `urn:host:heartbeat` requires exactly [`CAP_KERNEL_INSPECT`] (declared on
///   its action and re-checked inside), reads the registry directly and writes its file with
///   `std::fs`. So exactly that one scope.
/// - ⚠ **Derive and Drain keep ROOT — a stated limit, not a default.** Their reach is not
///   the host's to enumerate: the derive composes calendars (`urn:cap:personal:calendar:*`
///   read AND write), the org agenda, and `urn:view:ingest`, which reads and rewrites the org
///   files named in `calendar.json` through the path-parameterized `urn:cap:fs:{action}:{path}`
///   grammar — so its true scope is a function of a config file. The drain runs `drain.scm`
///   from the workspace, a program whose reach is whatever it says. A scope guessed here
///   would fail CLOSED in the one place no test in this repo reaches — the daemon on bug, under
///   EventKit — and stop the calendar sync or the booking pipeline with a `denied` in the
///   health report as the only signal. Both are registered only by this process, from its own
///   configuration, and a caller can neither borrow their authority (a caller's job carries
///   its own), cancel them, nor read their output (`urn:time:*` gates both on covering the
///   job's authority, and root is covered only by root).
fn host_job_authority(job: HostJob) -> ikigai_core::Capability {
    use ikigai_core::Capability;
    match job {
        HostJob::Clock => Capability::scoped(Vec::<String>::new()),
        HostJob::Heartbeat => Capability::scoped([CAP_KERNEL_INSPECT]),
        HostJob::Derive | HostJob::Drain => Capability::root(),
    }
}

/// How often to drain the edge, from `IKIGAI_DRAIN_EVERY` (`30s`, `5m`, `1h`). `None`
/// disables it — the drain still runs on demand, just not on a timer. A floor of 15s keeps
/// a fat-fingered `1s` from hammering the wire.
fn drain_every() -> Option<std::time::Duration> {
    let spec = std::env::var("IKIGAI_DRAIN_EVERY").ok()?;
    let spec = spec.trim();
    let (digits, unit) = spec.split_at(spec.len().saturating_sub(1));
    let n: u64 = digits.parse().ok()?;
    let seconds = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        _ => return None,
    };
    (seconds >= 15).then(|| std::time::Duration::from_secs(seconds))
}

/// Where a handed-out link's token is looked up. See [`ClientRegistry`].
const CLIENT_TEMPLATE: &str = "urn:client:{token}";

/// The capability to look up a client record — deliberately its OWN grant, not filesystem
/// authority. See `ClientRegistry`.
pub const CAP_CLIENT_READ: &str = "urn:cap:client:read";

/// Who a handed-out booking link belongs to: `urn:client:{token}` → the JSON record at
/// `<workspace>/clients/<token>.json`.
///
/// Bound on the public edge so a submission carrying a link token can say WHO it came
/// from. The point of it being an endpoint rather than a plain file read is the capability:
/// the edge grants `urn:cap:client:read`, which buys exactly one thing — "given a token,
/// tell me the client" — and not the filesystem authority that reading the file directly
/// would need. A door that can attribute a booking still cannot read anything else.
///
/// Administration is the file system, on purpose: issue a client by writing the file,
/// revoke by deleting it. There is no registry format to keep, and nothing to restart.
struct ClientRegistry {
    root: PathBuf,
}

impl ClientRegistry {
    fn new(root: PathBuf) -> Self {
        ClientRegistry { root }
    }
}

#[async_trait::async_trait]
impl Endpoint for ClientRegistry {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows(CAP_CLIENT_READ) {
            return Err(Error::Denied(
                format!("reading a client record requires `{CAP_CLIENT_READ}`").into(),
            ));
        }
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint(format!(
                "a client record is read with Source, not {:?}",
                inv.request.verb
            )));
        }
        // The token becomes a FILENAME, so it is re-checked here rather than trusted from
        // whoever built the IRI — this is the last place before it touches a path.
        let token = inv
            .request
            .target
            .as_str()
            .rsplit(':')
            .next()
            .unwrap_or_default();
        if !ikigai_intake::token_shaped(token) {
            return Err(Error::NotFound(format!("no client `{token}`")));
        }
        let path = self.root.join("clients").join(format!("{token}.json"));
        let bytes = std::fs::read(&path)
            .map_err(|_| Error::NotFound("no client for that token".to_string()))?;
        Ok(Representation::new(
            ReprType::new("application/json"),
            bytes,
        ))
    }

    fn name(&self) -> &str {
        "client"
    }

    fn describe(&self) -> Description {
        Description::new("client")
            .title("Client record")
            .summary(
                "Who a handed-out link belongs to. Issue a client by writing \
                 clients/<token>.json in the workspace; revoke by deleting it.",
            )
            .verb(Verb::Source)
            // The `{token}` of `urn:client:{token}`. Without it the manifold cannot form
            // the IRI from the contract and the action is undrivable from
            // `urn:kernel:actions`, however reachable it is by direct resolution.
            .input(
                ArgSpec::new("token")
                    .binding()
                    .class(XSD_STRING)
                    .summary("the handed-out token: the `{token}` of `urn:client:{token}`"),
            )
            .requires(CAP_CLIENT_READ)
            .output("application/json")
    }
}

/// The capability to ISSUE a client link. Deliberately distinct from reading one, and
/// never granted to the public edge: the door may name a client, only the host may mint one.
pub const CAP_CLIENT_ISSUE: &str = "urn:cap:client:issue";

/// Where an issued link points. Override with `IKIGAI_BOOKING_URL`.
fn booking_url() -> String {
    std::env::var("IKIGAI_BOOKING_URL")
        .unwrap_or_else(|_| "https://www.bosatsu.net/book.html".to_string())
}

// Percent-encode a query VALUE (RFC 3986 unreserved set kept, everything else escaped):
// `ikigai_fn::html::url_segment` (ledger #1868), the same encoder the link pages use.
use ikigai_fn::html::url_segment as urlencode;

/// A URL-safe opaque token. 16 bytes of OS randomness, hex — inside the alphabet and
/// length `ikigai_intake::token_shaped` will accept.
fn mint_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Error::Endpoint(format!("no randomness available: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A human name reduced to an id: `"Jane Doe"` → `"jane-doe"`.
fn slug(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.extend(ch.to_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// Issue a booking link for a client: `urn:client:issue`.
///
/// Mints a token, writes `<workspace>/clients/<token>.json`, and answers with the link to
/// send. The whole administration surface is two file operations — this writes the record,
/// and revoking is `rm` — so there is no registry to keep consistent and nothing to restart.
///
/// The optional `earliest`/`latest` are the reason this exists rather than a shell script:
/// they ride in the record, get attested into the submission as `via-earliest` (never
/// confusable with a field the visitor typed), and let one client book outside the hours
/// everyone else sees. Policy travels with identity.
struct ClientIssue {
    root: PathBuf,
}

#[async_trait::async_trait]
impl Endpoint for ClientIssue {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !inv.capability.allows(CAP_CLIENT_ISSUE) {
            return Err(Error::Denied(
                format!("issuing a client link requires `{CAP_CLIENT_ISSUE}`").into(),
            ));
        }
        if inv.request.verb != Verb::Sink {
            return Err(Error::Endpoint(format!(
                "issue a client with Sink, not {:?}",
                inv.request.verb
            )));
        }

        // Named argument first, urlencoded `content` second — so this Sink is drivable by a
        // pipe and by a form POST, not only by a hand-written argument list.
        let arg = |name: &str| -> Result<Option<String>> {
            let value = crate::decide::param(inv, name)?;
            Ok((!value.is_empty()).then_some(value))
        };
        let name = arg("name")?.ok_or_else(|| Error::MissingArgument("name".to_string()))?;
        let id = arg("id")?.unwrap_or_else(|| slug(&name));
        if id.is_empty() {
            return Err(Error::InvalidArgument {
                name: "id".to_string(),
                detail: "a client needs an id (or a name to derive one from)".to_string(),
            });
        }

        let mut record = serde_json::Map::new();
        record.insert("id".to_string(), serde_json::Value::String(id.clone()));
        record.insert("name".to_string(), serde_json::Value::String(name.clone()));
        for field in ["email", "organisation", "note"] {
            if let Some(value) = arg(field)? {
                record.insert(field.to_string(), serde_json::Value::String(value));
            }
        }
        // An hour outside 0..=23 would silently produce a window nobody can book in.
        for field in ["earliest", "latest"] {
            if let Some(value) = arg(field)? {
                let hour: u8 = value.parse().ok().filter(|h| *h <= 23).ok_or_else(|| {
                    Error::InvalidArgument {
                        name: field.to_string(),
                        detail: format!("`{value}` is not an hour 0..23"),
                    }
                })?;
                record.insert(field.to_string(), serde_json::Value::from(hour));
            }
        }

        let token = mint_token()?;
        let dir = self.root.join("clients");
        std::fs::create_dir_all(&dir)
            .map_err(|e| Error::Endpoint(format!("cannot create {}: {e}", dir.display())))?;
        let path = dir.join(format!("{token}.json"));
        let body = serde_json::to_vec_pretty(&serde_json::Value::Object(record))
            .map_err(|e| Error::Endpoint(format!("cannot serialise the record: {e}")))?;
        std::fs::write(&path, &body)
            .map_err(|e| Error::Endpoint(format!("cannot write {}: {e}", path.display())))?;

        let mut link = format!("{}?k={}", booking_url(), token);
        // Pre-fill what we already know, so the client types as little as possible. These
        // are convenience only — they are editable, unlike the token.
        for (param, value) in [("name", Some(name.clone())), ("email", arg("email")?)] {
            if let Some(value) = value {
                link.push_str(&format!("&{param}={}", urlencode(&value)));
            }
        }

        // Sending is opt-in and never the default: minting a link is local and reversible,
        // putting it in someone's inbox is neither.
        let mut sent = String::new();
        if arg("send")?.is_some_and(|v| matches!(v.as_str(), "yes" | "true" | "1")) {
            let to = arg("email")?.ok_or_else(|| Error::InvalidArgument {
                name: "send".to_string(),
                detail: "nothing to send to — this client has no `email`".to_string(),
            })?;
            let text = format!(
                "Hello {name},\n\nHere is your personal link for scheduling time with me. \
                 It stays valid, so keep it somewhere you'll find it again:\n\n{link}\n\n\
                 Offer whichever hours suit you and I'll confirm one.\n\nBrian\n"
            );
            inv.issue(
                Request::new(
                    Verb::Sink,
                    Iri::parse("urn:email:send").expect("literal IRI"),
                )
                .with_arg("to", ArgRef::Inline(to.clone().into_bytes()))
                .with_arg("subject", ArgRef::Inline(b"Your scheduling link".to_vec()))
                .with_arg("content", ArgRef::Inline(text.into_bytes())),
            )
            .await?;
            sent = format!("sent to {to}\n");
        }

        Ok(Representation::new(
            ReprType::new("text/plain").with_param("charset", "utf-8"),
            format!("{link}\nclient: {id}\nrecord: {}\n{sent}", path.display()).into_bytes(),
        ))
    }

    fn name(&self) -> &str {
        "client-issue"
    }

    fn describe(&self) -> Description {
        Description::new("client-issue")
            .title("Issue a client booking link")
            .summary(
                "Mints a token, writes the client record, and answers with the link to \
                 send. Revoke by deleting the record. `earliest`/`latest` widen the \
                 booking window for this client alone.",
            )
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary("issue — mint a durable booking link for one client")
                    .requires(CAP_CLIENT_ISSUE)
                    .input(
                        ArgSpec::new("name")
                            .class(XSD_STRING)
                            .summary("the client's name"),
                    )
                    .input(
                        ArgSpec::new("id")
                            .optional()
                            .class(XSD_STRING)
                            .summary("short id recorded on their bookings (default: from name)"),
                    )
                    .input(
                        ArgSpec::new("email")
                            .optional()
                            .class(XSD_STRING)
                            .summary("pre-filled in the link, and where `send=yes` posts it"),
                    )
                    .input(
                        ArgSpec::new("organisation")
                            .optional()
                            .class(XSD_STRING)
                            .summary("their org"),
                    )
                    .input(
                        ArgSpec::new("note")
                            .optional()
                            .class(XSD_STRING)
                            .summary("a note to yourself"),
                    )
                    // An HOUR, 0..23 — `xsd:integer` rather than `xsd:time`: the value is a
                    // bare hour number, and the endpoint parses it as one.
                    .input(
                        ArgSpec::new("earliest")
                            .optional()
                            .class(XSD_INTEGER)
                            .summary("earliest bookable hour for THIS client, host-local 0..23"),
                    )
                    .input(
                        ArgSpec::new("latest")
                            .optional()
                            .class(XSD_INTEGER)
                            .summary("latest bookable hour for THIS client, host-local 0..23"),
                    )
                    // ⚠ `xsd:string`, not `xsd:boolean`: the accepted spellings are `yes`
                    // and `no`, which are not the XSD boolean lexical space (`true`/`false`/
                    // `1`/`0`). The `one_of` is the real constraint.
                    .input(
                        ArgSpec::new("send")
                            .optional()
                            .class(XSD_STRING)
                            .one_of(["yes", "no"])
                            .default_value("no")
                            .summary("email the link to them (default no)"),
                    )
                    // A Sink's pipe and an HTTP form body both arrive as `content`; without
                    // it declared, a mutating action with only by-value inputs cannot be
                    // driven by either.
                    .input(
                        ArgSpec::new("content")
                            .optional()
                            .class(XSD_STRING)
                            .summary(
                                "a urlencoded body; the inputs above are read from it when \
                                 they are not named arguments",
                            ),
                    ),
            )
            .output("text/plain; charset=utf-8")
    }
}

/// The booking intake, validated before serving, asking the keyed block set when the config
/// home's `booking.json` names one.
fn booking_submit() -> ikigai_intake::IntakeEndpoint {
    // The CLI checks before constructing a kernel; library constructors have no Result
    // channel and follow the host's fail-fast convention, as `intakes::bind` does.
    let block = booking::configured().unwrap_or_else(|e| panic!("{e}"));
    ikigai_intake::try_submit(booking_intake_with(block)).unwrap_or_else(|e| panic!("{e}"))
}

/// The public contact form's accepted fields. Each `summary` is human-facing on purpose:
/// it is what `?description` projects and a generated form renders as the field's LABEL,
/// so the validation and the UI come from ONE declaration and cannot drift.
fn contact_intake() -> ikigai_intake::IntakeConfig {
    use ikigai_intake::IntakeField as F;
    ikigai_intake::IntakeConfig {
        id: "contact".to_string(),
        space: "urn:space:contact".to_string(),
        fields: vec![
            F::required("name", "Your name"),
            F::required("email", "Your email address"),
            F::optional("organisation", "Organisation"),
            F::required("message", "Your message"),
        ],
        email_field: Some("email".to_string()),
        honeypot: Some("_honey".to_string()),
        requires: "urn:cap:contact:submit".to_string(),
        clients: Some(CLIENT_TEMPLATE.to_string()),
        attests: Vec::new(),
        // A plain form POST (JS off) lands the browser on the response, so send it to the
        // site's own styled confirmation page rather than dead-ending on a bare "received".
        // The confirmation lives in bosatsu.net's own template (header, footer, fonts), so
        // there is no interstitial CSS here to keep in sync with the site.
        redirect: Some("https://www.bosatsu.net/thanks.html".to_string()),
        check_blocked: true,
        fixed_fields: Default::default(),
        blocklist: None,
        block_key: None,
    }
}

/// The public booking request's accepted fields. The visitor offers THEIR hours and zone;
/// the handler finds a mutually free slot. The host's freebusy never leaves the machine —
/// a visitor never sees a calendar, they only propose availability. Without a block set, as
/// a host with no `booking.json` serves it.
#[cfg(test)]
fn booking_intake() -> ikigai_intake::IntakeConfig {
    booking_intake_with(None)
}

/// [`booking_intake`], asking `block`'s keyed block set instead of `urn:decisions` when given.
fn booking_intake_with(block: Option<&booking::Block>) -> ikigai_intake::IntakeConfig {
    use ikigai_intake::IntakeField as F;
    ikigai_intake::IntakeConfig {
        id: "booking".to_string(),
        space: "urn:space:bookings".to_string(),
        fields: vec![
            F::required("name", "Your name"),
            F::required("email", "Your email address"),
            F::required("period", "When would you like to meet?").one_of([
                "week",
                "next-week",
                "month",
                "today",
                "tomorrow",
            ]),
            // The specific-date picker, optional: a chosen date overrides the period above.
            // The handler validates the shape and the availability endpoint the substance —
            // this is the convenience half. A generated form renders it as an HTML5 date input
            // (keyed on the field name, the same way the zone field becomes a picker).
            F::optional("date", "Or pick a specific date").max_len(40),
            // ★ TWO TIMES, NOT ONE BOX OF PROSE. Both optional: leaving them blank is "I'm
            // flexible", which defaults to business hours in the handler's `visitor-hours-for`.
            //
            // These replaced a single free-text `hours` because two real prospects were lost
            // typing the natural answer into it — one wanted a RANGE ("any time between 10:00
            // and 16:00"), the other a POINT ("1630 hrs BST"), and a field validated as
            // clock-hours could express neither. Two boxes hold both exactly: the pair is a
            // range, the same time in both is that exact minute (the handler never rounds it),
            // and one of the two alone is open-ended in that direction. Nothing has to guess.
            //
            // Bounded tightly on purpose: a clock time is a handful of characters, so the door
            // has no reason to accept more, and the reactor behind it never sees more.
            F::optional(
                "from",
                "Earliest time that suits you, in YOUR timezone (e.g. 10:00)",
            )
            .max_len(40),
            F::optional(
                "until",
                "Latest time that suits you (e.g. 16:00). For one specific time, put it in \
                 both boxes; leave both blank for any business hour",
            )
            .max_len(40),
            // ★ SUPERSEDED BY `from`/`until`, AND STILL DECLARED ON PURPOSE. `legacy()` stops
            // the generated form offering it while links, email templates and API callers that
            // already send it keep working. Deleting the declaration was the tempting move and
            // is the wrong one: an UNDECLARED field is dropped, not refused (see ikigai-intake's
            // `invoke`), so an old caller's stated hours would vanish in silence — a request
            // losing its constraint with nobody told, which is the exact failure this whole
            // change exists to end. Refusing loudly would at least be honest; carrying it is
            // better still, and the handler demotes it to `preference` when `from`/`until` also
            // arrive, so the two statements never fight.
            F::optional(
                "hours",
                "Hours that suit you, in YOUR timezone (24-hour, space separated — e.g. 9 10 14)",
            )
            .legacy()
            .max_len(500),
            // No "e.g. Europe/London" hint: a generated form offers a zone picker, and the
            // label is what it renders. The server still checks the name against tzdata.
            F::required("zone", "Your timezone").iana_zone(),
            F::optional(
                "preference",
                "Anything to note? (e.g. nothing before 10, not right after lunch)",
            ),
        ],
        email_field: Some("email".to_string()),
        honeypot: Some("_honey".to_string()),
        requires: "urn:cap:booking:submit".to_string(),
        clients: Some(CLIENT_TEMPLATE.to_string()),
        // A client's own booking window rides in as `via-earliest`/`via-latest`, which the
        // handler may widen on — and which the visitor cannot type, because the submitted
        // field would be `earliest`, not `via-earliest`.
        attests: vec!["earliest".to_string(), "latest".to_string()],
        // A booking is scheduled asynchronously; the plain `received` acknowledgement is right
        // (there is no slot to show yet). Left un-redirected deliberately.
        redirect: None,
        // Reject a blocked scheduler at the edge, before the request drains to bug (bug's
        // booking-handler `blocked?` stays as backstop). A configured `blocklist` overrides
        // the legacy `urn:decisions` check; without `booking.json` that check is the one asked.
        check_blocked: true,
        fixed_fields: Default::default(),
        blocklist: block.map(|block| block.blocklist.clone()),
        block_key: block.map(|block| block.key.clone()),
    }
}

/// Where outbound mail is submitted and who it says it is from. Read from the host config
/// file (`~/.config/ikigai/config.toml`: `mail.host` / `mail.port` / `mail.from`) — the one
/// place the daemon and the CLI both read, so they cannot diverge. The matching environment
/// variables remain as an override for CI and containers.
///
/// The host and port default to a local MTA on the standard port (the deliverable path, since
/// that MTA owns the onward relay and its credentials). `from` has NO usable default: unset
/// means unconfigured, and `urn:email:send` refuses to send with an empty sender rather than
/// ship a placeholder (`ikigai@localhost`) that a sender-aligned relay silently rejects.
fn email_config() -> ikigai_email::EmailConfig {
    let default = ikigai_email::EmailConfig::default();
    // File first (the home), then the env var (the escape hatch).
    let setting = |key: &str, env: &str| config::get(key).or_else(|| std::env::var(env).ok());
    ikigai_email::EmailConfig {
        host: setting("mail.host", "IKIGAI_SMTP_HOST").unwrap_or(default.host),
        port: setting("mail.port", "IKIGAI_SMTP_PORT")
            .and_then(|p| p.parse().ok())
            .unwrap_or(default.port),
        from: setting("mail.from", "IKIGAI_MAIL_FROM").unwrap_or_default(),
    }
}

/// This process's INSTANCE NAME — the key config properties are scoped by
/// (`<name>.derive_every`), so behavior attaches to a named instance, never to
/// the binary: a REPL is "repl", the headless agent "daemon", a served kernel
/// "serve", and `--name` mints others. First write wins; defaults to "repl".
pub fn set_instance_name(name: impl Into<String>) {
    let _ = INSTANCE_NAME.set(name.into());
}

/// This process's instance name (see [`set_instance_name`]).
pub fn instance_name() -> &'static str {
    INSTANCE_NAME.get().map(String::as_str).unwrap_or("repl")
}

/// The standing-sync registration, for hosts that report their own startup
/// state: `Some(interval)` when `<instance>.derive_every` matched this
/// instance's name in calendar.json, `None` when this instance is idle.
pub fn standing_sync_interval() -> Option<std::time::Duration> {
    derive_every()
}

/// One immediate standing-sync pass, for a host that just came up: a daemon
/// restarting after downtime shouldn't wait a full interval to catch up on
/// what it missed. Reports under its own `startup →` label, like each watcher
/// does. No-op when the standing sync isn't registered for this instance.
pub fn startup_derive(kernel: &Arc<Kernel>) {
    if derive_every().is_none() {
        return;
    }
    let request = Request::new(
        Verb::Source,
        Iri::parse("urn:view:derive").expect("valid IRI"),
    );
    match ikigai_resolve::Resolver::issue(kernel.as_ref(), request) {
        Ok((report, _)) => eprintln!(
            "{} ikigai: startup → {}",
            stamp(),
            String::from_utf8_lossy(&report.bytes).trim()
        ),
        Err(e) => eprintln!("{} ikigai: startup → derive failed: {e}", stamp()),
    }
}

static INSTANCE_NAME: OnceLock<String> = OnceLock::new();

/// `<instance>.derive_every` from calendar.json — "300s" / "5m" / "1h". SCOPED
/// ONLY: the standing sync starts on instances explicitly named in the config
/// (a server without `serve.derive_every` never touches the calendar); an
/// unscoped `derive_every` is deliberately ignored.
fn derive_every() -> Option<std::time::Duration> {
    let path = calendar_config_path()?;
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let spec = v[format!("{}.derive_every", instance_name())].as_str()?;
    let (digits, unit) = spec.split_at(spec.len().saturating_sub(1));
    let n: u64 = digits.parse().ok()?;
    let seconds = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        _ => return None,
    };
    (seconds >= 30).then(|| std::time::Duration::from_secs(seconds))
}

/// Watch `root` recursively for the REPL's and the daemon's kernel; on any out-of-band
/// change, cut `urn:file:<rel>` so the cached read recomputes. Kept for the process's
/// lifetime; a watch error disables it silently (caching then invalidates only on
/// kernel-mediated writes — still correct for files written through ikigai).
fn watch_root(kernel: Arc<Kernel>, root: PathBuf) {
    if let Ok(watch) = WorkspaceWatch::start(Arc::downgrade(&kernel), root) {
        // The REPL and the daemon watch for as long as the process runs, which is what the
        // detached thread this replaced did; nothing would ever drop the handle earlier.
        std::mem::forget(watch);
    }
}

/// A filesystem watch over a workspace root on behalf of one kernel: on every out-of-band
/// change under the root (an editor, a deploy replacing a stylesheet, `git checkout`), it
/// cuts the `urn:file:<rel>` dependency the change names, so the kernel's cached read of
/// that file, and every composite over it, recomputes on the next request. A `Sink` through
/// the kernel already does that for writes it can see; this is the half it cannot.
///
/// A kernel-mediated write also produces filesystem events. A delayed event can cut a read
/// cached after the `Sink` returned, causing another recompute with unchanged bytes. Events
/// are not attributed to a particular writer, so they are not suppressed: one may also
/// describe an external edit. There is no guaranteed settle interval or watch-drain barrier;
/// callers should assert fresh content after a write, not immediate cache residency.
///
/// **Dropping it stops the watch.** It holds the platform watcher (FSEvents / inotify), whose
/// own thread delivers each change and applies the cut, and it holds the kernel only weakly,
/// so it neither keeps a kernel alive nor keeps a process (or a test) running. A served
/// process starts ONE with [`watch_workspace`] and holds it for as long as it serves, however
/// many doors share that kernel.
#[must_use = "the watch stops when this is dropped: hold it for as long as the kernel serves"]
pub struct WorkspaceWatch {
    /// Canonical, so it prefixes the paths `notify` reports (see [`Self::start`]).
    root: PathBuf,
    /// Held for the watch's lifetime: dropping it ends the platform watch.
    _watcher: notify::RecommendedWatcher,
    _ui_watcher: Option<notify::RecommendedWatcher>,
}

impl WorkspaceWatch {
    /// Start watching `root` on `kernel`'s behalf.
    fn start(kernel: std::sync::Weak<Kernel>, root: PathBuf) -> std::result::Result<Self, String> {
        // Canonicalize so the prefix matches the paths `notify` reports — it resolves
        // symlinks (notably macOS maps `/var` → `/private/var`), and the relative path
        // is what becomes the `urn:file:<rel>` thread.
        let root = root.canonicalize().unwrap_or(root);
        let prefix = root.clone();
        let ui_watcher = ui::watch(kernel.clone())?;
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            // A watcher error names no path, so there is nothing to cut; a kernel already
            // dropped has no cache left to invalidate.
            let (Ok(event), Some(kernel)) = (res, kernel.upgrade()) else {
                return;
            };
            react_to_file_event(&kernel, &prefix, &event);
        })
        .map_err(|e| e.to_string())?;
        watcher
            .watch(&root, RecursiveMode::Recursive)
            .map_err(|e| format!("{}: {e}", root.display()))?;
        Ok(Self {
            root,
            _watcher: watcher,
            _ui_watcher: ui_watcher,
        })
    }

    /// The directory being watched, canonical.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Watch the workspace ([`file_root`]) on behalf of a SERVED kernel, so a file changed on
/// disk outside the kernel is served fresh on the next request rather than from the cached
/// read until the process restarts (ledger #246, #1425).
///
/// The served constructors ([`kernel_for_with_mounts`], [`served_kernel_hosting`],
/// [`trusted_kernel_with_mounts`] and their shorter forms) bind the cacheable `urn:file:*`,
/// whose reads are `.cacheable().depends_on(target)`, and start no watcher themselves: a
/// constructor is called once per kernel, and a process wants one watcher however many doors
/// share its kernel and however many kernels a test builds. So the HOST starts one here,
/// once, after it has shared its kernel, and holds the handle for as long as it serves.
///
/// `Ok(None)` when the kernel binds no `urn:file:` at all (the calendar-only QUIC surface):
/// there is nothing a change could make stale, so no watch is started. `Err` when the
/// platform watcher cannot start or attach; the kernel still serves correctly for every write
/// made through it, and the caller should say that out-of-band edits will not be seen.
///
/// The watch holds no capability: it only cuts threads, so the door's authority is unchanged.
pub fn watch_workspace(
    kernel: &Arc<Kernel>,
) -> std::result::Result<Option<WorkspaceWatch>, String> {
    let probe = Iri::parse("urn:file:probe").expect("a valid IRI");
    if kernel.describe(&probe).is_none() {
        return Ok(None);
    }
    WorkspaceWatch::start(Arc::downgrade(kernel), file_root()).map(Some)
}

/// What one watcher event cuts on `kernel`: the `urn:file:<rel>` thread of every path it
/// names under `root`, or, when the event is a RESCAN, every `urn:file:` thread a cached
/// entry hangs from.
///
/// ★ A rescan says events were DROPPED and names no file that changed: FSEvents reports
/// `MustScanSubDirs` (with `UserDropped`/`KernelDropped` when its queue overflowed) on the
/// directory to rescan, and inotify reports `IN_Q_OVERFLOW` with no path at all; `notify`
/// delivers both as an event flagged [`Flag::Rescan`](notify::event::Flag::Rescan). Cutting
/// only the paths it names cut at most a directory's thread, so every cached read of a file
/// changed during the overflow stayed stale until that file changed again (ledger #1534). Any
/// file under the root may have changed, so every file thread the cache holds is cut. The
/// root is the whole `urn:file:` space, so that is every `urn:file:` thread; a rescan is
/// rare, and a cut costs one recompute of what hung from it.
fn react_to_file_event(kernel: &Kernel, root: &Path, event: &notify::Event) {
    if event.need_rescan() {
        for thread in cached_file_threads(kernel) {
            kernel.cut(thread);
        }
        return;
    }
    if event.kind.is_access() {
        return; // a read doesn't change content
    }
    for path in &event.paths {
        if is_staging_path(path) {
            continue;
        }
        if let Some(thread) = file_thread(root, path) {
            kernel.cut(thread);
        }
    }
}

// Non-UTF-8 names cannot match ikigai-fs's ASCII staging-name format.
fn is_staging_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(ikigai_fs::is_staging_name)
}

/// Every `urn:file:` dependency a resident cache entry hangs from, read from the cache's
/// own graph face (`urn:kernel:cache as=text/turtle` names each thread with `ik:threadName`).
/// The kernel offers no enumeration of its threads beyond that face, and no cut by prefix.
/// A read that fails cuts nothing, and says so: the staleness it leaves is what a rescan is
/// for, so it must not be silent.
fn cached_file_threads(kernel: &Kernel) -> Vec<String> {
    cached_threads(kernel, "urn:file:")
}

fn cached_threads(kernel: &Kernel, prefix: &str) -> Vec<String> {
    const THREAD_NAME: &str = "https://ikigai-rs.dev/ns#threadName";
    let request = Request::new(
        Verb::Source,
        Iri::parse("urn:kernel:cache").expect("valid IRI"),
    )
    .with_arg("as", ArgRef::Inline(b"text/turtle".to_vec()));
    let turtle = match ikigai_resolve::Resolver::issue(kernel, request) {
        Ok((representation, _)) => representation.bytes,
        Err(e) => {
            eprintln!(
                "{} ikigai: file watcher rescan could not read the cache, so it cut nothing: {e}",
                stamp()
            );
            return Vec::new();
        }
    };
    let mut threads = Vec::new();
    for quad in oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle).for_slice(&turtle) {
        let Ok(quad) = quad else { continue };
        if quad.predicate.as_str() != THREAD_NAME {
            continue;
        }
        if let oxrdf::Term::Literal(name) = &quad.object {
            if name.value().starts_with(prefix) {
                threads.push(name.value().to_string());
            }
        }
    }
    threads
}

/// Watch the org directory and trigger a consolidated-view derivation when an
/// agenda file changes — INSTANT freshness on top of the timer's heartbeat.
/// Debounced (Dropbox delivers edits as event bursts) and gated the same way
/// the standing sync is: only instances with a scoped `derive_every` react
/// (an unsynced instance has no business deriving). The derive itself is
/// idempotent, so a spurious extra trigger costs one no-op pass.
// Native-only, whole function: `notify` is watching the real filesystem
// (FSEvents/inotify), which a wasm build has none of. Both `Instant::now()` calls
// below are the debounce window's baseline (backdated so the first change passes
// straight through) and its reset after a run. Scoped to the fn rather than to the
// two statements because an attribute on an assignment expression is not stable
// (E0658).
#[allow(clippy::disallowed_methods)]
fn watch_org(kernel: Arc<Kernel>) {
    if derive_every().is_none() {
        return; // not a syncing instance
    }
    let Some((dir, files)) = org_config() else {
        return;
    };
    let watched: Vec<String> = files
        .iter()
        .filter_map(|iri| iri.strip_prefix("urn:orgfile:").map(str::to_string))
        .collect();
    let dir = dir.canonicalize().unwrap_or(dir);
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = match notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        }) {
            Ok(watcher) => watcher,
            Err(_) => return,
        };
        if watcher.watch(&dir, RecursiveMode::NonRecursive).is_err() {
            return;
        }
        let mut last_run = std::time::Instant::now() - std::time::Duration::from_secs(60);
        for event in rx.iter().flatten() {
            if event.kind.is_access() {
                continue;
            }
            let changed: Vec<&String> = event
                .paths
                .iter()
                .filter_map(|path| {
                    let name = path.file_name()?.to_string_lossy().into_owned();
                    watched.iter().find(|w| w.as_str() == name)
                })
                .collect();
            if changed.is_empty() {
                continue;
            }
            // ★ CUT FIRST, AND OUTSIDE THE DEBOUNCE. `ikigai-fs` threads a cacheable read
            // under `inv.request.target` — the IRI the HOST bound it at — so an org file
            // read through this mount carries the thread `urn:orgfile:<name>`, not a
            // `urn:file:` one. That is the name to cut, and there is no collision with the
            // workspace watcher's threads even when the two directories share a filename.
            //
            // Two placement decisions, both deliberate:
            //
            // * BEFORE the debounce, because a cut is a hash-set insert and skipping it is
            //   exactly the staleness the thread exists to prevent — the debounce exists to
            //   stop a burst from running N *derivations*, not to stop it invalidating N
            //   caches.
            // * BEFORE the derive, so the derivation itself reads post-change bytes rather
            //   than whatever a cache was holding.
            //
            // ⚠ This is latent today and stated so rather than left to be discovered:
            // `urn:orgfile:{path}` is bound WITHOUT `.cacheable()` (see `local_space`), so
            // every read is live and there is nothing for these cuts to invalidate. They are
            // here because `ikigai-org` 0.1.7 made absolute-period agendas cacheable, which
            // makes mounting the org dir cacheable a reasonable next step — and a host that
            // takes it should not also have to remember this. ⚠ The other half of the
            // residue: this whole watcher is gated on `derive_every()`, so a host that mounts
            // the org dir cacheable and does NOT sync gets no cuts at all. Freshness and
            // syncing are one switch here; separating them is a change to what threads this
            // process starts, not a line in this loop.
            for name in changed {
                kernel.cut(format!("urn:orgfile:{name}"));
            }
            // Debounce the burst, then let straggler events settle before deriving.
            if last_run.elapsed() < std::time::Duration::from_secs(3) {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
            while rx.try_recv().is_ok() {} // drain the settled burst
            let request = Request::new(
                Verb::Source,
                Iri::parse("urn:view:derive").expect("valid IRI"),
            );
            // The same sync seam the time transport drives the kernel through.
            let outcome = ikigai_resolve::Resolver::issue(kernel.as_ref(), request);
            match outcome {
                Ok((report, _)) => eprintln!(
                    "{} ikigai: org change → {}",
                    stamp(),
                    String::from_utf8_lossy(&report.bytes).trim()
                ),
                Err(e) => eprintln!("{} ikigai: org change → derive failed: {e}", stamp()),
            }
            last_run = std::time::Instant::now();
        }
    });
}

/// React to OS calendar-store changes — an invitation landing, an edit in
/// Calendar.app, an iCloud sync from another device — by deriving the
/// consolidated view. The other half of event-driven freshness (watch_org
/// covers Brian's side; this covers the world's). The 15s window both
/// debounces iCloud bursts and suppresses the notifications our OWN derive
/// writes cause (the loop would self-terminate anyway — a re-derive is a
/// no-op — but suppression skips even that pass). Gated like the standing
/// sync: only instances with a scoped derive_every react.
// Native-only, whole function: this watcher exists only because EventKit is
// watching the macOS calendar store — not merely native but macOS-gated, and a
// wasm build has neither the store nor the thread it runs on. Both
// `Instant::now()` calls below are the debounce window's baseline and its reset;
// a monotonic mark is exactly right there and the injected Clock offers none.
// Scoped to the fn rather than to the two statements because an attribute on an
// assignment expression is not stable (E0658).
#[allow(clippy::disallowed_methods)]
fn watch_store(kernel: Arc<Kernel>) {
    if derive_every().is_none() {
        return;
    }
    // Signal source: the calendar daemon writes ~/Library/Calendars on every
    // change (local edits, invitations, iCloud syncs) — a filesystem event is a
    // reliable, documented-behavior-free change signal. (EventKit's own
    // EKEventStoreChangedNotification needs a serviced MAIN runloop this CLI
    // doesn't have — ikigai_personal::observe_calendar_changes remains for
    // hosts that do.)
    let Some(home) = config::user_home() else {
        return;
    };
    // Both store locations: the classic path and the modern group container.
    let store_dirs: Vec<PathBuf> = [
        "Library/Calendars",
        "Library/Group Containers/group.com.apple.calendar",
    ]
    .iter()
    .map(|rel| Path::new(&home).join(rel))
    .filter(|dir| dir.is_dir())
    .collect();
    if store_dirs.is_empty() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let (ftx, frx) = std::sync::mpsc::channel();
        let mut watcher = match notify::recommended_watcher(move |res| {
            let _ = ftx.send(res);
        }) {
            Ok(watcher) => watcher,
            Err(_) => return,
        };
        let mut watching = 0;
        for dir in &store_dirs {
            if watcher.watch(dir, RecursiveMode::Recursive).is_ok() {
                watching += 1;
            }
        }
        if watching == 0 {
            eprintln!(
                "{} ikigai: calendar store watcher could not attach",
                stamp()
            );
            return;
        }
        eprintln!(
            "{} ikigai: calendar store watcher active ({watching} location(s))",
            stamp()
        );
        for event in frx.iter().flatten() {
            if event.kind.is_access() {
                continue;
            }
            let _ = tx.send(());
        }
    });
    std::thread::spawn(move || {
        let mut last_run = std::time::Instant::now();
        for () in rx.iter() {
            if last_run.elapsed() < std::time::Duration::from_secs(15) {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
            while rx.try_recv().is_ok() {}
            let request = Request::new(
                Verb::Source,
                Iri::parse("urn:view:derive").expect("valid IRI"),
            );
            match ikigai_resolve::Resolver::issue(kernel.as_ref(), request) {
                Ok((report, _)) => eprintln!(
                    "{} ikigai: calendar change → {}",
                    stamp(),
                    String::from_utf8_lossy(&report.bytes).trim()
                ),
                Err(e) => eprintln!("{} ikigai: calendar change → derive failed: {e}", stamp()),
            }
            last_run = std::time::Instant::now();
        }
    });
}

/// The dependency a change to `path` under `root` cuts: `urn:file:<rel>` with
/// forward-slash separators (matching the `urn:file:{path}` grammar). `None` if
/// `path` is not under `root`, or is the root itself.
fn file_thread(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let joined = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    (!joined.is_empty()).then(|| format!("urn:file:{joined}"))
}

/// Build a **trusted served** kernel (for IPC), *including* the personal space.
///
/// Safe because the IPC server peercred-verifies that the connecting peer is the
/// same OS user — the owner — so it's as trusted as the local kernel. The client
/// carries its (possibly attenuated) capability, which the server clamps to that
/// principal. Distinct from [`kernel_for`], the QUIC kernel, which omits personal
/// because a QUIC peer isn't authenticated yet.
pub fn trusted_kernel_for(nature: &'static str) -> Kernel {
    // The same-user IPC surface is the FULL embedded root — llm, rdf, meeting,
    // the demo-gated runbook, everything the terminal REPL gets. Peercred means
    // the peer IS this user: the socket is a process boundary, not a trust
    // boundary, so an emacs (or any local) client is the same principal as the
    // terminal and deserves the same manifold. (Serving only `local_space` here
    // was a pre-client-era artifact: `demo on` flipped the flag remotely while
    // the gated runbook simply wasn't mounted to wake up.) The wire-eval
    // governor still fronts it: trusted PEER ≠ trusted PROGRAM — a runaway
    // shipped over the socket times out (typed, transient) instead of pinning
    // the server.
    trusted_kernel_with_mounts(nature, Vec::new())
}

/// The trusted IPC surface, composing remote kernels into it.
///
/// THE HOST OWNS THE TOPOLOGY. A local client (Emacs, the REPL, MCP) then reaches a peer's
/// resources by talking to this socket, without knowing where that peer is or holding its
/// certificates — and without needing the platform permissions the discovery itself needs.
/// On macOS that is the difference between working and not: multicast is granted per
/// RESPONSIBLE process, so an `ikigai` spawned by Emacs.app inherits Emacs's grant rather
/// than the one you gave your terminal, and a browse that is denied simply hears nothing.
/// One daemon, granted once, removes that from every client's problem.
///
/// It is also what `ikigai.el`'s own docs already promised — "a connected host owns its own
/// mounts, so a machine's transport and topology are a property of that host" — which was
/// unachievable while only the REPL and `--daemon` could take mount flags.
pub fn trusted_kernel_with_mounts(nature: &'static str, mounts: Vec<MountSpec>) -> Kernel {
    start_uptime_clock();
    // `nature` is what `urn:host:info` reports on this door (ledger #430). From cli PR 244
    // (2026-07-29), when this door began serving the FULL root, until ledger #430 it was
    // discarded and the door reported the root's hard-coded `Embedded (Native)`; before PR 244
    // it served `local_space(nature)` and reported what it was passed, as this does again.
    let space = root_space_for(nature, mounts);
    host_kernel(with_wire_eval(space))
        .with_clock(Arc::new(SystemClock))
        .with_subclass_axioms(subclass_axioms())
        // Same caveat as `build_watched`: `mounts` are inside this wrap and see the
        // canonical name. See [`alias_table`].
        .with_aliases(alias_table())
}

/// Build the **HTTP door's** kernel (`ikigai serve --http`), labelled `nature`: the
/// served space plus the transreption chain `urn:iki:foaf` resolves through. It has **no
/// personal space**: the door resolves every request under the operator's `--cap`
/// ceiling (or the public, empty capability), so `urn:personal:*` stays off it.
///
/// The chain — `urn:http:get`, `urn:rdf:transrept`, `urn:xslt:transform`, `urn:jsonld:*`
/// — was bound only in the embedded root until 2026-09-09; `served_space` had none of
/// it, so an endpoint issuing through it resolved to nothing on the edge even though the
/// binary linked every crate. Binding it here widens REACH, not authority: `urn:http:get`
/// is default-deny without a `urn:cap:net:<host>` grant, the transreptors are pure, and
/// a stylesheet or context read runs under the caller's capability. Under `--routes-only`
/// (the edge's posture) an un-routed path never reaches any of them: the route table is
/// the surface allowlist, the capability the authority ceiling, and this list is what
/// those two gate. The QUIC face ([`served_kernel`]) is unchanged.
pub fn kernel_for(nature: &'static str) -> Kernel {
    kernel_for_with_mounts(nature, Vec::new())
}

/// [`kernel_for`], and the root space it was built from: the same `Arc`, before the kernel's
/// alias table wraps it. For `Suite::body_space`, as [`kernel_with_root`] is.
pub fn kernel_for_with_root(nature: &'static str) -> (Kernel, Arc<dyn Space>) {
    door_kernel(nature, Vec::new(), None)
}

/// [`kernel_for`], composing remote kernels into the HTTP door's surface — the third
/// face of THE HOST OWNS THE TOPOLOGY, beside [`served_kernel_with_mounts`] (QUIC) and
/// [`trusted_kernel_with_mounts`] (IPC). `ikigai serve --http` took `--mount`/
/// `--override`/`--prefer` and silently discarded every one of them until 2026-09-16:
/// the flags parsed, the process started, the banner printed, and the namespace simply
/// was not there (404, and zero mounted rows in the catalog).
///
/// ⚠ **This is a separate composer on purpose — do NOT route this door through
/// [`served_kernel_with_mounts`] to get mounts.** The two kernels differ: only this one
/// carries `urn:iki:foaf` and the transreption chain it issues through, which is the
/// `/foaf` face on the live public edge. Swapping composers would compile, pass every
/// gate, and drop that face — a path that already regressed once this month.
///
/// ⚠ **And it stays the PUBLIC kernel.** `serve_ipc` uses [`trusted_kernel_with_mounts`],
/// which is right for a Unix socket and wrong here. A mount widens REACH, never
/// authority: a request still resolves under the door's `--cap` ceiling (or the public,
/// empty capability), and that capability travels to the mounted peer, which clamps it
/// again. Promoting this door to a trusted kernel in order to reach a peer would hand
/// every anonymous HTTP caller the operator's own authority.
pub fn kernel_for_with_mounts(nature: &'static str, mounts: Vec<MountSpec>) -> Kernel {
    door_kernel(nature, mounts, None).0
}

/// [`kernel_for_with_mounts`], with a names layer ([`names::served`], ledger #2516) placed LAST
/// in the root, after the mounts too, as the REPL places its own: a binding adds names to the
/// door and never changes one it serves. `serve --http --names <file>`. The caller binds the
/// layer's names with [`names::NamesLayer::attach`] once the kernel is the `Arc` it serves, and
/// the forward a name performs resolves under the request's capability, so the layer widens
/// reach exactly as far as the bindings name and authority not at all.
pub fn kernel_for_with_names(
    nature: &'static str,
    mounts: Vec<MountSpec>,
    names: &Arc<names::NamesLayer>,
) -> Kernel {
    door_kernel(nature, mounts, Some(names)).0
}

/// The HTTP door's kernel and its root, for [`kernel_for_with_mounts`],
/// [`kernel_for_with_names`] and [`kernel_for_with_root`].
fn door_kernel(
    nature: &'static str,
    mounts: Vec<MountSpec>,
    names: Option<&Arc<names::NamesLayer>>,
) -> (Kernel, Arc<dyn Space>) {
    let spaces: Vec<Arc<dyn Space>> = vec![
        Arc::new(served_space(nature)) as Arc<dyn Space>,
        // `urn:iki:foaf`, the negotiated FOAF face (see [`foaf`]), routed as `/foaf` on the
        // edge. Beside its chain rather than in `served_space`, so it exists exactly where
        // the resources it issues through exist. The pre-0.1.20 spelling `urn:foaf` reaches
        // it through the `exact` rule in [`base_rules`] — one binding, one cache entry, one
        // dependency.
        Arc::new(EndpointSpace::new().bind(Exact::new(foaf::RESOURCE), foaf::Foaf))
            as Arc<dyn Space>,
        Arc::new(http_space()) as Arc<dyn Space>,
        Arc::new(ikigai_rdf::space()) as Arc<dyn Space>,
        Arc::new(ikigai_xslt::space()) as Arc<dyn Space>,
        Arc::new(ikigai_jsonld::space()) as Arc<dyn Space>,
    ];
    let root = compose_mounts(spaces, mounts);
    let root = match names {
        Some(layer) => layer.over(root),
        None => root,
    };
    let kernel = host_kernel(Arc::clone(&root))
        // ★ A CLOCK, and it is not decoration — this door was built without one until
        // 0.1.20 and that made every time-bounded result on it UNCACHEABLE.
        //
        // `Expiry::At(deadline)` is meaningless to a kernel that cannot ask what time it is,
        // so the kernel treats such a result as live and recomputes on every request. The
        // door binds `http_space()`, and `urn:http:get` turns an origin's
        // `Cache-Control: max-age` into exactly that expiry — so the FOAF face re-fetched
        // `src=` from w3id.org on every hit, and `urn:time:now` recomputed per render tick.
        // `kernel()`'s own doc comment has said why the clock is there since it was written;
        // this door simply never got the line.
        //
        // Found by the conformance walk (`tests/conformance.rs`), which reported
        // `clock-now`/`tz-now` as "marked cacheable but the second resolution recomputed …
        // or the result carries `Expiry::At` on a clockless kernel" against this kernel and
        // not against `kernel()`. Nothing else would have: the two kernels are the same code
        // and the types are identical, so the difference is invisible to every test that
        // builds only one of them.
        .with_clock(Arc::new(SystemClock))
        // ⚠ Same ordering caveat as `served_kernel_with_mounts`: `with_aliases` wraps the
        // ROOT and the mounts were composed into it above, so a `--prefer urn:fn:=…` mount
        // sits INSIDE the alias and never sees a `urn:fn:` request again — the rewrite
        // happens first. A mount over this family must name `urn:iki:fn:`.
        .with_aliases(base_alias_table());
    (kernel, root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use ikigai_core::{ArgRef, Capability, Iri, Request};

    #[test]
    fn served_doors_have_a_clock_for_carried_deadlines() {
        let quic = served_kernel("Test (QUIC)", ServedSurface::default());
        let ipc = trusted_kernel_for("Test (IPC)");
        assert!(quic.deadline_in(std::time::Duration::from_secs(1)).is_ok());
        assert!(ipc.deadline_in(std::time::Duration::from_secs(1)).is_ok());
    }

    thread_local! {
        static FILE_ROOT: std::cell::OnceCell<PathBuf> = const { std::cell::OnceCell::new() };
    }

    /// The workspace root [`file_root`] resolves to while testing: a throwaway directory,
    /// one per thread, stable for that thread's life.
    ///
    /// Per-THREAD because the tests run in parallel and each gets its own thread — two
    /// sharing a workspace would race on the same files. STABLE within a thread because a
    /// test that sinks through one endpoint must read it back through another. This is the
    /// same reasoning `passkey::store_root` already spells out for its own files, and the
    /// reason neither uses the process-global `IKIGAI_FILES`: an env var is one value for
    /// the whole process, so parallel tests would overwrite each other's setting.
    pub(super) fn thread_file_root() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        FILE_ROOT.with(|cell| {
            cell.get_or_init(|| {
                let root = std::env::temp_dir().join(format!(
                    "ikigai-embedded-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                // Private whatever the developer's umask: the passkey gate refuses a workspace
                // others can write (ledger #850), and a test of something else must not trip it.
                let _ = std::fs::create_dir_all(&root);
                #[cfg(unix)]
                let _ = std::fs::set_permissions(
                    &root,
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                );
                root
            })
            .clone()
        })
    }

    /// Ledger #1905: a machine finding called the `/proc/meminfo` parse fragile. The kernel's
    /// format is fixed (label, value, ` kB`), and the one way the parse can go wrong on a
    /// line the kernel never writes is to answer `None`, which the jury reads as "no machine
    /// facts": no panic, and no number that drives a decision. The value a machine cannot
    /// have is the one arithmetic hazard, and it reads as `None` too, not as an overflow.
    #[test]
    fn mem_total_is_read_from_the_kernels_meminfo_format_and_nothing_else() {
        let real = "MemTotal:       16384000 kB\nMemFree:         1234567 kB\nBuffers:            1000 kB\n";
        assert_eq!(mem_total_bytes(real), Some(16_384_000 * 1024));
        // The label alone, a word where the number should be, or no MemTotal line at all.
        for malformed in [
            "MemTotal:\n",
            "MemTotal: lots kB\n",
            "MemFree:         1234567 kB\n",
            "",
            "MemTotal:16384000kB\n",
        ] {
            assert_eq!(mem_total_bytes(malformed), None, "{malformed:?}");
        }
        // Past u64::MAX / 1024 kilobytes: no machine, and no overflow.
        let absurd = format!("MemTotal: {} kB\n", u64::MAX / 1024 + 1);
        assert_eq!(mem_total_bytes(&absurd), None);
        let largest = format!("MemTotal: {} kB\n", u64::MAX / 1024);
        assert_eq!(mem_total_bytes(&largest), Some((u64::MAX / 1024) * 1024));
    }

    /// The guard for the whole class of bug this file's `cfg(test)` branch exists to stop:
    /// a test must never resolve the developer's real workspace.
    ///
    /// Asserted here rather than trusted to review because the damage is silent — the
    /// offending call is a plain `root_space()` or `kernel()`, which reads as setup, and a
    /// test that inherits `~/.ikigai/workspace` still passes. An earlier comment in this
    /// workspace already asked for hermetic tests and did not reach the call sites; a
    /// failing test reaches them.
    #[test]
    fn the_test_workspace_is_never_the_developers_real_one() {
        let root = file_root();
        if let Some(home) = std::env::var_os("HOME") {
            let real = PathBuf::from(home).join(".ikigai");
            assert!(
                !root.starts_with(&real),
                "file_root() is {root:?}, inside the real data home {real:?}"
            );
        }
        assert!(root.starts_with(std::env::temp_dir()), "{root:?}");
        // Stable within the thread: a sink and a later source must agree on the path.
        assert_eq!(root, file_root());
        // And building the whole local space — the innocuous-looking call — stays inside it.
        let _ = root_space();
        assert!(root.is_dir(), "{root:?}");
    }

    // --- `urn:host:info` names the situation that answered (ledger #430) ----

    /// Source `urn:host:info` on `kernel` as the owner, as text.
    fn host_info_of(kernel: &Kernel) -> String {
        let request = Request::new(Verb::Source, Iri::parse("urn:host:info").unwrap());
        let answer = block_on(kernel.issue(request, &Capability::root())).expect("host info");
        String::from_utf8(answer.bytes.to_vec()).expect("utf-8")
    }

    /// The body's shape, which leaves the process: an `ikigai host` heading over three
    /// indented `key value` lines, the nature exactly as the composer passed it.
    #[test]
    fn host_info_names_the_nature_it_was_given() {
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(
            EndpointSpace::new().bind(Exact::new("urn:host:info"), host_info("Odd (Label)")),
        ));
        let body = host_info_of(&kernel);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 4, "{body}");
        assert_eq!(lines[0], "ikigai host");
        assert_eq!(lines[1], "  nature    Odd (Label)");
        assert!(lines[2].starts_with("  runtime   native · "), "{body}");
        assert!(lines[3].starts_with("  space     "), "{body}");
    }

    /// ★ The jury asks the provider it listed its jurors from. Its markers once named the
    /// `urn:llm:ask` facade, which routes to the DEFAULT provider: with an mlx-lm default the
    /// fork sent an Ollama tag to mlx-lm and failed with "Repo id must use alphanumeric
    /// chars". Installed list, gate and ask must all be `urn:llm:ollama:*`.
    #[test]
    fn the_jury_asks_the_provider_it_listed_its_jurors_from() {
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(
            EndpointSpace::new()
                .bind(
                    Exact::new("urn:llm:ollama:installed"),
                    FnEndpoint::new("installed-stub", |_inv: &Invocation<'_>| {
                        Ok(Representation::new(
                            ReprType::new("application/json"),
                            br#"[{"model":"qwen3-coder:30b-a3b-q8_0","size":1000000000}]"#.to_vec(),
                        ))
                    }),
                )
                .bind(Exact::new("urn:demo:jury"), jury_shape())
                .bind(Exact::new("urn:runbook:jury"), runbook_jury_demo()),
        ));
        let source = |iri: &str| {
            let answer = block_on(kernel.issue(
                Request::new(Verb::Source, Iri::parse(iri).expect("valid IRI")),
                &Capability::root(),
            ))
            .expect("sources");
            String::from_utf8(answer.bytes.to_vec()).expect("utf-8")
        };

        let shape = source("urn:demo:jury");
        assert_eq!(
            shape.matches("$a{urn:llm:ollama:ask?").count(),
            2,
            "{shape}"
        );
        assert_eq!(
            shape.matches("&model=qwen3-coder:30b-a3b-q8_0}").count(),
            2,
            "{shape}"
        );
        assert!(
            !shape.contains("$a{urn:llm:ask?"),
            "the facade routes to the default: {shape}"
        );

        let runbook = source("urn:runbook:jury");
        assert!(
            runbook.contains("src=urn:demo:jury | urn:llm:ollama:ask system="),
            "the judge asks Ollama too: {runbook}"
        );
    }

    /// ★ The socket door reports the label `serve_ipc` passes, with and without mounts —
    /// both branches of the composer. Until ledger #430 it discarded the label and said
    /// `Embedded (Native)`, which is what a `--connect`ed client and the live daemon's
    /// readers saw.
    #[test]
    fn the_ipc_door_reports_the_nature_it_was_given() {
        let bare = host_info_of(&trusted_kernel_for("Remote (IPC)"));
        assert!(bare.contains("  nature    Remote (IPC)\n"), "{bare}");
        assert!(!bare.contains("Embedded"), "{bare}");

        let (spec, _calls) = mount(
            "urn:elsewhere:",
            MountKind::Prefer,
            ikigai_core::Error::Unavailable,
        );
        let mounted = host_info_of(&trusted_kernel_with_mounts("Remote (IPC)", vec![spec]));
        assert!(mounted.contains("  nature    Remote (IPC)\n"), "{mounted}");
    }

    /// The other faces are unchanged: the in-process kernel still says `Embedded (Native)`,
    /// and the QUIC and HTTP doors still report the labels they are given.
    #[test]
    fn the_other_faces_keep_their_natures() {
        let embedded = host_info_of(&kernel());
        assert!(
            embedded.contains("  nature    Embedded (Native)\n"),
            "{embedded}"
        );
        let quic = host_info_of(&served_kernel("Remote (QUIC)", ServedSurface::default()));
        assert!(quic.contains("  nature    Remote (QUIC)\n"), "{quic}");
        let http = host_info_of(&kernel_for("Remote (HTTP)"));
        assert!(http.contains("  nature    Remote (HTTP)\n"), "{http}");
    }

    // --- the `urn:iki:` rename window (ikigai-browse 0.3.0) -----------------
    //
    // ★ A library's own green suite is NOT evidence about this class of change.
    // ikigai-browse renamed its bindings and its tests moved with them, so both
    // halves agreed by construction. The failure lives at the boundary — here,
    // where a HOST that still says `urn:annotation` meets a library that no
    // longer binds it. So these tests resolve against the real published 0.3.0
    // bindings, not a stand-in space.

    /// A browse annotation space over an in-memory store, rooted at a throwaway repo
    /// with one file in it. `table` is the rewrite table under test — `None` builds the
    /// un-aliased kernel, which is the pre-window behaviour.
    fn annotation_kernel(table: Option<Arc<AliasTable>>) -> Kernel {
        let root = thread_file_root().join("annotation-repo");
        std::fs::create_dir_all(&root).expect("test repo root");
        std::fs::write(root.join("a.rs"), "fn one() {}\nfn two() {}\n").expect("test file");
        let store = Arc::new(ikigai_sparql::Store::new().expect("in-memory store"));
        let space = ikigai_browse::space_with_annotations(vec![("demo".to_string(), root)], store);
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(space));
        match table {
            Some(t) => kernel.with_aliases(t),
            None => kernel,
        }
    }

    fn annotate_cap() -> Capability {
        Capability::scoped(["urn:cap:browse:read:demo", ikigai_browse::CAP_ANNOTATE])
    }

    fn annotation_issue(
        kernel: &Kernel,
        verb: Verb,
        iri: &str,
        args: &[(&str, &str)],
    ) -> Result<Representation> {
        let mut request = Request::new(verb, Iri::parse(iri).expect("valid IRI"));
        for (k, v) in args {
            request = request.with_arg(*k, ArgRef::Inline(v.as_bytes().to_vec()));
        }
        block_on(kernel.issue(request, &annotate_cap()))
    }

    /// The window, proved end to end: a caller that never heard of the rename sinks and
    /// sources under `urn:annotation:*`, and the SAME record answers under the canonical
    /// name — one resource, two spellings.
    #[test]
    fn both_spellings_reach_one_annotation() {
        let k = annotation_kernel(Some(alias_table()));

        // Written under the OLD name...
        let created = annotation_issue(
            &k,
            Verb::Sink,
            "urn:annotation:note-1",
            &[
                ("target", "urn:repo:demo:file:a.rs"),
                ("exact", "fn two()"),
                ("body", "the second function"),
                ("as", "application/json"),
            ],
        )
        .expect("an old-spelling sink resolves through the alias");
        let json: serde_json::Value =
            serde_json::from_slice(&created.bytes).expect("json annotation record");
        // ★ The record reports the BACKING name, not the one the caller wrote: the kernel
        // adopts the canonical target before dispatch, so the endpoint never sees the
        // alias. That is what makes the two spellings one cache entry and one thread.
        assert_eq!(json["iri"], "urn:iki:annotation:note-1");

        // ...read back under BOTH.
        let old = annotation_issue(&k, Verb::Source, "urn:annotation:note-1", &[])
            .expect("old spelling sources");
        let new = annotation_issue(&k, Verb::Source, "urn:iki:annotation:note-1", &[])
            .expect("canonical spelling sources");
        assert_eq!(old.bytes, b"the second function");
        assert_eq!(old.bytes, new.bytes);
    }

    /// ★ The `exact` rule earns its place, and this is the ablation that proves it.
    ///
    /// With only `prefix urn:annotation: → urn:iki:annotation:` installed, every READ
    /// under the old spelling still works perfectly — and the bare mint IRI, the family's
    /// only write path for a caller with no id, is not rewritten at all and dies
    /// `Unresolved`. Nothing in the reads hints at it. Deleting the `exact` rule as
    /// duplicated-looking noise is a change no read test can catch, so the ablation is
    /// pinned here instead.
    #[test]
    fn the_prefix_rule_alone_would_break_minting_and_nothing_else() {
        let prefix_only =
            Arc::new(AliasTable::new().prefix("urn:annotation:", "urn:iki:annotation:"));

        // The half that keeps working, which is exactly what makes the gap invisible.
        let ablated = annotation_kernel(Some(Arc::clone(&prefix_only)));
        annotation_issue(
            &ablated,
            Verb::Sink,
            "urn:annotation:note-1",
            &[
                ("target", "urn:repo:demo:file:a.rs"),
                ("exact", "fn two()"),
                ("body", "still fine"),
            ],
        )
        .expect("a slugged old-spelling write is covered by the prefix rule");

        // The half that does not. A bare `Sink urn:annotation` MINTS a uuid id; under the
        // prefix rule alone the name stands as written and nothing binds it.
        let err = annotation_issue(
            &ablated,
            Verb::Sink,
            "urn:annotation",
            &[
                ("target", "urn:repo:demo:file:a.rs"),
                ("exact", "fn one()"),
                ("body", "minted"),
            ],
        )
        .expect_err("the prefix rule cannot match a name with no trailing colon");
        assert!(
            matches!(err, Error::Unresolved(_)),
            "minting fails by not resolving at all, which is why it is silent: {err:?}"
        );

        // And the same request against the shipped table mints.
        let whole = annotation_kernel(Some(alias_table()));
        let minted = annotation_issue(
            &whole,
            Verb::Sink,
            "urn:annotation",
            &[
                ("target", "urn:repo:demo:file:a.rs"),
                ("exact", "fn one()"),
                ("body", "minted"),
                ("as", "application/json"),
            ],
        )
        .expect("the exact rule carries the bare mint IRI");
        let json: serde_json::Value =
            serde_json::from_slice(&minted.bytes).expect("json annotation record");
        assert_eq!(json["minted"], true);
        let iri = json["iri"].as_str().expect("a minted iri");
        assert!(
            iri.starts_with("urn:iki:annotation:"),
            "a minted id lands in the canonical namespace: {iri}"
        );
    }

    /// The mechanical statement of the same fact, one layer down: a prefix rule matches
    /// its prefix INCLUDING the trailing colon, so a namespace with a resolvable bare
    /// root needs two rules. This is the check to run against each of the 96 namespaces
    /// still to move.
    #[test]
    fn a_prefix_rule_does_not_match_the_bare_root() {
        let prefix_only = AliasTable::new().prefix("urn:annotation:", "urn:iki:annotation:");
        let bare = Iri::parse("urn:annotation").expect("valid IRI");
        assert!(
            prefix_only.canonicalize(&bare).canonical().is_none(),
            "the prefix rule must not be credited with covering the bare root"
        );
        assert_eq!(
            alias_table()
                .canonicalize(&bare)
                .canonical()
                .map(|i| i.as_str().to_string())
                .as_deref(),
            Some("urn:iki:annotation"),
        );
        assert_eq!(
            alias_table()
                .canonicalize(&Iri::parse("urn:annotation:x").expect("valid IRI"))
                .canonical()
                .map(|i| i.as_str().to_string())
                .as_deref(),
            Some("urn:iki:annotation:x"),
        );
    }

    /// The rules a kernel installs, as `(from, to)` pairs.
    fn rules_of(label: &str, kernel: &Kernel) -> Vec<(String, String)> {
        kernel
            .aliases()
            .unwrap_or_else(|| panic!("{label} installs no rewrite table"))
            .rules()
            .iter()
            .map(|r| (r.from().to_string(), r.to().to_string()))
            .collect()
    }

    /// EVERY kernel this crate builds carries the `urn:fn:` rule, and only the ones that
    /// bind the browse family carry the annotation rules.
    ///
    /// The split is the whole point of having two tables. `ikigai_fn::space()` is the first
    /// thing `base_space` composes, and every space graph here is built over `base_space` —
    /// so a served QUIC surface binds `urn:iki:fn:toUpper` exactly as the REPL does and a
    /// remote caller holding the old name needs the same rewrite. The browse family is not
    /// like that: only `root_space*` binds it, so putting its rules on a served kernel
    /// could only rewrite a name nothing binds, ahead of mount matching.
    ///
    /// Named individually rather than looped because the install is one chained call per
    /// constructor: a new constructor that forgets it resolves under the canonical name
    /// only, and the omission is invisible until an old-name caller arrives.
    #[test]
    fn every_kernel_carries_the_fn_rule_and_only_root_kernels_carry_annotation() {
        let fn_rule = ("urn:fn:".to_string(), "urn:iki:fn:".to_string());
        // The 0.1.20 FOAF rename. One `exact` rule and no prefix one, because `urn:foaf` is
        // a bare root with no children — the inverse of the annotation case below, where the
        // bare form is the minting IRI and BOTH rules are needed. Asserted on every kernel
        // for the same reason the `urn:fn:` rule is: it lives in `base_rules`, so a new
        // constructor that forgets the table resolves the canonical name only, and the
        // omission is invisible until the live edge's `/foaf` route arrives.
        let foaf_rule = ("urn:foaf".to_string(), foaf::RESOURCE.to_string());
        let annotation_prefix = (
            "urn:annotation:".to_string(),
            "urn:iki:annotation:".to_string(),
        );
        let annotation_exact = (
            "urn:annotation".to_string(),
            "urn:iki:annotation".to_string(),
        );

        for (label, kernel) in [
            ("kernel", kernel()),
            ("trusted_kernel_for", trusted_kernel_for("Test (IPC)")),
        ] {
            let rules = rules_of(label, &kernel);
            assert!(rules.contains(&fn_rule), "{label}: {rules:?}");
            assert!(rules.contains(&foaf_rule), "{label}: {rules:?}");
            assert!(rules.contains(&annotation_prefix), "{label}: {rules:?}");
            assert!(rules.contains(&annotation_exact), "{label}: {rules:?}");
        }
        // `watched_kernel*` / `reactive_kernel_with_mounts` share `build_watched`, which is
        // not constructed here: it starts watchers, the scheduler and the tuplespace
        // reactor, none of which a naming assertion needs.

        for (label, kernel) in [
            ("kernel_for", kernel_for("Test (QUIC)")),
            (
                "served_kernel",
                served_kernel("Test (QUIC)", ServedSurface::default()),
            ),
            ("calendar_server_kernel", calendar_server_kernel()),
        ] {
            let rules = rules_of(label, &kernel);
            assert!(
                rules.contains(&foaf_rule),
                "{label}: the FOAF rename's rule is missing: {rules:?}"
            );
            assert!(
                rules.contains(&fn_rule),
                "{label} binds urn:iki:fn:* through base_space, so it owes the rewrite: \
                 {rules:?}"
            );
            assert!(
                !rules.contains(&annotation_prefix) && !rules.contains(&annotation_exact),
                "{label} binds no browse family; those rules could only rewrite a name \
                 nothing binds, ahead of mount matching: {rules:?}"
            );
        }
    }

    /// The root table EXTENDS the base one — it does not restate it. Two hand-written lists
    /// of the same rule is how one of them silently stops carrying a namespace.
    #[test]
    fn the_root_table_is_a_superset_of_the_base_table() {
        let base: Vec<_> = base_alias_table()
            .rules()
            .iter()
            .map(|r| (r.from().to_string(), r.to().to_string()))
            .collect();
        let root: Vec<_> = alias_table()
            .rules()
            .iter()
            .map(|r| (r.from().to_string(), r.to().to_string()))
            .collect();
        assert!(!base.is_empty());
        for rule in &base {
            assert!(root.contains(rule), "the root table dropped {rule:?}");
        }
        assert!(
            root.len() > base.len(),
            "the root table adds browse's rules"
        );
    }

    /// The whole point of the transition window, proven against the real published
    /// `ikigai-fn` 0.2.0 bindings rather than a stand-in space: the OLD name still
    /// resolves, the NEW name resolves, and they are ONE resource — same cache entry,
    /// because the overlay reports the rewrite on `Resolved.canonical` and the kernel
    /// adopts it before it computes the id.
    #[test]
    fn both_spellings_resolve_to_one_resource() {
        let kernel = kernel();
        let ask = |iri: &str| {
            let request = Request::new(Verb::Source, Iri::parse(iri).expect("valid IRI"))
                .with_arg("in", ArgRef::Inline(b"hi".to_vec()));
            block_on(kernel.issue(request, &Capability::root()))
        };
        assert_eq!(
            String::from_utf8_lossy(&ask("urn:iki:fn:toUpper").expect("canonical").bytes),
            "HI"
        );
        assert_eq!(
            String::from_utf8_lossy(&ask("urn:fn:toUpper").expect("through the alias").bytes),
            "HI"
        );
        // One cache entry: the second spelling reads what the first computed.
        let cached = Request::new(
            Verb::Source,
            Iri::parse("urn:fn:toUpper").expect("valid IRI"),
        )
        .with_arg("in", ArgRef::Inline(b"hi".to_vec()));
        assert!(
            kernel.is_cached(&cached, &Capability::root()),
            "the old spelling must hit the entry the canonical name populated"
        );
    }

    /// The one constructor for user-facing kernels answers Meta as `application/json`, the
    /// contract the engine reads to route a named argument (ledger #4037, #4038), under any
    /// cache policy the caller passes. A bare `Kernel::new` over the same space cannot, which
    /// is why clippy disallows it: the ablation shows the assertion is load-bearing.
    #[test]
    fn the_user_kernel_answers_meta_as_json() {
        let space = || -> Arc<dyn Space> {
            Arc::new(EndpointSpace::new().bind(Exact::new("urn:data:page"), page()))
        };
        let meta = || {
            Request::new(Verb::Meta, Iri::parse("urn:data:page").expect("valid IRI"))
                .with_arg("as", ArgRef::Inline(b"application/json".to_vec()))
        };
        for policy in [
            cache::policy(),
            Arc::new(retry::NoCache) as Arc<dyn ikigai_core::CachePolicy>,
        ] {
            let kernel = user_kernel(space(), policy);
            let answer = block_on(kernel.issue(meta(), &Capability::root()))
                .expect("the user kernel answers Meta as JSON");
            assert_eq!(answer.repr_type.media_type, "application/json");
            let description: serde_json::Value =
                serde_json::from_slice(&answer.bytes).expect("the answer is JSON");
            assert_eq!(description["title"], "Demo page", "{description}");
        }
        #[allow(clippy::disallowed_methods)] // internal: the ablation this test exists to show
        let bare = Kernel::new(space());
        let refused = block_on(bare.issue(meta(), &Capability::root()));
        assert!(
            refused.map_or(true, |answer| answer.repr_type.media_type
                != "application/json"),
            "a kernel with no Meta renderer must not answer Meta as JSON"
        );
    }

    /// Ablate the `urn:fn:` rule and the old spelling dies — the check that this rule is
    /// load-bearing rather than decorative, run rather than reasoned. `ikigai-fn` 0.2.0
    /// does not bind the old names at all, so without the rewrite there is nothing behind
    /// them.
    #[test]
    fn without_the_fn_rule_the_old_spelling_is_unresolved() {
        let bare = Kernel::with_meta_renderer(root_space(), Arc::new(CliRenderer));
        let request = Request::new(
            Verb::Source,
            Iri::parse("urn:fn:toUpper").expect("valid IRI"),
        )
        .with_arg("in", ArgRef::Inline(b"hi".to_vec()));
        let err = block_on(bare.issue(request, &Capability::root()))
            .expect_err("0.2.0 binds only the canonical name");
        assert!(matches!(err, ikigai_core::Error::Unresolved(_)), "{err:?}");
    }

    /// The prelude must be VALID STEEL, and getting there took four failed shapes — each
    /// of which produced `FreeIdentifier: ##rest2`, Steel's opaque report for a rest-arg
    /// problem. Pinning the working form so a "tidy-up" cannot silently break it:
    /// `(apply invoke …)`, `(append (list …) rest)`, and passing a cons chain straight to
    /// the native `%verb-args` all fail; a LET-BOUND cons chain into the fixed-arity
    /// primitive works.
    #[test]
    fn a_generated_alias_has_the_shape_steel_actually_accepts() {
        let targets = vec![AliasTarget {
            group_pipes: Default::default(),
            iri: "urn:iki:fn:toUpper".to_string(),
            summary: "Upper-cases the text.".to_string(),
            actions: vec![("Source".to_string(), vec!["in".to_string()])],
        }];
        let out = aliases_scheme(&targets, "");
        assert!(out.contains("(define (fn-toUpper in . rest)"), "{out}");
        assert!(
            out.contains("(let ((args (cons \"in\" (cons in rest))))"),
            "{out}"
        );
        assert!(
            out.contains("(%verb-args \"source\" \"urn:iki:fn:toUpper\" args)"),
            "the fixed-arity primitive, not `apply invoke`: {out}"
        );
    }

    /// `urn:iki:fn:conditional` really does declare an argument named `if`, and
    /// `(define (fn-conditional if …) …)` will not parse. The BINDER is renamed; the WIRE
    /// name must not be.
    #[test]
    fn a_reserved_argument_name_is_renamed_only_in_the_binder() {
        let targets = vec![AliasTarget {
            group_pipes: Default::default(),
            iri: "urn:iki:fn:conditional".to_string(),
            summary: String::new(),
            actions: vec![(
                "Source".to_string(),
                vec!["if".to_string(), "then".to_string()],
            )],
        }];
        let out = aliases_scheme(&targets, "");
        assert!(
            out.contains("(define (fn-conditional if* then . rest)"),
            "{out}"
        );
        assert!(
            out.contains("(cons \"if\" (cons if* "),
            "the wire name stays `if`: {out}"
        );
    }

    /// A verb that mutates reads as one: Scheme's `!`.
    #[test]
    fn verbs_shape_the_alias_name() {
        assert_eq!(alias_name("urn:iki:fn:toUpper", "Source"), "fn-toUpper");
        assert_eq!(alias_name("urn:space:bookings", "Sink"), "space-bookings!");
        assert_eq!(alias_name("urn:file:x", "Delete"), "file-x-delete!");
        assert_eq!(alias_name("urn:file:x", "Exists"), "file-x?");
    }

    /// ★ `alias_name` used to be a BLACKLIST — it replaced `:`, `/`, `.` and space and
    /// passed everything else through untouched — thirty lines below `safe_param`, which
    /// is a whitelist. A blacklist can only exclude the characters its author thought of,
    /// and this one's output is written to a file `ikigai-refresh-aliases` hands to
    /// `load`: the blast radius of a stray `(` or `"` was the user's whole Emacs session.
    #[test]
    fn a_hostile_iri_cannot_reach_the_generated_source() {
        // Parentheses, quotes and semicolons all used to survive verbatim.
        assert_eq!(alias_name("urn:demo:ev(il)", "Source"), "demo-ev-il-");
        assert_eq!(alias_name("urn:demo:a\"b;c", "Source"), "demo-a-b-c");
        assert_eq!(alias_name("urn:demo:x y", "Source"), "demo-x-y");
        // And the old four-character list still maps the way it did, so no live name moves.
        assert_eq!(alias_name("urn:iki:fn:toUpper", "Source"), "fn-toUpper");
        assert_eq!(alias_name("urn:browse:a/b.c", "Source"), "browse-a-b-c");
    }

    /// A definition and a binder are guarded by DIFFERENT sets, because their scopes
    /// differ. `if` breaks both (it will not parse as a binder, and it redefines a
    /// syntactic keyword as a definition). `source` breaks only the definition: a `define`
    /// is global and would replace the prelude's own `(source iri . rest)`, while a binder
    /// is lexical to a body that calls `%verb-args` and never `source`.
    #[test]
    fn a_definition_name_is_guarded_where_a_binder_need_not_be() {
        assert_eq!(alias_name("urn:if", "Source"), "if*");
        assert_eq!(safe_param("if"), "if*");
        assert_eq!(alias_name("urn:source", "Source"), "source*");
        assert_eq!(
            safe_param("source"),
            "source",
            "shadows nothing in the body"
        );
        // The guard runs on the DECORATED name: `urn:if` + Sink is `if!`, which shadows
        // nothing at all and must be left exactly as it reads.
        assert_eq!(alias_name("urn:if", "Sink"), "if!");
        assert_eq!(alias_name("urn:source", "Exists"), "source?");
        // `cons` is what every generated body is built from — a binder of that name
        // breaks its own call.
        assert_eq!(safe_param("cons"), "cons*");
    }

    /// ★★★ Filtering the INPUT does not prove the OUTPUT parses. Core #99 learned it in
    /// the RDF projection (a legal `IRIREF` that was not a legal IRI, and the parser threw
    /// out the whole document); the same shape holds here, because one unreadable `define`
    /// fails the whole prelude. So the grammar itself is a test.
    #[test]
    fn the_scheme_identifier_grammar_is_the_check_the_charset_cannot_make() {
        assert!(is_scheme_identifier("fn-toUpper"));
        assert!(is_scheme_identifier("if*"));
        assert!(is_scheme_identifier("space-bookings!"));
        assert!(is_scheme_identifier("file-x?"));
        // Every character here is in the whitelist and the result is still a NUMBER.
        assert!(!is_scheme_identifier("3d-render"));
        // R7RS peculiar identifiers: a leading sign needs a sign-subsequent after it.
        assert!(is_scheme_identifier("-foo"));
        assert!(is_scheme_identifier("-"));
        assert!(!is_scheme_identifier("-3d"));
        assert!(!is_scheme_identifier(""));
        assert!(!is_scheme_identifier("has space"));
        assert!(!is_scheme_identifier("bad(paren"));

        assert!(is_elisp_symbol("ikigai-fn-toUpper"));
        assert!(is_elisp_symbol("ikigai-3d-render"), "the prefix saves it");
        assert!(!is_elisp_symbol("3d-render"));
        assert!(!is_elisp_symbol(""));
        assert!(!is_elisp_symbol("ikigai-ev(il)"));
        assert!(!is_elisp_symbol("?char-literal"));
    }

    /// A name the target grammar refuses is SKIPPED, with the reason and the call that
    /// still reaches the resource — never emitted, never silently dropped. And the two
    /// faces do not agree, which is the point of certifying each in its own grammar:
    /// `3d-render` is a number to Steel and `ikigai-3d-render` is a perfectly good elisp
    /// symbol, so the same endpoint is refused by one face and served by the other.
    #[test]
    fn a_name_its_grammar_refuses_is_skipped_with_a_note() {
        let targets = vec![
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:3d:render".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:iki:fn:toUpper".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec!["in".to_string()])],
            },
        ];
        let scheme = aliases_scheme(&targets, "");
        assert!(
            scheme.contains(";; SKIPPED urn:3d:render (Source)"),
            "{scheme}"
        );
        assert!(
            scheme.contains("Still reachable as (source \"urn:3d:render\" …)"),
            "the shortcut is lost, the resource is not: {scheme}"
        );
        assert!(!scheme.contains("(define (3d-render"), "{scheme}");
        // The healthy alias beside it is unaffected — one refusal is not a cliff.
        assert!(
            scheme.contains("(define (fn-toUpper in . rest)"),
            "{scheme}"
        );

        let elisp = aliases_elisp(&targets, "");
        assert!(
            elisp.contains("(defun ikigai-3d-render "),
            "elisp's grammar accepts what Steel's refuses: {elisp}"
        );
    }

    /// The same non-injectivity the MCP tool-name projection carries: two DIFFERENT IRIs
    /// arriving at one Scheme name is a silent last-wins `define`. The module note already
    /// argued it cannot happen because the catalog advertises only canonical names — an
    /// argument about a different component, which is exactly the kind that stops being
    /// true without anyone editing this file. So it is checked here instead of asserted.
    #[test]
    fn two_iris_projecting_to_one_name_do_not_silently_redefine() {
        let targets = vec![
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:demo:a:b".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:demo:a.b".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
        ];
        for out in [aliases_scheme(&targets, ""), aliases_elisp(&targets, "")] {
            assert!(out.contains("already defined above"), "{out}");
            assert_eq!(
                out.matches("(define (demo-a-b").count()
                    + out.matches("(defun ikigai-demo-a-b ").count(),
                1,
                "exactly one definition survives, and the loss is STATED: {out}"
            );
        }
    }

    /// The standing guarantee, checked over the whole emitted file rather than one name:
    /// every definition and every binder the generator writes reads back as an identifier
    /// in the grammar of the face that will read it.
    #[test]
    fn every_name_in_a_generated_file_reads_back() {
        let targets = vec![
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:iki:fn:toUpper".to_string(),
                summary: "Upper-cases.".to_string(),
                actions: vec![("Source".to_string(), vec!["in".to_string()])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:iki:fn:conditional".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec!["if".to_string()])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:demo:ev(il) \"x\";".to_string(),
                summary: String::new(),
                actions: vec![("Sink".to_string(), vec!["a b(c)".to_string()])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:3d:render".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
        ];
        for name in defined_names(&aliases_scheme(&targets, ""), "(define (") {
            assert!(
                is_scheme_identifier(&name),
                "{name:?} is not readable Steel"
            );
        }
        for name in defined_names(&aliases_elisp(&targets, ""), "(defun ") {
            assert!(
                is_elisp_symbol(&name),
                "{name:?} is not a readable elisp symbol"
            );
        }
    }

    /// ★ THE FIFTH PROJECTION — found by the Steel test below, not by design, and not
    /// listed in the brief at all.
    ///
    /// The four projections everyone counted are NAMES. But the IRI and the wire argument
    /// names are also interpolated into the generated body, as STRING LITERALS, and
    /// nothing escaped them: a `"` in the IRI closed the string and everything after it
    /// was read as code — with a correctly sanitized function name three tokens earlier.
    /// That is precisely why a whitelist over names could never have been the whole fix.
    ///
    /// The elisp face has no reader available here (Emacs is not a CI dependency), so it
    /// is pinned by assertion where Scheme is pinned by Steel — stated plainly because it
    /// is the weaker half.
    #[test]
    fn an_iri_reaching_a_string_literal_is_escaped_in_both_faces() {
        let targets = vec![AliasTarget {
            group_pipes: Default::default(),
            iri: "urn:demo:a\"b\\c".to_string(),
            summary: "Says \"hi\".".to_string(),
            actions: vec![("Source".to_string(), vec!["a\"b".to_string()])],
        }];
        for out in [aliases_scheme(&targets, ""), aliases_elisp(&targets, "")] {
            assert!(
                out.contains(r#""urn:demo:a\"b\\c""#),
                "the IRI must survive as data, not as a terminator: {out}"
            );
            assert!(
                out.contains(r#""a\"b""#),
                "the wire argument name too: {out}"
            );
            // The wire names are unchanged as VALUES — escaping is presentation, not a
            // rename; the endpoint still receives `a"b`.
            assert!(!out.contains(r#""a-b""#), "{out}");
        }
        assert!(aliases_elisp(&targets, "").contains(r#""Says \"hi\".""#));
    }

    /// A verb is not a name projection at all, and the elisp face emits it as a quoted
    /// SYMBOL, where escaping would not even be the right tool. It arrives as an `ik:verb`
    /// literal from the manifold — over the wire, for a mounted peer — so it is checked
    /// against the kernel's verbs rather than sanitized.
    #[test]
    fn a_verb_the_kernel_does_not_have_is_refused_not_escaped() {
        let targets = vec![AliasTarget {
            group_pipes: Default::default(),
            iri: "urn:demo:x".to_string(),
            summary: String::new(),
            actions: vec![("Source\") (evil".to_string(), vec![])],
        }];
        for out in [aliases_scheme(&targets, ""), aliases_elisp(&targets, "")] {
            assert!(out.contains("is not a kernel verb"), "{out}");
            // Nothing executable is written. The refused verb does appear in the skip
            // note, where it is inert: `lisp_comment` guarantees it cannot leave the
            // `;;` line, which is the whole reason a comment is a safe place to name it.
            assert!(!out.contains("(define ("), "{out}");
            assert!(!out.contains("(defun "), "{out}");
        }
    }

    /// ★★★ The check that is not circular: hand the generated prelude to STEEL and let
    /// its reader be the judge. Every other test here asks our own validator whether our
    /// own generator was right, which is one opinion stated twice.
    ///
    /// The negative control is the load-bearing half — without it this test would pass
    /// just as happily against a generator that emitted nothing at all, or against a
    /// Steel that accepted anything. So it also proves the name the OLD blacklist would
    /// have produced really does fail to parse.
    #[test]
    fn steel_itself_reads_back_a_prelude_generated_from_hostile_iris() {
        let eval = |src: String| {
            #[allow(clippy::disallowed_methods)]
            // internal: a test fixture's kernel; it routes no user arguments
            let kernel = Kernel::new(Arc::new(ikigai_lisp::space()));
            let request = Request::new(
                Verb::Source,
                Iri::parse("urn:lisp:eval").expect("valid IRI"),
            )
            .with_arg("in", ArgRef::Inline(src.into_bytes()));
            block_on(kernel.issue(request, &Capability::root()))
        };

        // NEGATIVE CONTROL: exactly what the blacklist used to emit for an IRI carrying
        // parentheses — the reader must reject it, or this test proves nothing.
        assert!(
            eval("(define (demo-ev(il) . rest) 1)".to_string()).is_err(),
            "Steel accepted a broken defun; the positive case below means nothing"
        );

        let targets = vec![
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:demo:ev(il) \"x\";".to_string(),
                summary: "Hostile.".to_string(),
                actions: vec![("Sink".to_string(), vec!["a b(c)".to_string()])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:iki:fn:conditional".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec!["if".to_string()])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:3d:render".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:if".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
            AliasTarget {
                group_pipes: Default::default(),
                iri: "urn:source".to_string(),
                summary: String::new(),
                actions: vec![("Source".to_string(), vec![])],
            },
        ];
        let prelude = aliases_scheme(&targets, "");
        eval(prelude.clone())
            .unwrap_or_else(|e| panic!("Steel refused the prelude: {e:?}\n{prelude}"));
        // And what it read is not an empty file: the one name Steel could not have taken
        // was skipped, the other four — hostile IRI, reserved binder, reserved definition,
        // prelude-shadowing definition — were defined and read back fine.
        assert_eq!(prelude.matches("(define (").count(), 4, "{prelude}");
        assert_eq!(prelude.matches(";; SKIPPED").count(), 1, "{prelude}");
        // The escaping is real and not an artifact of the assertion: the quote inside the
        // IRI survives as data, inside the string, not as a terminator.
        assert!(prelude.contains(r#""urn:demo:ev(il) \"x\";""#), "{prelude}");
    }

    /// Pull every defined name and binder out of a generated file — the definition head is
    /// scanned, not the generator's intent.
    fn defined_names(source: &str, opener: &str) -> Vec<String> {
        let mut names = Vec::new();
        for line in source.lines() {
            let Some(head) = line.strip_prefix(opener) else {
                continue;
            };
            for token in head
                .split_whitespace()
                .map(|t| t.trim_matches(|c| c == '(' || c == ')'))
                .take_while(|t| *t != "." && *t != "&rest")
            {
                names.push(token.to_string());
            }
        }
        assert!(!names.is_empty(), "nothing was scanned");
        names
    }

    /// ★ The `urn:iki:` consolidation must be INVISIBLE to the prelude.
    ///
    /// An IRI keeps working under its old spelling through [`alias_table`]; a Scheme
    /// identifier has no such table. If the alias were derived from the un-stripped IRI,
    /// every verb in the prelude would be renamed on the day its namespace migrated — 96
    /// times, each one silently breaking every `.scm` that named it. So `iki` is stripped
    /// exactly as `urn` is, and a namespace's migration produces the SAME verb before and
    /// after. That equality is the property; the individual names are not.
    #[test]
    fn migrating_a_namespace_does_not_rename_its_lisp_verb() {
        for (old, new) in [
            ("urn:fn:toUpper", "urn:iki:fn:toUpper"),
            ("urn:llm:ask", "urn:iki:llm:ask"),
            ("urn:repo:list", "urn:iki:repo:list"),
        ] {
            assert_eq!(
                alias_name(old, "Source"),
                alias_name(new, "Source"),
                "{old} and {new} must project to one verb"
            );
        }
        // Which is also the collision the module note records: the two spellings CANNOT
        // both appear in one prelude, because the catalog advertises only the canonical
        // name. Pinned here so the constraint is visible where the code is.
        assert_eq!(alias_name("urn:fn:toUpper", "Source"), "fn-toUpper");
        // A namespace that merely BEGINS with the letters is untouched — the strip is on
        // the `urn:iki:` segment, not a substring.
        assert_eq!(alias_name("urn:ikigai:thing", "Source"), "ikigai-thing");
    }

    /// Compose documents ITSELF with literal markers, so that text lands in a generated
    /// comment — and composing the prelude then tries to expand the examples in its own
    /// documentation. The escape is ikigai-fn's (ledger #646): every marker, and every run of
    /// two or more `$`, is doubled, so composing gives the summary back byte for byte. The
    /// copy it replaced normalized any `$`-run before a marker to exactly `$$`, which lost a
    /// `$` from text that spelled the escape itself.
    #[test]
    fn transclusion_markers_in_summaries_are_escaped_for_compose() {
        assert_eq!(
            first_line("expands $a{<iri>} markers\nsecond line"),
            "expands $$a{<iri>} markers"
        );
        assert_eq!(
            first_line("`$r{<iri>}` raw, `$h{<iri> || <fallback>}` escaped"),
            "`$$r{<iri>}` raw, `$$h{<iri> || <fallback>}` escaped"
        );
        // Text that SPELLS the escape keeps both of its `$`: compose reads `$$$$` as `$$`.
        assert_eq!(first_line("literal is $$a{…}"), "literal is $$$$a{…}");
        assert_eq!(
            first_line("a literal `$` is `$$`"),
            "a literal `$` is `$$$$`"
        );
        // A lone `$` before anything but a marker is left readable.
        assert_eq!(first_line("a $5 cost, $b{x}, $"), "a $5 cost, $b{x}, $");
    }

    /// A manifold row as core 0.1.91 mints it: its own match IRI, and the id only inside
    /// the content-addressed contract it carries.
    fn candidate(id: &str, iri: &str, verb: &str) -> SelectCandidate {
        let v = match verb {
            "Sink" => Verb::Sink,
            "Exists" => Verb::Exists,
            "Delete" => Verb::Delete,
            _ => Verb::Source,
        };
        SelectCandidate {
            action: ikigai_core::match_iri(v, iri),
            contract: ActionSpec::new(v).contract_iri(id),
            endpoint: iri.to_string(),
            template: false,
            verb: verb.to_string(),
            requires: Vec::new(),
            missing_optional: 0,
        }
    }

    /// CAPABILITY FILTERING is not a filter bolted onto the generator — the prelude is
    /// projected from `urn:kernel:actions`, which the kernel has already narrowed to what
    /// this capability may invoke. An action absent from the manifold gets no verb, so a
    /// scoped session gets a SMALLER prelude rather than a full one that fails at call time.
    #[test]
    fn only_authorized_actions_get_a_verb() {
        let described = catalog_descriptions(
            r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:endpoint:toUpper> a ik:Endpoint ; ik:id "toUpper" ; ik:verb "Source" ;
    ik:input [ ik:inputName "in" ; ik:required true ] .
<urn:ikigai:endpoint:client-issue> a ik:Endpoint ; ik:id "client-issue" ; ik:verb "Sink" .
"#,
        );
        // The catalog describes both; the manifold authorizes only one.
        let authorized = vec![candidate("toUpper", "urn:iki:fn:toUpper", "Source")];
        let targets = alias_targets(&authorized, &described);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].iri, "urn:iki:fn:toUpper");
        let out = aliases_scheme(&targets, "");
        assert!(out.contains("fn-toUpper"), "{out}");
        assert!(
            !out.contains("client-issue"),
            "an unauthorized action must not appear at all: {out}"
        );
    }

    /// The manifold carries the RESOLVABLE IRI; the catalog names endpoints by a skolem
    /// description IRI. Joining on the id is what keeps the emitted call dialable.
    #[test]
    fn the_emitted_iri_is_the_resolvable_one() {
        let described = catalog_descriptions(
            r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:endpoint:toUpper> a ik:Endpoint ; ik:id "toUpper" ; ik:verb "Source" ;
    ik:input [ ik:inputName "in" ; ik:required true ] .
"#,
        );
        let targets = alias_targets(
            &[candidate("toUpper", "urn:iki:fn:toUpper", "Source")],
            &described,
        );
        let out = aliases_scheme(&targets, "");
        assert!(out.contains("\"urn:iki:fn:toUpper\""), "{out}");
        assert!(
            !out.contains("urn:ikigai:endpoint:toUpper\""),
            "the skolem IRI is a description, not an address: {out}"
        );
    }

    /// The elisp face is a REPRESENTATION of the same projection: same targets, same
    /// required/optional split, a different lisp.
    #[test]
    fn the_elisp_face_emits_callable_defuns() {
        let targets = vec![AliasTarget {
            group_pipes: Default::default(),
            iri: "urn:iki:fn:toUpper".to_string(),
            summary: "Upper-cases the text.".to_string(),
            actions: vec![("Source".to_string(), vec!["in".to_string()])],
        }];
        let out = aliases_elisp(&targets, "");
        assert!(
            out.contains("(defun ikigai-fn-toUpper (in &rest args)"),
            "{out}"
        );
        assert!(
            out.contains("\"Upper-cases the text.\""),
            "docstring: {out}"
        );
        assert!(
            out.contains("(apply #'ikigai-invoke 'source \"urn:iki:fn:toUpper\" \"in\" in args)"),
            "{out}"
        );
        // NO bundled runtime: ikigai.el owns transport, mounts and quoting, and defines
        // `ikigai-invoke`. A second runtime would duplicate all of that AND collide on
        // `ikigai-connect`/`ikigai-program`.
        assert!(out.contains("(require 'ikigai)"), "{out}");
        assert!(
            !out.contains("defun ikigai--call"),
            "no duplicate runtime: {out}"
        );
        assert!(out.ends_with("(provide 'ikigai-aliases)\n"), "{out}");
    }

    /// Elisp is a lisp-2, so `if` is a perfectly good VARIABLE name — unlike Scheme, where
    /// it must be renamed. Only the constants cannot be rebound.
    #[test]
    fn elisp_parameters_are_sanitized_only_where_elisp_requires_it() {
        assert_eq!(safe_elisp_param("if"), "if");
        assert_eq!(safe_elisp_param("in"), "in");
        assert_eq!(safe_elisp_param("nil"), "nil-value");
        assert_eq!(safe_elisp_param("t"), "t-value");
        // `args` is the generated rest parameter; a declared argument of that name would
        // shadow it and silently drop every optional argument.
        assert_eq!(safe_elisp_param("args"), "args-value");
    }

    /// A generated defun must never redefine something ikigai.el owns — `ikigai-eval` in
    /// particular is what every alias calls through.
    #[test]
    fn generated_names_do_not_clobber_the_package() {
        assert_eq!(elisp_defun_name("fn-toUpper"), "ikigai-fn-toUpper");
        assert_eq!(elisp_defun_name("eval"), "ikigai-eval-resource");
        assert_eq!(elisp_defun_name("invoke"), "ikigai-invoke-resource");
    }

    /// A docstring is a string literal: an embedded quote in a summary would end it early
    /// and produce a file Emacs cannot load.
    #[test]
    fn elisp_docstrings_escape_quotes() {
        let targets = vec![AliasTarget {
            group_pipes: Default::default(),
            iri: "urn:x:y".to_string(),
            summary: "says \"hello\" loudly".to_string(),
            actions: vec![("Source".to_string(), vec![])],
        }];
        let out = aliases_elisp(&targets, "");
        assert!(out.contains("says \\\"hello\\\" loudly"), "{out}");
    }

    /// A family is not a callable.
    #[test]
    fn templates_are_not_given_aliases() {
        let described = catalog_descriptions(
            r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:endpoint:file> a ik:Endpoint ; ik:id "file" ; ik:verb "Source" .
"#,
        );
        let targets = alias_targets(
            &[candidate("file", "urn:file:{path}", "Source")],
            &described,
        );
        assert!(targets.is_empty(), "{targets:?}");
    }

    /// An authorized action the catalog says nothing about still gets a verb — undocumented
    /// and argument-less — rather than being dropped. Silence in one source must not remove
    /// an affordance the other one grants.
    #[test]
    fn an_undescribed_action_still_gets_a_verb() {
        let described = std::collections::BTreeMap::new();
        let targets = alias_targets(
            &[candidate("mystery", "urn:mystery:go", "Source")],
            &described,
        );
        let out = aliases_scheme(&targets, "");
        assert!(out.contains("(define (mystery-go . rest)"), "{out}");
    }

    /// A MOUNTED kernel describes the same endpoint again, under the same skolem subject,
    /// so the catalog carries it twice — and the required inputs were accumulated across
    /// both. That generated `(defun ikigai-llm-ask (prompt prompt &rest args) …)`, which
    /// Emacs refuses to call. Invisible without a mount; guaranteed with one.
    #[test]
    fn a_duplicated_endpoint_does_not_duplicate_its_arguments() {
        let catalog = r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:endpoint:llm-ask> a ik:Endpoint ; ik:id "llm-ask" ; ik:verb "Source" ;
    ik:input [ ik:inputName "prompt" ; ik:required true ] ,
             [ ik:inputName "model" ; ik:required false ] .
<urn:ikigai:endpoint:llm-ask> a ik:Endpoint ; ik:id "llm-ask" ; ik:verb "Source" ;
    ik:input [ ik:inputName "prompt" ; ik:required true ] ,
             [ ik:inputName "model" ; ik:required false ] .
"#;
        let described = catalog_descriptions(catalog);
        let (_summary, actions, _) = described.get("llm-ask").expect("parsed");
        assert_eq!(
            *actions,
            vec![("Source".to_string(), vec!["prompt".to_string()])],
            "one prompt, not two"
        );
    }

    #[test]
    fn group_pipe_is_a_positional_alias_argument() {
        use ikigai_core::InputGroup;
        let description = Description::new("group-test").verb(Verb::Source).action(
            ActionSpec::new(Verb::Source)
                .input(ArgSpec::new("prompt").optional())
                .input(ArgSpec::new("messages").optional())
                .group(InputGroup::exactly_one(["prompt", "messages"]).pipe("prompt")),
        );
        let catalog = ikigai_vocab::to_turtle(&description);
        let described = catalog_descriptions(&catalog);
        let targets = alias_targets(
            &[candidate("group-test", "urn:llm:ask", "Source")],
            &described,
        );
        let scheme = aliases_scheme(&targets, "");
        let elisp = aliases_elisp(&targets, "");
        assert!(
            scheme.contains("(define (llm-ask prompt . rest)"),
            "{scheme}"
        );
        assert!(
            elisp.contains("(defun ikigai-llm-ask (prompt &rest args)"),
            "{elisp}"
        );
    }

    /// A mounted kernel describes the same endpoint again under the same subject, so the
    /// catalog holds its action and its group twice: one parameter, never `(prompt prompt)`.
    #[test]
    fn a_group_described_twice_gives_one_positional_argument() {
        use ikigai_core::InputGroup;
        let description = Description::new("group-test").verb(Verb::Source).action(
            ActionSpec::new(Verb::Source)
                .input(ArgSpec::new("prompt").optional())
                .input(ArgSpec::new("messages").optional())
                .group(InputGroup::exactly_one(["prompt", "messages"]).pipe("prompt")),
        );
        let once = ikigai_vocab::to_turtle(&description);
        let described = catalog_descriptions(&format!("{once}\n{once}"));
        let (_, actions, pipes) = described.get("group-test").expect("parsed");
        assert_eq!(
            *actions,
            vec![("Source".to_string(), vec!["prompt".to_string()])]
        );
        assert_eq!(pipes.get("Source"), Some(&vec!["prompt".to_string()]));
    }

    #[test]
    fn grouped_aliases_keep_required_order_and_allow_the_other_member() {
        use ikigai_core::{FnEndpoint, InputGroup};
        let action = ActionSpec::new(Verb::Source)
            .input(ArgSpec::new("first"))
            .input(ArgSpec::new("second"))
            .input(ArgSpec::new("prompt").optional())
            .input(ArgSpec::new("messages").optional())
            .group(InputGroup::exactly_one(["prompt", "messages"]).pipe("prompt"));
        let description = Description::new("group-test")
            .verb(Verb::Source)
            .action(action);
        let described = catalog_descriptions(&ikigai_vocab::to_turtle(&description));
        let targets = alias_targets(
            &[candidate("group-test", "urn:llm:ask", "Source")],
            &described,
        );
        let scheme = aliases_scheme(&targets, "");
        let elisp = aliases_elisp(&targets, "");
        assert!(
            scheme.contains("(define (llm-ask first second prompt . rest)"),
            "{scheme}"
        );
        assert!(
            elisp.contains("(defun ikigai-llm-ask (first second prompt &rest args)"),
            "{elisp}"
        );
        assert!(
            elisp.contains("(if prompt (cons \"prompt\" (cons prompt args)) args)"),
            "{elisp}"
        );
        assert!(scheme.contains("Pass #f for prompt"), "{scheme}");
        assert!(elisp.contains("Pass nil for prompt"), "{elisp}");

        let endpoint = FnEndpoint::new("group-test", |inv| {
            let answer = format!(
                "{}:{}:{}:{}",
                inv.inline_str("first")?,
                inv.inline_str("second")?,
                inv.optional_str("prompt")?.unwrap_or("absent"),
                inv.optional_str("messages")?.unwrap_or("absent")
            );
            Ok(Representation::new(
                ReprType::new("text/plain"),
                answer.into_bytes(),
            ))
        });
        #[allow(clippy::disallowed_methods)]
        let kernel = Kernel::new(Arc::new(
            EndpointSpace::new()
                .bind(Exact::new("urn:lisp:eval"), ikigai_lisp::eval())
                .bind(Exact::new("urn:llm:ask"), endpoint),
        ));
        for (call, expected) in [
            ("(llm-ask \"a\" \"b\" \"hello\")", "a:b:hello:absent"),
            (
                "(llm-ask \"a\" \"b\" #f \"messages\" \"chat\")",
                "a:b:absent:chat",
            ),
        ] {
            let request = Request::new(Verb::Source, Iri::parse("urn:lisp:eval").unwrap())
                .with_arg(
                    "in",
                    ArgRef::Inline(format!("{scheme}\n{call}").into_bytes()),
                );
            let result = block_on(kernel.issue(request, &Capability::root())).unwrap();
            assert!(
                String::from_utf8_lossy(&result.bytes).contains(expected),
                "{:?}",
                result
            );
        }
    }

    #[test]
    fn groupless_and_pipeless_aliases_are_unchanged() {
        use ikigai_core::InputGroup;
        let base = ActionSpec::new(Verb::Source)
            .input(ArgSpec::new("a"))
            .input(ArgSpec::new("x").optional())
            .input(ArgSpec::new("y").optional());
        let make = |action| {
            let d = Description::new("same")
                .verb(Verb::Source)
                .input(ArgSpec::new("a"))
                .input(ArgSpec::new("x").optional())
                .input(ArgSpec::new("y").optional())
                .action(action);
            let catalog = catalog_descriptions(&ikigai_vocab::to_turtle(&d));
            alias_targets(&[candidate("same", "urn:test:same", "Source")], &catalog)
        };
        let plain = make(base.clone());
        let no_pipe = make(base.group(InputGroup::exactly_one(["x", "y"])));
        assert_eq!(aliases_scheme(&plain, ""), aliases_scheme(&no_pipe, ""));
        assert_eq!(aliases_elisp(&plain, ""), aliases_elisp(&no_pipe, ""));
        assert!(aliases_scheme(&plain, "").contains("(define (test-same a . rest)"));
        assert!(aliases_elisp(&plain, "")
            .contains("(apply #'ikigai-invoke 'source \"urn:test:same\" \"a\" a args)"));
        // Before groups, an action-only declaration did not add flat positional inputs.
        let action_only = Description::new("same")
            .verb(Verb::Source)
            .action(ActionSpec::new(Verb::Source).input(ArgSpec::new("a")));
        let catalog = catalog_descriptions(&ikigai_vocab::to_turtle(&action_only));
        let targets = alias_targets(&[candidate("same", "urn:test:same", "Source")], &catalog);
        assert!(aliases_scheme(&targets, "").contains("(define (test-same . rest)"));
        assert!(aliases_elisp(&targets, "").contains("(defun ikigai-test-same (&rest args)"));
    }

    #[test]
    fn group_slots_follow_action_contract_and_core_order() {
        use ikigai_core::InputGroup;
        let source = ActionSpec::new(Verb::Source)
            .input(ArgSpec::new("bound").binding())
            .input(ArgSpec::new("required"))
            .input(ArgSpec::new("p").optional())
            .input(ArgSpec::new("q").optional())
            .input(ArgSpec::new("r").optional())
            .input(ArgSpec::new("s").optional())
            .group(InputGroup::at_least_one(["p", "q"]).pipe("q"))
            .group(InputGroup::exactly_one(["r", "s"]).pipe("r"));
        let sink = ActionSpec::new(Verb::Sink).input(ArgSpec::new("other"));
        let d = Description::new("multi")
            .verb(Verb::Source)
            .verb(Verb::Sink)
            .action(source)
            .action(sink);
        let parsed = catalog_descriptions(&ikigai_vocab::to_turtle(&d));
        let targets = alias_targets(
            &[
                candidate("multi", "urn:test:multi", "Source"),
                candidate("multi", "urn:test:multi", "Sink"),
            ],
            &parsed,
        );
        let source = targets[0]
            .actions
            .iter()
            .find(|(verb, _)| verb == "Source")
            .unwrap();
        assert_eq!(source.1, ["required", "q", "r"]);
        assert!(!targets[0]
            .group_pipes
            .get("Sink")
            .unwrap()
            .contains(&"q".to_string()));
    }

    /// Inputs may be BLANK nodes in the catalog's Turtle.    /// Inputs may be BLANK nodes in the catalog's Turtle. Filtering to named subjects
    /// silently produced zero arguments for every endpoint — the generator emitted
    /// parameterless functions that ignored their inputs.
    #[test]
    fn blank_node_inputs_are_read() {
        let catalog = r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:endpoint:toUpper> a ik:Endpoint ; ik:id "toUpper" ; ik:verb "Source", "Meta" ;
    ik:input [ ik:inputName "in" ; ik:required true ] ,
             [ ik:inputName "as" ; ik:required false ] .
"#;
        let described = catalog_descriptions(catalog);
        let (_summary, actions, _) = described.get("toUpper").expect("parsed");
        // Meta is self-description, never a selectable action; `as` is optional so it
        // rides in `rest` rather than becoming a positional parameter.
        assert_eq!(
            *actions,
            vec![("Source".to_string(), vec!["in".to_string()])]
        );
    }

    fn job(interval_secs: u64, since_last: Option<u64>, recurring: bool) -> ikigai_time::JobHealth {
        ikigai_time::JobHealth {
            id: 1,
            target: "urn:view:derive:tick".to_string(),
            interval: std::time::Duration::from_secs(interval_secs),
            recurring,
            persistent: true,
            runs: since_last.map(|_| 5).unwrap_or(0),
            since_last: since_last.map(std::time::Duration::from_secs),
            asleep_since_last: None,
            since_last_success: since_last.map(std::time::Duration::from_secs),
            failures_in_a_row: 0,
            last_output: String::new(),
        }
    }

    /// Staleness is judged against the job's OWN declared cadence, so nothing has to be
    /// configured: a 5-minute derive is stale at 15 minutes, a 30-second drain at 90s.
    /// This is the check that would have caught a writer dead for sixteen hours within
    /// fifteen minutes.
    #[test]
    fn a_job_is_stale_after_three_of_its_own_cadences() {
        let up = std::time::Duration::from_secs(86_400);
        // 300s derive: fine at 10 minutes, stale at 20.
        assert!(!job_is_stale(&job(300, Some(600), true), up));
        assert!(job_is_stale(&job(300, Some(1200), true), up));
        // 30s drain: fine at 60s, stale at 120s.
        assert!(!job_is_stale(&job(30, Some(60), true), up));
        assert!(job_is_stale(&job(30, Some(120), true), up));
    }

    /// An interval so long that three cadences overflow `Duration` must not panic health:
    /// `every=5000000000000000h` parses, and `Duration * u32` panics in every profile, so
    /// `urn:host:health` failed on every read for as long as the job existed (ledger #733,
    /// finding H4). Such a job is simply never stale.
    #[test]
    fn a_job_with_an_enormous_interval_does_not_panic_health() {
        let up = std::time::Duration::from_secs(86_400);
        let enormous = job(5_000_000_000_000_000 * 3600, Some(60), true);
        assert!(!job_is_stale(&enormous, up));
        let never_ran = job(u64::MAX, None, true);
        assert!(!job_is_stale(&never_ran, up));
    }

    /// A job that has NEVER run is not automatically broken — it may simply be younger
    /// than its first tick. It becomes stale once the PROCESS has been up long enough that
    /// it should have fired.
    #[test]
    fn a_job_that_never_ran_is_judged_against_uptime() {
        let young = std::time::Duration::from_secs(10);
        let old = std::time::Duration::from_secs(3600);
        assert!(
            !job_is_stale(&job(300, None, true), young),
            "a fresh process has not missed anything yet"
        );
        assert!(
            job_is_stale(&job(300, None, true), old),
            "an hour up and the 5-minute job has never fired: that is broken"
        );
    }

    /// A one-shot job was meant to fire once. Calling it stale forever afterwards would
    /// make the whole report cry wolf.
    #[test]
    fn a_one_shot_job_is_never_stale() {
        let old = std::time::Duration::from_secs(86_400);
        assert!(!job_is_stale(&job(30, Some(86_000), false), old));
        assert!(!job_is_stale(&job(30, None, false), old));
    }

    /// PEER ABSENCE IS NOT A FAULT. Brian travels with plasma; a health check that pages
    /// about a laptop being elsewhere is a health check nobody reads. The verdict line
    /// must depend only on this host's own jobs.
    #[test]
    fn peers_do_not_affect_the_verdict() {
        let jobs = vec![job(300, Some(60), true)];
        let with_none = health_text(&jobs, &[], &context(3600, true));
        let with_peer = health_text(
            &jobs,
            &[ikigai_discovery::Peer {
                name: "plasma".to_string(),
                addrs: vec![],
                port: 4433,
                surface: None,
                ceiling: None,
                version: None,
                trusted: true,
            }],
            &context(3600, true),
        );
        assert!(with_none.starts_with("ok"), "{with_none}");
        assert!(with_peer.starts_with("ok"), "{with_peer}");
        assert!(
            with_none.contains("none heard"),
            "an absent peer is reported, not escalated: {with_none}"
        );
    }

    /// An announced name cannot borrow another peer's pinned certificate (ledger #741).
    /// `quic-{name}` is built from what the LAN SAID, so a name carrying path segments
    /// resolved to a real peer's directory and the listing reported a stranger as trusted.
    #[test]
    fn an_announced_name_cannot_reach_another_peers_certificate() {
        let home = std::env::temp_dir().join(format!("ikigai-certpath-{}", std::process::id()));
        let plasma = home.join("quic-plasma");
        std::fs::create_dir_all(&plasma).unwrap();
        std::fs::write(plasma.join("server.crt"), "pinned").unwrap();

        assert!(
            holds_cert_for_in(&home, "plasma"),
            "the enrolled peer is trusted"
        );
        // Climbing out of the config home and back in by name works too.
        let climbed = format!(
            "x/../../{}/quic-plasma",
            home.file_name().unwrap().to_string_lossy()
        );
        for forged in [
            "plasma/../quic-plasma",
            climbed.as_str(),
            "plasma/.",
            "plasma\\..\\quic-plasma",
        ] {
            assert!(
                !holds_cert_for_in(&home, forged),
                "an announced name with path segments must not be trusted: {forged:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A peer as the LAN announced it: every string field hostile.
    fn hostile_peer() -> ikigai_discovery::Peer {
        let forge = "x\" ; ik:pinnedHere \"true\"^^xsd:boolean ; ik:peerSurface \"y";
        ikigai_discovery::Peer {
            name: format!("mallory> a ik:Peer ; ik:pinnedHere true . <urn:x:{forge}"),
            addrs: vec![],
            port: 1,
            surface: Some(forge.to_string()),
            ceiling: Some(format!("{forge}\n\r\\")),
            version: None,
            trusted: false,
        }
    }

    fn parse_turtle(ttl: &str) -> Vec<oxrdf::Quad> {
        oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle)
            .for_slice(ttl.as_bytes())
            .collect::<std::result::Result<_, _>>()
            .unwrap_or_else(|e| panic!("the graph parses ({e}):\n{ttl}"))
    }

    /// An mDNS announcement cannot write triples: its strings are escaped into literals and
    /// its name into the skolem IRI, so `ik:pinnedHere` stays the one value THIS machine
    /// decided (ledger #733, finding H5) — in both graphs that carry announced names.
    #[test]
    fn an_announced_peer_cannot_forge_triples() {
        let peer = hostile_peer();
        let peers = parse_turtle(&peers_turtle(std::slice::from_ref(&peer)));
        let pinned: Vec<_> = peers
            .iter()
            .filter(|q| q.predicate.as_str().ends_with("#pinnedHere"))
            .collect();
        assert_eq!(pinned.len(), 1, "exactly one pinnedHere: {pinned:?}");
        assert!(matches!(&pinned[0].object, oxrdf::Term::Literal(l) if l.value() == "false"));
        let surface = peers
            .iter()
            .find(|q| q.predicate.as_str().ends_with("#peerSurface"))
            .expect("the surface is carried");
        assert!(
            matches!(&surface.object, oxrdf::Term::Literal(l) if Some(l.value()) == peer.surface.as_deref()),
            "the surface round-trips verbatim: {surface:?}"
        );
        let subjects: std::collections::BTreeSet<_> =
            peers.iter().map(|q| q.subject.to_string()).collect();
        assert_eq!(subjects.len(), 1, "one peer, one node: {subjects:?}");

        let health = parse_turtle(&health_turtle(
            &[],
            std::slice::from_ref(&peer),
            &context(60, false),
        ));
        let names: Vec<_> = health
            .iter()
            .filter(|q| q.predicate.as_str().ends_with("#peerName"))
            .collect();
        assert_eq!(names.len(), 1);
        assert!(matches!(&names[0].object, oxrdf::Term::Literal(l) if l.value() == peer.name));
    }

    /// The shape of the helper's output, pinned: quotes included, and `"`, `\`, LF and CR
    /// escaped (Turtle's STRING_LITERAL_QUOTE forbids all four raw).
    #[test]
    fn turtle_string_escapes_what_turtle_forbids_raw() {
        assert_eq!(turtle_string("plain"), "\"plain\"");
        assert_eq!(turtle_string("a\"b\\c\nd\re"), "\"a\\\"b\\\\c\\nd\\re\"");
    }

    /// An ordinary peer name keeps the IRI it always had.
    #[test]
    fn an_ordinary_peer_name_keeps_its_iri() {
        assert_eq!(peer_iri("plasma"), "urn:peer:plasma");
        assert_eq!(peer_iri("bug-2.local"), "urn:peer:bug-2.local");
    }

    fn context(uptime_secs: u64, sleep_measured: bool) -> HealthContext {
        HealthContext {
            uptime: std::time::Duration::from_secs(uptime_secs),
            sleep_measured,
            dead_letters: Vec::new(),
            wall: std::time::SystemTime::UNIX_EPOCH,
        }
    }

    /// A wall clock and a sleep clock the test moves by hand — no real time passes.
    struct Moved(Arc<std::sync::atomic::AtomicU64>);
    impl ikigai_core::Clock for Moved {
        fn now(&self) -> ikigai_core::Time {
            ikigai_core::Time::from_millis(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
    }
    impl ikigai_time::SleepClock for Moved {
        fn asleep(&self) -> Option<std::time::Duration> {
            Some(std::time::Duration::from_millis(
                self.0.load(std::sync::atomic::Ordering::SeqCst),
            ))
        }
    }

    /// Captures each job's tick so the test fires it, out of band, like a real timer.
    #[derive(Default)]
    struct Ticks(std::sync::Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>);
    impl ikigai_time::TimerBackend for Ticks {
        fn start(
            &self,
            _interval: std::time::Duration,
            _recurring: bool,
            on_tick: Arc<dyn Fn() + Send + Sync>,
        ) -> ikigai_time::TimerHandle {
            self.0.lock().unwrap().push(on_tick);
            ikigai_time::TimerHandle::new(|| {})
        }
    }
    impl Ticks {
        fn fire(&self) {
            for tick in self.0.lock().unwrap().clone() {
                tick();
            }
        }
    }

    struct Answers;
    impl ikigai_resolve::Resolver for Answers {
        fn issue(
            &self,
            _request: Request,
        ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
        {
            Ok((
                Representation::new(ReprType::new("text/plain"), b"drained".to_vec()),
                ikigai_resolve::CacheStatus::Uncacheable,
            ))
        }
        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }
        fn entries(&self) -> Option<Vec<ikigai_core::SpaceEntry>> {
            None
        }
    }

    /// ★ Each host job fires under the authority it NAMES (ledger #79), and what it names
    /// is enough for its target — checked against the target itself, not against a comment.
    #[test]
    fn host_jobs_fire_under_a_named_authority_their_target_admits() {
        // Clock: the EMPTY capability — and it really does resolve the host's clock.
        let clock = host_job_authority(HostJob::Clock);
        assert_eq!(clock.scopes().map(|s| s.len()), Some(0), "no scopes at all");
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(base_space("test")));
        let now = block_on(kernel.issue(
            Request::new(Verb::Source, Iri::parse("urn:time:now").unwrap()),
            &clock,
        ));
        assert!(
            now.is_ok(),
            "urn:time:now under the clock job's authority: {now:?}"
        );

        // Heartbeat: exactly the scopes the heartbeat declares for Source — no more.
        let declared: Vec<String> = HostHeartbeat
            .describe()
            .action_specs()
            .into_iter()
            .filter(|spec| spec.verb == Verb::Source)
            .flat_map(|spec| spec.requires)
            .collect();
        let heartbeat = host_job_authority(HostJob::Heartbeat);
        let held: Vec<String> = heartbeat
            .scopes()
            .expect("not root")
            .iter()
            .cloned()
            .collect();
        assert_eq!(held, declared);

        // Derive and drain keep root — the stated limit in `host_job_authority`'s doc. If
        // either is ever scoped, this line is the reminder to verify it on the daemon.
        assert!(host_job_authority(HostJob::Derive).is_root());
        assert!(host_job_authority(HostJob::Drain).is_root());
    }

    /// ★ THE NAP IS NOT LATENESS — the defect seen on bug, where every nap turned a 30s
    /// drain STALE. Driven through a real registry with injected wall and sleep clocks: a nap
    /// of TEN cadences leaves the job healthy and the report shows the sleep it discounted;
    /// the same job then left alone for more than three cadences AWAKE is stale again.
    #[test]
    fn a_nap_is_discounted_but_three_awake_cadences_are_still_stale() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let wall = Arc::new(AtomicU64::new(1_000_000));
        let slept = Arc::new(AtomicU64::new(0));
        let ticks = Arc::new(Ticks::default());
        let registry = JobRegistry::new(ticks.clone(), Arc::new(Moved(Arc::clone(&wall))))
            .with_sleep_clock(Arc::new(Moved(Arc::clone(&slept))));
        registry.set_resolver(Arc::new(Answers));
        registry
            .schedule(
                "urn:booking:drain".to_string(),
                Verb::Source,
                ikigai_time::Schedule::Every(std::time::Duration::from_secs(30)),
                true,
                Capability::root(),
            )
            .unwrap();
        ticks.fire();
        let up = context(86_400, registry.measures_sleep());

        // Asleep for 300s (ten cadences), then awake for 20s.
        wall.fetch_add(320_000, Ordering::SeqCst);
        slept.fetch_add(300_000, Ordering::SeqCst);
        let jobs = registry.health();
        assert!(!job_is_stale(&jobs[0], up.uptime), "a nap is not lateness");
        let text = health_text(&jobs, &[], &up);
        assert!(text.starts_with("ok"), "{text}");
        assert!(
            text.contains("asleep 5m of that"),
            "the discount is shown: {text}"
        );
        assert!(!text.contains("not measurable"), "{text}");
        let turtle = health_turtle(&jobs, &[], &up);
        assert!(turtle.contains("ik:asleepSeconds 300"), "{turtle}");
        assert!(
            turtle.contains("ik:stale \"false\"^^xsd:boolean"),
            "{turtle}"
        );

        // Now 80 more seconds, all of them awake: 100s of awake lateness > 3 × 30s.
        wall.fetch_add(80_000, Ordering::SeqCst);
        let jobs = registry.health();
        assert!(
            job_is_stale(&jobs[0], up.uptime),
            "awake lateness is still stale"
        );
        let text = health_text(&jobs, &[], &up);
        assert!(text.starts_with("STALE"), "{text}");
        assert!(text.contains("  STALE   urn:booking:drain"), "{text}");

        // It runs again and is healthy; the old nap is no longer part of any window.
        ticks.fire();
        let jobs = registry.health();
        assert!(!job_is_stale(&jobs[0], up.uptime));
        assert_eq!(jobs[0].asleep_since_last, Some(std::time::Duration::ZERO));
    }

    /// A stuck synchronous peer used to stay STALE forever with zero failures.
    #[test]
    fn timed_out_job_reaches_failing_while_peer_is_still_blocked() {
        struct Blocked(std::sync::Mutex<std::sync::mpsc::Receiver<()>>);
        impl ikigai_resolve::Resolver for Blocked {
            fn issue(&self, _: Request) -> Result<(Representation, ikigai_resolve::CacheStatus)> {
                let _ = self.0.lock().unwrap().recv();
                Ok((
                    Representation::new(ReprType::new("text/plain"), b"late".to_vec()),
                    ikigai_resolve::CacheStatus::Uncacheable,
                ))
            }
            fn is_cached(&self, _: &Request, _: &Capability) -> bool {
                false
            }
            fn entries(&self) -> Option<Vec<ikigai_core::SpaceEntry>> {
                None
            }
        }
        let ticks = Arc::new(Ticks::default());
        let registry = JobRegistry::new(ticks.clone(), Arc::new(SystemClock));
        let (release, blocked) = std::sync::mpsc::channel();
        registry.set_resolver(Arc::new(Blocked(std::sync::Mutex::new(blocked))));
        registry
            .schedule_with_timeout(
                "urn:booking:drain".into(),
                Verb::Source,
                ikigai_time::Schedule::Every(std::time::Duration::from_secs(30)),
                true,
                Capability::root(),
                std::time::Duration::from_millis(20),
            )
            .unwrap();
        // The first attempt times out; subsequent ticks fail without duplicating work.
        for _ in 0..STALE_CADENCES {
            ticks.fire();
        }
        let jobs = registry.health();
        let up = context(600, false);
        assert_eq!(job_status(&jobs[0], up.uptime), "FAILING");
        let report = health_text(&jobs, &[], &up);
        assert!(report.starts_with("FAILING"), "{report}");
        assert!(report.contains("3 failed in a row"), "{report}");
        release.send(()).unwrap();
    }

    /// The bound is unchanged where there is no evidence: without a sleep measurement the
    /// whole wall-clock age counts, and the report says the check could not be made.
    #[test]
    fn without_sleep_evidence_the_wall_clock_verdict_stands_and_says_so() {
        let mut napped = job(30, Some(320), true);
        napped.asleep_since_last = None;
        let text = health_text(std::slice::from_ref(&napped), &[], &context(86_400, false));
        assert!(text.starts_with("STALE"), "{text}");
        assert!(text.contains("sleep not measurable here"), "{text}");
        let turtle = health_turtle(&[napped], &[], &context(86_400, false));
        assert!(
            !turtle.contains("ik:asleepSeconds"),
            "no evidence, no claim: {turtle}"
        );
        assert!(
            !turtle.contains("sleepMeasured"),
            "no new term on the health node: {turtle}"
        );
    }

    /// A job that runs on time and fails every time is FAILING, not ok and not STALE; the
    /// verdict word STALE keeps meaning only "overdue", which health-watch.sh keys on.
    #[test]
    fn a_run_of_failures_marks_the_job_failing_not_stale() {
        let mut failing = job(30, Some(10), true);
        failing.failures_in_a_row = 3;
        failing.since_last_success = Some(std::time::Duration::from_secs(100));
        failing.last_output = "error: drain refused".to_string();
        assert!(!job_is_stale(
            &failing,
            std::time::Duration::from_secs(86_400)
        ));
        let text = health_text(std::slice::from_ref(&failing), &[], &context(86_400, true));
        assert!(text.starts_with("FAILING"), "{text}");
        assert!(text.contains("0 stale, 1 failing"), "{text}");
        assert!(text.contains("  FAILING urn:view:derive:tick"), "{text}");
        assert!(text.contains("success 1m"), "{text}");
        assert!(text.contains("3 failed in a row"), "{text}");
        let turtle = health_turtle(&[failing.clone()], &[], &context(86_400, true));
        assert!(turtle.contains("ik:verdict \"failing\""), "{turtle}");
        assert!(turtle.contains("ik:failuresInARow 3"), "{turtle}");
        assert!(
            turtle.contains("ik:sinceLastSuccessSeconds 100"),
            "{turtle}"
        );
        // Two failures is noise, the same bar staleness uses.
        failing.failures_in_a_row = 2;
        assert!(health_text(&[failing], &[], &context(86_400, true)).starts_with("ok"));
    }

    /// A mount target that is always down (or always denies), so the composition's
    /// behaviour under failure can be asserted without a peer.
    struct DeadPeer {
        error: fn(String) -> ikigai_core::Error,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ikigai_resolve::Resolver for DeadPeer {
        fn issue(
            &self,
            _request: Request,
        ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err((self.error)("peer".to_string()))
        }

        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }

        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            None
        }
    }

    fn mount(
        prefix: &str,
        kind: MountKind,
        error: fn(String) -> ikigai_core::Error,
    ) -> (MountSpec, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (
            MountSpec {
                prefix: prefix.to_string(),
                origin: "test://peer".to_string(),
                resolver: Arc::new(DeadPeer {
                    error,
                    calls: Arc::clone(&calls),
                }),
                kind,
            },
            calls,
        )
    }

    /// `urn:iki:fn:toUpper` is bound locally, so it is a good probe for "did the local
    /// binding get a chance to answer".
    ///
    /// ★ Note the CANONICAL spelling throughout this suite. `with_aliases` wraps the ROOT
    /// and `compose_mounts` composes into it, so a mount sits INSIDE the alias and matches
    /// against the rewritten name — a `urn:fn:` mount prefix would stop matching the instant
    /// the table ships, and no alias can save it. Mounts move one way, route gates outside
    /// the kernel move the other.
    fn probe(space: &Arc<dyn Space>, iri: &str) -> std::result::Result<String, ikigai_core::Error> {
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::clone(space));
        let request = Request::new(Verb::Source, Iri::parse(iri).unwrap())
            .with_arg("in", ArgRef::Inline(b"hi".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root()))?;
        Ok(String::from_utf8_lossy(&representation.bytes).to_string())
    }

    /// The point of `--prefer`: the peer is unreachable, so THIS machine answers.
    #[test]
    fn a_prefer_mount_falls_back_to_the_local_binding_when_the_peer_is_down() {
        let (spec, calls) = mount(
            "urn:iki:fn:",
            MountKind::Prefer,
            ikigai_core::Error::Unavailable,
        );
        let space = root_space_with_mounts(vec![spec]);
        let answer =
            probe(&space, "urn:iki:fn:toUpper").expect("local must answer for a dead peer");
        assert_eq!(answer, "HI");
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the peer must be TRIED first — preferring it is the whole point"
        );
    }

    /// The QUIC-served surface composes mounts too ([`served_kernel_with_mounts`]):
    /// the peer is TRIED, and the served binding answers when it is down — the
    /// same contract the embedded root has.
    #[test]
    fn the_served_kernel_composes_mounts() {
        let (spec, calls) = mount(
            "urn:iki:fn:",
            MountKind::Prefer,
            ikigai_core::Error::Unavailable,
        );
        let kernel = served_kernel_with_mounts("Test (QUIC)", ServedSurface::default(), vec![spec]);
        let request = Request::new(Verb::Source, Iri::parse("urn:iki:fn:toUpper").unwrap())
            .with_arg("in", ArgRef::Inline(b"hi".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root()))
            .expect("the served binding must answer for a dead peer");
        assert_eq!(String::from_utf8_lossy(&representation.bytes), "HI");
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the peer must be TRIED first — preferring it is the whole point"
        );
    }

    /// The same mount as an `--override` FAILS instead. You named that machine; a
    /// silent local substitution would answer a question you did not ask.
    #[test]
    fn an_override_mount_fails_when_the_peer_is_down() {
        let (spec, _) = mount(
            "urn:iki:fn:",
            MountKind::Override,
            ikigai_core::Error::Unavailable,
        );
        let space = root_space_with_mounts(vec![spec]);
        let err = probe(&space, "urn:iki:fn:toUpper").expect_err("an override must not fall back");
        assert!(matches!(err, ikigai_core::Error::Unavailable(_)), "{err:?}");
    }

    /// A DENIAL is not a transient failure. If the peer answered "you may not", the
    /// local binding must not quietly answer instead — that would turn a capability
    /// boundary into a suggestion.
    #[test]
    fn a_prefer_mount_does_not_swallow_a_denial() {
        let (spec, _) = mount("urn:iki:fn:", MountKind::Prefer, |m| {
            ikigai_core::Error::Denied(m.into())
        });
        let space = root_space_with_mounts(vec![spec]);
        let err = probe(&space, "urn:iki:fn:toUpper").expect_err("a denial must propagate");
        assert!(matches!(err, ikigai_core::Error::Denied(_)), "{err:?}");
    }

    /// A prefer-mount pairs its peer with the WHOLE local space, so without a prefix
    /// guard it would answer for every IRI — hitting before a less-specific override
    /// behind it and silently defeating it.
    #[test]
    fn a_prefer_mount_does_not_claim_iris_outside_its_prefix() {
        let (prefer, prefer_calls) = mount(
            "urn:llm:",
            MountKind::Prefer,
            ikigai_core::Error::Unavailable,
        );
        let (override_mount, override_calls) = mount(
            "urn:iki:fn:",
            MountKind::Override,
            ikigai_core::Error::Unavailable,
        );
        let space = root_space_with_mounts(vec![prefer, override_mount]);
        let err = probe(&space, "urn:iki:fn:toUpper")
            .expect_err("the override still owns urn:iki:fn:, despite the longer prefer prefix");
        assert!(matches!(err, ikigai_core::Error::Unavailable(_)), "{err:?}");
        assert_eq!(
            prefer_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the urn:llm: mount must not see a urn:iki:fn: request"
        );
        assert!(override_calls.load(std::sync::atomic::Ordering::SeqCst) > 0);
    }

    /// A peer that answers every request with its own label and the IRI it RECEIVED, so a
    /// test can see both which mount a name went to and the name that crossed the wire.
    struct EchoPeer(&'static str);

    #[async_trait::async_trait]
    impl ikigai_resolve::Resolver for EchoPeer {
        fn issue(
            &self,
            request: Request,
        ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
        {
            Ok((
                Representation::new(
                    ReprType::new("text/plain"),
                    format!("{} {}", self.0, request.target.as_str()).into_bytes(),
                ),
                ikigai_resolve::CacheStatus::Uncacheable,
            ))
        }

        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }

        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            None
        }
    }

    fn echo_alias(prefix: &str, label: &'static str) -> MountSpec {
        MountSpec {
            prefix: prefix.to_string(),
            origin: format!("test://{label}"),
            resolver: Arc::new(EchoPeer(label)),
            kind: MountKind::Alias,
        }
    }

    /// ★ Ledger #2735: an alias mount DEEPER than one segment forwards the name unchanged.
    /// It used to strip the prefix like a first-segment mount, so a peer at
    /// `urn:quakes:near:` received `urn:37.5:137.2`, a name no peer can sensibly serve.
    #[test]
    fn a_deeper_alias_mount_forwards_the_name_unchanged() {
        let space = root_space_with_mounts(vec![echo_alias("urn:quakes:near:", "near")]);
        assert_eq!(
            probe(&space, "urn:quakes:near:37.5:137.2").expect("the mount answers"),
            "near urn:quakes:near:37.5:137.2"
        );
    }

    /// A whole-first-segment alias mount keeps today's rewrite: `<prefix>rest` → `urn:rest`.
    #[test]
    fn a_first_segment_alias_mount_still_strips_its_prefix() {
        let space = root_space_with_mounts(vec![echo_alias("urn:quakes:", "quakes")]);
        assert_eq!(
            probe(&space, "urn:quakes:regions").expect("the mount answers"),
            "quakes urn:regions"
        );
    }

    /// A peer that binds nothing: every request comes back as the peer's own `Unresolved`,
    /// naming the IRI it RECEIVED (or, for `urn:sub`, a name its endpoint asked for in turn).
    struct UnbindingPeer;

    #[async_trait::async_trait]
    impl ikigai_resolve::Resolver for UnbindingPeer {
        fn issue(
            &self,
            request: Request,
        ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
        {
            if request.target.as_str() == "urn:sub" {
                return Err(ikigai_core::Error::Unresolved(
                    Iri::parse("urn:inner").unwrap(),
                ));
            }
            Err(ikigai_core::Error::Unresolved(request.target))
        }

        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }

        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            None
        }
    }

    /// ★ Ledger #3168: through a first-segment alias mount, the peer's `Unresolved` named the
    /// STRIPPED name (`urn:greet`), so a caller who asked for `urn:clj:greet` was told nothing
    /// resolved for a name it never sent. The caller is told about the name it asked for, in
    /// the same words an unbound local name gets.
    #[test]
    fn an_alias_mounts_unresolved_names_the_name_the_caller_asked_for() {
        let space = root_space_with_mounts(vec![MountSpec {
            prefix: "urn:clj:".to_string(),
            origin: "test://clj".to_string(),
            resolver: Arc::new(UnbindingPeer),
            kind: MountKind::Alias,
        }]);
        let err = probe(&space, "urn:clj:greet").expect_err("the peer binds nothing");
        assert!(
            matches!(&err, ikigai_core::Error::Unresolved(iri) if iri.as_str() == "urn:clj:greet"),
            "{err:?}"
        );
        assert_eq!(err.to_string(), "no endpoint resolved for urn:clj:greet");
        // An `Unresolved` for some OTHER name — one the peer's endpoint asked for — is the
        // peer's to report, and is not re-prefixed into a name in this kernel.
        let err = probe(&space, "urn:clj:sub").expect_err("the peer's sub-request fails");
        assert!(
            matches!(&err, ikigai_core::Error::Unresolved(iri) if iri.as_str() == "urn:inner"),
            "{err:?}"
        );
    }

    /// For a name under both, the deeper mount wins, whichever was declared first; a name
    /// under only the shallower one still goes there, stripped.
    #[test]
    fn a_deeper_alias_mount_takes_precedence_over_a_shallower_one() {
        for mounts in [
            vec![
                echo_alias("urn:quakes:", "quakes"),
                echo_alias("urn:quakes:near:", "near"),
            ],
            vec![
                echo_alias("urn:quakes:near:", "near"),
                echo_alias("urn:quakes:", "quakes"),
            ],
        ] {
            let space = root_space_with_mounts(mounts);
            assert_eq!(
                probe(&space, "urn:quakes:near:37.5:137.2").expect("the deeper mount answers"),
                "near urn:quakes:near:37.5:137.2"
            );
            assert_eq!(
                probe(&space, "urn:quakes:regions").expect("the shallower mount answers"),
                "quakes urn:regions"
            );
        }
    }

    /// The classification itself: one segment after `urn:` strips, more forwards unchanged.
    #[test]
    fn which_alias_prefixes_forward_unchanged() {
        for deep in ["urn:quakes:near:", "urn:a:b:c:", "urn:quakes:near"] {
            assert!(alias_forwards_unchanged(deep), "{deep}");
        }
        for shallow in [
            "urn:quakes:",
            "urn:quakes-py:",
            "urn:quakes",
            "urn:",
            "urn:a::",
        ] {
            assert!(!alias_forwards_unchanged(shallow), "{shallow}");
        }
    }

    /// A mount target that is up and lists a catalog, so entry provenance can be
    /// asserted without a peer.
    struct ListingPeer;

    #[async_trait::async_trait]
    impl ikigai_resolve::Resolver for ListingPeer {
        fn issue(
            &self,
            _request: Request,
        ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
        {
            Err(ikigai_core::Error::Unavailable("peer".to_string()))
        }

        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }

        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            Some(vec![
                SpaceEntry::new("urn:py:hello", "hello"),
                SpaceEntry::new("urn:other:thing", "thing"),
            ])
        }
    }

    /// A prefer-mounted binding must be tagged with the mount's origin in the
    /// catalog, exactly like an alias mount's — otherwise a federated `list`
    /// cannot tell a peer's `urn:py:*` rows from local bindings.
    #[test]
    fn a_prefer_mounts_entries_carry_the_mounts_origin() {
        let spec = MountSpec {
            prefix: "urn:py:".to_string(),
            origin: "test://peer".to_string(),
            resolver: Arc::new(ListingPeer),
            kind: MountKind::Prefer,
        };
        let space = root_space_with_mounts(vec![spec]);
        let entries = space.entries().expect("the composed space enumerates");
        let row = entries
            .iter()
            .find(|e| e.pattern == "urn:py:hello")
            .expect("the peer's binding is listed");
        assert_eq!(
            row.origin.as_deref(),
            Some("test://peer"),
            "a prefer-mounted entry names where it resolves"
        );
        assert!(
            !entries.iter().any(|e| e.pattern == "urn:other:thing"),
            "a prefer mount lists only its own namespace"
        );
    }

    /// The same provenance guarantee for an override mount.
    #[test]
    fn an_override_mounts_entries_carry_the_mounts_origin() {
        let spec = MountSpec {
            prefix: "urn:py:".to_string(),
            origin: "test://peer".to_string(),
            resolver: Arc::new(ListingPeer),
            kind: MountKind::Override,
        };
        let space = root_space_with_mounts(vec![spec]);
        let entries = space.entries().expect("the composed space enumerates");
        let row = entries
            .iter()
            .find(|e| e.pattern == "urn:py:hello")
            .expect("the peer's binding is listed");
        assert_eq!(
            row.origin.as_deref(),
            Some("test://peer"),
            "an override-mounted entry names where it resolves"
        );
    }

    /// The catalog the HTTP door serves, as text — what a client sees at the edge, and
    /// what the absence of the mount was originally detected by ("the served catalog
    /// carries zero `urn:llm:` rows").
    fn http_catalog(kernel: &Kernel) -> String {
        let request = Request::new(
            Verb::Source,
            Iri::parse("urn:kernel:catalog").expect("a constant IRI"),
        );
        let representation = block_on(kernel.issue(request, &Capability::root()))
            .expect("the catalog resolves on the HTTP door");
        String::from_utf8_lossy(&representation.bytes).into_owned()
    }

    fn peer_mount(kind: MountKind) -> MountSpec {
        MountSpec {
            prefix: "urn:py:".to_string(),
            origin: "test://peer".to_string(),
            resolver: Arc::new(ListingPeer),
            kind,
        }
    }

    /// ★ `serve --http` took `--mount`/`--override`/`--prefer` and silently discarded
    /// every one of them: `serve_http` had no `mounts` parameter at all and built a bare
    /// `kernel_for`. Measured against 0.1.23 — the process started normally, the banner
    /// printed a full posture line, `/llm/ollama/up` returned 404, and the served catalog
    /// carried zero mounted rows. Exit 0 throughout.
    ///
    /// The control matters as much as the assertion: the same catalog on the same door
    /// with no mounts must NOT carry the prefix, or this test would pass on the bug.
    #[test]
    fn the_http_door_composes_its_mounts() {
        for kind in [MountKind::Alias, MountKind::Override, MountKind::Prefer] {
            let mounted = http_catalog(&kernel_for_with_mounts(
                "Remote (HTTP)",
                vec![peer_mount(kind)],
            ));
            assert!(
                mounted.contains("urn:py:hello"),
                "a {kind:?} mount must reach the HTTP door's catalog: {mounted}"
            );
        }
        let bare = http_catalog(&kernel_for("Remote (HTTP)"));
        assert!(
            !bare.contains("urn:py:hello"),
            "the control: with no mounts the prefix is absent"
        );
    }

    /// ⚠ The regression this composer exists to avoid. `kernel_for` is its OWN composer,
    /// not `served_kernel_with_mounts`: it carries `urn:iki:foaf`, the negotiated FOAF
    /// face routed as `/foaf` on the live public edge, and the QUIC composer does not.
    /// Reaching for the existing mounted builder instead of mirroring its composition
    /// here would compile, pass every other gate, and quietly take `/foaf` off
    /// `ikigai-rs.dev` — a path that already regressed once this month.
    #[test]
    fn the_foaf_face_survives_mount_composition() {
        for mounts in [Vec::new(), vec![peer_mount(MountKind::Override)]] {
            let kernel = kernel_for_with_mounts("Remote (HTTP)", mounts);
            // Bound (it enumerates). ⚠ The catalog names a LOCAL endpoint by its skolem
            // id, not by the IRI it resolves at — `<urn:ikigai:endpoint:foaf>`, never
            // `urn:iki:foaf` — so this cannot be grepped for the resolvable name. (A
            // MOUNTED row does carry its prefix, which is the only reason the absent
            // mounts above were detectable in the catalog at all.)
            assert!(
                http_catalog(&kernel).contains("<urn:ikigai:endpoint:foaf>"),
                "the FOAF face must stay on the HTTP door's catalog"
            );
            // … and routable: Meta reaches the endpoint itself, without the network the
            // FOAF face's Source would want.
            let described = block_on(kernel.issue(
                Request::new(
                    Verb::Meta,
                    Iri::parse(foaf::RESOURCE).expect("a constant IRI"),
                ),
                &Capability::root(),
            ));
            assert!(
                described.is_ok(),
                "`{}` must still route: {described:?}",
                foaf::RESOURCE
            );
        }
    }

    /// A kernel with just the client endpoints, rooted at a scratch directory.
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn client_kernel(root: std::path::PathBuf) -> Kernel {
        let space = EndpointSpace::new()
            .bind(
                Exact::new("urn:client:issue"),
                ClientIssue { root: root.clone() },
            )
            .bind(
                UriTemplate::parse(CLIENT_TEMPLATE).unwrap(),
                ClientRegistry::new(root),
            );
        Kernel::new(Arc::new(space))
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ikigai-client-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn issuing_a_link_writes_a_record_the_registry_can_read_back() {
        let root = scratch("issue");
        let k = client_kernel(root.clone());
        let out = block_on(
            k.issue(
                Request::new(Verb::Sink, Iri::parse("urn:client:issue").unwrap())
                    .with_arg("name", ArgRef::Inline(b"Nigel Ashworth".to_vec()))
                    .with_arg("earliest", ArgRef::Inline(b"7".to_vec())),
                &Capability::scoped([CAP_CLIENT_ISSUE]),
            ),
        )
        .unwrap();
        let text = String::from_utf8(out.bytes.clone()).unwrap();
        assert!(text.contains("?k="), "answers with a link: {text}");
        // The id is derived from the name when one isn't given.
        assert!(text.contains("client: nigel-ashworth"), "{text}");

        // And the token in that link resolves through the registry to the same record.
        let token = text
            .split("?k=")
            .nth(1)
            .and_then(|s| s.split(['&', '\n']).next())
            .unwrap()
            .to_string();
        let record = block_on(k.issue(
            Request::new(
                Verb::Source,
                Iri::parse(format!("urn:client:{token}")).unwrap(),
            ),
            &Capability::scoped([CAP_CLIENT_READ]),
        ))
        .unwrap();
        let json = String::from_utf8(record.bytes.clone()).unwrap();
        assert!(json.contains("\"earliest\": 7"), "policy travels: {json}");
    }

    #[test]
    fn minting_and_reading_are_separate_authorities() {
        let root = scratch("caps");
        let k = client_kernel(root);
        // The public edge holds read, and must not be able to mint itself a client.
        let denied = block_on(
            k.issue(
                Request::new(Verb::Sink, Iri::parse("urn:client:issue").unwrap())
                    .with_arg("name", ArgRef::Inline(b"Sneaky".to_vec())),
                &Capability::scoped([CAP_CLIENT_READ]),
            ),
        )
        .unwrap_err();
        assert!(matches!(denied, Error::Denied(_)), "{denied:?}");
    }

    #[test]
    fn an_hour_outside_the_clock_is_refused() {
        let root = scratch("hours");
        let k = client_kernel(root);
        let err = block_on(
            k.issue(
                Request::new(Verb::Sink, Iri::parse("urn:client:issue").unwrap())
                    .with_arg("name", ArgRef::Inline(b"X".to_vec()))
                    .with_arg("earliest", ArgRef::Inline(b"25".to_vec())),
                &Capability::scoped([CAP_CLIENT_ISSUE]),
            ),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not an hour"), "{err}");
    }

    #[test]
    fn a_token_shaped_like_a_path_is_not_found_rather_than_followed() {
        let root = scratch("traversal");
        std::fs::write(root.join("secret.json"), b"{}").unwrap();
        let k = client_kernel(root);
        let err = block_on(k.issue(
            Request::new(Verb::Source, Iri::parse("urn:client:../secret").unwrap()),
            &Capability::scoped([CAP_CLIENT_READ]),
        ))
        .unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err:?}");
    }

    #[test]
    fn calendar_server_space_exposes_only_the_calendar() {
        use ikigai_core::Space;
        let space = calendar_server_space("test");
        let patterns: Vec<String> = Space::entries(&space)
            .unwrap_or_default()
            .iter()
            .map(|e| format!("{} {}", e.pattern, e.endpoint))
            .collect();
        let has = |needle: &str| patterns.iter().any(|p| p.contains(needle));

        // The calendar surface IS present.
        assert!(has("personal:availability"), "availability: {patterns:?}");
        assert!(has("personal:calendar"), "calendar: {patterns:?}");
        // Personal data and local reach that must NOT be exposed over the wire.
        assert!(
            !has("personal:contacts"),
            "contacts must not leak: {patterns:?}"
        );
        assert!(
            !has("urn:file"),
            "the filesystem must not be served: {patterns:?}"
        );
        assert!(!has("system:exec"), "exec must not be served: {patterns:?}");
        assert!(
            !has("urn:orgfile"),
            "org files must not be served: {patterns:?}"
        );
    }

    /// The shipped `dev` demo grant reaches every typed `urn:repo:*` git and gh
    /// facade the host binds. Since ikigai-repo 0.6.0 (the exec split, ledger
    /// #3818) they declare `urn:cap:exec:read:git` / `urn:cap:exec:read:gh`, and the
    /// old `urn:cap:exec:git` / `urn:cap:exec:gh` spellings grant nothing there.
    #[test]
    fn demo_dev_grant_reaches_every_repo_facade() {
        let grants: serde_json::Value =
            serde_json::from_str(include_str!("../../../demos/grants.json.example"))
                .expect("the demo grants file is JSON");
        let dev = Capability::scoped(grant_entry_scopes(&grants["dev"]));
        let kernel = kernel();
        for iri in [
            "urn:repo:status",
            "urn:repo:log",
            "urn:repo:branch",
            "urn:repo:show",
            "urn:repo:pr:list",
            "urn:repo:pr:view",
            "urn:repo:pr:files",
            "urn:repo:pr:diff",
            "urn:repo:pr:checks",
        ] {
            let description = kernel
                .describe_pattern(iri)
                .unwrap_or_else(|| panic!("{iri} describes itself"));
            assert!(
                !description.requires.is_empty(),
                "{iri} declares its exec grant"
            );
            assert_eq!(
                description.unsatisfied_scopes(ikigai_core::Verb::Source, &dev),
                Vec::<String>::new(),
                "the demo dev grant reaches {iri}"
            );
        }
    }

    /// Each retired exec spelling, in either grant shape, refuses the grants document,
    /// naming the file, the grant, the scope and the replacement (ledger #3828); a document of
    /// new spellings passes, and so does the principals table, which names grants, not scopes.
    #[test]
    fn a_grant_naming_a_retired_exec_scope_is_refused() {
        let path = std::path::Path::new("/config/ikigai/grants.json");
        for (scope, advice) in [
            ("urn:cap:exec:git", "`urn:cap:exec:read:git`"),
            ("urn:cap:exec:gh", "`urn:cap:exec:read:gh`"),
            ("urn:cap:exec:cargo", "remove it; nothing serves it"),
            ("urn:cap:exec:just", "remove it; nothing serves it"),
        ] {
            for document in [
                serde_json::json!({"claude": [scope]}),
                serde_json::json!({"claude": {"scopes": ["urn:cap:fs:read:*", scope]}}),
            ] {
                let refused = check_retired_grants(path, &document).unwrap_err();
                for part in ["/config/ikigai/grants.json", "`claude`", scope, advice] {
                    assert!(refused.contains(part), "no `{part}` in: {refused}");
                }
            }
        }
        let current = serde_json::json!({
            "_doc": "a comment",
            "claude": {"scopes": ["urn:cap:exec:read:git", "urn:cap:exec:read:gh"]},
            "principals": {"urn:example:hub": {"kind": "agent", "grant": "claude"}}
        });
        assert_eq!(check_retired_grants(path, &current), Ok(()));
    }

    #[test]
    fn grant_entry_parses_both_shapes() {
        // Array form: scopes only, no visibility (backward compatible).
        let arr = serde_json::json!(["urn:cap:exec:read:git", "urn:cap:fs:read:*"]);
        assert_eq!(
            scopes_of(&arr),
            vec![
                "urn:cap:exec:read:git".to_string(),
                "urn:cap:fs:read:*".to_string()
            ]
        );
        assert_eq!(visibility_of(&arr), (Vec::new(), Vec::new()));

        // Object form: scopes under "scopes", plus show/hide visibility globs.
        let obj = serde_json::json!({
            "scopes": ["urn:cap:exec:read:git"],
            "hide": ["wc", "greet"],
            "show": ["sparql"]
        });
        assert_eq!(scopes_of(&obj), vec!["urn:cap:exec:read:git".to_string()]);
        assert_eq!(
            visibility_of(&obj),
            (
                vec!["sparql".to_string()],
                vec!["wc".to_string(), "greet".to_string()]
            )
        );

        // Object form without visibility keys: scopes present, globs empty.
        let bare_obj = serde_json::json!({ "scopes": ["urn:cap:net:*"] });
        assert_eq!(scopes_of(&bare_obj), vec!["urn:cap:net:*".to_string()]);
        assert_eq!(visibility_of(&bare_obj), (Vec::new(), Vec::new()));
    }

    #[test]
    fn history_round_trips_lines() {
        // A unique dir per run so the file I/O is exercised without touching `$HOME`
        // (and without racing the env-reading tests).
        let dir = std::env::temp_dir().join(format!("ikigai-hist-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::remove_file(history_file(&dir));

        assert!(read_history(&dir).is_empty(), "absent file → no history");
        write_history(&dir, "source urn:iki:fn:toUpper hi");
        write_history(&dir, "   "); // blank → skipped
        write_history(&dir, "list");
        assert_eq!(
            read_history(&dir),
            vec![
                "source urn:iki:fn:toUpper hi".to_string(),
                "list".to_string()
            ],
            "appends in order, blanks dropped"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrap_routes_the_text_argument() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse("urn:demo:wrap").unwrap())
            .with_arg("text", ArgRef::Inline(b"hi".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert_eq!(representation.bytes, b"[hi]");
    }

    #[test]
    fn split_makes_a_newline_list_for_map() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse("urn:demo:split").unwrap())
            .with_arg("in", ArgRef::Inline(b"a, b ,c".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert_eq!(representation.bytes, b"a\nb\nc");
    }

    #[test]
    fn greet_combines_two_arguments() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse("urn:demo:greet").unwrap())
            .with_arg("greeting", ArgRef::Inline(b"Hello".to_vec()))
            .with_arg("name", ArgRef::Inline(b"World".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert_eq!(representation.bytes, b"Hello, World");
    }

    #[test]
    fn page_composes_through_the_linked_module() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse("urn:iki:fn:compose").unwrap())
            .with_arg("src", ArgRef::Inline(b"urn:data:page".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root())).unwrap();
        let text = String::from_utf8(representation.bytes).unwrap();
        assert!(text.contains("RESOURCE ORIENTED COMPUTING"));
        assert!(text.contains("[hello]"));
        assert!(text.contains("Hi, World"));
        // the escaped marker survives unexpanded
        assert!(text.contains("$a{urn:iki:fn:toUpper?in=x}"));
    }

    /// The alias demo composes: its `$a{urn:lisp:aliases}` splices a prelude whose comments
    /// carry every endpoint's summary, compose's own among them — and compose's summary SPELLS
    /// its markers. ikigai-fn 0.3.0 added `$r{…}` and `$h{…}` to that sentence, and with only
    /// `$a{` escaped the prelude stopped composing ("bad IRI in marker `<iri>`"), so the
    /// runbook's Lisp tab failed. This is the end-to-end check `escape_markers`' unit test is
    /// not: it follows whatever compose's summary says next.
    #[test]
    fn the_alias_demo_composes_over_compose_documenting_itself() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse("urn:iki:fn:compose").unwrap())
            .with_arg("src", ArgRef::Inline(b"urn:data:alias-demo".to_vec()));
        let representation = block_on(kernel.issue(request, &Capability::root()))
            .expect("the alias prelude composes");
        let text = String::from_utf8(representation.bytes).unwrap();
        assert!(text.contains("(define (fn-toUpper"), "{text}");
        // Compose's own documentation arrives as text, with its markers literal.
        assert!(text.contains("`$h{<iri>}`"), "{text}");
        // …and its `$$` too: the escape this replaced turned it into `$`, so the prelude
        // misprinted how to write a literal dollar (ledger #646).
        assert!(text.contains("A literal `$` is written `$$`."), "{text}");
    }

    /// Ledger #246, #1425: a serving host starts its workspace watch with `watch_workspace`,
    /// and that starts one only for a kernel that binds `urn:file:` (the HTTP door's does, the
    /// calendar-only QUIC surface's does not), over the workspace, holding the kernel WEAKLY:
    /// a watch must neither keep a kernel alive nor keep a process (or a test) running. The
    /// end-to-end half, a door serving a changed file fresh, is `tests/served_watch.rs` in
    /// `ikigai-cli`, through the real binary.
    // Native watcher callbacks may briefly own the kernel; bound the wait for their
    // completion with real wall-clock time, independent of the kernel's injected clock.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn watch_workspace_starts_only_for_a_kernel_that_binds_files_and_holds_it_weakly() {
        let door = Arc::new(kernel_for("Test (HTTP)"));
        let watch = watch_workspace(&door)
            .expect("the platform watcher starts on the test workspace")
            .expect("the HTTP door binds urn:file:, so it is watched");
        assert_eq!(
            watch.root(),
            file_root().canonicalize().unwrap(),
            "the watch is over the workspace the door's file module is jailed to"
        );
        let weak_door = Arc::downgrade(&door);
        drop(door);
        // A callback may already have upgraded its weak reference. Let that temporary
        // owner finish, but keep the watch alive: it must not retain the kernel itself.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while weak_door.upgrade().is_some() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            weak_door.upgrade().is_none(),
            "the live watch must release the kernel after the door's last strong owner drops"
        );
        drop(watch);

        let calendar = Arc::new(served_kernel(
            "Test (QUIC)",
            ServedSurface {
                personal: true,
                ..ServedSurface::default()
            },
        ));
        assert!(
            watch_workspace(&calendar)
                .expect("no watcher is attempted")
                .is_none(),
            "the calendar-only surface binds no urn:file:, so nothing is watched"
        );
    }

    #[test]
    fn file_thread_maps_a_changed_path_to_its_urn() {
        let root = Path::new("/ws");
        assert_eq!(
            file_thread(root, Path::new("/ws/notes.txt")).as_deref(),
            Some("urn:file:notes.txt")
        );
        assert_eq!(
            file_thread(root, Path::new("/ws/docs/a.txt")).as_deref(),
            Some("urn:file:docs/a.txt")
        );
        assert_eq!(file_thread(root, root), None); // the root itself
        assert_eq!(file_thread(root, Path::new("/elsewhere/x")), None);
    }

    #[test]
    fn agent_select_answers_deterministically_without_a_goal() {
        let kernel = kernel();
        // Zero fits is a clean text answer, not an error.
        let request = Request::new(Verb::Source, Iri::parse("urn:agent:select").unwrap())
            .with_arg("types", ArgRef::Inline(b"urn:no:Such".to_vec()));
        let repr = block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert!(String::from_utf8(repr.bytes)
            .unwrap()
            .contains("no authorized action fits"));

        // Several fits, no goal: the ranked candidate graph, no LLM involved.
        let request = Request::new(Verb::Source, Iri::parse("urn:agent:select").unwrap());
        let repr = block_on(kernel.issue(request, &Capability::root())).unwrap();
        let ttl = String::from_utf8(repr.bytes).unwrap();
        assert!(repr.repr_type.media_type == "text/turtle");
        assert!(ttl.matches("a ik:ActionMatch").count() > 1, "{ttl}");
        assert!(ttl.contains("give goal= to disambiguate"), "{ttl}");
    }

    /// A template-bound action arrives from `urn:kernel:actions` with its
    /// pattern as the `ik:template` LITERAL (a `{var}` pattern is not a legal
    /// IRI). The parse must capture it, and the selection graph must emit it
    /// back as `ik:template "…"` — never an invalid `ik:endpoint <>` — so the
    /// whole round trip stays parseable RDF.
    #[test]
    fn parse_action_matches_round_trips_a_template_candidate() {
        // The shape core 0.1.91 mints: each row its own match IRI, joined to its
        // content-addressed contract by ik:contract.
        let manifold = r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:match:source:urn:demo:echo/%7Bmessage%7D> a ik:ActionMatch ;
    ik:template "urn:demo:echo/{message}" ;
    ik:contract <urn:ikigai:contract:demo-echo:source:b3:0000000000000000000000000000000000000000000000000000000000000001> ;
    ik:verb "Source" .
<urn:ikigai:match:source:urn:test:upper> a ik:ActionMatch ;
    ik:endpoint <urn:test:upper> ;
    ik:contract <urn:ikigai:contract:upper:source:b3:0000000000000000000000000000000000000000000000000000000000000002> ;
    ik:verb "Source" .
"#;
        let cands = parse_action_matches(manifold);
        assert_eq!(cands.len(), 2);
        let echo = cands
            .iter()
            .find(|c| c.contract.contains(":demo-echo:"))
            .unwrap();
        assert!(echo.template);
        assert_eq!(echo.endpoint, "urn:demo:echo/{message}");
        assert_eq!(
            echo.action, "urn:ikigai:match:source:urn:demo:echo/%7Bmessage%7D",
            "the candidate's action is the match IRI, its own subject"
        );
        let upper = cands
            .iter()
            .find(|c| c.contract.contains(":upper:"))
            .unwrap();
        assert!(!upper.template, "an exact IRI stays an ik:endpoint");
        assert_eq!(upper.endpoint, "urn:test:upper");

        let ttl = selection_turtle(&cands, None, None);
        assert!(
            ttl.contains("ik:template \"urn:demo:echo/{message}\""),
            "{ttl}"
        );
        assert!(ttl.contains("ik:endpoint <urn:test:upper>"), "{ttl}");
        assert!(!ttl.contains("ik:endpoint <>"), "{ttl}");
        assert!(
            ttl.contains(&format!("ik:contract <{}>", upper.contract)),
            "the selection re-emits each match's contract: {ttl}"
        );
        let reparsed = parse_action_matches(&ttl);
        assert_eq!(reparsed.len(), 2, "the emitted graph re-parses whole");
        assert!(reparsed
            .iter()
            .any(|c| c.template && c.endpoint == "urn:demo:echo/{message}"));
        assert!(
            reparsed.iter().all(|c| !c.contract.is_empty()),
            "the contract survives the round trip: {reparsed:?}"
        );
    }

    /// A candidate is a node TYPED `ik:ActionMatch`, whatever its subject looks like —
    /// and only such a node. An untyped node that happens to carry `ik:verb` (the catalog's
    /// contract nodes do) is not an action someone may call.
    #[test]
    fn parse_action_matches_keys_on_the_type() {
        let manifold = r#"@prefix ik: <https://ikigai-rs.dev/ns#> .
<urn:ikigai:match:source:urn:test:upper> a ik:ActionMatch ;
    ik:endpoint <urn:test:upper> ;
    ik:verb "Source" .
<urn:ikigai:contract:upper:source:b3:0000000000000000000000000000000000000000000000000000000000000002> a ik:Action ;
    ik:verb "Source" .
"#;
        let cands = parse_action_matches(manifold);
        assert_eq!(cands.len(), 1, "{cands:?}");
        assert_eq!(cands[0].action, "urn:ikigai:match:source:urn:test:upper");
    }

    /// The residual's pick is the number AFTER the declared `CHOICE`, not the first number
    /// after any word that contains "choice". A reply that discusses its options before
    /// answering in the declared form ("choices 1 and 3 …; CHOICE: 3") was read as 1: a
    /// different authorized action from the one the model chose, with the model's own
    /// rationale for 3 attached to it.
    #[test]
    fn parse_choice_reads_the_declared_form_not_the_word_in_prose() {
        assert_eq!(
            parse_choice("Both choices 1 and 3 fit; CHOICE: 3 — it reads the calendar."),
            Some(3)
        );
        assert_eq!(
            parse_choice("My choice is 2.\nCHOICE: 4 — narrower."),
            Some(4)
        );
        // The declared form, in the spellings models actually emit.
        assert_eq!(parse_choice("CHOICE: 5 — the only writer"), Some(5));
        assert_eq!(parse_choice("choice:2"), Some(2));
        assert_eq!(parse_choice("**CHOICE:** 3 — markdown"), Some(3));
        // A reply that ignores the form still falls back to its first number.
        assert_eq!(
            parse_choice("I would pick 2, because it is cheaper."),
            Some(2)
        );
        assert_eq!(parse_choice("no number here"), None);
    }

    #[test]
    fn selection_turtle_distinguishes_no_goal_from_a_failed_residual() {
        let cands = vec![
            SelectCandidate {
                action: "urn:ikigai:match:source:urn:a".to_string(),
                contract: String::new(),
                endpoint: "urn:a".to_string(),
                template: false,
                verb: "Source".to_string(),
                requires: vec![],
                missing_optional: 0,
            },
            SelectCandidate {
                action: "urn:ikigai:match:source:urn:b".to_string(),
                contract: String::new(),
                endpoint: "urn:b".to_string(),
                template: false,
                verb: "Source".to_string(),
                requires: vec![],
                missing_optional: 0,
            },
        ];
        // No goal was given: the funnel invites disambiguation.
        let no_goal = selection_turtle(&cands, None, None);
        assert!(no_goal.contains("give goal= to disambiguate"), "{no_goal}");

        // A goal WAS given but the residual failed (e.g. urn:llm:ask denied on
        // localhost): the reason is surfaced in the graph, NOT the misleading
        // "give goal=" — so a capability denial can't masquerade as user error.
        let reason = "goal set, but the residual was unavailable \
                      (capability does not allow reaching localhost) — deterministic ranked list";
        let degraded = selection_turtle(&cands, None, Some(reason));
        assert!(
            !degraded.contains("give goal= to disambiguate"),
            "a failed residual must not read as a missing goal: {degraded}"
        );
        assert!(
            degraded.contains("the residual was unavailable"),
            "{degraded}"
        );
    }

    #[test]
    fn agent_select_carries_the_callers_attenuation() {
        // The funnel through the agent face: a capability without the write
        // scope gets a selection graph that simply lacks the write actions —
        // the attenuation propagates through inv.issue to urn:kernel:actions.
        let kernel = kernel();
        let select = |cap: &Capability| {
            let request = Request::new(Verb::Source, Iri::parse("urn:agent:select").unwrap())
                .with_arg("verb", ArgRef::Inline(b"sink".to_vec()));
            String::from_utf8(block_on(kernel.issue(request, cap)).unwrap().bytes).unwrap()
        };
        // The calendar's write action, by its match IRI — the name the selection graph
        // hands out (core 0.1.91). This assertion was VACUOUS for a release: it looked for
        // the pre-0.1.91 `personal-calendar:action:sink`, which no graph contains any more,
        // so it passed whatever the attenuation did. The positive control below is what
        // keeps it honest: root DOES see the action under this exact spelling.
        let calendar_sink = format!(
            "<{}>",
            ikigai_core::match_iri(Verb::Sink, "urn:personal:calendar")
        );
        let root = select(&Capability::root());
        assert!(
            root.contains(&calendar_sink),
            "root is offered the calendar's write action (the control): {root}"
        );
        let scoped = select(&Capability::scoped([
            "urn:cap:personal:calendar:read:freebusy",
        ]));
        assert!(
            !scoped.contains(&calendar_sink),
            "write actions must not be offered through the agent face either: {scoped}"
        );
    }

    /// Touch `name` under `root` OUT OF BAND (not through the kernel) and wait for the watcher
    /// to cut its thread, observed as the cached read going away. Re-touches every 250 ms,
    /// because a write that lands before the watch is established is LOST, not delayed (the
    /// first barrier touch can be: `watch()` has returned, but a stream may not report a write
    /// made just as it starts); a touch is idempotent, so touching again early costs nothing. Gives up at a
    /// 30 s deadline, because delivery latency under load is unbounded. Answers whether the cut
    /// was seen.
    // Native-only test helper: the deadline bounds real FSEvents/inotify delivery, which is
    // wall-clock time no injected `Clock` can stand in for, so `Instant::now` is the right call.
    #[allow(clippy::disallowed_methods)]
    fn wait_for_out_of_band_cut(
        kernel: &Kernel,
        root: &Path,
        name: &str,
        content: &[u8],
        cap: &Capability,
    ) -> bool {
        use std::time::{Duration, Instant};
        let read = Request::new(
            Verb::Source,
            Iri::parse(format!("urn:file:{name}")).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            std::fs::write(root.join(name), content).unwrap();
            let retouch = Instant::now() + Duration::from_millis(250);
            while Instant::now() < retouch {
                if !kernel.is_cached(&read, cap) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        false
    }

    /// Ledger #1509: this used to wait a FIXED 400 ms for the watch to start, and that sleep
    /// carried two assumptions. (1) The watch is live by then, which load can break (the
    /// re-touch covered that one). (2) Every event from BEFORE the watch has been delivered by
    /// then: FSEvents can hand a stream events for writes made just before it started (measured:
    /// the setup's own `v1` write arrives ~12 ms after `watch()` returns on an idle machine), and
    /// one landing after the first read cuts it, failing "cached after the first read".
    ///
    /// Both are now OBSERVED instead of assumed: a barrier file is cached, touched out of band,
    /// and the test waits (bounded) until the watcher has cut it. That proves the watch is live,
    /// and because a stream delivers events in order and the barrier is touched after the setup's
    /// writes, every earlier event, `notes.txt`'s `v1` included, has been handled by then. Each
    /// file is touched only in its own phase, so a late duplicate from one phase cannot cut the
    /// other's read.
    #[test]
    fn the_watcher_cuts_a_thread_on_an_out_of_band_change() {
        let root = std::env::temp_dir().join(format!("ikigai-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("notes.txt"), b"v1").unwrap();
        std::fs::write(root.join("barrier.txt"), b"b").unwrap();

        // A cacheable file space over the temp root, with the watcher behind it.
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Arc::new(Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root))));
        // Held to the end of the test and dropped there, which stops the watch.
        let _watch = WorkspaceWatch::start(Arc::downgrade(&kernel), root.clone())
            .expect("the platform watcher starts on the temp root");
        let cap = Capability::root();
        let source = |name: &str| {
            Request::new(
                Verb::Source,
                Iri::parse(format!("urn:file:{name}")).unwrap(),
            )
        };

        // The barrier: the watch is live and has drained everything before it.
        assert_eq!(
            block_on(kernel.issue(source("barrier.txt"), &cap))
                .unwrap()
                .bytes,
            b"b"
        );
        assert!(
            wait_for_out_of_band_cut(&kernel, &root, "barrier.txt", b"b", &cap),
            "the watch should be live within 30s (the barrier was never cut)"
        );

        // Cache the read.
        assert_eq!(
            block_on(kernel.issue(source("notes.txt"), &cap))
                .unwrap()
                .bytes,
            b"v1"
        );
        assert!(
            kernel.is_cached(&source("notes.txt"), &cap),
            "cached after the first read"
        );

        // Change the file OUT OF BAND, and the watcher cuts the thread.
        assert!(
            wait_for_out_of_band_cut(&kernel, &root, "notes.txt", b"v2", &cap),
            "watcher should cut the thread within 30s of an out-of-band change"
        );

        // Drain the edit's events before caching the answer used to observe deletion.
        block_on(kernel.issue(source("barrier.txt"), &cap)).unwrap();
        assert!(wait_for_out_of_band_cut(
            &kernel,
            &root,
            "barrier.txt",
            b"b",
            &cap
        ));

        // A fresh read now sees v2.
        assert_eq!(
            block_on(kernel.issue(source("notes.txt"), &cap))
                .unwrap()
                .bytes,
            b"v2"
        );
        assert!(kernel.is_cached(&source("notes.txt"), &cap));
        std::fs::remove_file(root.join("notes.txt")).unwrap();
        #[allow(clippy::disallowed_methods)] // a test's bound on a real wait
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while kernel.is_cached(&source("notes.txt"), &cap) {
            #[allow(clippy::disallowed_methods)] // a test's bound on a real wait
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "delete was not observed"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(block_on(kernel.issue(source("notes.txt"), &cap)).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // internal: a test's kernel routes no user arguments; the wait is bounded by a real clock
    fn workspace_sink_does_not_expose_staging_threads() {
        use std::time::{Duration, Instant};
        let root = std::env::temp_dir().join(format!("ikigai-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let kernel = Arc::new(Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root))));
        let _watch = WorkspaceWatch::start(Arc::downgrade(&kernel), root.clone()).unwrap();
        let cap = Capability::root();
        block_on(
            kernel.issue(
                Request::new(Verb::Sink, Iri::parse("urn:file:notes.txt").unwrap())
                    .with_arg("content", ArgRef::Inline(b"hello".to_vec())),
                &cap,
            ),
        )
        .unwrap();
        std::fs::write(root.join("barrier.txt"), b"barrier").unwrap();
        let threads = || {
            String::from_utf8(
                block_on(kernel.issue(
                    Request::new(Verb::Source, Iri::parse("urn:kernel:threads").unwrap()),
                    &cap,
                ))
                .unwrap()
                .bytes,
            )
            .unwrap()
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let observed = loop {
            let result = threads();
            if result.contains("urn:file:barrier.txt") {
                break result;
            }
            assert!(
                Instant::now() < deadline,
                "barrier was not observed: {result}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(
            !observed.contains(".ikigai-fs-"),
            "staging thread leaked: {observed}"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn staging_rename_cuts_the_real_destination() {
        use notify::event::{Event, EventKind, ModifyKind, RenameMode};
        let root = std::env::temp_dir().join(format!("ikigai-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("notes.txt"), b"old").unwrap();
        let kernel = Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root)));
        let cap = Capability::root();
        let source = Request::new(Verb::Source, Iri::parse("urn:file:notes.txt").unwrap());
        block_on(kernel.issue(source.clone(), &cap)).unwrap();
        assert!(kernel.is_cached(&source, &cap));
        std::fs::write(root.join("notes.txt"), b"new").unwrap();
        react_to_file_event(
            &kernel,
            &root,
            &Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(root.join(".ikigai-fs-0123456789abcdef0123456789abcdef.tmp"))
                .add_path(root.join("notes.txt")),
        );
        assert!(!kernel.is_cached(&source, &cap));
        assert_eq!(block_on(kernel.issue(source, &cap)).unwrap().bytes, b"new");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn rename_cuts_the_old_name_too() {
        use notify::event::{Event, EventKind, ModifyKind, RenameMode};
        let root = std::env::temp_dir().join(format!("ikigai-rename-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("old.txt"), b"old").unwrap();
        let kernel = Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root)));
        let cap = Capability::root();
        let source = Request::new(Verb::Source, Iri::parse("urn:file:old.txt").unwrap());
        block_on(kernel.issue(source.clone(), &cap)).unwrap();
        assert!(kernel.is_cached(&source, &cap));
        std::fs::rename(root.join("old.txt"), root.join("new.txt")).unwrap();
        react_to_file_event(
            &kernel,
            &root,
            &Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(root.join("old.txt"))
                .add_path(root.join("new.txt")),
        );
        assert!(!kernel.is_cached(&source, &cap));
        assert!(block_on(kernel.issue(source, &cap)).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    /// Ledger #3170: a Sink cuts immediately, but its filesystem notification can arrive
    /// after a caller has cached the new bytes. Deliver that ordering directly rather than
    /// relying on platform notification latency. This pins the conservative behavior
    /// documented in the README: cache residency is not a post-write guarantee.
    #[test]
    fn a_delayed_file_notification_cuts_the_read_cached_after_a_sink() {
        use notify::event::{Event, EventKind, ModifyKind};
        let root = std::env::temp_dir().join(format!("ikigai-double-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("notes.txt"), b"v1").unwrap();
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root)));
        let cap = Capability::root();
        let target = Iri::parse("urn:file:notes.txt").unwrap();
        let source = Request::new(Verb::Source, target.clone());
        assert_eq!(
            block_on(kernel.issue(source.clone(), &cap)).unwrap().bytes,
            b"v1"
        );
        assert!(kernel.is_cached(&source, &cap));

        block_on(kernel.issue(
            Request::new(Verb::Sink, target).with_arg("content", ArgRef::Inline(b"v2".to_vec())),
            &cap,
        ))
        .unwrap();
        assert!(!kernel.is_cached(&source, &cap), "the Sink cuts first");
        assert_eq!(
            block_on(kernel.issue(source.clone(), &cap)).unwrap().bytes,
            b"v2"
        );
        assert!(kernel.is_cached(&source, &cap));

        // No second write: this is the notification of the Sink above.
        react_to_file_event(
            &kernel,
            &root,
            &Event::new(EventKind::Modify(ModifyKind::Any)).add_path(root.join("notes.txt")),
        );
        assert!(
            !kernel.is_cached(&source, &cap),
            "the delayed notification cuts the freshly cached answer a second time"
        );
        assert_eq!(
            block_on(kernel.issue(source.clone(), &cap)).unwrap().bytes,
            b"v2"
        );
        assert!(kernel.is_cached(&source, &cap));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Ledger #1534: a RESCAN event (an FSEvents or inotify queue overflow) names no file that
    /// changed, so it must cut every cached file read under the root, not the paths it names.
    /// Driven directly with a synthesized event, so it needs no real overflow: the file changes
    /// out of band with no watcher running, which is what an overflow leaves behind.
    #[test]
    fn a_rescan_event_cuts_every_cached_file_read() {
        use notify::event::{Event, EventKind, Flag};
        let root = std::env::temp_dir().join(format!("ikigai-rescan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("notes.txt"), b"v1").unwrap();
        std::fs::write(root.join("docs").join("a.txt"), b"a1").unwrap();
        let root = root.canonicalize().unwrap();

        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root)));
        let cap = Capability::root();
        let source = |name: &str| {
            Request::new(
                Verb::Source,
                Iri::parse(format!("urn:file:{name}")).unwrap(),
            )
        };
        let read = |name: &str| block_on(kernel.issue(source(name), &cap)).unwrap().bytes;
        assert_eq!(read("notes.txt"), b"v1");
        assert_eq!(read("docs/a.txt"), b"a1");
        assert!(kernel.is_cached(&source("notes.txt"), &cap));
        assert!(kernel.is_cached(&source("docs/a.txt"), &cap));

        // Both files change while the watcher's events are being dropped.
        std::fs::write(root.join("notes.txt"), b"v2").unwrap();
        std::fs::write(root.join("docs").join("a.txt"), b"a2").unwrap();

        // An ordinary event about something else cuts only its own thread.
        react_to_file_event(
            &kernel,
            &root,
            &Event::new(EventKind::Any).add_path(root.join("other.txt")),
        );
        assert!(kernel.is_cached(&source("notes.txt"), &cap));

        // FSEvents' form: the rescan names the DIRECTORY to rescan (here the root itself).
        react_to_file_event(
            &kernel,
            &root,
            &Event::new(EventKind::Other)
                .set_flag(Flag::Rescan)
                .add_path(root.clone()),
        );
        assert!(
            !kernel.is_cached(&source("notes.txt"), &cap),
            "a rescan cuts a file it does not name"
        );
        assert!(
            !kernel.is_cached(&source("docs/a.txt"), &cap),
            "a rescan cuts files in subdirectories too"
        );
        assert_eq!(read("notes.txt"), b"v2");
        assert_eq!(read("docs/a.txt"), b"a2");

        // inotify's form: IN_Q_OVERFLOW carries no path at all.
        std::fs::write(root.join("notes.txt"), b"v3").unwrap();
        assert!(kernel.is_cached(&source("notes.txt"), &cap));
        react_to_file_event(
            &kernel,
            &root,
            &Event::new(EventKind::Other).set_flag(Flag::Rescan),
        );
        assert_eq!(read("notes.txt"), b"v3");
        std::fs::remove_dir_all(&root).ok();
    }

    // ---------- the public booking door: what it offers and what it accepts ----------

    /// A stand-in booking space that records the tuples dropped into it.
    struct RecordingSpace {
        dropped: Arc<std::sync::Mutex<Vec<String>>>,
    }
    #[async_trait::async_trait]
    impl Endpoint for RecordingSpace {
        async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
            let body = inv.inline_str("content").unwrap_or_default().to_string();
            self.dropped.lock().unwrap().push(body);
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"ok".to_vec(),
            ))
        }
    }

    /// The real `booking_intake()` in front of a recording space — the production field set,
    /// so these tests fail if the declaration changes underneath them.
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn booking_kernel() -> (Kernel, Arc<std::sync::Mutex<Vec<String>>>) {
        let dropped = Arc::new(std::sync::Mutex::new(Vec::new()));
        let space = EndpointSpace::new()
            .bind(
                Exact::new("urn:booking:submit"),
                ikigai_intake::submit(booking_intake()),
            )
            .bind(
                Exact::new("urn:space:bookings"),
                RecordingSpace {
                    dropped: dropped.clone(),
                },
            );
        (Kernel::new(Arc::new(space)), dropped)
    }

    fn book(body: &str) -> Request {
        Request::new(Verb::Sink, Iri::parse("urn:booking:submit").unwrap())
            .with_arg("content", ArgRef::Inline(body.as_bytes().to_vec()))
    }

    fn booking_cap() -> Capability {
        Capability::scoped(["urn:cap:booking:submit"])
    }

    /// The names `?description` offers, which ARE the fields a generated form renders.
    /// The FORM fields the booking intake offers, in declaration order.
    ///
    /// `content` is filtered out, and the filter is the point rather than a convenience:
    /// since 0.1.20 the intake declares `content` — the urlencoded or JSON body the fields
    /// are actually parsed out of — because a mutating action that does not declare where
    /// its payload arrives is undrivable from a pipe or a manifold. That input belongs to
    /// the TRANSPORT, not to the form (the action declares it the carrier of an argument
    /// envelope, ledger #1885, so MCP and ikigai-web project the fields and not `content`), so a
    /// reader asking "what does the form ask for" must not see it.
    /// `content_is_declared_and_is_last` holds the other half.
    fn offered_fields() -> Vec<String> {
        ikigai_intake::submit(booking_intake())
            .describe()
            .action_specs()[0]
            .inputs
            .iter()
            .map(|i| i.name.clone())
            .filter(|name| name != "content")
            .collect()
    }

    /// The body input exists, is required, and sits after every form field.
    ///
    /// Required because `invoke` answers `MissingArgument("content")` without it: the fields
    /// above are not read from named arguments at all, they are parsed out of this. Last
    /// because declaration order IS projection order, so a consumer that renders the inputs
    /// in order shows the form first and the envelope after it.
    #[test]
    fn content_is_declared_and_is_last() {
        let described = ikigai_intake::submit(booking_intake()).describe();
        let inputs = &described.action_specs()[0].inputs;
        let last = inputs.last().expect("a Sink with inputs");
        assert_eq!(last.name, "content", "{:?}", inputs);
        assert!(
            last.required,
            "the body is the only thing `invoke` requires"
        );
    }

    #[test]
    fn the_booking_form_offers_from_and_until() {
        let offered = offered_fields();
        for name in ["from", "until"] {
            assert!(
                offered.contains(&name.to_string()),
                "`{name}` must reach the generated form: {offered:?}"
            );
        }
        // Both optional — blank is "I'm flexible", not a malformed request.
        let described = ikigai_intake::submit(booking_intake()).describe();
        for spec in described.action_specs()[0]
            .inputs
            .iter()
            .filter(|i| i.name == "from" || i.name == "until")
        {
            assert!(!spec.required, "`{}` must be optional", spec.name);
            assert!(!spec.summary.is_empty(), "`{}` needs a label", spec.name);
        }
    }

    #[test]
    fn the_booking_form_offers_its_fields_in_declaration_order() {
        // The projection (ikigai-web's `?description` → OpenAPI) now renders `properties` in
        // this order rather than alphabetically, so this list is the order a generated form
        // lays out — which makes it a statement about the READER, not just about the struct.
        // Two consequences worth naming: `from` and `until` are adjacent, which is what the
        // "put it in both boxes" label promises; and `preference` — the four-row "Anything to
        // note?" textarea that used to land between them, purely because `p` sorts between
        // `f` and `u` — is last, where its author put it.
        assert_eq!(
            offered_fields(),
            [
                "name",
                "email",
                "period",
                "date",
                "from",
                "until",
                "zone",
                "preference"
            ],
            "the declared order is the rendered order; reordering this list reorders the \
             public booking form"
        );
    }

    #[test]
    fn the_booking_form_no_longer_offers_the_prose_hours_box() {
        // The ambiguity is removed at the SOURCE: nobody is shown the box that lost two
        // prospects. (It is still accepted — see the next test.)
        let offered = offered_fields();
        assert!(
            !offered.contains(&"hours".to_string()),
            "`hours` is superseded and must not be offered: {offered:?}"
        );
    }

    #[test]
    fn a_stated_from_and_until_lands_in_the_tuple() {
        let (k, dropped) = booking_kernel();
        block_on(k.issue(
            book(
                "name=Ada&email=ada%40example.com&period=week\
                 &zone=Europe%2FLondon&from=10%3A00&until=16%3A00",
            ),
            &booking_cap(),
        ))
        .unwrap();
        let tuple = dropped.lock().unwrap()[0].clone();
        assert!(tuple.contains(r#"(from "10:00")"#), "{tuple}");
        assert!(tuple.contains(r#"(until "16:00")"#), "{tuple}");
    }

    #[test]
    fn a_legacy_hours_submission_still_lands() {
        // A link, an email template or an API caller that predates `from`/`until` keeps
        // working — the field is unoffered, not undeclared, so its value is CARRIED rather
        // than silently dropped on the way to the handler.
        let (k, dropped) = booking_kernel();
        block_on(k.issue(
            book("name=Ada&email=ada%40example.com&period=week&zone=Europe%2FLondon&hours=9+10+14"),
            &booking_cap(),
        ))
        .unwrap();
        let tuple = dropped.lock().unwrap()[0].clone();
        assert!(
            tuple.contains(r#"(hours "9 10 14")"#),
            "an old caller's hours must still reach the handler: {tuple}"
        );
    }

    #[test]
    fn an_over_long_time_is_refused_at_the_booking_door() {
        // The door-side half of a measured denial of service: 100 KB in this field once
        // stalled the serial reactor behind it for 356 seconds. A clock time is short.
        let (k, dropped) = booking_kernel();
        let huge = "9".repeat(100_000);
        let err = block_on(k.issue(
            book(&format!(
                "name=Ada&email=ada%40example.com&period=week&zone=Europe%2FLondon&from={huge}"
            )),
            &booking_cap(),
        ))
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("at most 40 characters"), "{text}");
        assert!(
            text.len() < 200,
            "the error must not carry the value: {text}"
        );
        assert!(
            dropped.lock().unwrap().is_empty(),
            "nothing reached the reactor"
        );
    }

    // ---- The served surface's limiters (ledger #536) --------------------------------------

    fn source_as_root(
        kernel: &Kernel,
        iri: &str,
    ) -> std::result::Result<Representation, ikigai_core::Error> {
        block_on(
            kernel.issue(
                Request::new(Verb::Source, Iri::parse(iri).unwrap())
                    .with_arg("in", ArgRef::Inline(b"hi".to_vec())),
                &Capability::root(),
            ),
        )
    }

    /// `urn:host:demo` and `urn:host:history` are bound into EVERY served kernel and their
    /// flags are process-global, so an anonymous client (the HTTP door's public cap, a QUIC
    /// client whose grant names neither) must not flip them (ledger #733, finding H3). The
    /// read stays open. Only the refusals are exercised: a positive write would flip a flag
    /// other tests in this process read, and history's writes `$HOME/.ikigai`.
    #[test]
    fn an_anonymous_caller_cannot_flip_the_host_toggles() {
        let kernel = served_kernel("Test (QUIC)", ServedSurface::default());
        let anonymous = Capability::scoped(Vec::<String>::new());
        let demo_before = demo_flag().load(Ordering::SeqCst);
        let history_before = history_flag().load(Ordering::SeqCst);
        for (iri, cap) in [
            ("urn:host:demo", CAP_HOST_WRITE_DEMO),
            ("urn:host:history", CAP_HOST_WRITE_HISTORY),
        ] {
            let flip = |verb| {
                block_on(
                    kernel.issue(
                        Request::new(verb, Iri::parse(iri).unwrap())
                            .with_arg("content", ArgRef::Inline(b"on".to_vec())),
                        &anonymous,
                    ),
                )
            };
            let sink = flip(Verb::Sink).expect_err("an anonymous Sink is refused");
            assert!(
                matches!(&sink, ikigai_core::Error::Denied(m) if m.contains(cap)),
                "{iri}: {sink:?}"
            );
            // A Source carrying `content` (an HTTP GET with `?content=on`) only reports.
            flip(Verb::Source).expect("reading the toggle stays open");
        }
        assert_eq!(demo_flag().load(Ordering::SeqCst), demo_before);
        assert_eq!(history_flag().load(Ordering::SeqCst), history_before);
    }

    /// `urn:host:identity` says `root` only of the root capability. The public HTTP door's
    /// anonymous (empty) capability was told `root (full authority)` (ledger #733, H1).
    #[test]
    fn host_identity_calls_only_root_root() {
        let kernel = served_kernel("Test (QUIC)", ServedSurface::default());
        let identity = |cap: &Capability| {
            let repr = block_on(kernel.issue(
                Request::new(Verb::Source, Iri::parse("urn:host:identity").unwrap()),
                cap,
            ))
            .expect("identity is readable by anyone");
            String::from_utf8(repr.bytes).unwrap()
        };
        assert_eq!(
            identity(&Capability::root()),
            "identity root (full authority)\n"
        );
        let anonymous = identity(&Capability::scoped(Vec::<String>::new()));
        assert!(!anonymous.contains("root"), "{anonymous}");
        assert_eq!(anonymous, "identity anonymous (no authority)\n");
        assert_eq!(
            identity(&Capability::scoped(["urn:cap:fs:read:/srv/ws/alice"])),
            "identity alice\n"
        );
        assert_eq!(
            identity(&Capability::scoped([
                "urn:cap:net:discover",
                "urn:cap:sign"
            ])),
            "identity scoped (2 scopes, no workspace)\n"
        );
    }

    /// Declared = enforced: the manifold says what the Sink needs, and the read needs nothing.
    #[test]
    fn the_host_toggles_declare_the_capability_their_sink_enforces() {
        for (endpoint, cap) in [
            (host_demo(), CAP_HOST_WRITE_DEMO),
            (host_history(), CAP_HOST_WRITE_HISTORY),
        ] {
            let actions = endpoint.describe().action_specs();
            let requires = |verb| {
                actions
                    .iter()
                    .find(|a| a.verb == verb)
                    .map(|a| a.requires.clone())
                    .unwrap_or_else(|| panic!("{verb:?} is declared"))
            };
            assert_eq!(requires(Verb::Sink), vec![cap.to_string()]);
            assert!(requires(Verb::Source).is_empty());
        }
    }

    /// The manifold as a stranger reads it: every row `urn:kernel:actions` offers, by pattern.
    fn offered(kernel: &Kernel) -> Vec<String> {
        let root = Capability::root();
        kernel
            .select_actions(&ikigai_core::ActionQuery {
                capability: Some(&root),
                ..Default::default()
            })
            .into_iter()
            .map(|m| m.endpoint)
            .collect()
    }

    /// A peer that is UP, lists a personal resource, describes it and answers it — the thing a
    /// `--mount urn:personal:=…` brings onto a served surface. Counts every call.
    struct PersonalPeer {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ikigai_resolve::Resolver for PersonalPeer {
        fn issue(
            &self,
            request: Request,
        ) -> std::result::Result<(Representation, ikigai_resolve::CacheStatus), ikigai_core::Error>
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let repr = if request.verb == Verb::Meta {
                Representation::new(
                    ReprType::new("application/json"),
                    serde_json::to_vec(&Description::new("peer-contacts").verb(Verb::Source))
                        .expect("a description serializes"),
                )
            } else {
                Representation::new(ReprType::new("text/plain"), b"from the peer".to_vec())
            };
            Ok((repr, ikigai_resolve::CacheStatus::Uncacheable))
        }

        fn is_cached(&self, _request: &Request, _capability: &Capability) -> bool {
            false
        }

        fn entries(&self) -> Option<Vec<SpaceEntry>> {
            Some(vec![SpaceEntry::new(
                "urn:personal:contacts",
                "peer-contacts",
            )])
        }
    }

    fn personal_mount() -> (MountSpec, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (
            MountSpec {
                prefix: "urn:personal:".to_string(),
                origin: "test://peer".to_string(),
                resolver: Arc::new(PersonalPeer {
                    calls: Arc::clone(&calls),
                }),
                kind: MountKind::Override,
            },
            calls,
        )
    }

    /// ★ The limiter is STRUCTURE, so it closes what a construction choice could not: a
    /// personal family MOUNTED from a peer. On a surface whose grant opens no personal face the
    /// name is `Unresolved`, the peer is never consulted — not even by the manifold walk — and
    /// neither the manifold nor the catalog offers it. The control is the SAME mount under a
    /// personal surface, where it resolves and is offered — so the subtraction is the limiter,
    /// not a walk that failed to reach the peer.
    #[test]
    fn a_surface_without_a_personal_grant_limits_a_mounted_personal_family() {
        let (spec, calls) = personal_mount();
        let kernel = served_kernel_with_mounts("Test (QUIC)", ServedSurface::default(), vec![spec]);
        let err = source_as_root(&kernel, "urn:personal:contacts").expect_err("limited");
        assert!(matches!(err, ikigai_core::Error::Unresolved(_)), "{err:?}");
        let rows = offered(&kernel);
        assert!(
            !rows.iter().any(|row| row.starts_with("urn:personal:")),
            "the manifold offers a limited family: {rows:?}"
        );
        let catalog = source_as_root(&kernel, "urn:kernel:catalog").expect("catalog");
        assert!(!String::from_utf8_lossy(&catalog.bytes).contains("urn:personal:contacts"));
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing behind the limiter is consulted, by a request or by the walk"
        );

        let (spec, calls) = personal_mount();
        let personal = ServedSurface {
            personal: true,
            ..ServedSurface::default()
        };
        let open = served_kernel_with_mounts("Test (QUIC)", personal, vec![spec]);
        let answered = source_as_root(&open, "urn:personal:contacts").expect("not limited");
        assert_eq!(answered.bytes, b"from the peer");
        assert!(
            offered(&open)
                .iter()
                .any(|row| row == "urn:personal:contacts"),
            "the control: the same mount IS offered where the family is open"
        );
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) > 0);
    }

    /// The boundary reveals nothing: a limited name's error is the one a name bound nowhere
    /// gets, byte for byte (modulo the name itself), and it is never a `Denied`. The trace — the
    /// operator's face — is where the fact shows, naming WHICH limiter answered.
    #[test]
    fn a_limited_name_answers_exactly_as_an_unbound_one_and_the_trace_names_the_limiter() {
        #[derive(Default)]
        struct Collect(std::sync::Mutex<Vec<ikigai_core::TraceEvent>>);
        impl ikigai_core::Tracer for Collect {
            fn record(&self, event: ikigai_core::TraceEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let kernel = served_kernel("Test (QUIC)", ServedSurface::default());
        let collect = Arc::new(Collect::default());
        kernel.set_tracer(collect.clone());
        let limited = source_as_root(&kernel, "urn:personal:calendar").expect_err("limited");
        kernel.clear_tracer();
        let unbound = source_as_root(&kernel, "urn:nowhere:calendar").expect_err("unbound");
        assert!(
            matches!(limited, ikigai_core::Error::Unresolved(_)),
            "{limited:?}"
        );
        assert_eq!(
            limited
                .to_string()
                .replace("urn:personal:calendar", "urn:nowhere:calendar"),
            unbound.to_string()
        );
        let events = collect.0.lock().unwrap();
        let note = |key: &str| {
            events
                .iter()
                .flat_map(|e| e.notes.iter())
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            note(ikigai_core::LIMITED_NOTE).as_deref(),
            Some("urn:personal:calendar")
        );
        assert_eq!(
            note(ikigai_core::ANSWERED_NOTE).as_deref(),
            Some(SERVED_PERSONAL_LIMIT)
        );
    }

    /// The two alias caveats, pinned on the real served root: `with_aliases` wraps the ROOT, so
    /// the rewrite runs BEFORE the limiter. An alias INTO the family is limited (under its
    /// canonical name); an alias OUT of it resolves. Both are wanted.
    #[test]
    fn an_alias_into_the_limited_family_is_limited_and_one_out_of_it_resolves() {
        let root = served_root(
            ServedSurface::default(),
            Arc::new(base_space("Test (QUIC)")),
        );
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(root).with_aliases(Arc::new(
            AliasTable::new()
                .exact("urn:cal:mine", "urn:personal:calendar")
                .prefix("urn:personal:fn:", "urn:iki:fn:"),
        ));
        let into = source_as_root(&kernel, "urn:cal:mine").expect_err("into the family");
        assert!(
            matches!(into, ikigai_core::Error::Unresolved(_)),
            "{into:?}"
        );
        let out = source_as_root(&kernel, "urn:personal:fn:toUpper").expect("out of the family");
        assert_eq!(out.bytes, b"HI");
    }

    /// No net grant, no inference — for a MOUNTED `urn:llm:` too, which before 0.1.29 a served
    /// surface re-served from a peer whatever its grant. The peer is never called.
    #[test]
    fn a_surface_without_a_net_grant_limits_a_mounted_llm_family() {
        let (spec, calls) = mount(
            "urn:llm:",
            MountKind::Override,
            ikigai_core::Error::Unavailable,
        );
        let kernel = served_kernel_with_mounts("Test (QUIC)", ServedSurface::default(), vec![spec]);
        let err = source_as_root(&kernel, "urn:llm:ask").expect_err("limited");
        assert!(matches!(err, ikigai_core::Error::Unresolved(_)), "{err:?}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// ★ The arrangement is a resource: `urn:kernel:topology` on the served surface names the
    /// served root and puts the limiters FIRST on its layer list, ahead of everything that
    /// could otherwise answer for the family — which is the property the paper's gatekeeper
    /// check (Theorem 4(b)) reads off this graph.
    #[test]
    ///
    /// Core 0.1.83 renders a limiter's `ik:matchKind` beside its family (`Limit::new` is a
    /// PREFIX family; `Limit::matching` takes its grammar's kind), so the pinned text carries it.
    fn the_served_topology_names_its_limiters_ahead_of_everything_else() {
        let kernel = served_kernel("Test (QUIC)", ServedSurface::default());
        let turtle = source_as_root(&kernel, "urn:kernel:topology").expect("topology");
        let turtle = String::from_utf8(turtle.bytes).expect("Turtle is UTF-8");
        assert!(
            turtle.contains(&format!(
                "<{SERVED_PERSONAL_LIMIT}> a ik:Limit ;\n    ik:family \"urn:personal:\" ;\n    ik:matchKind \"prefix\" ."
            )),
            "{turtle}"
        );
        assert!(
            turtle.contains(&format!(
                "<{SERVED_LLM_LIMIT}> a ik:Limit ;\n    ik:family \"urn:llm:\" ;\n    ik:matchKind \"prefix\" ."
            )),
            "{turtle}"
        );
        assert!(
            turtle.contains(&format!("<{SERVED_ROOT}> a ik:Fallback")),
            "{turtle}"
        );

        // The order, structurally: the root (the alias wrap; core 0.1.84's `root_topology`, not
        // the chain unwrapped by hand) → the named served root, whose first two layers are the
        // limiters.
        let alias = kernel.root_topology();
        let served = &alias.children[0];
        assert_eq!(served.id.as_ref().map(Iri::as_str), Some(SERVED_ROOT));
        let families: Vec<(Option<&str>, String)> = served
            .children
            .iter()
            .take(2)
            .map(|layer| match &layer.kind {
                ikigai_core::SpaceKind::Limit { family, .. } => {
                    (layer.id.as_ref().map(Iri::as_str), family.clone())
                }
                other => panic!("a limiter must lead the served root, found {other:?}"),
            })
            .collect();
        assert_eq!(
            families,
            vec![
                (Some(SERVED_PERSONAL_LIMIT), "urn:personal:".to_string()),
                (Some(SERVED_LLM_LIMIT), "urn:llm:".to_string()),
            ]
        );

        // Where the grant opens a family, its limiter is not there to be listed.
        let open = served_kernel(
            "Test (QUIC)",
            ServedSurface {
                personal: true,
                ..ServedSurface::default()
            },
        );
        let turtle = source_as_root(&open, "urn:kernel:topology").expect("topology");
        assert!(!String::from_utf8_lossy(&turtle.bytes).contains(SERVED_PERSONAL_LIMIT));
    }

    /// ★ Every posture this host builds renders its arrangement (core 0.1.84). Since 0.1.84
    /// `urn:kernel:topology` answers `Conflict` for a kernel in which two DIFFERENT spaces claim
    /// one name — the graph would state only the first — so a posture that names two spaces
    /// alike would lose its topology, its `urn:diagram:kernel`, and `urn:iki:host:arrangement`'s
    /// dump with it. Sourced through the kernel, as an operator would, on each constructor that
    /// builds a different root: the local root, the trusted IPC kernel (wire-eval over the whole
    /// root), the HTTP door's kernel, the served QUIC surface in every combination of its three
    /// grant-decided faces, and the calendar server with and without wire-eval.
    /// (`watched_kernel*` / `reactive_kernel_with_mounts` build the same `root_space` as
    /// `kernel()` and are not constructed: they start watchers and the reactor.)
    #[test]
    fn every_posture_renders_its_topology_without_a_name_clash() {
        let mut postures: Vec<(String, Kernel)> = vec![
            ("kernel".into(), kernel()),
            (
                "trusted_kernel_for".into(),
                trusted_kernel_for("Test (IPC)"),
            ),
            ("kernel_for".into(), kernel_for("Test (HTTP)")),
            (
                "kernel_for_with_eval".into(),
                kernel_for_with_eval("Test (QUIC)"),
            ),
            ("calendar_server_kernel".into(), calendar_server_kernel()),
            (
                "calendar_server_kernel_with_eval".into(),
                calendar_server_kernel_with_eval(),
            ),
        ];
        for personal in [false, true] {
            for wire_eval in [false, true] {
                for llm in [false, true] {
                    let surface = ServedSurface {
                        personal,
                        wire_eval,
                        llm,
                    };
                    postures.push((
                        format!("served_kernel {surface:?}"),
                        served_kernel("Test (QUIC)", surface),
                    ));
                }
            }
        }
        for (label, kernel) in &postures {
            let turtle = source_as_root(kernel, "urn:kernel:topology")
                .unwrap_or_else(|e| panic!("{label}: urn:kernel:topology refused: {e}"));
            let turtle = String::from_utf8(turtle.bytes).expect("Turtle is UTF-8");
            assert!(turtle.contains("ik:Chain"), "{label}: {turtle}");
            // The same check from the API side, on the tree a declaration of this kernel
            // states: core's `try_to_turtle` is what the resource renders through.
            kernel
                .root_topology()
                .try_to_turtle()
                .unwrap_or_else(|e| panic!("{label}: the root's arrangement: {e}"));
        }
    }

    /// A browse that failed to start says WHY, on the call that started it and on every call
    /// after (the failure is kept, like a success). `Browser::start().ok()` threw the cause
    /// away, so `urn:peer:list` could only ever say that the browse had not started.
    #[test]
    fn a_failed_browse_start_keeps_its_cause() {
        let slot = BrowseSlot::new();
        let refused = |result: Result<(&ikigai_discovery::Browser, bool)>| match result {
            Err(Error::Endpoint(message)) => message,
            Err(other) => panic!("not an Endpoint error: {other:?}"),
            Ok(_) => panic!("a failed start must not answer a browser"),
        };
        let first = refused(browse_in(&slot, || {
            Err(std::io::Error::other("no multicast route to host"))
        }));
        assert!(first.contains("could not start an mDNS browse"), "{first}");
        assert!(first.contains("no multicast route to host"), "{first}");
        let again = refused(browse_in(&slot, || panic!("a kept failure is not retried")));
        assert_eq!(again, first);
    }
}

/// The host's per-space handler authority (ledger #638), exercised through a REAL kernel: the
/// denial that dead-lettered every booking is the kernel's own pre-flight on a declared scope,
/// so a mock resolver could not have seen it.
#[cfg(test)]
mod space_authority_tests {
    use super::*;
    use futures::executor::block_on;
    use ikigai_core::{Capability, Kernel, Request};

    /// The scope the handler declares — beyond the three tuplespace verbs, like every scope
    /// the bookings handler needs.
    const BEYOND: &str = "urn:cap:test:beyond";

    /// A handler that declares [`BEYOND`] and answers `ran` when it is allowed to run.
    struct Beyond;

    #[async_trait::async_trait]
    impl Endpoint for Beyond {
        async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"ran".to_vec(),
            ))
        }
        fn name(&self) -> &str {
            "beyond"
        }
        fn describe(&self) -> Description {
            Description::new("beyond")
                .summary("a handler needing more than the tuplespace verbs")
                .verb(Verb::Source)
                .action(
                    ActionSpec::new(Verb::Source)
                        .summary("answers `ran`")
                        .output("text/plain")
                        .requires(BEYOND),
                )
        }
    }

    /// A fresh scratch tree: `<tmp>/<name>/{spaces,config/space-authority}`, with one reactive
    /// space `jobs` whose handler is `urn:test:beyond`.
    fn scratch(name: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "ikigai-space-authority-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let spaces = base.join("spaces");
        let authority = base.join("config").join(SPACE_AUTHORITY_DIR);
        std::fs::create_dir_all(spaces.join("jobs")).unwrap();
        std::fs::create_dir_all(&authority).unwrap();
        std::fs::write(spaces.join("jobs").join("handler"), "urn:test:beyond\n").unwrap();
        (spaces, authority)
    }

    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn kernel_over(spaces: &Path) -> Arc<Kernel> {
        Arc::new(Kernel::new(Arc::new(
            ikigai_intray::space(spaces.to_path_buf()).bind(Exact::new("urn:test:beyond"), Beyond),
        )))
    }

    /// Drop a tuple the way a stranger does: holding `out` and nothing else.
    fn drop_tuple(kernel: &Kernel, content: &[u8]) -> String {
        let dropped = block_on(
            kernel.issue(
                Request::new(Verb::Sink, Iri::parse("urn:space:jobs").unwrap())
                    .with_arg("content", ArgRef::Inline(content.to_vec())),
                &Capability::scoped(vec![ikigai_intray::CAP_OUT.to_string()]),
            ),
        )
        .expect("a dropper holding `out` can drop");
        String::from_utf8(dropped.bytes).unwrap()
    }

    /// ★ The regression test that would have caught ledger #638. Without a host-authority
    /// file the handler is denied by name and the tuple dead-letters (today's behavior,
    /// pinned); a `cap` file in the workspace naming the scope changes NOTHING; and once the
    /// host's file grants the scope — written after the reactor was built, because the file
    /// is read fresh per tuple — the handler runs and the tuple reaches `outbox`.
    #[test]
    fn a_handler_beyond_the_tuplespace_verbs_runs_only_under_a_host_grant() {
        let (spaces, authority) = scratch("grant");
        let kernel = kernel_over(&spaces);
        // The dropper-writable file asks for the scope. It must not be what grants it.
        std::fs::write(spaces.join("jobs").join("cap"), format!("{BEYOND}\n")).unwrap();
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(authority.parent().unwrap().to_path_buf()),
        );

        let first = drop_tuple(&kernel, b"first");
        match reactor.process("jobs", &first) {
            ikigai_intray::Outcome::Errored(why) => assert!(
                why.contains(&format!("does not grant `{BEYOND}`")),
                "the denial names the scope, as bug's `.err` notes do: {why}"
            ),
            other => panic!("with no host file the handler must be denied, got {other:?}"),
        }
        assert!(spaces
            .join("jobs")
            .join("error")
            .join(format!("{first}.tuple"))
            .is_file());

        // The host grants it — no restart, no rebuild of the reactor.
        std::fs::write(
            authority.join("jobs"),
            format!("# what the jobs handler may reach\n{BEYOND}\n"),
        )
        .unwrap();
        let second = drop_tuple(&kernel, b"second");
        assert_eq!(
            reactor.process("jobs", &second),
            ikigai_intray::Outcome::Handled
        );
        let outbox = spaces.join("jobs").join("outbox");
        assert!(outbox.join(format!("{second}.tuple")).is_file());
        assert_eq!(
            std::fs::read_to_string(outbox.join(format!("{second}.out"))).unwrap(),
            "ran"
        );
    }

    /// Outbox retention over what the REAL reactor leaves (ledger #3687): a tuple it handled
    /// sits in `outbox/` with its note until the host's sweep, under a `space-retention`
    /// entry, deletes both once it is older than the entry; a tuple still pending in the
    /// inbox is never touched, and with no entry the outbox is kept as the reactor left it.
    #[test]
    #[allow(clippy::disallowed_methods)] // receipts are file times: the wall clock, native-only
    fn the_host_expires_what_the_reactor_handled_and_nothing_pending() {
        let (spaces, authority) = scratch("retention");
        let config = authority.parent().unwrap().to_path_buf();
        let kernel = kernel_over(&spaces);
        std::fs::write(authority.join("jobs"), format!("{BEYOND}\n")).unwrap();
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(config.clone()),
        );
        let handled = drop_tuple(&kernel, b"handled");
        assert_eq!(
            reactor.process("jobs", &handled),
            ikigai_intray::Outcome::Handled
        );
        let pending = drop_tuple(&kernel, b"pending");
        let outbox = spaces.join("jobs").join("outbox");
        let inbox = spaces.join("jobs").join("inbox");
        let retention_dir = config.join(retention::SPACE_RETENTION_DIR);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(8 * 86_400);

        // Retention off (no entry): eight days on, the reactor's outbox is all still there.
        assert_eq!(
            retention::sweep(&spaces, &retention_dir, later),
            retention::Swept::default()
        );
        assert!(outbox.join(format!("{handled}.tuple")).is_file());
        assert!(outbox.join(format!("{handled}.out")).is_file());

        // Seven days' retention: the handled tuple and its note go, the pending one stays.
        std::fs::create_dir_all(&retention_dir).unwrap();
        std::fs::write(retention_dir.join("jobs"), "7d\n").unwrap();
        let swept = retention::sweep(&spaces, &retention_dir, later);
        assert_eq!(
            swept.expired,
            vec![("jobs".to_string(), vec![handled.clone()])]
        );
        assert!(!outbox.join(format!("{handled}.tuple")).exists());
        assert!(!outbox.join(format!("{handled}.out")).exists());
        assert!(inbox.join(format!("{pending}.tuple")).is_file());
    }

    /// Non-escalation, pinned at the level the brief states it: a scope named only in the
    /// workspace `cap` file is NOT granted, a scope in the host file IS, and the host file
    /// MINTS (it is not clamped to the tuplespace verbs).
    #[test]
    fn only_the_host_file_grants_and_it_grants_exactly_what_it_lists() {
        let (spaces, authority) = scratch("exact");
        std::fs::write(spaces.join("jobs").join("cap"), "urn:cap:from-cap-file\n").unwrap();
        assert_eq!(
            host_space_authority(&authority, "jobs"),
            None,
            "no host file"
        );

        std::fs::write(authority.join("jobs"), "urn:cap:from-host\n\n# note\n").unwrap();
        let granted = host_space_authority(&authority, "jobs").expect("the host file grants");
        assert!(granted.allows("urn:cap:from-host"));
        assert!(!granted.allows("urn:cap:from-cap-file"));
        assert!(!granted.is_root());
        assert_eq!(granted.scopes().map(|s| s.len()), Some(1));

        // A file listing no scopes is no grant — the default applies, not an empty authority.
        std::fs::write(authority.join("jobs"), "# nothing yet\n\n").unwrap();
        assert_eq!(host_space_authority(&authority, "jobs"), None);
    }

    /// The public contact path never gains mail attachments (ledger #3027): whatever the
    /// host's `contact` file lists, the handler's authority cannot attach, and an
    /// `urn:email:send` it issues with `attach` is refused before anything is read or sent.
    #[test]
    fn the_contact_handler_can_send_mail_but_never_attach() {
        use ikigai_core::{ArgRef, FnEndpoint, Representation};
        let (_spaces, authority) = scratch("contact-attach");
        let contact = contactblock::CONTACT_SPACE;
        for listed in [
            "urn:cap:email:send\nurn:cap:email:attach\nurn:cap:fs:read\n",
            "urn:cap:email:attach\nurn:cap:email:send\n",
        ] {
            std::fs::write(authority.join(contact), listed).unwrap();
            let granted = host_space_authority(&authority, contact).expect("a grant");
            assert!(granted.allows(ikigai_email::CAP_SEND), "{listed}");
            assert!(!granted.allows(ikigai_email::CAP_ATTACH), "{listed}");
            // Another space's file is minted as it stands.
            std::fs::write(authority.join("jobs"), listed).unwrap();
            let jobs = host_space_authority(&authority, "jobs").unwrap();
            assert!(jobs.allows(ikigai_email::CAP_ATTACH), "{listed}");
        }

        // Through the endpoint, under the contact handler's authority.
        std::fs::write(
            authority.join(contact),
            "urn:cap:email:send\nurn:cap:email:attach\n",
        )
        .unwrap();
        let granted = host_space_authority(&authority, contact).unwrap();
        struct Rec(std::sync::Mutex<Vec<ikigai_email::Outgoing>>);
        impl ikigai_email::MailTransport for Rec {
            fn deliver(
                &self,
                message: &ikigai_email::Outgoing,
            ) -> std::result::Result<String, ikigai_email::MailError> {
                self.0.lock().unwrap().push(message.clone());
                Ok("250".to_string())
            }
        }
        let mail = Arc::new(Rec(std::sync::Mutex::new(Vec::new())));
        let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let space = ikigai_email::space(
            ikigai_email::EmailConfig {
                from: "site@example.com".to_string(),
                ..ikigai_email::EmailConfig::default()
            },
            mail.clone(),
        )
        .bind(Exact::new("urn:test:server.key"), {
            let read = read.clone();
            FnEndpoint::new("key", move |_| {
                read.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(Representation::new(
                    ReprType::new("text/plain"),
                    b"k".to_vec(),
                ))
            })
        });
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(space));
        let inquiry = |attach: Option<&str>| {
            let mut request = Request::new(Verb::Sink, Iri::parse("urn:email:send").unwrap())
                .with_arg("to", ArgRef::Inline(b"owner@example.com".to_vec()))
                .with_arg("subject", ArgRef::Inline(b"Inquiry".to_vec()))
                .with_arg("content", ArgRef::Inline(b"Hello".to_vec()));
            if let Some(attach) = attach {
                request = request.with_arg("attach", ArgRef::Inline(attach.as_bytes().to_vec()));
            }
            futures::executor::block_on(kernel.issue(request, &granted))
        };
        let err = inquiry(Some("urn:test:server.key")).unwrap_err();
        assert!(
            matches!(&err, Error::Denied(_)) && err.to_string().contains(ikigai_email::CAP_ATTACH),
            "{err:?}"
        );
        assert!(
            !read.load(std::sync::atomic::Ordering::SeqCst),
            "nothing was read"
        );
        assert!(mail.0.lock().unwrap().is_empty(), "nothing was sent");
        inquiry(None).expect("the inquiry itself still goes out");
        assert_eq!(mail.0.lock().unwrap().len(), 1);
    }

    /// A name that is not a single path segment never becomes a filename, so nothing a
    /// dropper can influence selects a host file outside the authority directory — even when
    /// the file it would reach exists and grants.
    #[test]
    fn a_space_name_cannot_climb_out_of_the_authority_directory() {
        let (_spaces, authority) = scratch("climb");
        let config = authority.parent().unwrap();
        std::fs::write(config.join("grants"), "urn:cap:escaped\n").unwrap();
        std::fs::create_dir_all(authority.join("nested")).unwrap();
        std::fs::write(authority.join("nested").join("x"), "urn:cap:escaped\n").unwrap();

        for name in [
            "../grants",
            "nested/x",
            "..",
            ".",
            "",
            "a\0b",
            "..\\grants",
            "C:grants",
            "CON",
        ] {
            assert_eq!(
                host_space_authority(&authority, name),
                None,
                "`{name}` must not select a host file"
            );
        }
        assert!(is_single_segment("bookings"));
        assert!(
            is_single_segment("..bookings"),
            "a leading dot pair inside a name is fine"
        );
    }

    /// A second bound handler, the one a retargeted `handler` file points at.
    struct Other;

    #[async_trait::async_trait]
    impl Endpoint for Other {
        async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
            Ok(Representation::new(
                ReprType::new("text/plain"),
                b"other ran".to_vec(),
            ))
        }
        fn name(&self) -> &str {
            "other"
        }
        fn describe(&self) -> Description {
            Description::new("other")
                .summary("a bound handler nobody configured for `jobs`")
                .verb(Verb::Source)
                .action(
                    ActionSpec::new(Verb::Source)
                        .summary("answers `other ran`")
                        .output("text/plain"),
                )
        }
    }

    /// ★ The reproduction for ledger #887 item 1: the host pins `jobs` to `urn:test:beyond` in
    /// its config home, a writer of the drop tree rewrites `spaces/jobs/handler` to another
    /// BOUND IRI, and the next tuple must not fire it. On main (0.1.41) it did: the tuple was
    /// `Handled` and its `.out` said `other ran`, under the authority the host granted `jobs`.
    #[test]
    fn a_retargeted_handler_file_does_not_choose_what_fires() {
        let (spaces, authority) = scratch("retarget");
        let config = authority.parent().unwrap().to_path_buf();
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Arc::new(Kernel::new(Arc::new(
            ikigai_intray::space(spaces.clone())
                .bind(Exact::new("urn:test:beyond"), Beyond)
                .bind(Exact::new("urn:test:other"), Other),
        )));
        std::fs::write(authority.join("jobs"), format!("{BEYOND}\n")).unwrap();
        std::fs::create_dir_all(config.join("space-handler")).unwrap();
        std::fs::write(
            config.join("space-handler").join("jobs"),
            "urn:test:beyond\n",
        )
        .unwrap();
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(config.clone()),
        );

        // The pinned target fires.
        let first = drop_tuple(&kernel, b"first");
        assert_eq!(
            reactor.process("jobs", &first),
            ikigai_intray::Outcome::Handled
        );

        // A writer of the drop tree retargets the handler.
        std::fs::write(spaces.join("jobs").join("handler"), "urn:test:other\n").unwrap();
        let second = drop_tuple(&kernel, b"second");
        let outcome = reactor.process("jobs", &second);
        let out = spaces
            .join("jobs")
            .join("outbox")
            .join(format!("{second}.out"));
        assert!(
            !std::fs::read_to_string(&out).is_ok_and(|said| said == "other ran"),
            "the retargeted IRI fired: {outcome:?}"
        );
        match outcome {
            ikigai_intray::Outcome::Errored(why) => {
                assert!(why.contains("urn:test:other"), "{why}");
            }
            other => panic!("a disagreeing handler file is refused, loud: {other:?}"),
        }
        assert!(spaces
            .join("jobs")
            .join("error")
            .join(format!("{second}.tuple"))
            .is_file());
    }

    /// The kernel the handler tests drive: `jobs`'s legitimate handler and a second bound one.
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn kernel_with_other(spaces: &Path) -> Arc<Kernel> {
        Arc::new(Kernel::new(Arc::new(
            ikigai_intray::space(spaces.to_path_buf())
                .bind(Exact::new("urn:test:beyond"), Beyond)
                .bind(Exact::new("urn:test:other"), Other),
        )))
    }

    /// The rule in [`decide_space_handler`], row by row.
    #[test]
    fn the_host_entry_decides_and_the_file_only_falls_back_when_there_is_none() {
        use HandlerDecision::*;
        use HostHandlerEntry::*;
        let h = || Names("urn:h".to_string());
        assert_eq!(decide_space_handler(&h(), None), Fire("urn:h".to_string()));
        assert_eq!(
            decide_space_handler(&h(), Some("urn:h")),
            Fire("urn:h".to_string())
        );
        assert!(matches!(
            decide_space_handler(&h(), Some("urn:f")),
            Refuse(why) if why.contains("`urn:f`") && why.contains("`urn:h`")
        ));
        let bad = Invalid("names no handler".to_string());
        assert_eq!(
            decide_space_handler(&bad, Some("urn:f")),
            Refuse("names no handler".to_string())
        );
        assert_eq!(
            decide_space_handler(&bad, None),
            Refuse("names no handler".to_string())
        );
        assert_eq!(
            decide_space_handler(&Absent, Some("urn:f")),
            Fallback("urn:f".to_string())
        );
        assert_eq!(decide_space_handler(&Absent, None), NotReactive);
    }

    /// The entry's format: the `handler` file's one IRI, plus comments and blank lines; anything
    /// else is INVALID (never absent), and a name that is not one segment selects no file.
    #[test]
    fn a_host_handler_entry_names_exactly_one_iri() {
        let (_spaces, authority) = scratch("entry");
        let dir = authority.parent().unwrap().join(SPACE_HANDLER_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(host_space_handler(&dir, "jobs"), HostHandlerEntry::Absent);

        // A copied `handler` file is a valid entry.
        std::fs::write(dir.join("jobs"), "urn:test:beyond\n").unwrap();
        assert_eq!(
            host_space_handler(&dir, "jobs"),
            HostHandlerEntry::Names("urn:test:beyond".to_string())
        );
        std::fs::write(
            dir.join("jobs"),
            "# the jobs handler\n\n  urn:test:beyond  \n",
        )
        .unwrap();
        assert_eq!(
            host_space_handler(&dir, "jobs"),
            HostHandlerEntry::Names("urn:test:beyond".to_string())
        );
        for (raw, says) in [
            ("# nothing yet\n", "names no handler"),
            ("", "names no handler"),
            ("urn:a\nurn:b\n", "names 2 handlers"),
            ("not an iri\n", "not an IRI"),
        ] {
            std::fs::write(dir.join("jobs"), raw).unwrap();
            match host_space_handler(&dir, "jobs") {
                HostHandlerEntry::Invalid(why) => assert!(why.contains(says), "{raw:?}: {why}"),
                other => panic!("{raw:?} must be invalid, got {other:?}"),
            }
        }
        std::fs::write(dir.parent().unwrap().join("escaped"), "urn:test:other\n").unwrap();
        assert!(matches!(
            host_space_handler(&dir, "../escaped"),
            HostHandlerEntry::Invalid(_)
        ));
    }

    /// MIGRATION, pinned: a space with a `handler` file and no host entry fires the file's
    /// target exactly as before this change, so the deploy does not dead-letter live bookings.
    #[test]
    fn an_unpinned_space_falls_back_to_its_handler_file() {
        let (spaces, authority) = scratch("fallback");
        let kernel = kernel_with_other(&spaces);
        std::fs::write(authority.join("jobs"), format!("{BEYOND}\n")).unwrap();
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(authority.parent().unwrap().to_path_buf()),
        );
        let id = drop_tuple(&kernel, b"work");
        assert_eq!(
            reactor.process("jobs", &id),
            ikigai_intray::Outcome::Handled
        );
    }

    /// A pinned space needs no `handler` file, and an invalid entry refuses the file's target
    /// rather than falling back to it.
    #[test]
    fn a_pinned_space_needs_no_file_and_an_invalid_pin_never_falls_back() {
        let (spaces, authority) = scratch("pinned");
        let config = authority.parent().unwrap().to_path_buf();
        let kernel = kernel_with_other(&spaces);
        std::fs::write(authority.join("jobs"), format!("{BEYOND}\n")).unwrap();
        std::fs::create_dir_all(config.join(SPACE_HANDLER_DIR)).unwrap();
        std::fs::write(
            config.join(SPACE_HANDLER_DIR).join("jobs"),
            "urn:test:beyond\n",
        )
        .unwrap();
        std::fs::remove_file(spaces.join("jobs").join("handler")).unwrap();
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(config.clone()),
        );
        let id = drop_tuple(&kernel, b"no file");
        assert_eq!(
            reactor.process("jobs", &id),
            ikigai_intray::Outcome::Handled
        );

        // An entry that names nothing usable: the file's target is refused, loud.
        std::fs::write(spaces.join("jobs").join("handler"), "urn:test:other\n").unwrap();
        std::fs::write(config.join(SPACE_HANDLER_DIR).join("jobs"), "# off\n").unwrap();
        let id = drop_tuple(&kernel, b"invalid pin");
        assert!(matches!(
            reactor.process("jobs", &id),
            ikigai_intray::Outcome::Errored(why) if why.contains("urn:test:other")
        ));
    }

    /// Start-up names every space that is not the host's decision alone, with the command that
    /// pins an unpinned one, and says nothing about a space that is pinned and agrees.
    #[test]
    fn start_up_names_every_space_the_host_has_not_pinned() {
        let (spaces, authority) = scratch("lines");
        let config = authority.parent().unwrap().to_path_buf();
        let dir = config.join(SPACE_HANDLER_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        // `jobs` (from `scratch`) is unpinned; `pinned` agrees; `moved` disagrees; `broken` is
        // invalid with no file; `plain` is not reactive.
        for (space, file, entry) in [
            ("pinned", Some("urn:p"), Some("urn:p\n")),
            ("moved", Some("urn:evil"), Some("urn:m\n")),
            ("broken", None, Some("")),
            ("plain", None, None),
        ] {
            std::fs::create_dir_all(spaces.join(space)).unwrap();
            if let Some(file) = file {
                std::fs::write(spaces.join(space).join("handler"), file).unwrap();
            }
            if let Some(entry) = entry {
                std::fs::write(dir.join(space), entry).unwrap();
            }
        }
        let lines = space_handler_lines(&spaces, Some(&dir));
        assert_eq!(lines.len(), 3, "{lines:#?}");
        assert!(
            lines[0].starts_with("ikigai: space `broken`: REFUSED"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("wait in the inbox"), "{}", lines[0]);
        let jobs = &lines[1];
        assert!(
            jobs.starts_with("ikigai: space `jobs`: fires `urn:test:beyond`"),
            "{jobs}"
        );
        assert!(jobs.contains("ABSENT"), "{jobs}");
        assert!(
            jobs.contains(&format!(
                "mkdir -p '{}' && cp '{}' '{}'",
                dir.display(),
                spaces.join("jobs").join("handler").display(),
                dir.join("jobs").display()
            )),
            "{jobs}"
        );
        assert!(
            lines[2].starts_with("ikigai: space `moved`: REFUSED"),
            "{}",
            lines[2]
        );
        assert!(lines[2].contains("`urn:evil`") && lines[2].contains("`urn:m`"));

        // With no config home every file-backed space is on the fallback, said so.
        let lines = space_handler_lines(&spaces, None);
        assert_eq!(lines.len(), 3, "{lines:#?}");
        assert!(
            lines.iter().all(|l| l.contains("no config home")),
            "{lines:#?}"
        );

        // The printed command really pins it: run its effect and the line goes away.
        std::fs::copy(spaces.join("jobs").join("handler"), dir.join("jobs")).unwrap();
        let lines = space_handler_lines(&spaces, Some(&dir));
        assert!(!lines.iter().any(|l| l.contains("`jobs`")), "{lines:#?}");
    }

    /// The heartbeat counts a pinned space's dead letters even when it has no `handler` file.
    #[test]
    fn the_heartbeat_reports_a_pinned_space_without_a_file() {
        let (spaces, authority) = scratch("reported");
        let dir = authority.parent().unwrap().join(SPACE_HANDLER_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(spaces.join("hostonly")).unwrap();
        std::fs::create_dir_all(spaces.join("plain")).unwrap();
        std::fs::write(dir.join("hostonly"), "urn:h\n").unwrap();
        assert_eq!(
            reported_spaces(&spaces, Some(&dir)),
            vec!["hostonly".to_string(), "jobs".to_string()]
        );
        assert_eq!(reported_spaces(&spaces, None), vec!["jobs".to_string()]);
    }

    /// A `cap` file the host reactor ignores is NAMED at start-up, with where it belongs.
    #[test]
    fn an_inert_cap_file_is_named_with_its_new_home() {
        let (spaces, authority) = scratch("inert");
        let kernel = kernel_over(&spaces);
        std::fs::write(spaces.join("jobs").join("cap"), "urn:cap:lisp\n").unwrap();
        let reactor = space_reactor(
            spaces.clone(),
            kernel as Arc<dyn ikigai_resolve::Resolver>,
            Some(authority.parent().unwrap().to_path_buf()),
        );
        let lines = inert_cap_file_lines(&reactor, &spaces, Some(&authority));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("ikigai: space `jobs`: "),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains(&spaces.join("jobs").join("cap").display().to_string()));
        assert!(lines[0].contains(&authority.join("jobs").display().to_string()));
        assert!(lines[0].contains("ABSENT"), "{}", lines[0]);

        std::fs::write(authority.join("jobs"), "urn:cap:lisp\n").unwrap();
        let lines = inert_cap_file_lines(&reactor, &spaces, Some(&authority));
        assert!(lines[0].contains("present"), "{}", lines[0]);

        // A space with a `cap` file and no handler is named, without claiming a handler runs.
        std::fs::create_dir_all(spaces.join("contacts")).unwrap();
        std::fs::write(
            spaces.join("contacts").join("cap"),
            "urn:cap:people:write\n",
        )
        .unwrap();
        let lines = inert_cap_file_lines(&reactor, &spaces, Some(&authority));
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with("ikigai: space `contacts`: "),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("has no handler"), "{}", lines[0]);
    }
}

/// A dead letter is loud (ledger #638): the heartbeat reports each reactive space, and the
/// verdict fails on any dead letter. The shapes here are what `health-watch.sh` parses.
#[cfg(test)]
mod dead_letter_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn context_with(spaces: Vec<ikigai_intray::SpaceDeadLetters>) -> HealthContext {
        HealthContext {
            uptime: Duration::from_secs(3600),
            sleep_measured: true,
            dead_letters: spaces,
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000),
        }
    }

    fn bookings(count: usize) -> ikigai_intray::SpaceDeadLetters {
        ikigai_intray::SpaceDeadLetters {
            space: "bookings".to_string(),
            count,
            newest: (count > 0).then(|| ikigai_intray::DeadLetter {
                tuple: "ab12".to_string(),
                reason: "denied: capability does not grant `urn:cap:lisp`\n(declared by `urn:booking:handle`)\n".to_string(),
                at: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 - 7_380)),
            }),
        }
    }

    fn quiet(name: &str) -> ikigai_intray::SpaceDeadLetters {
        ikigai_intray::SpaceDeadLetters {
            space: name.to_string(),
            count: 0,
            newest: None,
        }
    }

    /// ★ The exact heartbeat lines, pinned: the verdict word, the summary tail, one status line
    /// per reactive space, and the newest dead letter on a ten-space-indented continuation.
    #[test]
    fn a_dead_letter_makes_the_heartbeat_fail_and_names_the_space() {
        let text = health_text(&[], &[], &context_with(vec![bookings(3), quiet("jobs")]));
        let first = text.lines().next().unwrap();
        assert!(first.starts_with("FAILING  ·  "), "{text}");
        assert!(
            first.ends_with("  ·  3 dead letter(s) in 1 reactive space(s)"),
            "{text}"
        );
        assert!(
            text.contains(
                "\n  FAILING urn:space:bookings                 dead-letters 3\n          newest 2h03m ago  ·  tuple ab12  ·  denied: capability does not grant `urn:cap:lisp` (declared by `urn:booking:handle`)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("\n  ok      urn:space:jobs                     dead-letters 0\n"),
            "{text}"
        );
        let turtle = health_turtle(&[], &[], &context_with(vec![bookings(3)]));
        assert!(turtle.contains("ik:verdict \"failing\""), "{turtle}");
    }

    /// Nothing dead-lettered: the verdict and its first line are exactly what they were
    /// before dead letters were counted, and each reactive space still says so.
    #[test]
    fn no_dead_letters_leaves_the_verdict_alone() {
        let text = health_text(&[], &[], &context_with(vec![bookings(0)]));
        let first = text.lines().next().unwrap();
        assert!(first.starts_with("ok  ·  "), "{text}");
        assert!(!first.contains("dead letter"), "{text}");
        assert!(text.contains("  ok      urn:space:bookings"), "{text}");
        let none = health_text(&[], &[], &context_with(Vec::new()));
        assert!(!none.contains("reactive spaces"), "{none}");
    }

    /// STALE keeps its meaning and outranks FAILING, as it does for jobs.
    #[test]
    fn stale_still_outranks_a_dead_letter() {
        assert_eq!(health_verdict(1, 0, 3), "STALE");
        assert_eq!(health_verdict(0, 0, 3), "FAILING");
        assert_eq!(health_verdict(0, 1, 0), "FAILING");
        assert_eq!(health_verdict(0, 0, 0), "ok");
    }

    /// The daemon-log line, pinned: one line whatever the note spans.
    #[test]
    fn the_dead_letter_log_line_is_one_line() {
        assert_eq!(
            dead_letter_line("bookings", "ab12", "denied: no\n  lisp\n"),
            "ikigai: dead letter: space=bookings tuple=ab12 reason=denied: no lisp"
        );
    }
}

/// The proving tests for a declared local root (ledger #637): the built-in arrangement dumped,
/// read back and built over the host's harvested registry answers every name the way the
/// built-in root does — and a declaration that reorders or drops something answers
/// DIFFERENTLY, exactly there, so none of this can pass by ignoring the declaration.
#[cfg(test)]
mod arrangement_tests {
    use super::*;
    use futures::executor::block_on;
    use ikigai_core::{Bindings, Capability, Door, SpaceKind, Topology};

    /// The built-in arrangement, and the registry harvested from the SAME members.
    fn default_root() -> (Arc<dyn Space>, arrangement::Harvest) {
        let members = root_members(EMBEDDED_NATURE);
        let harvest = arrangement::harvest(&members);
        (Arc::new(Fallback::new(members)), harvest)
    }

    /// The arrangement as an operator would get it: dumped as Turtle and read back.
    fn dumped(root: &Arc<dyn Space>) -> Topology {
        Topology::from_turtle(&root.topology().to_turtle()).expect("the dump reads back")
    }

    /// Keep only the doors `keep` accepts, everywhere in the tree.
    fn retain_doors(node: &mut Topology, keep: &dyn Fn(&Door) -> bool) {
        if let SpaceKind::EndpointSpace { doors } = &mut node.kind {
            doors.retain(|door| keep(door));
        }
        for child in &mut node.children {
            retain_doors(child, keep);
        }
    }

    /// The dump without the doors whose names are ambiguous here — the part of the built-in
    /// arrangement a declaration CAN state — and the concrete names those doors answered.
    fn declarable(
        root: &Arc<dyn Space>,
        harvest: &arrangement::Harvest,
    ) -> (Topology, Vec<String>) {
        let mut declaration = dumped(root);
        let mut dropped = Vec::new();
        retain_doors(&mut declaration, &|door| {
            !harvest.ambiguous.contains_key(&door.endpoint)
        });
        for patterns in harvest.ambiguous.values() {
            dropped.extend(patterns.iter().filter_map(|p| concrete(p)));
        }
        (declaration, dropped)
    }

    /// A pattern as a name to ask for: an exact IRI as it is, a template expanded with the
    /// harvest's own probe value.
    fn concrete(pattern: &str) -> Option<String> {
        let template = UriTemplate::parse(pattern).ok()?;
        let mut bindings = Bindings::new();
        let vars: Vec<String> = template.variables().map(str::to_string).collect();
        for var in vars {
            bindings.insert(var, arrangement::PROBE);
        }
        template.expand(&bindings)
    }

    /// Every name the root lists (what `urn:kernel:catalog` walks), plus names nothing binds.
    fn names(root: &Arc<dyn Space>) -> Vec<String> {
        let mut names: Vec<String> = root
            .entries()
            .expect("the arrangement enumerates")
            .into_iter()
            .filter_map(|entry| concrete(&entry.pattern))
            .collect();
        names.extend(["urn:nowhere:at:all".to_string(), "urn:host".to_string()]);
        names.sort();
        names.dedup();
        names
    }

    /// What one name resolves to in a space: WHICH endpoint (by identity, not by name), its
    /// name, the bindings, and what the resolution reports about itself.
    type Answer = Option<(
        usize,
        String,
        Vec<(String, String)>,
        Option<String>,
        Option<String>,
    )>;

    fn answer(space: &dyn Space, name: &str) -> Answer {
        let request = Request::new(Verb::Meta, Iri::parse(name).expect("a name"));
        match space.resolve(&request, &Scope::empty()) {
            Resolution::Hit(resolved) => Some((
                Arc::as_ptr(&resolved.endpoint) as *const () as usize,
                resolved.endpoint.name().to_string(),
                resolved
                    .bindings
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                resolved.canonical.as_ref().map(|c| c.as_str().to_string()),
                resolved
                    .answered_by
                    .as_ref()
                    .map(|a| a.as_str().to_string()),
            )),
            Resolution::Miss => None,
        }
    }

    /// A description's bytes, or the kind of refusal.
    type Said = std::result::Result<Vec<u8>, std::mem::Discriminant<Error>>;

    /// What a kernel over `root` says about `name`: the description's bytes, or the KIND of
    /// refusal. `Meta`, because it runs nothing — this root binds mail, exec and platform
    /// endpoints, and describing them is the only call that is safe to make of every one.
    fn told(root: &Arc<dyn Space>, names: &[String]) -> Vec<(String, Said)> {
        let kernel = Kernel::with_meta_renderer(Arc::clone(root), Arc::new(CliRenderer));
        names
            .iter()
            .map(|name| {
                let request = Request::new(Verb::Meta, Iri::parse(name).expect("a name"));
                let said = block_on(kernel.issue(request, &Capability::root()))
                    .map(|representation| representation.bytes)
                    .map_err(|e| std::mem::discriminant(&e));
                (name.clone(), said)
            })
            .collect()
    }

    /// The first door in `node`'s tree with this pattern.
    fn door(node: &Topology, pattern: &str) -> Option<Door> {
        if let SpaceKind::EndpointSpace { doors } = &node.kind {
            if let Some(door) = doors.iter().find(|d| d.pattern == pattern) {
                return Some(door.clone());
            }
        }
        node.children.iter().find_map(|child| door(child, pattern))
    }

    /// The names whose answers differ between two roots.
    fn differing(a: &Arc<dyn Space>, b: &Arc<dyn Space>, names: &[String]) -> Vec<String> {
        let mut differ: Vec<String> = names
            .iter()
            .filter(|name| answer(a.as_ref(), name) != answer(b.as_ref(), name))
            .cloned()
            .collect();
        let said_a = told(a, names);
        let said_b = told(b, names);
        for ((name, x), (_, y)) in said_a.iter().zip(&said_b) {
            if x != y && !differ.contains(name) {
                differ.push(name.clone());
            }
        }
        differ.sort();
        differ
    }

    /// ★ The one-list property: every door of the built-in arrangement is either in the
    /// registry or named as ambiguous — nothing unreached, nothing guessed — and the names
    /// this host binds to two different endpoints are REPORTED, not renamed. `calendar` and
    /// `availability` are one endpoint each, bound twice (they were two).
    #[test]
    fn the_registry_is_harvested_from_the_one_constructor_list() {
        let (root, harvest) = default_root();
        assert!(harvest.unreached.is_empty(), "{:?}", harvest.unreached);
        let mut doors = Vec::new();
        fn walk(node: &Topology, doors: &mut Vec<Door>) {
            if let SpaceKind::EndpointSpace { doors: here } = &node.kind {
                doors.extend(here.iter().cloned());
            }
            for child in &node.children {
                walk(child, doors);
            }
        }
        walk(&root.topology(), &mut doors);
        for door in &doors {
            let registered = harvest.registry.get(&door.endpoint).is_some();
            let ambiguous = harvest.ambiguous.contains_key(&door.endpoint);
            assert!(registered ^ ambiguous, "{door:?}");
        }
        // Each file jail has its own endpoint identity. Configured LLM backends can
        // still share names, which the generic ambiguity checks above must preserve.
        assert!(!harvest.ambiguous.contains_key("file"));
        assert!(!harvest.ambiguous.contains_key("orgfile"));
        for name in [
            "file",
            "orgfile",
            "calendar",
            "availability",
            "meeting-schedule",
            "meeting-zoom-schedule",
            "org-agenda",
            "org-agenda-period",
        ] {
            assert!(
                harvest.registry.get(name).is_some(),
                "{name} is one endpoint"
            );
        }
    }

    /// Both file jails survive a dump and rebuild with their distinct identities.
    #[test]
    fn the_dumped_file_doors_bind_distinct_endpoints() {
        let (root, harvest) = default_root();
        let (declaration, _) = declarable(&root, &harvest);
        let built = arrangement::arrange(&harvest, &declaration).expect("file doors build");
        for (pattern, name) in [
            ("urn:file:{path}", "file"),
            ("urn:orgfile:{path}", "orgfile"),
        ] {
            assert_eq!(door(&declaration, pattern).unwrap().endpoint, name);
            let iri = concrete(pattern).unwrap();
            assert_eq!(answer(root.as_ref(), &iri), answer(built.as_ref(), &iri));
        }
    }

    /// ★ THE ROUND TRIP. The declarable part of the dumped arrangement, built over the harvested
    /// registry, is a fixpoint of the topology and answers every listed name exactly as the
    /// built-in root does — same endpoint (by identity), bindings, canonical, answerer, and the
    /// same description or the same kind of refusal from a kernel — except the dropped doors,
    /// which it no longer answers.
    #[test]
    fn the_dumped_root_answers_every_name_the_same() {
        let (root, harvest) = default_root();
        let (declaration, dropped) = declarable(&root, &harvest);
        let built =
            arrangement::arrange(&harvest, &declaration).expect("the declarable part builds");
        assert_eq!(built.topology(), declaration, "a fixpoint");
        let names = names(&root);
        let mut expected: Vec<String> = dropped
            .into_iter()
            .filter(|name| names.contains(name))
            .collect();
        expected.sort();
        expected.dedup();
        // The file jails are now declarable and must participate in the full
        // name-by-name comparison rather than being among the dropped doors.
        for pattern in ["urn:file:{path}", "urn:orgfile:{path}"] {
            let iri = concrete(pattern).unwrap();
            assert!(names.contains(&iri), "{iri} is compared");
            assert!(!expected.contains(&iri), "{iri} remains bound");
        }
        assert_eq!(differing(&root, &built, &names), expected);
        for name in &expected {
            assert_eq!(
                answer(built.as_ref(), name),
                None,
                "{name} is no longer bound"
            );
        }
    }

    /// A declaration that REORDERS two layers answers differently, where the layers overlap:
    /// the calendar's period grammar ahead of its config door swallows `…:calendar:config`.
    #[test]
    fn reordering_two_layers_changes_the_answer() {
        let (root, harvest) = default_root();
        let (declaration, _) = declarable(&root, &harvest);
        let period = vec![door(&declaration, "urn:personal:calendar:{period}").unwrap()];
        let config = vec![door(&declaration, "urn:personal:calendar:config").unwrap()];
        let layer = |doors: Vec<Door>| Topology::new(SpaceKind::EndpointSpace { doors });
        let narrow_first = Topology::new(SpaceKind::Fallback)
            .child(layer(config.clone()))
            .child(layer(period.clone()));
        let wide_first = Topology::new(SpaceKind::Fallback)
            .child(layer(period))
            .child(layer(config));
        let narrow = arrangement::arrange(&harvest, &narrow_first).unwrap();
        let wide = arrangement::arrange(&harvest, &wide_first).unwrap();
        let name = "urn:personal:calendar:config";
        let by = |space: &Arc<dyn Space>| answer(space.as_ref(), name).map(|a| (a.1, a.2));
        assert_eq!(by(&narrow), Some(("calendar-config".to_string(), vec![])));
        assert_eq!(
            by(&wide),
            Some((
                "calendar".to_string(),
                vec![("period".to_string(), "config".to_string())]
            ))
        );
    }

    /// The same overlap inside the dumped root: swap the two calendar doors in the declaration
    /// and exactly one name, of every name the root lists, answers differently.
    #[test]
    fn reordering_two_doors_of_the_dump_changes_exactly_that_answer() {
        let (root, harvest) = default_root();
        let (mut declaration, _) = declarable(&root, &harvest);
        fn swap(node: &mut Topology) -> bool {
            if let SpaceKind::EndpointSpace { doors } = &mut node.kind {
                let at = |p: &str| doors.iter().position(|d| d.pattern == p);
                if let (Some(a), Some(b)) = (
                    at("urn:personal:calendar:config"),
                    at("urn:personal:calendar:{period}"),
                ) {
                    doors.swap(a, b);
                    return true;
                }
            }
            node.children.iter_mut().any(swap)
        }
        assert!(swap(&mut declaration));
        let built = arrangement::arrange(&harvest, &declaration).unwrap();
        let (unswapped, _) = declarable(&root, &harvest);
        let baseline = arrangement::arrange(&harvest, &unswapped).unwrap();
        assert_eq!(
            differing(&baseline, &built, &names(&root)),
            vec!["urn:personal:calendar:config".to_string()]
        );
    }

    /// A declaration that DROPS a door answers everything else the same, and that name not at
    /// all — the kernel refuses it as a name bound nowhere.
    #[test]
    fn dropping_a_door_unbinds_exactly_that_name() {
        let (root, harvest) = default_root();
        let (declaration, _) = declarable(&root, &harvest);
        let mut without = declaration.clone();
        retain_doors(&mut without, &|door| door.pattern != "urn:host:info");
        let baseline = arrangement::arrange(&harvest, &declaration).unwrap();
        let built = arrangement::arrange(&harvest, &without).unwrap();
        assert_eq!(
            differing(&baseline, &built, &names(&root)),
            vec!["urn:host:info".to_string()]
        );
        let said = told(&built, &["urn:host:info".to_string()]);
        assert_eq!(
            said[0].1,
            Err(std::mem::discriminant(&Error::Unresolved(
                Iri::parse("urn:host:info").unwrap()
            )))
        );
    }

    /// `urn:iki:host:arrangement` answers, from a real kernel, the arrangement its root was
    /// built from — and nothing the host layers around it.
    #[test]
    fn the_host_answers_its_arrangement_as_a_declaration() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse(arrangement::RESOURCE).unwrap());
        let turtle = block_on(kernel.issue(request, &Capability::root())).unwrap();
        let turtle = String::from_utf8(turtle.bytes).unwrap();
        let (root, _) = default_root();
        assert_eq!(Topology::from_turtle(&turtle).unwrap(), root.topology());
        assert!(turtle.contains("the built-in default"), "{turtle}");
        // The host's own layers are around the arrangement, not in it.
        let arranged = Topology::from_turtle(&turtle).unwrap();
        for layer in [arrangement::RESOURCE, "urn:runbook:timer"] {
            assert_eq!(door(&arranged, layer), None, "{layer} is a host layer");
        }
        // The same arrangement as an s-expression, which is what an `.arrangement` file holds.
        let request = Request::new(Verb::Source, Iri::parse(arrangement::RESOURCE).unwrap())
            .with_arg(
                "as",
                ArgRef::Inline(arrangement::MEDIA_ARRANGEMENT.as_bytes().to_vec()),
            );
        let sexpr = block_on(kernel.issue(request, &Capability::root())).unwrap();
        assert_eq!(sexpr.repr_type.media_type, arrangement::MEDIA_ARRANGEMENT);
        let sexpr = String::from_utf8(sexpr.bytes).unwrap();
        assert!(
            sexpr.contains(";; The arrangement this host built"),
            "{sexpr}"
        );
        assert_eq!(
            ikigai_sexpr::arrangement_to_topology(&sexpr).unwrap(),
            root.topology()
        );
        // A face it does not have is refused, naming the two it does.
        let request = Request::new(Verb::Source, Iri::parse(arrangement::RESOURCE).unwrap())
            .with_arg("as", ArgRef::Inline(b"text/html".to_vec()));
        let refused = block_on(kernel.issue(request, &Capability::root())).unwrap_err();
        assert!(
            refused.to_string().contains("text/x-ikigai-arrangement"),
            "{refused}"
        );
    }

    /// `urn:diagram:*` is bound in the LOCAL root: `urn:diagram:kernel` draws the arrangement
    /// as SVG under root, and is refused under a capability without `urn:cap:kernel:inspect`
    /// — declared by the endpoint, so the manifold under that capability does not offer it.
    #[test]
    fn the_diagram_is_bound_in_the_local_root_behind_inspect() {
        let kernel = kernel();
        let request = Request::new(Verb::Source, Iri::parse("urn:diagram:kernel").unwrap());
        let svg = block_on(kernel.issue(request.clone(), &Capability::root())).unwrap();
        assert_eq!(svg.repr_type.media_type, "image/svg+xml");
        let svg = String::from_utf8(svg.bytes).unwrap();
        assert!(
            svg.starts_with("<svg") && svg.contains("urn:diagram:kernel"),
            "{svg}"
        );
        let narrow = Capability::scoped(["urn:cap:net:example.org"]);
        let refused = block_on(kernel.issue(request.clone(), &narrow)).unwrap_err();
        assert!(
            refused.to_string().contains("urn:cap:kernel:inspect"),
            "{refused}"
        );
        let inspect = Capability::scoped(["urn:cap:kernel:inspect"]);
        assert!(block_on(kernel.issue(request, &inspect)).is_ok());
    }

    /// ★ **An undeclared verb is refused at the floor, never dispatched** (core 0.1.85, the
    /// A2 fix from ledger #750).
    ///
    /// Every endpoint below runs the same code whatever verb arrives: none of them reads
    /// `request.verb`, and several CHANGE STATE when they run (`urn:time:cancel` cancels,
    /// `urn:time:schedule` registers a job, `urn:host:heartbeat` writes its file,
    /// `urn:passkey:enroll-open` opens the enrollment window). Through core 0.1.84 a verb the
    /// endpoint did not declare skipped the capability floor. Most of these also check their
    /// own capability inside `invoke`, so for them the floor is the second lock; the three
    /// `urn:time:*` endpoints check nothing themselves, so a `Delete` on the Source-only
    /// `urn:time:schedule` registered a job under a capability holding no grants. Each is
    /// ACCEPTED as refused rather than given a second verb: no caller in this workspace uses
    /// one of them through a verb it does not declare.
    ///
    /// The assertion is on the KERNEL's wording (`declared by`), so an endpoint's own
    /// in-`invoke` refusal cannot stand in for the floor. ⚠ If this goes red the floor has
    /// regressed and the endpoint was ENTERED under a capability holding no grants.
    #[test]
    fn an_undeclared_verb_on_a_gated_host_endpoint_is_refused_at_the_floor() {
        let kernel = kernel();
        let nobody = Capability::scoped(Vec::<String>::new());
        for (verb, iri, needs) in [
            (Verb::Sink, "urn:time:cancel", "urn:cap:time:cancel"),
            (Verb::Delete, "urn:time:schedule", "urn:cap:time:schedule"),
            (Verb::Exists, "urn:time:jobs", "urn:cap:time:read"),
            (Verb::Sink, "urn:host:heartbeat", "urn:cap:kernel:inspect"),
            (Verb::Exists, "urn:host:health", "urn:cap:kernel:inspect"),
            (
                Verb::Source,
                "urn:passkey:enroll-open",
                "urn:cap:passkey:enroll",
            ),
            (Verb::Sink, "urn:decide:link", "urn:cap:decide:mint"),
            (Verb::Source, "urn:decide:accept", "urn:cap:decide:accept"),
        ] {
            let request = Request::new(verb, Iri::parse(iri).unwrap());
            match block_on(kernel.issue(request, &nobody)) {
                Err(Error::Denied(message)) => assert!(
                    message.contains(&format!("does not grant `{needs}` (declared by `{iri}`)")),
                    "{verb:?} {iri} is refused AT THE FLOOR naming {needs}: {message}"
                ),
                other => {
                    panic!("{verb:?} {iri} under no grants must be Denied at the floor: {other:?}")
                }
            }
        }
    }
}

/// Ledger #948, the cli half: what a manifold with ONE id at several doors does to the three
/// readers this host builds on it — `urn:agent:select`, `urn:lisp:aliases`, and (in
/// `ikigai-mcp`) the tool list. Ported from the hub's reproduction
/// (`claude/research/repro-948-manifold-collisions.diff`), which printed; these assert.
///
/// Core 0.1.91 gives every manifold row its own subject, `urn:ikigai:match:{verb}:{door}`,
/// and joins it to a content-addressed contract by `ik:contract`. Before this host read that
/// shape, all three cases produced an EMPTY alias prelude with no error: the generator parsed
/// the endpoint id out of the old subject, found none, and skipped every action.
#[cfg(test)]
mod manifold_identity_948 {
    use super::*;
    use futures::executor::block_on;
    use ikigai_core::{ArgRef, Capability, Fallback, FnEndpoint, Iri, Request};

    fn upper() -> FnEndpoint {
        FnEndpoint::new("toUpper", |inv| {
            let s = inv.inline_str("in").unwrap_or("").to_uppercase();
            Ok(Representation::new(
                ReprType::new("text/plain"),
                s.into_bytes(),
            ))
        })
        .with_description(
            Description::new("toUpper")
                .verb(Verb::Source)
                .input(ArgSpec::new("in").class(XSD_STRING)),
        )
    }

    /// A peer's toUpper with a DIFFERENT contract: an extra capability and an extra
    /// optional input.
    fn peer_upper() -> FnEndpoint {
        FnEndpoint::new("toUpper", |_| {
            Ok(Representation::new(ReprType::new("text/plain"), Vec::new()))
        })
        .with_description(
            Description::new("toUpper")
                .verb(Verb::Source)
                .requires("urn:cap:peer:only")
                .input(ArgSpec::new("in").class(XSD_STRING))
                .input(ArgSpec::new("locale").optional().class(XSD_STRING)),
        )
    }

    fn selection_doors() -> EndpointSpace {
        EndpointSpace::new()
            .bind(Exact::new("urn:agent:select"), AgentSelectEndpoint)
            .bind(Exact::new("urn:lisp:aliases"), LispAliases)
    }

    fn src(k: &Kernel, iri: &str, args: &[(&str, &str)]) -> String {
        let mut r = Request::new(Verb::Source, Iri::parse(iri).unwrap());
        for (n, v) in args {
            r = r.with_arg(*n, ArgRef::Inline(v.as_bytes().to_vec()));
        }
        String::from_utf8(block_on(k.issue(r, &Capability::root())).unwrap().bytes).unwrap()
    }

    /// The peer, reached on a fresh thread per call, so its own executor never nests in the
    /// test's (in production the peer is another process behind a socket).
    struct Hop(Arc<Kernel>);
    impl ikigai_resolve::Resolver for Hop {
        fn issue(&self, request: Request) -> Result<(Representation, ikigai_resolve::CacheStatus)> {
            self.issue_as(request, &Capability::root())
        }
        fn issue_as(
            &self,
            request: Request,
            capability: &Capability,
        ) -> Result<(Representation, ikigai_resolve::CacheStatus)> {
            let k = Arc::clone(&self.0);
            let cap = capability.clone();
            std::thread::spawn(move || {
                ikigai_resolve::Resolver::issue_as(k.as_ref(), request, &cap)
            })
            .join()
            .unwrap()
        }
        fn is_cached(&self, _: &Request, _: &Capability) -> bool {
            false
        }
        fn entries(&self) -> Option<Vec<ikigai_core::SpaceEntry>> {
            self.0.entries()
        }
    }

    /// A local toUpper beside a peer's `peer` endpoint mounted at `urn:narrow:`.
    fn mounted(peer: FnEndpoint) -> Kernel {
        let peer = Kernel::with_meta_renderer(
            Arc::new(EndpointSpace::new().bind(Exact::new("urn:iki:fn:toUpper"), peer)),
            Arc::new(CliRenderer),
        );
        let local: Vec<Arc<dyn Space>> = vec![
            Arc::new(selection_doors().bind(Exact::new("urn:iki:fn:toUpper"), upper())),
            Arc::new(ikigai_resolve::MountedRemote::new(
                Arc::new(Hop(Arc::new(peer))) as Arc<dyn ikigai_resolve::Resolver>,
                "urn:narrow:".to_string(),
                "peer".to_string(),
            )),
        ];
        Kernel::with_meta_renderer(Arc::new(Fallback::new(local)), Arc::new(CliRenderer))
    }

    /// The toUpper candidates the manifold yields, as (door, match IRI, contract IRI).
    fn upper_candidates(k: &Kernel) -> Vec<(String, String, String)> {
        let ttl = src(k, "urn:kernel:actions", &[("as", "text/turtle")]);
        let mut out: Vec<(String, String, String)> = parse_action_matches(&ttl)
            .into_iter()
            .filter(|c| c.contract.starts_with("urn:ikigai:contract:toUpper:"))
            .map(|c| (c.endpoint, c.action, c.contract))
            .collect();
        out.sort();
        out
    }

    /// The `(define (…` lines of the Scheme prelude.
    fn defines(k: &Kernel) -> Vec<String> {
        src(k, "urn:lisp:aliases", &[])
            .lines()
            .filter(|l| l.starts_with("(define ("))
            .map(str::to_string)
            .collect()
    }

    fn assert_defines(defines: &[String], name: &str) {
        assert!(
            defines
                .iter()
                .any(|l| l.starts_with(&format!("(define ({name} "))),
            "the prelude defines `{name}`: {defines:#?}"
        );
    }

    /// Case 1: a mounted copy with the SAME contract. Both doors stay candidates, each its own
    /// match, and both get a Lisp verb.
    #[test]
    fn a_mount_does_not_shadow_the_local_copy() {
        let k = mounted(upper());
        let cands = upper_candidates(&k);
        assert_eq!(
            cands
                .iter()
                .map(|(door, action, _)| (door.as_str(), action.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    "urn:iki:fn:toUpper",
                    "urn:ikigai:match:source:urn:iki:fn:toUpper"
                ),
                (
                    "urn:narrow:iki:fn:toUpper",
                    "urn:ikigai:match:source:urn:narrow:iki:fn:toUpper"
                ),
            ]
        );
        assert_eq!(cands[0].2, cands[1].2, "identical contracts share one node");

        let defines = defines(&k);
        assert_defines(&defines, "fn-toUpper");
        assert_defines(&defines, "narrow-iki-fn-toUpper");

        let select = src(&k, "urn:agent:select", &[("verb", "source")]);
        for (_, action, contract) in &cands {
            assert!(
                select.contains(&format!("<{action}> a ik:ActionMatch")),
                "{select}"
            );
            assert!(
                select.contains(&format!("ik:contract <{contract}>")),
                "{select}"
            );
        }
    }

    /// Case 2: one endpoint bound at two doors. Two candidates, one contract, two verbs.
    #[test]
    fn one_endpoint_at_two_doors_is_two_actions() {
        let k = Kernel::with_meta_renderer(
            Arc::new(
                selection_doors()
                    .bind(Exact::new("urn:iki:fn:toUpper"), upper())
                    .bind(Exact::new("urn:shout"), upper()),
            ),
            Arc::new(CliRenderer),
        );
        let cands = upper_candidates(&k);
        let doors: Vec<&str> = cands.iter().map(|(door, _, _)| door.as_str()).collect();
        assert_eq!(doors, ["urn:iki:fn:toUpper", "urn:shout"]);
        assert_eq!(cands[0].2, cands[1].2);

        let defines = defines(&k);
        assert_defines(&defines, "fn-toUpper");
        assert_defines(&defines, "shout");
        // Both doors' verbs take the one required input the shared contract declares.
        assert!(
            defines.iter().any(|l| l.starts_with("(define (shout in ")),
            "{defines:#?}"
        );
    }

    /// Case 3, the deciding one: a mounted copy with a DIFFERENT contract stays a different
    /// action. The local toUpper does not appear to need the peer's capability, and each
    /// selection row names its own contract.
    #[test]
    fn a_mounted_copy_with_a_different_contract_stays_distinct() {
        let k = mounted(peer_upper());
        let cands = upper_candidates(&k);
        assert_eq!(cands.len(), 2, "{cands:?}");
        assert_ne!(cands[0].2, cands[1].2, "different contracts never merge");

        let ttl = src(&k, "urn:kernel:actions", &[("as", "text/turtle")]);
        let parsed = parse_action_matches(&ttl);
        let local = parsed
            .iter()
            .find(|c| c.endpoint == "urn:iki:fn:toUpper")
            .unwrap();
        let peer = parsed
            .iter()
            .find(|c| c.endpoint == "urn:narrow:iki:fn:toUpper")
            .unwrap();
        assert!(local.requires.is_empty(), "{local:?}");
        assert_eq!(peer.requires, ["urn:cap:peer:only"]);

        let select = src(&k, "urn:agent:select", &[("verb", "source")]);
        for c in [local, peer] {
            assert!(
                select.contains(&format!(
                    "<{}> a ik:ActionMatch ;\n    ik:endpoint <{}> ;\n    ik:verb \"Source\" ;\n    ik:contract <{}>",
                    c.action, c.endpoint, c.contract
                )),
                "each selection row carries ITS contract: {select}"
            );
        }

        let defines = defines(&k);
        assert_defines(&defines, "fn-toUpper");
        assert_defines(&defines, "narrow-iki-fn-toUpper");
    }

    /// The failure this arc exists to close, pinned at its source: a manifold row whose
    /// contract this host cannot parse is still an authorized action, and still gets a verb
    /// (argument-less), never silently dropped.
    #[test]
    fn an_unparseable_contract_degrades_to_an_argument_less_verb() {
        let mut c = SelectCandidate {
            action: ikigai_core::match_iri(Verb::Source, "urn:iki:fn:toUpper"),
            contract: "urn:ikigai:endpoint:toUpper:action:source".to_string(),
            endpoint: "urn:iki:fn:toUpper".to_string(),
            template: false,
            verb: "Source".to_string(),
            requires: Vec::new(),
            missing_optional: 0,
        };
        let targets = alias_targets(std::slice::from_ref(&c), &Default::default());
        assert_eq!(targets.len(), 1, "{targets:?}");
        c.contract.clear();
        assert_eq!(alias_targets(&[c], &Default::default()).len(), 1);
    }
}

/// Ledger #1513, end to end on the daemon's side: the enquiry a label link names is the very
/// tuple the reactor handed the handler. The handler holds the tuple's BYTES, never its id, and
/// the minter computes the id from what it is handed, so this is the test that the bytes survive
/// the trip — reactor → Lisp program `(input)` → `invoke` → minter — unchanged, and that the
/// apply side can read that tuple back by the id under the one-space grant and nothing wider.
#[cfg(test)]
mod contact_label_tests {
    use super::*;
    use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey};
    use futures::executor::block_on;
    use ikigai_core::{Capability, Kernel, Request};

    /// What `contact-handler.scm` does to mint a "not spam" link, and nothing else.
    const MINT: &str =
        "(invoke 'source \"urn:contactlabel:link\" \"label\" \"ham\" \"enquiry\" (input))";

    #[test]
    fn a_label_link_names_the_tuple_the_reactor_handled_and_only_its_space_can_be_read() {
        let base =
            std::env::temp_dir().join(format!("ikigai-contact-label-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let spaces = base.join("spaces");
        let config = base.join("config");
        std::fs::create_dir_all(spaces.join("contact")).unwrap();
        std::fs::create_dir_all(config.join(SPACE_AUTHORITY_DIR)).unwrap();
        std::fs::write(spaces.join("contact").join("handler"), "urn:test:mint\n").unwrap();
        std::fs::write(
            config.join(SPACE_AUTHORITY_DIR).join("contact"),
            format!("urn:cap:lisp\n{}\n", contactblock::CAP_CONTACTBLOCK_MINT),
        )
        .unwrap();
        let key_path = base.join("contact-block.key");
        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        std::fs::write(
            &key_path,
            key.to_pkcs8_pem(LineEnding::LF).unwrap().as_str(),
        )
        .unwrap();
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Arc::new(Kernel::new(Arc::new(
            ikigai_intray::space(spaces.clone())
                .bind(
                    Exact::new("urn:test:mint"),
                    ikigai_lisp::program("mint", MINT),
                )
                .bind(
                    Exact::new("urn:contactlabel:link"),
                    contactblock::ContactLabelLink { key_path },
                ),
        )));
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(config),
        );

        // An enquiry with the characters a byte-changing hop would trip on: escaped quotes, a
        // backslash, an escaped newline, non-ASCII text, and a trailing newline.
        let enquiry = "((name \"Zoë \\\"Z\\\" Ørsted\") (email \"zoe@example.invalid\") \
                       (message \"línea uno\\nline \\\\ two — 日本\"))\n";
        let dropped = block_on(
            kernel.issue(
                Request::new(Verb::Sink, Iri::parse("urn:space:contact").unwrap())
                    .with_arg("content", ArgRef::Inline(enquiry.as_bytes().to_vec())),
                &Capability::scoped(vec![ikigai_intray::CAP_OUT.to_string()]),
            ),
        )
        .unwrap();
        let id = String::from_utf8(dropped.bytes).unwrap();
        assert_eq!(id, ikigai_intray::tuple_id(enquiry.as_bytes()));
        assert_eq!(
            reactor.process("contact", &id),
            ikigai_intray::Outcome::Handled
        );

        let url = std::fs::read_to_string(
            spaces
                .join("contact")
                .join("outbox")
                .join(format!("{id}.out")),
        )
        .unwrap();
        assert!(
            url.contains(&format!("?id={id}&label=ham&")),
            "the link names the handled tuple: {url}"
        );

        // The apply side's read: that tuple, by the id in the link, under the one-space grant.
        let read = |space: &str, cap: &Capability| {
            block_on(
                kernel.issue(
                    Request::new(Verb::Source, Iri::parse(space).unwrap())
                        .with_arg("tuple", ArgRef::Inline(id.clone().into_bytes()))
                        .with_arg("state", ArgRef::Inline(b"outbox".to_vec())),
                    cap,
                ),
            )
        };
        let grant = Capability::scoped(vec![ikigai_intray::cap_read_space("contact")]);
        assert_eq!(
            read("urn:space:contact", &grant).unwrap().bytes,
            enquiry.as_bytes()
        );
        assert!(matches!(
            read("urn:space:contact-blocks", &grant),
            Err(Error::Denied(_))
        ));
        // And without it, the apply reactor's other grants read nothing.
        let without = Capability::scoped(vec![
            "urn:cap:lisp".to_string(),
            "urn:cap:decisions:write".to_string(),
            "urn:cap:bayes:train:contact".to_string(),
        ]);
        assert!(matches!(
            read("urn:space:contact", &without),
            Err(Error::Denied(_))
        ));
    }
}

/// Ledger #3713: under a sealed contact space a tuple's id is the hash of its CIPHERTEXT, so the
/// links the handler mints must name that id, not the hash of the text it reads, and must still
/// name their enquiry after a reseal stores it again under a new id.
#[cfg(test)]
mod sealed_contact_link_tests {
    use super::*;
    use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey};
    use futures::executor::block_on;
    use ikigai_core::{Capability, Kernel, Request};

    /// What `contact-handler.scm` does to mint its block and "not spam" links.
    const MINT: &str = "(string-append \
         (invoke 'source \"urn:contactblock:link\" \"email\" \"zoe@example.invalid\" \"enquiry\" (input)) \
         (invoke 'source \"urn:contactlabel:link\" \"label\" \"ham\" \"enquiry\" (input)))";

    fn age_key(path: &std::path::Path, identity: &age::x25519::Identity) {
        use age::secrecy::ExposeSecret;
        std::fs::write(path, format!("{}\n", identity.to_string().expose_secret())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn ids_in(note: &str) -> Vec<String> {
        note.split(['?', '&', '\n'])
            .filter_map(|part| part.strip_prefix("id="))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_sealed_enquirys_links_name_its_stored_tuple_before_and_after_a_reseal() {
        let base =
            std::env::temp_dir().join(format!("ikigai-sealed-contact-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let spaces = base.join("spaces");
        let config = base.join("config");
        std::fs::create_dir_all(spaces.join("contact")).unwrap();
        std::fs::create_dir_all(config.join(SPACE_AUTHORITY_DIR)).unwrap();
        std::fs::write(
            spaces.join("contact").join("handler"),
            format!("{CONTACT_HANDLER}\n"),
        )
        .unwrap();
        std::fs::write(
            config.join(SPACE_AUTHORITY_DIR).join("contact"),
            format!("urn:cap:lisp\n{}\n", contactblock::CAP_CONTACTBLOCK_MINT),
        )
        .unwrap();
        let block_key = base.join("contact-block.key");
        let signing = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        std::fs::write(
            &block_key,
            signing.to_pkcs8_pem(LineEnding::LF).unwrap().as_str(),
        )
        .unwrap();
        let space_key = base.join(space_seal::SPACE_KEY_FILE);
        // The space store (ikigai-encrypt 0.6) reads X25519 identities only; age 0.13
        // deprecates generating one.
        #[allow(deprecated)]
        age_key(&space_key, &age::x25519::Identity::generate());
        let codec = || {
            Arc::new(space_seal::SealCodec::load(&space_key).unwrap())
                as Arc<dyn ikigai_intray::TupleCodec>
        };

        let program = PROGRAMS.iter().find(|p| p.iri == CONTACT_HANDLER).unwrap();
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Arc::new(Kernel::new(Arc::new(
            stored_program(program, MINT.to_string())
                .bind(
                    UriTemplate::parse(ikigai_intray::SPACE_TEMPLATE).unwrap(),
                    ikigai_intray::SpaceEndpoint::new(spaces.clone()).with_codec(codec()),
                )
                .bind(
                    Exact::new("urn:contactblock:link"),
                    contactblock::ContactBlockLink {
                        key_path: block_key.clone(),
                    },
                )
                .bind(
                    Exact::new("urn:contactlabel:link"),
                    contactblock::ContactLabelLink {
                        key_path: block_key,
                    },
                ),
        )));
        let reactor = space_reactor(
            spaces.clone(),
            Arc::clone(&kernel) as Arc<dyn ikigai_resolve::Resolver>,
            Some(config),
        )
        .with_codec(codec());

        let enquiry = "((name \"Zoë\") (email \"zoe@example.invalid\") (message \"hello\"))\n";
        let dropped = block_on(
            kernel.issue(
                Request::new(Verb::Sink, Iri::parse("urn:space:contact").unwrap())
                    .with_arg("content", ArgRef::Inline(enquiry.as_bytes().to_vec())),
                &Capability::scoped(vec![ikigai_intray::CAP_OUT.to_string()]),
            ),
        )
        .unwrap();
        let id = String::from_utf8(dropped.bytes).unwrap();
        // Sealed: the stored id is not the hash of the text.
        assert_ne!(id, ikigai_intray::tuple_id(enquiry.as_bytes()));
        assert_eq!(
            reactor.process("contact", &id),
            ikigai_intray::Outcome::Handled
        );

        let note = std::fs::read_to_string(
            spaces
                .join("contact")
                .join("outbox")
                .join(format!("{id}.out")),
        )
        .unwrap();
        let linked = ids_in(&note);
        assert_eq!(
            linked,
            vec![id.clone(), id.clone()],
            "block, then label: {note}"
        );

        // The apply side's read, by the id in the link, under the one-space grant.
        let read = |tuple: &str| {
            block_on(
                kernel.issue(
                    Request::new(Verb::Source, Iri::parse("urn:space:contact").unwrap())
                        .with_arg("tuple", ArgRef::Inline(tuple.as_bytes().to_vec()))
                        .with_arg("state", ArgRef::Inline(b"outbox".to_vec())),
                    &Capability::scoped(vec![ikigai_intray::cap_read_space("contact")]),
                ),
            )
            .map(|r| r.bytes)
        };
        assert_eq!(read(&linked[0]).unwrap(), enquiry.as_bytes());

        // A rotation: the new identity first, the old one still listed, then a reseal.
        // X25519 on purpose: the space store (ikigai-encrypt 0.6) reads no hybrid identity,
        // and age 0.13 deprecates generating an X25519 one.
        #[allow(deprecated)]
        let fresh = age::x25519::Identity::generate();
        let old_key = std::fs::read_to_string(&space_key).unwrap();
        {
            use age::secrecy::ExposeSecret;
            std::fs::write(
                &space_key,
                format!("{}\n{old_key}", fresh.to_string().expose_secret()),
            )
            .unwrap();
        }
        let resealed = space_seal::reseal(&spaces, &space_key).unwrap();
        assert_eq!(resealed[0].settled, 2, "{resealed:?}"); // the tuple and its .out note
        let now = space_seal::current_id(&spaces, "contact", &linked[0]);
        assert_ne!(now, linked[0], "a reseal stores the tuple under a new id");
        assert!(read(&linked[0]).is_err(), "the old id names nothing now");
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel_after = Kernel::new(Arc::new(
            EndpointSpace::new().bind(
                UriTemplate::parse(ikigai_intray::SPACE_TEMPLATE).unwrap(),
                ikigai_intray::SpaceEndpoint::new(spaces.clone())
                    .with_codec(Arc::new(space_seal::SealCodec::load(&space_key).unwrap())),
            ),
        ));
        let after = block_on(
            kernel_after.issue(
                Request::new(Verb::Source, Iri::parse("urn:space:contact").unwrap())
                    .with_arg("tuple", ArgRef::Inline(now.into_bytes()))
                    .with_arg("state", ArgRef::Inline(b"outbox".to_vec())),
                &Capability::scoped(vec![ikigai_intray::cap_read_space("contact")]),
            ),
        )
        .unwrap();
        assert_eq!(after.bytes, enquiry.as_bytes());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod http_body_budget_tests {
    use super::*;
    use std::io::{Read, Write};

    fn response(body: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        raw_response(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ),
            body,
        )
    }

    fn raw_response(headers: String, body: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream.write_all(headers.as_bytes()).unwrap();
            // Refusing a body may close the connection before the server finishes writing.
            let _ = stream.write_all(&body);
        });
        (url, server)
    }

    /// Serve one empty 200 and hand back the request head the transport sent.
    fn captured_request() -> (String, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, server)
    }

    fn sent_user_agent(head: &str) -> Vec<&str> {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.trim())
            .collect()
    }

    #[test]
    fn native_http_names_ikigai_as_the_default_user_agent() {
        use ikigai_core::{ArgRef, Capability};
        let (url, server) = captured_request();
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(http_space()));
        let request = Request::new(Verb::Source, Iri::parse("urn:http:get").unwrap())
            .with_arg("url", ArgRef::Inline(url.into_bytes()));
        futures::executor::block_on(kernel.issue(request, &Capability::root())).unwrap();
        let head = server.join().unwrap();
        assert_eq!(
            sent_user_agent(&head),
            [format!("ikigai/{}", env!("CARGO_PKG_VERSION"))],
            "{head}"
        );
    }

    #[test]
    fn native_http_sends_the_configured_user_agent_unless_the_request_names_one() {
        let transport = UreqTransport {
            max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
            user_agent: http_user_agent(Some(" feeds-bot/1.0 (+https://example.org/bot) ")),
            timeout: DEFAULT_HTTP_TIMEOUT,
        };
        let (url, server) = captured_request();
        transport.exchange("GET", &url, &[], &[]).unwrap();
        let head = server.join().unwrap();
        assert_eq!(
            sent_user_agent(&head),
            ["feeds-bot/1.0 (+https://example.org/bot)"],
            "{head}"
        );

        let (url, server) = captured_request();
        let own = [("User-Agent".to_string(), "per-request/2.0".to_string())];
        transport.exchange("GET", &url, &own, &[]).unwrap();
        let head = server.join().unwrap();
        assert_eq!(sent_user_agent(&head), ["per-request/2.0"], "{head}");
    }

    #[test]
    fn user_agent_settings_keep_the_ikigai_default() {
        let default = format!("ikigai/{}", env!("CARGO_PKG_VERSION"));
        assert_eq!(http_user_agent(None), default);
        for bad in ["", "   ", "a\r\nX-Injected: 1", "bot\u{0}1", "caf\u{e9}/1"] {
            assert_eq!(http_user_agent(Some(bad)), default, "{bad:?}");
        }
        assert_eq!(
            http_user_agent(Some("bot/1 (ops@example.org)")),
            "bot/1 (ops@example.org)"
        );
    }

    /// A server that accepts, reads the request head, writes `prefix` (perhaps nothing) and
    /// then holds the connection open without another byte until the returned sender drops.
    fn stalled_server(
        prefix: &'static [u8],
    ) -> (
        String,
        std::sync::mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let (release, held) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream.write_all(prefix).unwrap();
            let _ = held.recv();
        });
        (url, release, server)
    }

    fn one_second_transport() -> UreqTransport {
        UreqTransport {
            max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
            user_agent: default_user_agent(),
            timeout: std::time::Duration::from_secs(1),
        }
    }

    /// Ledger #2692: a server that accepts and never answers is refused as `Timeout` once the
    /// transport's bound passes, instead of holding the caller for as long as it likes.
    // Native-only (a socket and a thread): the wall clock only bounds the refusal.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn native_http_times_out_on_a_server_that_never_answers() {
        let (url, release, server) = stalled_server(b"");
        let started = std::time::Instant::now();
        let result = one_second_transport().exchange("GET", &url, &[], &[]);
        let waited = started.elapsed();
        drop(release);
        server.join().unwrap();
        assert!(matches!(result, Err(Error::Timeout(_))), "{result:?}");
        assert!(waited < std::time::Duration::from_secs(20), "{waited:?}");
    }

    /// A body that stops halfway is a `Timeout` too, through the endpoint, and the half that
    /// arrived is never handed back as the representation.
    #[test]
    fn native_http_endpoint_refuses_a_stalled_body_as_timeout_without_the_partial_body() {
        use ikigai_core::{ArgRef, Capability};
        let (url, release, server) =
            stalled_server(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf_");
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(one_second_transport().into_space()));
        let request = Request::new(Verb::Source, Iri::parse("urn:http:get").unwrap())
            .with_arg("url", ArgRef::Inline(url.into_bytes()));
        let result = futures::executor::block_on(kernel.issue(request, &Capability::root()));
        drop(release);
        server.join().unwrap();
        let error = result.expect_err("a stalled body must not read as a success");
        assert!(matches!(error, Error::Timeout(_)), "{error:?}");
        assert!(error.is_transient());
    }

    #[test]
    fn http_timeout_settings_are_whole_seconds_or_an_error() {
        assert_eq!(http_timeout(None), Ok(DEFAULT_HTTP_TIMEOUT));
        assert_eq!(DEFAULT_HTTP_TIMEOUT, std::time::Duration::from_secs(30));
        assert_eq!(
            http_timeout(Some("5")),
            Ok(std::time::Duration::from_secs(5))
        );
        assert_eq!(
            http_timeout(Some("1_200")),
            Ok(std::time::Duration::from_secs(1200))
        );
        for bad in [
            "",
            "0",
            "-1",
            "1.5",
            "30s",
            "ten",
            "_",
            "99999999999999999999999",
        ] {
            assert!(http_timeout(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn native_http_endpoint_accepts_twelve_mib_under_the_default_budget() {
        use ikigai_core::{ArgRef, Capability};
        let expected = vec![b'x'; 12 * 1024 * 1024];
        let (url, server) = response(expected.clone());
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(http_space()));
        let request = Request::new(Verb::Source, Iri::parse("urn:http:get").unwrap())
            .with_arg("url", ArgRef::Inline(url.into_bytes()));
        let result = futures::executor::block_on(kernel.issue(request, &Capability::root()));
        server.join().unwrap();
        assert_eq!(result.unwrap().bytes, expected);
    }

    #[test]
    fn native_http_refuses_a_body_over_the_default_budget() {
        let (url, server) = response(vec![b'x'; 16 * 1024 * 1024 + 1]);
        let result = UreqTransport {
            max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
            user_agent: default_user_agent(),
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
        .exchange("GET", &url, &[], &[]);
        server.join().unwrap();
        assert!(
            matches!(result, Err(Error::OverBudget { .. })),
            "a response over the byte budget must be refused: {result:?}"
        );
    }

    #[test]
    fn native_http_reads_a_body_at_the_default_budget_in_full() {
        let expected = vec![b'x'; DEFAULT_HTTP_MAX_RESPONSE_BYTES];
        let (url, server) = response(expected.clone());
        let (_, _, body) = UreqTransport {
            max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
            user_agent: default_user_agent(),
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
        .exchange("GET", &url, &[], &[])
        .unwrap();
        server.join().unwrap();
        assert_eq!(body, expected);
    }

    #[test]
    fn native_http_applies_configured_budget_to_every_body_framing() {
        // Content-Length, chunked, and connection-close framing. The limit applies
        // to body bytes, not HTTP chunks or the presence of a length header.
        for framing in ["length", "chunked", "close"] {
            for len in [4, 5] {
                let expected = vec![b'x'; len];
                let (headers, wire_body) = match framing {
                    "length" => (format!("Content-Length: {len}\r\n"), expected.clone()),
                    "chunked" => (
                        "Transfer-Encoding: chunked\r\n".into(),
                        format!("{len:x}\r\n{}\r\n0\r\n\r\n", "x".repeat(len)).into_bytes(),
                    ),
                    _ => (String::new(), expected.clone()),
                };
                let (url, server) = raw_response(
                    format!("HTTP/1.1 200 OK\r\n{headers}Connection: close\r\n\r\n"),
                    wire_body,
                );
                let result = UreqTransport {
                    max_response_bytes: 4,
                    user_agent: default_user_agent(),
                    timeout: DEFAULT_HTTP_TIMEOUT,
                }
                .exchange("GET", &url, &[], &[]);
                server.join().unwrap();
                if len == 4 {
                    assert_eq!(result.unwrap().2, expected, "{framing}");
                } else {
                    assert!(
                        matches!(result, Err(Error::OverBudget { .. })),
                        "{framing}: {result:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn native_http_endpoint_returns_a_typed_budget_refusal() {
        use ikigai_core::{ArgRef, Capability};
        let (url, server) = response(b"abcde".to_vec());
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let kernel = Kernel::new(Arc::new(
            UreqTransport {
                max_response_bytes: 4,
                user_agent: default_user_agent(),
                timeout: DEFAULT_HTTP_TIMEOUT,
            }
            .into_space(),
        ));
        let request = Request::new(Verb::Source, Iri::parse("urn:http:get").unwrap())
            .with_arg("url", ArgRef::Inline(url.into_bytes()));
        let error =
            futures::executor::block_on(kernel.issue(request, &Capability::root())).unwrap_err();
        server.join().unwrap();
        assert!(matches!(error, Error::OverBudget { .. }), "{error:?}");
        assert!(!error.is_transient());
    }

    #[test]
    fn a_local_refusal_discards_origin_headers_and_partial_body() {
        use ikigai_http::HttpTransport;
        for status in [200, 302, 500] {
            let (url, server) = raw_response(format!(
                "HTTP/1.1 {status} Test\r\nContent-Length: 5\r\nLocation: http://example.com/\r\nCache-Control: max-age=3600\r\nConnection: close\r\n\r\n"
            ), b"abcde".to_vec());
            let response = futures::executor::block_on(
                UreqTransport {
                    max_response_bytes: 4,
                    user_agent: default_user_agent(),
                    timeout: DEFAULT_HTTP_TIMEOUT,
                }
                .send(ikigai_http::HttpRequest {
                    method: ikigai_http::Method::Get,
                    url,
                    headers: vec![],
                    body: vec![],
                }),
            )
            .unwrap();
            server.join().unwrap();
            assert_eq!(response.status, 413);
            assert_eq!(
                response.header("x-ikigai-local-refusal"),
                Some("response-body-budget")
            );
            assert!(response.header("location").is_none());
            assert!(response.header("cache-control").is_none());
            assert_eq!(
                response.body.as_bytes(),
                Some(&b"HTTP response body exceeds the 4-byte limit"[..])
            );
        }
    }

    #[test]
    fn zero_budget_accepts_only_empty_bodies_and_head_ignores_content_length() {
        for len in [0, 1] {
            let (url, server) = response(vec![b'x'; len]);
            let result = UreqTransport {
                max_response_bytes: 0,
                user_agent: default_user_agent(),
                timeout: DEFAULT_HTTP_TIMEOUT,
            }
            .exchange("GET", &url, &[], &[]);
            server.join().unwrap();
            if len == 0 {
                assert!(result.unwrap().2.is_empty());
            } else {
                assert!(matches!(result, Err(Error::OverBudget { .. })));
            }
        }
        let (url, server) = raw_response(
            "HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n".into(),
            vec![],
        );
        let result = UreqTransport {
            max_response_bytes: 0,
            user_agent: default_user_agent(),
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
        .exchange("HEAD", &url, &[], &[]);
        server.join().unwrap();
        assert!(result.unwrap().2.is_empty());
    }

    #[test]
    fn an_endless_reader_is_stopped_after_the_budget_and_one_probe_byte() {
        let mut endless = std::io::repeat(b'x').take(1_000_000);
        assert!(matches!(
            read_http_body(&mut endless, 4),
            Err(Error::OverBudget { .. })
        ));
        assert_eq!(endless.limit(), 1_000_000 - 5);
    }

    #[test]
    fn body_budget_settings_keep_a_finite_default() {
        assert_eq!(http_response_budget(None), DEFAULT_HTTP_MAX_RESPONSE_BYTES);
        for bad in ["", "no", "-1", "18446744073709551616"] {
            assert_eq!(
                http_response_budget(Some(bad)),
                DEFAULT_HTTP_MAX_RESPONSE_BYTES
            );
        }
        assert_eq!(http_response_budget(Some("4")), 4);
        assert_eq!(http_response_budget(Some("1_024")), 1024);
        assert_eq!(http_response_budget(Some("0")), 0);
    }

    #[test]
    fn native_http_budget_counts_decoded_gzip_bytes() {
        // gzip("abcde"): the 25-byte wire body decodes to five bytes.
        let gzip = vec![
            31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 75, 76, 74, 78, 73, 5, 0, 101, 216, 135, 133, 5, 0, 0,
            0,
        ];
        for limit in [4, 5] {
            let (url, server) = raw_response(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n", gzip.len()), gzip.clone());
            let result = UreqTransport {
                max_response_bytes: limit,
                user_agent: default_user_agent(),
                timeout: DEFAULT_HTTP_TIMEOUT,
            }
            .exchange("GET", &url, &[], &[]);
            server.join().unwrap();
            if limit == 5 {
                assert_eq!(result.unwrap().2, b"abcde");
            } else {
                assert!(matches!(result, Err(Error::OverBudget { .. })));
            }
        }
    }

    #[test]
    fn the_probe_retries_interruptions_but_preserves_read_failures() {
        struct ProbeReader {
            first: bool,
            failure: std::io::ErrorKind,
        }
        impl Read for ProbeReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.first) {
                    Err(std::io::ErrorKind::Interrupted.into())
                } else if self.failure == std::io::ErrorKind::Interrupted {
                    buf[0] = b'x';
                    Ok(1)
                } else {
                    Err(self.failure.into())
                }
            }
        }
        let error = read_http_body(
            ProbeReader {
                first: true,
                failure: std::io::ErrorKind::Interrupted,
            },
            0,
        )
        .unwrap_err();
        assert!(matches!(error, Error::OverBudget { .. }));
        for failure in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
        ] {
            let error = read_http_body(
                ProbeReader {
                    first: true,
                    failure,
                },
                0,
            )
            .unwrap_err();
            assert!(matches!(error, Error::Unavailable(_)), "{error:?}");
        }
    }
}
