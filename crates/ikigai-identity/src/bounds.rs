//! A session's two bounds, and which scopes outlive the write bound.
//!
//! ★ Copied, not changed, from gonk at `457bccd6` (ledger #5517): the constants and scope
//! rules from `src/identity.rs`, and `Bounds::parse` from `config::session_max_seconds` and
//! `config::session_idle_seconds`. The configuration keys are named under the host's
//! [`Host::config_prefix`](crate::Host::config_prefix) (`gonk.` for gonk), so with gonk's
//! values every refusal is gonk's sentence, byte for byte.

use crate::IdentityError;

/// How long a session may WRITE (anything beyond read) at most, however busy it is and
/// whatever `session_max_hours` says; also that setting's default. Past it the session keeps
/// only its read scopes and its store budget ([`split_past_write`],
/// [`Bounds::write_seconds`]).
pub const SESSION_SECONDS: u64 = 12 * 60 * 60;

/// The longest `session_max_hours` may make a session, which past [`SESSION_SECONDS`] only
/// READS: 30 days. Never unbounded: a stolen cookie still reads everything its grant covers.
pub const READ_ONLY_SESSION_SECONDS: u64 = 720 * 60 * 60;

/// How long a session lasts with no request carrying it (the idle bound), when no
/// `session_idle_minutes` line says otherwise: one hour.
pub const DEFAULT_IDLE_SECONDS: u64 = 60 * 60;

/// The scope prefix of a store time budget grant (`urn:cap:store:budget:<ms>`).
pub const BUDGET_PREFIX: &str = "urn:cap:store:budget:";

/// Whether every scope in `scopes` only reads (`urn:cap:<family>:read:…`). Anything else —
/// write, claim, comment, an alias scheme, a token this rule does not know — is not a read,
/// so a grant holding it is not read-only. A store budget (`urn:cap:store:budget:<ms>`) is
/// not a read here either: it changes no state and outlives the write bound
/// ([`split_past_write`]), but never makes a session last longer by itself. An empty list is
/// not read-only: it grants nothing, and gains nothing from a longer session.
///
/// ```
/// use ikigai_identity::bounds::read_only;
/// let read = ["urn:cap:ledger:read:acme".to_string(),
///             "urn:cap:store:read:graph:urn:iki:ledger:graph:acme".to_string()];
/// assert!(read_only(&read));
/// let mut write = read.to_vec();
/// write.push("urn:cap:ledger:comment:acme".to_string());
/// assert!(!read_only(&write));
/// assert!(!read_only(&[]));
/// ```
pub fn read_only(scopes: &[String]) -> bool {
    !scopes.is_empty()
        && scopes.iter().all(|s| {
            let mut parts = s.split(':');
            parts.next() == Some("urn")
                && parts.next() == Some("cap")
                && parts.next().is_some()
                && parts.next() == Some("read")
        })
}

/// `scopes` split into those that only read ([`read_only`], one by one) and the rest. What a
/// session keeps past its write bound is [`split_past_write`]: these reads and a store budget.
///
/// ```
/// use ikigai_identity::bounds::split_reads;
/// let scopes = ["urn:cap:ledger:read:acme".to_string(),
///               "urn:cap:ledger:write:acme".to_string()];
/// let (reads, rest) = split_reads(&scopes);
/// assert_eq!(reads, ["urn:cap:ledger:read:acme"]);
/// assert_eq!(rest, ["urn:cap:ledger:write:acme"]);
/// ```
pub fn split_reads(scopes: &[String]) -> (Vec<String>, Vec<String>) {
    scopes
        .iter()
        .cloned()
        .partition(|scope| read_only(std::slice::from_ref(scope)))
}

/// What a session keeps past its write bound, and what lapses: the reads ([`split_reads`])
/// and a store budget grant, which changes no state and only lengthens a read. It is NOT a
/// read for [`read_only`] or [`split_reads`], so it never lengthens a session by itself.
/// Only the prefix `urn:cap:store:budget:` is kept: `urn:cap:store:budget` and
/// `urn:cap:store:budgetary:…` lapse. What follows the colon is not looked at, so an empty
/// value (`urn:cap:store:budget:`), `urn:cap:store:budget:*` and a word
/// (`urn:cap:store:budget:forever`) are kept too and are inert: the store gives the base.
///
/// ```
/// use ikigai_identity::bounds::split_past_write;
/// let scopes = ["urn:cap:ledger:read:acme".to_string(),
///               "urn:cap:store:budget:15000".to_string(),
///               "urn:cap:ledger:write:acme".to_string()];
/// let (kept, lapsed) = split_past_write(&scopes);
/// assert_eq!(kept, ["urn:cap:ledger:read:acme", "urn:cap:store:budget:15000"]);
/// assert_eq!(lapsed, ["urn:cap:ledger:write:acme"]);
/// ```
pub fn split_past_write(scopes: &[String]) -> (Vec<String>, Vec<String>) {
    scopes.iter().cloned().partition(|scope| {
        scope.starts_with(BUDGET_PREFIX) || read_only(std::slice::from_ref(scope))
    })
}

/// The families an unproven request keeps beside its reads ([`kept_without_proof`], ledger
/// #4543): scopes that change no state by themselves. A derivation (`urn:cap:net:`) spends but
/// writes only through a store or ledger write scope; a script run (`urn:cap:script:run:`) runs
/// under the caller's capability, so a Sink it composes needs a write scope too;
/// `urn:cap:store:answer:` sizes an answer; `urn:cap:store:budget:` (ledger #4810) only
/// lengthens a read the grant already allows. An allowlist: a family added later is held back
/// until someone decides.
///
/// ★ **`urn:cap:kernel:inspect` stays out, on purpose** (ledger #4731): it changes nothing,
/// but what it opens shows the NAMES of what other callers have read, so a copied session
/// cookie must not see them.
pub const UNPROVEN_KEEPS: [&str; 4] = [
    "urn:cap:net:",
    "urn:cap:script:run:",
    "urn:cap:store:answer:",
    BUDGET_PREFIX,
];

/// Whether a request with no proof of possession keeps `scope` by the library's rule: a read
/// ([`read_only`]) or a family in [`UNPROVEN_KEEPS`]. gonk's `split_unproven` is this plus its
/// own fixed reads (`urn:cap:gonk:…:read`), which a host adds in
/// [`ScopePolicy::keeps_without_proof`](crate::ScopePolicy::keeps_without_proof).
pub fn kept_without_proof(scope: &str) -> bool {
    read_only(std::slice::from_ref(&scope.to_string()))
        || UNPROVEN_KEEPS
            .iter()
            .any(|family| scope.starts_with(family))
}

/// A session's absolute lifetime and idle bound, as checked. No free fields: the write bound
/// is derived ([`Bounds::write_seconds`]), so a host cannot set it past [`SESSION_SECONDS`]
/// nor an idle bound past the absolute one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    max_seconds: u64,
    idle_seconds: u64,
}

impl Default for Bounds {
    /// Neither value given: 12 hours and one hour.
    fn default() -> Bounds {
        Bounds {
            max_seconds: SESSION_SECONDS,
            idle_seconds: DEFAULT_IDLE_SECONDS,
        }
    }
}

impl Bounds {
    /// The host's `<prefix>http.session_max_hours` and `<prefix>http.session_idle_minutes`,
    /// checked: gonk's `config::session_max_seconds`, then `config::session_idle_seconds`
    /// against it.
    ///
    /// `max_hours`: a whole number of hours from 1 to 720, absent 12. `idle_minutes`: a whole
    /// number of minutes from 1 to the absolute lifetime in minutes, absent 60 (or the
    /// lifetime, if shorter).
    pub fn parse(
        config_prefix: &str,
        max_hours: Option<&str>,
        idle_minutes: Option<&str>,
    ) -> Result<Bounds, IdentityError> {
        let max_seconds = session_max_seconds(config_prefix, max_hours)?;
        let idle_seconds = session_idle_seconds(config_prefix, idle_minutes, max_seconds)?;
        Ok(Bounds {
            max_seconds,
            idle_seconds,
        })
    }

    /// `session_max_hours`, in seconds: the absolute lifetime of a session whose grant holds a
    /// read scope.
    pub fn max_seconds(&self) -> u64 {
        self.max_seconds
    }

    /// `session_idle_minutes`, in seconds.
    pub fn idle_seconds(&self) -> u64 {
        self.idle_seconds
    }

    /// How long after its sign-in a session may write: [`SESSION_SECONDS`], or the setting if
    /// that is shorter. Absolute, never moved by use; past it the session keeps only its read
    /// scopes and its store budget ([`split_past_write`]).
    pub fn write_seconds(&self) -> u64 {
        self.max_seconds.min(SESSION_SECONDS)
    }

    /// How long a session whose grant holds `scopes` lasts at most: the setting if any scope
    /// only reads ([`read_only`]), since that scope outlives the write bound; otherwise
    /// [`Bounds::write_seconds`], where nothing would be left to read with. A store budget
    /// outlives the write bound too, but does not count here: alone it reads nothing.
    pub fn lifetime(&self, scopes: &[String]) -> u64 {
        if split_reads(scopes).0.is_empty() {
            self.write_seconds()
        } else {
            self.max_seconds
        }
    }
}

/// gonk's `config::session_max_seconds`, with the key under `config_prefix`.
fn session_max_seconds(config_prefix: &str, value: Option<&str>) -> Result<u64, IdentityError> {
    let Some(value) = value else {
        return Ok(SESSION_SECONDS);
    };
    let most = READ_ONLY_SESSION_SECONDS / 3600;
    match value.trim().parse::<u64>() {
        Ok(hours) if (1..=most).contains(&hours) => Ok(hours * 3600),
        _ => Err(IdentityError::SessionMaxHours {
            config_prefix: config_prefix.to_string(),
            value: value.to_string(),
        }),
    }
}

/// gonk's `config::session_idle_seconds`, with the key under `config_prefix`.
fn session_idle_seconds(
    config_prefix: &str,
    value: Option<&str>,
    max_seconds: u64,
) -> Result<u64, IdentityError> {
    let most = (max_seconds / 60).max(1);
    let Some(value) = value else {
        return Ok(DEFAULT_IDLE_SECONDS.min(most * 60));
    };
    match value.trim().parse::<u64>() {
        Ok(minutes) if (1..=most).contains(&minutes) => Ok(minutes * 60),
        _ => Err(IdentityError::SessionIdleMinutes {
            config_prefix: config_prefix.to_string(),
            value: value.to_string(),
            most,
        }),
    }
}
