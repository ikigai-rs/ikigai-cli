//! Passkey sessions: the ceremonies that open them (`register`, `login`, `reassert`,
//! `add_grant`), `authenticate`, which every request asks, every sign-out, the session proof,
//! and `sessions.json`, where they are kept, with its step from format 1 to 2.
//!
//! ★ Copied, not changed, from gonk's `src/identity.rs` at `457bccd6` (ledger #5517): every
//! rule, limit and sentence is gonk's, but for one addition: a random draw that comes back all
//! zeros is refused.
//!
//! ★ **One [`SessionStore`] per state directory.** `sessions.json` has no lock: the open store
//! holds the table in memory and writes the whole file, so a second store over the same
//! directory keeps a session the first one ended, and its next write puts that session back in
//! the file. A host makes sure of it before it opens one (gonk binds its port first).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::bounds::split_past_write;
use crate::file_cache::FileCache;
use crate::files::{
    fill_random, parse_grants, pretty, read_object, scopes_for_grant, sha256_hex, write_private,
};
use crate::invite::{
    invite_grant, invite_person_of, redeem, refuse_held, refuse_other_rp, refuse_person_invite,
    refuse_taken_label,
};
use crate::operator::resolve_person;
use crate::passkeys_log::record_with;
use crate::passkeys_log::{encoded, LogClass};
use crate::people::{
    migrate, migration_line, new_person_id, parse_passkeys, parse_people, read_passkeys,
    write_passkey, Passkey,
};
use crate::site::Site;
use crate::{Host, IdentityError};
use ikigai_passkey::{Assertion, Policy, RegisteredCredential};

pub use crate::bounds::READ_ONLY_SESSION_SECONDS;

/// How long a challenge may wait for its answer.
pub const CHALLENGE_SECONDS: u64 = 5 * 60;

/// A sealed challenge's random part, in bytes.
const NONCE_BYTES: usize = 16;
/// A sealed challenge's bytes: nonce, purpose tag, expiry (big-endian seconds), HMAC-SHA256.
const SEALED_BYTES: usize = NONCE_BYTES + 1 + 8 + 32;

/// The HMAC a challenge is sealed with, over `body`, keyed by this server's `key`.
fn seal(key: &[u8; 32], body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(body);
    mac
}

/// What a challenge is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// `navigator.credentials.create`.
    Register,
    /// `navigator.credentials.get`.
    Login,
    /// `navigator.credentials.get`, answered to add an invite's grant to the signed-in
    /// passkey: a sign-in challenge cannot be spent on it, nor it on a sign-in.
    AddGrant,
    /// `navigator.credentials.get`, answered to reopen a session's write with the SAME passkey
    /// (ledger #3816): no other ceremony's challenge can be spent on it, nor it on another.
    Reassert,
    /// A proof-of-possession nonce (ledger #4543): spent by one signed write, never by a
    /// ceremony.
    Proof,
}

impl Purpose {
    /// The byte a sealed challenge carries for it.
    fn tag(self) -> u8 {
        match self {
            Purpose::Register => b'r',
            Purpose::Login => b'l',
            Purpose::AddGrant => b'g',
            Purpose::Reassert => b'a',
            Purpose::Proof => b'p',
        }
    }
}

struct Session {
    credential_id: String,
    /// The grants the passkey held at the sign-in (what the file records; the passkey's grants
    /// and their scopes are re-read on every request).
    grants: Vec<String>,
    /// When the sign-in opened it.
    issued: u64,
    /// The absolute end: the session's lifetime after the sign-in. The write bound is not
    /// stored: it is the write bound after `issued`.
    expires: u64,
    /// The last request that carried this session, for the idle bound.
    last_seen: u64,
    /// The `last_seen` the file holds: a request writes the file only once this is
    /// `SEEN_WRITE_SECONDS` behind, so a polling page does not write it every few seconds.
    stored_seen: u64,
    /// The public half of the browser's NON-extractable WebCrypto ECDSA P-256 key the page made
    /// at the sign-in (ledger #4543), as its SEC1 point, base64url. `None` for a session an
    /// older host wrote: it reads, and writes nothing until the passkey re-asserts and binds a
    /// key.
    proof_key: Option<String>,
}

/// The `sessions.json` format version this library writes and reads. Format 2 (ledger
/// #4543) adds `proof_key` to a session; a format-1 file is read, backed up to
/// [`Host::sessions_backup`] once, and rewritten as format 2, its sessions keyless.
pub const SESSIONS_FORMAT: u64 = 2;

/// The format-1 `sessions.json` shape older hosts wrote (and, before ledger #3388, with `grant`).
const OLDER_SESSIONS_FORMAT: u64 = 1;

impl Host {
    /// Where the migration keeps the format-1 `sessions.json` it replaced.
    pub fn sessions_backup(&self) -> std::path::PathBuf {
        let path = self.sessions_json();
        path.with_file_name("sessions.json.format-1.bak")
    }
}

/// How far a proof's timestamp may be from the server's clock, either way, in seconds.
pub const PROOF_SKEW_SECONDS: u64 = 120;

/// What a proof signs: the method, the request path (as sent, up to any `?`), the
/// timestamp and the door-issued nonce, one per line after a fixed tag, the host's
/// [`Host::proof_domain`] (`gonk-proof-1` for gonk).
///
/// ```
/// use ikigai_identity::sessions::proof_message;
/// assert_eq!(proof_message("gonk-proof-1", "POST", "/k", 7, "n"), "gonk-proof-1\nPOST\n/k\n7\nn");
/// ```
pub fn proof_message(
    domain: &str,
    method: &str,
    target: &str,
    timestamp: u64,
    nonce: &str,
) -> String {
    format!("{domain}\n{method}\n{target}\n{timestamp}\n{nonce}")
}

/// The `proofKey` a sign-in body carries, checked to be a P-256 SEC1 point (base64url), or
/// `None` when the body has none (an older page, a socket caller).
pub(crate) fn proof_key_of(v: &Value) -> Result<Option<String>, IdentityError> {
    match v.get("proofKey") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let bytes = URL_SAFE_NO_PAD
                .decode(text.trim())
                .map_err(|_| IdentityError::Invalid("`proofKey` is not base64url".to_string()))?;
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| {
                IdentityError::Invalid("`proofKey` is not a P-256 public key".to_string())
            })?;
            Ok(Some(URL_SAFE_NO_PAD.encode(&bytes)))
        }
        Some(_) => Err(IdentityError::Invalid(
            "`proofKey` is not a string".to_string(),
        )),
    }
}

/// Whether `signature` (base64url P1363) by the SEC1 key `key` (base64url) signs `message`.
pub(crate) fn proof_verifies(key: &str, message: &str, signature: &str) -> bool {
    use p256::ecdsa::signature::Verifier;
    let (Ok(key), Ok(sig)) = (
        URL_SAFE_NO_PAD.decode(key),
        URL_SAFE_NO_PAD.decode(signature),
    ) else {
        return false;
    };
    let (Ok(key), Ok(sig)) = (
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&key),
        p256::ecdsa::Signature::from_slice(&sig),
    ) else {
        return false;
    };
    key.verify(message.as_bytes(), &sig).is_ok()
}

/// A session's non-secret name: the SHA-256 of its token, the key the table holds it under.
pub fn session_id(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// What a sign-in or sign-out line records: gonk's `Login` or `Logout` class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditClass {
    /// A session opened (gonk: `urn:iki:gonk:class:Login`).
    Login,
    /// Sessions ended (gonk: `urn:iki:gonk:class:Logout`).
    Logout,
}

/// One sign-in or sign-out line's fields, as gonk's `Passkeys::audit` builds them before it
/// hands them to its access log. Never a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord<'a> {
    /// Which class of line.
    pub class: AuditClass,
    /// The passkey resource's last segment: `login`, `logout`, `logout-all`, `session`. The
    /// line's resource is [`Host::passkey_iri`] of it (`urn:iki:gonk:passkey:<op>`).
    pub op: &'a str,
    /// `http`, or `cli` for a line read from `passkeys.log`.
    pub door: &'a str,
    /// `ok`, or the refusal's kind.
    pub outcome: &'a str,
    /// The principal: the PERSON the passkey names (ledger #4305), or the passkey's own IRI
    /// when it is no longer enrolled; `None` when the credential was not authenticated, which
    /// the host writes as its anonymous principal.
    pub principal: Option<String>,
    /// The credential id, [`encoded`]; `None` when there is none (gonk writes `-`). The host
    /// cuts it to its log's field limit.
    pub passkey: Option<String>,
    /// How many sessions the event opened or ended.
    pub sessions: usize,
    /// Why a session ended.
    pub why: Option<&'a str>,
}

/// Where sign-in and sign-out lines go (gonk: its access log). The host builds its own log
/// entry from each record.
///
/// ⚠ A line for a session `passkeys.log` ended is recorded while the session table is LOCKED.
/// So `record` must not call the [`SessionStore`] it is given to (that call never returns), and
/// must not panic (every later request would be refused until the host restarts). It returns
/// nothing: a sink that cannot write says so itself.
pub trait AuditSink: Send + Sync {
    /// Record one line. See the trait for what this may not do.
    fn record(&self, record: &AuditRecord<'_>);
}

/// What [`SessionStore::logout_session`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSignOut {
    /// How many sessions ended, of every passkey it reached.
    pub sessions: usize,
    /// `clients.json` could not be read, so the person's other passkeys could not be
    /// listed: only the sessions of the session's own passkey ended, and the others may still
    /// be signed in. gonk's HTTP answer says so as `"otherPasskeysUnchecked": true`.
    pub others_unchecked: bool,
}

/// gonk's `AuditLine`: what a caller says about one line, before the principal is resolved.
struct AuditLine<'a> {
    op: &'a str,
    door: &'a str,
    outcome: &'a str,
    credential: Option<&'a str>,
    authenticated: bool,
    sessions: usize,
    why: Option<&'a str>,
}

/// How stale the file's `last_seen` may be before a request writes it again. A restart can
/// only make the idle bound end a session this much SOONER, never later.
const SEEN_WRITE_SECONDS: u64 = 60;

/// A signed-in identity, as a page or the capability function sees it (gonk's `Identity`).
#[derive(Debug, Clone)]
pub struct Authenticated {
    /// The enrollment.
    pub enrolled: Passkey,
    /// The grant's scopes, resolved now: once the write bound has passed, only those that read
    /// and a store budget ([`split_past_write`]).
    pub scopes: Vec<String>,
    /// When the session ends at the latest (the absolute bound), in seconds since the epoch.
    /// It ends sooner if no request carries it for the idle bound.
    pub expires: u64,
    /// When the session's write lapses (the write bound), in seconds since the epoch: never
    /// later than `expires`.
    pub write_expires: u64,
    /// The grant's scopes the write bound took from `scopes`, which a fresh sign-in by the same
    /// passkey restores; empty before the write bound, and for a grant of reads and a store
    /// budget only.
    pub restore: Vec<String>,
}

impl Authenticated {
    /// The seconds of write this session has left at `now`: 0 once the write bound has passed,
    /// and for a session whose scopes change no state ([`split_past_write`] leaves nothing
    /// behind: a read-only grant, reads plus a store budget, or write lapsed).
    pub fn write_seconds(&self, now: u64) -> u64 {
        if split_past_write(&self.scopes).1.is_empty() {
            0
        } else {
            self.write_expires.saturating_sub(now)
        }
    }
}

/// Who a passkey request says is signed in: a session token a caller holds (the socket, a
/// test, an older page), or what the HTTP door derives from the HttpOnly cookie a page cannot
/// read — the request's own session, by its key, beside the principal.
#[derive(Clone, Copy, Debug)]
pub enum SignedIn<'a> {
    /// A session token.
    Token(&'a str),
    /// The capability's principal (a passkey or person IRI), if any, and no session key.
    /// ★ A principal says WHO, never WHICH session, so [`SessionStore::signed_in`] answers it
    /// with no session at all.
    Principal(Option<&'a str>),
    /// The HTTP door's request (ledger #4363): the key of the session its cookie names (the
    /// [`session_id`] of the token) and the principal the door stamped. It answers THAT
    /// session only, never another device's session of the same person; a key whose
    /// session's passkey the principal does not stand for answers nobody.
    Session {
        /// The session's key in the session table: the SHA-256 of its token, hex.
        key: &'a str,
        /// The capability's principal, if any.
        principal: Option<&'a str>,
    },
}

impl SignedIn<'_> {
    /// The principal this names, if it names one: the door's ([`SignedIn::Principal`],
    /// [`SignedIn::Session`]), never a token's.
    pub fn principal(&self) -> Option<&str> {
        match self {
            SignedIn::Token(_) => None,
            SignedIn::Principal(principal) | SignedIn::Session { principal, .. } => *principal,
        }
    }
}

/// `grants.json` as it is now, through `cache` (gonk's `Layout::current_grants`). No file is an
/// error: a passkey's grants cannot resolve without one.
fn current_grants(
    host: &Host,
    cache: &FileCache<BTreeMap<String, Vec<String>>>,
) -> Result<Arc<BTreeMap<String, Vec<String>>>, IdentityError> {
    cache
        .get(&host.grants_json(), |text| {
            parse_grants(text).map_err(|e| e.to_string())
        })
        .map_err(IdentityError::File)
}

/// The scopes a passkey holding `names` holds: the union of each grant's scopes, in
/// first-seen order, through the same resolution, read once. Fail-closed as each is: one grant
/// that does not resolve refuses the whole identity, never serves it the rest, so a grant
/// deleted from `grants.json` is noticed rather than silently narrowed around.
pub fn scopes_of_all(host: &Host, names: &[String]) -> Result<Vec<String>, IdentityError> {
    scopes_through(host, &FileCache::default(), names)
}

/// [`scopes_of_all`], reading `grants.json` through `cache`.
fn scopes_through(
    host: &Host,
    cache: &FileCache<BTreeMap<String, Vec<String>>>,
    names: &[String],
) -> Result<Vec<String>, IdentityError> {
    if names.is_empty() {
        return Err(IdentityError::NoGrantHeld);
    }
    let grants = current_grants(host, cache)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for name in names {
        for scope in scopes_for_grant(host, &grants, name)? {
            if seen.insert(scope.clone()) {
                out.push(scope);
            }
        }
    }
    Ok(out)
}

/// The most sessions held at once. ★ The bound REFUSES past it rather than evicting: an
/// evicted session would sign someone out with an error that names nothing. Only a passkey
/// can open a session, so no anonymous caller can fill it, and since
/// [`MAX_SESSIONS_PER_PASSKEY`] no single passkey can either. Challenges are NOT bounded by
/// it, because they are not held (ledger #2804): a challenge is SEALED.
pub const MAX_PENDING: usize = 256;

/// The most sessions one passkey holds at once. ★ Past it, a sign-in by that passkey ENDS its
/// own least recently used session (the oldest `last_seen`, then the oldest sign-in), so the
/// person signing in again is the only one signed out, on a device they used least recently.
pub const MAX_SESSIONS_PER_PASSKEY: usize = 16;

/// A ceremony's refusal, as gonk says it.
fn refused(why: impl Into<String>) -> IdentityError {
    IdentityError::Ceremony(why.into())
}

/// Why a passkey credential id cannot name its holder, or `None` when it can: its IRI must be
/// a principal a capability can carry.
pub fn principal_refusal(host: &Host, id: &str) -> Option<String> {
    let iri = host.passkey_iri(id);
    ikigai_core::Capability::scoped(Vec::<String>::new())
        .with_principal(&iri)
        .err()
        .map(|e| {
            format!(
                "this passkey's credential id ({} characters) is too long to name its holder \
                 ({e}); use another authenticator",
                id.len()
            )
        })
}

fn b64(text: &str, field: &str) -> Result<Vec<u8>, IdentityError> {
    URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| refused(format!("`{field}` is not base64url")))
}

/// A `navigator.credentials.get` answer that verified.
struct Verified {
    /// The passkey that signed, as the file held it when it was checked.
    enrolled: Passkey,
    /// The authenticator's signature counter.
    count: u32,
    /// The challenge it answered, not yet marked answered.
    challenge: String,
    /// When that challenge expires.
    expires: u64,
}

/// The most of `passkeys.log` one read takes, in bytes. A larger backlog is read over the next
/// requests, a whole line at a time, so a huge file costs a bounded read per request.
const LOG_READ_MAX: u64 = 1 << 20;

/// [`SessionStore::labels`], for a caller with a host and no store (gonk's `author_labels`).
pub fn author_labels(host: &Host) -> std::collections::BTreeMap<String, String> {
    let Ok(doc) = read_object(&host.clients_json()) else {
        return std::collections::BTreeMap::new();
    };
    let mut out: std::collections::BTreeMap<String, String> = parse_people(&doc)
        .unwrap_or_default()
        .into_iter()
        .map(|(id, p)| (host.person_iri(&id), p.label))
        .collect();
    for e in parse_passkeys(host, &doc).unwrap_or_default().into_values() {
        let label = out.get(&e.person).cloned().unwrap_or(e.label);
        out.entry(e.person.clone()).or_insert_with(|| label.clone());
        out.insert(host.passkey_iri(&e.credential_id), label);
    }
    out
}

impl Session {
    /// Why this session is over at `now`, or `None` while it is live.
    fn over(&self, now: u64, idle_seconds: u64) -> Option<&'static str> {
        if self.expires <= now {
            Some("expired")
        } else if self.last_seen.saturating_add(idle_seconds) <= now {
            Some("idle")
        } else {
            None
        }
    }
}

#[derive(Default)]
struct State {
    /// The key challenges are sealed under: drawn on the first challenge, never written down,
    /// so a restart voids every challenge outstanding.
    seal_key: Option<[u8; 32]>,
    /// Every challenge already answered, until it expires: what makes one single-use.
    answered: HashMap<String, u64>,
    /// Keyed by the SHA-256 of the token — the token itself is never held.
    sessions: HashMap<String, Session>,
    /// How many bytes of `passkeys.log` this server has read: the lines past it are news.
    log_seen: u64,
    /// The sessions or `log_seen` changed since `sessions.json` was last written.
    dirty: bool,
    /// The last write of `sessions.json` failed, or the file was there at start and could
    /// not be read and nothing has been written since (ledger #5514): what ended in memory, or
    /// was never restored, comes back if the server restarts before a write succeeds.
    unsaved: bool,
}

impl State {
    /// Delete every session of `credential_id`; how many there were.
    fn end_sessions(&mut self, credential_id: &str) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, s| s.credential_id != credential_id);
        let ended = before - self.sessions.len();
        self.dirty |= ended > 0;
        ended
    }

    /// The file's contents: every session, keyed by its token's hash, and the log offset.
    fn stored(&self, host: &Host) -> Value {
        let sessions: Map<String, Value> = self
            .sessions
            .iter()
            .map(|(hash, s)| {
                (
                    hash.clone(),
                    json!({
                        "principal": host.passkey_iri(&s.credential_id),
                        "grants": s.grants,
                        "issued": s.issued,
                        "last_seen": s.last_seen,
                        "expires": s.expires,
                        "proof_key": s.proof_key,
                    }),
                )
            })
            .collect();
        json!({
            "format": SESSIONS_FORMAT,
            "log_seen": self.log_seen,
            "sessions": sessions,
        })
    }
}

type Loaded = (HashMap<String, Session>, u64, bool);

/// Read `sessions.json`: its sessions not yet expired at `now`, and how far the server
/// that wrote it had read the log. `None` when there is no file (a first start) or it cannot
/// be read as one this server wrote — then no session is restored, the safe direction.
fn load_sessions(host: &Host, now: u64) -> Option<Loaded> {
    let prefix = &host.log_prefix;
    let path = host.sessions_json();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!(
                "{prefix} reading {}: {e}; no session restored",
                path.display()
            );
            return None;
        }
    };
    let doc: Value = match serde_json::from_str(&text) {
        Ok(doc) => doc,
        Err(e) => {
            eprintln!(
                "{prefix} {} is not JSON ({e}); no session restored",
                path.display()
            );
            return None;
        }
    };
    let format = doc.get("format").and_then(Value::as_u64);
    if format != Some(SESSIONS_FORMAT) && format != Some(OLDER_SESSIONS_FORMAT) {
        eprintln!(
            "{prefix} {} is not format {SESSIONS_FORMAT}; no session restored",
            path.display()
        );
        return None;
    }
    // ★ Ledger #4543: a file an older host wrote has no `proof_key`. It is kept as it was
    // (once: a backup already there is an earlier run's and stays), and the caller rewrites it
    // as format 2, atomically ([`write_private`]); its sessions read and write nothing until
    // their passkey re-asserts. A format-2 file is never backed up again: idempotent.
    let older = format == Some(OLDER_SESSIONS_FORMAT);
    if older {
        let backup = host.sessions_backup();
        let kept = backup.exists() || write_private(&backup, &text).is_ok();
        if !kept {
            eprintln!(
                "{prefix} {} could not be backed up to {}; no session restored",
                path.display(),
                backup.display()
            );
            return None;
        }
        eprintln!(
            "{prefix} {} migrated to format {SESSIONS_FORMAT} (backup {}): its sessions \
             read, and write again once their passkey re-asserts",
            path.display(),
            backup.display()
        );
    }
    let log_seen = doc.get("log_seen").and_then(Value::as_u64).unwrap_or(0);
    let mut sessions = HashMap::new();
    let mut dropped = older;
    for (hash, entry) in doc
        .get("sessions")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let field = |name: &str| entry.get(name).and_then(Value::as_u64);
        let credential = entry
            .get("principal")
            .and_then(Value::as_str)
            .and_then(|p| host.passkey_credential(p));
        // `grants` as this server writes it; `grant`, one name, as servers before ledger #3388 did.
        let grants = match (entry.get("grants"), entry.get("grant")) {
            (Some(Value::Array(names)), _) => names
                .iter()
                .map(|n| n.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .filter(|names| !names.is_empty()),
            (None, Some(Value::String(name))) => Some(vec![name.clone()]),
            _ => None,
        };
        let well_formed = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        match (
            well_formed,
            credential,
            grants,
            field("issued"),
            field("last_seen"),
            field("expires"),
        ) {
            (
                true,
                Some(credential),
                Some(grants),
                Some(issued),
                Some(last_seen),
                Some(expires),
            ) if expires > now && expires.saturating_sub(issued) <= READ_ONLY_SESSION_SECONDS => {
                sessions.insert(
                    hash.clone(),
                    Session {
                        credential_id: credential.to_string(),
                        grants,
                        issued,
                        expires,
                        last_seen,
                        stored_seen: last_seen,
                        // A key that is not a P-256 point binds nothing: the session reads.
                        proof_key: entry
                            .get("proof_key")
                            .and_then(Value::as_str)
                            .filter(|key| {
                                URL_SAFE_NO_PAD.decode(key).ok().is_some_and(|bytes| {
                                    p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).is_ok()
                                })
                            })
                            .map(str::to_string),
                    },
                );
            }
            _ => dropped = true,
        }
    }
    Some((sessions, log_seen, dropped))
}

/// A host's passkey sessions, and the ceremonies that open them: gonk's `Passkeys`.
///
/// ★ Open ONE per state directory, and keep it for as long as the host runs (see the
/// [module](self) for what a second one does).
pub struct SessionStore {
    host: Host,
    state: Mutex<State>,
    /// `clients.json` and `grants.json` as last parsed. Every request reads both, so each is
    /// parsed again only when the file changed; a file that cannot be read is an error, never
    /// the parse before it.
    passkeys_cache: FileCache<BTreeMap<String, Passkey>>,
    grants_cache: FileCache<BTreeMap<String, Vec<String>>>,
}

impl SessionStore {
    /// The sessions `sessions.json` keeps that have not expired at `now`, a format-1 file
    /// backed up and rewritten as format 2, then `passkeys.log` read from where they stop.
    ///
    /// With no `sessions.json`, lines already in `passkeys.log` are history: no session
    /// existed when they were written, so this server reads only what is appended after it
    /// starts. With one, it reads from where the server that wrote it stopped. (A log now
    /// shorter than that was replaced, and is read from its start, which can only end
    /// sessions.)
    ///
    /// First, as gonk's `Passkeys::with_random` does, enrollments from before people get theirs
    /// ([`migrate`], ledger #4305). A file that cannot migrate is read as it is and reported
    /// on stderr.
    ///
    /// The sessions this ends are not recorded through [`Host::audit`], as gonk's are not: it
    /// attaches its log once this has run.
    pub fn open(mut host: Host, now: u64) -> SessionStore {
        let audit = host.audit.take();
        match migrate(&host) {
            Ok(done) => {
                if let Some(line) = migration_line(&host, &done) {
                    eprintln!("{line}");
                }
            }
            Err(e) => eprintln!(
                "{} passkeys were not given people: {e}",
                host.log_prefix_short
            ),
        }
        let log_len = std::fs::metadata(host.passkeys_log())
            .map(|m| m.len())
            .unwrap_or(0);
        let state = match load_sessions(&host, now) {
            Some((sessions, log_seen, dropped)) => State {
                sessions,
                log_seen: if log_seen > log_len { 0 } else { log_seen },
                dirty: dropped,
                ..State::default()
            },
            None => State {
                log_seen: log_len,
                unsaved: host.sessions_json().try_exists().unwrap_or(true),
                ..State::default()
            },
        };
        let mut store = SessionStore {
            host,
            state: Mutex::new(state),
            passkeys_cache: FileCache::default(),
            grants_cache: FileCache::default(),
        };
        if let Ok(mut state) = store.state.lock() {
            store.read_log(&mut state);
            store.save(&mut state);
        }
        store.host.audit = audit;
        store
    }

    /// `clients.json`'s passkeys as they are now (gonk's `Layout::current_passkeys`). No file
    /// is no passkey, so a request ends the sessions it finds.
    fn current_passkeys(&self) -> Result<Arc<BTreeMap<String, Passkey>>, IdentityError> {
        Ok(self
            .passkeys_cache
            .get_optional(&self.host.clients_json(), |text| {
                let doc =
                    serde_json::from_str(text).map_err(|e| format!("not a JSON object: {e}"))?;
                parse_passkeys(&self.host, &doc)
            })
            .map_err(IdentityError::File)?
            .unwrap_or_default())
    }

    /// `grants.json` as it is now: [`current_grants`].
    fn current_grants(&self) -> Result<Arc<BTreeMap<String, Vec<String>>>, IdentityError> {
        current_grants(&self.host, &self.grants_cache)
    }

    /// Record one sign-in or sign-out line through [`Host::audit`], if the host has one:
    /// `class`, the op, the door, the outcome, the principal, the credential's `passkey`, how
    /// many `sessions`, and for a logout `why`. Never a token.
    fn audit(&self, class: AuditClass, line: AuditLine<'_>) {
        let Some(sink) = &self.host.audit else {
            return;
        };
        let passkey = line.credential.map(encoded);
        // The principal is named only once the credential is authenticated: a refused sign-in
        // names the credential it CLAIMED, and nobody. It is built from the whole id, never
        // the cut `passkey` column (ledger #3414).
        // ★ The PERSON the passkey names (ledger #4305), as the door stamps it; a passkey
        // no longer enrolled is named by its own IRI.
        let principal = match line.credential {
            Some(id) if line.authenticated => Some(
                self.current_passkeys()
                    .ok()
                    .and_then(|enrolled| enrolled.get(id).map(|e| e.person.clone()))
                    .unwrap_or_else(|| self.host.passkey_iri(id)),
            ),
            _ => None,
        };
        sink.record(&AuditRecord {
            class,
            op: line.op,
            door: line.door,
            outcome: line.outcome,
            principal,
            passkey,
            sessions: line.sessions,
            why: line.why,
        });
    }

    /// Read what was appended to `passkeys.log` since the last read, and end every session of
    /// a credential a revoke or sessions-ended line names. A file shorter than what was read
    /// was replaced or cut: it is read again from the start, which can only end sessions.
    fn read_log(&self, state: &mut State) {
        use std::io::{Read, Seek, SeekFrom};
        let path = self.host.passkeys_log();
        let Ok(len) = std::fs::metadata(&path).map(|m| m.len()) else {
            state.log_seen = 0;
            return;
        };
        if len < state.log_seen {
            state.log_seen = 0;
            state.dirty = true;
        }
        if len == state.log_seen {
            return;
        }
        let Ok(mut file) = std::fs::File::open(&path) else {
            return;
        };
        let mut bytes = Vec::new();
        if file.seek(SeekFrom::Start(state.log_seen)).is_err()
            || file
                .take((len - state.log_seen).min(LOG_READ_MAX))
                .read_to_end(&mut bytes)
                .is_err()
        {
            return;
        }
        // Whole lines only: a line still being written is read next time. A read that is all
        // one unended line is no line this server writes, and is stepped over.
        let Some(end) = bytes.iter().rposition(|&b| b == b'\n') else {
            if bytes.len() as u64 == LOG_READ_MAX {
                state.log_seen += LOG_READ_MAX;
                state.dirty = true;
            }
            return;
        };
        let revoked = self.host.log_class(LogClass::Revoked);
        let sessions_ended = self.host.log_class(LogClass::SessionsEnded);
        let whole = &bytes[..=end];
        for line in String::from_utf8_lossy(whole).lines() {
            let mut fields = line.split(' ');
            let (Some(_at), Some(class), Some(iri)) = (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let why = if class == revoked {
                "revoked"
            } else if class == sessions_ended {
                "logout-all"
            } else {
                continue;
            };
            if let Some(credential) = self.host.passkey_credential(iri) {
                let ended = state.end_sessions(credential);
                self.audit(
                    AuditClass::Logout,
                    AuditLine {
                        op: "session",
                        door: "cli",
                        outcome: "ok",
                        credential: Some(credential),
                        authenticated: true,
                        sessions: ended,
                        why: Some(why),
                    },
                );
            }
        }
        state.log_seen += whole.len() as u64;
        state.dirty = true;
    }

    /// End a session. Unknown tokens are not an error: signing out twice is still signed out.
    /// Records one logout line, `sessions` 0 for a token that named none.
    pub fn logout(&self, token: &str) {
        let ended = self.state.lock().ok().and_then(|mut state| {
            let ended = state.sessions.remove(&sha256_hex(token.as_bytes()));
            state.dirty |= ended.is_some();
            self.save(&mut state);
            ended
        });
        self.audit(
            AuditClass::Logout,
            AuditLine {
                op: "logout",
                door: "http",
                outcome: "ok",
                credential: ended.as_ref().map(|s| s.credential_id.as_str()),
                authenticated: true,
                sessions: usize::from(ended.is_some()),
                why: Some("logout"),
            },
        );
    }

    /// End every session of the passkey whose session is stored under `key` (the SHA-256 of
    /// its token, [`session_id`]), and of every other passkey of the same person when
    /// `clients.json` names them — the sign-out the HTTP door asks for when the cookie
    /// resolves to nobody (ledger #5426). `op` names the step in the logout lines, one per
    /// passkey.
    ///
    /// `Ok(None)` when `key` names no session (it ended already, or never was): signing out
    /// twice is still signed out, and nothing is written. With `clients.json` unreadable the
    /// person's other passkeys cannot be listed, so only this passkey's sessions end and the
    /// answer says so ([`SessionSignOut::others_unchecked`]). `Err` only when the session table
    /// cannot be reached at all, and then nothing ended. A full disk is not one: the sessions
    /// end in memory, `save` says so on stderr, and [`SessionStore::sessions_unsaved`] says so
    /// to the caller (ledger #5514).
    pub fn logout_session(
        &self,
        key: &str,
        op: &'static str,
    ) -> Result<Option<SessionSignOut>, IdentityError> {
        let credential = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| IdentityError::SessionTablePoisoned)?;
            self.read_log(&mut state);
            match state.sessions.get(key) {
                Some(session) => session.credential_id.clone(),
                None => return Ok(None),
            }
        };
        let (credentials, others_unchecked) = match self.current_passkeys() {
            Ok(enrolled) => match enrolled.get(&credential) {
                Some(this) => (
                    enrolled
                        .values()
                        .filter(|e| e.person == this.person)
                        .map(|e| e.credential_id.clone())
                        .collect(),
                    false,
                ),
                None => (vec![credential], false),
            },
            Err(_) => (vec![credential], true),
        };
        let ended: Vec<usize> = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| IdentityError::SessionTablePoisoned)?;
            let ended = credentials.iter().map(|c| state.end_sessions(c)).collect();
            self.save(&mut state);
            ended
        };
        for (credential, &sessions) in credentials.iter().zip(&ended) {
            self.audit(
                AuditClass::Logout,
                AuditLine {
                    op,
                    door: "http",
                    outcome: "ok",
                    credential: Some(credential),
                    authenticated: true,
                    sessions,
                    why: Some(op),
                },
            );
        }
        Ok(Some(SessionSignOut {
            sessions: ended.iter().sum(),
            others_unchecked,
        }))
    }

    /// End EVERY session of the passkey `credential_id` — what signing out does now that the
    /// page cannot read its own token (the cookie is HttpOnly), so it cannot name the one
    /// session to end. Returns how many ended; records one logout line.
    pub fn logout_credential(&self, credential_id: &str, op: &'static str) -> usize {
        let ended = self
            .state
            .lock()
            .map(|mut state| {
                let ended = state.end_sessions(credential_id);
                self.save(&mut state);
                ended
            })
            .unwrap_or(0);
        self.audit(
            AuditClass::Logout,
            AuditLine {
                op,
                door: "http",
                outcome: "ok",
                credential: Some(credential_id),
                authenticated: true,
                sessions: ended,
                why: Some(op),
            },
        );
        ended
    }

    /// End EVERY session of the passkey `token` signs in as, this one included — "sign out
    /// everywhere" (ledger #1824). Returns how many ended; `None` when `token` is no live
    /// session, which ends nothing (a stranger's token names nobody to sign out).
    pub fn logout_all(&self, token: &str, now: u64) -> Option<usize> {
        let who = self.authenticate(token, now)?;
        let credential = who.enrolled.credential_id;
        let ended = {
            let mut state = self.state.lock().ok()?;
            let ended = state.end_sessions(&credential);
            self.save(&mut state);
            ended
        };
        self.audit(
            AuditClass::Logout,
            AuditLine {
                op: "logout-all",
                door: "http",
                outcome: "ok",
                credential: Some(&credential),
                authenticated: true,
                sessions: ended,
                why: Some("logout-all"),
            },
        );
        Some(ended)
    }

    /// The identity [`SignedIn`] names, re-resolved now. Only the one session it names has
    /// its idle clock restarted.
    pub fn signed_in(&self, who: SignedIn<'_>, now: u64) -> Option<Authenticated> {
        match who {
            SignedIn::Token(token) => self.authenticate(token, now),
            // ★ A principal alone names no session ([`SignedIn::Principal`]).
            SignedIn::Principal(_) => None,
            SignedIn::Session { key, principal } => {
                let credentials = principal.map(|p| self.credentials_of(p));
                let credential = self.session_credential(key)?;
                // The door stamped the principal from the same cookie, so they agree; if they
                // ever did not, the request names nobody rather than a session it is not.
                if credentials.is_some_and(|c| !c.contains(&credential)) {
                    return None;
                }
                self.authenticate_key(key.to_string(), now)
            }
        }
    }

    /// The identity behind a session token, re-resolved NOW (gonk's `Passkeys::identity`): a
    /// session whose passkey was removed from `clients.json`, or whose grant no longer
    /// resolves, is no identity.
    ///
    /// ★ A session past either bound, or whose credential is not enrolled, is DELETED here,
    /// not just refused, and so is every other session of a credential that is not enrolled:
    /// nothing done to the files afterwards can bring one back. (A grant that no longer
    /// resolves only refuses: a grant is authority, re-read on every request, and a session
    /// holds authentication only.) A live session's idle clock restarts.
    ///
    /// The order is gonk's `identity_at`: the log tail; the end of a session past its idle
    /// bound or stored end; the end of an unenrolled passkey's sessions; the grant's
    /// resolution; the end past the absolute end the grant's lifetime gives; last the idle
    /// clock.
    ///
    /// ★ [`Authenticated::scopes`] is not yet what the request may do: the host puts it through
    /// [`SessionStore::gate`]. `None` is every reason there is no identity, an unreadable
    /// `clients.json` included (which ends nothing), so a host does not clear the cookie on it.
    pub fn authenticate(&self, token: &str, now: u64) -> Option<Authenticated> {
        self.authenticate_key(sha256_hex(token.as_bytes()), now)
    }

    /// gonk's `identity_at`.
    fn authenticate_key(&self, key: String, now: u64) -> Option<Authenticated> {
        let bounds = self.host.bounds;
        let (credential_id, issued, expires) = {
            let mut state = self.state.lock().ok()?;
            self.read_log(&mut state);
            let Some(session) = state.sessions.get(&key) else {
                self.save(&mut state);
                return None;
            };
            if let Some(why) = session.over(now, bounds.idle_seconds()) {
                let ended = state.sessions.remove(&key);
                state.dirty = true;
                self.save(&mut state);
                drop(state);
                self.audit(
                    AuditClass::Logout,
                    AuditLine {
                        op: "session",
                        door: "http",
                        outcome: "ok",
                        credential: ended.as_ref().map(|s| s.credential_id.as_str()),
                        authenticated: true,
                        sessions: 1,
                        why: Some(why),
                    },
                );
                return None;
            }
            let found = (
                session.credential_id.clone(),
                session.issued,
                session.expires,
            );
            self.save(&mut state);
            found
        };
        let Some(enrolled) = self.current_passkeys().ok()?.get(&credential_id).cloned() else {
            let ended = {
                let mut state = self.state.lock().ok()?;
                let ended = state.end_sessions(&credential_id);
                self.save(&mut state);
                ended
            };
            self.audit(
                AuditClass::Logout,
                AuditLine {
                    op: "session",
                    door: "http",
                    outcome: "ok",
                    credential: Some(&credential_id),
                    authenticated: true,
                    sessions: ended,
                    why: Some("unenrolled"),
                },
            );
            return None;
        };
        let scopes = scopes_through(&self.host, &self.grants_cache, &enrolled.grants).ok()?;
        // ★ The grant is re-read NOW, and so are both bounds: past the write bound only the
        // read scopes (ledger #3815) and a store budget (ledger #4810) are left, and a grant
        // with no read scope ends there.
        let expires = expires.min(issued.saturating_add(bounds.lifetime(&scopes)));
        let write_expires = expires.min(issued.saturating_add(bounds.write_seconds()));
        let (scopes, restore) = if write_expires <= now {
            split_past_write(&scopes)
        } else {
            (scopes, Vec::new())
        };
        {
            let mut state = self.state.lock().ok()?;
            if expires <= now {
                let ended = state.sessions.remove(&key);
                state.dirty |= ended.is_some();
                self.save(&mut state);
                drop(state);
                if ended.is_some() {
                    self.audit(
                        AuditClass::Logout,
                        AuditLine {
                            op: "session",
                            door: "http",
                            outcome: "ok",
                            credential: Some(&credential_id),
                            authenticated: true,
                            sessions: 1,
                            why: Some("expired"),
                        },
                    );
                }
                return None;
            }
            // Gone if it ended while this request was reading the files: no identity then.
            let session = state.sessions.get_mut(&key)?;
            session.last_seen = session.last_seen.max(now);
            if session.last_seen >= session.stored_seen.saturating_add(SEEN_WRITE_SECONDS) {
                state.dirty = true;
                self.save(&mut state);
            }
        }
        Some(Authenticated {
            enrolled,
            scopes,
            expires,
            write_expires,
            restore,
        })
    }

    /// Finish a registration at `site`, the listener the ceremony ran at: its origin is the
    /// one accepted, and the passkey records its relying party (ledger #4367). The body is the
    /// page's JSON: `{challenge, invite, id, publicKey, clientDataJSON, label?}` (byte fields
    /// base64url).
    pub fn register(&self, site: &Site, body: &[u8], now: u64) -> Result<Passkey, IdentityError> {
        let v: Value =
            serde_json::from_slice(body).map_err(|e| refused(format!("not JSON: {e}")))?;
        let text = |name: &str| {
            v.get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| refused(format!("`{name}` is missing")))
        };
        let challenge = text("challenge")?;
        let expires = self.check_challenge(&challenge, Purpose::Register, now)?;
        let client_data = b64(&text("clientDataJSON")?, "clientDataJSON")?;
        self.check_client_data(site, &client_data, "webauthn.create", &challenge)?;
        let id = text("id")?;
        if let Some(why) = principal_refusal(&self.host, &id) {
            return Err(refused(why));
        }
        let key = b64(&text("publicKey")?, "publicKey")?;
        // Parsing is the check that this is an ES256 key this server can verify against.
        RegisteredCredential::from_spki_der(b64(&id, "id")?, &key, 0).map_err(|e| {
            refused(format!(
                "{e} — this server verifies ES256 (P-256) passkeys only"
            ))
        })?;
        let invite = text("invite")?;
        let lock = self.host.lock_clients()?;
        // ★ The invite is checked BEFORE anything about the passkeys enrolled (ledger #5398):
        // checked after the label, a made-up invite told a taken label ("already labeled")
        // from a free one ("not valid"), so anyone could test whether a named person has a
        // passkey here. Reading the invite spends nothing.
        let invited = invite_grant(&self.host, &invite)?;
        let enrolled = read_passkeys(&self.host)?;
        if enrolled.contains_key(&id) {
            return Err(refused("this credential is already enrolled"));
        }
        // No label falls back to the invite's grant, so that is the label checked.
        let label = match v
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            Some(label) => label.to_string(),
            None => invited,
        };
        // Under the clients lock, so two enrollments racing for one label cannot both pass.
        refuse_taken_label(&enrolled, &label)?;
        // The invite is redeemed LAST, after everything that could refuse the credential:
        // a malformed key or a taken label must not burn a single-use code.
        // ★ An invite made for a person (ledger #4305) binds this passkey to that person, who
        // must still be there, and it holds that person's grants from its first request.
        let person = match invite_person_of(&self.host, &invite)? {
            Some(iri) => Some(resolve_person(&self.host, &iri)?),
            None => None,
        };
        let grant = redeem(&self.host, &invite, now)?;
        scopes_for_grant(&self.host, &*self.current_grants()?, &grant)?;
        // Answered only now that an invite was spent on it ([`MAX_PENDING`]).
        self.answer_challenge(&challenge, expires, now)?;
        let (person, grants) = match person {
            Some((iri, who)) => (iri, who.grants),
            None => (
                self.host.person_iri(new_person_id(&self.host)?.as_str()),
                vec![grant],
            ),
        };
        let entry = Passkey {
            credential_id: id,
            person,
            rp_id: site.rp_id.clone(),
            grants,
            label,
            public_key: URL_SAFE_NO_PAD.encode(&key),
            sign_count: 0,
        };
        write_passkey(&self.host, &lock, &entry)?;
        Ok(entry)
    }

    /// Finish a login at `site`: only a passkey registered at its relying party signs in. The
    /// body: `{challenge, id, authenticatorData, clientDataJSON, signature, proofKey?}`.
    /// Returns the session token (the only copy) and the identity.
    ///
    /// Records one login line either way: `outcome` `ok` naming the passkey, or `denied`
    /// naming the credential the body claimed and no principal.
    pub fn login(
        &self,
        site: &Site,
        body: &[u8],
        now: u64,
    ) -> Result<(String, Authenticated), IdentityError> {
        let answer = self.sign_in(site, body, now);
        let claimed = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string));
        self.audit(
            AuditClass::Login,
            AuditLine {
                op: "login",
                door: "http",
                outcome: if answer.is_ok() { "ok" } else { "denied" },
                credential: claimed.as_deref(),
                authenticated: answer.is_ok(),
                sessions: usize::from(answer.is_ok()),
                why: None,
            },
        );
        answer
    }

    fn sign_in(
        &self,
        site: &Site,
        body: &[u8],
        now: u64,
    ) -> Result<(String, Authenticated), IdentityError> {
        let v: Value =
            serde_json::from_slice(body).map_err(|e| refused(format!("not JSON: {e}")))?;
        let proof_key = proof_key_of(&v)?;
        let verified = self.verify_assertion(site, &v, Purpose::Login, now)?;
        // Answered only now that a passkey signed it ([`MAX_PENDING`]).
        self.answer_challenge(&verified.challenge, verified.expires, now)?;
        // ★ Decided again under the lock, against the file as it is NOW: a `passkey revoke`
        // (or a re-enrolment under another key) may have landed while this was verifying, and
        // writing the entry read before it back would undo it (ledger #2776). So the entry
        // written is the one read now, under the same key: a grant added or removed meanwhile
        // (ledger #3388) stands, and this session opens with it.
        let lock = self.host.lock_clients()?;
        let mut enrolled = read_passkeys(&self.host)?
            .remove(&verified.enrolled.credential_id)
            .filter(|now| now.public_key == verified.enrolled.public_key)
            .ok_or_else(|| refused("this passkey is not enrolled on this server"))?;
        if verified.count > enrolled.sign_count {
            enrolled.sign_count = verified.count;
            write_passkey(&self.host, &lock, &enrolled)?;
        }
        drop(lock);
        self.open_session(enrolled, "login", proof_key, now)
    }

    /// Check a `navigator.credentials.get` answer in `v` (`{challenge, id, authenticatorData,
    /// clientDataJSON, signature}`) against the enrolled key: the challenge sealed here for
    /// `purpose`, this origin and RP ID, user verification REQUIRED. Answers nothing and writes
    /// nothing: the caller marks the challenge answered once it acts on it.
    fn verify_assertion(
        &self,
        site: &Site,
        v: &Value,
        purpose: Purpose,
        now: u64,
    ) -> Result<Verified, IdentityError> {
        let text = |name: &str| {
            v.get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| refused(format!("`{name}` is missing")))
        };
        let challenge = text("challenge")?;
        let expires = self.check_challenge(&challenge, purpose, now)?;
        let id = text("id")?;
        let enrolled = read_passkeys(&self.host)?
            .remove(&id)
            .ok_or_else(|| refused("this passkey is not enrolled on this server"))?;
        refuse_other_rp(&enrolled, &site.rp_id)?;
        let credential = RegisteredCredential::from_spki_der(
            b64(&id, "id")?,
            &b64(&enrolled.public_key, "public_key")?,
            enrolled.sign_count,
        )
        .map_err(|e| refused(e.to_string()))?;
        let (auth, client, signature) = (
            b64(&text("authenticatorData")?, "authenticatorData")?,
            b64(&text("clientDataJSON")?, "clientDataJSON")?,
            b64(&text("signature")?, "signature")?,
        );
        let count = ikigai_passkey::verify(
            &credential,
            &Assertion {
                credential_id: &credential.id,
                authenticator_data: &auth,
                client_data_json: &client,
                signature: &signature,
            },
            &Policy {
                rp_id: &site.rp_id,
                origin: &site.origin,
                challenge_b64url: &challenge,
                require_user_verified: true,
            },
        )
        // One refusal on the wire; the precise reason is in the error the caller logs.
        .map_err(|e| refused(format!("the passkey assertion was refused ({e})")))?;
        Ok(Verified {
            enrolled,
            count,
            challenge,
            expires,
        })
    }

    /// Open a session for `enrolled`, as its grants resolve now: the token (the only copy) and
    /// the identity. `op` is the operation that opens it (`login`, `add-grant`, `reassert`),
    /// named in the line for any session it ends to stay within
    /// [`MAX_SESSIONS_PER_PASSKEY`].
    ///
    /// ★ Not a copy (ledger #5517): a token drawn as all zeros is refused.
    fn open_session(
        &self,
        enrolled: Passkey,
        op: &'static str,
        proof_key: Option<String>,
        now: u64,
    ) -> Result<(String, Authenticated), IdentityError> {
        let bounds = self.host.bounds;
        let scopes = scopes_through(&self.host, &self.grants_cache, &enrolled.grants)?;
        let token = crate::files::random_b64(&self.host, 32)?;
        let expires = now + bounds.lifetime(&scopes);
        let write_expires = expires.min(now + bounds.write_seconds());
        let mut state = self
            .state
            .lock()
            .map_err(|_| IdentityError::StatePoisoned)?;
        // ★ Before the new session exists: a revocation already in the log ends the OLD
        // sessions of this credential, never the one this sign-in opens.
        self.read_log(&mut state);
        let idle = bounds.idle_seconds();
        let before = state.sessions.len();
        state.sessions.retain(|_, s| s.over(now, idle).is_none());
        state.dirty |= state.sessions.len() != before;
        // ★ This passkey's own least recently used sessions (oldest `last_seen`, then oldest
        // sign-in) make room for this one ([`MAX_SESSIONS_PER_PASSKEY`]); every other passkey's
        // are untouched. A table an older release wrote with more than the bound shrinks here,
        // at this passkey's next sign-in.
        let mut own: Vec<(u64, u64, String)> = state
            .sessions
            .iter()
            .filter(|(_, s)| s.credential_id == enrolled.credential_id)
            .map(|(key, s)| (s.last_seen, s.issued, key.clone()))
            .collect();
        let surplus = (own.len() + 1).saturating_sub(MAX_SESSIONS_PER_PASSKEY);
        let mut replaced = 0;
        if surplus > 0 {
            own.sort_unstable();
            for (_, _, key) in own.into_iter().take(surplus) {
                replaced += usize::from(state.sessions.remove(&key).is_some());
            }
            state.dirty = true;
        }
        if state.sessions.len() >= MAX_PENDING {
            self.save(&mut state);
            drop(state);
            self.log_replaced(&enrolled.credential_id, op, replaced);
            return Err(refused(format!("{MAX_PENDING} sessions are already open")));
        }
        state.sessions.insert(
            sha256_hex(token.as_bytes()),
            Session {
                credential_id: enrolled.credential_id.clone(),
                grants: enrolled.grants.clone(),
                issued: now,
                expires,
                last_seen: now,
                stored_seen: now,
                proof_key,
            },
        );
        state.dirty = true;
        self.save(&mut state);
        drop(state);
        self.log_replaced(&enrolled.credential_id, op, replaced);
        Ok((
            token,
            Authenticated {
                enrolled,
                scopes,
                expires,
                write_expires,
                restore: Vec::new(),
            },
        ))
    }

    /// The logout line for the `replaced` sessions of `credential_id` that `op` ended to stay
    /// within [`MAX_SESSIONS_PER_PASSKEY`]; none when it ended none.
    fn log_replaced(&self, credential_id: &str, op: &'static str, replaced: usize) {
        if replaced == 0 {
            return;
        }
        self.audit(
            AuditClass::Logout,
            AuditLine {
                op,
                door: "http",
                outcome: "ok",
                credential: Some(credential_id),
                authenticated: true,
                sessions: replaced,
                why: Some("session-bound"),
            },
        );
    }

    fn check_client_data(
        &self,
        site: &Site,
        bytes: &[u8],
        kind: &str,
        challenge: &str,
    ) -> Result<(), IdentityError> {
        let v: Value =
            serde_json::from_slice(bytes).map_err(|_| refused("clientDataJSON is not JSON"))?;
        let field = |name: &str| v.get(name).and_then(Value::as_str).unwrap_or_default();
        if field("type") != kind {
            return Err(refused(format!(
                "clientDataJSON is not a `{kind}` ceremony"
            )));
        }
        if field("origin") != site.origin {
            return Err(refused(format!(
                "the ceremony ran at `{}`, and this page accepts only `{}` — open the page \
                 through `localhost` (or the configured `{}http.public_origin`), not an IP \
                 address",
                field("origin"),
                site.origin,
                self.host.config_prefix
            )));
        }
        if field("challenge") != challenge {
            return Err(refused("clientDataJSON answers a different challenge"));
        }
        Ok(())
    }

    /// Refuse `label` if an enrolled passkey already has it — what `register-options` asks
    /// when the page names its label with a valid invite (ledger #5398: never without one, so
    /// the door is no test of who has a passkey), so a taken one is refused BEFORE the
    /// authenticator mints a credential that could then never be enrolled.
    /// [`SessionStore::register`] checks again under the clients lock; this early answer is
    /// only a courtesy.
    pub fn check_label(&self, label: &str) -> Result<(), IdentityError> {
        let label = label.trim();
        if label.is_empty() {
            return Ok(());
        }
        refuse_taken_label(&read_passkeys(&self.host)?, label)
    }

    /// The grant `invite` would enroll a passkey under, spending nothing — what
    /// `register-options` answers when the page names its invite (ledger #3387). An invite
    /// never issued or already used is refused here, before the authenticator mints a
    /// credential [`SessionStore::register`] would refuse.
    pub fn invite_grant(&self, invite: &str) -> Result<String, IdentityError> {
        invite_grant(&self.host, invite)
    }

    /// How many passkeys are enrolled (for the banner). An unreadable file counts as none
    /// here; every use that matters re-reads and fails loud.
    pub fn enrolled_count(&self) -> usize {
        read_passkeys(&self.host).map(|m| m.len()).unwrap_or(0)
    }

    /// Whether this host has no passkey at all, so no sign-in can succeed yet: what a page says
    /// beside its sign-in button (ledger #1847). ★ Unlike
    /// [`SessionStore::enrolled_count`], an unreadable file is NOT "none": a page must not tell
    /// a person with passkeys to go and make one because a read failed.
    pub fn none_enrolled(&self) -> bool {
        read_passkeys(&self.host).is_ok_and(|enrolled| enrolled.is_empty())
    }

    /// The CURRENT label of every author IRI this host names, keyed by the IRI: each person
    /// IRI and each enrolled passkey IRI, both as their PERSON's label (ledger #4305). An
    /// unreadable file is an empty map here, and a caller falls back to the IRI's tail.
    pub fn labels(&self) -> std::collections::BTreeMap<String, String> {
        author_labels(&self.host)
    }

    /// What redeeming `invite` while signed in as `signed_in` would add, spending nothing:
    /// the grant, and the credential id of the passkey that session signs in with (so the
    /// page can ask the authenticator for that passkey only).
    pub fn add_grant_preview(
        &self,
        signed_in: SignedIn<'_>,
        invite: &str,
        now: u64,
    ) -> Result<(String, String), IdentityError> {
        let who = self.signed_in(signed_in, now).ok_or_else(|| {
            refused(
                "you are not signed in — sign in first, or create a new passkey with the invite",
            )
        })?;
        refuse_person_invite(&self.host, invite)?;
        let grant = invite_grant(&self.host, invite)?;
        refuse_held(&who.enrolled, &grant)?;
        Ok((grant, who.enrolled.credential_id))
    }

    /// Redeem an invite while signed in by ADDING its grant to the signed-in PERSON (ledger
    /// #3388, ledger #4305), instead of enrolling a new passkey, at `site`, the listener the
    /// assertion ran at. The body: `{session?, invite, challenge, id, authenticatorData,
    /// clientDataJSON, signature}`, the last five a FRESH `navigator.credentials.get` answer to
    /// an [`Purpose::AddGrant`] challenge; a body with no `session` is signed in as `door`
    /// says. Returns a new session token (the only copy), the identity as it is now, and the
    /// grant added.
    ///
    /// ★ **A session alone is not enough.** The assertion must be signed, with user
    /// verification, by a passkey of the same PERSON as the one the session signs in with.
    ///
    /// ★ **The person widens, and only the person.** The grant is appended to the PERSON's
    /// list in `clients.json`; no grant in `grants.json` is edited.
    ///
    /// ★ **The sessions are ended and re-established**: every session of every passkey of the
    /// person is DELETED before the wider grant is written (ledger #3413), and one new session
    /// is opened from the fresh assertion.
    ///
    /// Every widening appends a grant-added line to `passkeys.log` under the clients lock with
    /// the change: if the line cannot be written the change is undone and refused.
    pub fn add_grant(
        &self,
        site: &Site,
        body: &[u8],
        door: SignedIn<'_>,
        now: u64,
    ) -> Result<(String, Authenticated, String), IdentityError> {
        let answer = self.widen(site, body, door, now);
        let claimed = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string));
        self.audit(
            AuditClass::Login,
            AuditLine {
                op: "add-grant",
                door: "http",
                outcome: if answer.is_ok() { "ok" } else { "denied" },
                credential: claimed.as_deref(),
                authenticated: answer.is_ok(),
                sessions: usize::from(answer.is_ok()),
                why: None,
            },
        );
        answer
    }

    fn widen(
        &self,
        site: &Site,
        body: &[u8],
        door: SignedIn<'_>,
        now: u64,
    ) -> Result<(String, Authenticated, String), IdentityError> {
        let v: Value =
            serde_json::from_slice(body).map_err(|e| refused(format!("not JSON: {e}")))?;
        let text = |name: &str| {
            v.get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| refused(format!("`{name}` is missing")))
        };
        let token = text("session").ok();
        let invite = text("invite")?;
        let signed_in = match token.as_deref() {
            Some(token) => SignedIn::Token(token.trim()),
            None => door,
        };
        let who = self.signed_in(signed_in, now).ok_or_else(|| {
            refused(
                "you are not signed in — sign in first, or create a new passkey with the invite",
            )
        })?;
        let verified = self.verify_assertion(site, &v, Purpose::AddGrant, now)?;
        // ★ The same PERSON (ledger #4305): a grant is added to the person, so any of its
        // passkeys may answer for it, whichever of them the session was opened with.
        if verified.enrolled.person != who.enrolled.person {
            return Err(refused(format!(
                "the passkey that answered is not a passkey of the person you are signed in as \
                 (`{}`); the invite is still good",
                who.enrolled.label
            )));
        }
        let lock = self.host.lock_clients()?;
        let mut current = read_passkeys(&self.host)?
            .remove(&verified.enrolled.credential_id)
            .filter(|now| now.public_key == verified.enrolled.public_key)
            .ok_or_else(|| refused("this passkey is not enrolled on this server"))?;
        // Everything that could refuse comes before the invite is spent: a grant already held
        // or one that does not resolve must not burn a single-use code.
        refuse_person_invite(&self.host, &invite)?;
        let grant = invite_grant(&self.host, &invite)?;
        refuse_held(&current, &grant)?;
        scopes_for_grant(&self.host, &*self.current_grants()?, &grant)?;
        // Answered before the invite is spent, so a replayed answer cannot burn it; only the
        // signed-in passkey's own verified answer gets here ([`MAX_PENDING`]).
        self.answer_challenge(&verified.challenge, verified.expires, now)?;
        let redeemed = redeem(&self.host, &invite, now)?;
        // ★ Every old session ends BEFORE the wider grant is written: a request re-reads
        // `clients.json` and then finds its session gone, so no session but the fresh one below
        // ever reads the wider grant, even while the line is written or the change undone
        // (ledger #3413).
        // ★ And every session of every OTHER passkey of this person (ledger #4305): the grant
        // is the person's, so each of them would read it.
        let mut credentials = self.credentials_of(&current.person);
        if !credentials.contains(&current.credential_id) {
            credentials.push(current.credential_id.clone());
        }
        for credential in &credentials {
            let ended = {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| IdentityError::StatePoisoned)?;
                let ended = state.end_sessions(credential);
                self.save(&mut state);
                ended
            };
            self.audit(
                AuditClass::Logout,
                AuditLine {
                    op: "session",
                    door: "http",
                    outcome: "ok",
                    credential: Some(credential),
                    authenticated: true,
                    sessions: ended,
                    why: Some("widened"),
                },
            );
        }
        let before = current.clone();
        current.grants.push(redeemed.clone());
        current.sign_count = current.sign_count.max(verified.count);
        write_passkey(&self.host, &lock, &current)?;
        let now_ms = now.saturating_mul(1000);
        let extra = format!(
            " added={} invite=sha256:{}",
            encoded(&redeemed),
            sha256_hex(invite.as_bytes())
        );
        if let Err(e) = record_with(&self.host, LogClass::GrantAdded, &current, now_ms, &extra) {
            // ★ No widening goes unrecorded: undone, under the same lock. The invite is spent.
            write_passkey(&self.host, &lock, &before)?;
            return Err(refused(format!(
                "grant `{redeemed}` was NOT added: its line could not be written to {}: {e}. \
                 The invite was spent; ask for a new one, and sign in again",
                self.host.passkeys_log().display()
            )));
        }
        drop(lock);
        let proof_key = serde_json::from_slice::<Value>(body)
            .map_err(|e| refused(format!("not JSON: {e}")))
            .and_then(|v| proof_key_of(&v))?;
        let (token, identity) = self.open_session(current, "add-grant", proof_key, now)?;
        Ok((token, identity, redeemed))
    }

    /// The session a re-assertion replaces, as its key in the table (the SHA-256 of its
    /// token): the token's when `token` is given; else, for the HTTP door (whose page cannot
    /// read its HttpOnly cookie), `session_id` — the non-secret [`session_id`] the sign-in
    /// answered — which must be a session of a passkey the door's principal stands for; with
    /// neither, the request's own session ([`SignedIn::Session`], ledger #4363), or for a
    /// caller with a principal only, that principal's only live session. Never a guess
    /// between two.
    fn reassert_target(
        &self,
        token: Option<&str>,
        session_id: Option<&str>,
        door: SignedIn<'_>,
    ) -> Result<String, IdentityError> {
        let not_signed_in = || refused("you are not signed in — sign in first");
        if let Some(token) = token {
            return Ok(sha256_hex(token.trim().as_bytes()));
        }
        if let SignedIn::Token(token) = door {
            return Ok(sha256_hex(token.trim().as_bytes()));
        }
        let credentials = door
            .principal()
            .map(|p| self.credentials_of(p))
            .filter(|c| !c.is_empty())
            .ok_or_else(not_signed_in)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| IdentityError::StatePoisoned)?;
        self.read_log(&mut state);
        let mine: Vec<&String> = state
            .sessions
            .iter()
            .filter(|(_, s)| credentials.contains(&s.credential_id))
            .map(|(key, _)| key)
            .collect();
        match (session_id, door) {
            (Some(id), _) => mine
                .into_iter()
                .find(|key| key.as_str() == id.trim())
                .cloned()
                .ok_or_else(|| refused("that session is not one of your live sessions")),
            // ★ The request's own session, whatever other device of the person is signed in.
            (None, SignedIn::Session { key, .. }) => mine
                .into_iter()
                .find(|mine| mine.as_str() == key)
                .cloned()
                .ok_or_else(not_signed_in),
            (None, _) => match mine.as_slice() {
                [only] => Ok((*only).clone()),
                [] => Err(not_signed_in()),
                _ => Err(refused(
                    "you have more than one session; name this one by its `sessionId`, or \
                     sign in again",
                )),
            },
        }
    }

    /// The live session the re-assertion would replace and the credential id of its passkey,
    /// so the page can ask the authenticator for that passkey only (`allowCredentials`), and a
    /// fresh [`Purpose::Reassert`] challenge. Spends nothing.
    pub fn reassert_options(
        &self,
        token: Option<&str>,
        session_id: Option<&str>,
        door: SignedIn<'_>,
        now: u64,
    ) -> Result<(String, String), IdentityError> {
        let key = self.reassert_target(token, session_id, door)?;
        let who = self
            .authenticate_key(key, now)
            .ok_or_else(|| refused("you are not signed in — sign in first"))?;
        let challenge = self.challenge(Purpose::Reassert, now)?;
        Ok((who.enrolled.credential_id, challenge))
    }

    /// Reopen write with a fresh assertion by the SAME passkey (ledger #3816), once a session's
    /// write has lapsed (ledger #3815), at `site`, the listener the assertion ran at. The body:
    /// `{session?, sessionId?, challenge, id, authenticatorData, clientDataJSON, signature}`,
    /// the last five a fresh `navigator.credentials.get` answer to a [`Purpose::Reassert`]
    /// challenge. It replaces the session `session` (a token) names; else the one `sessionId`
    /// ([`session_id`]) names, of a passkey the door's principal stands for; else the request's
    /// own session (`door`, [`SignedIn::Session`]). Returns the new token (the only copy) and
    /// the identity.
    ///
    /// ★ **The same passkey, verified as a sign-in is.** ★ **Only that session is replaced**:
    /// the passkey's other sessions (another device's) are untouched.
    ///
    /// Records one login line with `op` `reassert` either way.
    pub fn reassert(
        &self,
        site: &Site,
        body: &[u8],
        door: SignedIn<'_>,
        now: u64,
    ) -> Result<(String, Authenticated), IdentityError> {
        let answer = self.reassert_session(site, body, door, now);
        let claimed = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string));
        self.audit(
            AuditClass::Login,
            AuditLine {
                op: "reassert",
                door: "http",
                outcome: if answer.is_ok() { "ok" } else { "denied" },
                credential: claimed.as_deref(),
                authenticated: answer.is_ok(),
                sessions: usize::from(answer.is_ok()),
                why: None,
            },
        );
        answer
    }

    fn reassert_session(
        &self,
        site: &Site,
        body: &[u8],
        door: SignedIn<'_>,
        now: u64,
    ) -> Result<(String, Authenticated), IdentityError> {
        let v: Value =
            serde_json::from_slice(body).map_err(|e| refused(format!("not JSON: {e}")))?;
        let field = |name: &str| v.get(name).and_then(Value::as_str);
        let proof_key = proof_key_of(&v)?;
        let key = self.reassert_target(field("session"), field("sessionId"), door)?;
        let who = self
            .authenticate_key(key.clone(), now)
            .ok_or_else(|| refused("you are not signed in — sign in first"))?;
        let verified = self.verify_assertion(site, &v, Purpose::Reassert, now)?;
        if verified.enrolled.credential_id != who.enrolled.credential_id {
            return Err(refused(format!(
                "the passkey that answered is not the one you are signed in with (`{}`)",
                who.enrolled.label
            )));
        }
        // Answered only now that the session's own passkey signed it ([`MAX_PENDING`]).
        self.answer_challenge(&verified.challenge, verified.expires, now)?;
        // As `sign_in`: the entry is re-read under the lock, so a revocation or a grant change
        // meanwhile stands, and the counter is stored.
        let lock = self.host.lock_clients()?;
        let mut enrolled = read_passkeys(&self.host)?
            .remove(&verified.enrolled.credential_id)
            .filter(|now| now.public_key == verified.enrolled.public_key)
            .ok_or_else(|| refused("this passkey is not enrolled on this server"))?;
        if verified.count > enrolled.sign_count {
            enrolled.sign_count = verified.count;
            write_passkey(&self.host, &lock, &enrolled)?;
        }
        drop(lock);
        // ★ The one session it replaces, and no other of this passkey.
        let ended = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| IdentityError::StatePoisoned)?;
            let ended = state.sessions.remove(&key).is_some();
            state.dirty |= ended;
            self.save(&mut state);
            ended
        };
        if !ended {
            return Err(refused(
                "that session ended while the passkey was answering",
            ));
        }
        self.audit(
            AuditClass::Logout,
            AuditLine {
                op: "session",
                door: "http",
                outcome: "ok",
                credential: Some(&enrolled.credential_id),
                authenticated: true,
                sessions: 1,
                why: Some("reasserted"),
            },
        );
        self.open_session(enrolled, "reassert", proof_key, now)
    }

    /// The credential id of the live session stored under `key`, without touching it.
    fn session_credential(&self, key: &str) -> Option<String> {
        let mut state = self.state.lock().ok()?;
        self.read_log(&mut state);
        state.sessions.get(key).map(|s| s.credential_id.clone())
    }

    /// The credential ids a door's principal stands for (ledger #4305): the one passkey a
    /// [`Host::passkey_iri`] names (a session restored from before people), or every enrolled
    /// passkey of the person a [`Host::person_iri`] names, as the door now stamps. Empty for
    /// any other principal, or a person no passkey names any more.
    pub fn credentials_of(&self, principal: &str) -> Vec<String> {
        if let Some(credential) = self.host.passkey_credential(principal) {
            return vec![credential.to_string()];
        }
        if self.host.person_id(principal).is_none() {
            return Vec::new();
        }
        self.current_passkeys()
            .map(|enrolled| {
                enrolled
                    .values()
                    .filter(|e| e.person == principal)
                    .map(|e| e.credential_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Write `sessions.json` if anything in it changed. A failure is said on stderr and
    /// the session table in memory stands: refusing a sign-out because the disk is full would
    /// keep the session open, the wrong direction.
    /// [`SessionStore::sessions_unsaved`] tells a sign-out's answer (ledger #5514).
    fn save(&self, state: &mut State) {
        if !state.dirty {
            return;
        }
        let path = self.host.sessions_json();
        let written =
            pretty(&state.stored(&self.host)).and_then(|text| write_private(&path, &text));
        state.unsaved = false;
        match written {
            Ok(()) => {
                state.dirty = false;
                for session in state.sessions.values_mut() {
                    session.stored_seen = session.last_seen;
                }
            }
            // No state directory: nothing is enrolled, so no session can be open to keep.
            Err(_) if state.sessions.is_empty() && !path.parent().is_some_and(|d| d.is_dir()) => {}
            Err(e) => {
                eprintln!("{} sessions not saved: {e}", self.host.log_prefix);
                state.unsaved = true;
            }
        }
    }

    /// Whether the last write of `sessions.json` failed, or it could not be read at start
    /// and has not been written since (ledger #5514): a sign-out just
    /// made ended its sessions in memory only, and they come back if the server restarts
    /// before the file can be written. Read right after a sign-out, so its answer can say so.
    pub fn sessions_unsaved(&self) -> bool {
        self.state.lock().is_ok_and(|state| state.unsaved)
    }

    /// How many sessions the table holds.
    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |state| state.sessions.len())
    }

    /// Whether the table holds no session.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many bytes of `passkeys.log` the table has accounted for.
    pub fn log_seen(&self) -> u64 {
        self.state.lock().map_or(0, |state| state.log_seen)
    }

    /// A fresh challenge for `purpose`, good for [`CHALLENGE_SECONDS`]: random, and
    /// sealed by this server. Minting one costs no memory, so however many are minted, the
    /// next is minted too.
    ///
    /// ★ Not a copy (ledger #5517): a seal key or nonce drawn as all zeros is refused.
    pub fn challenge(&self, purpose: Purpose, now: u64) -> Result<String, IdentityError> {
        let key = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| IdentityError::StatePoisoned)?;
            match state.seal_key {
                Some(key) => key,
                None => {
                    let mut key = [0u8; 32];
                    fill_random(&self.host, &mut key)?;
                    *state.seal_key.insert(key)
                }
            }
        };
        let mut sealed = vec![0u8; NONCE_BYTES];
        fill_random(&self.host, &mut sealed)?;
        sealed.push(purpose.tag());
        sealed.extend_from_slice(&(now + CHALLENGE_SECONDS).to_be_bytes());
        let mac = seal(&key, &sealed).finalize().into_bytes();
        sealed.extend_from_slice(&mac);
        Ok(URL_SAFE_NO_PAD.encode(&sealed))
    }

    /// `challenge` was sealed here for `purpose` and is neither expired nor answered: when it
    /// expires. Checked first, so a ceremony refuses a foreign challenge before any work;
    /// [`SessionStore::answer_challenge`] decides again, atomically, once the ceremony
    /// succeeds.
    fn check_challenge(
        &self,
        challenge: &str,
        purpose: Purpose,
        now: u64,
    ) -> Result<u64, IdentityError> {
        let not_ours = || IdentityError::ChallengeNotIssued;
        let sealed = URL_SAFE_NO_PAD.decode(challenge).map_err(|_| not_ours())?;
        if sealed.len() != SEALED_BYTES {
            return Err(not_ours());
        }
        let (body, mac) = sealed.split_at(SEALED_BYTES - 32);
        let state = self
            .state
            .lock()
            .map_err(|_| IdentityError::StatePoisoned)?;
        let key = state.seal_key.ok_or_else(not_ours)?;
        seal(&key, body).verify_slice(mac).map_err(|_| not_ours())?;
        if state.answered.contains_key(challenge) {
            return Err(not_ours());
        }
        let expires = u64::from_be_bytes(body[NONCE_BYTES + 1..].try_into().expect("8 bytes"));
        if body[NONCE_BYTES] != purpose.tag() || expires <= now {
            return Err(IdentityError::ChallengeExpiredOrOther);
        }
        Ok(expires)
    }

    /// Mark `challenge` (checked, expiring at `expires`) answered, or refuse if it already
    /// is. Called only once a ceremony has SUCCEEDED — a passkey signed it, or an invite
    /// enrolled it — so a caller without either cannot grow the answered set.
    fn answer_challenge(
        &self,
        challenge: &str,
        expires: u64,
        now: u64,
    ) -> Result<(), IdentityError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| IdentityError::StatePoisoned)?;
        state.answered.retain(|_, until| *until > now);
        if state
            .answered
            .insert(challenge.to_string(), expires)
            .is_some()
        {
            return Err(IdentityError::ChallengeNotIssued);
        }
        Ok(())
    }

    /// A fresh nonce for one signed write (ledger #4543): sealed here like a challenge, good
    /// for [`CHALLENGE_SECONDS`], spent by the first write it proves.
    pub fn proof_nonce(&self, now: u64) -> Result<String, IdentityError> {
        self.challenge(Purpose::Proof, now)
    }

    /// Whether `proof` (the `<unix seconds>.<nonce>.<signature>` header value) proves that the
    /// browser holding the session `token` made THIS request, `method` to `target`, at `now`:
    /// signed by the key the session bound at its sign-in, over a timestamp within
    /// [`PROOF_SKEW_SECONDS`] and a nonce issued here, not yet spent. A proof that verifies
    /// spends its nonce, so a replay is refused. `false` for a session with no key (an older
    /// host's), no proof, or any other key's.
    pub fn proven(
        &self,
        token: &str,
        method: &str,
        target: &str,
        proof: Option<&str>,
        now: u64,
    ) -> bool {
        let Some(proof) = proof else {
            return false;
        };
        let mut parts = proof.trim().splitn(3, '.');
        let (Some(timestamp), Some(nonce), Some(signature)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(timestamp) = timestamp.parse::<u64>() else {
            return false;
        };
        if timestamp.abs_diff(now) > PROOF_SKEW_SECONDS {
            return false;
        }
        let Some(key) = self.state.lock().ok().and_then(|state| {
            state
                .sessions
                .get(&sha256_hex(token.as_bytes()))
                .and_then(|s| s.proof_key.clone())
        }) else {
            return false;
        };
        let Ok(expires) = self.check_challenge(nonce, Purpose::Proof, now) else {
            return false;
        };
        let message = proof_message(
            &self.host.proof_domain,
            &method.to_ascii_uppercase(),
            target,
            timestamp,
            nonce,
        );
        proof_verifies(&key, &message, signature)
            && self.answer_challenge(nonce, expires, now).is_ok()
    }

    /// The proof gate (gonk's `split_unproven` as `doors::proof_gated` applies it): with a
    /// proof, every scope; without, what the host's
    /// [`ScopePolicy::keeps_without_proof`](crate::ScopePolicy::keeps_without_proof) keeps, and
    /// the rest held back, which the host turns into its unproven markers.
    ///
    /// ★ A host calls this on EVERY request, with [`SessionStore::proven`]'s answer for it:
    /// [`SessionStore::authenticate`] answers the scopes before this gate, and a host that
    /// skips it lets a copied cookie write.
    pub fn gate(&self, scopes: Vec<String>, proven: bool) -> (Vec<String>, Vec<String>) {
        if proven {
            return (scopes, Vec::new());
        }
        scopes
            .into_iter()
            .partition(|scope| self.host.scope_policy.keeps_without_proof(scope))
    }

    /// Whether the session under `token` holds a bound proof key (one an older host wrote
    /// holds none).
    pub fn bound(&self, token: &str) -> bool {
        let key = session_id(token);
        self.state.lock().is_ok_and(|state| {
            state
                .sessions
                .get(&key)
                .is_some_and(|s| s.proof_key.is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::gonk_host;
    use crate::files::read_grants;

    fn session(credential: &str, issued: u64, expires: u64) -> Session {
        Session {
            credential_id: credential.into(),
            grants: vec!["writer".into()],
            issued,
            expires,
            last_seen: issued,
            stored_seen: issued,
            proof_key: None,
        }
    }

    #[test]
    fn a_session_is_over_when_expired_before_idle() {
        let s = session("c", 100, 200);
        assert_eq!(s.over(150, 60), None);
        assert_eq!(s.over(160, 60), Some("idle"));
        assert_eq!(s.over(200, 1000), Some("expired"));
        assert_eq!(s.over(200, 10), Some("expired"));
    }

    #[test]
    fn ending_a_passkeys_sessions_ends_only_its_own_and_marks_the_table_dirty() {
        let mut state = State::default();
        state.sessions.insert("a".into(), session("one", 1, 2));
        state.sessions.insert("b".into(), session("one", 1, 2));
        state.sessions.insert("c".into(), session("two", 1, 2));
        assert_eq!(state.end_sessions("none"), 0);
        assert!(!state.dirty);
        assert_eq!(state.end_sessions("one"), 2);
        assert!(state.dirty);
        assert_eq!(state.sessions.len(), 1);
    }

    #[test]
    fn the_stored_file_holds_no_token_only_its_hash() {
        let dir = tempfile::tempdir().unwrap();
        let host = gonk_host(dir.path());
        let token = "a-secret-session-token";
        let mut state = State::default();
        state
            .sessions
            .insert(session_id(token), session("cred", 1, 2));
        let text = pretty(&state.stored(&host)).unwrap();
        assert!(!text.contains(token));
        assert!(text.contains(&session_id(token)));
        assert!(text.contains("urn:iki:gonk:passkey:cred"));
    }

    /// Ledger #5514: a write that fails leaves `unsaved` set, and a later write that succeeds
    /// clears it.
    #[test]
    fn a_failed_write_is_unsaved_until_one_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let host = gonk_host(dir.path());
        host.keep_private().unwrap();
        let store = SessionStore::open(host.clone(), 10);
        assert!(!store.sessions_unsaved());
        // A directory where the file goes: the rename onto it fails.
        std::fs::create_dir(host.sessions_json()).unwrap();
        std::fs::write(host.sessions_json().join("x"), "x").unwrap();
        {
            let mut state = store.state.lock().unwrap();
            state.sessions.insert(session_id("t"), session("c", 1, 99));
            state.end_sessions("c");
            store.save(&mut state);
        }
        assert!(store.sessions_unsaved());
        std::fs::remove_dir_all(host.sessions_json()).unwrap();
        {
            let mut state = store.state.lock().unwrap();
            state.dirty = true;
            store.save(&mut state);
        }
        assert!(!store.sessions_unsaved());
    }

    fn store(dir: &std::path::Path) -> SessionStore {
        SessionStore::open(gonk_host(dir), 0)
    }

    impl SessionStore {
        fn take_challenge(
            &self,
            challenge: &str,
            purpose: Purpose,
            now: u64,
        ) -> Result<(), IdentityError> {
            let expires = self.check_challenge(challenge, purpose, now)?;
            self.answer_challenge(challenge, expires, now)
        }
    }

    #[test]
    fn a_challenge_is_single_use_and_bound_to_its_purpose() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let c = rp.challenge(Purpose::Login, 10).unwrap();
        assert!(rp.take_challenge(&c, Purpose::Register, 11).is_err());
        let c = rp.challenge(Purpose::Login, 10).unwrap();
        assert!(rp.take_challenge(&c, Purpose::Login, 11).is_ok());
        assert!(rp.take_challenge(&c, Purpose::Login, 12).is_err());
        let c = rp.challenge(Purpose::Login, 10).unwrap();
        assert!(rp
            .take_challenge(&c, Purpose::Login, 10 + CHALLENGE_SECONDS)
            .is_err());
    }

    /// gonk's `MAX_PENDING`, which a challenge is never bounded by.
    const MAX_PENDING: usize = 256;

    #[test]
    fn past_any_bound_a_challenge_is_minted_and_none_is_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let first = rp.challenge(Purpose::Login, 0).unwrap();
        for _ in 0..4 * MAX_PENDING {
            rp.challenge(Purpose::Login, 0).unwrap();
            rp.challenge(Purpose::Register, 0).unwrap();
        }
        let last = rp.challenge(Purpose::Login, 0).unwrap();
        assert!(rp.state.lock().unwrap().answered.is_empty());
        assert!(rp.take_challenge(&first, Purpose::Login, 1).is_ok());
        assert!(rp.take_challenge(&last, Purpose::Login, 1).is_ok());
    }

    /// A challenge is believed only under THIS server's seal: another server's, one with a
    /// byte changed, and one with its purpose or expiry rewritten are all refused.
    #[test]
    fn a_challenge_sealed_elsewhere_or_altered_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let other = store(dir.path());
        rp.challenge(Purpose::Login, 0).unwrap();
        let foreign = other.challenge(Purpose::Login, 0).unwrap();
        assert!(rp.take_challenge(&foreign, Purpose::Login, 1).is_err());
        let ours = URL_SAFE_NO_PAD
            .decode(rp.challenge(Purpose::Register, 0).unwrap())
            .unwrap();
        for at in [0, NONCE_BYTES, NONCE_BYTES + 1, SEALED_BYTES - 1] {
            let mut altered = ours.clone();
            altered[at] ^= if at == NONCE_BYTES { b'r' ^ b'l' } else { 1 };
            let altered = URL_SAFE_NO_PAD.encode(&altered);
            assert!(rp.take_challenge(&altered, Purpose::Login, 1).is_err());
            assert!(rp.take_challenge(&altered, Purpose::Register, 1).is_err());
        }
        for junk in ["", "AAAA", "not base64!"] {
            assert!(rp.take_challenge(junk, Purpose::Login, 1).is_err());
        }
        let ours = URL_SAFE_NO_PAD.encode(&ours);
        assert!(rp.take_challenge(&ours, Purpose::Register, 1).is_ok());
    }

    /// The answered set forgets a challenge once it has expired: it grows only with
    /// ceremonies answered inside one [`CHALLENGE_SECONDS`].
    #[test]
    fn an_answered_challenge_is_forgotten_once_it_expires() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let c = rp.challenge(Purpose::Login, 0).unwrap();
        assert!(rp.take_challenge(&c, Purpose::Login, 1).is_ok());
        assert_eq!(rp.state.lock().unwrap().answered.len(), 1);
        let d = rp.challenge(Purpose::Login, CHALLENGE_SECONDS).unwrap();
        assert!(rp
            .take_challenge(&d, Purpose::Login, CHALLENGE_SECONDS + 1)
            .is_ok());
        assert_eq!(rp.state.lock().unwrap().answered.len(), 1);
    }

    /// The refusal sentences a person reads, byte for byte as gonk's.
    #[test]
    fn a_refused_challenge_says_gonks_sentences() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let c = rp.challenge(Purpose::Login, 0).unwrap();
        assert_eq!(
            rp.take_challenge(&c, Purpose::Register, 1)
                .unwrap_err()
                .to_string(),
            "that challenge has expired or was issued for another ceremony"
        );
        assert_eq!(
            rp.take_challenge("AAAA", Purpose::Login, 1)
                .unwrap_err()
                .to_string(),
            "that challenge was not issued here, or has already been answered"
        );
    }

    #[test]
    fn the_proof_signs_method_target_time_and_nonce_with_the_bound_key() {
        use p256::ecdsa::signature::Signer;
        let secret = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let public =
            URL_SAFE_NO_PAD.encode(secret.verifying_key().to_encoded_point(false).as_bytes());
        let body = serde_json::json!({"proofKey": public});
        assert_eq!(
            proof_key_of(&body).unwrap().as_deref(),
            Some(public.as_str())
        );
        assert_eq!(proof_key_of(&serde_json::json!({})).unwrap(), None);
        assert_eq!(
            proof_key_of(&serde_json::json!({"proofKey": "!"}))
                .unwrap_err()
                .to_string(),
            "`proofKey` is not base64url"
        );
        assert_eq!(
            proof_key_of(&serde_json::json!({"proofKey": "AAAA"}))
                .unwrap_err()
                .to_string(),
            "`proofKey` is not a P-256 public key"
        );
        assert_eq!(
            proof_key_of(&serde_json::json!({"proofKey": 1}))
                .unwrap_err()
                .to_string(),
            "`proofKey` is not a string"
        );
        let message = proof_message("gonk-proof-1", "POST", "/k", 7, "n");
        let sig: p256::ecdsa::Signature = secret.sign(message.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        assert!(proof_verifies(&public, &message, &sig));
        assert!(!proof_verifies(
            &public,
            &proof_message("gonk-proof-1", "POST", "/k", 8, "n"),
            &sig
        ));
        assert!(!proof_verifies(&public, &message, "not-a-signature"));
    }

    /// A signed write is believed once: its nonce is spent, a replay and a stale timestamp
    /// are refused, and a session with no bound key proves nothing.
    #[test]
    fn a_proof_spends_its_nonce_and_needs_the_bound_key() {
        use p256::ecdsa::signature::Signer;
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let secret = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let public =
            URL_SAFE_NO_PAD.encode(secret.verifying_key().to_encoded_point(false).as_bytes());
        let mut bound = session("cred", 0, 1000);
        bound.proof_key = Some(public);
        {
            let mut state = rp.state.lock().unwrap();
            state.sessions.insert(session_id("keyed"), bound);
            state
                .sessions
                .insert(session_id("keyless"), session("cred", 0, 1000));
        }
        let header = |nonce: &str, at: u64| {
            let message = proof_message("gonk-proof-1", "POST", "/k", at, nonce);
            let sig: p256::ecdsa::Signature = secret.sign(message.as_bytes());
            format!("{at}.{nonce}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        };
        let nonce = rp.proof_nonce(10).unwrap();
        let signed = header(&nonce, 10);
        assert!(!rp.proven("keyless", "POST", "/k", Some(&signed), 10));
        assert!(!rp.proven("keyed", "POST", "/other", Some(&signed), 10));
        assert!(rp.proven("keyed", "post", "/k", Some(&signed), 10));
        assert!(!rp.proven("keyed", "POST", "/k", Some(&signed), 10));
        let nonce = rp.proof_nonce(10).unwrap();
        let stale = header(&nonce, 10);
        assert!(!rp.proven(
            "keyed",
            "POST",
            "/k",
            Some(&stale),
            10 + PROOF_SKEW_SECONDS + 1
        ));
        assert!(!rp.proven("keyed", "POST", "/k", None, 10));
        assert!(rp.bound("keyed"));
        assert!(!rp.bound("keyless"));
    }

    /// Ledger #5517, not a copy: a challenge's seal key or nonce drawn as all zeros is refused.
    #[test]
    fn a_challenge_of_all_zeros_is_refused() {
        struct Zeros;
        impl crate::Random for Zeros {
            fn fill(&self, _: &mut [u8]) -> Result<(), String> {
                Ok(())
            }
        }
        /// Real bytes for the first draw (the seal key), zeros after (the nonce).
        struct KeyThenZeros(std::sync::atomic::AtomicBool);
        impl crate::Random for KeyThenZeros {
            fn fill(&self, bytes: &mut [u8]) -> Result<(), String> {
                if !self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    bytes.fill(7);
                }
                Ok(())
            }
        }
        let refused = IdentityError::Random(crate::files::ZERO_RANDOM.into());
        let dir = tempfile::tempdir().unwrap();
        let mut host = gonk_host(dir.path());
        host.random = std::sync::Arc::new(Zeros);
        let rp = SessionStore::open(host.clone(), 0);
        assert_eq!(rp.challenge(Purpose::Login, 0).unwrap_err(), refused);
        assert!(rp.state.lock().unwrap().seal_key.is_none());
        assert_eq!(rp.proof_nonce(0).unwrap_err(), refused);
        host.random = std::sync::Arc::new(KeyThenZeros(Default::default()));
        let rp = SessionStore::open(host, 0);
        assert_eq!(rp.challenge(Purpose::Register, 0).unwrap_err(), refused);
        assert!(rp.state.lock().unwrap().seal_key.is_some());
    }

    /// A sink that keeps every record, for the tests.
    #[derive(Default)]
    struct Kept(Mutex<Vec<String>>);

    impl AuditSink for Kept {
        fn record(&self, r: &AuditRecord<'_>) {
            self.0.lock().unwrap().push(format!(
                "{:?} {} {} {} {} {} {} {}",
                r.class,
                r.op,
                r.door,
                r.outcome,
                r.principal.as_deref().unwrap_or("anonymous"),
                r.passkey.as_deref().unwrap_or("-"),
                r.sessions,
                r.why.unwrap_or("-"),
            ));
        }
    }

    /// Two passkeys of person P, one of person Q.
    const CLIENTS: &str = r#"{"people": {
        "P": {"grants": ["writer"], "label": "P"},
        "Q": {"grants": ["writer"], "label": "Q"}},
      "passkeys": {
        "one": {"person": "urn:iki:gonk:person:id:P", "public_key": "k"},
        "two": {"person": "urn:iki:gonk:person:id:P", "public_key": "k"},
        "three": {"person": "urn:iki:gonk:person:id:Q", "public_key": "k"}}}"#;

    fn audited(dir: &std::path::Path) -> (SessionStore, std::sync::Arc<Kept>) {
        let kept = std::sync::Arc::new(Kept::default());
        let mut host = gonk_host(dir);
        host.keep_private().unwrap();
        std::fs::write(host.clients_json(), CLIENTS).unwrap();
        host.audit = Some(kept.clone());
        (SessionStore::open(host, 0), kept)
    }

    fn put(store: &SessionStore, token: &str, credential: &str) {
        let mut state = store.state.lock().unwrap();
        state
            .sessions
            .insert(session_id(token), session(credential, 1, 10_000));
        state.dirty = true;
        store.save(&mut state);
    }

    fn lines(kept: &Kept) -> Vec<String> {
        std::mem::take(&mut *kept.0.lock().unwrap())
    }

    #[test]
    fn the_log_ends_the_sessions_it_names_and_no_others() {
        let dir = tempfile::tempdir().unwrap();
        let (store, kept) = audited(dir.path());
        put(&store, "a", "one");
        put(&store, "b", "one");
        put(&store, "c", "two");
        put(&store, "d", "three");
        let log = store.host.passkeys_log();
        std::fs::write(
            &log,
            "1 gonk:PasskeyRevoked urn:iki:gonk:passkey:one\n\
             2 gonk:PasskeyGrantAdded urn:iki:gonk:passkey:two\n\
             3 gonk:PasskeySessionsEnded urn:iki:gonk:passkey:three\n\
             4 gonk:PasskeyRevoked urn:iki:gonk:passkey:two",
        )
        .unwrap();
        assert_eq!(store.session_credential(&session_id("a")), None);
        assert_eq!(
            store.session_credential(&session_id("c")).as_deref(),
            Some("two")
        );
        assert_eq!(store.len(), 1);
        assert_eq!(
            lines(&kept),
            [
                "Logout session cli ok urn:iki:gonk:person:id:P one 2 revoked",
                "Logout session cli ok urn:iki:gonk:person:id:Q three 1 logout-all",
            ]
        );
        // The unended last line is read once it ends.
        let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut file, b"\n").unwrap();
        assert_eq!(store.session_credential(&session_id("c")), None);
        assert!(store.is_empty());
        // A restart reads from where this server stopped: nothing again.
        let again = SessionStore::open(store.host.clone(), 0);
        assert_eq!(again.log_seen(), std::fs::metadata(&log).unwrap().len());
    }

    #[test]
    fn a_logout_ends_its_session_and_twice_is_still_signed_out() {
        let dir = tempfile::tempdir().unwrap();
        let (store, kept) = audited(dir.path());
        put(&store, "a", "one");
        put(&store, "b", "one");
        store.logout("a");
        store.logout("a");
        assert_eq!(store.len(), 1);
        assert_eq!(
            lines(&kept),
            [
                "Logout logout http ok urn:iki:gonk:person:id:P one 1 logout",
                "Logout logout http ok anonymous - 0 logout",
            ]
        );
        assert!(!std::fs::read_to_string(store.host.sessions_json())
            .unwrap()
            .contains(&session_id("a")));
    }

    /// Ledger #5426: a sign-out whose cookie resolves to nobody ends every passkey of the
    /// session's person, one line per passkey.
    #[test]
    fn a_session_sign_out_ends_every_passkey_of_its_person() {
        let dir = tempfile::tempdir().unwrap();
        let (store, kept) = audited(dir.path());
        put(&store, "a", "one");
        put(&store, "b", "two");
        put(&store, "c", "three");
        assert_eq!(
            store.logout_session(&session_id("x"), "logout").unwrap(),
            None
        );
        assert!(lines(&kept).is_empty());
        assert_eq!(
            store.logout_session(&session_id("a"), "logout").unwrap(),
            Some(SessionSignOut {
                sessions: 2,
                others_unchecked: false
            })
        );
        assert_eq!(store.len(), 1);
        assert_eq!(
            lines(&kept),
            [
                "Logout logout http ok urn:iki:gonk:person:id:P one 1 logout",
                "Logout logout http ok urn:iki:gonk:person:id:P two 1 logout",
            ]
        );
    }

    /// With `clients.json` unreadable only the session's own passkey is signed out, and the
    /// answer says the others were not checked.
    #[test]
    fn an_unreadable_clients_file_signs_out_one_passkey_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (store, kept) = audited(dir.path());
        put(&store, "a", "one");
        put(&store, "b", "one");
        put(&store, "c", "two");
        std::fs::write(store.host.clients_json(), "not json").unwrap();
        assert_eq!(
            store.logout_session(&session_id("a"), "logout").unwrap(),
            Some(SessionSignOut {
                sessions: 2,
                others_unchecked: true
            })
        );
        assert_eq!(store.len(), 1);
        assert_eq!(
            lines(&kept),
            ["Logout logout http ok urn:iki:gonk:passkey:one one 2 logout"]
        );
    }

    /// Ledger #5514 through a sign-out: the sessions end in memory, and the caller is told
    /// the end may not last.
    #[test]
    fn a_sign_out_that_cannot_be_written_says_it_is_unsaved() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _kept) = audited(dir.path());
        put(&store, "a", "one");
        std::fs::remove_file(store.host.sessions_json()).unwrap();
        std::fs::create_dir(store.host.sessions_json()).unwrap();
        std::fs::write(store.host.sessions_json().join("x"), "x").unwrap();
        assert_eq!(store.logout_credential("one", "logout"), 1);
        assert!(store.is_empty());
        assert!(store.sessions_unsaved());
    }

    #[test]
    fn a_principal_stands_for_its_passkeys() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _kept) = audited(dir.path());
        assert_eq!(
            store.credentials_of("urn:iki:gonk:person:id:P"),
            ["one", "two"]
        );
        assert_eq!(store.credentials_of("urn:iki:gonk:passkey:zzz"), ["zzz"]);
        assert!(store.credentials_of("urn:iki:gonk:person:id:").is_empty());
        assert!(store.credentials_of("someone").is_empty());
    }

    // ---- gonk's `identity_at` tests, ported (ledger #5517) ----

    use crate::bounds::{read_only, Bounds, READ_ONLY_SESSION_SECONDS, SESSION_SECONDS};
    use crate::GrantName;

    /// gonk's `Authority::Write` over `default`, enough of it for these tests: a read and a
    /// write.
    fn write_scopes() -> Vec<String> {
        vec![
            "urn:cap:ledger:read:default".to_string(),
            "urn:cap:ledger:write:default".to_string(),
        ]
    }

    /// A store over `dir` with gonk's values and `bounds`.
    fn bounded(dir: &std::path::Path, bounds: Bounds, now: u64) -> SessionStore {
        let mut host = gonk_host(dir);
        host.keep_private().unwrap();
        host.bounds = bounds;
        SessionStore::open(host, now)
    }

    /// gonk's `session_as`: enroll a passkey `id` under `grant` (made with `scopes` if it is
    /// not there) and open a session for it at `now`, straight into the table and the file,
    /// as a sign-in writes it.
    fn session_as(rp: &SessionStore, id: &str, grant: &str, scopes: &[String], now: u64) -> String {
        let host = &rp.host;
        if read_grants(&host.grants_json())
            .map(|g| !g.contains_key(grant))
            .unwrap_or(true)
        {
            crate::operator::put_grant(host, &GrantName::new(grant).unwrap(), scopes, false)
                .unwrap();
        }
        let mut doc: Value = std::fs::read_to_string(host.clients_json())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| json!({}));
        doc.as_object_mut()
            .unwrap()
            .entry("passkeys")
            .or_insert(json!({}))[id] = json!({
            "grants": [grant], "label": id, "public_key": "AAAA", "sign_count": 0
        });
        std::fs::write(host.clients_json(), doc.to_string()).unwrap();
        let scopes = scopes_of_all(host, &[grant.to_string()]).unwrap();
        let token = crate::files::random_b64(host, 32).unwrap();
        let mut state = rp.state.lock().unwrap();
        state.sessions.insert(
            sha256_hex(token.as_bytes()),
            Session {
                credential_id: id.to_string(),
                grants: vec![grant.to_string()],
                issued: now,
                expires: now + host.bounds.lifetime(&scopes),
                last_seen: now,
                stored_seen: now,
                proof_key: None,
            },
        );
        state.dirty = true;
        rp.save(&mut state);
        token
    }

    fn session_for(rp: &SessionStore, id: &str, now: u64) -> String {
        session_as(rp, id, "brian", &write_scopes(), now)
    }

    fn principal_only_session_get(
        rp: &SessionStore,
        token: &str,
        now: u64,
    ) -> Option<Authenticated> {
        let who = rp.authenticate(token, now)?;
        let iri = rp.host.passkey_iri(&who.enrolled.credential_id);
        rp.signed_in(SignedIn::Principal(Some(&iri)), now)
    }

    fn minutes(seconds: u64) -> String {
        (seconds / 60).to_string()
    }

    fn hours(h: u64) -> String {
        h.to_string()
    }

    #[test]
    fn one_sessions_requests_do_not_keep_another_session_of_the_passkey_alive() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(
            dir.path(),
            Bounds::parse("gonk.", None, Some(&minutes(600))).unwrap(),
            0,
        );
        let a = session_for(&rp, "c2FtZQ", 1_000);
        let b = session_for(&rp, "c2FtZQ", 1_010);
        let mut now = 1_010;
        while now < 1_010 + 3 * 600 {
            now += 300;
            assert!(rp.authenticate(&a, now).is_some(), "a is busy at {now}");
            let _ = principal_only_session_get(&rp, &a, now);
        }
        assert!(rp.authenticate(&b, now).is_none());
        assert!(rp.authenticate(&a, now).is_some(), "a stays signed in");
    }

    #[test]
    fn the_session_answer_is_the_cookies_own_session_or_none() {
        let dir = tempfile::tempdir().unwrap();
        let most = READ_ONLY_SESSION_SECONDS / 3600;
        let rp = bounded(
            dir.path(),
            Bounds::parse(
                "gonk.",
                Some(&hours(most)),
                Some(&minutes(READ_ONLY_SESSION_SECONDS)),
            )
            .unwrap(),
            0,
        );
        let old = session_for(&rp, "c2FtZQ", 1_000);
        let _new = session_for(&rp, "c2FtZQ", 1_000 + SESSION_SECONDS - 60);
        let now = 1_000 + SESSION_SECONDS + 60;
        let held = rp.authenticate(&old, now).expect("old reads on");
        assert_eq!(held.write_seconds(now), 0, "old's write lapsed");
        let told = principal_only_session_get(&rp, &old, now);
        assert!(told.is_none(), "a principal alone names no session");
        let iri = rp.host.passkey_iri("c2FtZQ");
        let key = session_id(&old);
        let own = rp
            .signed_in(
                SignedIn::Session {
                    key: &key,
                    principal: Some(&iri),
                },
                now,
            )
            .expect("old's own session");
        assert_eq!(own.write_seconds(now), 0);
        // A key whose passkey the principal does not stand for answers nobody.
        let stranger = rp.host.passkey_iri("c3RyYW5nZXI");
        assert!(rp
            .signed_in(
                SignedIn::Session {
                    key: &key,
                    principal: Some(&stranger),
                },
                now,
            )
            .is_none());
    }

    #[test]
    fn write_lapses_at_twelve_hours_and_reads_run_on() {
        let dir = tempfile::tempdir().unwrap();
        let bounds = Bounds::parse("gonk.", Some("240"), Some(&minutes(240 * 3600))).unwrap();
        let rp = bounded(dir.path(), bounds, 1_000);
        let token = session_as(&rp, "bWl4ZWQ", "mixed", &write_scopes(), 1_000);
        let all = write_scopes();
        let reads = vec!["urn:cap:ledger:read:default".to_string()];
        let lapsed = vec!["urn:cap:ledger:write:default".to_string()];
        let write = 1_000 + SESSION_SECONDS;
        let mut now = 1_000;
        while now < write - 300 {
            now += 300;
            let who = rp.authenticate(&token, now).expect("writes before 12 h");
            assert_eq!(
                who.scopes, all,
                "every scope before the write bound, at {now}"
            );
            assert!(who.restore.is_empty());
            assert_eq!(who.write_seconds(now), write - now);
            assert_eq!(who.expires, 1_000 + 240 * 3_600);
        }
        let who = rp
            .authenticate(&token, write)
            .expect("still signed in at 12 h");
        assert_eq!(
            who.scopes, reads,
            "only the read scopes past the write bound"
        );
        assert!(read_only(&who.scopes));
        assert_eq!(who.restore, lapsed, "what a fresh sign-in restores");
        assert_eq!(who.write_seconds(write), 0);
        assert_eq!(who.expires, 1_000 + 240 * 3_600);

        // gonk's `restart`: a new store over the same files.
        let rp = SessionStore::open(rp.host.clone(), write + 3_600);
        let who = rp
            .authenticate(&token, 1_000 + 239 * 3_600)
            .expect("reads to 240 h");
        assert_eq!(who.scopes, reads);
        assert!(rp.authenticate(&token, 1_000 + 240 * 3_600).is_none());
    }

    #[test]
    fn a_write_only_grant_ends_at_the_write_bound() {
        let dir = tempfile::tempdir().unwrap();
        let bounds = Bounds::parse("gonk.", Some("240"), Some(&minutes(240 * 3600))).unwrap();
        let rp = bounded(dir.path(), bounds, 1_000);
        let writes = vec!["urn:cap:ledger:comment:default".to_string()];
        let token = session_as(&rp, "Y29tbWVudA", "commenter", &writes, 1_000);
        assert_eq!(bounds.lifetime(&writes), SESSION_SECONDS);
        let write = 1_000 + SESSION_SECONDS;
        let who = rp
            .authenticate(&token, write - 1)
            .expect("writes before 12 h");
        assert_eq!(who.scopes, writes);
        assert_eq!(who.expires, write);
        assert_eq!(who.write_seconds(write - 1), 1);
        assert!(
            rp.authenticate(&token, write).is_none(),
            "ends at the write bound"
        );
        assert!(
            rp.authenticate(&token, write - 1).is_none(),
            "deleted, not just refused"
        );
    }

    #[test]
    fn an_idle_session_ends_and_a_busy_one_ends_at_the_absolute_bound() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(
            dir.path(),
            Bounds::parse("gonk.", None, Some(&minutes(600))).unwrap(),
            0,
        );
        let token = session_for(&rp, "Y3JlZA", 1_000);
        assert!(
            rp.authenticate(&token, 1_599).is_some(),
            "inside the idle bound"
        );
        assert!(
            rp.authenticate(&token, 2_198).is_some(),
            "the last request restarted it"
        );
        assert!(
            rp.authenticate(&token, 2_799).is_none(),
            "600 s with no request"
        );
        assert!(
            rp.authenticate(&token, 2_200).is_none(),
            "deleted, not just refused"
        );

        let busy = session_for(&rp, "YnVzeQ", 1_000);
        let mut now = 1_000;
        while now < 1_000 + SESSION_SECONDS - 300 {
            now += 300;
            assert!(rp.authenticate(&busy, now).is_some(), "busy at {now}");
        }
        assert!(rp.authenticate(&busy, 1_000 + SESSION_SECONDS).is_none());
    }

    #[test]
    fn the_log_ends_sessions_open_when_it_is_read_and_no_others() {
        use crate::passkeys_log::{record, LogClass};
        let dir = tempfile::tempdir().unwrap();
        let mut host = gonk_host(dir.path());
        host.keep_private().unwrap();
        let old = Passkey {
            credential_id: "b2xk".to_string(),
            person: host.person_iri("x"),
            rp_id: "localhost".to_string(),
            grants: vec!["brian".to_string()],
            label: "old".to_string(),
            public_key: "AAAA".to_string(),
            sign_count: 0,
        };
        record(&host, LogClass::Revoked, &old, 0).unwrap();
        host.bounds = Bounds::default();
        let rp = SessionStore::open(host.clone(), 0);
        let token = session_for(&rp, "b2xk", 10);
        assert!(
            rp.authenticate(&token, 11).is_some(),
            "a line from before this server started ends nothing"
        );
        let other = session_for(&rp, "b3RoZXI", 10);
        crate::operator::end_sessions(&host, crate::Which::Credential("b2xk"), 0).unwrap();
        assert!(rp.authenticate(&token, 12).is_none());
        assert!(
            rp.authenticate(&other, 12).is_some(),
            "only the passkey the line names"
        );
        let fresh = session_for(&rp, "b2xk", 13);
        assert!(rp.authenticate(&fresh, 14).is_some(), "a line is read once");
        let append = |text: &str| {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(host.passkeys_log())
                .unwrap();
            std::io::Write::write_all(&mut f, text.as_bytes()).unwrap();
        };
        append("2026-10-17T00:00:00.000Z gonk:PasskeySessionsEnded ");
        assert!(rp.authenticate(&fresh, 15).is_some());
        append(&format!("{}\n", host.passkey_iri("b2xk")));
        assert!(rp.authenticate(&fresh, 16).is_none());
        let again = session_for(&rp, "b2xk", 17);
        std::fs::write(host.passkeys_log(), "").unwrap();
        assert!(rp.authenticate(&again, 18).is_some());
        record(&host, LogClass::Revoked, &old, 0).unwrap();
        assert!(rp.authenticate(&again, 19).is_none());
    }

    /// A passkey removed from `clients.json` ends every one of its sessions, with one
    /// `unenrolled` line; a grant that no longer resolves only refuses.
    #[test]
    fn an_unenrolled_passkey_ends_its_sessions_and_a_lost_grant_only_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let (rp, kept) = audited(dir.path());
        let a = session_for(&rp, "Z29uZQ", 10);
        let b = session_for(&rp, "Z29uZQ", 10);
        lines(&kept);
        let mut doc: Value =
            serde_json::from_str(&std::fs::read_to_string(rp.host.clients_json()).unwrap())
                .unwrap();
        doc["passkeys"].as_object_mut().unwrap().remove("Z29uZQ");
        std::fs::write(rp.host.clients_json(), doc.to_string()).unwrap();
        assert!(rp.authenticate(&a, 11).is_none());
        assert_eq!(
            rp.session_credential(&session_id(&b)),
            None,
            "every session ended"
        );
        assert_eq!(
            lines(&kept),
            ["Logout session http ok urn:iki:gonk:passkey:Z29uZQ Z29uZQ 2 unenrolled"]
        );
        let c = session_for(&rp, "c3RheQ", 10);
        std::fs::write(rp.host.grants_json(), "{}").unwrap();
        assert!(
            rp.authenticate(&c, 11).is_none(),
            "the grant does not resolve"
        );
        assert!(
            rp.session_credential(&session_id(&c)).is_some(),
            "refused, not ended"
        );
    }

    /// "Sign out everywhere" ends every session of the token's passkey and no other; a
    /// stranger's token ends nothing.
    #[test]
    fn logout_all_ends_every_session_of_the_passkey_only() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 0);
        let a = session_for(&rp, "YQ", 10);
        let _b = session_for(&rp, "YQ", 10);
        let other = session_for(&rp, "Yg", 10);
        assert_eq!(rp.logout_all("stranger", 11), None);
        assert_eq!(rp.logout_all(&a, 11), Some(2));
        assert!(rp.authenticate(&other, 12).is_some());
        assert_eq!(rp.len(), 1);
    }

    #[test]
    fn a_passkeys_sign_in_past_its_bound_ends_its_own_oldest_session() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 0);
        let other = session_as(&rp, "b3duZXI", "owner", &write_scopes(), 999);
        let reads = vec!["urn:cap:ledger:read:default".to_string()];
        let first = session_as(&rp, "cmVhZGVy", "reader", &reads, 1_000);
        let reader = read_passkeys(&rp.host).unwrap().remove("cmVhZGVy").unwrap();
        let mut tokens = vec![first];
        for n in 1..MAX_SESSIONS_PER_PASSKEY as u64 {
            tokens.push(
                rp.open_session(reader.clone(), "login", None, 1_000 + n)
                    .unwrap()
                    .0,
            );
        }
        let now = 1_000 + MAX_SESSIONS_PER_PASSKEY as u64;
        assert!(tokens.iter().all(|t| rp.authenticate(t, now).is_some()));
        let (newest, _) = rp.open_session(reader, "login", None, now).unwrap();
        assert!(
            rp.authenticate(&tokens[0], now).is_none(),
            "the oldest ended"
        );
        assert!(tokens[1..]
            .iter()
            .all(|t| rp.authenticate(t, now).is_some()));
        assert!(
            rp.authenticate(&newest, now).is_some(),
            "the new sign-in opened"
        );
        assert!(
            rp.authenticate(&other, now).is_some(),
            "another passkey's session"
        );
        let held = rp
            .state
            .lock()
            .unwrap()
            .sessions
            .values()
            .filter(|s| s.credential_id == "cmVhZGVy")
            .count();
        assert_eq!(held, MAX_SESSIONS_PER_PASSKEY);
    }

    #[test]
    fn a_session_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 1_000);
        let token = session_for(&rp, "Y3JlZA", 1_000);
        let idle = session_for(&rp, "aWRsZQ", 1_000);
        assert!(rp.authenticate(&token, 2_000).is_some());
        let host = rp.host.clone();
        drop(rp);

        let rp = SessionStore::open(host.clone(), 3_000);
        let who = rp
            .authenticate(&token, 3_000)
            .expect("accepted after the restart");
        assert_eq!(who.enrolled.credential_id, "Y3JlZA");
        assert_eq!(
            who.expires,
            1_000 + SESSION_SECONDS,
            "its end is carried over"
        );
        assert!(
            rp.authenticate(&idle, 4_601).is_none(),
            "the idle bound counts from its last request before the restart"
        );
        drop(rp);

        // Past its end: dropped at load, and gone from the file.
        let rp = SessionStore::open(host, 1_000 + SESSION_SECONDS);
        assert!(rp.state.lock().unwrap().sessions.is_empty());
        let file = std::fs::read_to_string(rp.host.sessions_json()).unwrap();
        assert!(!file.contains(&sha256_hex(token.as_bytes())), "{file}");
    }

    #[test]
    fn the_stored_file_holds_no_token() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 1_000);
        let token = session_for(&rp, "Y3JlZA", 1_000);
        let path = rp.host.sessions_json();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&token), "{text}");
        let doc: Value = serde_json::from_str(&text).unwrap();
        let entry = &doc["sessions"][sha256_hex(token.as_bytes())];
        assert_eq!(entry["principal"], rp.host.passkey_iri("Y3JlZA"));
        assert_eq!(entry["grants"], json!(["brian"]));
        assert_eq!(entry["issued"], 1_000);
        assert_eq!(entry["last_seen"], 1_000);
        assert_eq!(entry["expires"], 1_000 + SESSION_SECONDS);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        }
    }

    #[test]
    fn one_passkey_signing_in_many_times_does_not_refuse_another_passkeys_sign_in() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 0);
        let reads = vec!["urn:cap:ledger:read:default".to_string()];
        for _ in 0..MAX_PENDING {
            let reader = read_passkeys(&rp.host)
                .ok()
                .and_then(|mut p| p.remove("cmVhZGVy"));
            match reader {
                Some(reader) => {
                    rp.open_session(reader, "login", None, 1_000).unwrap();
                }
                None => {
                    session_as(&rp, "cmVhZGVy", "reader", &reads, 1_000);
                }
            }
        }
        session_as(&rp, "b3duZXI", "owner", &write_scopes(), 1_000);
        let owner = read_passkeys(&rp.host).unwrap().remove("b3duZXI").unwrap();
        let opened = rp.open_session(owner, "login", None, 1_010);
        assert!(
            opened.is_ok(),
            "the owner cannot sign in: {:?}",
            opened.err()
        );
    }

    #[test]
    fn a_passkeys_sign_in_past_its_bound_ends_its_least_recently_used_session() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 0);
        let reads = vec!["urn:cap:ledger:read:default".to_string()];
        let daily = session_as(&rp, "cmVhZGVy", "reader", &reads, 1_000);
        let reader = read_passkeys(&rp.host).unwrap().remove("cmVhZGVy").unwrap();
        let mut idle = Vec::new();
        for n in 1..MAX_SESSIONS_PER_PASSKEY as u64 {
            idle.push(
                rp.open_session(reader.clone(), "login", None, 1_000 + n)
                    .unwrap()
                    .0,
            );
        }
        // The first sign-in is used again; none of the later ones is.
        let now = 1_100;
        assert!(rp.authenticate(&daily, now).is_some());
        let (newest, _) = rp.open_session(reader, "login", None, now + 1).unwrap();
        assert!(
            rp.authenticate(&daily, now + 1).is_some(),
            "the session signed in first but used just now stays"
        );
        assert!(
            rp.authenticate(&idle[0], now + 1).is_none(),
            "the least recently used session ended"
        );
        assert!(idle[1..]
            .iter()
            .all(|t| rp.authenticate(t, now + 1).is_some()));
        assert!(rp.authenticate(&newest, now + 1).is_some());
    }

    #[test]
    fn an_ended_session_stays_ended_after_a_restart() {
        use crate::operator::{end_sessions, revoke};
        use crate::Which;
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 1_000);
        let host = rp.host.clone();
        let out = session_for(&rp, "b3V0", 1_000);
        let page_all = session_for(&rp, "YWxs", 1_000);
        let cli_up = session_for(&rp, "dXA", 1_000);
        let cli_down = session_for(&rp, "ZG93bg", 1_000);
        let revoked_up = session_for(&rp, "cmV2dXA", 1_000);
        let revoked_down = session_for(&rp, "cmV2ZG93bg", 1_000);
        let kept = session_for(&rp, "a2VwdA", 1_000);

        rp.logout(&out);
        assert_eq!(rp.logout_all(&page_all, 1_001), Some(1));
        end_sessions(&host, Which::Credential("dXA"), 0).unwrap();
        revoke(&host, Which::Credential("cmV2dXA"), 0).unwrap();
        // The running server reads the log at its next request.
        assert!(rp.authenticate(&kept, 1_002).is_some());
        drop(rp);

        // While no server runs.
        end_sessions(&host, Which::Credential("ZG93bg"), 0).unwrap();
        revoke(&host, Which::Credential("cmV2ZG93bg"), 0).unwrap();

        let rp = SessionStore::open(host.clone(), 1_003);
        // The revoked passkeys enrolled again under the same id: their old sessions stay ended.
        for id in ["cmV2dXA", "cmV2ZG93bg"] {
            let mut doc: Value =
                serde_json::from_str(&std::fs::read_to_string(host.clients_json()).unwrap())
                    .unwrap();
            doc["passkeys"][id] = json!({
                "grants": ["brian"], "label": id, "public_key": "AAAA", "sign_count": 0
            });
            std::fs::write(host.clients_json(), doc.to_string()).unwrap();
        }
        for (what, token) in [
            ("signed out", &out),
            ("signed out everywhere from the page", &page_all),
            ("logout --all while up", &cli_up),
            ("logout --all while down", &cli_down),
            ("revoked while up", &revoked_up),
            ("revoked while down", &revoked_down),
        ] {
            assert!(rp.authenticate(token, 1_004).is_none(), "{what}");
        }
        assert!(
            rp.authenticate(&kept, 1_004).is_some(),
            "the others' session is kept"
        );

        // A sign-in after a logout --all is not ended by reading that line again at a restart.
        let fresh = session_for(&rp, "dXA", 1_005);
        drop(rp);
        let rp = SessionStore::open(host, 1_006);
        assert!(rp.authenticate(&fresh, 1_006).is_some());
    }

    #[test]
    fn a_budget_never_lengthens_a_session_only_a_read_does() {
        let bounds = Bounds::parse("gonk.", Some("240"), None).unwrap();
        let list = |scopes: &[&str]| scopes.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let write_bound = bounds.write_seconds();
        let longest = bounds.max_seconds();
        assert!(longest > write_bound);
        let budget = "urn:cap:store:budget:15000";
        assert_eq!(
            bounds.lifetime(&list(&[budget])),
            write_bound,
            "budget alone"
        );
        assert_eq!(
            bounds.lifetime(&list(&["urn:cap:ledger:write:acme", budget])),
            write_bound,
            "a write plus a budget"
        );
        assert_eq!(
            bounds.lifetime(&list(&["urn:cap:ledger:read:acme", budget])),
            longest,
            "a read plus a budget: the read outlasts the write bound"
        );
        assert_eq!(
            bounds.lifetime(&list(&["urn:cap:ledger:read:acme"])),
            longest,
            "the read alone, as with the budget"
        );
    }

    #[test]
    fn only_reads_outlive_twelve_hours() {
        let dir = tempfile::tempdir().unwrap();
        let bounds = Bounds::parse("gonk.", Some("240"), Some(&minutes(240 * 3600))).unwrap();
        let rp = bounded(dir.path(), bounds, 1_000);
        let reads = vec!["urn:cap:ledger:read:default".to_string()];
        let reader = session_as(&rp, "cmVhZA", "reader", &reads, 1_000);
        let writer = session_as(&rp, "d3JpdGU", "writer", &write_scopes(), 1_000);
        let widened = session_as(&rp, "d2lkZQ", "widened", &reads, 1_000);

        let twelve = 1_000 + SESSION_SECONDS;
        let who = rp.authenticate(&writer, twelve - 1).unwrap();
        assert!(!read_only(&who.scopes));
        let who = rp
            .authenticate(&writer, twelve)
            .expect("a write grant still reads");
        assert!(read_only(&who.scopes), "a write grant only reads at 12 h");
        assert!(!who.restore.is_empty());
        let who = rp
            .authenticate(&reader, twelve + 3_600)
            .expect("read-only past 12 h");
        assert_eq!(who.expires, 1_000 + 240 * 3_600);
        assert!(
            who.restore.is_empty(),
            "nothing to restore: it never could write"
        );
        assert_eq!(who.write_seconds(twelve + 3_600), 0);
        let who = rp.authenticate(&reader, 1_100).unwrap();
        assert_eq!(
            who.write_seconds(1_100),
            0,
            "a read-only grant has no write"
        );

        crate::operator::put_grant(
            &rp.host,
            &GrantName::new("widened").unwrap(),
            &write_scopes(),
            true,
        )
        .unwrap();
        let who = rp
            .authenticate(&widened, twelve + 3_600)
            .expect("a grant that can write now still reads");
        assert!(
            read_only(&who.scopes),
            "and writes no longer, 12 h after the sign-in"
        );
        assert!(!who.restore.is_empty());

        let rp = SessionStore::open(rp.host.clone(), twelve + 7_200);
        assert!(rp.authenticate(&reader, 1_000 + 239 * 3_600).is_some());
        assert!(rp.authenticate(&reader, 1_000 + 240 * 3_600).is_none());
    }

    #[test]
    fn a_short_setting_is_also_the_write_bound() {
        let dir = tempfile::tempdir().unwrap();
        let bounds = Bounds::parse("gonk.", Some("2"), Some("120")).unwrap();
        let hours = bounds.max_seconds();
        let rp = bounded(dir.path(), bounds, 1_000);
        assert_eq!(bounds.write_seconds(), hours);
        let token = session_for(&rp, "c2hvcnQ", 1_000);
        let who = rp.authenticate(&token, 1_000 + hours - 1).unwrap();
        assert!(who.restore.is_empty());
        assert_eq!(who.write_seconds(1_000 + hours - 1), 1);
        assert!(rp.authenticate(&token, 1_000 + hours).is_none());
    }

    #[test]
    fn reads_and_git_reads_get_the_read_only_session() {
        let mut git_reader = vec!["urn:cap:ledger:read:default".to_string()];
        git_reader.push("urn:cap:exec:read:git".to_string());
        assert!(read_only(&git_reader), "{git_reader:?}");
        let mut retired = vec!["urn:cap:ledger:read:default".to_string()];
        retired.push("urn:cap:exec:git".to_string());
        assert!(!read_only(&retired), "the old spelling was never a read");

        let dir = tempfile::tempdir().unwrap();
        let bounds = Bounds::parse("gonk.", Some("240"), Some(&minutes(240 * 3600))).unwrap();
        let rp = bounded(dir.path(), bounds, 1_000);
        let token = session_as(&rp, "Y29kZQ", "code-reader", &git_reader, 1_000);
        assert_eq!(bounds.lifetime(&git_reader), bounds.max_seconds());
        let who = rp
            .authenticate(&token, 1_000 + SESSION_SECONDS + 3_600)
            .expect("a git reader's session outlives 12 h");
        assert_eq!(who.expires, 1_000 + 240 * 3_600);
    }

    #[test]
    fn a_passkey_from_another_relying_party_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let rp = bounded(dir.path(), Bounds::default(), 0);
        std::fs::write(
            rp.host.clients_json(),
            json!({"passkeys": {"ZWxzZXdoZXJl": {
                "grants": ["brian"], "label": "elsewhere", "public_key": "AAAA",
                "rp_id": "gonk.example.org"
            }}})
            .to_string(),
        )
        .unwrap();
        let challenge = rp.challenge(Purpose::Login, 10).unwrap();
        let body = json!({
            "challenge": challenge,
            "id": "ZWxzZXdoZXJl",
            "authenticatorData": "AAAA",
            "clientDataJSON": "AAAA",
            "signature": "AAAA",
        });
        let site = Site::local(&rp.host, 1060);
        let refused = rp
            .login(&site, body.to_string().as_bytes(), 11)
            .expect_err("refused")
            .to_string();
        assert!(
            refused.contains("registered for the site `gonk.example.org`")
                && refused.contains("only at the site it was registered for"),
            "{refused}"
        );
    }

    /// gonk's `split_unproven` doctest and `a_budget_grant_is_kept_unproven…`'s unproven half,
    /// through the gate with gonk's policy.
    #[test]
    fn the_proof_gate_keeps_reads_and_the_unproven_families_only() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let scopes: Vec<String> = [
            "urn:cap:ledger:read:acme",
            "urn:cap:net:localhost",
            "urn:cap:ledger:write:acme",
            "urn:cap:annotate",
            "urn:cap:gonk:layers:read",
            "urn:cap:store:budget:15000",
            "urn:cap:kernel:inspect",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (kept, rest) = rp.gate(scopes.clone(), false);
        assert_eq!(
            kept,
            [
                "urn:cap:ledger:read:acme",
                "urn:cap:net:localhost",
                "urn:cap:gonk:layers:read",
                "urn:cap:store:budget:15000"
            ]
        );
        assert_eq!(
            rest,
            [
                "urn:cap:ledger:write:acme",
                "urn:cap:annotate",
                "urn:cap:kernel:inspect"
            ]
        );
        assert_eq!(rp.gate(scopes.clone(), true), (scopes, Vec::new()));
        // gonk's `only_the_budget_family_itself_is_kept`, its unproven half.
        for held in ["urn:cap:store:budgetary:1", "urn:cap:store:budget"] {
            let scopes = vec!["urn:cap:ledger:read:acme".to_string(), held.to_string()];
            assert_eq!(
                rp.gate(scopes, false).1,
                [held],
                "unproven holds back {held}"
            );
        }
        for inert in [
            "urn:cap:store:budget:forever",
            "urn:cap:store:budget:",
            "urn:cap:store:budget:*",
        ] {
            let scopes = vec!["urn:cap:ledger:read:acme".to_string(), inert.to_string()];
            assert!(rp.gate(scopes, false).1.is_empty(), "{inert} is kept");
        }
    }

    #[test]
    fn a_budget_grant_is_kept_unproven_and_past_the_write_bound() {
        let dir = tempfile::tempdir().unwrap();
        let rp = store(dir.path());
        let budget = "urn:cap:store:budget:15000".to_string();
        let scopes = vec![
            "urn:cap:ledger:read:acme".to_string(),
            "urn:cap:ledger:write:acme".to_string(),
            budget.clone(),
        ];
        let (kept, rest) = rp.gate(scopes.clone(), false);
        assert!(
            kept.contains(&budget),
            "unproven keeps the budget: {kept:?}"
        );
        assert_eq!(rest, ["urn:cap:ledger:write:acme"]);
        let (kept, rest) = split_past_write(&scopes);
        assert!(kept.contains(&budget), "{kept:?}");
        assert_eq!(rest, ["urn:cap:ledger:write:acme"]);
        // A budget never makes a read-only grant write, nor a session longer by itself.
        let reader = vec!["urn:cap:ledger:read:acme".to_string(), budget.clone()];
        assert!(split_past_write(&reader).1.is_empty());
        assert!(!read_only(&[budget]));
    }
}
