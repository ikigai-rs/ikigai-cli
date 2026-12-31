//! Passkey sessions as they are kept: `sessions.json`, its step from format 1 to 2, the
//! in-memory session table and whether its last write failed (ledger #5514), and the session
//! proof's message and key checks.
//!
//! ★ Copied, not changed, from gonk's `src/identity.rs` at `457bccd6` (ledger #5517): every
//! rule, limit and sentence is gonk's. This is the storage half of part 3; the ceremonies
//! (`register`, `login`, `reassert`, `add_grant`), `authenticate` and the sign-outs that act on
//! this table come with the rest of the part, and are listed in its pull request.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::files::{fill_random, pretty, sha256_hex, write_private};
use crate::{Host, IdentityError};

/// How long a session whose grant holds a read scope may last at most: 720 hours, the
/// largest `session_max_hours` a host admits.
pub const READ_ONLY_SESSION_SECONDS: u64 = 720 * 60 * 60;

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
    pub fn tag(self) -> u8 {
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

/// The format-1 `sessions.json` shape older hosts wrote (and, before #3388, with `grant`).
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
/// timestamp and the door-issued nonce, one per line after a fixed tag.
///
/// ```
/// use ikigai_identity::sessions::proof_message;
/// assert_eq!(proof_message("POST", "/k", 7, "n"), "gonk-proof-1\nPOST\n/k\n7\nn");
/// ```
pub fn proof_message(method: &str, target: &str, timestamp: u64, nonce: &str) -> String {
    format!("gonk-proof-1\n{method}\n{target}\n{timestamp}\n{nonce}")
}

/// The `proofKey` a sign-in body carries, checked to be a P-256 SEC1 point (base64url), or
/// `None` when the body has none (an older page, a socket caller).
pub fn proof_key_of(v: &Value) -> Result<Option<String>, IdentityError> {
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
pub fn proof_verifies(key: &str, message: &str, signature: &str) -> bool {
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

impl Session {
    // Used by `authenticate`, which lands with the rest of part 3 (ledger #5517).
    #[allow(dead_code)]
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
    // Used by the sign-outs, which land with the rest of part 3 (ledger #5517).
    #[allow(dead_code)]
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
        // `grants` as this server writes it; `grant`, one name, as servers before #3388 did.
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

/// The session table as `sessions.json` keeps it, and whether its last write failed.
///
/// What gonk's `Passkeys` holds of its sessions: [`SessionStore::open`] is the sessions half
/// of gonk's `Passkeys::with_random` (its people migration and log tail come with
/// `Identity::open`, in the rest of this part), and `save` and
/// [`sessions_unsaved`](SessionStore::sessions_unsaved) are gonk's, unchanged.
pub struct SessionStore {
    host: Host,
    state: Mutex<State>,
}

impl SessionStore {
    /// The sessions `sessions.json` keeps that have not expired at `now`, a format-1 file
    /// backed up and rewritten as format 2.
    ///
    /// With no `sessions.json`, lines already in `passkeys.log` are history: no session
    /// existed when they were written, so this server reads only what is appended after it
    /// starts. With one, it reads from where the server that wrote it stopped. (A log now
    /// shorter than that was replaced, and is read from its start, which can only end
    /// sessions.)
    pub fn open(host: Host, now: u64) -> SessionStore {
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
        let store = SessionStore {
            host,
            state: Mutex::new(state),
        };
        if let Ok(mut state) = store.state.lock() {
            store.save(&mut state);
        }
        store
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
    pub fn check_challenge(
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
    pub fn answer_challenge(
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
        let message = proof_message(&method.to_ascii_uppercase(), target, timestamp, nonce);
        proof_verifies(&key, &message, signature)
            && self.answer_challenge(nonce, expires, now).is_ok()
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
            let message = proof_message("POST", "/k", at, nonce);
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
}
