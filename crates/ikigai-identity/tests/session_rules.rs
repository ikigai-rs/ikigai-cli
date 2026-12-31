//! What a session answers when a file cannot be read, when two requests meet, and when the
//! host's audit sink fails (review of ikigai-cli PR 832, ledger #5517).
#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::{gonk_host, TestPolicy};
use ikigai_identity::sessions::session_id;
use ikigai_identity::{
    operator, AuditRecord, AuditSink, GrantName, Host, IdentityError, Purpose, ScopePolicy,
    SessionStore, Which,
};

const NOW: u64 = 1_800_000_000;
const CLIENTS: &str = r#"{"people": {"P": {"grants": ["writer"], "label": "P"}}, "passkeys": {
    "one": {"person": "urn:iki:gonk:person:id:P", "public_key": "k"},
    "two": {"person": "urn:iki:gonk:person:id:P", "public_key": "k"}}}"#;
const GRANTS: &str =
    r#"{"writer": ["urn:cap:ledger:read:default", "urn:cap:ledger:write:default"]}"#;

/// Lines kept, or a panic on the next one.
#[derive(Default)]
struct Sink(Mutex<Vec<String>>, AtomicBool);

impl AuditSink for Sink {
    fn record(&self, r: &AuditRecord<'_>) {
        assert!(!self.1.load(Ordering::SeqCst), "the sink fails");
        let line = format!("{} {} {:?} {}", r.op, r.door, r.why, r.sessions);
        self.0.lock().unwrap().push(line);
    }
}

/// A host whose `sessions.json` holds one session of passkey `one` for each of `tokens`.
fn host_with(dir: &tempfile::TempDir, tokens: &[&str]) -> (Host, Arc<Sink>) {
    let sink = Arc::new(Sink::default());
    let mut host = gonk_host(dir.path());
    host.audit = Some(sink.clone());
    host.keep_private().unwrap();
    std::fs::write(host.clients_json(), CLIENTS).unwrap();
    std::fs::write(host.grants_json(), GRANTS).unwrap();
    let sessions: serde_json::Map<String, serde_json::Value> = tokens
        .iter()
        .map(|token| {
            let session = serde_json::json!({"principal": host.passkey_iri("one"),
                "grants": ["writer"], "issued": NOW, "last_seen": NOW, "expires": NOW + 7200,
                "proof_key": null});
            (session_id(token), session)
        })
        .collect();
    let doc = serde_json::json!({"format": 2, "log_seen": 0, "sessions": sessions});
    std::fs::write(host.sessions_json(), doc.to_string()).unwrap();
    (host, sink)
}

/// The order of `authenticate`: a session past its idle bound ends, with its record, before its
/// grant is looked at, so one whose grant no longer resolves ends too.
#[test]
fn an_idle_session_whose_grant_no_longer_resolves_is_ended_with_its_record() {
    let dir = tempfile::tempdir().unwrap();
    let (host, sink) = host_with(&dir, &["t"]);
    let store = SessionStore::open(host.clone(), NOW);
    std::fs::write(host.grants_json(), "{}").unwrap();
    assert!(store.authenticate("t", NOW + 60).is_none());
    assert_eq!(store.len(), 1, "a lost grant refuses, and ends nothing");
    assert!(sink.0.lock().unwrap().is_empty());
    assert!(store.authenticate("t", NOW + 3600).is_none());
    assert!(store.is_empty());
    assert_eq!(*sink.0.lock().unwrap(), ["session http Some(\"idle\") 1"]);
}

/// An unreadable `clients.json` or `grants.json` refuses the request and ends nothing; the
/// session is there again once the file is.
#[test]
fn an_unreadable_file_refuses_and_ends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (host, sink) = host_with(&dir, &["t"]);
    let store = SessionStore::open(host.clone(), NOW);
    for (path, text) in [(host.clients_json(), CLIENTS), (host.grants_json(), GRANTS)] {
        assert!(store.authenticate("t", NOW).is_some());
        for broken in ["", "[]", "not json"] {
            std::fs::write(&path, broken).unwrap();
            assert!(store.authenticate("t", NOW).is_none(), "{broken:?}");
        }
        std::fs::write(&path, text).unwrap();
        assert!(store.authenticate("t", NOW).is_some(), "it is back");
    }
    assert!(sink.0.lock().unwrap().is_empty());
}

/// gonk's sentence for a host with no `grants.json` at all.
#[test]
fn no_grants_file_is_named_as_gonk_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let (host, _) = host_with(&dir, &[]);
    std::fs::remove_file(host.grants_json()).unwrap();
    assert_eq!(
        ikigai_identity::sessions::scopes_of_all(&host, &["writer".to_string()])
            .unwrap_err()
            .to_string(),
        format!("no authority file at {}", host.grants_json().display())
    );
}

/// A revoke or a sign-out written while no server ran ends its sessions at the next start. That
/// is not recorded, as gonk does not; one read later is.
#[test]
fn sessions_the_log_ends_at_start_are_not_recorded_and_later_ones_are() {
    let dir = tempfile::tempdir().unwrap();
    let (host, sink) = host_with(&dir, &["t"]);
    operator::end_sessions(&host, Which::Credential("one"), NOW * 1000).unwrap();
    let store = SessionStore::open(host.clone(), NOW);
    assert!(store.is_empty());
    assert!(sink.0.lock().unwrap().is_empty());
    operator::end_sessions(&host, Which::Credential("one"), NOW * 1000).unwrap();
    assert!(store.authenticate("t", NOW).is_none());
    assert_eq!(
        *sink.0.lock().unwrap(),
        ["session cli Some(\"logout-all\") 0"]
    );
}

/// A session that signs out while other requests carry it, and while they write the file, stays
/// signed out, in memory and in the file.
#[test]
fn a_sign_out_is_not_undone_by_requests_it_meets() {
    for round in 0..8 {
        let dir = tempfile::tempdir().unwrap();
        let (host, _) = host_with(&dir, &["t", "u", "v"]);
        let store = SessionStore::open(host.clone(), NOW);
        std::thread::scope(|scope| {
            for token in ["t", "u", "v"] {
                let store = &store;
                // A minute apart, so every request writes `sessions.json`.
                scope.spawn(move || {
                    for n in 0..30 {
                        store.authenticate(token, NOW + 60 * n);
                    }
                });
            }
            std::thread::sleep(Duration::from_micros(700 * round));
            store.logout("t");
        });
        assert!(store.authenticate("t", NOW + 60).is_none());
        let again = SessionStore::open(host, NOW);
        assert!(again.authenticate("t", NOW + 60).is_none(), "in the file");
        assert_eq!(again.len(), 2);
    }
}

/// Signs `t` out while `authenticate` resolves its grant: the moment between its two looks at
/// the table.
#[derive(Default)]
struct SignsOut(OnceLock<SessionStore>);

impl ScopePolicy for SignsOut {
    fn refuse(&self, grant: &GrantName, scopes: &[String]) -> Result<(), String> {
        if let Some(store) = self.0.get() {
            store.logout("t");
        }
        TestPolicy.refuse(grant, scopes)
    }

    fn respellings(&self) -> Vec<(String, String)> {
        TestPolicy.respellings()
    }

    fn keeps_without_proof(&self, scope: &str) -> bool {
        TestPolicy.keeps_without_proof(scope)
    }
}

/// A session that ends while a request is reading the files gives that request no identity.
#[test]
fn a_session_that_ends_while_a_request_reads_the_files_is_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let (mut host, _) = host_with(&dir, &["t", "u"]);
    let policy = Arc::new(SignsOut::default());
    host.scope_policy = policy.clone();
    let store = policy.0.get_or_init(|| SessionStore::open(host, NOW));
    assert!(store.authenticate("t", NOW).is_none());
    assert!(store.authenticate("u", NOW).is_some());
}

/// ⚠ What [`AuditSink`] warns of: a sink that panics on a line read from `passkeys.log` leaves
/// the store refusing everything until the host restarts. It refuses; it never lets anyone in.
#[test]
fn a_sink_that_panics_under_the_lock_closes_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let (host, sink) = host_with(&dir, &["t"]);
    let store = SessionStore::open(host.clone(), NOW);
    assert!(store.authenticate("t", NOW).is_some());
    operator::end_sessions(&host, Which::Credential("one"), NOW * 1000).unwrap();
    sink.1.store(true, Ordering::SeqCst);
    let request = std::panic::AssertUnwindSafe(|| store.authenticate("t", NOW));
    assert!(std::panic::catch_unwind(request).is_err());
    sink.1.store(false, Ordering::SeqCst);
    assert!(store.authenticate("t", NOW).is_none());
    assert_eq!(
        store.challenge(Purpose::Login, NOW),
        Err(IdentityError::StatePoisoned)
    );
    assert_eq!(
        store.logout_session(&session_id("t"), "logout"),
        Err(IdentityError::SessionTablePoisoned)
    );
    // The line is read again at the next start, and ends the session there.
    assert!(SessionStore::open(host, NOW).is_empty());
}
