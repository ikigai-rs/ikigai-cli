//! ★ Torn files (ledger #5518): what a start does with an identity file a crash, a full disk,
//! a hand edit or a newer release left in a shape it cannot read as it is. The fixtures, in
//! `tests/fixtures/torn/`, are `ledger-v0.27.2`'s generated files with one file torn each.
//!
//! The rules are gonk's, copied: a file that cannot be read is never rewritten and never
//! backed up; a sessions file that cannot be read restores no session and is left for the
//! release that wrote it; and no session ends because `clients.json` could not be read.

mod common;

use std::path::{Path, PathBuf};

use common::gonk_host;
use ikigai_identity::{migration, Host, SessionStore};
use serde_json::Value;

const FILES: [&str; 5] = [
    "clients.json",
    "grants.json",
    "invites.json",
    "sessions.json",
    "passkeys.log",
];

fn fixture(case: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/torn")
        .join(case)
}

/// A state directory holding the fixture's files, the fixture's tokens and a time a minute
/// after they were signed in.
fn installed(case: &str) -> (tempfile::TempDir, Host, Value, u64) {
    let from = fixture(case);
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    host.keep_private().unwrap();
    for file in FILES {
        std::fs::copy(from.join(file), host.dir().join(file)).unwrap();
    }
    let tokens: Value =
        serde_json::from_str(&std::fs::read_to_string(from.join("tokens.json")).unwrap()).unwrap();
    let now = tokens["signed_at"].as_u64().unwrap() + 60;
    (home, host, tokens, now)
}

fn start(host: &Host, now: u64) -> SessionStore {
    migration::respell_grants(host, now * 1000).unwrap();
    SessionStore::open(host.clone(), now)
}

fn sessions(host: &Host) -> Value {
    serde_json::from_str(&std::fs::read_to_string(host.sessions_json()).unwrap()).unwrap()
}

fn token<'a>(tokens: &'a Value, label: &str) -> &'a str {
    tokens[label].as_str().unwrap()
}

fn backups(host: &Host) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(host.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".before-people") || n.contains(".bak"))
        .collect();
    out.sort();
    out
}

/// ★ An empty `clients.json`: the people step refuses it and writes nothing, no backup; a
/// start still opens; no session authenticates, and none is ended for it (the sessions of the
/// passkeys it held are still in `sessions.json`), so restoring the file restores them.
#[test]
fn an_empty_clients_file_is_never_rewritten_and_ends_no_session() {
    let (_home, host, tokens, now) = installed("empty-clients");
    let store = start(&host, now);
    assert_eq!(std::fs::read(host.clients_json()).unwrap(), b"");
    assert!(backups(&host).is_empty(), "{:?}", backups(&host));
    for label in ["laptop", "tablet"] {
        assert!(
            store.authenticate(token(&tokens, label), now).is_none(),
            "{label}: no passkey can be read, so no session answers"
        );
    }
    let stored = sessions(&host);
    assert_eq!(
        stored["sessions"].as_object().unwrap().len(),
        2,
        "laptop's and tablet's sessions kept (phone's ended by its revoke line): {stored}"
    );

    // The file put back, the same sessions answer again.
    std::fs::copy(
        fixture("../tag/ledger-v0.27.2").join("clients.json"),
        host.clients_json(),
    )
    .unwrap();
    for label in ["laptop", "tablet"] {
        let who = store.authenticate(token(&tokens, label), now);
        assert_eq!(who.map(|w| w.enrolled.label).as_deref(), Some(label));
    }
}

/// ★ `log_seen` past the end of `passkeys.log`: the log was replaced or cut, so it is read
/// again from its start, which can only end sessions. Phone's revoke line ends phone's
/// session; laptop's and tablet's still authenticate; `log_seen` is saved as the log's length.
#[test]
fn log_seen_past_the_logs_end_reads_the_log_from_its_start() {
    let (_home, host, tokens, now) = installed("log-seen-past-end");
    let store = start(&host, now);
    let log_len = std::fs::metadata(host.passkeys_log()).unwrap().len();
    assert_eq!(store.log_seen(), log_len);
    assert!(store.authenticate(token(&tokens, "phone"), now).is_none());
    for label in ["laptop", "tablet"] {
        let who = store.authenticate(token(&tokens, label), now);
        assert_eq!(who.map(|w| w.enrolled.label).as_deref(), Some(label));
    }
    let stored = sessions(&host);
    assert_eq!(stored["log_seen"], log_len, "{stored}");
    assert_eq!(stored["sessions"].as_object().unwrap().len(), 2, "{stored}");
    assert!(backups(&host).is_empty(), "{:?}", backups(&host));
}

/// ★ A `sessions.json` of a format this release does not know: no session is restored, and
/// the file is left as it is for the release that wrote it, with no backup.
#[test]
fn an_unknown_sessions_format_restores_nothing_and_is_left_alone() {
    let (_home, host, tokens, now) = installed("unknown-sessions-format");
    let before = std::fs::read(host.sessions_json()).unwrap();
    let store = start(&host, now);
    assert!(store.is_empty());
    for label in ["laptop", "phone", "tablet"] {
        assert!(
            store.authenticate(token(&tokens, label), now).is_none(),
            "{label}"
        );
    }
    assert_eq!(std::fs::read(host.sessions_json()).unwrap(), before);
    assert!(!host.sessions_backup().exists());
    assert!(backups(&host).is_empty(), "{:?}", backups(&host));
}
