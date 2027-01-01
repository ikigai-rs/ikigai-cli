//! ★ Upgrading from the files each gonk tag's OWN binary wrote (ledger #5518).
//!
//! Every directory in `tests/fixtures/tag/` is one tag's state directory, made by
//! `tools/fixture-tag/fixture-tag.sh` (see that directory's README). Each test here runs over
//! every one of them, so a fixture added later is tested with no change to this file.
//!
//! What a start runs is gonk's order: `migration::respell_grants`, then `SessionStore::open`,
//! which runs the people step and the sessions step. Each fixture must come through with:
//! every passkey's key, label, counter and person carried; the bytes `migrated/` pins, where
//! the fixture has one; a backup holding the file before for every file a migration step
//! rewrote, and none for a file it did not; a second start that writes nothing (bytes, mtime
//! and the directory's listing); and every session the tag opened still authenticating under
//! the same token hash, unless its passkey was revoked.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use common::gonk_host;
use ikigai_identity::people::{self, read_passkeys};
use ikigai_identity::{migration, Host, SessionStore};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The files a tag leaves in its state directory that the library reads.
const FILES: [&str; 5] = [
    "clients.json",
    "grants.json",
    "invites.json",
    "sessions.json",
    "passkeys.log",
];

/// Every fixture directory, by name.
fn fixtures() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tag");
    let mut found: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    found.sort();
    assert!(!found.is_empty(), "no fixture in {}", root.display());
    found
}

fn name(fixture: &Path) -> String {
    fixture.file_name().unwrap().to_string_lossy().into_owned()
}

/// One fixture's sign-ins: when they were made, and each label's token ("" when the tag had
/// no such step).
struct Tokens {
    signed_at: u64,
    by_label: BTreeMap<String, String>,
}

fn tokens(fixture: &Path) -> Tokens {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(fixture.join("tokens.json")).unwrap())
            .unwrap();
    let mut by_label = BTreeMap::new();
    for (label, token) in doc.as_object().unwrap() {
        if let Some(token) = token.as_str() {
            by_label.insert(label.clone(), token.to_string());
        }
    }
    Tokens {
        signed_at: doc["signed_at"].as_u64().unwrap(),
        by_label,
    }
}

/// A fresh state directory holding `fixture`'s files as the tag left them: the directory 0700,
/// each file 0600.
fn installed(fixture: &Path) -> (tempfile::TempDir, Host) {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    host.keep_private().unwrap();
    for file in FILES {
        let from = fixture.join(file);
        if from.exists() {
            let to = host.dir().join(file);
            std::fs::copy(&from, &to).unwrap();
            ikigai_identity::files::restrict(&to, 0o600).unwrap();
        }
    }
    (home, host)
}

/// What a start runs, in gonk's order.
fn start(host: &Host, now: u64) -> SessionStore {
    migration::respell_grants(host, now * 1000).unwrap();
    SessionStore::open(host.clone(), now)
}

/// The directory's listing, and each file's bytes and modification time.
fn snapshot(host: &Host) -> BTreeMap<String, (Vec<u8>, SystemTime)> {
    std::fs::read_dir(host.dir())
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| {
            let bytes = std::fs::read(e.path()).unwrap();
            let modified = e.metadata().unwrap().modified().unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                (bytes, modified),
            )
        })
        .collect()
}

/// The files in the state directory whose names start with `prefix`.
fn named(host: &Host, prefix: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(host.dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(prefix))
        .collect();
    out.sort();
    out
}

fn json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex_sha256(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// ★ Every fixture upgrades: passkeys carried, the bytes `migrated/` pins, a backup for each
/// rewritten file and none for the others, and no retired grant spelling left.
#[test]
fn every_fixture_upgrades_with_its_backups() {
    for fixture in fixtures() {
        let tag = name(&fixture);
        let (_home, host) = installed(&fixture);
        let now = tokens(&fixture).signed_at + 60;
        let before: BTreeMap<&str, Option<Vec<u8>>> = FILES
            .iter()
            .map(|f| (*f, std::fs::read(fixture.join(f)).ok()))
            .collect();
        drop(start(&host, now));

        // Every passkey the tag enrolled is still enrolled, with its key, label and counter,
        // and names a person: its own one where the tag wrote one.
        if let Some(text) = &before["clients.json"] {
            let old: Value = serde_json::from_slice(text).unwrap();
            let got = read_passkeys(&host).unwrap();
            for (id, entry) in old["passkeys"].as_object().into_iter().flatten() {
                let now = got
                    .get(id)
                    .unwrap_or_else(|| panic!("{tag}: passkey {id} lost"));
                assert_eq!(now.public_key, entry["public_key"], "{tag} {id}");
                if let Some(label) = entry.get("label").and_then(Value::as_str) {
                    assert_eq!(now.label, label, "{tag} {id}");
                }
                assert_eq!(
                    u64::from(now.sign_count),
                    entry["sign_count"].as_u64().unwrap_or(0),
                    "{tag} {id}"
                );
                if let Some(person) = entry.get("person").and_then(Value::as_str) {
                    assert_eq!(now.person, person, "{tag} {id}: its person kept");
                }
                assert!(host.person_id(&now.person).is_some(), "{tag} {id}");
            }
        }

        // The bytes `migrated/` pins, where the fixture has one. `sessions.json` is compared
        // as JSON: its sessions are written in a hash map's order, which differs run to run.
        let pinned = fixture.join("migrated");
        for file in FILES {
            if !pinned.join(file).exists() {
                continue;
            }
            if file == "sessions.json" {
                assert_eq!(
                    json(&host.dir().join(file)),
                    json(&pinned.join(file)),
                    "{tag}: {file} as migrated/ pins it"
                );
            } else {
                assert_eq!(
                    std::fs::read(host.dir().join(file)).unwrap(),
                    std::fs::read(pinned.join(file)).unwrap(),
                    "{tag}: {file} as migrated/ pins it"
                );
            }
        }

        // clients.json: rewritten by the people step only with its backup, the file before.
        let clients = std::fs::read(host.clients_json()).ok();
        if clients != before["clients.json"] {
            assert_eq!(
                std::fs::read(host.people_backup()).ok(),
                before["clients.json"],
                "{tag}: the people backup is clients.json before"
            );
        } else {
            assert!(
                named(&host, "clients.json.before-people").is_empty(),
                "{tag}: nothing migrated, so no people backup"
            );
        }

        // grants.json: rewritten by the exec respelling only with its stamped backup.
        let grants = std::fs::read(host.grants_json()).ok();
        let respelled: Vec<PathBuf> = named(&host, "grants.json.bak-")
            .into_iter()
            .filter(|p| p.to_string_lossy().ends_with("-exec-split"))
            .collect();
        if grants != before["grants.json"] {
            assert_eq!(respelled.len(), 1, "{tag}: {respelled:?}");
            assert_eq!(
                std::fs::read(&respelled[0]).ok(),
                before["grants.json"],
                "{tag}: the exec-split backup is grants.json before"
            );
        } else {
            assert!(respelled.is_empty(), "{tag}: {respelled:?}");
        }
        if let Some(text) = grants {
            let text = String::from_utf8(text).unwrap();
            for (retired, _) in common::RETIRED_EXEC {
                assert!(
                    !text.contains(&format!("\"{retired}\"")),
                    "{tag}: {retired} left in {text}"
                );
            }
        }

        // sessions.json: a format-1 file is backed up once; a format-2 one never.
        let format = before["sessions.json"]
            .as_ref()
            .and_then(|t| serde_json::from_slice::<Value>(t).ok())
            .and_then(|d| d["format"].as_u64());
        if format == Some(1) {
            assert_eq!(
                std::fs::read(host.sessions_backup()).ok(),
                before["sessions.json"],
                "{tag}: the format-1 backup"
            );
        } else {
            assert!(
                !host.sessions_backup().exists(),
                "{tag}: no sessions backup"
            );
        }

        // invites.json and passkeys.log: no step of the chain writes either.
        for file in ["invites.json", "passkeys.log"] {
            assert_eq!(
                std::fs::read(host.dir().join(file)).ok(),
                before[file],
                "{tag}: {file} untouched"
            );
        }
    }
}

/// ★ A second start writes nothing: every file's bytes and modification time, and the
/// directory's listing, are as the first start left them.
#[test]
fn a_second_start_writes_nothing() {
    for fixture in fixtures() {
        let tag = name(&fixture);
        let (_home, host) = installed(&fixture);
        let now = tokens(&fixture).signed_at + 60;
        drop(start(&host, now));
        let first = snapshot(&host);
        // A coarse clock would hide a rewrite in the same tick; wait one out.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        drop(start(&host, now));
        let second = snapshot(&host);
        assert_eq!(
            first.keys().collect::<Vec<_>>(),
            second.keys().collect::<Vec<_>>(),
            "{tag}: the listing"
        );
        for (file, (bytes, modified)) in &first {
            assert_eq!(&second[file].0, bytes, "{tag}: {file}'s bytes");
            assert_eq!(&second[file].1, modified, "{tag}: {file} rewritten");
        }
        assert_eq!(people::migrate_people(&host).unwrap(), 0, "{tag}");
    }
}

/// ★ Every session the tag opened still authenticates after the upgrade, as the passkey it
/// signed in with and under the same token hash, and a proof-bound one stays bound; a
/// session of a passkey the tag revoked does not, and is gone from the file.
#[test]
fn every_fixture_session_still_authenticates_under_its_token_hash() {
    for fixture in fixtures() {
        let tag = name(&fixture);
        let (_home, host) = installed(&fixture);
        let signed = tokens(&fixture);
        let now = signed.signed_at + 60;
        for label in ["laptop", "phone"] {
            assert!(
                !signed.by_label[label].is_empty(),
                "{tag} {label}: no token"
            );
        }
        // A tag from before `sessions.json` kept its sessions in memory only, so stopping it ended
        // them: the upgrade signs nobody in, and says so for every token.
        if !fixture.join("sessions.json").exists() {
            let store = start(&host, now);
            for (label, token) in &signed.by_label {
                assert!(store.authenticate(token, now).is_none(), "{tag} {label}");
            }
            continue;
        }
        let stored_before: Value = json(&fixture.join("sessions.json"));
        let store = start(&host, now);
        let enrolled = read_passkeys(&host).unwrap();
        let mut checked = 0;
        for (label, token) in &signed.by_label {
            if token.is_empty() {
                continue;
            }
            let hash = hex_sha256(token);
            let entry = &stored_before["sessions"][&hash];
            assert!(
                entry.is_object(),
                "{tag} {label}: the tag stored its session under SHA-256(token)"
            );
            let still = enrolled.values().any(|p| &p.label == label);
            let who = store.authenticate(token, now);
            let stored = json(&host.sessions_json());
            if still {
                let who = who.unwrap_or_else(|| panic!("{tag} {label}: still signed in"));
                assert_eq!(&who.enrolled.label, label, "{tag}");
                assert!(
                    stored["sessions"][&hash].is_object(),
                    "{tag} {label}: the token hash is unchanged: {stored}"
                );
                assert_eq!(
                    store.bound(token),
                    entry["proof_key"].is_string(),
                    "{tag} {label}: proof-bound as the tag stored it"
                );
                checked += 1;
            } else {
                assert!(who.is_none(), "{tag} {label}: revoked, so signed out");
                assert!(
                    stored["sessions"].get(&hash).is_none(),
                    "{tag} {label}: gone from the file: {stored}"
                );
            }
        }
        assert!(checked > 0, "{tag}: no session was checked");
    }
}

/// ★ Ported from gonk's `a_crash_between_backup_and_rename_finishes_at_the_next_start`, run
/// from each fixture: a crash after the people backup was written and before the rename. The
/// next start finishes the migration as a clean one would, and the backup is still the file
/// before (no second, stamped one).
#[test]
fn a_crash_between_backup_and_rename_finishes_at_the_next_start_from_each_fixture() {
    for fixture in fixtures() {
        let tag = name(&fixture);
        if !fixture.join("clients.json").exists() {
            continue;
        }
        let (_clean_home, clean) = installed(&fixture);
        let clean_done = people::migrate(&clean).unwrap();

        let (_home, host) = installed(&fixture);
        let before = std::fs::read_to_string(host.clients_json()).unwrap();
        std::fs::write(host.people_backup(), &before).unwrap();
        let done = people::migrate(&host).unwrap();
        assert_eq!(done.migrated, clean_done.migrated, "{tag}");
        assert_eq!(
            std::fs::read(host.clients_json()).unwrap(),
            std::fs::read(clean.clients_json()).unwrap(),
            "{tag}: finished as a clean migration finishes"
        );
        assert_eq!(
            std::fs::read_to_string(host.people_backup()).unwrap(),
            before,
            "{tag}: the backup is still the file before"
        );
        assert!(
            named(&host, "clients.json.before-people-").is_empty(),
            "{tag}: no stamped backup"
        );
    }
}

/// ★ Ported from gonk's `a_re_upgrade_names_a_fresh_backup`, run from each fixture: after the
/// upgrade, a rollback to a release from before people enrolls one more passkey in its own
/// form. The re-upgrade migrates it, keeps any first backup as it was, and names a backup
/// holding exactly the file it started from: a fresh stamped one when the first backup is
/// there, else the first.
#[test]
fn a_re_upgrade_names_a_fresh_backup_from_each_fixture() {
    for fixture in fixtures() {
        let tag = name(&fixture);
        if !fixture.join("clients.json").exists() {
            continue;
        }
        let (_home, host) = installed(&fixture);
        drop(start(&host, tokens(&fixture).signed_at + 60));
        let first = std::fs::read(host.people_backup()).ok();

        // Rolled back: an older release enrolls a third passkey in its own form.
        let mut doc = json(&host.clients_json());
        doc["passkeys"]["cm9sbGVkLWJhY2s"] = serde_json::json!({
            "grants": ["alice"], "label": "rolled-back", "public_key": "CCCC"
        });
        std::fs::write(
            host.clients_json(),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
        let second = std::fs::read(host.clients_json()).unwrap();

        let done = people::migrate(&host).unwrap();
        assert_eq!(done.migrated, 1, "{tag}");
        let named_backup = done.backup.expect("a backup is named");
        assert_eq!(
            std::fs::read(&named_backup).unwrap(),
            second,
            "{tag}: the named backup is the file this migration started from"
        );
        let stamped = named(&host, "clients.json.before-people-");
        match first {
            Some(first) => {
                assert_eq!(
                    std::fs::read(host.people_backup()).unwrap(),
                    first,
                    "{tag}: the first backup is kept"
                );
                assert_eq!(stamped, std::slice::from_ref(&named_backup), "{tag}");
            }
            None => {
                assert_eq!(named_backup, host.people_backup(), "{tag}");
                assert!(stamped.is_empty(), "{tag}: {stamped:?}");
            }
        }
        assert!(
            read_passkeys(&host)
                .unwrap()
                .contains_key("cm9sbGVkLWJhY2s"),
            "{tag}"
        );
    }
}
