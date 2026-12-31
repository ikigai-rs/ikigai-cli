//! What no other test of part 2 would notice being broken (review of ikigai-cli PR 831, ledger
//! #5516): the expiry of an invite with none, who an invite and a label are compared with, what
//! an invite writer drops, whose policy a widening asks, that an unwritable backup stops the
//! people step, and that nothing a person types splits a `passkeys.log` line.
#![cfg(unix)]

use crate::common;

use common::{gonk_host, owned};
use ikigai_identity::invite::{invite_grant, redeem, refuse_taken_label};
use ikigai_identity::people::{checked_passkeys, migrate, read_passkeys};
use ikigai_identity::{operator, passkeys_log, GrantName, Host, IdentityError, Random, Which};

const OLD: &str = r#"{"passkeys":{"bGFwdG9w":{"grants":["viewer","writer"],"label":"laptop","public_key":"AAAA"},"cGhvbmU":{"grant":"viewer","label":"phone","public_key":"BBBB"}}}"#;
const GRANTS: &str = r#"{"viewer":["urn:cap:ledger:read:default"],"writer":["urn:cap:ledger:write:default"],"broad":["urn:cap:store:read"],"empty":[]}"#;

fn host_with(home: &tempfile::TempDir, clients: &str) -> Host {
    let host = gonk_host(home.path());
    std::fs::create_dir_all(host.dir()).unwrap();
    std::fs::write(host.clients_json(), clients).unwrap();
    std::fs::write(host.grants_json(), GRANTS).unwrap();
    host
}

fn sha256(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn an_invite_with_no_expiry_has_expired_and_a_writer_drops_it() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    let entry =
        |code: &str, rest: &str| format!(r#""{}":{{"grant":"viewer"{rest}}}"#, sha256(code));
    let write = || {
        let live = entry("live", r#","expires":101"#);
        let spent = entry("spent", r#","expires":100"#);
        let text = format!("{{{},{live},{spent}}}", entry("none", ""));
        std::fs::write(host.invites_json(), text).unwrap();
    };
    write();
    assert_eq!(redeem(&host, "none", 0), Err(IdentityError::InviteExpired));
    assert_eq!(redeem(&host, "live", 100).unwrap(), "viewer");

    let viewer = GrantName::new("viewer").unwrap();
    let scopes = owned(&["urn:cap:ledger:read:default"]);
    for person in [false, true] {
        write();
        if person {
            operator::invite_person(&host, "laptop", 30, 100).unwrap();
        } else {
            operator::invite(&host, &viewer, &scopes, false, 30, 100).unwrap();
        }
        let text = std::fs::read_to_string(host.invites_json()).unwrap();
        assert!(text.contains(&sha256("live")), "{text}");
        assert!(!text.contains(&sha256("spent")), "{text}");
        assert!(!text.contains(&sha256("none")), "{text}");
    }
}

#[test]
fn reading_an_invite_waits_for_the_invites_lock() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    let held = host.lock_invites().unwrap();
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| invite_grant(&host, "nope"));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!reading.is_finished(), "invite_grant did not wait");
        drop(held);
        assert_eq!(reading.join().unwrap(), Err(IdentityError::InviteInvalid));
    });
}

#[test]
fn labels_compare_exactly() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    let enrolled = read_passkeys(&host).unwrap();
    assert!(refuse_taken_label(&enrolled, "phone").is_err());
    assert_eq!(refuse_taken_label(&enrolled, "Phone"), Ok(()));
}

/// ★ A widening asks the host's policy about the grant as `grants.json` holds it NOW, and a
/// refusal leaves every file as it was.
#[test]
fn a_grant_the_policy_refuses_is_never_added() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    for (grant, says) in [
        ("broad", "names the broad `urn:cap:store:read`"),
        ("empty", "grants no scopes"),
    ] {
        let refused = operator::add_grant(&host, Which::Label("phone"), grant, 0)
            .unwrap_err()
            .to_string();
        assert!(refused.contains(says), "{refused}");
        assert_eq!(std::fs::read_to_string(host.clients_json()).unwrap(), OLD);
        assert!(!host.passkeys_log().exists());
        assert!(!host.people_backup().exists());
    }
}

/// The backup is taken BEFORE the file is written: when it cannot be, nothing is migrated.
#[test]
fn a_people_backup_that_cannot_be_written_stops_the_migration() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    std::fs::create_dir(host.people_backup()).unwrap();
    assert!(migrate(&host).is_err());
    assert_eq!(std::fs::read_to_string(host.clients_json()).unwrap(), OLD);
    assert!(operator::revoke(&host, Which::Label("phone"), 0).is_err());
    assert_eq!(std::fs::read_to_string(host.clients_json()).unwrap(), OLD);
}

/// Every re-upgrade of a different file keeps its own backup, two in one second included.
#[test]
fn stamped_backups_never_replace_each_other() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    let files: Vec<String> = (0..4).map(|n| format!("{OLD}{}", "\n".repeat(n))).collect();
    let mut kept = std::collections::BTreeMap::new();
    for text in &files {
        std::fs::write(host.clients_json(), text).unwrap();
        let backup = migrate(&host).unwrap().backup.unwrap();
        assert!(kept.insert(backup, text.clone()).is_none(), "a name reused");
    }
    for (path, text) in kept {
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "{path:?}");
    }
}

#[test]
fn a_label_cannot_split_or_forge_a_log_line() {
    let home = tempfile::tempdir().unwrap();
    let label =
        "x\r\n2026 gonk:PasskeyRevoked urn:iki:gonk:passkey:cGhvbmU label=a added=b\u{2028}%0A";
    let mut doc: serde_json::Value = serde_json::from_str(OLD).unwrap();
    doc["passkeys"]["cGhvbmU"]["label"] = label.into();
    let host = host_with(&home, &doc.to_string());
    operator::add_grant(&host, Which::Label(label), "writer", 0).unwrap();
    let log = std::fs::read_to_string(host.passkeys_log()).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(log.is_ascii(), "{log}");
    // Time, class, passkey, label, grant, added, by, person: eight fields and no more.
    assert_eq!(log.split_whitespace().count(), 8, "{log}");
    let changes = passkeys_log::grant_changes(&host).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].grant, "writer");
}

/// A log that cannot be read is an error, never an empty history.
#[test]
fn an_unreadable_log_is_not_an_empty_one() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    assert_eq!(passkeys_log::grant_changes(&host), Ok(Vec::new()));
    std::fs::create_dir(host.passkeys_log()).unwrap();
    assert!(passkeys_log::grant_changes(&host).is_err());
}

/// A file the QUIC door would not read is refused by every passkey command, and an entry that
/// names one grant twice, or two lists that disagree, is refused too.
#[test]
fn a_file_either_door_refuses_is_never_rewritten() {
    let phone = r#""label":"phone","public_key":"k""#;
    for (clients, says) in [
        (
            format!(r#"{{"clients":[],"passkeys":{{"cGhvbmU":{{"grant":"viewer",{phone}}}}}}}"#),
            "must be an object",
        ),
        (
            format!(r#"{{"passkeys":{{"cGhvbmU":{{"grants":["viewer","viewer"],{phone}}}}}}}"#),
            "twice",
        ),
        (
            format!(
                r#"{{"passkeys":{{"cGhvbmU":{{"grants":["viewer"],"grant":"writer",{phone}}}}}}}"#
            ),
            "disagree",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let host = host_with(&home, &clients);
        let said = checked_passkeys(&host).unwrap_err().to_string();
        assert!(said.contains(says), "{said}");
        for refused in [
            operator::revoke(&host, Which::Label("phone"), 0),
            operator::add_grant(&host, Which::Label("phone"), "writer", 0),
        ] {
            assert!(refused.unwrap_err().to_string().contains(says));
        }
        assert_eq!(
            std::fs::read_to_string(host.clients_json()).unwrap(),
            clients
        );
    }
}

/// ★ An attach whose line cannot be written is undone: the passkey names its own person again
/// and holds that person's grants, not the other's.
#[test]
fn an_unrecorded_attach_is_undone() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, OLD);
    migrate(&host).unwrap();
    let before = std::fs::read_to_string(host.clients_json()).unwrap();
    std::fs::create_dir(host.passkeys_log()).unwrap();
    let refused = operator::attach(&host, Which::Label("phone"), "laptop", 0).unwrap_err();
    assert!(refused.to_string().contains("was NOT attached"));
    let read = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
    let mut before = read(&before);
    // The write back states the counter an entry from before people had left out.
    before["passkeys"]["cGhvbmU"]["sign_count"] = 0.into();
    let after = read(&std::fs::read_to_string(host.clients_json()).unwrap());
    assert_eq!(after, before);
}

/// A random source that fails issues no invite.
#[test]
fn a_failed_random_source_issues_no_invite() {
    struct Failing;
    impl Random for Failing {
        fn fill(&self, _: &mut [u8]) -> Result<(), String> {
            Err("no bytes".into())
        }
    }
    let home = tempfile::tempdir().unwrap();
    let host = Host {
        random: std::sync::Arc::new(Failing),
        ..host_with(&home, OLD)
    };
    let failed = Err(IdentityError::Random("no bytes".into()));
    let viewer = GrantName::new("viewer").unwrap();
    let scopes = owned(&["urn:cap:ledger:read:default"]);
    let invited = operator::invite(&host, &viewer, &scopes, false, 30, 0);
    assert_eq!(invited, failed);
    let invited = operator::invite_person(&host, "laptop", 30, 0).map(|(code, _, _)| code);
    assert_eq!(invited, failed);
    assert!(!host.invites_json().exists());
}

/// A person with no label reads as its first grant; a start over a file the QUIC door would not
/// read migrates nothing.
#[test]
fn a_person_with_no_label_and_a_file_the_door_refuses() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with(&home, r#"{"people":{"A":{"grants":["viewer"]}}}"#);
    let (iri, person) = operator::resolve_person(&host, "viewer").unwrap();
    assert_eq!((iri, person.label), (host.person_iri("A"), "viewer".into()));

    let torn = OLD.replacen('{', r#"{"clients":[],"#, 1);
    std::fs::write(host.clients_json(), &torn).unwrap();
    assert!(migrate(&host).is_err());
    assert_eq!(std::fs::read_to_string(host.clients_json()).unwrap(), torn);
    assert!(!host.people_backup().exists());
}
