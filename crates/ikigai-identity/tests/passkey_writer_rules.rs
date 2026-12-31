//! The rules the writers of part 2 keep that a file's bytes cannot show (ledger #5516): which
//! lock each holds and in what order, the modes it leaves, that a file is replaced and never
//! rewritten in place, that the people step is written only with the command's own change,
//! that no invite code reaches a file, and that two hosts' invites stay apart. Beside them, the
//! library's part of gonk's race tests `invite_redeem_race_2777` and `passkey_revoke_race_2776`.

mod common;

use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use common::{gonk_host, owned};
use ikigai_identity::files::FileLock;
use ikigai_identity::invite::redeem;
use ikigai_identity::people::{migrate, read_passkeys, write_passkey};
use ikigai_identity::{operator, GrantName, Host, IdentityError, IriScheme, OsRandom, Which};

const READ: [&str; 1] = ["urn:cap:ledger:read:default"];
const OLD: &str = r#"{"passkeys":{"bGFwdG9w":{"grants":["viewer","writer"],"label":"laptop","public_key":"AAAA"},"cGhvbmU":{"grant":"viewer","label":"phone","public_key":"BBBB"}}}"#;
const GRANTS: &str = r#"{"viewer":["urn:cap:ledger:read:default"],"writer":["urn:cap:ledger:write:default"],"extra":["urn:cap:annotate"]}"#;

type Writer = (&'static str, fn(&Host) -> Result<(), IdentityError>);
type Lock = fn(&Host) -> Result<FileLock, IdentityError>;
/// The file a lock guards.
type Guarded = fn(&Host) -> std::path::PathBuf;

const CLIENTS: (Lock, Guarded) = (Host::lock_clients, Host::clients_json);
const INVITES: (Lock, Guarded) = (Host::lock_invites, Host::invites_json);
const GRANTS_LOCK: (Lock, Guarded) = (Host::lock_grants, Host::grants_json);

fn name(n: &str) -> GrantName {
    GrantName::new(n).unwrap()
}

/// Every writer of `clients.json` in this part.
const CLIENT_WRITERS: [Writer; 5] = [
    ("revoke", |h| {
        operator::revoke(h, Which::Label("phone"), 0).map(|_| ())
    }),
    ("add_grant", |h| {
        operator::add_grant(h, Which::Label("phone"), "extra", 0).map(|_| ())
    }),
    ("remove_grant", |h| {
        operator::remove_grant(h, Which::Label("laptop"), "viewer", 0).map(|_| ())
    }),
    ("attach", |h| {
        operator::attach(h, Which::Label("phone"), "laptop", 0).map(|_| ())
    }),
    ("migrate", |h| migrate(h).map(|_| ())),
];

/// Every writer of `invites.json`.
const INVITE_WRITERS: [Writer; 3] = [
    ("invite", |h| {
        operator::invite(h, &name("viewer"), &owned(&READ), false, 30, 0).map(|_| ())
    }),
    ("invite_person", |h| {
        operator::invite_person(h, "laptop", 30, 0).map(|_| ())
    }),
    ("redeem", |h| redeem(h, "the-code", 10).map(|_| ())),
];

fn host_with_files(home: &std::path::Path) -> Host {
    let host = gonk_host(home);
    std::fs::create_dir_all(host.dir()).unwrap();
    std::fs::write(host.clients_json(), OLD).unwrap();
    std::fs::write(host.grants_json(), GRANTS).unwrap();
    // An expired invite for `redeem` to take, keyed by the SHA-256 of `the-code`.
    std::fs::write(
        host.invites_json(),
        format!(
            r#"{{"{}":{{"grant":"x","expires":1}}}}"#,
            sha256("the-code")
        ),
    )
    .unwrap();
    host
}

fn sha256(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Run `writer` while `lock` is held: it must not finish, nor write the file the lock guards,
/// until the lock is let go. `during` runs while it waits.
fn waits_for((lock, guarded): (Lock, Guarded), (writer, run): Writer, during: impl FnOnce(&Host)) {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    let file = guarded(&host);
    let bytes = |_: &Host| std::fs::read(&file).unwrap();
    let before = bytes(&host);
    let held = lock(&host).unwrap();
    let (done, finished) = mpsc::channel();
    std::thread::scope(|scope| {
        let theirs = host.clone();
        scope.spawn(move || done.send(run(&theirs)).unwrap());
        let early = finished.recv_timeout(Duration::from_millis(200));
        assert!(early.is_err(), "{writer} did not wait for the lock");
        assert!(bytes(&host) == before, "{writer} wrote before the lock");
        during(&host);
        drop(held);
        let result = finished.recv().unwrap();
        if writer == "redeem" {
            // The invite in the file is expired: spent, then refused.
            assert_eq!(result, Err(IdentityError::InviteExpired));
        } else {
            result.expect(writer);
        }
        assert!(bytes(&host) != before, "{writer} wrote nothing");
    });
}

#[test]
fn every_writer_waits_for_its_files_lock() {
    for writer in CLIENT_WRITERS {
        waits_for(CLIENTS, writer, |_| {});
    }
    for writer in INVITE_WRITERS {
        waits_for(INVITES, writer, |_| {});
    }
}

/// `invite` writes its grant first, under the grants lock, and takes the invites lock only
/// after: while it waits for grants it holds no invites lock, and no code is written.
#[test]
fn invite_takes_the_grants_lock_before_the_invites_lock() {
    let (_, invite) = INVITE_WRITERS[0];
    waits_for(GRANTS_LOCK, ("invite", invite), |host| {
        let file = std::fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(host.dir().join(".invites.json.lock"))
            .unwrap();
        assert!(
            file.try_lock().is_ok(),
            "invite holds the invites lock early"
        );
    });
}

/// `add_grant` reads `grants.json` under the clients lock and takes no grants lock: the
/// clients lock is the one it needs, and a grants writer may run beside it.
#[test]
fn add_grant_holds_the_clients_lock_alone() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    let _grants = host.lock_grants().unwrap();
    let _invites = host.lock_invites().unwrap();
    operator::add_grant(&host, Which::Label("phone"), "extra", 0).unwrap();
    operator::remove_grant(&host, Which::Label("phone"), "extra", 0).unwrap();
    operator::revoke(&host, Which::Label("phone"), 0).unwrap();
}

/// Every file a writer here writes is 0600 whatever it was before, the log and the backup
/// too; a replaced file leaves no temporary, and a reader that opened the old one reads all
/// of it.
#[cfg(unix)]
#[test]
fn every_file_is_private_and_replaced_whole() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    for (writer, run) in CLIENT_WRITERS.into_iter().chain(INVITE_WRITERS) {
        let home = tempfile::tempdir().unwrap();
        let host = host_with_files(home.path());
        let target = if CLIENT_WRITERS.iter().any(|(w, _)| *w == writer) {
            host.clients_json()
        } else {
            host.invites_json()
        };
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let old = std::fs::read_to_string(&target).unwrap();
        let mut reader = std::fs::File::open(&target).unwrap();
        run(&host)
            .or_else(|e| match e {
                IdentityError::InviteExpired => Ok(()),
                e => Err(e),
            })
            .expect(writer);
        assert_ne!(std::fs::read_to_string(&target).unwrap(), old, "{writer}");
        let mut text = String::new();
        reader.read_to_string(&mut text).unwrap();
        assert_eq!(text, old, "{writer} rewrote its file in place");
        assert_eq!(mode(&target), 0o600, "{writer}");
        for path in [host.passkeys_log(), host.people_backup()] {
            if path.exists() {
                assert_eq!(mode(&path), 0o600, "{writer}: {}", path.display());
            }
        }
        for entry in std::fs::read_dir(host.dir()).unwrap() {
            let file = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!file.ends_with(".tmp"), "{writer}: {file}");
        }
        assert_eq!(
            host.passkeys_log().exists(),
            ["revoke", "add_grant", "remove_grant", "attach"].contains(&writer),
            "{writer}: the log"
        );
    }
}

/// ★ Ledger #4432: a command that writes `clients.json` runs the people step in memory and
/// writes it only with its own change. A refusal on an old file leaves it byte for byte and
/// takes no backup; a success writes ONE file, the migration and the change together, with the
/// file before people as its backup.
#[test]
fn the_people_step_is_written_only_with_the_commands_own_change() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    for refused in [
        operator::revoke(&host, Which::Label("tablet"), 0).map(|_| ()),
        operator::add_grant(&host, Which::Label("phone"), "nobody", 0).map(|_| ()),
        operator::remove_grant(&host, Which::Label("phone"), "viewer", 0).map(|_| ()),
        operator::attach(&host, Which::Label("phone"), "tablet", 0).map(|_| ()),
    ] {
        assert!(refused.is_err());
        assert_eq!(std::fs::read_to_string(host.clients_json()).unwrap(), OLD);
        assert!(!host.people_backup().exists());
    }
    operator::revoke(&host, Which::Label("phone"), 0).unwrap();
    assert_eq!(
        std::fs::read_to_string(host.people_backup()).unwrap(),
        OLD,
        "the backup is the file from before people"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.clients_json()).unwrap()).unwrap();
    assert!(doc["passkeys"].get("cGhvbmU").is_none(), "revoked");
    assert!(
        doc["passkeys"]["bGFwdG9w"]["person"].is_string(),
        "migrated in the same write"
    );
    // Both passkeys got a person; the revoked one's person stays, as `revoke` leaves people.
    assert_eq!(doc["people"].as_object().unwrap().len(), 2);
}

/// No invite code reaches any file: `invites.json` keys its SHA-256, and nothing else names
/// it, before or after it is redeemed.
#[test]
fn no_invite_code_is_written_only_its_sha256() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    let code = operator::invite(&host, &name("viewer"), &owned(&READ), false, 30, 10).unwrap();
    let (person_code, _, _) = operator::invite_person(&host, "laptop", 30, 10).unwrap();
    let invites = std::fs::read_to_string(host.invites_json()).unwrap();
    assert!(invites.contains(&sha256(&code)), "{invites}");
    assert!(invites.contains(&sha256(&person_code)), "{invites}");
    let everything = |host: &Host| {
        let mut text = String::new();
        for entry in std::fs::read_dir(host.dir()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            text.push_str(&String::from_utf8_lossy(&bytes));
        }
        text
    };
    for code in [&code, &person_code] {
        assert!(!everything(&host).contains(code.as_str()), "{code}");
    }
    redeem(&host, &code, 11).unwrap();
    operator::add_grant(&host, Which::Label("phone"), "extra", 12).unwrap();
    for code in [&code, &person_code] {
        assert!(!everything(&host).contains(code.as_str()), "{code}");
    }
}

/// An invite of one host does not redeem at another, and is still good at its own.
#[test]
fn an_invite_of_one_host_does_not_redeem_at_another() {
    let a_home = tempfile::tempdir().unwrap();
    let b_home = tempfile::tempdir().unwrap();
    let a = gonk_host(a_home.path());
    let b = Host {
        state_dir: b_home.path().join("second"),
        iri: IriScheme {
            person: "urn:iki:second:person:id:".into(),
            passkey: "urn:iki:second:passkey:".into(),
            client: "urn:iki:host:second:client:".into(),
            legacy_client: "urn:iki:second:client:".into(),
        },
        log_prefix_short: "second:".into(),
        name: "second".into(),
        random: Arc::new(OsRandom),
        ..gonk_host(b_home.path())
    };
    let code = operator::invite(&a, &name("viewer"), &owned(&READ), false, 30, 10).unwrap();
    operator::invite(&b, &name("viewer"), &owned(&READ), false, 30, 10).unwrap();
    assert_eq!(redeem(&b, &code, 11), Err(IdentityError::InviteInvalid));
    assert_eq!(
        ikigai_identity::invite::invite_grant(&b, &code),
        Err(IdentityError::InviteInvalid)
    );
    assert_eq!(redeem(&a, &code, 11).unwrap(), "viewer");

    // Each names its people and passkeys under its own prefixes, and logs its own classes.
    std::fs::write(b.clients_json(), OLD).unwrap();
    std::fs::write(b.grants_json(), GRANTS).unwrap();
    let phone = operator::revoke(&b, Which::Label("phone"), 0).unwrap();
    assert!(phone.person.starts_with("urn:iki:second:person:id:"));
    let log = std::fs::read_to_string(b.passkeys_log()).unwrap();
    assert!(
        log.contains(" second:PasskeyRevoked urn:iki:second:passkey:cGhvbmU label=phone"),
        "{log}"
    );
    assert!(!a.passkeys_log().exists());
}

/// Ledger #2777, the library's part of `a_redeemed_invite_is_not_revived_by_a_concurrent_invite`:
/// each round issues one invite, then redeems it and issues a second for the same grant at
/// once. Whatever order they land in, the redeemed code must not redeem again and the new one
/// must.
#[test]
fn a_redeemed_invite_is_not_revived_by_a_concurrent_invite() {
    let rounds: u32 = std::env::var("RACE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let mut violations = Vec::new();
    for round in 0..rounds {
        let home = tempfile::tempdir().unwrap();
        let host = gonk_host(home.path());
        let first = operator::invite(&host, &name("person"), &owned(&READ), false, 30, 10).unwrap();
        let barrier = Barrier::new(2);
        let (redeemed, second) = std::thread::scope(|s| {
            let redeeming = s.spawn(|| {
                barrier.wait();
                redeem(&host, &first, 10)
            });
            let inviting = s.spawn(|| {
                barrier.wait();
                operator::invite(&host, &name("person"), &owned(&READ), false, 30, 10)
            });
            (redeeming.join().unwrap(), inviting.join().unwrap())
        });
        let mut broken = Vec::new();
        if let Err(e) = &redeemed {
            broken.push(format!("the redeem failed: {e}"));
        }
        match &second {
            Err(e) => broken.push(format!("the invite failed: {e}")),
            Ok(code) => {
                if let Err(e) = redeem(&host, code, 10) {
                    broken.push(format!("the new invite does not work: {e}"));
                }
            }
        }
        if redeem(&host, &first, 10).is_ok() {
            broken.push("the redeemed invite redeemed again".to_string());
        }
        if !broken.is_empty() {
            violations.push(format!("round {round}: {}", broken.join("; ")));
        }
    }
    assert!(
        violations.is_empty(),
        "{}/{rounds} rounds broke the single-use invite:\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// Ledger #2776, the library's part of `a_revoke_is_not_undone_by_a_concurrent_sign_in`: a
/// sign-in writes its counter back holding the clients lock from its read to its write, and
/// only for a passkey still enrolled. A revoke racing it waits for that lock, so it is never
/// undone; a sign-in after it finds the passkey gone and writes nothing back.
#[test]
fn a_revoke_is_not_undone_by_a_concurrent_counter_write() {
    for round in 0..30 {
        let home = tempfile::tempdir().unwrap();
        let host = host_with_files(home.path());
        migrate(&host).unwrap();
        let barrier = Barrier::new(2);
        std::thread::scope(|s| {
            s.spawn(|| {
                barrier.wait();
                // What a sign-in does with a moved counter (part 3 moves the sign-in itself).
                let lock = host.lock_clients().unwrap();
                if let Some(mut phone) = read_passkeys(&host).unwrap().remove("cGhvbmU") {
                    phone.sign_count += 1;
                    write_passkey(&host, &lock, &phone).unwrap();
                }
            });
            s.spawn(|| {
                barrier.wait();
                operator::revoke(&host, Which::Label("phone"), 0).unwrap();
            });
        });
        assert!(
            !read_passkeys(&host).unwrap().contains_key("cGhvbmU"),
            "round {round}: the revoked passkey is enrolled again"
        );
    }
}
