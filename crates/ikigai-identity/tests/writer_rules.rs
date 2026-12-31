//! The rules every writer keeps that the snapshot's bytes cannot show: which lock it holds
//! and in what order, that the directory is private first, that a file is replaced and never
//! rewritten in place, and the refusals the other tests do not reach (ledger #5515).

mod common;

use std::sync::mpsc;
use std::time::Duration;

use common::{gonk_host, owned};
use ikigai_identity::files::FileLock;
use ikigai_identity::{certificate, migration, operator, GrantName, Host, IdentityError};

const OLD: &str = r#"{"w":["urn:cap:exec:git"]}"#;
const CLIENTS: &str = r#"{"clients":{"ab":"w","cd":{"label":"spare"}},"default":"w"}"#;

type Writer = (&'static str, fn(&Host) -> Result<(), IdentityError>);
type Lock = fn(&Host) -> Result<FileLock, IdentityError>;

fn name(n: &str) -> GrantName {
    GrantName::new(n).unwrap()
}

fn enrol(host: &Host) -> Result<(), IdentityError> {
    certificate::enrol(host, &name("new"), "ef", &owned(&["x"]), false)
}

const CLIENT_WRITERS: [Writer; 4] = [
    ("enrol", enrol),
    ("unenrol", |h| certificate::unenrol(h, "ab").map(|_| ())),
    ("rotate_enrolment", |h| {
        certificate::rotate_enrolment(h, "ab", "12").map(|_| ())
    }),
    ("remove_client", |h| {
        certificate::remove_client(h, "ab", false).map(|_| ())
    }),
];

const GRANT_WRITERS: [Writer; 4] = [
    ("enrol", enrol),
    ("put_grant", |h| {
        operator::put_grant(h, &name("w"), &owned(&["x"]), true)
    }),
    ("set_grant", |h| {
        operator::set_grant(h, &name("w"), &owned(&["x"]), true, 0).map(|_| ())
    }),
    ("respell_grants", |h| {
        migration::respell_grants(h, 0).map(|_| ())
    }),
];

fn host_with_files(home: &std::path::Path) -> Host {
    let host = gonk_host(home);
    std::fs::create_dir_all(host.dir()).unwrap();
    std::fs::write(host.grants_json(), OLD).unwrap();
    std::fs::write(host.clients_json(), CLIENTS).unwrap();
    host
}

/// Run `writer` while `lock` is held: it must not finish, nor write either file, until the
/// lock is let go. `during` runs while it waits.
fn waits_for(lock: Lock, (writer, run): Writer, during: impl FnOnce(&Host)) {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    let held = lock(&host).unwrap();
    let (done, finished) = mpsc::channel();
    std::thread::scope(|scope| {
        let theirs = host.clone();
        scope.spawn(move || done.send(run(&theirs)).unwrap());
        let early = finished.recv_timeout(Duration::from_millis(200));
        assert!(early.is_err(), "{writer} did not wait for the lock");
        assert_eq!(std::fs::read_to_string(host.grants_json()).unwrap(), OLD);
        assert_eq!(
            std::fs::read_to_string(host.clients_json()).unwrap(),
            CLIENTS
        );
        during(&host);
        drop(held);
        finished.recv().unwrap().expect(writer);
    });
}

/// Each writer of a file holds that file's lock from its read to its rename.
#[test]
fn every_writer_waits_for_its_files_lock() {
    for writer in CLIENT_WRITERS {
        waits_for(Host::lock_clients, writer, |_| {});
    }
    for writer in GRANT_WRITERS {
        waits_for(Host::lock_grants, writer, |_| {});
    }
}

/// `enrol` needs two locks, and takes clients first: while it waits for grants, clients is
/// held.
#[test]
fn enrol_takes_the_clients_lock_before_the_grants_lock() {
    waits_for(Host::lock_grants, ("enrol", enrol), |host| {
        let file = std::fs::File::options()
            .write(true)
            .open(host.dir().join(".clients.json.lock"))
            .unwrap();
        assert!(file.try_lock().is_err(), "enrol holds no clients lock yet");
    });
}

/// `enrol` writes the grant before the entry that names it, so a stop between the two leaves
/// no certificate enrolled under a grant that is not there.
#[test]
fn enrol_writes_the_grant_before_the_client() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    enrol(&host).unwrap();
    let modified = |path| std::fs::metadata(path).unwrap().modified().unwrap();
    assert!(modified(host.grants_json()) <= modified(host.clients_json()));
}

/// Every writer makes the directory 0700 itself, whichever of them runs first, and narrows
/// one that is wider (ledger #5472).
#[cfg(unix)]
#[test]
fn every_writer_makes_the_directory_private() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |host: &Host| std::fs::metadata(host.dir()).unwrap().permissions().mode() & 0o777;
    let writers = CLIENT_WRITERS.into_iter().chain(GRANT_WRITERS);
    // `respell_grants` writes only where a grants file is already there, as gonk's does.
    for (writer, run) in writers.filter(|(writer, _)| *writer != "respell_grants") {
        let home = tempfile::tempdir().unwrap();
        let host = gonk_host(home.path());
        let _ = run(&host);
        assert_eq!(mode(&host), 0o700, "{writer} in an empty home");
        std::fs::set_permissions(host.dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = run(&host);
        assert_eq!(mode(&host), 0o700, "{writer} in a wide directory");
    }
}

/// A file is replaced, never rewritten in place: a reader that opened the old one still
/// reads all of it, and no temporary is left.
#[cfg(unix)]
#[test]
fn a_write_replaces_the_file_and_leaves_no_temporary() {
    use std::io::Read;
    for (writer, run) in GRANT_WRITERS {
        let home = tempfile::tempdir().unwrap();
        let host = host_with_files(home.path());
        let mut old = std::fs::File::open(host.grants_json()).unwrap();
        run(&host).unwrap();
        assert_ne!(std::fs::read_to_string(host.grants_json()).unwrap(), OLD);
        let mut text = String::new();
        old.read_to_string(&mut text).unwrap();
        assert_eq!(text, OLD, "{writer}");
        for entry in std::fs::read_dir(host.dir()).unwrap() {
            let file = entry.unwrap().file_name();
            assert!(!file.to_string_lossy().ends_with(".tmp"), "{file:?}");
        }
    }
}

/// A grant stored as an object keeps its other fields through `set_grant`.
#[test]
fn set_grant_keeps_an_object_grants_other_fields() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    std::fs::write(
        host.grants_json(),
        r#"{"w":{"scopes":["x"],"note":"by hand"}}"#,
    )
    .unwrap();
    operator::set_grant(&host, &name("w"), &owned(&["y"]), true, 0).unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.grants_json()).unwrap()).unwrap();
    assert_eq!(
        doc["w"],
        serde_json::json!({"scopes": ["y"], "note": "by hand"})
    );
}

/// Removing a client by name takes its enrollment with its bundle, and a name that is a path
/// is refused before anything is looked at.
#[test]
fn removing_by_name_unenrolls_and_refuses_a_path() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    let identity = ikigai_quic::generate();
    let fingerprint = ikigai_quic::fingerprint_of_pem(&identity.cert_pem).unwrap();
    for dir in [
        host.clients_dir().join("laptop"),
        host.dir().join("outside"),
    ] {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("client.crt"), &identity.cert_pem).unwrap();
    }
    certificate::enrol(&host, &name("new"), &fingerprint, &owned(&["x"]), false).unwrap();

    let refused = certificate::remove_client(&host, "../../outside", true).unwrap_err();
    assert!(matches!(refused, IdentityError::Name { .. }), "{refused}");
    assert!(host.dir().join("outside").join("client.crt").is_file());

    certificate::remove_client(&host, "laptop", true).unwrap();
    let text = std::fs::read_to_string(host.clients_json()).unwrap();
    let left = certificate::parse_enrolment(&text).unwrap();
    assert!(!left.is_enrolled(&fingerprint));
    // What is left, as a host lists it.
    assert_eq!(
        left.clients().collect::<Vec<_>>(),
        [("ab", Some("w")), ("cd", None)]
    );
}

/// The refusals no other test reads whole.
#[test]
fn the_remaining_refusals_are_word_for_word() {
    let home = tempfile::tempdir().unwrap();
    let host = host_with_files(home.path());
    let grants = host.grants_json().display().to_string();
    let changed = operator::put_grant(&host, &name("w"), &owned(&["x"]), false)
        .unwrap_err()
        .to_string();
    assert_eq!(
        changed,
        format!(
            "grant `w` already exists in {grants} with different scopes — nothing was written. \
             Replacing it would NARROW it and widen it:\n    removes  urn:cap:exec:git\n    \
             adds     x\nUse --force to replace it, which changes every identity enrolled under it"
        )
    );

    std::fs::write(host.grants_json(), "[]").unwrap();
    let not_an_object = operator::put_grant(&host, &name("w"), &[], true).unwrap_err();
    assert_eq!(
        not_an_object.to_string(),
        format!("{grants}: must be a JSON object")
    );

    std::fs::write(host.clients_json(), r#"{"clients":{"ab":{"label":"x"}}}"#).unwrap();
    let unnamed = certificate::rotate_enrolment(&host, "ab", "cd").unwrap_err();
    assert_eq!(
        unnamed.to_string(),
        "the old certificate's enrollment names no grant"
    );
}
