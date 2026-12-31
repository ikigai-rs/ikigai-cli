//! ★ A `Host` with gonk's values writes the bytes gonk's own snapshot holds (ledger #5515).
//!
//! `tests/snapshots/quic-map.txt` is a copy of `ikigai-gonk`'s
//! `tests/snapshots/identity/quic-map.txt` at `4d5d4d6f`. Its test (`the_quic_certificate_map_child`
//! in gonk's `tests/identity_snapshots_5011.rs`) drives `quic::enrol` and `quic::remove_client`
//! and records `clients.json` and `grants.json` after each step, and each client's principal.
//! This test makes the same calls through the library, from the same first files, and
//! compares every step's files, the removal's answer and its refusal, and every client IRI.
//! The minter's lines and the grants' scopes come from code that does not move, and are not
//! compared.

mod common;

use common::gonk_host;
use ikigai_identity::{certificate, GrantName};

const SNAPSHOT: &str = include_str!("snapshots/quic-map.txt");

const PERSONS_CLIENT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const MACHINE_CLIENT: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const LABEL_ONLY_CLIENT: &str = "3333333333333333333333333333333333333333333333333333333333333333";

/// The `clients.json` and `grants.json` the snapshot printed after step `n`.
fn files_at(n: usize) -> (String, String) {
    let head = format!("### step {n}: ");
    let start = SNAPSHOT.find(&head).expect("the step");
    let step = &SNAPSHOT[start..];
    let between = |from: &str, to: &str| {
        let at = step.find(from).expect(from) + from.len();
        let len = step[at..].find(to).expect(to);
        step[at..at + len].to_string()
    };
    (
        between("== clients.json\n", "\n== grants.json\n"),
        between("== grants.json\n", "\n\n"),
    )
}

fn scopes_of(grants: &str, name: &str) -> Vec<String> {
    let doc: serde_json::Value = serde_json::from_str(grants).unwrap();
    doc[name]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn a_host_with_gonks_values_writes_gonks_bytes() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let now = |host: &ikigai_identity::Host| {
        let read = |path: std::path::PathBuf| {
            std::fs::read_to_string(path)
                .unwrap_or_else(|_| "<absent>".to_string())
                .trim_end()
                .to_string()
        };
        (read(host.clients_json()), read(host.grants_json()))
    };

    // Step 1's files are the test's own first files; step 2 changes nothing.
    let (clients, grants) = files_at(1);
    std::fs::create_dir_all(host.dir()).unwrap();
    std::fs::write(host.clients_json(), &clients).unwrap();
    std::fs::write(host.grants_json(), &grants).unwrap();
    assert_eq!(now(&host), files_at(2));
    let write = scopes_of(&grants, "writer");
    let read = scopes_of(&grants, "machine");
    // The steps below each change a file, so a pass is not one step's bytes read six times.
    for n in 2..6 {
        assert_ne!(files_at(n), files_at(n + 1), "steps {n} and {}", n + 1);
    }

    // Step 3: `client add --force` enrolls the machine client under `writer`.
    certificate::enrol(
        &host,
        &GrantName::new("writer").unwrap(),
        MACHINE_CLIENT,
        &write,
        true,
    )
    .unwrap();
    assert_eq!(now(&host), files_at(3), "step 3");

    // Step 4: `shared` widened by hand, as the snapshot's test does.
    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.grants_json()).unwrap()).unwrap();
    doc["shared"] = serde_json::json!(write);
    std::fs::write(
        host.grants_json(),
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .unwrap();
    assert_eq!(now(&host), files_at(4), "step 4");

    // Step 5: `client remove --fingerprint`, then again.
    let removed = certificate::remove_client(&host, MACHINE_CLIENT, false).unwrap();
    let line = format!(
        "client remove --fingerprint: bundle {:?}, unenrolled {:?}\n",
        removed.bundle, removed.unenrolled
    );
    assert!(SNAPSHOT.contains(&line), "{line}");
    assert_eq!(now(&host), files_at(5), "step 5");
    let again = certificate::remove_client(&host, MACHINE_CLIENT, false)
        .unwrap_err()
        .to_string();
    let line = format!(
        "client remove --fingerprint again: {}\n\n",
        again.replace(&home.path().display().to_string(), "<home>")
    );
    assert!(SNAPSHOT.contains(&line), "{line}");

    // Step 6: the revoked client is enrolled again under `machine`.
    certificate::enrol(
        &host,
        &GrantName::new("machine").unwrap(),
        MACHINE_CLIENT,
        &read,
        false,
    )
    .unwrap();
    assert_eq!(now(&host), files_at(6), "step 6");

    // Every principal the snapshot names is the library's client IRI.
    for fingerprint in [PERSONS_CLIENT, MACHINE_CLIENT, LABEL_ONLY_CLIENT] {
        let principal = format!(
            "capability principal: Some({:?})",
            certificate::client_iri(&host, fingerprint)
        );
        assert!(SNAPSHOT.contains(&principal), "{principal}");
    }
}
