//! Two `Host`s over two state directories do not see each other (ledger #5515).

mod common;

use std::sync::Arc;

use common::{gonk_host, owned, TestPolicy};
use ikigai_identity::{certificate, migration, operator, GrantName, Host, IriScheme, OsRandom};

const FP: &str = "6f1c00aa";

fn other_host(dir: &std::path::Path) -> Host {
    Host {
        state_dir: dir.join("second"),
        iri: IriScheme {
            person: "urn:iki:second:person:id:".into(),
            passkey: "urn:iki:second:passkey:".into(),
            client: "urn:iki:host:second:client:".into(),
            legacy_client: "urn:iki:second:client:".into(),
        },
        config_prefix: "second.".into(),
        cli_name: "second".into(),
        log_prefix: "second:".into(),
        log_prefix_short: "second:".into(),
        scope_policy: Arc::new(TestPolicy),
        name: "second".into(),
        random: Arc::new(OsRandom),
        cookie_name: "second_session".into(),
        audit: None,
        bounds: ikigai_identity::Bounds::default(),
        proof_domain: "second-proof-1".into(),
    }
}

#[test]
fn two_hosts_over_two_directories_do_not_see_each_other() {
    let a_home = tempfile::tempdir().unwrap();
    let b_home = tempfile::tempdir().unwrap();
    let a = gonk_host(a_home.path());
    let b = other_host(b_home.path());
    let writer = GrantName::new("writer").unwrap();
    let scopes = owned(&["urn:cap:ledger:read:default", "urn:cap:exec:git"]);

    certificate::enrol(
        &a,
        &writer,
        FP,
        &owned(&["urn:cap:ledger:read:default"]),
        false,
    )
    .unwrap();
    std::fs::write(
        a.grants_json(),
        serde_json::json!({ "old": scopes }).to_string(),
    )
    .unwrap();

    // Nothing of `a` is in `b`'s directory, and `b` finds nothing of `a`'s.
    assert!(!b.dir().exists());
    assert!(!certificate::unenrol(&b, FP).unwrap());
    assert_eq!(migration::respell_grants(&b, 0).unwrap(), None);
    assert!(certificate::rotate_enrolment(&b, FP, "beef")
        .unwrap()
        .is_none());
    assert!(
        !operator::grant_change(&b, &writer, &scopes)
            .unwrap()
            .existed
    );

    // A write in `b` leaves `a`'s bytes alone.
    let a_clients = std::fs::read(a.clients_json()).unwrap();
    let a_grants = std::fs::read(a.grants_json()).unwrap();
    certificate::enrol(&b, &writer, FP, &owned(&["urn:cap:annotate"]), false).unwrap();
    operator::put_grant(&b, &GrantName::new("other").unwrap(), &[], false).unwrap();
    assert_eq!(std::fs::read(a.clients_json()).unwrap(), a_clients);
    assert_eq!(std::fs::read(a.grants_json()).unwrap(), a_grants);

    // Each names a client under its own prefix.
    assert_eq!(
        certificate::client_iri(&a, FP),
        "urn:iki:host:gonk:client:6f1c00aa"
    );
    assert_eq!(
        certificate::client_iri(&b, FP),
        "urn:iki:host:second:client:6f1c00aa"
    );
    // And a refusal names each host's own command.
    let missing = certificate::client_iri_of(&b, "laptop")
        .unwrap_err()
        .to_string();
    assert!(missing.contains("`second client list`"), "{missing}");
}
