//! Two `Host`s over two state directories do not see each other (ledger #5515).

mod common;

use std::sync::Arc;

use common::{gonk_host, owned, TestPolicy};
use ikigai_identity::sessions::session_id;
use ikigai_identity::{
    certificate, migration, operator, GrantName, Host, IdentityError, IriScheme, OsRandom,
    SessionStore, SignedIn,
};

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

/// Two hosts on one machine share `localhost`, so a browser sends each the other's cookies: a
/// session or an invite of one is nothing at the other (ledger #5517).
#[test]
fn a_session_and_an_invite_of_one_host_are_nothing_at_the_other() {
    let a_home = tempfile::tempdir().unwrap();
    let b_home = tempfile::tempdir().unwrap();
    let (a, b) = (gonk_host(a_home.path()), other_host(b_home.path()));
    let writer = GrantName::new("writer").unwrap();
    for (host, prefix) in [(&a, "urn:iki:gonk:"), (&b, "urn:iki:second:")] {
        host.keep_private().unwrap();
        // The same credential and person id at both, as a restored copy would have.
        let clients = serde_json::json!({
            "people": {"P": {"grants": ["writer"], "label": "P"}},
            "passkeys": {"one": {"person": format!("{prefix}person:id:P"), "public_key": "k"}},
        });
        std::fs::write(host.clients_json(), clients.to_string()).unwrap();
    }
    let scopes = owned(&["urn:cap:ledger:read:default"]);
    let invite = operator::invite(&a, &writer, &scopes, false, 30, 100).unwrap();
    operator::put_grant(&b, &writer, &scopes, false).unwrap();
    let doc = serde_json::json!({"format": 2, "log_seen": 0, "sessions": {
        session_id("t"): {"principal": a.passkey_iri("one"), "grants": ["writer"],
            "issued": 100, "last_seen": 100, "expires": 9000, "proof_key": null},
    }});
    std::fs::write(a.sessions_json(), doc.to_string()).unwrap();
    let at_a = SessionStore::open(a.clone(), 100);
    let at_b = SessionStore::open(b.clone(), 100);
    assert!(at_a.authenticate("t", 101).is_some());
    assert!(at_b.authenticate("t", 101).is_none());
    let key = session_id("t");
    let door = SignedIn::Session {
        key: &key,
        principal: None,
    };
    assert!(at_b.signed_in(door, 101).is_none());
    assert_eq!(at_a.invite_grant(&invite).unwrap(), "writer");
    assert_eq!(
        at_b.invite_grant(&invite).unwrap_err(),
        IdentityError::InviteInvalid
    );
    // Even `a`'s own `sessions.json`, copied over, opens nothing at `b`: it names `a`'s passkey.
    std::fs::copy(a.sessions_json(), b.sessions_json()).unwrap();
    assert!(SessionStore::open(b, 100).is_empty());
}

/// A session proof is signed for one host: made for `a`'s domain, it proves nothing at `b`
/// (ledger #5517).
#[test]
fn a_proof_made_for_one_host_proves_nothing_at_the_other() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::Signer;
    let home = tempfile::tempdir().unwrap();
    let b = other_host(home.path());
    b.keep_private().unwrap();
    let secret = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
    let public = secret.verifying_key().to_encoded_point(false);
    let doc = serde_json::json!({"format": 2, "log_seen": 0, "sessions": {
        session_id("t"): {"principal": b.passkey_iri("one"), "grants": ["writer"],
            "issued": 100, "last_seen": 100, "expires": 9000,
            "proof_key": URL_SAFE_NO_PAD.encode(public.as_bytes())},
    }});
    std::fs::write(b.sessions_json(), doc.to_string()).unwrap();
    let at_b = SessionStore::open(b, 100);
    let proves = |domain: &str| {
        let nonce = at_b.proof_nonce(100).unwrap();
        let message = ikigai_identity::sessions::proof_message(domain, "POST", "/k", 100, &nonce);
        let sig: p256::ecdsa::Signature = secret.sign(message.as_bytes());
        let proof = format!("100.{nonce}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        at_b.proven("t", "POST", "/k", Some(&proof), 100)
    };
    assert!(!proves("gonk-proof-1"));
    assert!(proves("second-proof-1"));
}
