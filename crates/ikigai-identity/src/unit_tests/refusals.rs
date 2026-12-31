//! Every sentence of part 2 that no other test reads whole, compared with the text of
//! `ikigai-gonk`'s `src/identity.rs` at `4d5d4d6f` (ledger #5516): with gonk's values in
//! `Host`, each `IdentityError` renders gonk's sentence byte for byte.

use crate::common;

use std::collections::BTreeMap;

use common::{gonk_host, owned};
use ikigai_identity::invite::{
    invite_grant, redeem, refuse_held, refuse_other_rp, refuse_person_invite, refuse_taken_label,
};
use ikigai_identity::{operator, GrantName, IdentityError, Passkey, Unrecorded};

fn passkey() -> Passkey {
    Passkey {
        credential_id: "ZWxzZXdoZXJl".into(),
        person: "urn:iki:gonk:person:id:cGVyc29u".into(),
        rp_id: "gonk.example.org".into(),
        grants: vec!["brian".into()],
        label: "elsewhere".into(),
        public_key: "AAAA".into(),
        sign_count: 0,
    }
}

#[test]
fn the_invite_refusals_are_gonks_sentences() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let said = |e: IdentityError| e.to_string();
    assert_eq!(
        said(redeem(&host, "nope", 0).unwrap_err()),
        "this invite is not valid — it was never issued, or it has been used"
    );
    let code = operator::invite(
        &host,
        &GrantName::new("brian").unwrap(),
        &owned(&["urn:cap:annotate"]),
        false,
        1,
        0,
    )
    .unwrap();
    assert_eq!(
        said(redeem(&host, &code, 60).unwrap_err()),
        "this invite has expired — ask the person who sent it to you for a new one"
    );
    let hash = {
        use sha2::Digest;
        sha2::Sha256::digest(b"no-grant")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    std::fs::write(
        host.invites_json(),
        format!(r#"{{"{hash}":{{"expires":99}}}}"#),
    )
    .unwrap();
    assert_eq!(
        said(invite_grant(&host, "no-grant").unwrap_err()),
        "the invite names no grant"
    );
    std::fs::write(
        host.invites_json(),
        format!(r#"{{"{hash}":{{"grant":"brian","person":"urn:iki:gonk:person:id:cGVyc29u","expires":99}}}}"#),
    )
    .unwrap();
    assert_eq!(
        said(refuse_person_invite(&host, "no-grant").unwrap_err()),
        "this invite enrolls a new passkey of person urn:iki:gonk:person:id:cGVyc29u, and adds \
         no grant to one already enrolled — sign out and create the passkey with it; the invite \
         is still good"
    );
    assert_eq!(
        said(refuse_other_rp(&passkey(), "localhost").unwrap_err()),
        "passkey `elsewhere` was registered for the site `gonk.example.org`, and this page is \
         `localhost`: a passkey signs in only at the site it was registered for"
    );
    assert!(refuse_other_rp(&passkey(), "gonk.example.org").is_ok());
    assert_eq!(
        said(refuse_held(&passkey(), "brian").unwrap_err()),
        "the passkey you are signed in with (`elsewhere`) already holds grant `brian`; the \
         invite is still good"
    );
    let enrolled = BTreeMap::from([("ZWxzZXdoZXJl".to_string(), passkey())]);
    assert_eq!(
        said(refuse_taken_label(&enrolled, "elsewhere").unwrap_err()),
        "another passkey is already labeled `elsewhere` — choose a different label; the invite \
         is still good"
    );
    assert!(refuse_taken_label(&enrolled, "other").is_ok());
}

#[test]
fn the_unrecorded_changes_are_gonks_sentences() {
    let line = |what| {
        IdentityError::NotRecorded {
            what,
            label: "laptop".into(),
            file: "/c/gonk/passkeys.log".into(),
            error: "denied".into(),
        }
        .to_string()
    };
    assert_eq!(
        line(Unrecorded::Revoked),
        "passkey `laptop` WAS revoked, but its audit line could not be written to \
         /c/gonk/passkeys.log: denied"
    );
    assert_eq!(
        line(Unrecorded::NothingEnded),
        "nothing was ended: the line for passkey `laptop` could not be written to \
         /c/gonk/passkeys.log: denied"
    );
    assert_eq!(
        line(Unrecorded::GrantRemoved {
            grant: "viewer".into()
        }),
        "grant `viewer` WAS removed from passkey `laptop`, but its audit line could not be \
         written to /c/gonk/passkeys.log: denied"
    );
    assert_eq!(
        line(Unrecorded::GrantNotAdded {
            grant: "viewer".into()
        }),
        "grant `viewer` was NOT added to passkey `laptop`: its line could not be written to \
         /c/gonk/passkeys.log: denied"
    );
    assert_eq!(
        line(Unrecorded::NotAttached),
        "passkey `laptop` was NOT attached: its line could not be written to \
         /c/gonk/passkeys.log: denied"
    );
}

/// A log that cannot be written: a widening is undone, a revocation stands and says so.
#[cfg(unix)]
#[test]
fn an_unwritable_log_undoes_a_widening_and_reports_a_revocation() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    operator::put_grant(
        &host,
        &GrantName::new("viewer").unwrap(),
        &owned(&["a"]),
        false,
    )
    .unwrap();
    operator::put_grant(
        &host,
        &GrantName::new("writer").unwrap(),
        &owned(&["b"]),
        false,
    )
    .unwrap();
    std::fs::write(
        host.clients_json(),
        r#"{"passkeys":{"bGFwdG9w":{"grant":"viewer","label":"laptop","public_key":"AAAA"}}}"#,
    )
    .unwrap();
    // A directory where the log should be: appending to it fails.
    std::fs::create_dir(host.passkeys_log()).unwrap();
    let refused = operator::add_grant(&host, ikigai_identity::Which::Label("laptop"), "writer", 0)
        .unwrap_err();
    assert!(matches!(
        refused,
        IdentityError::NotRecorded {
            what: Unrecorded::GrantNotAdded { .. },
            ..
        }
    ));
    let passkeys = ikigai_identity::people::read_passkeys(&host).unwrap();
    assert_eq!(passkeys["bGFwdG9w"].grants, ["viewer"], "undone");
    let revoked = operator::revoke(&host, ikigai_identity::Which::Label("laptop"), 0).unwrap_err();
    assert!(revoked
        .to_string()
        .starts_with("passkey `laptop` WAS revoked"));
    assert!(ikigai_identity::people::read_passkeys(&host)
        .unwrap()
        .is_empty());
}
