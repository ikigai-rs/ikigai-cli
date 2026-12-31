//! Ported from the unit tests of `ikigai-gonk`'s `src/quic.rs`, as far as they test what
//! moved: the certificate map, the grant writers and their refusals.

mod common;

use common::{gonk_host, owned};
use ikigai_identity::files::{parse_grants, private_dir};
use ikigai_identity::{certificate, operator, GrantName, Host, IdentityError};

const FP: &str = "6f1c00000000000000000000000000000000000000000000000000000000abcd";

fn name(n: &str) -> GrantName {
    GrantName::new(n).unwrap()
}

fn read_grants(host: &Host) -> std::collections::BTreeMap<String, Vec<String>> {
    parse_grants(&std::fs::read_to_string(host.grants_json()).unwrap()).unwrap()
}

/// A client bundle as `client add` leaves it: `clients/<name>/client.crt`. Returns its
/// fingerprint.
fn bundle(host: &Host, client: &str) -> String {
    let identity = ikigai_quic::generate();
    let dir = host.clients_dir().join(client);
    private_dir(&dir).unwrap();
    std::fs::write(dir.join("client.crt"), &identity.cert_pem).unwrap();
    ikigai_quic::fingerprint_of_pem(&identity.cert_pem).unwrap()
}

#[test]
fn an_openssl_fingerprint_names_the_same_client_and_a_default_must_be_explicit() {
    use certificate::parse_enrolment;
    let colons = "6F:1C:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:AB:CD";
    let e = parse_enrolment(&format!(r#"{{"clients": {{"{colons}": "rw"}}}}"#)).unwrap();
    assert_eq!(e.grant_for(FP), Some("rw"));
    assert_eq!(e.grant_for(&"00".repeat(32)), None);
    // ★ A default covers an enrolled entry that names no grant, never a certificate with
    // no entry (ledger #1825).
    let with_default = parse_enrolment(r#"{"default": "rw"}"#).unwrap();
    assert_eq!(with_default.grant_for(FP), None);
    let unnamed = parse_enrolment(&format!(
        r#"{{"clients": {{"{FP}": {{"label": "spare"}}}}, "default": "rw"}}"#
    ))
    .unwrap();
    assert!(unnamed.is_enrolled(FP));
    assert_eq!(unnamed.grant_for(FP), Some("rw"));
    assert_eq!(unnamed.grant_for(&"00".repeat(32)), None);
    let refused = parse_enrolment(&format!(
        r#"{{"clients": {{"{FP}": {{"label": "spare"}}}}}}"#
    ))
    .unwrap_err()
    .to_string();
    assert!(refused.contains("no `default`"), "{refused}");
    // `"grant": null` is no grant, as the cli reads it.
    let null = parse_enrolment(&format!(
        r#"{{"clients": {{"{FP}": {{"grant": null}}}}, "default": "rw"}}"#
    ))
    .unwrap();
    assert_eq!(null.grant_for(FP), Some("rw"));
    assert!(parse_enrolment("{ nope").is_err());
    assert!(parse_grants(r#"{"x": [1]}"#).is_err());
}

#[test]
fn enrol_writes_files_the_server_reads() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let fingerprint = bundle(&host, "laptop");
    let scopes = owned(&[
        "urn:cap:ledger:read:default",
        "urn:cap:ledger:write:default",
    ]);
    certificate::enrol(&host, &name("laptop"), &fingerprint, &scopes, false).unwrap();
    let enrolment =
        certificate::parse_enrolment(&std::fs::read_to_string(host.clients_json()).unwrap())
            .unwrap();
    assert_eq!(enrolment.grant_for(&fingerprint), Some("laptop"));
    assert_eq!(read_grants(&host)["laptop"], scopes);
    assert_eq!(
        certificate::client_iri_of(&host, "laptop").unwrap(),
        format!("urn:iki:host:gonk:client:{fingerprint}")
    );

    // A different scope set under the same grant name is refused without --force…
    let read_only = owned(&["urn:cap:ledger:read:default"]);
    assert!(certificate::enrol(&host, &name("laptop"), &fingerprint, &read_only, false).is_err());
    // …and the broad token is refused even with it.
    let broad = owned(&["urn:cap:store:read"]);
    assert!(matches!(
        certificate::enrol(&host, &name("laptop"), &fingerprint, &broad, true),
        Err(IdentityError::Refused(_))
    ));
    assert_eq!(
        GrantName::new("Bad Name").unwrap_err().to_string(),
        "client name `Bad Name`: use lowercase letters, digits, `-` and `_` (at most 64)"
    );

    // Removed by name: the bundle goes and the fingerprint is unenrolled.
    let removed = certificate::remove_client(&host, "laptop", true).unwrap();
    assert_eq!(removed.unenrolled.as_deref(), Some(fingerprint.as_str()));
    assert!(!removed.bundle.unwrap().exists());
    let gone = certificate::client_iri_of(&host, "laptop")
        .unwrap_err()
        .to_string();
    assert_eq!(
        gone,
        format!(
            "there is no client `laptop` (no {}) — `ikigai-gonk client list` shows what there is",
            host.clients_dir()
                .join("laptop")
                .join("client.crt")
                .display()
        )
    );
}

/// ★ **A rewrite of an existing grant says what it moves, in both directions** (ledger
/// #435). Without `--force` it is refused and the refusal NAMES the scopes it would drop and
/// the ones it would add; with `--force` the write happens. A reorder is no change.
#[test]
fn rewriting_a_grant_names_what_it_removes_and_adds() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let brian = name("brian");
    let hand_widened = owned(&[
        "urn:cap:ledger:read:default",
        "urn:cap:browse:read:*",
        "urn:cap:annotate",
        "urn:cap:net:localhost",
        "urn:cap:exec:read:gh",
    ]);
    operator::put_grant(&host, &brian, &hand_widened, false).unwrap();
    // A new grant is no change, and a reordering of the same set is none either.
    let mut reordered = hand_widened.clone();
    reordered.reverse();
    assert!(!operator::grant_change(&host, &brian, &reordered)
        .unwrap()
        .changes());
    operator::put_grant(&host, &brian, &reordered, false).expect("the same set, reordered");

    let reenrolled = owned(&[
        "urn:cap:ledger:read:default",
        "urn:cap:browse:read:*",
        "urn:cap:annotate",
        "urn:cap:net:127.0.0.1",
    ]);
    let change = operator::grant_change(&host, &brian, &reenrolled).unwrap();
    assert!(change.changes() && change.narrows());
    // In the file's order — which the reorder above reversed.
    assert_eq!(
        change.removed,
        ["urn:cap:exec:read:gh", "urn:cap:net:localhost"]
    );
    assert_eq!(change.added, ["urn:cap:net:127.0.0.1"]);

    let refused = operator::put_grant(&host, &brian, &reenrolled, false)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("NARROW it and widen it"), "{refused}");
    for line in [
        "    removes  urn:cap:net:localhost",
        "    removes  urn:cap:exec:read:gh",
        "    adds     urn:cap:net:127.0.0.1",
    ] {
        assert!(refused.contains(line), "`{line}` in: {refused}");
    }
    assert_eq!(
        read_grants(&host)["brian"],
        reordered,
        "nothing was written"
    );

    // The certificate path refuses with the same list.
    let fingerprint = bundle(&host, "brian");
    let by_cert = certificate::enrol(&host, &brian, &fingerprint, &reenrolled, false)
        .unwrap_err()
        .to_string();
    assert!(
        by_cert.contains("    removes  urn:cap:exec:read:gh"),
        "{by_cert}"
    );

    // --force writes it.
    operator::put_grant(&host, &brian, &reenrolled, true).unwrap();
    assert_eq!(read_grants(&host)["brian"], reenrolled);

    // A pure widening is refused too, and says it widens.
    let mut wider = reenrolled.clone();
    wider.push("urn:cap:ledger:write:default".to_string());
    let widening = operator::put_grant(&host, &brian, &wider, false)
        .unwrap_err()
        .to_string();
    assert!(widening.contains("would widen it"), "{widening}");
    assert!(!widening.contains("removes"), "{widening}");
    assert!(widening.contains("    adds     urn:cap:ledger:write:default"));
    let change = operator::grant_change(&host, &brian, &wider).unwrap();
    assert!(change.changes() && !change.narrows());
}

/// `set_grant` writes one grant with a backup, writes nothing for the same set, and refuses
/// an empty list and a rewrite without `force`.
#[test]
fn set_grant_backs_up_and_refuses_as_it_did() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let g = name("workshop");
    let none = operator::set_grant(&host, &g, &[], false, 0)
        .unwrap_err()
        .to_string();
    assert_eq!(
        none,
        "grant set workshop: these flags name no scope; nothing was written. Name one with \
         --ledger, --browse, --browse-graph, --script or --scope"
    );
    let first = owned(&["urn:cap:ledger:read:default"]);
    let set = operator::set_grant(&host, &g, &first, false, 0).unwrap();
    assert!(set.wrote && set.backup.is_none() && !set.change.existed);
    let same = operator::set_grant(&host, &g, &first, false, 0).unwrap();
    assert!(!same.wrote && same.backup.is_none());
    let wider = owned(&[
        "urn:cap:ledger:read:default",
        "urn:cap:ledger:write:default",
    ]);
    assert!(matches!(
        operator::set_grant(&host, &g, &wider, false, 0),
        Err(IdentityError::GrantChanged { .. })
    ));
    let forced = operator::set_grant(&host, &g, &wider, true, 0).unwrap();
    let backup = forced.backup.expect("a backup");
    assert_eq!(
        backup.file_name().unwrap().to_string_lossy(),
        "grants.json.bak-1970-01-01T000000Z-grant-set"
    );
    assert!(matches!(
        operator::set_grant(&host, &g, &owned(&["urn:cap:exec:git"]), true, 0),
        Err(IdentityError::Refused(_))
    ));
}

/// Rotation carries the grant to the new certificate in one write, and refuses to land on a
/// certificate enrolled under another grant.
#[test]
fn rotation_carries_the_grant() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let scopes = owned(&["urn:cap:ledger:read:default"]);
    certificate::enrol(&host, &name("laptop"), "aa", &scopes, false).unwrap();
    certificate::enrol(&host, &name("other"), "cc", &scopes, false).unwrap();
    assert_eq!(
        certificate::rotate_enrolment(&host, "aa", "bb").unwrap(),
        Some(name("laptop"))
    );
    assert!(!certificate::unenrol(&host, "aa").unwrap());
    let onto = certificate::rotate_enrolment(&host, "bb", "cc")
        .unwrap_err()
        .to_string();
    assert_eq!(
        onto,
        "the new certificate is already enrolled under grant `other` — nothing was written"
    );
    let elsewhere = certificate::enrol_refusal(&host, &name("laptop"), Some("cc"), &scopes, false)
        .unwrap_err()
        .to_string();
    assert_eq!(
        elsewhere,
        "this certificate is already enrolled under grant `other` — nothing was written (use \
         --force to replace it)"
    );
}

/// Every writer makes the state directory 0700 and each file 0600 (gonk PR 555, ledger #5472).
#[cfg(unix)]
#[test]
fn the_directory_is_private_before_the_first_write() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    operator::put_grant(&host, &name("a"), &owned(&["urn:cap:annotate"]), false).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(host.dir()), 0o700);
    assert_eq!(mode(&host.grants_json()), 0o600);
    certificate::enrol(
        &host,
        &name("b"),
        "ab",
        &owned(&["urn:cap:annotate"]),
        false,
    )
    .unwrap();
    assert_eq!(mode(&host.clients_json()), 0o600);
}
