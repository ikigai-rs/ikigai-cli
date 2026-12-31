//! Registration and sign-in through real ES256 answers, as a browser's authenticator makes
//! them (ledger #5517).

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{gonk_host, owned};
use ikigai_identity::{
    operator, AuditRecord, AuditSink, GrantName, Host, IdentityError, Purpose, Random,
    SessionStore, SignedIn, Site,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};

const PORT: u16 = 1062;
const CRED: &str = "Y3JlZC0x";

struct Authenticator {
    key: SigningKey,
}

impl Authenticator {
    fn new(seed: u8) -> Authenticator {
        Authenticator {
            key: SigningKey::from_slice(&[seed; 32]).unwrap(),
        }
    }

    fn spki(&self) -> String {
        let der = self.key.verifying_key().to_public_key_der().unwrap();
        URL_SAFE_NO_PAD.encode(der.as_bytes())
    }

    fn client_data(ty: &str, origin: &str, challenge: &str) -> String {
        URL_SAFE_NO_PAD.encode(format!(
            r#"{{"type":"{ty}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        ))
    }

    /// The body `register` takes, for `invite` at `site`.
    fn register_body(
        &self,
        site: &Site,
        challenge: &str,
        invite: &str,
        label: Option<&str>,
    ) -> Vec<u8> {
        let mut body = serde_json::json!({
            "challenge": challenge,
            "invite": invite,
            "id": CRED,
            "publicKey": self.spki(),
            "clientDataJSON": Self::client_data("webauthn.create", &site.origin, challenge),
        });
        if let Some(label) = label {
            body["label"] = label.into();
        }
        body.to_string().into_bytes()
    }

    /// The body `login` takes: a user-verified assertion over `challenge` at `site`.
    fn login_body(&self, site: &Site, challenge: &str, count: u32) -> Vec<u8> {
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#,
            site.origin
        );
        let mut auth = Sha256::digest(site.rp_id.as_bytes()).to_vec();
        auth.push(0x05);
        auth.extend_from_slice(&count.to_be_bytes());
        let mut msg = auth.clone();
        msg.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let sig: Signature = self.key.sign(&msg);
        serde_json::json!({
            "challenge": challenge,
            "id": CRED,
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client.as_bytes()),
            "signature": URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        })
        .to_string()
        .into_bytes()
    }
}

fn setup(host: Host) -> (Host, SessionStore, Site, String) {
    host.keep_private().unwrap();
    let invite = operator::invite(
        &host,
        &GrantName::new("writer").unwrap(),
        &owned(&[
            "urn:cap:ledger:read:default",
            "urn:cap:ledger:write:default",
        ]),
        false,
        30,
        100,
    )
    .unwrap();
    let store = SessionStore::open(host.clone(), 100);
    let site = Site::local(&host, PORT);
    (host, store, site, invite)
}

#[test]
fn an_invite_enrolls_a_passkey_that_then_signs_in() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    let enrolled = store
        .register(
            &site,
            &device.register_body(&site, &c, &invite, Some("laptop")),
            101,
        )
        .unwrap();
    assert_eq!(enrolled.credential_id, CRED);
    assert_eq!(enrolled.label, "laptop");
    assert_eq!(enrolled.grants, ["writer"]);
    assert!(host.person_id(&enrolled.person).is_some());
    // The invite is spent.
    let again = store.challenge(Purpose::Register, 102).unwrap();
    assert_eq!(
        store
            .register(
                &site,
                &device.register_body(&site, &again, &invite, None),
                102
            )
            .unwrap_err(),
        IdentityError::InviteInvalid
    );

    let c = store.challenge(Purpose::Login, 200).unwrap();
    let (token, who) = store
        .login(&site, &device.login_body(&site, &c, 7), 201)
        .unwrap();
    assert_eq!(who.enrolled.credential_id, CRED);
    assert_eq!(who.enrolled.sign_count, 7);
    assert!(store.authenticate(&token, 202).is_some());
    assert!(!std::fs::read_to_string(host.sessions_json())
        .unwrap()
        .contains(&token));
    // The challenge is spent.
    assert!(store
        .login(&site, &device.login_body(&site, &c, 8), 203)
        .is_err());
    // A key the passkey was not enrolled with is refused.
    let c = store.challenge(Purpose::Login, 300).unwrap();
    let other = Authenticator::new(0x22);
    let refusal = store
        .login(&site, &other.login_body(&site, &c, 9), 301)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.starts_with("the passkey assertion was refused ("),
        "{refusal}"
    );
}

/// gonk's ledger #5398, ported: the invite is checked BEFORE any passkey is looked at, so a
/// made-up invite is refused as an invite whether the credential is enrolled or the label is
/// taken, and nobody can learn either from the answer.
#[test]
fn an_invite_is_refused_before_any_passkey_is_looked_at() {
    let dir = tempfile::tempdir().unwrap();
    let (_host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    store
        .register(
            &site,
            &device.register_body(&site, &c, &invite, Some("laptop")),
            101,
        )
        .unwrap();
    for label in [None, Some("laptop")] {
        let c = store.challenge(Purpose::Register, 102).unwrap();
        let err = store
            .register(
                &site,
                &device.register_body(&site, &c, "made-up", label),
                103,
            )
            .unwrap_err();
        assert_eq!(err, IdentityError::InviteInvalid, "{label:?}");
        assert_eq!(
            err.to_string(),
            "this invite is not valid — it was never issued, or it has been used"
        );
    }
}

#[test]
fn a_ceremony_at_another_origin_is_refused_in_gonks_words() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    let elsewhere = Site {
        origin: "http://127.0.0.1:1062".into(),
        ..Site::local(&host, PORT)
    };
    let body = device.register_body(&elsewhere, &c, &invite, None);
    assert_eq!(
        store.register(&site, &body, 101).unwrap_err().to_string(),
        "the ceremony ran at `http://127.0.0.1:1062`, and this page accepts only \
         `http://localhost:1062` — open the page through `localhost` (or the configured \
         `gonk.http.public_origin`), not an IP address"
    );
}

/// Real bytes, except that every 32-byte draw after the first (the seal key) is zeros: the
/// session token.
struct ZeroTokens(AtomicUsize);

impl Random for ZeroTokens {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), String> {
        if bytes.len() == 32 && self.0.fetch_add(1, Ordering::SeqCst) > 0 {
            return Ok(());
        }
        getrandom::fill(bytes).map_err(|e| e.to_string())
    }
}

/// Ledger #5517, not a copy: a session token drawn as all zeros is refused, and no session
/// opens.
#[test]
fn a_session_token_of_all_zeros_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = gonk_host(dir.path());
    host.random = Arc::new(ZeroTokens(AtomicUsize::new(0)));
    let (_host, store, site, invite) = setup(host);
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    store
        .register(&site, &device.register_body(&site, &c, &invite, None), 101)
        .unwrap();
    let c = store.challenge(Purpose::Login, 200).unwrap();
    let err = store
        .login(&site, &device.login_body(&site, &c, 1), 201)
        .unwrap_err();
    assert_eq!(
        err,
        IdentityError::Random("the random source returned only zero bytes".into())
    );
    assert!(store.is_empty());
}

/// gonk's ledger #3816: past the write bound, a fresh assertion by the SAME passkey replaces
/// the session with one that writes again; the passkey's other session is untouched, and an
/// answer to another ceremony's challenge is refused.
#[test]
fn a_reassertion_reopens_write_for_that_session_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = gonk_host(dir.path());
    host.bounds = ikigai_identity::Bounds::parse("gonk.", Some("240"), Some("14400")).unwrap();
    let (_host, store, site, invite) = setup(host);
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    store
        .register(&site, &device.register_body(&site, &c, &invite, None), 101)
        .unwrap();
    let c = store.challenge(Purpose::Login, 200).unwrap();
    let (token, _) = store
        .login(&site, &device.login_body(&site, &c, 1), 200)
        .unwrap();
    let c = store.challenge(Purpose::Login, 200).unwrap();
    let (other, _) = store
        .login(&site, &device.login_body(&site, &c, 2), 200)
        .unwrap();
    let later = 200 + 12 * 3600 + 10;
    let who = store.authenticate(&token, later).unwrap();
    assert_eq!(who.write_seconds(later), 0, "write lapsed");

    let (credential, c) = store
        .reassert_options(Some(&token), None, SignedIn::Principal(None), later)
        .unwrap();
    assert_eq!(credential, CRED);
    // A sign-in challenge cannot be spent on a re-assertion.
    let wrong = store.challenge(Purpose::Login, later).unwrap();
    let mut body: serde_json::Value =
        serde_json::from_slice(&device.login_body(&site, &wrong, 3)).unwrap();
    body["session"] = token.clone().into();
    assert_eq!(
        store
            .reassert(
                &site,
                body.to_string().as_bytes(),
                SignedIn::Principal(None),
                later
            )
            .unwrap_err()
            .to_string(),
        "that challenge has expired or was issued for another ceremony"
    );
    let mut body: serde_json::Value =
        serde_json::from_slice(&device.login_body(&site, &c, 3)).unwrap();
    body["session"] = token.clone().into();
    let (fresh, who) = store
        .reassert(
            &site,
            body.to_string().as_bytes(),
            SignedIn::Principal(None),
            later,
        )
        .unwrap();
    assert!(who.write_seconds(later) > 0, "writes again");
    assert!(
        store.authenticate(&token, later).is_none(),
        "the old session is replaced"
    );
    assert!(store.authenticate(&fresh, later).is_some());
    assert!(
        store.authenticate(&other, later).is_some(),
        "the other session is untouched"
    );
}

/// With two live sessions and no token or `sessionId`, a principal alone is not a guess.
#[test]
fn a_reassertion_never_guesses_between_two_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let (_host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    let enrolled = store
        .register(&site, &device.register_body(&site, &c, &invite, None), 101)
        .unwrap();
    for n in 0..2 {
        let c = store.challenge(Purpose::Login, 200).unwrap();
        store
            .login(&site, &device.login_body(&site, &c, n + 1), 200)
            .unwrap();
    }
    let principal = enrolled.person.clone();
    assert_eq!(
        store
            .reassert_options(None, None, SignedIn::Principal(Some(&principal)), 201)
            .unwrap_err()
            .to_string(),
        "you have more than one session; name this one by its `sessionId`, or sign in again"
    );
    assert_eq!(
        store
            .reassert_options(
                None,
                Some("nope"),
                SignedIn::Principal(Some(&principal)),
                201
            )
            .unwrap_err()
            .to_string(),
        "that session is not one of your live sessions"
    );
}

/// gonk's ledger #3388 and #4305: an invite redeemed while signed in widens the PERSON, ends
/// every old session first, opens one new session, and is logged by its hash only. A
/// passkey of another person is refused, and the invite stays good.
#[test]
fn an_invite_redeemed_while_signed_in_widens_the_person() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    store
        .register(&site, &device.register_body(&site, &c, &invite, None), 101)
        .unwrap();
    let c = store.challenge(Purpose::Login, 200).unwrap();
    let (token, _) = store
        .login(&site, &device.login_body(&site, &c, 1), 200)
        .unwrap();
    let c = store.challenge(Purpose::Login, 200).unwrap();
    let (other, _) = store
        .login(&site, &device.login_body(&site, &c, 2), 200)
        .unwrap();
    let more = operator::invite(
        &host,
        &GrantName::new("annotator").unwrap(),
        &owned(&["urn:cap:ledger:comment:default"]),
        false,
        30,
        200,
    )
    .unwrap();
    assert_eq!(
        store
            .add_grant_preview(SignedIn::Token(&token), &more, 201)
            .unwrap(),
        ("annotator".to_string(), CRED.to_string())
    );

    let c = store.challenge(Purpose::AddGrant, 202).unwrap();
    let mut body: serde_json::Value =
        serde_json::from_slice(&device.login_body(&site, &c, 3)).unwrap();
    body["session"] = token.clone().into();
    body["invite"] = more.clone().into();
    let (fresh, who, added) = store
        .add_grant(
            &site,
            body.to_string().as_bytes(),
            SignedIn::Principal(None),
            203,
        )
        .unwrap();
    assert_eq!(added, "annotator");
    assert_eq!(who.enrolled.grants, ["writer", "annotator"]);
    assert!(who
        .scopes
        .contains(&"urn:cap:ledger:comment:default".to_string()));
    assert!(
        store.authenticate(&token, 204).is_none(),
        "the old session ended"
    );
    assert!(
        store.authenticate(&other, 204).is_none(),
        "every old session ended"
    );
    assert!(store.authenticate(&fresh, 204).is_some());
    let log = std::fs::read_to_string(host.passkeys_log()).unwrap();
    assert!(log.contains("gonk:PasskeyGrantAdded"), "{log}");
    assert!(log.contains(" added=annotator invite=sha256:"), "{log}");
    assert!(!log.contains(&more), "the code itself is never written");
    // The invite is spent.
    assert_eq!(
        store
            .add_grant_preview(SignedIn::Token(&fresh), &more, 205)
            .unwrap_err(),
        IdentityError::InviteInvalid
    );
}

#[test]
fn a_passkey_of_another_person_cannot_widen_and_the_invite_stays_good() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let c = store.challenge(Purpose::Register, 100).unwrap();
    store
        .register(
            &site,
            &device.register_body(&site, &c, &invite, Some("mine")),
            101,
        )
        .unwrap();
    let c = store.challenge(Purpose::Login, 200).unwrap();
    let (token, _) = store
        .login(&site, &device.login_body(&site, &c, 1), 200)
        .unwrap();
    // Another person's passkey, enrolled straight into the file under its own person.
    let stranger = Authenticator::new(0x22);
    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.clients_json()).unwrap()).unwrap();
    doc["passkeys"]["c3RyYW5nZXI"] = serde_json::json!({
        "grants": ["writer"], "label": "theirs", "public_key": stranger.spki()
    });
    std::fs::write(host.clients_json(), doc.to_string()).unwrap();
    let more = operator::invite(
        &host,
        &GrantName::new("annotator").unwrap(),
        &owned(&["urn:cap:ledger:comment:default"]),
        false,
        30,
        200,
    )
    .unwrap();
    let c = store.challenge(Purpose::AddGrant, 202).unwrap();
    let mut body: serde_json::Value =
        serde_json::from_slice(&stranger.login_body(&site, &c, 1)).unwrap();
    body["id"] = "c3RyYW5nZXI".into();
    // The signature is the stranger's own: `id` names the enrolled key it is checked by.
    body["session"] = token.clone().into();
    body["invite"] = more.clone().into();
    assert_eq!(
        store
            .add_grant(
                &site,
                body.to_string().as_bytes(),
                SignedIn::Principal(None),
                203
            )
            .unwrap_err()
            .to_string(),
        "the passkey that answered is not a passkey of the person you are signed in as \
         (`mine`); the invite is still good"
    );
    assert!(store.authenticate(&token, 204).is_some(), "nothing ended");
    assert_eq!(
        store
            .add_grant_preview(SignedIn::Token(&token), &more, 205)
            .unwrap()
            .0,
        "annotator",
        "the invite is still good"
    );
}

/// The readers a page asks before a ceremony, and the people migration `open` runs first.
#[test]
fn the_readers_answer_from_the_file_and_open_gives_old_passkeys_people() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    host.keep_private().unwrap();
    // An enrollment from before people.
    std::fs::write(
        host.clients_json(),
        r#"{"passkeys": {"b2xk": {"grant": "writer", "label": "old", "public_key": "AAAA"}}}"#,
    )
    .unwrap();
    let store = SessionStore::open(host.clone(), 0);
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.clients_json()).unwrap()).unwrap();
    assert_eq!(
        doc["people"].as_object().unwrap().len(),
        1,
        "migrated at open"
    );
    assert!(host.people_backup().exists());
    assert_eq!(store.enrolled_count(), 1);
    assert!(!store.none_enrolled());
    assert_eq!(
        store.check_label(" old ").unwrap_err(),
        IdentityError::LabelTaken {
            label: "old".into()
        }
    );
    assert_eq!(store.check_label("  "), Ok(()));
    assert_eq!(store.check_label("new"), Ok(()));
    let labels = store.labels();
    assert_eq!(labels[&host.passkey_iri("b2xk")], "old");
    assert_eq!(labels.len(), 2, "the passkey and its person");
    // An unreadable file is none for the banner, never "none enrolled" for the page.
    std::fs::write(host.clients_json(), "not json").unwrap();
    assert_eq!(store.enrolled_count(), 0);
    assert!(!store.none_enrolled());
    assert!(store.labels().is_empty());
    assert_eq!(
        store.invite_grant("made-up").unwrap_err(),
        IdentityError::InviteInvalid
    );
}

/// `body` with `fields` set.
fn with(body: Vec<u8>, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    for (name, value) in fields {
        body[*name] = (*value).into();
    }
    body.to_string().into_bytes()
}

/// `device` enrolled by `invite` and signed in: its token.
fn signed_in(store: &SessionStore, site: &Site, device: &Authenticator, invite: &str) -> String {
    let c = store.challenge(Purpose::Register, 100).unwrap();
    let body = device.register_body(site, &c, invite, Some("mine"));
    store.register(site, &body, 100).unwrap();
    let c = store.challenge(Purpose::Login, 100).unwrap();
    let body = device.login_body(site, &c, 1);
    store.login(site, &body, 100).unwrap().0
}

/// An invite for the grant `annotator`, which nobody holds yet.
fn annotator(host: &Host) -> String {
    operator::invite(
        host,
        &GrantName::new("annotator").unwrap(),
        &owned(&["urn:cap:ledger:comment:default"]),
        false,
        30,
        100,
    )
    .unwrap()
}

/// Whether the grant `annotator` is in `clients.json`.
fn annotates(host: &Host) -> bool {
    std::fs::read_to_string(host.clients_json())
        .unwrap()
        .contains("annotator")
}

/// Every line, and at a `widened` one whether `clients.json` had the wider grant already.
struct Lines(Host, Mutex<Vec<String>>, Mutex<Vec<bool>>);

impl AuditSink for Lines {
    fn record(&self, r: &AuditRecord<'_>) {
        if r.why == Some("widened") {
            self.2.lock().unwrap().push(annotates(&self.0));
        }
        self.1.lock().unwrap().push(format!("{r:?}"));
    }
}

/// gonk's ledger #3413: every old session has ended before the wider grant is written, so none
/// of them ever reads it. And no token, invite code or challenge is in a line or in a file of
/// the state directory: only its SHA-256.
#[test]
fn old_sessions_end_before_the_wider_grant_and_no_secret_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = gonk_host(dir.path());
    let lines = Arc::new(Lines(host.clone(), Mutex::default(), Mutex::default()));
    host.audit = Some(lines.clone());
    let (host, store, site, invite) = setup(host);
    let device = Authenticator::new(0x11);
    let token = signed_in(&store, &site, &device, &invite);
    let more = annotator(&host);
    let c = store.challenge(Purpose::AddGrant, 101).unwrap();
    let body = with(
        device.login_body(&site, &c, 2),
        &[("session", &token), ("invite", &more)],
    );
    let (fresh, _, _) = store
        .add_grant(&site, &body, SignedIn::Principal(None), 101)
        .unwrap();
    assert_eq!(*lines.2.lock().unwrap(), [false], "ended, then widened");
    assert!(annotates(&host));

    let mut written = lines.1.lock().unwrap().join("\n");
    for entry in std::fs::read_dir(host.dir()).unwrap() {
        written += &std::fs::read_to_string(entry.unwrap().path()).unwrap();
    }
    for secret in [&token, &fresh, &invite, &more, &c] {
        assert!(!written.contains(secret.as_str()), "{written}");
    }
    let hash = |s: &str| ikigai_identity::sessions::session_id(s);
    assert!(written.contains(&hash(&fresh)) && written.contains(&hash(&more)));
}

/// A widening that `passkeys.log` cannot record is undone and refused.
#[test]
fn a_widening_that_cannot_be_recorded_is_undone() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let token = signed_in(&store, &site, &device, &invite);
    let more = annotator(&host);
    std::fs::create_dir(host.passkeys_log()).unwrap();
    let c = store.challenge(Purpose::AddGrant, 101).unwrap();
    let body = with(
        device.login_body(&site, &c, 2),
        &[("session", &token), ("invite", &more)],
    );
    let refusal = store
        .add_grant(&site, &body, SignedIn::Principal(None), 101)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.starts_with("grant `annotator` was NOT added: its line could not be written to ")
            && refusal.ends_with("The invite was spent; ask for a new one, and sign in again"),
        "{refusal}"
    );
    assert!(!annotates(&host), "undone");
}

/// Everything that can refuse a registration does so before its invite is spent.
#[test]
fn a_refused_registration_leaves_the_invite_good() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    signed_in(&store, &site, &device, &invite);
    let more = annotator(&host);
    let long = "A".repeat(500);
    let get = Authenticator::client_data("webauthn.get", &site.origin, "x");
    for (fields, says) in [
        (vec![], "this credential is already enrolled"),
        (
            vec![("id", "b3RoZXI"), ("label", "mine")],
            "another passkey is already labeled `mine`",
        ),
        (
            vec![("id", long.as_str())],
            "is too long to name its holder",
        ),
        (
            vec![("id", "b3RoZXI"), ("publicKey", "AAAA")],
            "this server verifies ES256 (P-256) passkeys only",
        ),
        (
            vec![("clientDataJSON", get.as_str())],
            "clientDataJSON is not a `webauthn.create` ceremony",
        ),
        (vec![("challenge", "AAAA")], "was not issued here"),
    ] {
        let c = store.challenge(Purpose::Register, 101).unwrap();
        let body = with(device.register_body(&site, &c, &more, None), &fields);
        let refusal = store.register(&site, &body, 101).unwrap_err().to_string();
        assert!(refusal.contains(says), "{refusal}");
        assert_eq!(store.invite_grant(&more).unwrap(), "annotator", "{says}");
    }
}

/// gonk's ledger #4305: an invite made for a person enrolls a second passkey of that person,
/// with that person's grants, and never widens a signed-in one.
#[test]
fn a_persons_invite_enrolls_another_passkey_of_that_person_and_widens_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let token = signed_in(&store, &site, &device, &invite);
    let me = store.authenticate(&token, 101).unwrap().enrolled.person;
    let (code, person, _) = operator::invite_person(&host, "mine", 30, 100).unwrap();
    assert_eq!(person.to_string(), me);
    let refused = store.add_grant_preview(SignedIn::Token(&token), &code, 101);
    assert_eq!(
        refused.unwrap_err(),
        IdentityError::InviteEnrollsPerson { person: me.clone() }
    );
    let c = store.challenge(Purpose::AddGrant, 101).unwrap();
    let body = with(
        device.login_body(&site, &c, 2),
        &[("session", &token), ("invite", &code)],
    );
    let refused = store.add_grant(&site, &body, SignedIn::Principal(None), 101);
    assert_eq!(
        refused.unwrap_err(),
        IdentityError::InviteEnrollsPerson { person: me.clone() }
    );
    let phone = Authenticator::new(0x22);
    let c = store.challenge(Purpose::Register, 101).unwrap();
    let body = with(
        phone.register_body(&site, &c, &code, Some("phone")),
        &[("id", "cGhvbmU")],
    );
    let enrolled = store.register(&site, &body, 101).unwrap();
    assert_eq!(enrolled.person, me);
    assert_eq!(enrolled.grants, ["writer"]);
    let people: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.clients_json()).unwrap()).unwrap();
    assert_eq!(people["people"].as_object().unwrap().len(), 1);
}

/// gonk's ledger #3816: a re-assertion takes only an answer by the passkey the session signed
/// in with; and a sign-in takes only a counter that moved on, by a verified user, at its site.
#[test]
fn an_answer_by_another_passkey_or_an_old_or_unverified_one_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    let token = signed_in(&store, &site, &device, &invite);
    let (code, _, _) = operator::invite_person(&host, "mine", 30, 100).unwrap();
    let phone = Authenticator::new(0x22);
    let c = store.challenge(Purpose::Register, 101).unwrap();
    let body = with(
        phone.register_body(&site, &c, &code, Some("phone")),
        &[("id", "cGhvbmU")],
    );
    store.register(&site, &body, 101).unwrap();

    let nobody = SignedIn::Principal(None);
    let (_, c) = store
        .reassert_options(Some(&token), None, nobody, 102)
        .unwrap();
    let body = with(
        phone.login_body(&site, &c, 1),
        &[("id", "cGhvbmU"), ("session", &token)],
    );
    assert_eq!(
        store
            .reassert(&site, &body, nobody, 102)
            .unwrap_err()
            .to_string(),
        "the passkey that answered is not the one you are signed in with (`mine`)"
    );
    assert!(store.authenticate(&token, 102).is_some());

    let public = Site::public(&host, "https://box.example.net");
    let c = store.challenge(Purpose::Login, 102).unwrap();
    let refusal = store
        .login(&public, &device.login_body(&public, &c, 2), 102)
        .unwrap_err();
    assert!(
        matches!(refusal, IdentityError::OtherSite { .. }),
        "{refusal}"
    );
    let login = |count| {
        let c = store.challenge(Purpose::Login, 102).unwrap();
        store.login(&site, &device.login_body(&site, &c, count), 102)
    };
    assert!(login(5).is_ok());
    assert!(login(5).unwrap_err().to_string().contains("refused ("));
    assert!(login(6).is_ok());
}

/// gonk's ledger #1824: a sign-in is recorded either way; a refused one names the credential it
/// claimed and nobody.
#[test]
fn a_refused_sign_in_is_recorded_and_names_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = gonk_host(dir.path());
    let lines = Arc::new(Lines(host.clone(), Mutex::default(), Mutex::default()));
    host.audit = Some(lines.clone());
    let (_host, store, site, invite) = setup(host);
    let device = Authenticator::new(0x11);
    signed_in(&store, &site, &device, &invite);
    let c = store.challenge(Purpose::Login, 101).unwrap();
    let forged = Authenticator::new(0x22).login_body(&site, &c, 2);
    assert!(store.login(&site, &forged, 101).is_err());
    let lines = lines.1.lock().unwrap();
    let [good, bad] = &lines[..] else {
        panic!("{lines:?}")
    };
    assert!(good.contains("class: Login, op: \"login\", door: \"http\", outcome: \"ok\""));
    assert!(good.contains("principal: Some(\"urn:iki:gonk:person:id:"));
    assert!(
        bad.contains("outcome: \"denied\", principal: None"),
        "{bad}"
    );
    assert!(bad.contains(&format!("passkey: Some({CRED:?}), sessions: 0")));
}

/// A full table refuses the next sign-in, and says so.
#[test]
fn a_sign_in_past_the_bound_on_open_sessions_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (host, store, site, invite) = setup(gonk_host(dir.path()));
    let device = Authenticator::new(0x11);
    signed_in(&store, &site, &device, &invite);
    let full = ikigai_identity::sessions::MAX_PENDING;
    let sessions: serde_json::Map<String, serde_json::Value> = (0..full)
        .map(|n| {
            let session = serde_json::json!({"principal": host.passkey_iri(&format!("p{n}")),
                "grants": ["writer"], "issued": 100, "last_seen": 100, "expires": 9000,
                "proof_key": null});
            (
                ikigai_identity::sessions::session_id(&n.to_string()),
                session,
            )
        })
        .collect();
    let doc = serde_json::json!({"format": 2, "log_seen": 0, "sessions": sessions});
    std::fs::write(host.sessions_json(), doc.to_string()).unwrap();
    let store = SessionStore::open(host, 101);
    let c = store.challenge(Purpose::Login, 101).unwrap();
    let refusal = store
        .login(&site, &device.login_body(&site, &c, 2), 101)
        .unwrap_err();
    assert_eq!(
        refusal.to_string(),
        format!("{full} sessions are already open")
    );
    assert_eq!(store.len(), full);
}
