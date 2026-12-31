//! `sessions.json` as the library keeps it: the step from format 1 to 2 (gonk's
//! `every_older_sessions_json_migrates_once_with_a_backup`, ledger #4543), a file that cannot be
//! read is unsaved (ledger #5514), and an all-zero random buffer is refused (ledger #5517).

mod common;

use std::sync::Arc;

use common::{gonk_host, owned};
use ikigai_identity::sessions::{proof_key_of, proof_message, proof_verifies, session_id};
use ikigai_identity::{GrantName, IdentityError, Random, SessionStore};

const CREDENTIAL: &str = "Y3JlZA";

/// Upgrade from older versions: each `sessions.json` shape an older gonk wrote (format 1 with
/// `grants`, and before #3388 with one `grant`) loads keyless, is backed up once and is
/// rewritten as format 2; a second start changes nothing.
#[test]
fn every_older_sessions_json_migrates_once_with_a_backup() {
    for fixture in ["format-1-grants.json", "format-1-grant.json"] {
        let dir = tempfile::tempdir().unwrap();
        let host = gonk_host(dir.path());
        host.keep_private().unwrap();
        let token = "a-session-token";
        let hash = session_id(token);
        let now = 1_000_000u64;
        let older = std::fs::read_to_string(format!(
            "{}/tests/fixtures/sessions_4543/{fixture}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
        .replace("HASH", &hash)
        .replace("PRINCIPAL", &host.passkey_iri(CREDENTIAL))
        .replace("\"ISSUED\"", &now.to_string())
        .replace("\"EXPIRES\"", &(now + 3600).to_string());
        let path = host.sessions_json();
        std::fs::write(&path, &older).unwrap();

        let store = SessionStore::open(host.clone(), now);
        assert_eq!(store.len(), 1, "{fixture}");
        assert!(!store.bound(token), "{fixture}");
        assert!(!store.sessions_unsaved(), "{fixture}");
        let backup = host.sessions_backup();
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            older,
            "{fixture}"
        );
        let migrated: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(migrated["format"], 2, "{fixture}");
        assert!(
            migrated["sessions"][&hash]["proof_key"].is_null(),
            "{fixture}"
        );
        assert_eq!(
            migrated["sessions"][&hash]["grants"][0], "writer",
            "{fixture}"
        );
        assert!(!std::fs::read_to_string(&path).unwrap().contains(token));

        // Idempotent: a second start keeps the file and the backup as they are.
        let before = std::fs::read_to_string(&path).unwrap();
        let again = SessionStore::open(host.clone(), now);
        assert_eq!(again.len(), 1, "{fixture}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "{fixture}");
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            older,
            "{fixture}"
        );
    }
}

/// An expired session, a malformed key and a lifetime past 720 hours are dropped at load, and
/// the file is rewritten without them.
#[test]
fn a_session_past_its_end_or_malformed_is_dropped_at_load() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    host.keep_private().unwrap();
    let now = 5_000_000u64;
    let principal = host.passkey_iri(CREDENTIAL);
    let entry = |issued: u64, expires: u64| {
        serde_json::json!({"principal": principal, "grants": ["writer"], "issued": issued,
            "last_seen": issued, "expires": expires, "proof_key": null})
    };
    let doc = serde_json::json!({"format": 2, "log_seen": 0, "sessions": {
        session_id("live"): entry(now, now + 60),
        session_id("expired"): entry(now - 120, now),
        "not-a-hash": entry(now, now + 60),
        session_id("too-long"): entry(now, now + 720 * 3600 + 1),
    }});
    std::fs::write(host.sessions_json(), doc.to_string()).unwrap();
    let store = SessionStore::open(host.clone(), now);
    assert_eq!(store.len(), 1);
    let kept: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.sessions_json()).unwrap()).unwrap();
    let keys: Vec<&String> = kept["sessions"].as_object().unwrap().keys().collect();
    assert_eq!(keys, vec![&session_id("live")]);
    assert!(!host.sessions_backup().exists());
}

/// Ledger #5514: a `sessions.json` there at start that cannot be read restores nothing and is
/// unsaved, so a sign-out's answer can say its end may not last.
#[test]
fn a_sessions_file_that_cannot_be_read_at_start_is_unsaved() {
    for text in ["not json", "{\"format\": 3, \"sessions\": {}}"] {
        let dir = tempfile::tempdir().unwrap();
        let host = gonk_host(dir.path());
        host.keep_private().unwrap();
        std::fs::write(host.sessions_json(), text).unwrap();
        let store = SessionStore::open(host.clone(), 10);
        assert!(store.is_empty());
        assert!(store.sessions_unsaved(), "{text}");
        assert_eq!(std::fs::read_to_string(host.sessions_json()).unwrap(), text);
    }
    // No file is a first start, not an unsaved one.
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    host.keep_private().unwrap();
    assert!(!SessionStore::open(host, 10).sessions_unsaved());
}

/// A log offset past the end of today's log means the log was replaced: it is read again from
/// its start, which can only end sessions, here the one its revoke line names. With no
/// `sessions.json`, the log already there is history and is skipped.
#[test]
fn a_log_offset_past_the_log_is_read_from_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    host.keep_private().unwrap();
    let line = format!("1 gonk:PasskeyRevoked {}\n", host.passkey_iri(CREDENTIAL));
    std::fs::write(host.passkeys_log(), &line).unwrap();
    let doc = serde_json::json!({"format": 2, "log_seen": 999, "sessions": {
        session_id("t"): {"principal": host.passkey_iri(CREDENTIAL), "grants": ["writer"],
            "issued": 10, "last_seen": 10, "expires": 100, "proof_key": null},
    }});
    std::fs::write(host.sessions_json(), doc.to_string()).unwrap();
    let store = SessionStore::open(host.clone(), 10);
    assert!(store.is_empty());
    assert_eq!(store.log_seen(), line.len() as u64);
    std::fs::remove_file(host.sessions_json()).unwrap();
    assert_eq!(SessionStore::open(host, 10).log_seen(), line.len() as u64);
}

#[test]
fn the_proof_signs_method_target_time_and_nonce_with_the_bound_key() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::Signer;
    let secret = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let public = URL_SAFE_NO_PAD.encode(secret.verifying_key().to_encoded_point(false).as_bytes());
    let body = serde_json::json!({"proofKey": public});
    assert_eq!(
        proof_key_of(&body).unwrap().as_deref(),
        Some(public.as_str())
    );
    assert_eq!(proof_key_of(&serde_json::json!({})).unwrap(), None);
    assert_eq!(
        proof_key_of(&serde_json::json!({"proofKey": "!"}))
            .unwrap_err()
            .to_string(),
        "`proofKey` is not base64url"
    );
    assert_eq!(
        proof_key_of(&serde_json::json!({"proofKey": "AAAA"}))
            .unwrap_err()
            .to_string(),
        "`proofKey` is not a P-256 public key"
    );
    assert_eq!(
        proof_key_of(&serde_json::json!({"proofKey": 1}))
            .unwrap_err()
            .to_string(),
        "`proofKey` is not a string"
    );
    let message = proof_message("gonk-proof-1", "POST", "/k", 7, "n");
    let sig: p256::ecdsa::Signature = secret.sign(message.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    assert!(proof_verifies(&public, &message, &sig));
    assert!(!proof_verifies(
        &public,
        &proof_message("gonk-proof-1", "POST", "/k", 8, "n"),
        &sig
    ));
    assert!(!proof_verifies(&public, &message, "not-a-signature"));
}

/// A source that answers `Ok` and leaves the buffer as it came: all zeros.
struct Zeros;

impl Random for Zeros {
    fn fill(&self, _: &mut [u8]) -> Result<(), String> {
        Ok(())
    }
}

const ZERO_REFUSAL: &str = "the random source returned only zero bytes";

/// Ledger #5517, not a copy: an invite code drawn as all zeros is refused, and nothing is
/// written to `invites.json`.
#[test]
fn an_invite_code_of_all_zeros_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = gonk_host(dir.path());
    host.keep_private().unwrap();
    host.random = Arc::new(Zeros);
    let grant = GrantName::new("writer").unwrap();
    let err = ikigai_identity::operator::invite(
        &host,
        &grant,
        &owned(&["urn:cap:store:write"]),
        false,
        30,
        1,
    )
    .unwrap_err();
    assert_eq!(err, IdentityError::Random(ZERO_REFUSAL.into()));
    assert_eq!(err.to_string(), ZERO_REFUSAL);
    assert!(!host.invites_json().exists());
}

/// Ledger #5517, not a copy: a new person id drawn as all zeros is refused.
#[test]
fn a_person_id_of_all_zeros_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = gonk_host(dir.path());
    host.random = Arc::new(Zeros);
    assert_eq!(
        ikigai_identity::people::new_person_id(&host).unwrap_err(),
        IdentityError::Random(ZERO_REFUSAL.into())
    );
}
