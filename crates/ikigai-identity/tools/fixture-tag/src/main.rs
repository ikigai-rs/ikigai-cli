//! A software passkey authenticator, for `fixture-tag.sh` (ledger #5518).
//!
//! It plays the browser and the authenticator of a gonk tag's passkey page: it makes an ES256
//! (P-256) key, and answers the options `POST /auth/register-options` and
//! `POST /auth/login-options` return with the body `POST /auth/register` and
//! `POST /auth/login` take, as `web/gonk.js` builds them. A registration carries the key as
//! its SPKI (`publicKey`), so there is no attestation object: `none` attestation. An assertion
//! sets user presence and user verification and counts up.
//!
//! ```text
//! fixture-tag-authenticator key <key.json>
//! fixture-tag-authenticator proof-key <proof.json>
//! fixture-tag-authenticator register <key.json> <options.json> <origin> <invite> <label>
//! fixture-tag-authenticator login <key.json> <options.json> <origin> [<proof.json>]
//! ```
//!
//! Each prints the request body on stdout. `login` raises the key's signature counter in
//! `key.json`. The keys are throwaway: made in a scratch directory for one fixture, never a
//! person's.

use std::path::Path;
use std::process::ExitCode;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// User present (0x01) and user verified (0x04): what a tag's `Policy` requires.
const FLAGS: u8 = 0x05;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("fixture-tag-authenticator: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let arg = |n: usize| {
        args.get(n)
            .map(String::as_str)
            .ok_or_else(|| "missing an argument; see the usage in src/main.rs".to_string())
    };
    match arg(0)? {
        "key" => {
            let key = new_key()?;
            let mut id = [0u8; 16];
            getrandom::fill(&mut id).map_err(|e| e.to_string())?;
            let doc = json!({
                "credentialId": URL_SAFE_NO_PAD.encode(id),
                "secret": URL_SAFE_NO_PAD.encode(key.to_bytes()),
                "count": 0,
            });
            write(Path::new(arg(1)?), &doc)?;
            Ok(doc["credentialId"].as_str().unwrap_or_default().to_string())
        }
        "proof-key" => {
            let key = new_key()?;
            let doc = json!({ "secret": URL_SAFE_NO_PAD.encode(key.to_bytes()) });
            write(Path::new(arg(1)?), &doc)?;
            Ok(sec1(&key))
        }
        "register" => {
            let doc = read(Path::new(arg(1)?))?;
            let key = signing_key(&doc)?;
            let options = read(Path::new(arg(2)?))?;
            let challenge = field(&options, "challenge")?;
            let client = client_data("webauthn.create", &challenge, arg(3)?);
            let spki = key
                .verifying_key()
                .to_public_key_der()
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "challenge": challenge,
                "invite": arg(4)?,
                "id": field(&doc, "credentialId")?,
                "publicKey": URL_SAFE_NO_PAD.encode(spki.as_bytes()),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client),
                "label": arg(5)?,
            })
            .to_string())
        }
        "login" => {
            let path = Path::new(arg(1)?);
            let mut doc = read(path)?;
            let key = signing_key(&doc)?;
            let options = read(Path::new(arg(2)?))?;
            let challenge = field(&options, "challenge")?;
            let rp_id = field(&options, "rpId")?;
            let client = client_data("webauthn.get", &challenge, arg(3)?);
            let count = doc["count"].as_u64().unwrap_or(0) as u32 + 1;
            let mut auth = Sha256::digest(rp_id.as_bytes()).to_vec();
            auth.push(FLAGS);
            auth.extend_from_slice(&count.to_be_bytes());
            let mut signed = auth.clone();
            signed.extend_from_slice(&Sha256::digest(&client));
            let signature: Signature = key.sign(&signed);
            doc["count"] = json!(count);
            write(path, &doc)?;
            let mut body = json!({
                "challenge": challenge,
                "id": field(&doc, "credentialId")?,
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            });
            if let Ok(proof) = arg(4) {
                body["proofKey"] = json!(sec1(&signing_key(&read(Path::new(proof))?)?));
            }
            Ok(body.to_string())
        }
        other => Err(format!(
            "`{other}` is not one of key, proof-key, register, login"
        )),
    }
}

/// A browser's `clientDataJSON`, in the order a browser writes it.
fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
    )
    .into_bytes()
}

fn new_key() -> Result<SigningKey, String> {
    loop {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
        if let Ok(key) = SigningKey::from_slice(&secret) {
            return Ok(key);
        }
    }
}

/// The public key as an uncompressed SEC1 point, base64url: the `proofKey` a page sends.
fn sec1(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().to_encoded_point(false).as_bytes())
}

fn signing_key(doc: &Value) -> Result<SigningKey, String> {
    let secret = URL_SAFE_NO_PAD
        .decode(field(doc, "secret")?)
        .map_err(|e| e.to_string())?;
    SigningKey::from_slice(&secret).map_err(|e| e.to_string())
}

fn field(doc: &Value, name: &str) -> Result<String, String> {
    doc.get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("`{name}` is missing from {doc}"))
}

fn read(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, doc: &Value) -> Result<(), String> {
    std::fs::write(path, doc.to_string() + "\n").map_err(|e| format!("{}: {e}", path.display()))
}
