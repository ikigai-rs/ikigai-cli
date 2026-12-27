//! The OAuth 2 resource-server role (ledger #4246) against the shared vectors in
//! `tests/vectors/oauth_vectors.json`. The key there is a test key generated for these vectors.

use ikigai_http::{HttpBody, HttpRequest as OutRequest, HttpResponse, HttpTransport};
use ikigai_web::{HttpRequest, ResourceServer};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/oauth_vectors.json")).unwrap()
}

/// Answers every GET with the vectors' key set and counts the calls.
struct Jwks {
    body: String,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl HttpTransport for Jwks {
    async fn send(&self, request: OutRequest) -> Result<HttpResponse, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.url, "https://issuer.example/jwks.json");
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: HttpBody::from_reader(futures::io::Cursor::new(self.body.clone().into_bytes())),
        })
    }
}

fn b64(bytes: &[u8]) -> String {
    ikigai_http::base64::encode(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn token(v: &Value, case: &Value) -> String {
    let claims = &case["claims"];
    let h = &case["header"];
    match case["sign"].as_str().unwrap() {
        "none" => format!(
            "{}.{}.",
            b64(h.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        ),
        "hs256-public-key" => {
            // The forger's move: HMAC with the public key's own bytes as the secret.
            let x = v["key"]["jwk"]["x"].as_str().unwrap();
            let mut header = Header::new(Algorithm::HS256);
            header.typ = Some(h["typ"].as_str().unwrap().into());
            header.kid = Some(h["kid"].as_str().unwrap().into());
            jsonwebtoken::encode(
                &header,
                claims,
                &EncodingKey::from_secret(x.as_bytes()).unwrap(),
            )
            .unwrap()
        }
        "key" => {
            let pem = v["key"]["private_pkcs8_pem"].as_str().unwrap();
            let mut header = Header::new(Algorithm::EdDSA);
            header.typ = Some(h["typ"].as_str().unwrap().into());
            header.kid = Some(h["kid"].as_str().unwrap().into());
            let key = EncodingKey::from_ed_pem(pem.as_bytes()).unwrap();
            jsonwebtoken::encode(&header, claims, &key).unwrap()
        }
        other => panic!("unknown signing mode {other}"),
    }
}

fn server(v: &Value) -> (Arc<ResourceServer>, Arc<Jwks>) {
    let jwks = Arc::new(Jwks {
        body: serde_json::json!({ "keys": [v["key"]["jwk"]] }).to_string(),
        calls: AtomicUsize::new(0),
    });
    let mut rs = ResourceServer::new(v["resource"].as_str().unwrap(), jwks.clone())
        .issuer(
            v["issuer"].as_str().unwrap(),
            v["jwks_uri"].as_str().unwrap(),
        )
        .max_lifetime(Duration::from_secs(
            v["max_lifetime_secs"].as_u64().unwrap(),
        ));
    for (scope, grants) in v["scope_table"].as_object().unwrap() {
        let grants: Vec<String> = grants
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g.as_str().unwrap().to_string())
            .collect();
        rs = rs.scope(scope.clone(), grants);
    }
    (Arc::new(rs), jwks)
}

fn request(authorization: Option<String>, peer: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        path: "/api".into(),
        raw_target: "/api".into(),
        query: vec![],
        headers: authorization
            .map(|a| vec![("authorization".to_string(), a)])
            .unwrap_or_default(),
        body: vec![],
        peer: Some(peer.parse().unwrap()),
    }
}

#[tokio::test]
async fn every_vector_is_decided_as_it_says() {
    let v = vectors();
    let (rs, _) = server(&v);
    rs.refresh().await;
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let tok = token(&v, case);
        let got = rs.check(&request(Some(format!("Bearer {tok}")), "127.0.0.1"));
        let want = case["expect"]["status"].as_u64().unwrap();
        match got {
            Ok(Some(_)) => assert_eq!(want, 200, "{name}: accepted"),
            Ok(None) => panic!("{name}: token not seen"),
            Err(refusal) => {
                assert_eq!(
                    u64::from(refusal.status),
                    want,
                    "{name}: {}",
                    refusal.reason
                );
                let challenge = refusal.challenge.as_deref().unwrap();
                let error = case["expect"]["error"].as_str().unwrap();
                assert!(challenge.starts_with("Bearer resource_metadata=\"https://door.example/.well-known/oauth-protected-resource/api\""), "{name}: {challenge}");
                assert!(
                    challenge.contains(&format!("error=\"{error}\"")),
                    "{name}: {challenge}"
                );
                // The sentence names no secret: neither the token nor any part of it.
                for part in tok.split('.').filter(|p| p.len() > 8) {
                    assert!(!refusal.reason.contains(part), "{name} leaks the token");
                    assert!(!challenge.contains(part), "{name} leaks the token");
                }
                assert!(refusal.reason.ends_with('.'), "{name}: a sentence");
            }
        }
    }
}

#[tokio::test]
async fn a_scope_outside_the_table_grants_nothing() {
    let v = vectors();
    let (rs, _) = server(&v);
    rs.refresh().await;
    let cases = v["cases"].as_array().unwrap();
    let find = |n: &str| cases.iter().find(|c| c["name"] == n).unwrap();
    let outside = token(&v, find("scope-outside-table"));
    let verified = rs
        .check(&request(Some(format!("Bearer {outside}")), "127.0.0.1"))
        .unwrap()
        .unwrap();
    assert_eq!(verified.scope, vec!["admin", "urn:cap:root"]);
    assert!(
        rs.grants(&verified).is_empty(),
        "token text is never a grant"
    );
    let good = token(&v, find("good-token"));
    let verified = rs
        .check(&request(Some(format!("Bearer {good}")), "127.0.0.1"))
        .unwrap()
        .unwrap();
    assert_eq!(rs.grants(&verified), vec!["urn:cap:tasks:read"]);
}

#[tokio::test]
async fn many_unknown_key_ids_cause_one_fetch_in_the_window() {
    let v = vectors();
    let (rs, jwks) = server(&v);
    rs.refresh().await;
    assert_eq!(jwks.calls.load(Ordering::SeqCst), 1);
    // The startup fetch opened the window: a burst inside it fetches nothing more.
    let cases = v["cases"].as_array().unwrap();
    let unknown = cases.iter().find(|c| c["name"] == "unknown-key").unwrap();
    let tok = token(&v, unknown);
    for _ in 0..200 {
        let refused = rs.check(&request(Some(format!("Bearer {tok}")), "127.0.0.1"));
        assert_eq!(refused.unwrap_err().status, 401);
    }
    tokio::task::yield_now().await;
    assert_eq!(jwks.calls.load(Ordering::SeqCst), 1);

    // With the window passed, a burst causes exactly one fetch.
    let v2 = vectors();
    let (rs, jwks) = server(&v2);
    let rs = Arc::new(
        Arc::try_unwrap(rs)
            .ok()
            .unwrap()
            .min_refetch(Duration::from_secs(3600)),
    );
    for _ in 0..200 {
        let _ = rs.check(&request(Some(format!("Bearer {tok}")), "127.0.0.1"));
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(jwks.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn plain_bearer_needs_tls_or_loopback() {
    let v = vectors();
    let (rs, _) = server(&v);
    rs.refresh().await;
    let good = token(&v, &v["cases"][0]);
    let refused = rs
        .check(&request(Some(format!("Bearer {good}")), "203.0.113.7"))
        .unwrap_err();
    assert_eq!(refused.status, 403);
    // No token at all: the role leaves the request to the door's other rules.
    assert_eq!(rs.check(&request(None, "203.0.113.7")), Ok(None));
}

#[test]
fn metadata_names_the_resource_and_its_issuers() {
    let v = vectors();
    let (rs, _) = server(&v);
    let doc: Value = serde_json::from_str(&rs.metadata_document()).unwrap();
    assert_eq!(doc["resource"], "https://door.example/api");
    assert_eq!(doc["authorization_servers"][0], "https://issuer.example");
    assert_eq!(doc["scopes_supported"][0], "tasks:read");
    assert_eq!(
        rs.metadata_url(),
        "https://door.example/.well-known/oauth-protected-resource/api"
    );
}
