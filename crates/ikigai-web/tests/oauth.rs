#![cfg(feature = "oauth")]
//! The OAuth 2 resource-server role (ledger #4246): the shared vectors in
//! `tests/vectors/oauth_vectors.json`, the key set's fetching and aging, and the door over a
//! real socket. The Ed25519 key in the vectors is a test key generated for them; the other
//! public key named here is RFC 8037's published example key (Appendix A.2).

mod common;

use common::{header, send, split, start};
use ikigai_core::{
    Capability, Description, EndpointSpace, Exact, FnEndpoint, Invocation, Kernel, ReprType,
    Representation, Verb,
};
use ikigai_http::{HttpBody, HttpRequest as OutRequest, HttpResponse, HttpTransport};
use ikigai_web::oauth::{Checked, ResourceServer};
use ikigai_web::{CapFn, EdgeConfig, HttpRequest};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// RFC 8037 Appendix A.2's published Ed25519 public key: a key that does NOT verify the
/// vectors' tokens.
const OTHER_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/oauth_vectors.json")).unwrap()
}

fn case(v: &Value, name: &str) -> Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone()
}

/// The vectors' key as a JWK, under another `kid` or with changed members.
fn jwk(v: &Value, edit: impl FnOnce(&mut Value)) -> Value {
    let mut key = v["key"]["jwk"].clone();
    edit(&mut key);
    key
}

/// Serves key sets by URL, a script the test can change, and counts the calls per URL.
#[derive(Default)]
struct Keys {
    sets: Mutex<Vec<(String, Option<Value>)>>,
    calls: Mutex<Vec<String>>,
    delay: Mutex<Option<Duration>>,
}

impl Keys {
    fn serve(&self, url: &str, keys: Option<Vec<Value>>) {
        let mut sets = self.sets.lock().unwrap();
        sets.retain(|(u, _)| u != url);
        sets.push((url.into(), keys.map(|k| serde_json::json!({ "keys": k }))));
    }
    fn calls(&self, url: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|u| *u == url)
            .count()
    }
}

#[async_trait::async_trait]
impl HttpTransport for Keys {
    async fn send(&self, request: OutRequest) -> Result<HttpResponse, String> {
        self.calls.lock().unwrap().push(request.url.clone());
        let delay = *self.delay.lock().unwrap();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let set = self
            .sets
            .lock()
            .unwrap()
            .iter()
            .find(|(u, _)| *u == request.url)
            .and_then(|(_, s)| s.clone());
        let Some(set) = set else {
            return Err("unreachable".into());
        };
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: HttpBody::from_reader(futures::io::Cursor::new(set.to_string().into_bytes())),
        })
    }
}

fn b64(bytes: &[u8]) -> String {
    ikigai_http::base64::encode(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// The case's claims with every `{"from_now": n}` turned into now + n.
fn claims(case: &Value) -> Value {
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let mut claims = case["claims"].clone();
    for (_, value) in claims.as_object_mut().unwrap().iter_mut() {
        if let Some(offset) = value.get("from_now").and_then(Value::as_i64) {
            *value = Value::from(now + offset);
        }
    }
    claims
}

fn token(v: &Value, case: &Value) -> String {
    let claims = claims(case);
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
                &claims,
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
            jsonwebtoken::encode(&header, &claims, &key).unwrap()
        }
        other => panic!("unknown signing mode {other}"),
    }
}

/// The good token, edited: its `kid`, `iss` or scope.
fn good_with(v: &Value, edit: impl FnOnce(&mut Value)) -> String {
    let mut c = case(v, "good-token");
    edit(&mut c);
    token(v, &c)
}

fn builder(v: &Value, keys: Arc<Keys>) -> ResourceServer {
    let mut rs = ResourceServer::new(v["resource"].as_str().unwrap(), keys)
        .unwrap()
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
    rs
}

fn keys_for(v: &Value) -> Arc<Keys> {
    let keys = Arc::new(Keys::default());
    keys.serve(
        v["jwks_uri"].as_str().unwrap(),
        Some(vec![v["key"]["jwk"].clone()]),
    );
    keys
}

fn request(authorization: &[String], peer: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        path: "/api".into(),
        raw_target: "/api".into(),
        query: vec![],
        headers: authorization
            .iter()
            .map(|a| ("authorization".to_string(), a.clone()))
            .collect(),
        body: vec![],
        peer: Some(peer.parse().unwrap()),
    }
}

fn bearer(token: &str) -> HttpRequest {
    request(&[format!("Bearer {token}")], "127.0.0.1")
}

fn refused(checked: Checked) -> ikigai_web::oauth::Refused {
    match checked {
        Checked::Refused(r) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn every_vector_is_decided_as_it_says() {
    let v = vectors();
    let rs = builder(&v, keys_for(&v));
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let tok = token(&v, case);
        let want = case["expect"]["status"].as_u64().unwrap();
        match rs.check(&bearer(&tok)).await {
            Checked::Verified(_) => assert_eq!(want, 200, "{name}: accepted"),
            Checked::NoToken => panic!("{name}: token not seen"),
            Checked::Refused(r) => {
                assert_eq!(u64::from(r.status), want, "{name}: {}", r.reason);
                assert_eq!(r.error, case["expect"]["error"].as_str().unwrap(), "{name}");
                // The sentence names no secret: neither the token nor any part of it.
                for part in tok.split('.').filter(|p| p.len() > 8) {
                    assert!(!r.reason.contains(part), "{name} leaks the token");
                }
                assert!(r.reason.ends_with('.'), "{name}: a sentence");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_scope_outside_the_table_grants_nothing() {
    let v = vectors();
    let rs = builder(&v, keys_for(&v));
    let Checked::Verified(verified) = rs
        .check(&bearer(&token(&v, &case(&v, "scope-outside-table"))))
        .await
    else {
        panic!("not accepted");
    };
    assert_eq!(verified.scope, vec!["admin", "urn:cap:root"]);
    assert!(
        rs.grants(&verified).is_empty(),
        "token text is never a grant"
    );
    let Checked::Verified(verified) = rs.check(&bearer(&token(&v, &case(&v, "good-token")))).await
    else {
        panic!("not accepted");
    };
    assert_eq!(rs.grants(&verified), vec!["urn:cap:tasks:read"]);
}

#[tokio::test(start_paused = true)]
async fn many_unknown_key_ids_cause_one_fetch_in_the_window_and_share_it() {
    let v = vectors();
    let keys = keys_for(&v);
    *keys.delay.lock().unwrap() = Some(Duration::from_millis(500));
    let rs = Arc::new(builder(&v, keys.clone()));
    let url = v["jwks_uri"].as_str().unwrap();
    let unknown = token(&v, &case(&v, "unknown-key"));
    // 200 requests at once, while the first fetch is running: they wait for it, and none
    // starts another.
    let mut tasks = Vec::new();
    for _ in 0..200 {
        let (rs, tok) = (rs.clone(), unknown.clone());
        tasks.push(tokio::spawn(async move { rs.check(&bearer(&tok)).await }));
    }
    for task in tasks {
        assert_eq!(refused(task.await.unwrap()).status, 401);
    }
    assert_eq!(keys.calls(url), 1);
    // More inside the window fetch nothing.
    tokio::time::advance(Duration::from_secs(30)).await;
    for _ in 0..200 {
        refused(rs.check(&bearer(&unknown)).await);
    }
    assert_eq!(keys.calls(url), 1);
    // With the window passed, one more.
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..200 {
        refused(rs.check(&bearer(&unknown)).await);
    }
    assert_eq!(keys.calls(url), 2);
}

#[tokio::test(start_paused = true)]
async fn a_new_key_id_is_answered_after_the_one_fetch_not_on_the_next_try() {
    let v = vectors();
    let keys = keys_for(&v);
    let rs = builder(&v, keys.clone());
    let url = v["jwks_uri"].as_str().unwrap();
    rs.refresh().await;
    // The issuer rotates: a new kid appears in its set.
    keys.serve(
        url,
        Some(vec![
            v["key"]["jwk"].clone(),
            jwk(&v, |k| k["kid"] = "test-key-2".into()),
        ]),
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    let rotated = good_with(&v, |c| c["header"]["kid"] = "test-key-2".into());
    assert!(matches!(
        rs.check(&bearer(&rotated)).await,
        Checked::Verified(_)
    ));
    assert_eq!(keys.calls(url), 2);
}

#[tokio::test(start_paused = true)]
async fn a_key_fetch_has_a_deadline() {
    let v = vectors();
    let keys = keys_for(&v);
    *keys.delay.lock().unwrap() = Some(Duration::from_secs(3600));
    let rs = builder(&v, keys).fetch_timeout(Duration::from_secs(2));
    let started = tokio::time::Instant::now();
    let r = refused(rs.check(&bearer(&token(&v, &case(&v, "good-token")))).await);
    assert_eq!(r.status, 401);
    assert!(
        started.elapsed() <= Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn a_withdrawn_key_stops_working_when_the_set_ages() {
    let v = vectors();
    let keys = keys_for(&v);
    let rs = builder(&v, keys.clone()).keys_max_age(Duration::from_secs(600));
    let url = v["jwks_uri"].as_str().unwrap();
    let good = token(&v, &case(&v, "good-token"));
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
    // The issuer withdraws the key (stolen, say) and publishes another.
    keys.serve(url, Some(vec![jwk(&v, |k| k["kid"] = "test-key-2".into())]));
    tokio::time::advance(Duration::from_secs(599)).await;
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
    tokio::time::advance(Duration::from_secs(2)).await;
    let r = refused(rs.check(&bearer(&good)).await);
    assert_eq!(r.reason, "The access token's signing key is not known.");
    assert_eq!(keys.calls(url), 2);
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_issuer_keeps_its_old_keys_for_the_grace_then_is_refused() {
    let v = vectors();
    let keys = keys_for(&v);
    let rs = builder(&v, keys.clone())
        .keys_max_age(Duration::from_secs(600))
        .keys_grace(Duration::from_secs(300));
    let url = v["jwks_uri"].as_str().unwrap();
    rs.refresh().await;
    keys.serve(url, None);
    tokio::time::advance(Duration::from_secs(700)).await;
    let good = token(&v, &case(&v, "good-token"));
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
    tokio::time::advance(Duration::from_secs(201)).await;
    let r = refused(rs.check(&bearer(&good)).await);
    assert_eq!(r.status, 401);
    assert_eq!(
        r.reason,
        "The issuer's signing keys could not be fetched again in time, so its tokens are refused."
    );
}

#[tokio::test]
async fn the_issuer_is_picked_by_the_tokens_own_iss() {
    let v = vectors();
    let keys = Arc::new(Keys::default());
    // Issuer A holds the same kid for another key; issuer B holds the real one.
    keys.serve(
        "https://a.example/jwks.json",
        Some(vec![jwk(&v, |k| k["x"] = OTHER_X.into())]),
    );
    keys.serve(
        "https://b.example/jwks.json",
        Some(vec![v["key"]["jwk"].clone()]),
    );
    let rs = ResourceServer::new(v["resource"].as_str().unwrap(), keys.clone())
        .unwrap()
        .issuer("https://a.example", "https://a.example/jwks.json")
        .issuer("https://b.example", "https://b.example/jwks.json");
    let from_b = good_with(&v, |c| c["claims"]["iss"] = "https://b.example".into());
    assert!(matches!(
        rs.check(&bearer(&from_b)).await,
        Checked::Verified(_)
    ));
    assert_eq!(keys.calls("https://a.example/jwks.json"), 0);
    // A token naming an issuer the host did not configure fetches nothing.
    let stranger = good_with(&v, |c| c["claims"]["iss"] = "https://evil.example".into());
    let r = refused(rs.check(&bearer(&stranger)).await);
    assert_eq!(r.status, 401);
    assert_eq!(keys.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_key_says_what_it_is_for() {
    let v = vectors();
    let good = token(&v, &case(&v, "good-token"));
    for (edit, reason) in [
        (
            ("use", "enc"),
            "The access token's signing key is not meant for signatures.",
        ),
        (
            ("alg", "ES256"),
            "The access token's algorithm is not its key's.",
        ),
    ] {
        let keys = Arc::new(Keys::default());
        keys.serve(
            v["jwks_uri"].as_str().unwrap(),
            Some(vec![jwk(&v, |k| k[edit.0] = edit.1.into())]),
        );
        let rs = builder(&v, keys);
        assert_eq!(refused(rs.check(&bearer(&good)).await).reason, reason);
    }
}

#[tokio::test]
async fn invalid_requests_are_400() {
    let v = vectors();
    let rs = builder(&v, keys_for(&v));
    let good = token(&v, &case(&v, "good-token"));
    let r = refused(
        rs.check(&request(&[format!("Bearer {good}")], "203.0.113.7"))
            .await,
    );
    assert_eq!((r.status, r.error), (400, "invalid_request"));
    let twice = [format!("Bearer {good}"), format!("Bearer {good}")];
    let r = refused(rs.check(&request(&twice, "127.0.0.1")).await);
    assert_eq!((r.status, r.error), (400, "invalid_request"));
    // No token at all, or another scheme: the host's own rules decide.
    assert_eq!(
        rs.check(&request(&[], "203.0.113.7")).await,
        Checked::NoToken
    );
    assert_eq!(
        rs.check(&request(&["Basic dTpw".into()], "127.0.0.1"))
            .await,
        Checked::NoToken
    );
}

#[test]
fn metadata_names_the_resource_and_its_issuers() {
    let v = vectors();
    let rs = builder(&v, keys_for(&v));
    let doc: Value = serde_json::from_str(&rs.metadata_document()).unwrap();
    assert_eq!(doc["resource"], "https://door.example/api");
    assert_eq!(doc["authorization_servers"][0], "https://issuer.example");
    assert_eq!(doc["scopes_supported"][0], "tasks:read");
    // RFC 9728 names here the algorithms the resource signs its own answers with: none.
    assert!(
        doc.get("resource_signing_alg_values_supported").is_none(),
        "{doc}"
    );
    assert_eq!(
        rs.metadata_url(),
        "https://door.example/.well-known/oauth-protected-resource/api"
    );
}

// ---- The door, over a real socket. ----

#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn kernel() -> Arc<Kernel> {
    let tasks = FnEndpoint::new("tasks", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"tasks".to_vec(),
        ))
    })
    .with_description(
        Description::new("tasks")
            .verb(Verb::Source)
            .requires("urn:cap:tasks:read"),
    );
    let admin = FnEndpoint::new("admin", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"admin".to_vec(),
        ))
    })
    .with_description(
        Description::new("admin")
            .verb(Verb::Source)
            .requires("urn:cap:admin"),
    );
    let space = EndpointSpace::new()
        .bind(Exact::new("urn:t:tasks"), tasks)
        .bind(Exact::new("urn:t:admin"), admin);
    Arc::new(Kernel::new(Arc::new(space)))
}

/// The host's own sign-in: a session cookie grants the tasks.
fn cookie_cap() -> CapFn {
    Arc::new(|req: &HttpRequest| {
        if req.header("cookie") == Some("session=ok") {
            Capability::scoped(vec!["urn:cap:tasks:read".to_string()])
        } else {
            Capability::scoped(Vec::<String>::new())
        }
    })
}

async fn door(v: &Value) -> std::net::SocketAddr {
    let config = EdgeConfig {
        oauth: Some(Arc::new(builder(v, keys_for(v)))),
        ..EdgeConfig::default()
    };
    start(kernel(), config, cookie_cap()).await
}

fn get(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}\r\n").into_bytes()
}

const METADATA: &str =
    "Bearer resource_metadata=\"https://door.example/.well-known/oauth-protected-resource/api\"";

#[tokio::test]
async fn the_door_accepts_a_good_token() {
    let v = vectors();
    let addr = door(&v).await;
    let good = token(&v, &case(&v, "good-token"));
    let resp = send(
        addr,
        &get("/t/tasks", &format!("Authorization: Bearer {good}\r\n")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(split(&resp).1, "tasks");
}

#[tokio::test]
async fn the_door_refuses_a_bad_token_with_a_challenge() {
    let v = vectors();
    let addr = door(&v).await;
    let bad = token(&v, &case(&v, "wrong-aud"));
    let resp = send(
        addr,
        &get("/t/tasks", &format!("Authorization: Bearer {bad}\r\n")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    let challenge = header(&resp, "www-authenticate").unwrap();
    assert!(challenge.starts_with(METADATA), "{challenge}");
    assert!(challenge.contains("error=\"invalid_token\""), "{challenge}");
    assert_eq!(
        split(&resp).1,
        "The access token is meant for another audience."
    );
}

#[tokio::test]
async fn the_door_challenges_a_request_with_no_token_only_when_refused() {
    let v = vectors();
    let addr = door(&v).await;
    let resp = send(addr, &get("/t/tasks", "")).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert_eq!(header(&resp, "www-authenticate"), Some(METADATA), "{resp}");
    // The host's own sign-in, beside the token, still works.
    let resp = send(addr, &get("/t/tasks", "Cookie: session=ok\r\n")).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(header(&resp, "www-authenticate"), None, "{resp}");
}

#[tokio::test]
async fn the_door_answers_the_wrong_scope_with_insufficient_scope() {
    let v = vectors();
    let addr = door(&v).await;
    let good = token(&v, &case(&v, "good-token"));
    let resp = send(
        addr,
        &get("/t/admin", &format!("Authorization: Bearer {good}\r\n")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    let challenge = header(&resp, "www-authenticate").unwrap();
    assert!(challenge.starts_with(METADATA), "{challenge}");
    assert!(
        challenge.contains("error=\"insufficient_scope\""),
        "{challenge}"
    );
}

#[tokio::test]
async fn the_door_serves_its_metadata_to_get_and_head() {
    let v = vectors();
    let addr = door(&v).await;
    let path = "/.well-known/oauth-protected-resource/api";
    let resp = send(addr, &get(path, "")).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(header(&resp, "content-type"), Some("application/json"));
    let doc: Value = serde_json::from_str(split(&resp).1).unwrap();
    assert_eq!(doc["resource"], "https://door.example/api");
    let head = format!("HEAD {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let resp = send(addr, head.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(split(&resp).1, "");
}

#[tokio::test]
async fn a_browser_gets_a_401_page() {
    let v = vectors();
    let addr = door(&v).await;
    let resp = send(addr, &get("/t/tasks", "Accept: text/html\r\n")).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert_eq!(header(&resp, "www-authenticate"), Some(METADATA), "{resp}");
    assert!(
        header(&resp, "content-type")
            .unwrap()
            .starts_with("text/html"),
        "{resp}"
    );
    let page = split(&resp).1;
    assert!(page.contains("<html lang=\"en\">"), "{page}");
    assert!(page.contains("<title>"), "{page}");
    assert!(page.contains("401"), "{page}");
    assert!(page.contains("<main"), "{page}");
}

#[tokio::test]
async fn a_door_without_the_role_is_unchanged() {
    let v = vectors();
    let addr = start(kernel(), EdgeConfig::default(), cookie_cap()).await;
    let good = token(&v, &case(&v, "good-token"));
    // The token means nothing to it: the host's capability decides, as before.
    let resp = send(
        addr,
        &get("/t/tasks", &format!("Authorization: Bearer {good}\r\n")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert_eq!(header(&resp, "www-authenticate"), None, "{resp}");
    let resp = send(addr, &get("/.well-known/oauth-protected-resource/api", "")).await;
    assert!(!resp.starts_with("HTTP/1.1 200"), "{resp}");
}

// ---- Second rework (ledger #4246, 2026-12-27). ----

/// A door over `kernel()` and the vectors' issuer, with an extra scope row, the host's
/// `cap_fn`, and `edit` applied to its config.
async fn door_as(
    v: &Value,
    keys: Arc<Keys>,
    rows: &[(&str, &[&str])],
    cap_fn: CapFn,
    edit: impl FnOnce(&mut EdgeConfig),
) -> std::net::SocketAddr {
    let mut rs = builder(v, keys);
    for (scope, grants) in rows {
        rs = rs.scope(*scope, grants.iter().copied());
    }
    let mut config = EdgeConfig {
        oauth: Some(Arc::new(rs)),
        ..EdgeConfig::default()
    };
    edit(&mut config);
    start(kernel(), config, cap_fn).await
}

fn scoped_cap(grants: &'static [&'static str]) -> CapFn {
    Arc::new(move |_req: &HttpRequest| Capability::scoped(grants.iter().copied()))
}

fn with_scope(v: &Value, scope: &str) -> String {
    good_with(v, |c| c["claims"]["scope"] = scope.into())
}

const LISTEN: &str = "urn:cap:kernel:listen";

/// Point 1: the event stream listens under the token's capability, the host's only without one.
#[tokio::test]
async fn the_event_stream_listens_under_the_token() {
    let v = vectors();
    let rows: &[(&str, &[&str])] = &[("events", &[LISTEN, "urn:cap:tasks:read"])];
    let push = |c: &mut EdgeConfig| c.push = Some(ikigai_web::PushConfig::default());
    let ask = |tok: &str| {
        format!(
            "GET /_ikigai/push?path=/t/tasks HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {tok}\r\n\r\n"
        )
    };
    // A token without the listen grant is refused, though the host's fallback has it.
    let addr = door_as(
        &v,
        keys_for(&v),
        rows,
        scoped_cap(&[LISTEN, "urn:cap:tasks:read"]),
        push,
    )
    .await;
    let resp = send(addr, ask(&with_scope(&v, "tasks:read")).as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(
        header(&resp, "www-authenticate")
            .unwrap()
            .contains("insufficient_scope"),
        "{resp}"
    );
    // A token with it opens the stream, though the fallback has not.
    let addr = door_as(&v, keys_for(&v), rows, scoped_cap(&[]), push).await;
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    sock.write_all(ask(&with_scope(&v, "events")).as_bytes())
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("text/event-stream"), "{head}");
}

/// Point 3: a client that hangs up during the first key fetch does not cancel it.
#[tokio::test]
async fn a_client_that_hangs_up_does_not_cancel_the_key_fetch() {
    let v = vectors();
    let keys = keys_for(&v);
    *keys.delay.lock().unwrap() = Some(Duration::from_millis(400));
    let addr = door_as(&v, keys.clone(), &[], cookie_cap(), |_| {}).await;
    let good = token(&v, &case(&v, "good-token"));
    {
        use tokio::io::AsyncWriteExt;
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(&get(
            "/t/tasks",
            &format!("Authorization: Bearer {good}\r\n"),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Hangs up while the fetch runs.
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = send(
        addr,
        &get("/t/tasks", &format!("Authorization: Bearer {good}\r\n")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(keys.calls(v["jwks_uri"].as_str().unwrap()), 1);
}

/// Point 5: loopback is not proof of a private connection behind a proxy.
#[tokio::test]
async fn a_proxied_loopback_request_is_not_private() {
    let v = vectors();
    let rs = builder(&v, keys_for(&v));
    let good = token(&v, &case(&v, "good-token"));
    for (name, value) in [
        ("x-forwarded-for", "203.0.113.7"),
        ("x-forwarded-proto", "http"),
        ("forwarded", "for=203.0.113.7"),
    ] {
        let mut req = bearer(&good);
        req.headers.push((name.into(), value.into()));
        let r = refused(rs.check(&req).await);
        assert_eq!((r.status, r.error), (400, "invalid_request"), "{name}");
        // Unless the host said the door is reached over TLS.
        let tls = builder(&v, keys_for(&v)).over_tls(true);
        assert!(
            matches!(tls.check(&req).await, Checked::Verified(_)),
            "{name}"
        );
    }
    // Behind a trusted proxy the forwarded protocol decides, `over_tls` or not.
    for over_tls in [false, true] {
        let keys = keys_for(&v);
        let mut rs = builder(&v, keys);
        rs = rs.over_tls(over_tls);
        let mut config = EdgeConfig {
            oauth: Some(Arc::new(rs)),
            trust_proxy: true,
            ..EdgeConfig::default()
        };
        config.max_connections = 16;
        let addr = start(kernel(), config, cookie_cap()).await;
        let auth = format!("Authorization: Bearer {good}\r\n");
        let resp = send(
            addr,
            &get("/t/tasks", &format!("{auth}X-Forwarded-Proto: http\r\n")),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "over_tls {over_tls}: {resp}"
        );
        let resp = send(addr, &get("/t/tasks", &auth)).await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "over_tls {over_tls}: {resp}"
        );
        let resp = send(
            addr,
            &get("/t/tasks", &format!("{auth}X-Forwarded-Proto: https\r\n")),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "over_tls {over_tls}: {resp}"
        );
    }
}

/// Point 7: a key address that is not https, off loopback, is never fetched.
#[tokio::test]
async fn a_plain_http_key_address_is_refused_and_never_fetched() {
    let v = vectors();
    let keys = Arc::new(Keys::default());
    keys.serve(
        "http://issuer.example/jwks.json",
        Some(vec![v["key"]["jwk"].clone()]),
    );
    let rs = ResourceServer::new("https://door.example/api", keys.clone())
        .unwrap()
        .issuer("https://issuer.example", "http://issuer.example/jwks.json")
        .scope("tasks:read", ["urn:cap:tasks:read"]);
    let good = token(&v, &case(&v, "good-token"));
    let r = refused(rs.check(&bearer(&good)).await);
    assert_eq!(r.status, 401);
    assert!(r.reason.contains("not https"), "{}", r.reason);
    assert_eq!(keys.calls.lock().unwrap().len(), 0);
    // On a loopback host, http is allowed.
    keys.serve(
        "http://127.0.0.1:9/jwks.json",
        Some(vec![v["key"]["jwk"].clone()]),
    );
    let rs = ResourceServer::new("https://door.example/api", keys.clone())
        .unwrap()
        .issuer("https://issuer.example", "http://127.0.0.1:9/jwks.json");
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
}

/// Point 8: the resource is checked once, when it is given.
#[test]
fn a_bad_resource_is_refused_when_given() {
    let keys: Arc<dyn HttpTransport> = Arc::new(Keys::default());
    for bad in [
        "http://door.example/api",
        "door.example/api",
        "https://door.example/api#x",
        "https://door.example/api?x=1",
        "https://door.example/a\"pi",
        "https://door.example/a pi",
        "https://door.example/a\npi",
        "https://",
    ] {
        assert!(ResourceServer::new(bad, keys.clone()).is_err(), "{bad:?}");
    }
    assert!(ResourceServer::new("https://door.example/api", keys).is_ok());
}

/// Point 9: a route that pins its own capability keeps its plain 403.
#[tokio::test]
async fn a_pinned_route_keeps_its_plain_403() {
    let v = vectors();
    let routes = ikigai_web::RouteTable::new(vec![ikigai_web::Route {
        redirect: None,
        pattern: "/pinned".into(),
        iri_template: "urn:t:admin".into(),
        cap: Some(vec!["urn:cap:tasks:read".into()]),
        cors: None,
        csp: None,
    }]);
    let addr = door_as(&v, keys_for(&v), &[], cookie_cap(), |c| c.routes = routes).await;
    let good = token(&v, &case(&v, "good-token"));
    for extra in [String::new(), format!("Authorization: Bearer {good}\r\n")] {
        let resp = send(addr, &get("/pinned", &extra)).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert_eq!(header(&resp, "www-authenticate"), None, "{resp}");
    }
}

/// Point 10: an unreadable key is skipped; of keys sharing a `kid`, the fitting one is used;
/// a key whose `key_ops` lacks `verify` is refused.
#[tokio::test]
async fn keys_are_chosen_one_by_one() {
    let v = vectors();
    let good = token(&v, &case(&v, "good-token"));
    let url = v["jwks_uri"].as_str().unwrap().to_string();
    let serve = |set: Vec<Value>| {
        let keys = Arc::new(Keys::default());
        keys.serve(&url, Some(set));
        builder(&v, keys)
    };
    let unreadable = serde_json::json!({ "kty": "nonsense", "kid": "x" });
    let rs = serve(vec![unreadable, v["key"]["jwk"].clone()]);
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
    let enc = jwk(&v, |k| k["use"] = "enc".into());
    let other_kind = serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": "test-key-1", "use": "sig",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    });
    let rs = serve(vec![enc, other_kind, v["key"]["jwk"].clone()]);
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
    let sign_only = jwk(&v, |k| k["key_ops"] = serde_json::json!(["sign"]));
    let rs = serve(vec![sign_only]);
    let r = refused(rs.check(&bearer(&good)).await);
    assert_eq!(
        r.reason,
        "The access token's signing key is not meant for checking signatures."
    );
    let verify = jwk(&v, |k| k["key_ops"] = serde_json::json!(["verify"]));
    let rs = serve(vec![verify]);
    assert!(matches!(
        rs.check(&bearer(&good)).await,
        Checked::Verified(_)
    ));
}

/// Point 12: a browser's preflight at the metadata address passes under the host's CORS.
#[tokio::test]
async fn the_metadata_answers_a_preflight() {
    let v = vectors();
    let addr = door_as(&v, keys_for(&v), &[], cookie_cap(), |c| {
        c.cors.allowed_origins = vec!["https://app.example".into()];
    })
    .await;
    let raw = "OPTIONS /.well-known/oauth-protected-resource/api HTTP/1.1\r\nHost: x\r\n\
               Connection: close\r\nOrigin: https://app.example\r\n\
               Access-Control-Request-Method: GET\r\n\r\n";
    let resp = send(addr, raw.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 204"), "{resp}");
    assert_eq!(
        header(&resp, "access-control-allow-origin"),
        Some("https://app.example"),
        "{resp}"
    );
    assert!(
        header(&resp, "access-control-allow-methods")
            .unwrap()
            .contains("GET"),
        "{resp}"
    );
}

/// Point 13: a signed-in person who lacks a grant keeps the plain 403.
#[tokio::test]
async fn a_signed_in_person_without_the_grant_keeps_the_403() {
    let v = vectors();
    let addr = door(&v).await;
    let resp = send(addr, &get("/t/admin", "Cookie: session=ok\r\n")).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert_eq!(header(&resp, "www-authenticate"), None, "{resp}");
    // Signed out, the same request is challenged.
    let resp = send(addr, &get("/t/admin", "")).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert_eq!(header(&resp, "www-authenticate"), Some(METADATA), "{resp}");
}

/// Point 14: a token never runs under the name a session cookie beside it carries.
#[tokio::test]
async fn a_token_never_borrows_another_persons_name() {
    let v = vectors();
    let whoami = FnEndpoint::new("whoami", |inv: &Invocation<'_>| {
        let who = inv.capability.principal().unwrap_or("nobody").to_string();
        Ok(Representation::new(
            ReprType::new("text/plain"),
            who.into_bytes(),
        ))
    })
    .with_description(
        Description::new("whoami")
            .verb(Verb::Source)
            .requires("urn:cap:tasks:read"),
    );
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel
    let kernel = Arc::new(Kernel::new(Arc::new(
        EndpointSpace::new().bind(Exact::new("urn:t:whoami"), whoami),
    )));
    let named: ikigai_web::PrincipalFn = Arc::new(|req: &HttpRequest| {
        (req.header("cookie") == Some("session=ok")).then(|| "urn:example:bob".to_string())
    });
    let config = EdgeConfig {
        oauth: Some(Arc::new(builder(&v, keys_for(&v)))),
        principal_fn: Some(named),
        ..EdgeConfig::default()
    };
    let addr = start(kernel, config, cookie_cap()).await;
    let resp = send(addr, &get("/t/whoami", "Cookie: session=ok\r\n")).await;
    assert_eq!(split(&resp).1, "urn:example:bob", "{resp}");
    let good = token(&v, &case(&v, "good-token"));
    let both = format!("Cookie: session=ok\r\nAuthorization: Bearer {good}\r\n");
    let resp = send(addr, &get("/t/whoami", &both)).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(split(&resp).1, "nobody", "{resp}");
}

/// Point 2: an upload is planned under the token, never under the host's fallback. The
/// fallback here may spill and names a principal, so without a token the body goes to disk;
/// a token gets the door's in-memory bound, whether or not its own grants hold the spill
/// (a hold must name its reader, and a token names nobody).
#[cfg(unix)]
#[tokio::test]
async fn an_upload_is_planned_under_the_token() {
    use ikigai_core::{ArgRef, AsyncFnEndpoint, MemoryContentStore};
    const SPILL: &str = "urn:cap:stream:spill:1048576";
    let dir = std::env::temp_dir().join(format!("ikigai-web-oauth-spill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sink = AsyncFnEndpoint::new("how", |inv| {
        Box::pin(async move {
            let how = match inv.request.args.get("content") {
                Some(ArgRef::Content(_)) => "spilled",
                _ => "in memory",
            };
            Ok(Representation::new(
                ReprType::new("text/plain"),
                how.as_bytes().to_vec(),
            ))
        })
    })
    .with_description(Description::new("how").verb(Verb::Sink));
    let store = Arc::new(MemoryContentStore::new(1 << 20));
    let space = EndpointSpace::new().bind(Exact::new("urn:t:upload"), sink);
    #[allow(clippy::disallowed_methods)]
    // internal: a test fixture's kernel; it routes no user arguments
    let kernel = Kernel::new(Arc::new(space))
        .with_spill(Arc::new(ikigai_fs::FileSpill::new(&dir).unwrap()))
        .with_content_store(store.clone());
    let v = vectors();
    let rs = builder(&v, keys_for(&v))
        .scope("spill", [SPILL])
        .scope("plain", ["urn:cap:tasks:read"]);
    let config = EdgeConfig {
        max_body_bytes: 64,
        oauth: Some(Arc::new(rs)),
        principal_fn: Some(Arc::new(|_| Some("urn:example:person:alice".to_string()))),
        ..EdgeConfig::default()
    };
    let uploads = ikigai_web::Uploads::new(store).route("/t/upload", 4096);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = ikigai_web::serve_with_uploads(
            Arc::new(kernel),
            scoped_cap(&[SPILL]),
            listener,
            config,
            uploads,
        )
        .await;
    });
    let put = |auth: &str, bytes: usize| {
        format!(
            "PUT /t/upload HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Content-Type: text/plain\r\n{auth}Content-Length: {bytes}\r\n\r\n{}",
            "x".repeat(bytes)
        )
    };
    let bearer = |scope: &str| format!("Authorization: Bearer {}\r\n", with_scope(&v, scope));

    // The host's own caller spills.
    let resp = send(addr, put("", 3000).as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(split(&resp).1, "spilled", "{resp}");
    for scope in ["plain", "spill"] {
        let resp = send(addr, put(&bearer(scope), 3000).as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 413"), "{scope}: {resp}");
        let resp = send(addr, put(&bearer(scope), 10).as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{scope}: {resp}");
        assert_eq!(split(&resp).1, "in memory", "{scope}: {resp}");
    }
    // A refused token is answered before the body is planned at all.
    let resp = send(
        addr,
        put("Authorization: Bearer nonsense\r\n", 3000).as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}
