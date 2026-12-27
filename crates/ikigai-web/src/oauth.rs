//! The OAuth 2 resource-server role (ledger #4246), behind the `oauth` feature: a door that
//! accepts a JWT access token (RFC 9068) from issuers the host names, and turns its scope into
//! grants only through a table the host writes.
//!
//! Nothing here runs unless a host puts a [`ResourceServer`] in
//! [`EdgeConfig::oauth`](crate::EdgeConfig::oauth). A door without one behaves exactly as
//! before. With one, the door:
//!
//! - serves the protected-resource metadata (RFC 9728) at its address, to GET and HEAD;
//! - checks a request's bearer token once, before anything else answers it, waiting for the
//!   one key fetch it may need;
//! - resolves a request with an accepted token under exactly the grants its scope maps to, and
//!   a request with no token under the host's own `CapFn`, so other sign-in ways (a session
//!   cookie) keep working;
//! - answers a refused token with RFC 6750's status and a `WWW-Authenticate` challenge naming
//!   the metadata; a request with no token whose `CapFn` is refused with `401` and a challenge
//!   with no `error` (RFC 6750 §3.1); and a token that lacks the grant with `403` and
//!   `insufficient_scope`.
//!
//! The protocol is `jsonwebtoken`'s (12, `rust_crypto`): signatures, algorithms and the
//! registered claims are checked by the library. This module sets what the library does not
//! do by default:
//!
//! - the accepted algorithms are asymmetric only ([`ASYMMETRIC`]); `HS*` and `none` are
//!   refused before a key is looked up, and `DecodingKey::from_secret` is never called;
//! - the header's `typ` must be `at+jwt` or `application/at+jwt` (RFC 9068 §4);
//! - the issuer is picked by the token's own `iss`, which the library then verifies; a token
//!   naming an issuer the host did not configure causes no fetch;
//! - the expected `iss` and `aud` are set, and both are in `required_spec_claims` with `exp`,
//!   `iat` and `sub`, so a token without an `aud` is refused rather than skipped;
//! - a key whose `use` is not `sig`, or whose `alg` differs from the token's, is refused;
//! - a token issued more than [`IAT_TOLERANCE`] in the future, one whose `exp` is further from
//!   now than the host's maximum lifetime, and one whose `exp - iat` exceeds it are refused;
//! - a token with a `cnf` claim (bound to a key, RFC 7800) is refused until the door can check
//!   that binding.
//!
//! Plain bearer tokens are accepted only over TLS or from a loopback peer: the host says the
//! door is reached over TLS with [`ResourceServer::over_tls`].
//!
//! The key set is fetched through ikigai-http's [`HttpTransport`] with a deadline
//! ([`DEFAULT_FETCH_TIMEOUT`]), and kept for [`DEFAULT_KEYS_MAX_AGE`], after which it is
//! fetched again. When it cannot be, the old set is kept for [`DEFAULT_KEYS_GRACE`] more and
//! then the issuer's tokens are refused. A token naming a key id the set does not hold causes
//! at most one new fetch per [`min_refetch`](ResourceServer::min_refetch) window, so a stream
//! of bad tokens cannot make the door call the issuer each time; requests that arrive during a
//! fetch wait for it and share its answer.
//!
//! **wasm32:** `jsonwebtoken` needs getrandom's `wasm_js` feature there. Only the final
//! application should turn it on; this library does not.
//!
//! **Not here:** token introspection (RFC 7662). It is its own item.

use crate::HttpRequest;
use ikigai_core::Capability;
use ikigai_http::{HttpTransport, Method};
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::time::Instant;

/// The algorithms a token may be signed with: asymmetric only.
pub const ASYMMETRIC: &[Algorithm] = &[
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
];

/// The longest a token may live, and the most a host may set: five minutes. It bounds both
/// `exp - iat` and how far `exp` lies from now. [`ResourceServer::max_lifetime`] can lower it,
/// never raise it.
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(300);

/// How far in the future a token's `iat` may lie, for clocks that disagree a little.
pub const IAT_TOLERANCE: Duration = Duration::from_secs(30);

/// The shortest time between two key-set fetches for one issuer.
pub const DEFAULT_MIN_REFETCH: Duration = Duration::from_secs(60);

/// How long a fetched key set is trusted before it is fetched again: one hour. A host may
/// lower it with [`ResourceServer::keys_max_age`].
pub const DEFAULT_KEYS_MAX_AGE: Duration = Duration::from_secs(3600);

/// How long a key set that could not be fetched again is still used after it aged; then the
/// issuer's tokens are refused.
pub const DEFAULT_KEYS_GRACE: Duration = Duration::from_secs(900);

/// The deadline over one key-set fetch.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest key-set document read, in bytes.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;

/// The path RFC 9728 §3 names for the protected-resource metadata.
pub const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

#[derive(Default)]
struct KeyState {
    set: Option<JwkSet>,
    /// When the set was last fetched successfully.
    fetched_at: Option<Instant>,
    /// When a fetch was last started.
    tried_at: Option<Instant>,
}

struct Issuer {
    name: String,
    jwks_uri: String,
    state: RwLock<KeyState>,
    /// Held across a fetch: a request that needs one while another runs waits for it and
    /// then reads its result instead of starting its own.
    fetching: tokio::sync::Mutex<()>,
}

/// One door's resource-server configuration. Build it and put it in
/// [`EdgeConfig::oauth`](crate::EdgeConfig::oauth); the door fetches each issuer's keys when
/// a token first needs them, or a host may call [`refresh`](Self::refresh) at startup.
pub struct ResourceServer {
    resource: String,
    metadata_url: String,
    metadata_path: String,
    issuers: Vec<Issuer>,
    scopes: HashMap<String, Vec<String>>,
    max_lifetime: Duration,
    min_refetch: Duration,
    keys_max_age: Duration,
    keys_grace: Duration,
    fetch_timeout: Duration,
    over_tls: bool,
    transport: Arc<dyn HttpTransport>,
}

/// A token the door accepted: only what the grants need. Never holds the token itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The `iss` the token came from.
    pub issuer: String,
    /// The `sub` it names.
    pub subject: String,
    /// The token's scope values, as the issuer wrote them. Never used as grant names.
    pub scope: Vec<String>,
}

/// A token the door refused: the status RFC 6750 §3.1 gives its error, and a sentence that
/// names no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// `400` (`invalid_request`) or `401` (`invalid_token`).
    pub status: u16,
    /// The RFC 6750 error code.
    pub error: &'static str,
    /// The sentence sent as the body and as `error_description`.
    pub reason: &'static str,
}

/// What [`ResourceServer::check`] decided about a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// The request carries no bearer token: the host's own `CapFn` decides.
    NoToken,
    /// A token this door accepts.
    Verified(Verified),
    /// A token this door refuses.
    Refused(Refused),
}

#[derive(serde::Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    iat: u64,
    exp: u64,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    cnf: Option<serde_json::Value>,
}

/// The one claim read before the signature is checked: which issuer's keys to check it with.
#[derive(serde::Deserialize)]
struct NamedIssuer {
    #[serde(default)]
    iss: Option<String>,
}

const fn refuse(status: u16, error: &'static str, reason: &'static str) -> Checked {
    Checked::Refused(Refused {
        status,
        error,
        reason,
    })
}

const fn invalid(reason: &'static str) -> Checked {
    refuse(401, "invalid_token", reason)
}

impl ResourceServer {
    /// A resource server for the door whose resource identifier (its audience, RFC 8707) is
    /// `resource`, an absolute `https` URL. Key sets are fetched through `transport`.
    pub fn new(resource: impl Into<String>, transport: Arc<dyn HttpTransport>) -> Self {
        let resource = resource.into();
        let (metadata_url, metadata_path) = metadata_url_for(&resource);
        ResourceServer {
            resource,
            metadata_url,
            metadata_path,
            issuers: Vec::new(),
            scopes: HashMap::new(),
            max_lifetime: DEFAULT_MAX_LIFETIME,
            min_refetch: DEFAULT_MIN_REFETCH,
            keys_max_age: DEFAULT_KEYS_MAX_AGE,
            keys_grace: DEFAULT_KEYS_GRACE,
            fetch_timeout: DEFAULT_FETCH_TIMEOUT,
            over_tls: false,
            transport,
        }
    }

    /// Trust the issuer named `issuer` (its `iss`), whose key set is at `jwks_uri`.
    pub fn issuer(mut self, issuer: impl Into<String>, jwks_uri: impl Into<String>) -> Self {
        self.issuers.push(Issuer {
            name: issuer.into(),
            jwks_uri: jwks_uri.into(),
            state: RwLock::new(KeyState::default()),
            fetching: tokio::sync::Mutex::new(()),
        });
        self
    }

    /// A row of the scope table: a token with `scope` is granted `grants`. A scope that is in
    /// no row grants nothing.
    pub fn scope<I, S>(mut self, scope: impl Into<String>, grants: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes
            .entry(scope.into())
            .or_default()
            .extend(grants.into_iter().map(Into::into));
        self
    }

    /// Lower the longest token lifetime accepted. A value above [`DEFAULT_MAX_LIFETIME`] is
    /// held to it.
    pub fn max_lifetime(mut self, max: Duration) -> Self {
        self.max_lifetime = max.min(DEFAULT_MAX_LIFETIME);
        self
    }

    /// The shortest time between two fetches of one issuer's keys. Default
    /// [`DEFAULT_MIN_REFETCH`].
    pub fn min_refetch(mut self, min: Duration) -> Self {
        self.min_refetch = min;
        self
    }

    /// Lower how long a fetched key set is trusted before it is fetched again. A value above
    /// [`DEFAULT_KEYS_MAX_AGE`] is held to it.
    pub fn keys_max_age(mut self, max: Duration) -> Self {
        self.keys_max_age = max.min(DEFAULT_KEYS_MAX_AGE);
        self
    }

    /// Lower how long an aged key set is still used while it cannot be fetched again. A value
    /// above [`DEFAULT_KEYS_GRACE`] is held to it.
    pub fn keys_grace(mut self, grace: Duration) -> Self {
        self.keys_grace = grace.min(DEFAULT_KEYS_GRACE);
        self
    }

    /// The deadline over one key-set fetch. Default [`DEFAULT_FETCH_TIMEOUT`].
    pub fn fetch_timeout(mut self, timeout: Duration) -> Self {
        self.fetch_timeout = timeout;
        self
    }

    /// Say that the door is reached over TLS (directly or through a proxy the host controls).
    /// Without it, a bearer token is accepted only from a loopback peer.
    pub fn over_tls(mut self, over_tls: bool) -> Self {
        self.over_tls = over_tls;
        self
    }

    /// The protected-resource metadata URL named in `WWW-Authenticate`.
    pub fn metadata_url(&self) -> &str {
        &self.metadata_url
    }

    /// The path the door serves the metadata at.
    pub fn metadata_path(&self) -> &str {
        &self.metadata_path
    }

    /// The protected-resource metadata document (RFC 9728 §2), as JSON. The door serves it at
    /// [`metadata_url`](Self::metadata_url).
    pub fn metadata_document(&self) -> String {
        let mut scopes: Vec<&String> = self.scopes.keys().collect();
        scopes.sort();
        serde_json::json!({
            "resource": self.resource,
            "authorization_servers": self.issuers.iter().map(|i| &i.name).collect::<Vec<_>>(),
            "bearer_methods_supported": ["header"],
            "scopes_supported": scopes,
            "resource_signing_alg_values_supported": ASYMMETRIC
                .iter()
                .map(|a| format!("{a:?}"))
                .collect::<Vec<_>>(),
        })
        .to_string()
    }

    /// The `WWW-Authenticate` value for a refusal: `error` is `None` for a request that sent no
    /// token (RFC 6750 §3.1).
    pub fn challenge(&self, error: Option<(&str, &str)>) -> String {
        let mut value = format!("Bearer resource_metadata=\"{}\"", self.metadata_url);
        if let Some((error, why)) = error {
            value.push_str(&format!(", error=\"{error}\", error_description=\"{why}\""));
        }
        value
    }

    /// Fetch every issuer's key set now, each within the fetch deadline. Optional: the door
    /// fetches an issuer's keys when a token first needs them.
    pub async fn refresh(&self) {
        for issuer in &self.issuers {
            let _held = issuer.fetching.lock().await;
            self.fetch(issuer).await;
        }
    }

    /// Check the request's bearer token, fetching the issuer's keys when they are missing,
    /// aged, or lack the token's key id (at most once per window).
    pub async fn check(&self, req: &HttpRequest) -> Checked {
        let mut authorizations = req
            .headers
            .iter()
            .filter(|(name, _)| name == "authorization");
        let Some((_, value)) = authorizations.next() else {
            return Checked::NoToken;
        };
        if authorizations.next().is_some() {
            return refuse(
                400,
                "invalid_request",
                "The request carries more than one Authorization header.",
            );
        }
        let token = match ikigai_http::auth::scheme(value) {
            Some((ikigai_http::auth::Scheme::Bearer, token)) => token,
            // Another scheme: not ours, the host's own `CapFn` decides.
            _ => return Checked::NoToken,
        };
        if !self.over_tls && !req.peer.is_some_and(|p| p.is_loopback()) {
            return refuse(
                400,
                "invalid_request",
                "This door accepts bearer tokens only over TLS.",
            );
        }
        let Ok(header) = jsonwebtoken::decode_header(token) else {
            return invalid("The access token is not a signed JWT.");
        };
        if !ASYMMETRIC.contains(&header.alg) {
            return invalid("The access token's signing algorithm is not accepted.");
        }
        let typ_ok = header.typ.as_deref().is_some_and(|t| {
            t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
        });
        if !typ_ok {
            return invalid("The token is not a JWT access token.");
        }
        let Some(kid) = header.kid.as_deref() else {
            return invalid("The access token names no signing key.");
        };
        // Which issuer's keys to check it with: the token's own `iss`, verified below.
        let named = jsonwebtoken::dangerous::insecure_decode_claims::<NamedIssuer>(token)
            .ok()
            .and_then(|n| n.iss);
        let Some(issuer) = named.and_then(|iss| self.issuers.iter().find(|i| i.name == iss)) else {
            return invalid("The access token is from an issuer this door does not trust.");
        };
        let jwk = match self.key(issuer, kid).await {
            Ok(jwk) => jwk,
            Err(refused) => return refused,
        };
        if jwk
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|u| *u != PublicKeyUse::Signature)
        {
            return invalid("The access token's signing key is not meant for signatures.");
        }
        if jwk
            .common
            .key_algorithm
            .is_some_and(|a| a != KeyAlgorithm::from(header.alg))
        {
            return invalid("The access token's algorithm is not its key's.");
        }
        let Ok(key) = DecodingKey::from_jwk(&jwk) else {
            return invalid("The access token's signing key is not usable.");
        };
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[&issuer.name]);
        validation.set_audience(&[&self.resource]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        let claims = match jsonwebtoken::decode::<Claims>(token, &key, &validation) {
            Ok(data) => data.claims,
            Err(e) => {
                use jsonwebtoken::errors::ErrorKind as K;
                return invalid(match e.kind() {
                    K::ExpiredSignature => "The access token has expired.",
                    K::ImmatureSignature => "The access token is not valid yet.",
                    K::InvalidAudience => "The access token is meant for another audience.",
                    K::InvalidIssuer => "The access token is from another issuer.",
                    K::MissingRequiredClaim(_) => "The access token lacks a required claim.",
                    K::InvalidSignature => "The access token's signature does not verify.",
                    _ => "The access token is not valid.",
                });
            }
        };
        if claims.cnf.is_some() {
            return invalid(
                "The access token is bound to a key, which this door cannot check yet.",
            );
        }
        // The library's own clock, the one it checks `exp` and `nbf` against.
        let now = jsonwebtoken::get_current_timestamp();
        if claims.iat > now.saturating_add(IAT_TOLERANCE.as_secs()) {
            return invalid("The access token says it was issued in the future.");
        }
        let max = self.max_lifetime.as_secs();
        if claims.exp.saturating_sub(claims.iat) > max || claims.exp > now.saturating_add(max) {
            return invalid("The access token lives longer than this door accepts.");
        }
        Checked::Verified(Verified {
            issuer: claims.iss,
            subject: claims.sub,
            scope: claims
                .scope
                .unwrap_or_default()
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        })
    }

    /// The grants a verified token's scope maps to through the host's table. A scope that is
    /// in no row adds nothing; the token's text is never itself a grant.
    pub fn grants(&self, verified: &Verified) -> Vec<String> {
        let mut grants: Vec<String> = verified
            .scope
            .iter()
            .filter_map(|s| self.scopes.get(s))
            .flatten()
            .cloned()
            .collect();
        grants.sort();
        grants.dedup();
        grants
    }

    /// The capability a verified token resolves under: exactly its grants.
    pub fn capability(&self, verified: &Verified) -> Capability {
        Capability::scoped(self.grants(verified))
    }

    /// The issuer's key `kid`, fetching the set when it is missing, aged or lacks the key.
    async fn key(&self, issuer: &Issuer, kid: &str) -> Result<Jwk, Checked> {
        if let Some(jwk) = self.usable(issuer, kid, false)? {
            return Ok(jwk);
        }
        {
            // One fetch at a time per issuer; whoever waited here reads the result.
            let _held = issuer.fetching.lock().await;
            let may_fetch = issuer
                .state
                .read()
                .unwrap()
                .tried_at
                .is_none_or(|t| t.elapsed() >= self.min_refetch);
            if may_fetch && self.usable(issuer, kid, false)?.is_none() {
                self.fetch(issuer).await;
            }
        }
        match self.usable(issuer, kid, true)? {
            Some(jwk) => Ok(jwk),
            None => Err(invalid("The access token's signing key is not known.")),
        }
    }

    /// The key from the current set when the set may be used without a fetch. With `last`, an
    /// aged set within its grace is still used (a fetch was just tried or is not allowed yet).
    fn usable(&self, issuer: &Issuer, kid: &str, last: bool) -> Result<Option<Jwk>, Checked> {
        let state = issuer.state.read().unwrap();
        let (Some(set), Some(at)) = (&state.set, state.fetched_at) else {
            return if last {
                Err(invalid("The issuer's signing keys could not be fetched."))
            } else {
                Ok(None)
            };
        };
        let age = at.elapsed();
        if age >= self.keys_max_age + self.keys_grace {
            return if last {
                Err(invalid(
                    "The issuer's signing keys could not be fetched again in time, so its tokens are refused.",
                ))
            } else {
                Ok(None)
            };
        }
        if age >= self.keys_max_age && !last {
            return Ok(None);
        }
        Ok(set.find(kid).cloned())
    }

    /// Fetch one issuer's key set within the deadline and keep it; a failed fetch keeps the
    /// old set. The caller holds `issuer.fetching`.
    async fn fetch(&self, issuer: &Issuer) {
        issuer.state.write().unwrap().tried_at = Some(Instant::now());
        let fetched = tokio::time::timeout(self.fetch_timeout, fetch_set(&*self.transport, issuer))
            .await
            .ok()
            .flatten();
        if let Some(set) = fetched {
            let mut state = issuer.state.write().unwrap();
            state.set = Some(set);
            state.fetched_at = Some(Instant::now());
        }
    }
}

async fn fetch_set(transport: &dyn HttpTransport, issuer: &Issuer) -> Option<JwkSet> {
    let request = ikigai_http::HttpRequest {
        method: Method::Get,
        url: issuer.jwks_uri.clone(),
        headers: vec![("accept".into(), "application/json".into())],
        body: Vec::new(),
    };
    let response = transport.send(request).await.ok()?;
    if response.status != 200 {
        return None;
    }
    let body = response.body.collect(MAX_JWKS_BYTES).await.ok()?;
    serde_json::from_slice::<JwkSet>(&body).ok()
}

/// RFC 9728 §3.1: the well-known path is inserted between the host and the resource's path.
/// Returns the URL and its path.
fn metadata_url_for(resource: &str) -> (String, String) {
    let (scheme, rest) = resource.split_once("://").unwrap_or(("https", resource));
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let path = format!("{METADATA_PATH}{}", path.trim_end_matches('/'));
    (format!("{scheme}://{authority}{path}"), path)
}

/// What the door knows about the request being answered, for the capability and the `403`.
#[derive(Clone)]
pub(crate) struct Bearer {
    pub(crate) server: Arc<ResourceServer>,
    /// The capability of an accepted token; `None` when the request sent none.
    pub(crate) capability: Option<Capability>,
}

tokio::task_local! {
    pub(crate) static BEARER: Bearer;
}

/// The capability an accepted token resolves under, when the request being answered has one.
pub(crate) fn token_capability() -> Option<Capability> {
    BEARER.try_with(|b| b.capability.clone()).ok().flatten()
}

/// A `403` for a denied capability, under the role: a token's becomes `insufficient_scope`,
/// and a request with no token is challenged with `401`.
pub(crate) fn challenge_denied(resp: &mut crate::Resp) {
    if resp.status != 403 || resp.class != Some(crate::FailureClass::Denied) {
        return;
    }
    let _ = BEARER.try_with(|b| {
        let challenge = if b.capability.is_some() {
            b.server.challenge(Some((
                "insufficient_scope",
                "The access token does not grant this.",
            )))
        } else {
            resp.status = 401;
            resp.reason = "Unauthorized";
            b.server.challenge(None)
        };
        resp.headers
            .push(("WWW-Authenticate".to_string(), challenge));
    });
}

/// The door's step for the role, after admission: the metadata, a refusal, or the request's
/// [`Bearer`] to answer it under.
pub(crate) async fn gate(
    server: &Arc<ResourceServer>,
    req: &HttpRequest,
) -> Result<Bearer, Box<crate::Resp>> {
    if req.path == server.metadata_path {
        if req.method == "GET" || req.method == "HEAD" {
            let mut resp = crate::Resp::text(200, "OK", &server.metadata_document());
            resp.content_type = "application/json".to_string();
            return Err(Box::new(resp));
        }
        let mut resp = crate::Resp::text(405, "Method Not Allowed", "Use GET or HEAD.");
        resp.allow = Some("GET, HEAD".to_string());
        return Err(Box::new(resp));
    }
    match server.check(req).await {
        Checked::NoToken => Ok(Bearer {
            server: server.clone(),
            capability: None,
        }),
        Checked::Verified(verified) => Ok(Bearer {
            server: server.clone(),
            capability: Some(server.capability(&verified)),
        }),
        Checked::Refused(refused) => {
            let phrase = if refused.status == 400 {
                "Bad Request"
            } else {
                "Unauthorized"
            };
            let mut resp = crate::Resp::text(refused.status, phrase, refused.reason);
            resp.class = Some(if refused.status == 400 {
                crate::FailureClass::Permanent
            } else {
                crate::FailureClass::Denied
            });
            resp.headers.push((
                "WWW-Authenticate".to_string(),
                server.challenge(Some((refused.error, refused.reason))),
            ));
            Err(Box::new(resp))
        }
    }
}
