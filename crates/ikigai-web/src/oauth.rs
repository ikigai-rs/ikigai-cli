//! The OAuth 2 resource-server role (ledger #4246): a door that accepts a JWT access token
//! (RFC 9068) from issuers the host names, and turns its scope into grants only through a
//! table the host writes.
//!
//! Nothing here runs unless a host builds a [`ResourceServer`] and plugs its
//! [`admit_fn`](ResourceServer::admit_fn) and [`cap_fn`](ResourceServer::cap_fn) into the door.
//! A door with none of it configured behaves exactly as before.
//!
//! The protocol is `jsonwebtoken`'s (12, `rust_crypto`): signatures, algorithms and the
//! registered claims are checked by the library. This module sets what the library does not
//! do by default:
//!
//! - the accepted algorithms are asymmetric only ([`ASYMMETRIC`]); `HS*` and `none` are
//!   refused before a key is looked up, and `DecodingKey::from_secret` is never called;
//! - the header's `typ` must be `at+jwt` or `application/at+jwt` (RFC 9068 §4);
//! - the expected `iss` and `aud` are set, and both are in `required_spec_claims` with `exp`,
//!   `iat` and `sub`, so a token without an `aud` is refused rather than skipped;
//! - a token whose lifetime (`exp - iat`) exceeds the host's maximum is refused;
//! - a token with a `cnf` claim (bound to a key, RFC 7800) is refused until the door can check
//!   that binding.
//!
//! Plain bearer tokens are accepted only over TLS or from a loopback peer: the host says the
//! door is reached over TLS with [`ResourceServer::over_tls`].
//!
//! The key set is fetched through ikigai-http's [`HttpTransport`] and kept. A token naming a
//! key id the set does not hold starts at most one new fetch per
//! [`min_refetch`](ResourceServer::min_refetch) window, so a stream of bad tokens cannot make
//! the door call the issuer each time.
//!
//! **wasm32:** `jsonwebtoken` needs getrandom's `wasm_js` feature there. Only the final
//! application should turn it on; this library does not.
//!
//! **Not here:** token introspection (RFC 7662). `jsonwebtoken` does not implement it, and the
//! item's rule is that the protocol comes from that library, never from our own code.

use crate::{AdmitFn, CapFn, HttpRequest, Refusal};
use ikigai_core::Capability;
use ikigai_http::{HttpTransport, Method};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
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

/// The longest token lifetime (`exp - iat`) accepted, and the most a host may set: five
/// minutes. [`ResourceServer::max_lifetime`] can lower it, never raise it.
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(300);

/// The shortest time between two key-set fetches caused by an unknown key id.
pub const DEFAULT_MIN_REFETCH: Duration = Duration::from_secs(60);

/// The largest key-set document read, in bytes.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;

/// The path RFC 9728 §3 names for the protected-resource metadata.
pub const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

struct Issuer {
    name: String,
    jwks_uri: String,
    keys: RwLock<JwkSet>,
    /// When the last fetch started; `None` before the first.
    last_fetch: Mutex<Option<Instant>>,
}

/// One door's resource-server configuration. Build it, [`refresh`](Self::refresh) the key
/// sets once, and plug [`admit_fn`](Self::admit_fn) and [`cap_fn`](Self::cap_fn) into the
/// door's `EdgeConfig`.
pub struct ResourceServer {
    resource: String,
    metadata_url: String,
    issuers: Vec<Issuer>,
    scopes: HashMap<String, Vec<String>>,
    max_lifetime: Duration,
    min_refetch: Duration,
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

impl ResourceServer {
    /// A resource server for the door whose resource identifier (its audience, RFC 8707) is
    /// `resource`, an absolute `https` URL. Key sets are fetched through `transport`.
    pub fn new(resource: impl Into<String>, transport: Arc<dyn HttpTransport>) -> Self {
        let resource = resource.into();
        let metadata_url = metadata_url_for(&resource);
        ResourceServer {
            resource,
            metadata_url,
            issuers: Vec::new(),
            scopes: HashMap::new(),
            max_lifetime: DEFAULT_MAX_LIFETIME,
            min_refetch: DEFAULT_MIN_REFETCH,
            over_tls: false,
            transport,
        }
    }

    /// Trust the issuer named `issuer` (its `iss`), whose key set is at `jwks_uri`.
    pub fn issuer(mut self, issuer: impl Into<String>, jwks_uri: impl Into<String>) -> Self {
        self.issuers.push(Issuer {
            name: issuer.into(),
            jwks_uri: jwks_uri.into(),
            keys: RwLock::new(JwkSet { keys: Vec::new() }),
            last_fetch: Mutex::new(None),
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

    /// The shortest time between two fetches an unknown key id causes. Default
    /// [`DEFAULT_MIN_REFETCH`].
    pub fn min_refetch(mut self, min: Duration) -> Self {
        self.min_refetch = min;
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

    /// The protected-resource metadata document (RFC 9728 §2), as JSON. The host serves it at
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

    /// Fetch every issuer's key set now. A host calls it once at startup.
    pub async fn refresh(&self) {
        for issuer in &self.issuers {
            *issuer.last_fetch.lock().unwrap() = Some(Instant::now());
            fetch_into(&*self.transport, issuer).await;
        }
    }

    /// Check the request's bearer token. `Ok(None)` when it carries none (the door's other
    /// rules apply); `Ok(Some(_))` for a token this door accepts; `Err` for the refusal.
    pub fn check(self: &Arc<Self>, req: &HttpRequest) -> Result<Option<Verified>, Refusal> {
        let Some(value) = req.header("authorization") else {
            return Ok(None);
        };
        let token = match ikigai_http::auth::scheme(value) {
            Some((ikigai_http::auth::Scheme::Bearer, token)) => token,
            _ => return Ok(None),
        };
        if !self.over_tls && !req.peer.is_some_and(|p| p.is_loopback()) {
            return Err(self.refuse(
                403,
                "invalid_request",
                "This door accepts bearer tokens only over TLS.",
            ));
        }
        let invalid = |why: &str| self.refuse(401, "invalid_token", why);
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| invalid("The access token is not a signed JWT."))?;
        if !ASYMMETRIC.contains(&header.alg) {
            return Err(invalid(
                "The access token's signing algorithm is not accepted.",
            ));
        }
        let typ_ok = header.typ.as_deref().is_some_and(|t| {
            t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
        });
        if !typ_ok {
            return Err(invalid("The token is not a JWT access token."));
        }
        let Some(kid) = header.kid.as_deref() else {
            return Err(invalid("The access token names no signing key."));
        };
        let found = self.issuers.iter().find_map(|issuer| {
            let keys = issuer.keys.read().unwrap();
            keys.find(kid).cloned().map(|jwk| (issuer, jwk))
        });
        let Some((issuer, jwk)) = found else {
            self.unknown_key();
            return Err(invalid("The access token's signing key is not known."));
        };
        let key = DecodingKey::from_jwk(&jwk)
            .map_err(|_| invalid("The access token's signing key is not usable."))?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[&issuer.name]);
        validation.set_audience(&[&self.resource]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        let data = jsonwebtoken::decode::<Claims>(token, &key, &validation).map_err(|e| {
            use jsonwebtoken::errors::ErrorKind as K;
            invalid(match e.kind() {
                K::ExpiredSignature => "The access token has expired.",
                K::ImmatureSignature => "The access token is not valid yet.",
                K::InvalidAudience => "The access token is meant for another audience.",
                K::InvalidIssuer => "The access token is from another issuer.",
                K::MissingRequiredClaim(_) => "The access token lacks a required claim.",
                K::InvalidSignature => "The access token's signature does not verify.",
                _ => "The access token is not valid.",
            })
        })?;
        let claims = data.claims;
        if claims.cnf.is_some() {
            return Err(invalid(
                "The access token is bound to a key, which this door cannot check yet.",
            ));
        }
        if claims.exp.saturating_sub(claims.iat) > self.max_lifetime.as_secs() {
            return Err(invalid(
                "The access token lives longer than this door accepts.",
            ));
        }
        Ok(Some(Verified {
            issuer: claims.iss,
            subject: claims.sub,
            scope: claims
                .scope
                .unwrap_or_default()
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        }))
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

    /// The door's admission hook: refuses a request whose bearer token is not accepted, with
    /// the RFC 6750 status and a `WWW-Authenticate` challenge naming the metadata.
    pub fn admit_fn(self: &Arc<Self>) -> AdmitFn {
        let this = self.clone();
        Arc::new(move |req: &HttpRequest| this.check(req).err())
    }

    /// The door's capability: a request with an accepted token gets exactly the grants its
    /// scope maps to; a request with none gets `fallback`'s. Use it with
    /// [`admit_fn`](Self::admit_fn), which refuses a bad token before this runs.
    pub fn cap_fn(self: &Arc<Self>, fallback: CapFn) -> CapFn {
        let this = self.clone();
        Arc::new(move |req: &HttpRequest| match this.check(req) {
            Ok(Some(verified)) => Capability::scoped(this.grants(&verified)),
            Ok(None) => fallback(req),
            Err(_) => Capability::scoped(Vec::<String>::new()),
        })
    }

    fn refuse(&self, status: u16, error: &str, why: &str) -> Refusal {
        Refusal {
            status,
            reason: why.to_string(),
            challenge: Some(format!(
                "Bearer resource_metadata=\"{}\", error=\"{error}\", error_description=\"{why}\"",
                self.metadata_url
            )),
        }
    }

    /// An unknown key id: refetch every key set, at most once per window, in the background.
    fn unknown_key(self: &Arc<Self>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        for (index, issuer) in self.issuers.iter().enumerate() {
            {
                let mut last = issuer.last_fetch.lock().unwrap();
                if last.is_some_and(|t| t.elapsed() < self.min_refetch) {
                    continue;
                }
                *last = Some(Instant::now());
            }
            let this = self.clone();
            runtime.spawn(async move {
                let issuer = &this.issuers[index];
                fetch_into(&*this.transport, issuer).await;
            });
        }
    }
}

/// Fetch one issuer's key set and keep it; a failed fetch keeps the old set.
async fn fetch_into(transport: &dyn HttpTransport, issuer: &Issuer) {
    let request = ikigai_http::HttpRequest {
        method: Method::Get,
        url: issuer.jwks_uri.clone(),
        headers: vec![("accept".into(), "application/json".into())],
        body: Vec::new(),
    };
    let Ok(response) = transport.send(request).await else {
        return;
    };
    if response.status != 200 {
        return;
    }
    let Ok(body) = response.body.collect(MAX_JWKS_BYTES).await else {
        return;
    };
    if let Ok(set) = serde_json::from_slice::<JwkSet>(&body) {
        *issuer.keys.write().unwrap() = set;
    }
}

/// RFC 9728 §3.1: the well-known path is inserted between the host and the resource's path.
fn metadata_url_for(resource: &str) -> String {
    let (scheme, rest) = resource.split_once("://").unwrap_or(("https", resource));
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let path = path.trim_end_matches('/');
    format!("{scheme}://{authority}{METADATA_PATH}{path}")
}
