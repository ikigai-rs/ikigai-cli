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
//! - the accepted algorithms are asymmetric only (ES256, ES384, EdDSA, PS256-512, RS256-512);
//!   `HS*` and `none` are refused before a key is looked up, and `DecodingKey::from_secret` is
//!   never called;
//! - the header's `typ` must be `at+jwt` or `application/at+jwt` (RFC 9068 §4);
//! - the issuer is picked by the token's own `iss`, which the library then verifies; a token
//!   naming an issuer the host did not configure causes no fetch;
//! - the expected `iss` and `aud` are set, and both are in `required_spec_claims` with `exp`,
//!   `iat` and `sub`, so a token without an `aud` is refused rather than skipped;
//! - of the keys sharing the token's `kid`, the one used is meant for signatures (`use` absent
//!   or `sig`, `key_ops` absent or holding `verify`), names the token's `alg` or none, and is of
//!   the algorithm's key type; a key the library cannot read is skipped, not fatal to the set;
//! - clocks may disagree by [`CLOCK_TOLERANCE`]: a token whose `iat` or `nbf` lies up to that far
//!   ahead is accepted, and its `exp` may lie up to the host's maximum lifetime plus that far
//!   from now. `exp - iat` is held to the maximum lifetime exactly, and an expired token is given
//!   no tolerance. Dates are whole seconds: a fractional `iat`, `exp` or `nbf` is refused;
//! - a token with a `cnf` claim (bound to a key, RFC 7800) is refused until the door can check
//!   that binding.
//!
//! Plain bearer tokens are accepted only over TLS or from a loopback peer; see
//! [`ResourceServer::over_tls`] for how a proxy changes that.
//!
//! A request with an accepted token runs under its grants and **no principal**: the host's
//! `PrincipalFn` is not asked, so a token sent beside another person's session cookie never runs
//! under that person's name. Mapping a token's subject to a principal is a later item. One
//! consequence: an upload under a token is not spilled to disk (a hold must name its reader),
//! and is read into memory under the door's body bound like any other request.
//!
//! The key set is fetched through ikigai-http's [`HttpTransport`] with a deadline
//! ([`DEFAULT_FETCH_TIMEOUT`]), and kept for [`DEFAULT_KEYS_MAX_AGE`], after which it is
//! fetched again. A key-set address must be `https` (or `http` on a loopback host); an issuer
//! with another address is never fetched and its tokens are refused. When it cannot be, the old set is kept for [`DEFAULT_KEYS_GRACE`] more and
//! then the issuer's tokens are refused. A token naming a key id the set does not hold causes
//! at most one new fetch per [`min_refetch`](ResourceServer::min_refetch) window, so a stream
//! of bad tokens cannot make the door call the issuer each time; requests that arrive during a
//! fetch wait for it and share its answer. The fetch runs as its own task, so a client that
//! hangs up while waiting does not cancel it.
//!
//! **wasm32:** `jsonwebtoken` needs getrandom's `wasm_js` feature there. Only the final
//! application should turn it on; this library does not.
//!
//! **Not here:** token introspection (RFC 7662). It is its own item.

use crate::HttpRequest;
use ikigai_core::Capability;
use ikigai_http::{HttpTransport, Method};
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::time::Instant;

/// The algorithms a token may be signed with: asymmetric only.
const ASYMMETRIC: &[Algorithm] = &[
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

/// How far the issuer's clock may run ahead of the door's: a token's `iat` and `nbf` may lie
/// this far in the future, and its `exp` this far beyond now plus the maximum lifetime. An
/// expired token is given none of it.
pub const CLOCK_TOLERANCE: Duration = Duration::from_secs(30);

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
    /// The keys of the last set fetched, each one the library could read.
    set: Option<Vec<Jwk>>,
    /// When the set was last fetched successfully.
    fetched_at: Option<Instant>,
    /// When a fetch was last started.
    tried_at: Option<Instant>,
}

struct Issuer {
    name: String,
    jwks_uri: String,
    /// Whether `jwks_uri` may be fetched: `https`, or `http` on a loopback host.
    jwks_ok: bool,
    state: RwLock<KeyState>,
    /// Held across a fetch, by the fetch's own task: a request that needs one while another
    /// runs waits for it and then reads its result instead of starting its own, and a request
    /// that goes away does not cancel it.
    fetching: Arc<tokio::sync::Mutex<()>>,
}

/// One door's resource-server configuration. Build it and put it in
/// [`EdgeConfig::oauth`](crate::EdgeConfig::oauth); the door fetches each issuer's keys when
/// a token first needs them, or a host may call [`refresh`](Self::refresh) at startup.
pub struct ResourceServer {
    resource: String,
    metadata_url: String,
    metadata_path: String,
    issuers: Vec<Arc<Issuer>>,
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
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
pub enum Checked {
    /// The request carries no bearer token: the host's own `CapFn` decides.
    NoToken,
    /// A token this door accepts.
    Verified(Verified),
    /// A token this door refuses.
    Refused(Refused),
}

/// A `resource` that [`ResourceServer::new`] refuses, with the sentence saying why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidResource {
    /// Why it is refused.
    pub reason: &'static str,
}

impl std::fmt::Display for InvalidResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for InvalidResource {}

/// The resource identifier must be an absolute `https` URL with no query and no fragment
/// (RFC 9728 §2, RFC 8707 §2), and nothing that could break out of a quoted header value.
fn check_resource(resource: &str) -> Result<(), InvalidResource> {
    let bad = |reason| Err(InvalidResource { reason });
    let Some(rest) = resource.strip_prefix("https://") else {
        return bad("The resource must be an absolute https URL.");
    };
    if rest.is_empty() || rest.starts_with('/') {
        return bad("The resource must name a host.");
    }
    if resource
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    {
        return bad(
            "The resource must not hold a space, a quote, a backslash or a control character.",
        );
    }
    if resource.contains('#') {
        return bad("The resource must not have a fragment.");
    }
    if resource.contains('?') {
        return bad("The resource must not have a query.");
    }
    Ok(())
}

/// Whether a key-set address may be fetched: `https`, or `http` on a loopback host.
fn jwks_uri_ok(uri: &str) -> bool {
    if uri.starts_with("https://") {
        return true;
    }
    let Some(rest) = uri.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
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
    /// `resource`: an absolute `https` URL with no query, no fragment, and no space, quote or
    /// control character, or it is refused here. Key sets are fetched through `transport`.
    pub fn new(
        resource: impl Into<String>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, InvalidResource> {
        let resource = resource.into();
        check_resource(&resource)?;
        let (metadata_url, metadata_path) = metadata_url_for(&resource);
        Ok(ResourceServer {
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
        })
    }

    /// Trust the issuer named `issuer` (its `iss`), whose key set is at `jwks_uri`. The
    /// address must be `https`, or `http` on a loopback host; otherwise it is never fetched and
    /// the issuer's tokens are refused.
    pub fn issuer(mut self, issuer: impl Into<String>, jwks_uri: impl Into<String>) -> Self {
        let jwks_uri = jwks_uri.into();
        self.issuers.push(Arc::new(Issuer {
            name: issuer.into(),
            jwks_ok: jwks_uri_ok(&jwks_uri),
            jwks_uri,
            state: RwLock::new(KeyState::default()),
            fetching: Arc::new(tokio::sync::Mutex::new(())),
        }));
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

    /// Say that the door is reached over TLS directly. Without it, a bearer token is accepted
    /// only from a loopback peer.
    ///
    /// Loopback is not proof of a private connection behind a proxy: a proxy on the same
    /// machine makes every public request look like loopback. So when the door's
    /// [`trust_proxy`](crate::EdgeConfig::trust_proxy) is on, the forwarded protocol decides,
    /// whatever this says: a token is accepted only on a request the proxy marks
    /// `X-Forwarded-Proto: https`. When it is off, a loopback request that carries
    /// `X-Forwarded-For`, `X-Forwarded-Proto` or `Forwarded` came through a proxy, and its
    /// token is refused unless this is set.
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
        })
        .to_string()
    }

    /// The `WWW-Authenticate` value for a refusal: `error` is `None` for a request that sent no
    /// token (RFC 6750 §3.1). Its text is the crate's own: the resource was checked when given,
    /// and the error and its sentence are constants.
    pub(crate) fn challenge(&self, error: Option<(&str, &str)>) -> String {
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
            let held = issuer.fetching.clone().lock_owned().await;
            self.fetch(issuer, held).await;
        }
    }

    /// Check the request's bearer token, fetching the issuer's keys when they are missing,
    /// aged, or lack the token's key id (at most once per window).
    ///
    /// Called directly, this takes the door to be reached without a proxy (`trust_proxy`
    /// off); the door itself passes its own setting.
    pub async fn check(&self, req: &HttpRequest) -> Checked {
        self.check_with(req, false).await
    }

    /// Whether a bearer token may be accepted on this request: see [`over_tls`](Self::over_tls).
    fn private_enough(&self, req: &HttpRequest, trust_proxy: bool) -> bool {
        if trust_proxy {
            return req
                .header("x-forwarded-proto")
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
        }
        if self.over_tls {
            return true;
        }
        let forwarded = req.headers.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "x-forwarded-for" | "x-forwarded-proto" | "forwarded"
            )
        });
        !forwarded && req.peer.is_some_and(|p| p.is_loopback())
    }

    pub(crate) async fn check_with(&self, req: &HttpRequest, trust_proxy: bool) -> Checked {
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
        if !self.private_enough(req, trust_proxy) {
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
        if !issuer.jwks_ok {
            return invalid(
                "The access token's issuer publishes its keys at an address that is not https.",
            );
        }
        let candidates = match self.key(issuer, kid).await {
            Ok(candidates) => candidates,
            Err(refused) => return refused,
        };
        let mut key = None;
        let mut why = "The access token's signing key is not usable.";
        for jwk in &candidates {
            match fits(jwk, header.alg) {
                Ok(()) => match DecodingKey::from_jwk(jwk) {
                    Ok(k) => {
                        key = Some(k);
                        break;
                    }
                    Err(_) => why = "The access token's signing key is not usable.",
                },
                Err(reason) => why = reason,
            }
        }
        let Some(key) = key else {
            return invalid(why);
        };
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        // The tolerance applies to `nbf` (and `exp`), and `reject_tokens_expiring_in_less_than`
        // takes it back from `exp`: an expired token is given none.
        validation.leeway = CLOCK_TOLERANCE.as_secs();
        validation.reject_tokens_expiring_in_less_than = CLOCK_TOLERANCE.as_secs();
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
        let tolerance = CLOCK_TOLERANCE.as_secs();
        if claims.iat > now.saturating_add(tolerance) {
            return invalid("The access token says it was issued in the future.");
        }
        let max = self.max_lifetime.as_secs();
        if claims.exp.saturating_sub(claims.iat) > max
            || claims.exp > now.saturating_add(max).saturating_add(tolerance)
        {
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

    /// The issuer's keys named `kid`, fetching the set when it is missing, aged or lacks the
    /// key.
    async fn key(&self, issuer: &Arc<Issuer>, kid: &str) -> Result<Vec<Jwk>, Checked> {
        if let Some(keys) = self.usable(issuer, kid, false)? {
            return Ok(keys);
        }
        {
            // One fetch at a time per issuer; whoever waited here reads the result. The guard
            // moves into the fetch's task, so it is held until the fetch ends even when this
            // request is dropped, and the next waiter then reads what it fetched.
            let held = issuer.fetching.clone().lock_owned().await;
            let may_fetch = issuer
                .state
                .read()
                .unwrap()
                .tried_at
                .is_none_or(|t| t.elapsed() >= self.min_refetch);
            if may_fetch && self.usable(issuer, kid, false)?.is_none() {
                self.fetch(issuer, held).await;
            }
        }
        match self.usable(issuer, kid, true)? {
            Some(keys) => Ok(keys),
            None => Err(invalid("The access token's signing key is not known.")),
        }
    }

    /// The key from the current set when the set may be used without a fetch. With `last`, an
    /// aged set within its grace is still used (a fetch was just tried or is not allowed yet).
    fn usable(&self, issuer: &Issuer, kid: &str, last: bool) -> Result<Option<Vec<Jwk>>, Checked> {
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
        let named: Vec<Jwk> = set
            .iter()
            .filter(|k| k.common.key_id.as_deref() == Some(kid))
            .cloned()
            .collect();
        Ok((!named.is_empty()).then_some(named))
    }

    /// Fetch one issuer's key set within the deadline and keep it; a failed fetch keeps the
    /// old set. `held` is the issuer's fetch guard: the fetch runs as its own task holding it,
    /// so it finishes for whoever is still waiting even when the caller goes away.
    async fn fetch(&self, issuer: &Arc<Issuer>, held: tokio::sync::OwnedMutexGuard<()>) {
        if !issuer.jwks_ok {
            return;
        }
        issuer.state.write().unwrap().tried_at = Some(Instant::now());
        let issuer = Arc::clone(issuer);
        let transport = Arc::clone(&self.transport);
        let deadline = self.fetch_timeout;
        let task = tokio::spawn(async move {
            let _held = held;
            let fetched = tokio::time::timeout(deadline, fetch_set(&*transport, &issuer))
                .await
                .ok()
                .flatten();
            if let Some(set) = fetched {
                let mut state = issuer.state.write().unwrap();
                state.set = Some(set);
                state.fetched_at = Some(Instant::now());
            }
        });
        let _ = task.await;
    }
}

/// Whether `jwk` may check a token signed with `alg`: meant for signatures, naming that
/// algorithm or none, and of its key type. The refusal's sentence when not.
fn fits(jwk: &Jwk, alg: Algorithm) -> Result<(), &'static str> {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|u| *u != PublicKeyUse::Signature)
    {
        return Err("The access token's signing key is not meant for signatures.");
    }
    if jwk
        .common
        .key_operations
        .as_ref()
        .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
    {
        return Err("The access token's signing key is not meant for checking signatures.");
    }
    if jwk
        .common
        .key_algorithm
        .is_some_and(|a| a != KeyAlgorithm::from(alg))
    {
        return Err("The access token's algorithm is not its key's.");
    }
    let kind_fits = match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(_) => {
            matches!(alg, Algorithm::ES256 | Algorithm::ES384)
        }
        AlgorithmParameters::RSA(_) => matches!(
            alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
        ),
        AlgorithmParameters::OctetKeyPair(_) => alg == Algorithm::EdDSA,
        _ => false,
    };
    if !kind_fits {
        return Err("The access token's algorithm is not its key's.");
    }
    Ok(())
}

/// A key set read key by key: one the library cannot read is skipped, not fatal to the rest.
#[derive(serde::Deserialize)]
struct LooseSet {
    keys: Vec<serde_json::Value>,
}

async fn fetch_set(transport: &dyn HttpTransport, issuer: &Issuer) -> Option<Vec<Jwk>> {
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
    let loose = serde_json::from_slice::<LooseSet>(&body).ok()?;
    Some(
        loose
            .keys
            .into_iter()
            .filter_map(|k| serde_json::from_value::<Jwk>(k).ok())
            .collect(),
    )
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
    /// Set as the capability is decided: a `403` stays plain, with no challenge, because the
    /// route pinned its own capability (a token could not help), or because the host's own
    /// sign-in shaped it (a page may read `401` as "signed out").
    pub(crate) plain: Cell<bool>,
}

tokio::task_local! {
    pub(crate) static BEARER: Bearer;
}

/// The capability an accepted token resolves under, when the request being answered has one.
pub(crate) fn token_capability() -> Option<Capability> {
    BEARER.try_with(|b| b.capability.clone()).ok().flatten()
}

/// Whether the role is on for the request being answered.
pub(crate) fn active() -> bool {
    BEARER.try_with(|_| ()).is_ok()
}

/// Record how a `403` for the request being answered is to be given: plain, or challenged.
pub(crate) fn note_plain(plain: bool) {
    let _ = BEARER.try_with(|b| b.plain.set(plain));
}

/// A `403` for a denied capability, under the role: a token's becomes `insufficient_scope`,
/// and a request with no token is challenged with `401`.
pub(crate) fn challenge_denied(resp: &mut crate::Resp) {
    if resp.status != 403 || resp.class != Some(crate::FailureClass::Denied) {
        return;
    }
    let _ = BEARER.try_with(|b| {
        if b.plain.get() {
            return;
        }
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
    trust_proxy: bool,
) -> Result<Bearer, Box<crate::Resp>> {
    if req.path == server.metadata_path {
        const ALLOW: &str = "GET, HEAD, OPTIONS";
        if req.method == "GET" || req.method == "HEAD" {
            let mut resp = crate::Resp::text(200, "OK", &server.metadata_document());
            resp.content_type = "application/json".to_string();
            return Err(Box::new(resp));
        }
        if req.method == "OPTIONS" {
            // A browser's preflight: the host's CORS policy, applied to every answer of the
            // door, adds the `Access-Control-*` headers when it allows the origin.
            let mut resp = crate::Resp::status(204, "No Content");
            resp.allow = Some(ALLOW.to_string());
            return Err(Box::new(resp));
        }
        let mut resp = crate::Resp::text(405, "Method Not Allowed", "Use GET, HEAD or OPTIONS.");
        resp.allow = Some(ALLOW.to_string());
        return Err(Box::new(resp));
    }
    match server.check_with(req, trust_proxy).await {
        Checked::NoToken => Ok(Bearer {
            server: server.clone(),
            capability: None,
            plain: Cell::new(false),
        }),
        Checked::Verified(verified) => Ok(Bearer {
            server: server.clone(),
            capability: Some(server.capability(&verified)),
            plain: Cell::new(false),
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
