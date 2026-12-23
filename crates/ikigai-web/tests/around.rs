//! The around hook (`EdgeConfig::around_fn`, ledger #5118, door tracing step 4): a host scopes a
//! per-request value taken from the HTTP request around the door's answer, and the endpoint the
//! kernel issue invokes sees it, because the issue runs on the task serving the connection.
//! The value is not part of the kernel request, so it is not part of the cache key: a cached
//! answer is served to a request carrying another value, and the endpoint is not invoked again.
//!
//! Before the hook, an `EdgeConfig` had no field a host could scope anything through: these
//! tests did not compile.
mod common;

use common::{header, send, split, start};
use ikigai_core::{Description, EndpointSpace, Exact, FnEndpoint, Invocation, Kernel, ReprType};
use ikigai_core::{Representation, Verb};
use ikigai_web::{public_cap, Answering, AroundFn, EdgeConfig, HttpRequest};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

tokio::task_local! {
    /// What the host scopes from the request: the `X-Tenant` header, if it was sent.
    static TENANT: Option<String>;
}

/// What the endpoint sees: the scoped value, `none` inside a scope with no header, and
/// `unscoped` outside any scope.
fn seen() -> String {
    TENANT
        .try_with(|tenant| tenant.clone().unwrap_or_else(|| "none".to_string()))
        .unwrap_or_else(|_| "unscoped".to_string())
}

/// A kernel with a read the kernel may cache (`/t/cached`) and one it never does
/// (`/t/fresh`), each answering the value it saw and counting its invocations.
#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn kernel(cached_calls: Arc<AtomicUsize>, fresh_calls: Arc<AtomicUsize>) -> Arc<Kernel> {
    let cached = FnEndpoint::new("cached", move |_inv: &Invocation<'_>| {
        cached_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Representation::new(ReprType::new("text/plain"), seen().into_bytes()).cacheable())
    })
    .with_description(Description::new("cached").verb(Verb::Source));
    let fresh = FnEndpoint::new("fresh", move |_inv: &Invocation<'_>| {
        fresh_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Representation::new(
            ReprType::new("text/plain"),
            seen().into_bytes(),
        ))
    })
    .with_description(Description::new("fresh").verb(Verb::Source));
    let space = EndpointSpace::new()
        .bind(Exact::new("urn:t:cached"), cached)
        .bind(Exact::new("urn:t:fresh"), fresh);
    Arc::new(Kernel::new(Arc::new(space)))
}

/// A door whose host scopes `X-Tenant` around every answer.
fn scoping() -> EdgeConfig {
    let around: AroundFn = Arc::new(|req: &HttpRequest, answer: Answering<'_>| {
        let tenant = req.header("x-tenant").map(str::to_string);
        Answering::new(TENANT.scope(tenant, answer))
    });
    EdgeConfig {
        around_fn: Some(around),
        ..EdgeConfig::default()
    }
}

fn get(path: &str, tenant: Option<&str>) -> Vec<u8> {
    let tenant = tenant
        .map(|t| format!("X-Tenant: {t}\r\n"))
        .unwrap_or_default();
    format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{tenant}\r\n").into_bytes()
}

#[tokio::test]
async fn a_value_scoped_from_a_header_is_visible_to_the_endpoint() {
    let fresh_calls = Arc::new(AtomicUsize::new(0));
    let k = kernel(Arc::new(AtomicUsize::new(0)), fresh_calls.clone());
    let addr = start(k, scoping(), public_cap()).await;
    for (tenant, expected) in [
        (Some("alpha"), "alpha"),
        (Some("beta"), "beta"),
        (None, "none"),
    ] {
        let resp = send(addr, &get("/t/fresh", tenant)).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert_eq!(split(&resp).1, expected, "{resp}");
    }
    assert_eq!(fresh_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn the_scoped_value_is_not_part_of_the_cache_key() {
    let cached_calls = Arc::new(AtomicUsize::new(0));
    let k = kernel(cached_calls.clone(), Arc::new(AtomicUsize::new(0)));
    let addr = start(k, scoping(), public_cap()).await;
    let first = send(addr, &get("/t/cached", Some("alpha"))).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert_eq!(split(&first).1, "alpha", "{first}");
    // Another value, the same request: the kernel answers from its cache, computed under the
    // first value, and does not invoke the endpoint again. Had the value been keyed, this
    // would be a miss answering `beta`.
    let second = send(addr, &get("/t/cached", Some("beta"))).await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    assert_eq!(split(&second).1, "alpha", "{second}");
    assert_eq!(cached_calls.load(Ordering::SeqCst), 1);
    assert_eq!(header(&first, "etag"), header(&second, "etag"));
    assert!(header(&first, "etag").is_some(), "{first}");
}

#[tokio::test]
async fn without_the_hook_nothing_is_scoped() {
    let k = kernel(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let addr = start(k, EdgeConfig::default(), public_cap()).await;
    let resp = send(addr, &get("/t/fresh", Some("alpha"))).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(split(&resp).1, "unscoped", "{resp}");
}
