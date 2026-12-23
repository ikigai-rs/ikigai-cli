//! Web-lib adapter for the shared HTTP behavior cases.
#[path = "../common/mod.rs"]
mod common;
mod runner;

use async_trait::async_trait;
use ikigai_core::{
    ActionSpec, ArgSpec, Body, ByteStream, Bytes, ContentId, Description, Endpoint, EndpointSpace,
    Error, Exact, FnEndpoint, Invocation, Kernel, Replay, ReprType, Representation, Verb,
};
use ikigai_web::{public_cap, CorsPolicy, EdgeConfig};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

fn answer(face: &str, body: &str) -> Representation {
    Representation::new(ReprType::new(face), body.as_bytes().to_vec())
}

const TEXT: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
struct Seekable;
impl Replay for Seekable {
    fn open(&self) -> ByteStream {
        self.open_at(0).unwrap()
    }
    fn open_at(&self, offset: u64) -> Option<ByteStream> {
        Some(Box::pin(futures::stream::iter([Ok(
            Bytes::copy_from_slice(&TEXT[(offset as usize).min(TEXT.len())..]),
        )])))
    }
    fn len_hint(&self) -> Option<u64> {
        Some(TEXT.len() as u64)
    }
    fn validator(&self) -> Option<ContentId> {
        Some(ContentId::of(TEXT))
    }
}
struct Range;
#[async_trait]
impl Endpoint for Range {
    async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
        self.invoke_body(inv).await?.collect(1024).await
    }
    async fn invoke_body(&self, _: &Invocation<'_>) -> ikigai_core::Result<Representation<Body>> {
        Ok(Representation::from_body(
            ReprType::new("text/plain"),
            Body::replay(Seekable),
        ))
    }
    fn describe(&self) -> Description {
        Description::new("range").verb(Verb::Source)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::disallowed_methods)] // Fixed test bindings, no user argument routing.
async fn web_lib() {
    let faces = FnEndpoint::new("faces", |inv: &Invocation<'_>| {
        let face = inv.inline_str("as").unwrap_or("text/plain");
        let body = match face {
            "application/json" => r#"{"value":"one"}"#,
            "text/turtle" => r#"<urn:s> <urn:p> "one" ."#,
            _ => "one",
        };
        Ok(answer(face, body).cacheable())
    })
    .with_description(
        Description::new("faces")
            .verb(Verb::Source)
            .output("text/plain")
            .output("application/json")
            .output("text/turtle"),
    );

    let document = Mutex::new(serde_json::json!({"value":"one","keep":true}));
    let writes = Arc::new(AtomicUsize::new(0));
    let written = writes.clone();
    let json = FnEndpoint::new("json", move |inv: &Invocation<'_>| {
        let mut doc = document.lock().unwrap();
        if inv.request.verb == Verb::Sink {
            written.fetch_add(1, Ordering::SeqCst);
            *doc = serde_json::from_str(inv.inline_str("content").unwrap()).unwrap();
            return Ok(answer("application/json", &doc.to_string()));
        }
        if inv.inline_str("as").ok() == Some("text/plain") {
            return Ok(answer("text/plain", doc["value"].as_str().unwrap()));
        }
        Ok(answer("application/json", &doc.to_string()))
    })
    .with_description(
        Description::new("json")
            .action(
                ActionSpec::new(Verb::Source)
                    .output("application/json")
                    .output("text/plain"),
            )
            .verb(Verb::Sink),
    );

    let triples = Mutex::new(String::new());
    let graph = FnEndpoint::new("graph", move |inv: &Invocation<'_>| {
        let mut graph = triples.lock().unwrap();
        if inv.request.verb == Verb::Sink {
            *graph = inv.inline_str("content").unwrap().to_owned();
        }
        Ok(answer("application/n-triples", &graph))
    })
    .with_description(
        Description::new("graph")
            .verb(Verb::Source)
            .output("application/n-triples")
            .verb(Verb::Sink),
    );

    let limited = FnEndpoint::new("limited", |_: &Invocation<'_>| {
        Err(Error::RetryAfter {
            delay: Some(Duration::from_millis(1500)),
            detail: "quota reached".into(),
        })
    })
    .with_description(Description::new("limited").verb(Verb::Source));

    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let send = FnEndpoint::new("send", move |_: &Invocation<'_>| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(answer("text/plain", "sent"))
    })
    .with_description(Description::new("send").verb(Verb::Sink));

    let state = Mutex::new("initial".to_string());
    let race = FnEndpoint::new("race", move |inv: &Invocation<'_>| {
        let mut state = state.lock().unwrap();
        if inv.request.verb == Verb::Sink {
            if inv.inline_str("expected").unwrap() != *state {
                return Err(Error::Conflict("state changed".into()));
            }
            *state = inv.inline_str("content").unwrap().to_string();
        }
        Ok(answer("text/plain", &state))
    })
    .with_description(
        Description::new("race")
            .verb(Verb::Source)
            .verb(Verb::Sink)
            .input(ArgSpec::new("expected").optional()),
    );

    let space = EndpointSpace::new()
        .bind(Exact::new("urn:test:range"), Range)
        .bind(Exact::new("urn:test:race"), race)
        .bind(Exact::new("urn:test:faces"), faces)
        .bind(Exact::new("urn:test:json"), json)
        .bind(Exact::new("urn:test:graph"), graph)
        .bind(Exact::new("urn:test:limited"), limited)
        .bind(Exact::new("urn:test:send"), send);
    let config = EdgeConfig::html_door(["https://door.example"]).unwrap();
    let kernel = Arc::new(Kernel::new(Arc::new(space)));
    let addr = common::start(kernel.clone(), config, public_cap()).await;
    let mut cors_config = EdgeConfig::html_door(["https://door.example"]).unwrap();
    cors_config.cors = CorsPolicy {
        allowed_origins: vec!["https://app.example".into()],
        ..Default::default()
    };
    let cors_addr = common::start(kernel, cors_config, public_cap()).await;
    runner::run(
        addr,
        cors_addr,
        || (writes.load(Ordering::SeqCst), calls.load(Ordering::SeqCst)),
        FINDINGS,
    )
    .await;
    runner::race(addr).await;
}

// Only web-lib's adapter knows about these. The cases still state the shared rule.
const MERGE_ONLY: &str = r#"Accept-Patch ["application/merge-patch+json"]"#;
const UNSUPPORTED: &str = r#"status 415, Content-Type ["text/plain; charset=utf-8"], body "no patch strategy for this Content-Type""#;
const JSON_PATCH: &str = "the door supports Merge Patch only, not JSON Patch";
const SPARQL: &str = "the patch registry has no SPARQL Update strategy";
const FINDINGS: &[(&str, &str, &str)] = &[
    (
        "specific",
        r#"Content-Type ["text/plain"], body "one""#,
        "at equal quality the earlier wildcard wins over the specific type",
    ),
    (
        "problem",
        r#"Content-Type ["text/plain; charset=utf-8"], body "retry after 1500 ms: quota reached""#,
        "the door negotiates plain text and HTML errors only",
    ),
    ("json-options", MERGE_ONLY, JSON_PATCH),
    ("unknown-patch", MERGE_ONLY, JSON_PATCH),
    ("failed-test", "status 415", JSON_PATCH),
    ("missing-path", "status 415", JSON_PATCH),
    ("replace", UNSUPPORTED, JSON_PATCH),
    ("after-replace", r#"body "{\"value\":\"two\"}""#, JSON_PATCH),
    ("graph-options", MERGE_ONLY, SPARQL),
    ("insert", UNSUPPORTED, SPARQL),
    ("after-insert", r#"body """#, SPARQL),
];
