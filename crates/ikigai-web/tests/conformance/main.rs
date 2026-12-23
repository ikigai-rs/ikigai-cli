//! Web-lib adapter for the shared HTTP behavior cases.
#[path = "../common/mod.rs"]
mod common;
mod runner;

use ikigai_core::{
    ActionSpec, Description, EndpointSpace, Error, Exact, FnEndpoint, Invocation, Kernel, ReprType,
    Representation, Verb,
};
use ikigai_web::{public_cap, EdgeConfig};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

fn answer(face: &str, body: &str) -> Representation {
    Representation::new(ReprType::new(face), body.as_bytes().to_vec())
}

#[tokio::test]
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

    let space = EndpointSpace::new()
        .bind(Exact::new("urn:test:faces"), faces)
        .bind(Exact::new("urn:test:json"), json)
        .bind(Exact::new("urn:test:graph"), graph)
        .bind(Exact::new("urn:test:limited"), limited)
        .bind(Exact::new("urn:test:send"), send);
    let config = EdgeConfig::html_door(["https://door.example"]).unwrap();
    let addr = common::start(Arc::new(Kernel::new(Arc::new(space))), config, public_cap()).await;
    runner::run(
        addr,
        || (writes.load(Ordering::SeqCst), calls.load(Ordering::SeqCst)),
        FINDINGS,
    )
    .await;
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
