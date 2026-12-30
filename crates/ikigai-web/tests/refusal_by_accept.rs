//! A refusal as JSON to a program and as words to a page (ledger #5417).
//!
//! `EdgeConfig::error_body` chose one form for the whole door: under `Json` a browser and htmx
//! were shown raw JSON, under `Text` a program asking for JSON got a sentence. Under
//! `ErrorBody::ByAccept` the form follows the request: JSON to a client preferring
//! `application/json`, the page to a browser navigating, the sentence to htmx and to a client
//! naming no preference. Every status the door refuses with is asked here, over the socket, by
//! all four askers.
mod common;

use common::{header, send, split, start};
use ikigai_core::{
    ActionSpec, Description, EndpointSpace, Error, Exact, FnEndpoint, Invocation, Kernel, ReprType,
    Representation, Verb,
};
use ikigai_web::{
    public_cap, AdmitFn, EdgeConfig, ErrorBody, HttpRequest, Refusal, SourceLimits, SourceRate,
};
use std::sync::Arc;
use std::time::Duration;

const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn kernel() -> Arc<Kernel> {
    let doc = || {
        FnEndpoint::new("doc", |_inv: &Invocation<'_>| {
            Ok(Representation::new(
                ReprType::new("application/json"),
                b"{}".to_vec(),
            ))
        })
        .with_description(
            Description::new("doc")
                .action(ActionSpec::new(Verb::Source).output("application/json"))
                .action(ActionSpec::new(Verb::Sink)),
        )
    };
    let taken = FnEndpoint::new("taken", |_inv: &Invocation<'_>| {
        Err(Error::Conflict("the square is taken".into()))
    })
    .with_description(Description::new("taken").verb(Verb::Sink));
    let down = FnEndpoint::new("down", |_inv: &Invocation<'_>| {
        Err(Error::Unavailable("the store is down".into()))
    })
    .with_description(Description::new("down").verb(Verb::Source));
    Arc::new(Kernel::new(Arc::new(
        EndpointSpace::new()
            .bind(Exact::new("urn:t:doc"), doc())
            .bind(Exact::new("urn:t:limited"), doc())
            .bind(Exact::new("urn:t:taken"), taken)
            .bind(Exact::new("urn:t:down"), down),
    )))
}

fn config(error_body: ErrorBody) -> EdgeConfig {
    let admit: AdmitFn = Arc::new(|req: &HttpRequest| {
        let status = match req.path.as_str() {
            "/t/admit" => 403,
            "/t/misdirected" => 421,
            _ => return None,
        };
        Some(Refusal {
            status,
            reason: "this door does not serve that".to_string(),
        })
    });
    EdgeConfig {
        error_body,
        admit_fn: Some(admit),
        max_body_bytes: 64,
        source_limits: Some(SourceLimits::new(vec![SourceRate::new(
            "urn:t:limited",
            1,
            Duration::from_secs(3600),
        )])),
        ..EdgeConfig::default()
    }
}

/// Who asks, as the extra header lines they send.
#[derive(Clone, Copy, Debug)]
enum Asker {
    Browser,
    Htmx,
    Program,
    NoAccept,
}

impl Asker {
    const ALL: [Asker; 4] = [Asker::Browser, Asker::Htmx, Asker::Program, Asker::NoAccept];

    fn headers(self) -> String {
        match self {
            Asker::Browser => format!("Accept: {BROWSER}\r\nSec-Fetch-Mode: navigate\r\n"),
            Asker::Htmx => "Accept: text/html, */*\r\nHX-Request: true\r\n".to_string(),
            Asker::Program => "Accept: application/json\r\n".to_string(),
            Asker::NoAccept => String::new(),
        }
    }
}

/// One refusal per status the item names: (status line, method, path, extra headers, body).
const REFUSALS: &[(&str, &str, &str, &str, &str)] = &[
    ("403 Forbidden", "GET", "/t/admit", "", ""),
    ("404 Not Found", "GET", "/t/nowhere", "", ""),
    ("405 Method Not Allowed", "TRACE", "/t/doc", "", ""),
    ("406 Not Acceptable", "GET", "/t/doc?as=image/png", "", ""),
    ("409 Conflict", "POST", "/t/taken", "", "{}"),
    (
        "412 Precondition Failed",
        "PUT",
        "/t/doc",
        "If-Match: \"old\"\r\n",
        "{}",
    ),
    ("413 Payload Too Large", "POST", "/t/doc", "", ""),
    ("421 Misdirected Request", "GET", "/t/misdirected", "", ""),
    ("429 Too Many Requests", "GET", "/t/limited", "", ""),
    ("503 Service Unavailable", "GET", "/t/down", "", ""),
];

fn request(method: &str, path: &str, extra: &str, body: &str, asker: Asker) -> Vec<u8> {
    // The 413 announces more than the door takes; nothing more is sent.
    let length = if path == "/t/doc" && method == "POST" {
        1_000
    } else {
        body.len()
    };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{}{extra}Content-Length: {length}\r\n\r\n{body}",
        asker.headers()
    )
    .into_bytes()
}

fn vary(resp: &str) -> Vec<String> {
    header(resp, "vary")
        .unwrap_or_default()
        .split(',')
        .map(|v| v.trim().to_ascii_lowercase())
        .collect()
}

#[tokio::test]
async fn each_refusal_takes_the_form_its_asker_prefers() {
    let addr = start(kernel(), config(ErrorBody::ByAccept), public_cap()).await;
    // Spend the one request `urn:t:limited` allows, so every asker below is past it.
    let spent = send(addr, b"GET /t/limited HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(spent.starts_with("HTTP/1.1 200"), "{spent}");

    for &(status, method, path, extra, body) in REFUSALS {
        for asker in Asker::ALL {
            let resp = send(addr, &request(method, path, extra, body, asker)).await;
            let at = format!("{status} as {asker:?}: {resp}");
            assert!(resp.starts_with(&format!("HTTP/1.1 {status}\r\n")), "{at}");
            assert!(vary(&resp).contains(&"accept".to_string()), "{at}");
            let content = split(&resp).1;
            match asker {
                Asker::Browser => {
                    assert_eq!(
                        header(&resp, "content-type"),
                        Some("text/html; charset=utf-8"),
                        "{at}"
                    );
                    assert!(content.starts_with("<!DOCTYPE html>"), "{at}");
                    assert!(
                        content.contains(&format!("<main><h1>{status}</h1>")),
                        "{at}"
                    );
                }
                Asker::Htmx | Asker::NoAccept => {
                    assert_eq!(
                        header(&resp, "content-type"),
                        Some("text/plain; charset=utf-8"),
                        "{at}"
                    );
                    assert!(!content.trim().is_empty(), "{at}");
                    assert!(!content.starts_with('{') && !content.contains('<'), "{at}");
                }
                Asker::Program => {
                    assert_eq!(
                        header(&resp, "content-type"),
                        Some("application/json"),
                        "{at}"
                    );
                    let json: serde_json::Value = serde_json::from_str(content).expect(&at);
                    assert!(json["kind"].is_string(), "{at}");
                    assert!(json["message"].is_string(), "{at}");
                }
            }
            if matches!(asker, Asker::Htmx) {
                assert!(vary(&resp).contains(&"hx-request".to_string()), "{at}");
            }
        }
    }
}

/// "Field for field": a refusal carrying a kernel error, or the rate limit, is the very body
/// the `Json` door answers with.
#[tokio::test]
async fn the_json_form_is_the_json_doors_body() {
    let by_accept = start(kernel(), config(ErrorBody::ByAccept), public_cap()).await;
    let json = start(kernel(), config(ErrorBody::Json), public_cap()).await;
    for addr in [by_accept, json] {
        send(addr, b"GET /t/limited HTTP/1.1\r\nHost: x\r\n\r\n").await;
    }
    for &(status, method, path, extra, body) in REFUSALS {
        if !matches!(&status[..3], "404" | "409" | "429" | "503") {
            continue;
        }
        let ask = request(method, path, extra, body, Asker::Program);
        let a = send(by_accept, &ask).await;
        let b = send(json, &ask).await;
        assert_eq!(split(&a).1, split(&b).1, "{status}: {a}\n{b}");
    }
}

/// A refusal the door makes itself has no kernel error; its JSON names the status, the class
/// and the sentence.
#[tokio::test]
async fn the_doors_own_refusal_is_typed_by_its_status() {
    let addr = start(kernel(), config(ErrorBody::ByAccept), public_cap()).await;
    let resp = send(addr, &request("TRACE", "/t/doc", "", "", Asker::Program)).await;
    let json: serde_json::Value = serde_json::from_str(split(&resp).1).unwrap();
    assert_eq!(json["kind"], "method-not-allowed", "{resp}");
    assert_eq!(json["class"], "permanent", "{resp}");
    assert_eq!(json["message"], "method not allowed", "{resp}");
    let admitted = send(addr, &request("GET", "/t/admit", "", "", Asker::Program)).await;
    let json: serde_json::Value = serde_json::from_str(split(&admitted).1).unwrap();
    assert_eq!(json["kind"], "forbidden", "{admitted}");
    assert_eq!(json["class"], "denied", "{admitted}");
    assert_eq!(
        json["message"], "this door does not serve that",
        "{admitted}"
    );
}

/// JSON must be named, not merely tolerated, and nothing may be wanted more.
#[tokio::test]
async fn json_only_when_preferred() {
    let addr = start(kernel(), config(ErrorBody::ByAccept), public_cap()).await;
    for (accept, form) in [
        ("*/*", "text/plain; charset=utf-8"),
        // What HTTP libraries send when a program asks for JSON: named, and tied.
        ("application/json, text/plain, */*", "application/json"),
        ("application/json, */*", "application/json"),
        ("application/json, text/plain", "application/json"),
        (
            "application/json;q=0.5, text/plain",
            "text/plain; charset=utf-8",
        ),
        ("application/json;q=0.5, */*", "text/plain; charset=utf-8"),
        ("text/html, application/json", "text/html; charset=utf-8"),
        ("application/json, text/html;q=0.9", "application/json"),
        (
            "application/json;q=0.5, text/html",
            "text/html; charset=utf-8",
        ),
        ("application/json;q=0", "text/plain; charset=utf-8"),
    ] {
        let resp = send(
            addr,
            format!("GET /t/nowhere HTTP/1.1\r\nHost: x\r\nAccept: {accept}\r\n\r\n").as_bytes(),
        )
        .await;
        assert_eq!(
            header(&resp, "content-type"),
            Some(form),
            "{accept}: {resp}"
        );
    }
}

/// A pin: the default door is unchanged, a program asking for JSON still gets the sentence.
#[tokio::test]
async fn the_default_door_is_unchanged() {
    let addr = start(kernel(), EdgeConfig::default(), public_cap()).await;
    let resp = send(addr, &request("GET", "/t/nowhere", "", "", Asker::Program)).await;
    assert_eq!(
        header(&resp, "content-type"),
        Some("text/plain; charset=utf-8"),
        "{resp}"
    );
}
