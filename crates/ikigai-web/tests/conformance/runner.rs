//! Ordered HTTP/1.1 replay. The adapter owns the server and exposes only two counters.
use crate::common::{header, headers, send, split};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    version: u32,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    spec: String,
    #[serde(default)]
    configuration: Option<String>,
    request: Request,
    status: u16,
    required: BTreeMap<String, String>,
    forbidden: Vec<String>,
    body: Body,
    capture: Option<String>,
    writes: Option<usize>,
    calls: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Body {
    Exact(String),
    Line(String),
    Problem,
    Contains(Vec<String>),
    Json(serde_json::Value),
    Nonempty,
}

impl Body {
    fn matches(&self, body: &str) -> bool {
        match self {
            Self::Line(line) => body.trim() == line,
            Self::Problem => serde_json::from_str::<serde_json::Value>(body).is_ok_and(|obj| {
                obj["type"].as_str().is_some_and(|uri| uri.contains(':'))
                    && obj["title"]
                        .as_str()
                        .is_some_and(|title| title.chars().any(char::is_alphabetic))
            }),
            Self::Exact(s) => s == body,
            Self::Contains(parts) => parts.iter().all(|s| body.contains(s)),
            Self::Json(value) => {
                serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .as_ref()
                    == Some(value)
            }
            Self::Nonempty => !body.is_empty(),
        }
    }
}

type Tags = BTreeMap<String, String>;

fn expand(value: &str, tags: &Tags) -> String {
    let mut expanded = value.to_owned();
    for (name, tag) in tags {
        expanded = expanded.replace(&format!("${{{name}}}"), tag);
    }
    assert!(!expanded.contains("${"), "unknown tag in {value}");
    expanded
}

impl Request {
    fn wire(&self, addr: SocketAddr, tags: &Tags) -> String {
        let mut raw = format!(
            "{} {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n",
            self.method, self.path
        );
        for (key, value) in &self.headers {
            raw.push_str(&format!("{key}: {}\r\n", expand(value, tags)));
        }
        raw.push_str(&format!(
            "Content-Length: {}\r\n\r\n{}",
            self.body.len(),
            self.body
        ));
        raw
    }
}

// List fields may span several lines. Media type parameters do not select a different face.
fn matches_header(name: &str, values: &[&str], expected: &str) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "allow" | "accept-patch" | "vary" | "cache-control" | "access-control-allow-methods" => {
            let tokens = |s: &str| {
                s.split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .collect::<BTreeSet<_>>()
            };
            let actual = tokens(&values.join(","));
            let wanted = tokens(expected);
            if name.eq_ignore_ascii_case("vary") {
                wanted.is_subset(&actual)
            } else {
                wanted == actual
            }
        }
        "content-type" => {
            matches!(values, [v] if v.split(';').next().unwrap().trim().eq_ignore_ascii_case(expected))
        }
        _ => values == [expected],
    }
}

/// A finding pins the exact divergence. A fix, a different failure or a removed case fails CI.
pub async fn run(
    addr: SocketAddr,
    cors_addr: SocketAddr,
    counters: impl Fn() -> (usize, usize),
    findings: &[(&str, &str, &str)],
) {
    let data = include_str!("cases.json");
    assert!(data.is_ascii() && !data.contains('\r'));
    let suite: Suite = serde_json::from_str(data).unwrap();
    assert_eq!(suite.version, 2);
    assert!(!suite.cases.is_empty());
    let mut known = BTreeMap::new();
    for &(id, mismatch, reason) in findings {
        assert!(!reason.is_empty() && !mismatch.is_empty());
        assert!(known.insert(id, (mismatch, reason)).is_none());
    }
    let mut seen = BTreeSet::new();
    let mut tags = Tags::new();
    let mut failures = Vec::new();
    for case in suite.cases {
        let id = &case.id;
        assert!(seen.insert(id.clone()) && !case.spec.is_empty(), "{id}");
        let addr = match case.configuration.as_deref() {
            None => addr,
            Some("cors") => cors_addr,
            other => panic!("unknown configuration: {other:?}"),
        };
        let raw = case.request.wire(addr, &tags);
        let response = tokio::time::timeout(Duration::from_secs(10), send(addr, raw.as_bytes()))
            .await
            .unwrap_or_else(|_| panic!("{id} timed out"));
        let (head, body) = split(&response);
        assert!(response.contains("\r\n\r\n"), "{id}: incomplete response");
        let status: u16 = head[0].split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut differences = Vec::new();
        if status != case.status {
            differences.push(format!("status {status}"));
        }
        for (name, value) in &case.required {
            let actual = headers(&response, name);
            if !matches_header(name, &actual, &expand(value, &tags)) {
                differences.push(format!("{name} {actual:?}"));
            }
        }
        for name in &case.forbidden {
            if !headers(&response, name).is_empty() {
                differences.push(format!("forbidden {name}"));
            }
        }
        if !case.body.matches(body) {
            differences.push(format!("body {body:?}"));
        }
        if let Some(name) = case.capture {
            let tag = header(&response, "ETag").unwrap_or_else(|| panic!("{id}: missing ETag"));
            assert!(
                tag.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .is_some_and(|s| s.bytes().all(|b| b == b'!' || (b'#'..=b'~').contains(&b))),
                "{id}: expected strong tag"
            );
            assert!(tags.insert(name, tag.to_string()).is_none());
        }
        let (writes, calls) = counters();
        if let Some(expected) = case.writes {
            assert_eq!(writes, expected, "{id}: JSON writes");
        }
        if let Some(expected) = case.calls {
            assert_eq!(calls, expected, "{id}: write-only endpoint invocations");
        }
        let actual = differences.join(", ");
        match known.remove(id.as_str()) {
            Some((expected, reason)) if actual == expected => eprintln!("XFAIL {id}: {reason}"),
            Some((expected, _)) if actual.is_empty() => {
                failures.push(format!("{id}: unexpected pass (was {expected})"))
            }
            None if actual.is_empty() => (),
            _ => failures.push(format!(
                "{id} ({}): expected {} {:?} {:?}, got {actual}",
                case.spec, case.status, case.required, case.body
            )),
        }
    }
    assert!(known.is_empty(), "unknown findings: {known:?}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Race two writes using the resource's declared expected-state argument.
pub async fn race(addr: SocketAddr) {
    let mut expected = "initial".to_string();
    for round in 0..100 {
        let a = format!("a{round}");
        let b = format!("b{round}");
        let request = |value: &str| {
            format!("PUT /test/race?expected={expected} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{value}", value.len())
        };
        let ra = request(&a);
        let rb = request(&b);
        let (ra, rb) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(send(addr, ra.as_bytes()), send(addr, rb.as_bytes()))
        })
        .await
        .expect("race timed out");
        let status = |r: &str| {
            split(r).0[0]
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        };
        let statuses = (status(&ra), status(&rb));
        expected = match statuses {
            (200, 409) => a,
            (409, 200) => b,
            _ => panic!("round {round}: expected one success and one conflict, got {statuses:?}\n{ra}\n{rb}"),
        };
        let get = format!("GET /test/race HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let response = tokio::time::timeout(Duration::from_secs(10), send(addr, get.as_bytes()))
            .await
            .expect("race read timed out");
        assert_eq!(status(&response), 200, "round {round}: {response}");
        assert_eq!(split(&response).1, expected, "round {round}: stored state");
    }
}
