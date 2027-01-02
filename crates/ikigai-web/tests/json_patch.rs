//! RFC 6902 JSON Patch over a real socket (ledger #4229): every example of RFC 6902 appendix A
//! and every pointer of RFC 6901 section 5, from `tests/vectors/json_patch_vectors.json`, then
//! the door's own rules: `409` for a failed `test`, `422` for an unapplicable patch or a bound,
//! `If-Match`, and all or nothing.
mod common;

use common::{header, send, split};
use ikigai_core::{Description, EndpointSpace, Exact, FnEndpoint, Invocation, Kernel, Verb};
use ikigai_core::{ReprType, Representation};
use ikigai_web::{public_cap, EdgeConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

/// One JSON resource at `/test/doc`: the document the test sets, and how many writes reached it.
struct Doc {
    addr: SocketAddr,
    doc: Arc<Mutex<Value>>,
    writes: Arc<AtomicUsize>,
}

impl Doc {
    async fn start() -> Self {
        let doc = Arc::new(Mutex::new(json!({})));
        let writes = Arc::new(AtomicUsize::new(0));
        let (held, written) = (doc.clone(), writes.clone());
        let endpoint = FnEndpoint::new("doc", move |inv: &Invocation<'_>| {
            let mut doc = held.lock().unwrap();
            if inv.request.verb == Verb::Sink {
                written.fetch_add(1, SeqCst);
                *doc = serde_json::from_str(inv.inline_str("content").unwrap()).unwrap();
            }
            Ok(Representation::new(
                ReprType::new("application/json"),
                doc.to_string().into_bytes(),
            ))
        })
        .with_description(
            Description::new("doc")
                .verb(Verb::Source)
                .output("application/json")
                .verb(Verb::Sink),
        );
        let space = EndpointSpace::new().bind(Exact::new("urn:test:doc"), endpoint);
        #[allow(clippy::disallowed_methods)] // internal: fixed test bindings, no named arguments.
        let kernel = Arc::new(Kernel::new(Arc::new(space)));
        let config = EdgeConfig::html_door(["https://door.example"]).unwrap();
        let addr = common::start(kernel, config, public_cap()).await;
        Self { addr, doc, writes }
    }

    fn set(&self, value: Value) {
        *self.doc.lock().unwrap() = value;
    }

    fn get(&self) -> Value {
        self.doc.lock().unwrap().clone()
    }

    async fn patch(&self, body: &str, extra: &str) -> String {
        let raw = format!(
            "PATCH /test/doc HTTP/1.1\r\nHost: x\r\nContent-Type: application/json-patch+json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        send(self.addr, raw.as_bytes()).await
    }
}

fn status(resp: &str) -> u16 {
    resp.split(' ').nth(1).unwrap().parse().unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/json_patch_vectors.json")).unwrap()
}

#[test]
fn the_vectors_are_ascii_lf_and_cite_their_section() {
    let raw = include_str!("vectors/json_patch_vectors.json");
    assert!(raw.is_ascii() && !raw.contains('\r'));
    let v = vectors();
    assert_eq!(v["version"], 1);
    let patches = v["patch_cases"].as_array().unwrap();
    // RFC 6902 appendix A has sixteen examples, A.1 to A.16, in order.
    assert_eq!(patches.len(), 16);
    for (i, case) in patches.iter().enumerate() {
        let source = format!("RFC 6902 appendix A.{}", i + 1);
        assert_eq!(case["source"], source.as_str(), "{case}");
    }
    // RFC 6901 section 5 evaluates twelve pointers.
    let pointers = v["pointer_cases"].as_array().unwrap();
    assert_eq!(pointers.len(), 12);
    assert!(pointers.iter().all(|c| c["source"] == "RFC 6901 section 5"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc_6902_appendix_a() {
    let door = Doc::start().await;
    for case in vectors()["patch_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        door.set(case["doc"].clone());
        let before = door.writes.load(SeqCst);
        let body = match case.get("patch_text") {
            Some(text) => text.as_str().unwrap().to_string(),
            None => case["patch"].to_string(),
        };
        let resp = door.patch(&body, "").await;
        let expected = case["status"].as_u64().unwrap() as u16;
        assert_eq!(status(&resp), expected, "{name}: {resp}");
        if expected == 200 {
            let served: Value = serde_json::from_str(split(&resp).1).unwrap();
            assert_eq!(served, case["result"], "{name}: {resp}");
            assert_eq!(door.get(), case["result"], "{name}");
            assert_eq!(door.writes.load(SeqCst), before + 1, "{name}");
        } else {
            // Refused: a plain-text reason, and the resource as it was, never written.
            assert_eq!(
                header(&resp, "content-type"),
                Some("text/plain; charset=utf-8"),
                "{name}: {resp}"
            );
            assert!(!split(&resp).1.is_empty(), "{name}: {resp}");
            assert_eq!(door.get(), case["doc"], "{name}");
            assert_eq!(door.writes.load(SeqCst), before, "{name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc_6901_section_5_pointers() {
    let door = Doc::start().await;
    let v = vectors();
    for case in v["pointer_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        door.set(v["pointer_document"].clone());
        // The pointer resolves to exactly its value: the `test` holds, and fails on another.
        let holds = json!([{"op": "test", "path": case["pointer"], "value": case["value"]}]);
        let resp = door.patch(&holds.to_string(), "").await;
        assert_eq!(status(&resp), 200, "{name}: {resp}");
        let other = json!([{"op": "test", "path": case["pointer"], "value": {"not": "it"}}]);
        let resp = door.patch(&other.to_string(), "").await;
        assert_eq!(status(&resp), 409, "{name}: {resp}");
        assert_eq!(door.get(), v["pointer_document"], "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applies_under_if_match() {
    let door = Doc::start().await;
    door.set(json!({"a": 1}));
    let got = send(door.addr, b"GET /test/doc HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let tag = header(&got, "etag").unwrap().to_string();
    let patch = r#"[{"op":"replace","path":"/a","value":2}]"#;
    let resp = door.patch(patch, "If-Match: \"stale\"\r\n").await;
    assert_eq!(status(&resp), 412, "{resp}");
    assert_eq!(door.writes.load(SeqCst), 0);
    let resp = door.patch(patch, &format!("If-Match: {tag}\r\n")).await;
    assert_eq!(status(&resp), 200, "{resp}");
    assert_eq!(door.get(), json!({"a": 2}));
    // The tag it matched is now stale.
    let resp = door.patch(patch, &format!("If-Match: {tag}\r\n")).await;
    assert_eq!(status(&resp), 412, "{resp}");
    assert_eq!(door.writes.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_or_nothing() {
    let door = Doc::start().await;
    let start = json!({"a": 1, "list": [1, 2]});
    for (last, code) in [
        (json!({"op": "test", "path": "/a", "value": 99}), 409),
        (json!({"op": "remove", "path": "/absent"}), 422),
        (json!({"op": "nope", "path": "/a"}), 422),
    ] {
        door.set(start.clone());
        let patch = json!([
            {"op": "replace", "path": "/a", "value": 2},
            {"op": "add", "path": "/list/-", "value": 3},
            {"op": "remove", "path": "/list/0"},
            last,
        ]);
        let resp = door.patch(&patch.to_string(), "").await;
        assert_eq!(status(&resp), code, "{resp}");
        assert_eq!(door.get(), start);
        assert_eq!(door.writes.load(SeqCst), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_self_copy_stops_at_the_size_bound_while_it_runs() {
    let door = Doc::start().await;
    let start = json!({"a": ["0123456789abcdef"]});
    door.set(start.clone());
    // Each operation copies the array into itself, doubling it: sixty of them would need
    // 2^60 times the start, so only a bound checked BEFORE each operation answers at all.
    let ops: Vec<Value> = (0..60)
        .map(|_| json!({"op": "copy", "from": "/a", "path": "/a/-"}))
        .collect();
    let resp = door.patch(&Value::Array(ops).to_string(), "").await;
    assert_eq!(status(&resp), 422, "{resp}");
    assert!(split(&resp).1.starts_with("size bound: "), "{resp}");
    assert_eq!(door.get(), start);
    assert_eq!(door.writes.load(SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operation_count_is_bounded() {
    let door = Doc::start().await;
    door.set(json!({"a": 1}));
    let test = json!({"op": "test", "path": "/a", "value": 1});
    let at_bound = Value::Array(vec![test.clone(); 1024]).to_string();
    assert_eq!(status(&door.patch(&at_bound, "").await), 200);
    let past = Value::Array(vec![test; 1025]).to_string();
    let resp = door.patch(&past, "").await;
    assert_eq!(status(&resp), 422, "{resp}");
    assert!(split(&resp).1.starts_with("operation bound: "), "{resp}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_depth_is_bounded_by_the_parser_limit() {
    let door = Doc::start().await;
    let nested = |depth: usize| -> Value { (0..depth).fold(json!(0), |inner, _| json!([inner])) };
    // serde_json parses at most 127 nested containers: so does every request body, and so
    // may a patched document. `/b` is 1 + 125 deep; copied under `/a/x` it is 1 + 1 + 125.
    let start = json!({"a": {"x": {}}, "b": nested(125)});
    door.set(start.clone());
    let ok = json!([{"op": "copy", "from": "/b", "path": "/a/x"}]);
    assert_eq!(status(&door.patch(&ok.to_string(), "").await), 200);
    // One level further is past the bound, for a copy, a move and an add alike.
    door.set(start.clone());
    for op in [
        json!({"op": "copy", "from": "/b", "path": "/a/x/y"}),
        json!({"op": "move", "from": "/b", "path": "/a/x/y"}),
    ] {
        let resp = door.patch(&json!([op]).to_string(), "").await;
        assert_eq!(status(&resp), 422, "{resp}");
        assert!(split(&resp).1.starts_with("depth bound: "), "{resp}");
        assert_eq!(door.get(), start);
    }
    door.set(json!({"a": {"x": {"y": {}}}}));
    let add = json!([{"op": "add", "path": "/a/x/y/z", "value": nested(124)}]);
    let resp = door.patch(&add.to_string(), "").await;
    assert_eq!(status(&resp), 422, "{resp}");
    assert!(split(&resp).1.starts_with("depth bound: "), "{resp}");
    assert_eq!(door.writes.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_that_is_not_json_patch_is_422() {
    let door = Doc::start().await;
    door.set(json!({"a": 1}));
    for body in [
        "not json",
        r#"{"op":"add","path":"/b","value":1}"#,
        r#"[{"op":"add"}]"#,
        // RFC 6902 section 3: an operation is an object, never an array.
        r#"[["add","/b",2]]"#,
    ] {
        let resp = door.patch(body, "").await;
        assert_eq!(status(&resp), 422, "{body}: {resp}");
    }
    assert_eq!(door.writes.load(SeqCst), 0);
}

/// Second round (ledger #4229): `remove` and `move` leave the members the patch did not name
/// in their place, so the bytes served change no more than was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_keep_their_order() {
    let door = Doc::start().await;
    for (patch, expected) in [
        (
            r#"[{"op":"remove","path":"/a"}]"#,
            r#"{"b":2,"c":3,"d":4,"x":{"a":1,"b":2}}"#,
        ),
        (
            r#"[{"op":"move","from":"/x/a","path":"/x/c"}]"#,
            r#"{"a":1,"b":2,"c":3,"d":4,"x":{"b":2,"c":1}}"#,
        ),
    ] {
        door.set(serde_json::from_str(r#"{"a":1,"b":2,"c":3,"d":4,"x":{"a":1,"b":2}}"#).unwrap());
        let resp = door.patch(patch, "").await;
        assert_eq!(status(&resp), 200, "{resp}");
        assert_eq!(split(&resp).1, expected, "{patch}");
    }
}

/// Second round (ledger #4229): a short patch that would shift a long array a thousand
/// times is refused by the work bound, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_patch_cannot_hold_a_worker() {
    let door = Doc::start().await;
    let start = json!({ "a": vec![0; 200_000] });
    door.set(start.clone());
    let ops = Value::Array(vec![json!({"op":"move","from":"/a/1","path":"/a/0"}); 1024]);
    let resp = door.patch(&ops.to_string(), "").await;
    assert_eq!(status(&resp), 422, "{resp}");
    assert!(split(&resp).1.starts_with("work bound: "), "{resp}");
    assert_eq!(door.get(), start);
    assert_eq!(door.writes.load(SeqCst), 0);
}
