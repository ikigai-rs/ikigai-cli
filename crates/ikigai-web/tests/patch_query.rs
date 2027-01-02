//! A PATCH with a query patches the document its write replaces (ledger #5749). The door used to
//! read the document to patch with the bare IRI and write the result with the query, so
//! `PATCH /test/items?item=5` replaced item 5 with a patched copy of the default document.
//! Every patch type, with and without `If-Match`; an absent item; an argument only the write
//! declares, only the read declares, or that the write replaces with its own (refused by
//! name); an argument neither declares (left alone); `Accept`, which does not choose the face
//! patched; and the preconditions of `PUT`, `POST` and `DELETE`, checked as before.
mod common;

use common::{header, send, split};
use ikigai_core::{
    ActionSpec, ArgSpec, Description, EndpointSpace, Error, Exact, FnEndpoint, Invocation,
};
use ikigai_core::{Kernel, ReprType, Representation, Verb};
use ikigai_web::{public_cap, EdgeConfig};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

type Items = Arc<Mutex<BTreeMap<String, Value>>>;
type Calls = Arc<Mutex<Vec<String>>>;

/// `/test/items`: a JSON document per `item` (no `item` is `default`), declared for read and
/// write. `/test/slots`: the same store, where only the WRITE declares the argument (`slot`).
/// Every call is logged as `Verb key`.
struct Door {
    addr: SocketAddr,
    items: Items,
    calls: Calls,
}

fn store(name: &'static str, arg: &'static str, items: &Items, calls: &Calls) -> FnEndpoint {
    let (items, calls) = (items.clone(), calls.clone());
    FnEndpoint::new(name, move |inv: &Invocation<'_>| {
        let key = inv.inline_str(arg).unwrap_or("default").to_string();
        // The HTML face of a read, when it is asked for by name.
        let html =
            inv.request.verb == Verb::Source && inv.inline_str("as").ok() == Some("text/html");
        calls
            .lock()
            .unwrap()
            .push(format!("{:?} {key}", inv.request.verb));
        let mut items = items.lock().unwrap();
        if inv.request.verb == Verb::Sink {
            let doc = serde_json::from_str(inv.inline_str("content").unwrap()).unwrap();
            items.insert(key.clone(), doc);
        }
        if inv.request.verb == Verb::Delete {
            return match items.remove(&key) {
                Some(_) => Ok(Representation::new(ReprType::new("text/plain"), Vec::new())),
                None => Err(Error::NotFound(format!("no item {key}"))),
            };
        }
        if html {
            return match items.get(&key) {
                Some(doc) => Ok(Representation::new(
                    ReprType::new("text/html"),
                    format!("<p>{doc}</p>").into_bytes(),
                )),
                None => Err(Error::NotFound(format!("no item {key}"))),
            };
        }
        match items.get(&key) {
            Some(doc) => Ok(Representation::new(
                ReprType::new("application/json"),
                doc.to_string().into_bytes(),
            )),
            None => Err(Error::NotFound(format!("no item {key}"))),
        }
    })
}

impl Door {
    async fn start() -> Self {
        let items: Items = Arc::new(Mutex::new(BTreeMap::new()));
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let both = store("items", "item", &items, &calls).with_description(
            Description::new("items")
                .verb(Verb::Source)
                .output("application/json")
                .input(ArgSpec::new("item").optional())
                .verb(Verb::Sink)
                .input(ArgSpec::new("item").optional()),
        );
        let write_only = store("slots", "slot", &items, &calls).with_description(
            Description::new("slots")
                .action(ActionSpec::new(Verb::Source).output("application/json"))
                .action(ActionSpec::new(Verb::Sink).input(ArgSpec::new("slot").optional()))
                .action(ActionSpec::new(Verb::Delete).input(ArgSpec::new("slot").optional())),
        );
        // `/test/versions`: only the READ declares its argument (`version`).
        let read_only = store("versions", "version", &items, &calls).with_description(
            Description::new("versions")
                .action(
                    ActionSpec::new(Verb::Source)
                        .output("application/json")
                        .input(ArgSpec::new("version").optional()),
                )
                .action(ActionSpec::new(Verb::Sink)),
        );
        // `/test/json`: a JSON-only read. `/test/faces`: a read with a JSON face (the default)
        // and an HTML face. Only the reads declare faces; the writes take `item`.
        let sink = || ActionSpec::new(Verb::Sink).input(ArgSpec::new("item").optional());
        let json_only = store("json", "item", &items, &calls).with_description(
            Description::new("json")
                .action(
                    ActionSpec::new(Verb::Source)
                        .output("application/json")
                        .input(ArgSpec::new("item").optional()),
                )
                .action(sink()),
        );
        let faces = store("faces", "item", &items, &calls).with_description(
            Description::new("faces")
                .action(
                    ActionSpec::new(Verb::Source)
                        .output("application/json")
                        .output("text/html")
                        .input(ArgSpec::new("item").optional()),
                )
                .action(sink()),
        );
        let space = EndpointSpace::new()
            .bind(Exact::new("urn:test:items"), both)
            .bind(Exact::new("urn:test:slots"), write_only)
            .bind(Exact::new("urn:test:versions"), read_only)
            .bind(Exact::new("urn:test:json"), json_only)
            .bind(Exact::new("urn:test:faces"), faces)
            .bind(
                Exact::new("urn:test:client"),
                store("client", "client", &items, &calls),
            )
            .bind(
                Exact::new("urn:test:received"),
                store("received", "received", &items, &calls),
            )
            .bind(
                Exact::new("urn:test:principal"),
                store("principal", "principal", &items, &calls),
            );
        #[allow(clippy::disallowed_methods)] // internal: fixed test bindings, no named arguments.
        let kernel = Arc::new(Kernel::new(Arc::new(space)));
        let config = EdgeConfig::html_door(["https://door.example"]).unwrap();
        let addr = common::start(kernel, config, public_cap()).await;
        Self { addr, items, calls }
    }

    fn reset(&self) {
        let mut items = self.items.lock().unwrap();
        items.clear();
        items.insert("default".into(), json!({"name": "default", "n": 0}));
        items.insert("5".into(), json!({"name": "five", "n": 5}));
        items.insert("6".into(), json!({"name": "six", "n": 6}));
        self.calls.lock().unwrap().clear();
    }

    fn items(&self) -> BTreeMap<String, Value> {
        self.items.lock().unwrap().clone()
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    async fn send(&self, method: &str, target: &str, ct: &str, extra: &str, body: &str) -> String {
        let raw = format!(
            "{method} {target} HTTP/1.1\r\nHost: x\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        send(self.addr, raw.as_bytes()).await
    }

    /// The `ETag` a GET of `target` hands out.
    async fn etag(&self, target: &str) -> String {
        let resp = self.send("GET", target, "text/plain", "", "").await;
        assert_eq!(status(&resp), 200, "{resp}");
        header(&resp, "etag").unwrap().to_string()
    }
}

fn status(resp: &str) -> u16 {
    resp.split(' ').nth(1).unwrap().parse().unwrap()
}

/// Every patch type the door takes: its media type, and a patch that sets `n` to 50.
const PATCHES: [(&str, &str); 2] = [
    ("application/merge-patch+json", r#"{"n":50}"#),
    (
        "application/json-patch+json",
        r#"[{"op":"replace","path":"/n","value":50}]"#,
    ),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_with_a_query_reads_and_writes_the_same_item() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        for conditional in [false, true] {
            door.reset();
            let extra = if conditional {
                format!("If-Match: {}\r\n", door.etag("/test/items?item=5").await)
            } else {
                String::new()
            };
            door.calls.lock().unwrap().clear();
            let resp = door
                .send("PATCH", "/test/items?item=5", ct, &extra, patch)
                .await;
            let case = format!("{ct}, If-Match {conditional}");
            assert_eq!(status(&resp), 200, "{case}: {resp}");
            let served: Value = serde_json::from_str(split(&resp).1).unwrap();
            assert_eq!(served, json!({"name": "five", "n": 50}), "{case}");
            let items = door.items();
            assert_eq!(items["5"], json!({"name": "five", "n": 50}), "{case}");
            // The other items are as they were.
            assert_eq!(
                items["default"],
                json!({"name": "default", "n": 0}),
                "{case}"
            );
            assert_eq!(items["6"], json!({"name": "six", "n": 6}), "{case}");
            assert_eq!(items.len(), 3, "{case}");
            // Every call the PATCH made was about item 5.
            let calls = door.calls();
            assert!(calls.iter().all(|c| c.ends_with(" 5")), "{case}: {calls:?}");
            assert_eq!(calls.last().unwrap(), "Sink 5", "{case}: {calls:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_without_a_query_patches_the_default_document_as_before() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        door.reset();
        let resp = door.send("PATCH", "/test/items", ct, "", patch).await;
        assert_eq!(status(&resp), 200, "{ct}: {resp}");
        let items = door.items();
        assert_eq!(
            items["default"],
            json!({"name": "default", "n": 50}),
            "{ct}"
        );
        assert_eq!(items["5"], json!({"name": "five", "n": 5}), "{ct}");
        assert_eq!(items["6"], json!({"name": "six", "n": 6}), "{ct}");
        assert_eq!(door.calls(), ["Source default", "Sink default"], "{ct}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_of_an_absent_item_is_404_and_writes_nothing() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        for extra in ["", "If-Match: *\r\n"] {
            door.reset();
            let before = door.items();
            let resp = door
                .send("PATCH", "/test/items?item=9", ct, extra, patch)
                .await;
            let case = format!("{ct}, {extra:?}");
            // With `If-Match: *` an absent item fails the precondition first (412); without
            // it the read answers 404. Neither writes.
            let expected = if extra.is_empty() { 404 } else { 412 };
            assert_eq!(status(&resp), expected, "{case}: {resp}");
            assert_eq!(door.items(), before, "{case}");
            assert!(
                door.calls().iter().all(|c| !c.starts_with("Sink")),
                "{case}: {:?}",
                door.calls()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_argument_only_the_write_declares_is_refused_and_nothing_is_written() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        door.reset();
        let before = door.items();
        let resp = door
            .send("PATCH", "/test/slots?slot=5", ct, "", patch)
            .await;
        assert_eq!(status(&resp), 400, "{ct}: {resp}");
        let body = split(&resp).1;
        assert!(
            body.contains("`slot`"),
            "{ct}: the sentence names the argument: {body}"
        );
        assert_eq!(door.items(), before, "{ct}");
        assert!(door.calls().is_empty(), "{ct}: {:?}", door.calls());
    }
}

/// Point 1 of the second round: the write-only refusal is the PATCH's alone. The precondition
/// of a `PUT`, `POST` or `DELETE` is checked exactly as before, with the query forwarded to
/// the read: `If-None-Match: *` on an existing item is `412` and writes nothing, and a current
/// `If-Match` lets the write through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conditional_write_with_a_write_only_argument_is_checked_as_before() {
    let door = Door::start().await;
    for method in ["PUT", "POST", "DELETE"] {
        let body = if method == "DELETE" { "" } else { r#"{"n":7}"# };
        // If-None-Match: * on an item that exists.
        door.reset();
        let before = door.items();
        let resp = door
            .send(
                method,
                "/test/slots?slot=5",
                "application/json",
                "If-None-Match: *\r\n",
                body,
            )
            .await;
        assert_eq!(status(&resp), 412, "{method} If-None-Match: {resp}");
        assert_eq!(door.items(), before, "{method} If-None-Match");
        assert!(
            door.calls().iter().all(|c| c.starts_with("Source")),
            "{method} If-None-Match: {:?}",
            door.calls()
        );
        // A current If-Match.
        door.reset();
        let tag = door.etag("/test/slots?slot=5").await;
        let resp = door
            .send(
                method,
                "/test/slots?slot=5",
                "application/json",
                &format!("If-Match: {tag}\r\n"),
                body,
            )
            .await;
        let expected = if method == "DELETE" { 204 } else { 200 };
        assert_eq!(status(&resp), expected, "{method} If-Match: {resp}");
        let items = door.items();
        if method == "DELETE" {
            assert!(!items.contains_key("5"), "{method} If-Match: {items:?}");
        } else {
            assert_eq!(items["5"], json!({"n": 7}), "{method} If-Match");
        }
        assert_eq!(items["default"], json!({"name": "default", "n": 0}));
    }
}

/// Point 2: an argument only the READ declares would read one document and write another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_argument_only_the_read_declares_is_refused_and_nothing_is_written() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        door.reset();
        let before = door.items();
        let resp = door
            .send("PATCH", "/test/versions?version=5", ct, "", patch)
            .await;
        assert_eq!(status(&resp), 400, "{ct}: {resp}");
        let body = split(&resp).1;
        assert!(body.contains("`version`"), "{ct}: names it: {body}");
        assert_eq!(door.items(), before, "{ct}");
        assert!(
            door.calls().iter().all(|c| !c.starts_with("Sink")),
            "{ct}: {:?}",
            door.calls()
        );
    }
}

/// Point 2: a name the read carries and the write replaces with its own (the provenance the
/// door sets on every write) would read one document and write another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_the_write_drops_is_refused_and_nothing_is_written() {
    let door = Door::start().await;
    for name in ["client", "received"] {
        for (ct, patch) in PATCHES {
            door.reset();
            let before = door.items();
            let resp = door
                .send("PATCH", &format!("/test/{name}?{name}=5"), ct, "", patch)
                .await;
            let case = format!("{name}, {ct}");
            assert_eq!(status(&resp), 400, "{case}: {resp}");
            let body = split(&resp).1;
            assert!(
                body.contains(&format!("`{name}`")),
                "{case}: names it: {body}"
            );
            assert_eq!(door.items(), before, "{case}");
            assert!(
                door.calls().iter().all(|c| !c.starts_with("Sink")),
                "{case}: {:?}",
                door.calls()
            );
        }
    }
}

/// `principal` from the query reaches neither request (the door drops it for every verb), so
/// the read and the write are of the same document: the default one here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_principal_in_the_query_reaches_neither_request() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        door.reset();
        let resp = door
            .send("PATCH", "/test/principal?principal=5", ct, "", patch)
            .await;
        assert_eq!(status(&resp), 200, "{ct}: {resp}");
        assert_eq!(door.calls(), ["Source default", "Sink default"], "{ct}");
        assert_eq!(door.items()["5"], json!({"name": "five", "n": 5}), "{ct}");
    }
}

/// Point 3: `Accept` does not choose what is patched; the default face is read, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_does_not_choose_the_face_that_is_patched() {
    const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    let door = Door::start().await;
    for (target, accept) in [
        ("/test/json?item=5", "text/html"),
        ("/test/faces?item=5", BROWSER),
    ] {
        for (ct, patch) in PATCHES {
            door.reset();
            let resp = door
                .send("PATCH", target, ct, &format!("Accept: {accept}\r\n"), patch)
                .await;
            let case = format!("{target}, {accept}, {ct}");
            assert_eq!(status(&resp), 200, "{case}: {resp}");
            let items = door.items();
            assert_eq!(items["5"], json!({"name": "five", "n": 50}), "{case}");
            assert_eq!(
                items["default"],
                json!({"name": "default", "n": 0}),
                "{case}"
            );
        }
    }
}

/// Point 4: an argument neither action declares reaches both requests, so the same document
/// is read and written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_argument_neither_action_declares_reaches_both() {
    let door = Door::start().await;
    for (ct, patch) in PATCHES {
        door.reset();
        let resp = door
            .send("PATCH", "/test/faces?item=5&other=1", ct, "", patch)
            .await;
        assert_eq!(status(&resp), 200, "{ct}: {resp}");
        assert_eq!(door.items()["5"], json!({"name": "five", "n": 50}), "{ct}");
    }
}
