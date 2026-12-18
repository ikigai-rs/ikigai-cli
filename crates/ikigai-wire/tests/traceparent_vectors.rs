//! The shared W3C `traceparent` vectors (ledger #5115): `tests/vectors/traceparent.json`.
//!
//! Unlike `wire_vectors.json` and `stream_frames.json`, this file is NOT computed from the
//! code: its expectations come from W3C Trace Context Level 1, section 3.2, and the door
//! tracing design's section 6, so the parser is held to the file and never the other way
//! round. The faces (ikigai-python, ikigai-ts, ikigai-dotnet, ikigai-clojure, …) copy it
//! VERBATIM and `vector-drift` compares the copies byte for byte.
//!
//! This test runs every case through [`W3cContext::parse_header`] (and, for a single value,
//! [`W3cContext::parse`] on the text and on the bytes), checks every category the design
//! names is present, and checks that every valid case's `format` parses back to the same
//! context.

use ikigai_wire::{W3cContext, TRACEPARENT_MAX_LEN};
use serde_json::Value;

const VECTORS: &str = "tests/vectors/traceparent.json";

fn load() -> Value {
    let text = std::fs::read_to_string(VECTORS).expect("the vectors file is present");
    serde_json::from_str(&text).expect("the vectors file is JSON")
}

fn cases(doc: &Value) -> &Vec<Value> {
    doc["cases"].as_array().expect("`cases` is an array")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn every_vector_parses_as_the_file_says() {
    let doc = load();
    assert_eq!(doc["max_len"], TRACEPARENT_MAX_LEN);
    let mut failures = Vec::new();
    for case in cases(&doc) {
        let name = case["name"].as_str().unwrap();
        let values: Vec<&str> = case["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let parsed = W3cContext::parse_header(&values);
        // A single value: `parse` on the text and on the raw bytes agrees with `parse_header`.
        if let [only] = values.as_slice() {
            assert_eq!(W3cContext::parse(only), parsed, "{name}: parse(&str)");
            assert_eq!(
                W3cContext::parse(only.as_bytes()),
                parsed,
                "{name}: parse(&[u8])"
            );
        }
        let valid = case["valid"].as_bool().unwrap();
        match (valid, parsed) {
            (false, None) => {}
            (false, Some(context)) => failures.push(format!("{name}: accepted as {context}")),
            (true, None) => failures.push(format!("{name}: refused")),
            (true, Some(context)) => {
                let got = (
                    hex(&context.trace_id()),
                    hex(&context.parent_id()),
                    context.sampled(),
                    context.format(),
                );
                let want = (
                    case["trace_id"].as_str().unwrap().to_owned(),
                    case["parent_id"].as_str().unwrap().to_owned(),
                    case["sampled"].as_bool().unwrap(),
                    case["format"].as_str().unwrap().to_owned(),
                );
                if got != want {
                    failures.push(format!("{name}: got {got:?}, want {want:?}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "vectors failed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_valid_format_round_trips() {
    for case in cases(&load()) {
        if case["valid"] == true {
            let format = case["format"].as_str().unwrap();
            let context = W3cContext::parse(format).expect("a formatted context parses");
            assert_eq!(context.format(), format, "{}", case["name"]);
        }
    }
}

/// The categories the item and the design's section 1 name, so a case cannot be dropped from
/// the shared file without this failing.
#[test]
fn the_file_covers_every_named_category() {
    let doc = load();
    let names: Vec<&str> = cases(&doc)
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "case names are unique");
    for prefix in [
        "valid/",
        "uppercase/",
        "short/",
        "plus-prefix/",
        "whitespace/",
        "all-zero/trace-id",
        "all-zero/parent-id",
        "version/ff",
        "future-version/suffix",
        "oversize",
        "duplicates/",
    ] {
        assert!(
            names.iter().any(|n| n.starts_with(prefix)),
            "no case named {prefix}…"
        );
    }
}

/// The fixture is compared byte for byte across faces, so it is LF, ends in one newline and
/// holds no carriage return (`.gitattributes` pins `eol=lf` for `tests/vectors/*.json`).
#[test]
fn the_file_is_lf() {
    let bytes = std::fs::read(VECTORS).unwrap();
    assert!(!bytes.contains(&b'\r'), "no CR in {VECTORS}");
    assert!(bytes.ends_with(b"}\n"), "{VECTORS} ends in one newline");
}
