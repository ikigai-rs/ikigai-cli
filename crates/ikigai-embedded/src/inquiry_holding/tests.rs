use super::*;
use ikigai_core::{Clock, FnEndpoint, Time};
use ikigai_time::{TimerBackend, TimerHandle};
use serde_json::json;
use std::sync::Mutex;
use std::time::Duration;

const WORKER: &str = "urn:collab:participant:holding-worker";
const HOLDING: &str = "urn:layer:inquiry-hold-b:tuples";
const SPAM: &str = "urn:layer:inquiry-spam-b:tuples";
const EXAMPLES: &str = "urn:layer:inquiry-example-b:entries";
const CLASSIFIER: &str = "urn:iki:classify:fake:answer";
const OLD: &str = "2026-11-14T00:00:00Z";
const YOUNG: &str = "2026-11-14T00:01:59Z";
const SUBJECT: &str = "urn:layer:inquiry-hold-b:inquiry:id:";

type Fire = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct Timer(Mutex<Option<Fire>>);

impl TimerBackend for Timer {
    fn start(&self, interval: Duration, recurring: bool, fire: Fire) -> TimerHandle {
        assert_eq!(interval, Duration::from_secs(20));
        assert!(recurring);
        assert!(self.0.lock().unwrap().replace(fire).is_none());
        TimerHandle::new(|| {})
    }
}

struct Now;

impl Clock for Now {
    fn now(&self) -> Time {
        Time::from_millis(date::millis("2026-11-14T00:02:00Z").unwrap())
    }
}

#[derive(Default)]
struct State {
    pending: Vec<(&'static str, &'static str)>,
    taken: Vec<String>,
    moved: Vec<String>,
    embedded: Vec<String>,
    classified: Vec<String>,
}

fn reply(doc: Value) -> ikigai_core::Result<Representation> {
    Ok(Representation::new(
        ReprType::new("application/json"),
        doc.to_string(),
    ))
}

fn tuple(id: &str) -> Value {
    json!({
        "@id": format!("{SUBJECT}{id}"),
        "@type": "inq:Inquiry",
        "inq:inquiry": id,
        "inq:site": "example.invalid",
        "inq:text": format!("private inquiry {id}")
    })
}

// A stateful fake at the real layer contract. Unexpected targets, verbs and
// selectors fail the test instead of accepting a mutation and hiding it.
fn layers(state: Arc<Mutex<State>>) -> EndpointSpace {
    let holding = Arc::clone(&state);
    EndpointSpace::new().bind(
        Exact::new(HOLDING),
        FnEndpoint::new("holding-tuples", move |inv: &Invocation<'_>| {
            assert_eq!(inv.capability.principal(), Some(WORKER));
            let mut state = holding.lock().unwrap();
            match (inv.request.verb, inv.optional_str("tuple")?) {
                (Verb::Source, None) if inv.optional_str("state")? == Some("taken") => {
                    assert!(state.taken.is_empty(), "first pass had no receipts");
                    reply(json!({"receipts": []}))
                }
                (Verb::Source, None) => reply(json!({
                    "tuples": state.pending.iter().enumerate().map(|(i, (id, created))| {
                        json!({"seq": i + 1, "subject": format!("{SUBJECT}{id}"), "created": created})
                    }).collect::<Vec<_>>()
                })),
                (verb @ (Verb::Source | Verb::Delete), Some(subject)) => {
                    assert_eq!(inv.inline_str("as")?, "application/ld+json");
                    let index = state.pending.iter().position(|(id, _)| {
                        subject.strip_prefix(SUBJECT) == Some(*id)
                    }).expect("tuple pending");
                    let (id, _) = state.pending[index];
                    if verb == Verb::Delete {
                        assert!(inv.capability.allows("urn:cap:layer:take:inquiry-hold-b"));
                        state.pending.remove(index);
                        state.taken.push(id.into());
                    }
                    reply(json!({"@graph": [tuple(id)]}))
                }
                other => panic!("unexpected holding operation {other:?}"),
            }
        })
    ).bind(
        Exact::new(SPAM),
        FnEndpoint::new("spam-tuples", move |inv: &Invocation<'_>| {
            assert_eq!(inv.request.verb, Verb::Sink);
            assert!(inv.capability.allows("urn:cap:layer:out:inquiry-spam-b"));
            let node: Value = serde_json::from_str(inv.inline_str("content")?).unwrap();
            state.lock().unwrap().moved.push(node["@id"].as_str().unwrap().into());
            reply(json!({}))
        })
    ).bind(
        Exact::new(EXAMPLES),
        FnEndpoint::new("examples", |inv: &Invocation<'_>| {
            assert_eq!(inv.request.verb, Verb::Source);
            let inq = |term: &str| format!("inq:{term}");
            reply(json!({"@graph": [{
                "@id": "urn:example:confirmed",
                "@type": inq("SpamExample"),
                (inq("inquiry")): "confirmed",
                (inq("site")): "example.invalid",
                (inq("text")): "confirmed spam example",
                (inq("embedding")): example::encode(&[1.0, 0.0]),
                (inq("embeddingModel")): "embeddinggemma",
                (inq("embeddingDigest")): "sha256:fake"
            }]}))
        })
    )
}

fn embedder(state: Arc<Mutex<State>>) -> EndpointSpace {
    EndpointSpace::new().bind(
        Exact::new(funnel::EMBED),
        FnEndpoint::new("fake-embed", move |inv: &Invocation<'_>| {
            assert_eq!(inv.inline_str("model")?, "embeddinggemma");
            for path in ["/api/tags", "/api/embed"] {
                assert!(ikigai_http::net_allows_port(
                    inv.capability,
                    "localhost",
                    Some(11434),
                    path
                ));
            }
            let text = inv.inline_str("text")?;
            state.lock().unwrap().embedded.push(text.into());
            let vector = if text == "private inquiry similar" {
                [1, 0]
            } else {
                [0, 1]
            };
            reply(json!({"vector": vector, "model":"embeddinggemma", "digest":"sha256:fake"}))
        }),
    )
}

fn classifier(state: Arc<Mutex<State>>) -> EndpointSpace {
    EndpointSpace::new().bind(
        Exact::new(CLASSIFIER),
        FnEndpoint::new("fake-classify", move |inv: &Invocation<'_>| {
            assert_eq!(inv.inline_str("labels")?, "spam not-spam");
            let content = inv.inline_str("content")?;
            state.lock().unwrap().classified.push(content.into());
            reply(json!({"label": if content.ends_with("person") { "not-spam" } else { "spam" }}))
        }),
    )
}

// ForwardingEndpoint reads Meta synchronously even within an async invocation.
// Run the fake peer on a separate thread, like an actual transport would.
struct Peer(Kernel);

impl ikigai_resolve::Resolver for Peer {
    fn issue(
        &self,
        request: Request,
    ) -> ikigai_core::Result<(Representation, ikigai_resolve::CacheStatus)> {
        self.issue_as(request, &Capability::root())
    }

    fn issue_as(
        &self,
        request: Request,
        capability: &Capability,
    ) -> ikigai_core::Result<(Representation, ikigai_resolve::CacheStatus)> {
        std::thread::scope(|threads| {
            threads
                .spawn(|| ikigai_resolve::Resolver::issue_as(&self.0, request, capability))
                .join()
                .unwrap()
        })
    }
    fn is_cached(&self, request: &Request, capability: &Capability) -> bool {
        self.0.is_cached(request, capability)
    }

    fn entries(&self) -> Option<Vec<ikigai_core::SpaceEntry>> {
        ikigai_resolve::Resolver::entries(&self.0)
    }
}

fn tick(settings: Value, state: Arc<Mutex<State>>) -> Vec<String> {
    let config = parse(&settings.to_string()).unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&lines);
    let embed = embedder(Arc::clone(&state));
    let backend = classifier(Arc::clone(&state));
    let peer = |space| {
        Arc::new(Peer(
            crate::host_kernel(Arc::new(space)).with_clock(Arc::new(Now)),
        ))
    };
    let layers = peer(layers(state));
    let classifier = peer(backend);
    let mounts = vec![
        MountSpec {
            prefix: "urn:layer:".into(),
            origin: "peer:wrong-layer-door".into(),
            resolver: classifier.clone(),
            kind: MountKind::Override,
        },
        MountSpec {
            prefix: "urn:layer:".into(),
            origin: "peer:layers".into(),
            resolver: layers,
            kind: MountKind::Prefer,
        },
        MountSpec {
            prefix: "urn:iki:classify:".into(),
            origin: "peer:classifier".into(),
            resolver: classifier,
            kind: MountKind::Override,
        },
    ];
    let missing_layer = worker_mounts(&config, &mounts[..1]).err().unwrap();
    assert!(missing_layer.contains("layer_door"), "{missing_layer}");
    let missing_classifier = worker_mounts(&config, &mounts[..2]).err().unwrap();
    assert!(
        missing_classifier.contains("classifier"),
        "{missing_classifier}"
    );
    let mounts = worker_mounts(&config, &mounts).unwrap();
    let kernel = worker_kernel(&config, mounts, embed, move |line| {
        log.lock().unwrap().push(line.to_string());
    })
    .with_clock(Arc::new(Now));
    let timer = Arc::new(Timer::default());
    let registry = JobRegistry::new(timer.clone(), Arc::new(Now));
    registry.set_resolver(Arc::new(kernel));
    register(&registry, config.job.as_ref().unwrap()).unwrap();
    let fire = timer.0.lock().unwrap().take().unwrap();
    fire();
    let lines = lines.lock().unwrap().clone();
    lines
}

fn settings() -> Value {
    json!({
        "owner": "b",
        "layer_door": "peer:layers",
        "classifier": "fake",
        "min_age": 60,
        "job": {"every": "20s", "principal": WORKER}
    })
}

#[test]
fn shadow_tick_logs_one_line_per_eligible_tuple_without_taking_or_moving() {
    let state = Arc::new(Mutex::new(State {
        pending: vec![("similar", OLD), ("person", OLD), ("young", YOUNG)],
        ..State::default()
    }));
    let lines = tick(settings(), Arc::clone(&state));
    assert_eq!(lines, [
        "ikigai: inquiry holding shadow id=\"similar\" would-be-class=spam score=1.000000 reason=example",
        "ikigai: inquiry holding shadow id=\"person\" would-be-class=not-spam score=unavailable reason=model",
    ]);
    let state = state.lock().unwrap();
    assert_eq!(state.pending.len(), 3);
    assert!(state.taken.is_empty());
    assert!(state.moved.is_empty());
    assert_eq!(
        state.embedded,
        ["private inquiry similar", "private inquiry person"]
    );
    assert_eq!(state.classified, ["private inquiry person"]);
}

#[test]
fn explicit_live_tick_moves_an_old_tuple_but_leaves_a_young_one() {
    let mut settings = settings();
    settings["mode"] = json!("live");
    let state = Arc::new(Mutex::new(State {
        pending: vec![("spam", OLD), ("young", YOUNG)],
        ..State::default()
    }));
    assert!(tick(settings, Arc::clone(&state)).is_empty());
    let state = state.lock().unwrap();
    assert_eq!(state.pending, [("young", YOUNG)]);
    assert_eq!(state.taken, ["spam"]);
    assert_eq!(state.moved, ["urn:layer:inquiry-spam-b:inquiry:id:spam"]);
    assert_eq!(state.classified, ["private inquiry spam"]);
}

#[test]
fn invalid_settings_name_the_key() {
    for (key, value) in [
        ("owner", json!("No")),
        ("layer_door", json!("layers.sock")),
        ("embed_model", json!("two words")),
        ("classifier", json!("urn:backend:answer")),
        ("mode", json!("on")),
        ("min_age", json!(-1)),
        ("job", json!({"every":"sometimes", "principal":WORKER})),
    ] {
        let mut row = settings();
        row[key] = value;
        assert!(parse(&row.to_string()).err().unwrap().contains(key));
    }
}

#[test]
fn shadow_log_escapes_terminal_controls_in_an_id() {
    let line = shadow_line("one\nother\x1b[31m", "spam", "0.997", "example");
    assert_eq!(line.lines().count(), 1);
    assert!(!line.chars().any(char::is_control));
    assert!(line.contains("id=\"one\\nother\\u{1b}[31m\""), "{line}");
}
