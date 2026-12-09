//! Upgrade, against the published release itself (ledger #4709): this build connects, as door
//! and as client, to an identity that ikigai-cli 0.7.0 wrote. Its own file, apart from
//! `key_algorithm.rs`, because it reads `fixtures/identity-ikigai-cli-0.7.0.pem` with
//! `include_str!`: that fixture holds a throwaway private key, and `Cargo.toml` excludes both
//! the fixture and this file from the published crate, so the package carries no test that
//! cannot build. In the repository and in CI it runs as before.
use std::sync::Arc;
use std::time::Duration;

use ikigai_core::{
    Capability, Description, EndpointSpace, Exact, FnEndpoint, Invocation, Iri, Kernel, ReprType,
    Representation, Request, Verb,
};
use ikigai_quic::{
    bind, connect_with, generate_with, serve_trusting_on, Identity, KeyAlgorithm, Minter, Session,
    TrustList,
};
use ikigai_resolve::Resolver;
use std::sync::Mutex;

#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn kernel() -> Kernel {
    let hello = FnEndpoint::new("hello", |_inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"hello".to_vec(),
        ))
    })
    .with_description(Description::new("hello").verb(Verb::Source));
    Kernel::new(Arc::new(
        EndpointSpace::new().bind(Exact::new("urn:test:hello"), hello),
    ))
}

type Listed = Arc<Mutex<Vec<String>>>;

/// A door presenting `server`, trusting whatever `listed` holds at each handshake.
fn door(server: &Identity, listed: &Listed) -> std::net::SocketAddr {
    let socket = bind("127.0.0.1:0".parse().unwrap()).expect("a UDP socket");
    let addr = socket.local_addr().expect("its address");
    let read = Arc::clone(listed);
    let trust: TrustList = Arc::new(move || Ok(read.lock().unwrap().clone()));
    let minter: Minter = Arc::new(|_| {
        Some(Session {
            capability: Capability::root(),
            file_segment: String::new(),
            principal: None,
        })
    });
    let identity = Identity {
        cert_pem: server.cert_pem.clone(),
        key_pem: server.key_pem.clone(),
    };
    std::thread::spawn(move || {
        let _ = serve_trusting_on(
            Arc::new(kernel()),
            socket,
            &identity,
            trust,
            minter,
            Duration::from_secs(300),
            None,
        );
    });
    addr
}

fn served(addr: std::net::SocketAddr, client: &Identity, server: &Identity) -> bool {
    let Ok(resolver) = connect_with(addr, client, &server.cert_pem, Duration::from_secs(10)) else {
        return false;
    };
    resolver
        .issue(Request::new(
            Verb::Source,
            Iri::parse("urn:test:hello").unwrap(),
        ))
        .is_ok_and(|(answer, _)| answer.bytes == b"hello")
}

const BOTH: [KeyAlgorithm; 2] = [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384];

/// One PEM block (`-----BEGIN {label}-----` through its END line) out of `text`.
fn block(text: &str, label: &str) -> String {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let from = text.find(&begin).expect("the BEGIN line");
    let to = text[from..].find(&end).expect("the END line") + from + end.len();
    format!("{}\n", &text[from..to])
}

/// Upgrade, against the published release itself: `tests/fixtures/identity-ikigai-cli-0.7.0.pem`
/// was written by `ikigai cert generate` of ikigai-cli 0.7.0 as published on crates.io (the
/// file's header says so; its key is a throwaway used by nothing). This build, of either key,
/// admits it as a client and connects to it as a door.
#[test]
fn an_identity_written_by_the_published_0_7_0_connects_as_door_and_as_client() {
    let text = include_str!("fixtures/identity-ikigai-cli-0.7.0.pem");
    let published = Identity {
        cert_pem: block(text, "CERTIFICATE"),
        key_pem: block(text, "PRIVATE KEY"),
    };
    for new_key in BOTH {
        // The 0.7.0 identity as the client, to a door of this build.
        let new_server = generate_with(new_key);
        let listed: Listed = Arc::new(Mutex::new(vec![published.cert_pem.clone()]));
        assert!(
            served(door(&new_server, &listed), &published, &new_server),
            "a 0.7.0 client to a {new_key} door"
        );
        // The 0.7.0 identity as the door, to a client of this build.
        let new_client = generate_with(new_key);
        let listed: Listed = Arc::new(Mutex::new(vec![new_client.cert_pem.clone()]));
        assert!(
            served(door(&published, &listed), &new_client, &published),
            "a {new_key} client to a 0.7.0 door"
        );
    }
}
