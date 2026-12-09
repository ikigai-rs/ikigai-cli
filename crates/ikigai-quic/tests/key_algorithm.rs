//! The identity's key algorithm is a setting (ledger #4709): P-256 by default, P-384
//! available. These tests drive the REAL handshake for all four door/client pairings, so
//! P-384 being among the certificate verifiers' algorithms is shown by a connection, not by
//! reading a list.
use std::sync::Arc;
use std::time::Duration;

use ikigai_core::{
    Capability, Description, EndpointSpace, Exact, FnEndpoint, Invocation, Iri, Kernel, ReprType,
    Representation, Request, Verb,
};
use ikigai_quic::{
    bind, connect_with, fingerprint_of_pem, generate, generate_with, serve_trusting_on, Identity,
    KeyAlgorithm, Minter, Session, TrustList,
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

#[test]
fn every_pairing_of_door_and_client_key_connects() {
    for door_key in BOTH {
        for client_key in BOTH {
            let (server, client) = (generate_with(door_key), generate_with(client_key));
            let listed: Listed = Arc::new(Mutex::new(vec![client.cert_pem.clone()]));
            let addr = door(&server, &listed);
            assert!(
                served(addr, &client, &server),
                "a {door_key} door must admit an enrolled {client_key} client"
            );
        }
    }
}

#[test]
fn a_client_that_is_not_enrolled_is_refused_whatever_its_key() {
    for door_key in BOTH {
        for stranger_key in BOTH {
            let (server, enrolled, stranger) = (
                generate_with(door_key),
                generate(),
                generate_with(stranger_key),
            );
            let listed: Listed = Arc::new(Mutex::new(vec![enrolled.cert_pem.clone()]));
            let addr = door(&server, &listed);
            assert!(served(addr, &enrolled, &server));
            assert!(
                !served(addr, &stranger, &server),
                "a {stranger_key} client off the list must be refused by a {door_key} door"
            );
        }
    }
}

/// The overlap: one principal holds an old P-256 and a new P-384 certificate at once; the old
/// one is removed later and only the new one connects after.
#[test]
fn an_old_and_a_new_certificate_are_trusted_together_then_the_old_is_retired() {
    let server = generate();
    let (old, new) = (generate(), generate_with(KeyAlgorithm::EcdsaP384));
    let listed: Listed = Arc::new(Mutex::new(vec![old.cert_pem.clone()]));
    let addr = door(&server, &listed);
    assert!(served(addr, &old, &server));
    assert!(!served(addr, &new, &server), "not enrolled yet");

    listed.lock().unwrap().push(new.cert_pem.clone());
    assert!(served(addr, &old, &server), "the overlap: old still works");
    assert!(served(addr, &new, &server), "the overlap: new works");

    listed.lock().unwrap().retain(|pem| *pem != old.cert_pem);
    assert!(!served(addr, &old, &server), "the old one is retired");
    assert!(served(addr, &new, &server));
}

/// A door that changes its key must be re-pinned: a client pinning the old certificate
/// refuses the new one.
#[test]
fn a_client_pinning_the_old_door_certificate_refuses_a_rekeyed_door() {
    let (old_door, new_door) = (generate(), generate_with(KeyAlgorithm::EcdsaP384));
    let client = generate();
    let listed: Listed = Arc::new(Mutex::new(vec![client.cert_pem.clone()]));
    let addr = door(&new_door, &listed);
    assert!(!served(addr, &client, &old_door), "pinned to the old door");
    assert!(served(addr, &client, &new_door), "re-pinned to the new one");
}

fn der_of(pem: &str) -> Vec<u8> {
    rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .expect("one certificate")
        .expect("parses")
        .to_vec()
}

#[test]
fn the_default_is_p256_and_the_algorithms_differ_only_in_the_key() {
    use x509_parser::prelude::*;
    assert_eq!(KeyAlgorithm::default(), KeyAlgorithm::EcdsaP256);
    // OIDs: ecdsa-with-SHA256 and ecdsa-with-SHA384.
    for (identity, sig_oid, curve) in [
        (generate(), "1.2.840.10045.4.3.2", "1.2.840.10045.3.1.7"),
        (
            generate_with(KeyAlgorithm::EcdsaP256),
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.3.1.7",
        ),
        (
            generate_with(KeyAlgorithm::EcdsaP384),
            "1.2.840.10045.4.3.3",
            "1.3.132.0.34",
        ),
    ] {
        let der = der_of(&identity.cert_pem);
        let (_, cert) = X509Certificate::from_der(&der).expect("x509");
        assert_eq!(cert.signature_algorithm.algorithm.to_id_string(), sig_oid);
        let params = cert
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .expect("a named curve");
        assert_eq!(params.to_id_string(), curve);
        let san = cert
            .subject_alternative_name()
            .expect("san")
            .expect("present");
        assert!(matches!(
            san.value.general_names.as_slice(),
            [GeneralName::DNSName("ikigai")]
        ));
        // The fingerprint is the SHA-256 of the DER, whatever the key: 64 lowercase hex.
        let fp = fingerprint_of_pem(&identity.cert_pem).unwrap();
        assert_eq!(fp.len(), 64);
        assert!(fp
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
        assert!(identity.key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    }
}

#[test]
fn the_spelling_is_fixed_and_anything_else_names_the_two_values() {
    assert_eq!(
        "ecdsa-p256".parse::<KeyAlgorithm>(),
        Ok(KeyAlgorithm::EcdsaP256)
    );
    assert_eq!(
        "ecdsa-p384".parse::<KeyAlgorithm>(),
        Ok(KeyAlgorithm::EcdsaP384)
    );
    let err = "rsa".parse::<KeyAlgorithm>().unwrap_err();
    assert!(
        err.contains("ecdsa-p256") && err.contains("ecdsa-p384"),
        "{err}"
    );
}

/// Upgrade: an identity written by a release before this setting existed (the exact call
/// `generate()` made then, `rcgen::generate_simple_self_signed`) connects to, and admits, a
/// build with the setting, on either side. Not the published binary itself: the same
/// library call, which is all that wrote the files.
#[test]
fn an_identity_written_before_the_setting_still_connects() {
    let old = || {
        let c = rcgen::generate_simple_self_signed(vec!["ikigai".to_string()]).unwrap();
        Identity {
            cert_pem: c.cert.pem(),
            key_pem: c.key_pair.serialize_pem(),
        }
    };
    for new_key in BOTH {
        // An old client to a new door, and an old door to a new client.
        let (old_client, new_server) = (old(), generate_with(new_key));
        let listed: Listed = Arc::new(Mutex::new(vec![old_client.cert_pem.clone()]));
        assert!(served(door(&new_server, &listed), &old_client, &new_server));
        let (old_server, new_client) = (old(), generate_with(new_key));
        let listed: Listed = Arc::new(Mutex::new(vec![new_client.cert_pem.clone()]));
        assert!(served(door(&old_server, &listed), &new_client, &old_server));
    }
}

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
