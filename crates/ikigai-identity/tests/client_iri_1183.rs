//! Ported from `ikigai-gonk`'s `tests/client_iri_1183.rs` (ledger #1183), the part that tests
//! the library: a client's IRI in the host's convention. What a door admits under either
//! spelling, and how a page renders an author, are gonk's and stay there.

mod common;

use common::{gonk_host, owned};
use ikigai_identity::{certificate, GrantName};

const FP: &str = "6f1c00aa";

#[test]
fn a_new_connection_is_named_in_the_hosts_convention() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    certificate::enrol(
        &host,
        &GrantName::new("laptop").unwrap(),
        FP,
        &owned(&["urn:cap:ledger:read:default"]),
        false,
    )
    .unwrap();
    assert_eq!(
        certificate::client_iri(&host, "6F:1C:00:AA"),
        "urn:iki:host:gonk:client:6f1c00aa"
    );
    assert_eq!(
        host.iri.client_prefixes(),
        ["urn:iki:host:gonk:client:", "urn:iki:gonk:client:"]
    );
}
