//! RSS through the door (ledger #5505, ikigai-layers 0.14.2): a joined reader sources a public
//! feed layer's `urn:layer:{layer}:graph` with `as=application/rss+xml` over QUIC, through the
//! REAL binary and the real QUIC door, and gets RSS 2.0 with the entry a publisher said.
//!
//! ikigai-layers 0.14.2 offers RSS on the feed's `graph` resource, not on `entries`
//! (`FEED_GRAPH_FACES` in its `endpoints.rs`: Turtle, JSON-LD, RSS), so that is what is read.
//!
//! The `-c` client prints the answer's bytes, not its media type, so through it the face is
//! checked by what only the RSS face answers: an XML document whose root is `<rss
//! version='2.0'>`, with a `<channel>` and an `<item>`; the Turtle and JSON-LD faces have
//! neither. The media type itself is pinned by asking once more as the same reader over the
//! QUIC client library (`ikigai_quic::connect`, as `layers_https.rs` does), where the answer's
//! `repr_type.media_type` must be `application/rss+xml`.
//!
//! ★ HERMETIC BY THE CHILD'S ENVIRONMENT, as `layers_serve.rs` is. Every door binds port 0 and
//! the test reads the bound port off its banner. The key is a throwaway hybrid identity.
#![cfg(all(feature = "embedded", feature = "quic", unix))]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use ikigai_core::{ArgRef, Iri, Request, Verb};
use ikigai_resolve::Resolver as _;

/// How long a door gets to print its banner. A watchdog, not a performance assertion.
const PATIENCE: Duration = Duration::from_secs(90);

/// A child killed when the test ends, whatever the test does.
struct Door(Child);

impl Drop for Door {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A scratch home unique to this case and process, with an empty config home.
fn scratch(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iki-lrss-{}-{case}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(config_home(&dir)).expect("scratch config home");
    dir
}

fn config_home(home: &Path) -> PathBuf {
    home.join("config").join("ikigai")
}

fn spawn(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ikigai"));
    command
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("IKIGAI_FILES", home.join("files"))
        // The test harness may run with the developer's own overrides set; these would
        // point the child at real enrolment files.
        .env_remove("IKIGAI_CLIENTS")
        .env_remove("IKIGAI_GRANTS");
    command
}

fn run(home: &Path, args: &[&str]) -> Output {
    spawn(home, args)
        .stdin(Stdio::null())
        .output()
        .expect("the binary runs")
}

fn ok(out: Output, what: &str) -> String {
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// A certificate set: the server pair, the base client, and `alice` and `bob`.
fn certs(home: &Path) -> PathBuf {
    let dir = home.join("certs");
    let d = dir.to_str().unwrap();
    ok(
        run(home, &["cert", "generate", "--dir", d]),
        "cert generate",
    );
    for name in ["alice", "bob"] {
        ok(
            run(home, &["cert", "add-client", name, "--cert-dir", d]),
            "cert add-client",
        );
    }
    dir
}

/// The fingerprint a door keys a client by: lowercase hex SHA-256 of its certificate DER.
fn fingerprint(cert: &Path) -> String {
    let pem = std::fs::read_to_string(cert).expect("the client certificate");
    ikigai_quic::fingerprint_of_pem(&pem).expect("a certificate")
}

/// A throwaway age identity at `path`, as `age-keygen -pq -o` writes one: the key the layer host
/// seals its state to (ikigai-layers 0.3.0, ledger #2011).
fn mint_key(path: &Path) -> age::pq::Identity {
    let identity = age::pq::Identity::generate();
    write(
        path.to_path_buf(),
        age::secrecy::ExposeSecret::expose_secret(&identity.to_string()),
    );
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    identity
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// Start `serve quic://127.0.0.1:0 --name layers` with `extra` flags. Returns the door, the
/// address its banner names (the BOUND port) and its stderr up to the banner.
fn serve(home: &Path, certs: &Path, extra: &[&str]) -> (Door, String, String) {
    let mut args = vec![
        "serve",
        "quic://127.0.0.1:0",
        "--name",
        "layers",
        "--cert-dir",
        certs.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let mut child = spawn(home, &args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the door starts");
    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel();
    // Keep draining after the banner, so the door's log is a pipe someone reads.
    std::thread::spawn(move || {
        let mut seen = String::new();
        let mut lines = BufReader::new(stderr).lines().map_while(Result::ok);
        for line in lines.by_ref() {
            seen.push_str(&line);
            seen.push('\n');
            if line.contains("serving on") {
                break;
            }
        }
        let _ = tx.send(seen);
        lines.for_each(drop);
    });
    let door = Door(child);
    let seen = rx
        .recv_timeout(PATIENCE)
        .unwrap_or_else(|e| panic!("`{args:?}` never printed its banner: {e}"));
    let target = seen
        .lines()
        .find_map(|line| line.split("serving on ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no address in the banner:\n{seen}"))
        .to_string();
    assert!(
        !target.ends_with(":0"),
        "the banner names the BOUND port, not the one asked for: {target}"
    );
    (door, target, seen)
}

/// Ask the door `command` as `who` (`alice` or `bob`), writing `stdin` to the client when
/// given (the value a content-less `sink` reads).
fn ask(
    home: &Path,
    certs: &Path,
    who: &str,
    target: &str,
    command: &str,
    stdin: Option<&str>,
) -> Output {
    let dir = certs.to_str().unwrap();
    let cert = format!("{dir}/clients/{who}.crt");
    let key = format!("{dir}/clients/{who}.key");
    let mut child = spawn(
        home,
        &[
            "--cert-dir",
            dir,
            "--client-cert",
            &cert,
            "--client-key",
            &key,
            "--connect",
            target,
            "--plain",
            "-c",
            command,
        ],
    )
    .stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("the client starts");
    if let Some(text) = stdin {
        let mut pipe = child.stdin.take().expect("piped stdin");
        pipe.write_all(text.as_bytes()).expect("write stdin");
        // Dropped here: EOF, so the client reads the whole value.
    }
    child.wait_with_output().expect("the client ran")
}

/// The first line of a successful answer: an IRI a write answered with.
fn first_line(out: Output, what: &str) -> String {
    ok(out, what)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

const IK: &str = "https://ikigai-rs.dev/ns#";

/// A closed shape for an announcement: a title and a body, with the three stamps the host adds.
const SHAPES: &str = r#"@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ik: <https://ikigai-rs.dev/ns#> .
@prefix prov: <http://www.w3.org/ns/prov#> .
@prefix dcterms: <http://purl.org/dc/terms/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<urn:example:shape:announcement> a sh:NodeShape ;
  sh:targetClass ik:Message ;
  sh:closed true ;
  sh:ignoredProperties ( rdf:type ) ;
  sh:property [ sh:path dcterms:title ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:string ] ,
              [ sh:path ik:body ; sh:maxCount 1 ; sh:datatype xsd:string ] ,
              [ sh:path prov:wasAttributedTo ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path dcterms:created ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:dateTime ] ,
              [ sh:path ik:seq ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:integer ] .
"#;

/// The feed's SKOS scheme, which a feed layer requires (one concept, unused by the entry).
const SCHEME: &str = r#"@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<urn:example:scheme:news> a skos:ConceptScheme ; rdfs:label "News types" .
<urn:example:concept:release> a skos:Concept ; skos:prefLabel "Release" ; skos:notation "1" .
"#;

const CONTEXT: &str = r#"{ "@context": {
  "ik": "https://ikigai-rs.dev/ns#",
  "dcterms": "http://purl.org/dc/terms/",
  "title": "dcterms:title",
  "body": "ik:body"
} }
"#;

/// A public feed layer `news`: alice publishes, bob reads. Both enrolled by the layer host's
/// own generator, with the host's key (hybrid) named in `config.toml`.
fn configure_feed(home: &Path, certs: &Path) {
    let config = config_home(home);
    write(config.join("layers/shapes.ttl"), SHAPES);
    write(config.join("layers/context.jsonld"), CONTEXT);
    write(config.join("layers/news.scheme.ttl"), SCHEME);
    write(
        config.join("layers/news.toml"),
        "model = \"channel\"\nlabel = \"News\"\nshapes = \"shapes.ttl\"\ncontext = \"context.jsonld\"\nfeed = true\npublic = true\npublishers = [\"alice\"]\nscheme = \"news.scheme.ttl\"\n",
    );
    write(
        config.join("participants.ttl"),
        "@prefix foaf: <http://xmlns.com/foaf/0.1/> .\n<urn:collab:participant:alice> a foaf:Person .\n<urn:collab:participant:bob> a foaf:Person .\n",
    );
    write(
        config.join("collabs/audience.toml"),
        "[[mount]]\nlayer = \"news\"\nalice = [\"read\", \"feed\", \"say\"]\nbob = [\"read\", \"feed\"]\n",
    );
    write(
        config.join("enrollment.toml"),
        &format!(
            "alice = \"{}\"\nbob = \"{}\"\n",
            fingerprint(&certs.join("clients/alice.crt")),
            fingerprint(&certs.join("clients/bob.crt"))
        ),
    );
    mint_key(&home.join("state.key"));
    write(
        config.join("config.toml"),
        &format!("layers.key = \"{}\"\n", home.join("state.key").display()),
    );
    let loaded = ikigai_layers::Config::load(&config).expect("the configuration checks");
    let fingerprints: BTreeMap<String, BTreeSet<String>> =
        ikigai_layers::grants::load_fingerprints(&config, &loaded).expect("enrollment.toml");
    let enrollment =
        ikigai_layers::grants::generate(&loaded, &fingerprints).expect("an enrollment");
    enrollment
        .write(&config)
        .expect("grants.json and clients.json");
}

/// A joined reader reads a public feed as RSS 2.0 over QUIC: the `<rss version='2.0'>` root,
/// and one `<item>` carrying the title of the entry the publisher said.
#[test]
fn a_reader_sources_a_public_feed_as_rss_over_quic() {
    let home = scratch("rss");
    let certs = certs(&home);
    configure_feed(&home, &certs);
    let state = home.join("layer-state");
    let (_door, target, banner) =
        serve(&home, &certs, &["--layers-state", state.to_str().unwrap()]);
    assert!(banner.contains("news (channel"), "{banner}");

    let title = "Release one ships";
    let announcement = format!(
        "@prefix ik: <{IK}> .\n@prefix dcterms: <http://purl.org/dc/terms/> .\n\
         <urn:layer:new> a ik:Message ; dcterms:title \"{title}\" ; ik:body \"About it.\" .\n"
    );
    let entry = first_line(
        ask(
            &home,
            &certs,
            "alice",
            &target,
            "sink urn:layer:news:say",
            Some(&announcement),
        ),
        "alice publishes",
    );
    assert!(entry.starts_with("urn:layer:news:entry:"), "{entry}");

    let rss = ok(
        ask(
            &home,
            &certs,
            "bob",
            &target,
            "source urn:layer:news:graph as=application/rss+xml",
            None,
        ),
        "bob reads the feed as RSS",
    );
    assert!(
        rss.contains("<rss version='2.0'") || rss.contains("<rss version=\"2.0\""),
        "RSS 2.0: {rss}"
    );
    assert!(rss.contains("<channel>"), "{rss}");
    assert_eq!(rss.matches("<item>").count(), 1, "one item: {rss}");
    assert!(
        rss.contains(&format!("<title>{title}</title>")),
        "the entry's title: {rss}"
    );

    // The same read as bob over the QUIC client library, which keeps the answer's media type.
    let read = |file: &str| std::fs::read_to_string(certs.join(file)).unwrap();
    let identity = ikigai_quic::Identity {
        cert_pem: read("clients/bob.crt"),
        key_pem: read("clients/bob.key"),
    };
    let addr: std::net::SocketAddr = target
        .trim_start_matches("quic://")
        .parse()
        .unwrap_or_else(|e| panic!("a socket address in {target}: {e}"));
    let quic = ikigai_quic::connect(addr, &identity, &read("server.crt")).expect("bob over QUIC");
    let request = Request::new(Verb::Source, Iri::parse("urn:layer:news:graph").unwrap())
        .with_arg("as", ArgRef::Inline(b"application/rss+xml".to_vec()));
    let (answer, _) = quic
        .issue(request)
        .expect("bob reads the feed as RSS over QUIC");
    assert_eq!(
        answer.repr_type.media_type, "application/rss+xml",
        "the RSS face's media type"
    );
    let body = String::from_utf8(answer.bytes.to_vec()).expect("RSS is UTF-8");
    assert_eq!(body.matches("<item>").count(), 1, "one item: {body}");
    assert!(body.contains(&format!("<title>{title}</title>")), "{body}");
}
