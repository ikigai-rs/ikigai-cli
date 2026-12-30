//! ledger #5505: a layer door started on state exactly as ikigai-layers 0.13.0 wrote it, through
//! the REAL binary. The fixture (`tests/fixtures/layers-v0.13.0/`, see its README for the
//! command that made it) is every state file sealed to an X25519 key and a key file holding
//! only that THROWAWAY test identity. A plain start is refused with the way out; one start with
//! `--layers-reseal` upgrades the key file in place (a hybrid identity first, the old one kept
//! in `<key>.before-hybrid`) and serves; a plain start after that serves the entry 0.13.0 wrote.
//!
//! The configuration beside it is the one the fixture was written under: ikigai-layers'
//! `write_config` (`tests/common/mod.rs`), with `bobby` and `brian` enrolled by the client
//! certificates this test makes. Every copy lives under `CARGO_TARGET_TMPDIR`, never the
//! system temporary folder, which may be a memory file system the door's guard refuses.
#![cfg(all(feature = "embedded", feature = "quic", unix))]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// How long a door gets to print its banner. A watchdog, not a performance assertion.
const PATIENCE: Duration = Duration::from_secs(90);

/// The body 0.13.0's generator gave `bobby`'s message in `talk`.
const CANARY: &str = "canary-body-2011";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/layers-v0.13.0")
}

/// A scratch home unique to this case and process, under the target's own temporary folder.
fn scratch(case: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("iki-lf013-{}-{case}", std::process::id()));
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
        .env_remove("IKIGAI_CLIENTS")
        .env_remove("IKIGAI_GRANTS")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("CREDENTIALS_DIRECTORY");
    command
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

fn run(home: &Path, args: &[&str]) -> Output {
    spawn(home, args)
        .stdin(Stdio::null())
        .output()
        .expect("the binary runs")
}

/// A certificate set: the server pair and the clients `bobby` and `brian`.
fn certs(home: &Path) -> PathBuf {
    let dir = home.join("certs");
    let d = dir.to_str().unwrap();
    ok(
        run(home, &["cert", "generate", "--dir", d]),
        "cert generate",
    );
    for name in ["bobby", "brian"] {
        ok(
            run(home, &["cert", "add-client", name, "--cert-dir", d]),
            "cert add-client",
        );
    }
    dir
}

fn fingerprint(cert: &Path) -> String {
    let pem = std::fs::read_to_string(cert).expect("the client certificate");
    ikigai_quic::fingerprint_of_pem(&pem).expect("a certificate")
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

const GONK: &str =
    "urn:iki:host:layers:client:6f1c00000000000000000000000000000000000000000000000000000000abcd";

const SHAPES: &str = r#"@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ik: <https://ikigai-rs.dev/ns#> .
@prefix prov: <http://www.w3.org/ns/prov#> .
@prefix dcterms: <http://purl.org/dc/terms/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<urn:example:shape:message> a sh:NodeShape ;
  sh:targetClass ik:Message ;
  sh:closed true ;
  sh:ignoredProperties ( rdf:type ) ;
  sh:property [ sh:path ik:body ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:string ; sh:maxLength 4000 ] ,
              [ sh:path ik:inReplyTo ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path ik:supersedes ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path dcterms:subject ; sh:nodeKind sh:IRI ] ,
              [ sh:path prov:wasAttributedTo ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path dcterms:created ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:dateTime ] ,
              [ sh:path ik:seq ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:integer ] .

<urn:example:shape:question> a sh:NodeShape ;
  sh:targetClass ik:Question ;
  sh:closed true ;
  sh:ignoredProperties ( rdf:type ) ;
  sh:property [ sh:path ik:body ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:string ] ,
              [ sh:path dcterms:subject ; sh:nodeKind sh:IRI ] ,
              [ sh:path prov:wasAttributedTo ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path dcterms:created ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:dateTime ] ,
              [ sh:path ik:seq ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:integer ] .
"#;

const CONTEXT: &str = r#"{ "@context": {
  "ik": "https://ikigai-rs.dev/ns#",
  "dcterms": "http://purl.org/dc/terms/",
  "prov": "http://www.w3.org/ns/prov#",
  "xsd": "http://www.w3.org/2001/XMLSchema#",
  "Message": "ik:Message", "Question": "ik:Question",
  "body": "ik:body",
  "inReplyTo": { "@id": "ik:inReplyTo", "@type": "@id" },
  "supersedes": { "@id": "ik:supersedes", "@type": "@id" },
  "subject": { "@id": "dcterms:subject", "@type": "@id" },
  "attributedTo": { "@id": "prov:wasAttributedTo", "@type": "@id" },
  "created": { "@id": "dcterms:created", "@type": "xsd:dateTime" },
  "seq": { "@id": "ik:seq", "@type": "xsd:integer" }
} }
"#;

const TASK_SHAPES: &str = r#"@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ik: <https://ikigai-rs.dev/ns#> .
@prefix prov: <http://www.w3.org/ns/prov#> .
@prefix dcterms: <http://purl.org/dc/terms/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<urn:example:shape:offer> a sh:NodeShape ;
  sh:targetClass ik:Offer ;
  sh:closed true ;
  sh:ignoredProperties ( rdf:type ) ;
  sh:property [ sh:path dcterms:title ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:string ] ,
              [ sh:path ik:brief ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:string ] ,
              [ sh:path ik:repository ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path prov:wasAttributedTo ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path dcterms:created ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:dateTime ] ,
              [ sh:path ik:seq ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:integer ] .

<urn:example:shape:report> a sh:NodeShape ;
  sh:targetClass ik:Progress , ik:Release , ik:Handback ;
  sh:closed true ;
  sh:ignoredProperties ( rdf:type ) ;
  sh:property [ sh:path ik:offer ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path ik:addressedTo ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path ik:note ; sh:maxCount 1 ; sh:datatype xsd:string ] ,
              [ sh:path ik:evidence ; sh:nodeKind sh:IRI ] ,
              [ sh:path prov:wasAttributedTo ; sh:minCount 1 ; sh:maxCount 1 ; sh:nodeKind sh:IRI ] ,
              [ sh:path dcterms:created ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:dateTime ] ,
              [ sh:path ik:seq ; sh:minCount 1 ; sh:maxCount 1 ; sh:datatype xsd:integer ] .

<urn:example:shape:handback> a sh:NodeShape ;
  sh:targetClass ik:Handback ;
  sh:closed true ;
  sh:ignoredProperties ( rdf:type ik:offer ik:addressedTo ik:note prov:wasAttributedTo dcterms:created ik:seq ) ;
  sh:property [ sh:path ik:evidence ; sh:minCount 1 ; sh:nodeKind sh:IRI ] .
"#;

const TASK_CONTEXT: &str = r#"{ "@context": {
  "ik": "https://ikigai-rs.dev/ns#",
  "dcterms": "http://purl.org/dc/terms/",
  "prov": "http://www.w3.org/ns/prov#",
  "xsd": "http://www.w3.org/2001/XMLSchema#",
  "Offer": "ik:Offer", "Progress": "ik:Progress", "Release": "ik:Release", "Handback": "ik:Handback",
  "title": "dcterms:title",
  "brief": "ik:brief",
  "note": "ik:note",
  "repository": { "@id": "ik:repository", "@type": "@id" },
  "offer": { "@id": "ik:offer", "@type": "@id" },
  "addressedTo": { "@id": "ik:addressedTo", "@type": "@id" },
  "evidence": { "@id": "ik:evidence", "@type": "@id" },
  "attributedTo": { "@id": "prov:wasAttributedTo", "@type": "@id" },
  "created": { "@id": "dcterms:created", "@type": "xsd:dateTime" }
} }
"#;

const BOBBY_TOML: &str = r#"label = "Bobby"

[[mount]]
layer = "talk"
bobby        = ["read", "feed", "say"]
bobby-claude = ["read", "feed", "say"]
brian        = ["read", "feed", "say"]
hub          = ["read", "feed", "say"]

[[mount]]
layer = "talk-bobby"
bobby = ["read", "feed", "say"]
brian = ["read", "feed", "say"]
"urn:iki:host:layers:client:6f1c00000000000000000000000000000000000000000000000000000000abcd" = ["read", "feed"]

[[mount]]
layer = "tasks-bobby"
"urn:iki:host:layers:client:6f1c00000000000000000000000000000000000000000000000000000000abcd" = ["read", "feed", "out", "take"]
bobby-gonk = ["read", "feed", "out", "take"]
bobby      = ["read", "feed"]
"#;

const CHRIS_TOML: &str = r#"[[mount]]
layer = "talk"
chris = ["read", "feed", "say"]
brian = ["read", "feed", "say"]

[[mount]]
layer = "notes"
chris = ["read", "feed", "say"]
brian = ["read"]
"#;

/// The configuration 0.13.0's generator wrote the fixture under (ikigai-layers'
/// `write_config`), with `bobby` and `brian` enrolled by this test's certificates, then the
/// enrollment generated by the layer host's own generator into the config home.
fn configure(home: &Path, certs: &Path) {
    let config = config_home(home);
    write(config.join("layers/msg.shapes.ttl"), SHAPES);
    write(config.join("layers/msg.context.jsonld"), CONTEXT);
    write(
        config.join("layers/talk.toml"),
        "model = \"channel\"\nlabel = \"Talk\"\nkind = \"talk\"\nshapes = \"msg.shapes.ttl\"\ncontext = \"msg.context.jsonld\"\nshared = [\"bobby\", \"chris\"]\n",
    );
    write(
        config.join("layers/talk-bobby.toml"),
        "model = \"channel\"\nshapes = \"msg.shapes.ttl\"\ncontext = \"msg.context.jsonld\"\nentry_max = \"2KiB\"\n",
    );
    write(
        config.join("layers/notes.toml"),
        "model = \"channel\"\nshapes = \"msg.shapes.ttl\"\ncontext = \"msg.context.jsonld\"\n",
    );
    write(config.join("layers/tasks.shapes.ttl"), TASK_SHAPES);
    write(config.join("layers/tasks.context.jsonld"), TASK_CONTEXT);
    write(
        config.join("layers/tasks-bobby.toml"),
        "model = \"tuplespace\"\nlabel = \"Tasks for Bobby\"\nkind = \"task\"\nshapes = \"tasks.shapes.ttl\"\ncontext = \"tasks.context.jsonld\"\naddressed = true\n",
    );
    write(
        config.join("participants.ttl"),
        &format!(
            r#"@prefix foaf: <http://xmlns.com/foaf/0.1/> .
@prefix prov: <http://www.w3.org/ns/prov#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ik: <https://ikigai-rs.dev/ns#> .

<urn:collab:participant:bobby> a foaf:Person ; rdfs:label "Bobby" .
<urn:collab:participant:bobby-claude> a prov:SoftwareAgent ; prov:actedOnBehalfOf <urn:collab:participant:bobby> .
<urn:collab:participant:brian> a foaf:Person ; rdfs:label "Brian" .
<urn:collab:participant:hub> a prov:SoftwareAgent ; prov:actedOnBehalfOf <urn:collab:participant:brian> .
<urn:collab:participant:chris> a foaf:Person ; rdfs:label "Chris" .
<{GONK}> a ik:Machine ; rdfs:label "a machine" ; prov:actedOnBehalfOf <urn:collab:participant:brian> .
<urn:collab:participant:bobby-gonk> a ik:Machine ; prov:actedOnBehalfOf <urn:collab:participant:bobby> .
"#
        ),
    );
    write(config.join("collabs/bobby.toml"), BOBBY_TOML);
    write(config.join("collabs/chris.toml"), CHRIS_TOML);
    write(
        config.join("enrollment.toml"),
        &format!(
            "bobby = \"{}\"\nbobby-claude = [\"aa00000000000000000000000000000000000000000000000000000000000002\"]\nbrian = \"{}\"\nchris = \"aa00000000000000000000000000000000000000000000000000000000000005\"\nbobby-gonk = \"aa00000000000000000000000000000000000000000000000000000000000006\"\n",
            fingerprint(&certs.join("clients/bobby.crt")),
            fingerprint(&certs.join("clients/brian.crt"))
        ),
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

/// Start the door and report how it ENDED: `Ok((target, banner))` when it printed `serving
/// on` (the door is handed back running, killed by the caller), `Err((code, stderr))` when it
/// exited first.
fn start(
    home: &Path,
    certs: &Path,
    extra: &[&str],
) -> Result<(std::process::Child, String, String), (i32, String)> {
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
    std::thread::spawn(move || {
        let mut seen = String::new();
        let mut served = false;
        let mut lines = BufReader::new(stderr).lines().map_while(Result::ok);
        for line in lines.by_ref() {
            seen.push_str(&line);
            seen.push('\n');
            if line.contains("serving on") {
                served = true;
                break;
            }
        }
        let _ = tx.send((served, seen));
        lines.for_each(drop);
    });
    let (served, seen) = rx
        .recv_timeout(PATIENCE)
        .unwrap_or_else(|e| panic!("`{args:?}` neither served nor exited: {e}"));
    if served {
        let target = seen
            .lines()
            .find_map(|line| line.split("serving on ").nth(1))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("no address in the banner:\n{seen}"))
            .to_string();
        return Ok((child, target, seen));
    }
    let status = child.wait().expect("the door's exit status");
    Err((status.code().unwrap_or(-1), seen))
}

fn stop(mut door: std::process::Child) {
    let _ = door.kill();
    let _ = door.wait();
}

/// Ask the door `command` as `who`.
fn ask(home: &Path, certs: &Path, who: &str, target: &str, command: &str) -> String {
    let dir = certs.to_str().unwrap();
    let cert = format!("{dir}/clients/{who}.crt");
    let key = format!("{dir}/clients/{who}.key");
    ok(
        run(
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
        ),
        command,
    )
}

/// The message 0.13.0 wrote for `bobby` in `talk`, as bobby reads it through the door.
fn read_canary(home: &Path, certs: &Path, target: &str) -> String {
    let feed = ask(
        home,
        certs,
        "bobby",
        target,
        "source urn:layer:talk:feed after=0",
    );
    let entry = feed
        .lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            words.find(|w| *w == "say")?;
            words.next().map(str::to_string)
        })
        .unwrap_or_else(|| panic!("a say in the feed: {feed}"));
    ask(home, certs, "bobby", target, &format!("source {entry}"))
}

fn before_hybrid(key: &Path) -> PathBuf {
    let mut kept = key.to_path_buf().into_os_string();
    kept.push(".before-hybrid");
    PathBuf::from(kept)
}

#[test]
fn a_door_on_state_013_wrote_is_refused_then_upgraded_by_one_layers_reseal() {
    let home = scratch("upgrade");
    let certs = certs(&home);
    configure(&home, &certs);
    let state = home.join("layer-state");
    copy_tree(&fixture().join("state"), &state);
    let key = home.join("state.key");
    std::fs::copy(fixture().join("state.key"), &key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let old_key = std::fs::read(&key).unwrap();
    let (s, k) = (state.to_str().unwrap(), key.to_str().unwrap());
    let flags = ["--layers-state", s, "--layers-key", k];

    // (a) A plain start is refused, with the way out, and writes nothing to the key.
    let (code, stderr) = match start(&home, &certs, &flags) {
        Ok((door, _, banner)) => {
            stop(door);
            panic!("an X25519 key from 0.13.0 must not serve: {banner}")
        }
        Err(refused) => refused,
    };
    assert_ne!(code, 0, "{stderr}");
    for says in ["--layers-reseal", "age-keygen -pq"] {
        assert!(stderr.contains(says), "{says}: {stderr}");
    }
    assert_eq!(
        std::fs::read(&key).unwrap(),
        old_key,
        "a refusal writes nothing"
    );
    assert!(!before_hybrid(&key).exists(), "no copy kept on a refusal");

    // (b) One start with --layers-reseal upgrades the key in place and serves.
    let resealing = [&flags[..], &["--layers-reseal"][..]].concat();
    let (door, target, banner) = start(&home, &certs, &resealing)
        .unwrap_or_else(|(code, e)| panic!("--layers-reseal must serve ({code}): {e}"));
    assert!(banner.contains("age1pq1"), "a hybrid recipient: {banner}");
    let read = read_canary(&home, &certs, &target);
    assert!(read.contains(CANARY), "the entry 0.13.0 wrote: {read}");
    stop(door);
    let upgraded = std::fs::read_to_string(&key).unwrap();
    let first = upgraded
        .lines()
        .find(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .unwrap();
    assert!(first.starts_with("AGE-SECRET-KEY-PQ-1"), "hybrid first");
    assert_eq!(
        std::fs::read(before_hybrid(&key)).unwrap(),
        old_key,
        "the key as 0.13.0 left it"
    );

    // (c) A plain start after that serves the same entry.
    let (door, target, banner) = start(&home, &certs, &flags)
        .unwrap_or_else(|(code, e)| panic!("a plain start after the upgrade ({code}): {e}"));
    assert!(banner.contains("age1pq1"), "{banner}");
    let read = read_canary(&home, &certs, &target);
    assert!(read.contains(CANARY), "after the upgrade: {read}");
    stop(door);
    let _ = std::fs::remove_dir_all(&home);
}
