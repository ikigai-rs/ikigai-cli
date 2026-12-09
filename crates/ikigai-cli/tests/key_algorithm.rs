//! `ikigai cert generate --key-algorithm` through the REAL binary (ledger #4709): the default
//! is P-256, a refused value writes nothing, and a P-384 client is enrolled beside an old P-256
//! one for the SAME principal, then the old one is removed.
#![cfg(all(feature = "embedded", feature = "quic", unix))]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

struct Door(Child);
impl Drop for Door {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn scratch(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iki-ka-{}-{case}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(config_home(&dir)).unwrap();
    // The door refuses authority from anything group- or world-writable, so the test sets its
    // own modes rather than depend on the umask it runs under.
    for d in [dir.clone(), dir.join("config"), config_home(&dir)] {
        private(&d, 0o700);
    }
    dir
}
fn private(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}
fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    private(path, 0o600);
}
fn config_home(home: &Path) -> PathBuf {
    home.join("config").join("ikigai")
}
fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ikigai"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("IKIGAI_FILES", home.join("files"))
        .env_remove("IKIGAI_CLIENTS")
        .env_remove("IKIGAI_GRANTS")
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

/// The (curve OID, signature OID) of the certificate at `path`.
fn key_of(path: &Path) -> (String, String) {
    use x509_parser::prelude::*;
    let pem = std::fs::read_to_string(path).unwrap();
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let (_, cert) = X509Certificate::from_der(&der).unwrap();
    let curve = cert
        .public_key()
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .unwrap()
        .to_id_string();
    (curve, cert.signature_algorithm.algorithm.to_id_string())
}
const P256: (&str, &str) = ("1.2.840.10045.3.1.7", "1.2.840.10045.4.3.2");
const P384: (&str, &str) = ("1.3.132.0.34", "1.2.840.10045.4.3.3");
fn is(path: &Path, want: (&str, &str)) -> bool {
    let (c, s) = key_of(path);
    (c.as_str(), s.as_str()) == want
}

#[test]
fn the_flagless_command_writes_p256_and_the_flag_chooses_p384() {
    let home = scratch("gen");
    let (d1, d2, d3) = (home.join("a"), home.join("b"), home.join("c"));
    ok(
        run(&home, &["cert", "generate", "--dir", d1.to_str().unwrap()]),
        "default",
    );
    ok(
        run(
            &home,
            &[
                "cert",
                "generate",
                "--dir",
                d2.to_str().unwrap(),
                "--key-algorithm",
                "ecdsa-p256",
            ],
        ),
        "p256",
    );
    ok(
        run(
            &home,
            &[
                "cert",
                "generate",
                "--key-algorithm",
                "ecdsa-p384",
                "--dir",
                d3.to_str().unwrap(),
            ],
        ),
        "p384",
    );
    for name in ["server.crt", "client.crt"] {
        assert!(is(&d1.join(name), P256), "flag-less {name}");
        assert!(is(&d2.join(name), P256), "explicit p256 {name}");
        assert!(is(&d3.join(name), P384), "p384 {name}");
    }
    use std::os::unix::fs::PermissionsExt;
    for dir in [&d1, &d3] {
        for name in ["server.crt", "server.key", "client.crt", "client.key"] {
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
    }
    let _ = std::fs::remove_dir_all(&home);
}

/// The refusal of another value: a usage error, so exit 2 with the `ikigai:` line FIRST, naming
/// both accepted values, and the usage text after it (as every usage error prints it).
fn assert_refused(out: &Output, what: &str) {
    assert_eq!(out.status.code(), Some(2), "{what}: a usage error exits 2");
    let err = String::from_utf8_lossy(&out.stderr);
    let first = err.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        "ikigai: unknown key algorithm \"rsa\": the accepted values are `ecdsa-p256` and `ecdsa-p384`",
        "{what}: the first stderr line"
    );
    assert!(err.contains("usage:"), "{what}: the usage text follows");
}

#[test]
fn another_value_is_refused_before_anything_is_written() {
    let home = scratch("bad");
    let dir = home.join("x");
    let d = dir.to_str().unwrap();
    let out = run(
        &home,
        &["cert", "generate", "--dir", d, "--key-algorithm", "rsa"],
    );
    assert_refused(&out, "cert generate");
    assert!(!dir.exists(), "nothing was written, not even the directory");

    let out = run(
        &home,
        &[
            "cert",
            "add-client",
            "alice",
            "--cert-dir",
            d,
            "--key-algorithm",
            "rsa",
        ],
    );
    assert_refused(&out, "cert add-client");
    assert!(!dir.exists(), "add-client wrote nothing either");
    let _ = std::fs::remove_dir_all(&home);
}

fn serve(home: &Path, certs: &Path) -> (Door, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ikigai"))
        .args([
            "serve",
            "quic://127.0.0.1:0",
            "--name",
            "ka",
            "--cert-dir",
            certs.to_str().unwrap(),
        ])
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("IKIGAI_FILES", home.join("files"))
        .env_remove("IKIGAI_CLIENTS")
        .env_remove("IKIGAI_GRANTS")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = BufReader::new(stderr).lines().map_while(Result::ok);
        let mut seen = String::new();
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
    let seen = rx.recv_timeout(Duration::from_secs(90)).expect("a banner");
    let target = seen
        .lines()
        .find_map(|l| l.split("serving on ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .expect("an address")
        .to_string();
    (door, target)
}

fn ask_as(home: &Path, certs: &Path, name: &str, target: &str) -> Output {
    let d = certs.to_str().unwrap();
    let args = [
        "--cert-dir",
        d,
        "--client-cert",
        &format!("{d}/clients/{name}.crt"),
        "--client-key",
        &format!("{d}/clients/{name}.key"),
        "--connect",
        target,
        "--plain",
        "-c",
        "source urn:host:identity",
    ];
    let mut last = None;
    for _ in 0..40 {
        let out = run(home, &args);
        if out.status.success() || !String::from_utf8_lossy(&out.stderr).contains("connect") {
            return out;
        }
        last = Some(out);
        std::thread::sleep(Duration::from_millis(100));
    }
    last.unwrap()
}

fn principal_of(out: &Output) -> Option<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("principal "))
        .map(str::to_string)
}

fn fingerprint(cert: &Path) -> String {
    ikigai_quic::fingerprint_of_pem(&std::fs::read_to_string(cert).unwrap()).unwrap()
}

/// Both pairings through the binary's own door: a P-384 door, a P-256 and a P-384 client for
/// one principal, the old retired by editing `clients.json`; and a P-384 stranger is refused
/// exactly as a P-256 stranger is.
#[test]
fn a_p384_identity_is_enrolled_beside_the_old_one_for_the_same_principal() {
    let home = scratch("overlap");
    let certs = home.join("certs");
    let d = certs.to_str().unwrap();
    // A P-384 door, so the real binary's server handshake is exercised with that key.
    ok(
        run(
            &home,
            &[
                "cert",
                "generate",
                "--dir",
                d,
                "--key-algorithm",
                "ecdsa-p384",
            ],
        ),
        "generate",
    );
    ok(
        run(&home, &["cert", "add-client", "old", "--cert-dir", d]),
        "old",
    );
    ok(
        run(
            &home,
            &[
                "cert",
                "add-client",
                "new",
                "--cert-dir",
                d,
                "--key-algorithm",
                "ecdsa-p384",
            ],
        ),
        "new",
    );
    ok(
        run(
            &home,
            &["cert", "add-client", "stranger256", "--cert-dir", d],
        ),
        "s256",
    );
    ok(
        run(
            &home,
            &[
                "cert",
                "add-client",
                "stranger384",
                "--cert-dir",
                d,
                "--key-algorithm",
                "ecdsa-p384",
            ],
        ),
        "s384",
    );
    assert!(is(&certs.join("clients/old.crt"), P256));
    assert!(is(&certs.join("clients/new.crt"), P384));
    assert!(is(&certs.join("server.crt"), P384));

    let (old, new) = (
        fingerprint(&certs.join("clients/old.crt")),
        fingerprint(&certs.join("clients/new.crt")),
    );
    write_private(
        &config_home(&home).join("grants.json"),
        r#"{"reader": ["urn:cap:space:read"]}"#,
    );
    let enroll = |entries: &str| {
        write_private(
            &config_home(&home).join("clients.json"),
            &format!(r#"{{"clients": {{{entries}}}}}"#),
        );
    };
    let entry = |fp: &str| {
        format!(r#""{fp}": {{"grant": "reader", "principal": "urn:collab:participant:alice"}}"#)
    };
    enroll(&format!("{},{}", entry(&old), entry(&new)));
    let (_door, target) = serve(&home, &certs);

    let want = Some("urn:collab:participant:alice".to_string());
    assert_eq!(principal_of(&ask_as(&home, &certs, "old", &target)), want);
    assert_eq!(principal_of(&ask_as(&home, &certs, "new", &target)), want);

    // The same refusal for a stranger of either key.
    let refusal = |name: &str| {
        let out = ask_as(&home, &certs, name, &target);
        assert!(!out.status.success(), "{name} must be refused");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (c256, t256) = refusal("stranger256");
    let (c384, t384) = refusal("stranger384");
    assert_eq!(c256, c384, "same exit");
    assert_eq!(t256, t384, "same refusal text");

    // Retire the old identity: only the new one connects.
    enroll(&entry(&new));
    let out = ask_as(&home, &certs, "old", &target);
    assert!(!out.status.success(), "the old identity is retired");
    assert_eq!(
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string()
        ),
        (c256, t256),
        "the retired identity gets exactly the refusal an unenrolled client gets"
    );
    assert_eq!(principal_of(&ask_as(&home, &certs, "new", &target)), want);
    let _ = std::fs::remove_dir_all(&home);
}
