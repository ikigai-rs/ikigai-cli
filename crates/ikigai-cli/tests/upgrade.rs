//! Upgrading from 0.7.0, when RocksDB was in every build, to 0.8.0, where it is the opt-in
//! `rocksdb` feature (ledger #5133's design, its section on upgrades; ledger #5146).
//!
//! Every test starts from a COPY of `tests/fixtures/browse-store-0.7.0/`: a browse store the
//! released 0.7.0 binary wrote (`make.sh` beside it says how, and regenerates it), and the
//! one-file repository `demo/` it browsed. The fixture itself is never opened in place.
//!
//! - A default build (no `rocksdb`) refuses the store: exit 2, one `ikigai: browse.store`
//!   line ending with the reinstall command, and every file name and SHA-256 in the store
//!   directory the same afterwards. It runs in the ordinary test job on default features.
//! - A `rocksdb` build opens the store and reads back the annotation 0.7.0 wrote. 0.8.0
//!   migrates nothing: the `IDENTITY` is unchanged, and the only files an open writes or
//!   removes are of the kinds RocksDB manages itself (see
//!   `only_rocksdb_bookkeeping_changed`). It runs in CI's all-features job.
//! - Downgrade then re-upgrade, across both: the `rocksdb` build opens the store, a default
//!   build refuses it and touches nothing, and the `rocksdb` build opens it again. One test
//!   binary has one feature set, so the store as the `rocksdb` build LEFT it is committed too
//!   (`tests/fixtures/browse-store-0.7.0-reopened-0.8.0/`, written by `make.sh reopen`): the
//!   default half refuses that committed state and leaves it untouched, and the `rocksdb`
//!   half opens it again and still reads. By hand (not in CI, which has no 0.7.0 binary),
//!   the released 0.7.0 binary also reads the annotation back from that reopened state.
#![cfg(all(feature = "embedded", unix))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use sha2::{Digest, Sha256};

/// The annotation `make.sh` wrote with 0.7.0, and its body.
#[cfg(feature = "rocksdb")]
const ANNOTATION: &str = "urn:iki:annotation:fixture-070";
#[cfg(feature = "rocksdb")]
const BODY: &str = "written-by-0.7.0";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A scratch directory holding an empty `home/`, a config home `config/` whose
/// `config.toml` names `demo/` as the browse root and `browse-store/` as the store, and
/// copies of the fixture's `demo/` and of the store `store` (a directory under fixtures).
fn scratch(test: &str, store: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iki-upgrade-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    std::fs::create_dir_all(dir.join("config")).unwrap();
    copy_tree(
        &fixtures().join("browse-store-0.7.0/demo"),
        &dir.join("demo"),
    );
    copy_tree(&fixtures().join(store), &dir.join("browse-store"));
    std::fs::write(
        dir.join("config/config.toml"),
        format!(
            "browse.root = \"{}\"\nbrowse.store = \"{}\"\n",
            dir.join("demo").display(),
            dir.join("browse-store").display()
        ),
    )
    .unwrap();
    dir
}

fn run(dir: &Path, command: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ikigai"))
        .arg("--config-home")
        .arg(dir.join("config"))
        .args(["--quiet", "-c", command])
        .env("HOME", dir.join("home"))
        .env("XDG_CONFIG_HOME", dir.join("decoy"))
        .env_remove("IKIGAI_FILES")
        .env_remove("IKIGAI_GRANTS")
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("the binary under test runs")
}

/// Every file under `dir` (recursively), by relative name, with the SHA-256 of its bytes.
fn digest(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let name = path.strip_prefix(root).unwrap().display().to_string();
                let sum = Sha256::digest(std::fs::read(&path).unwrap());
                out.insert(
                    name,
                    sum.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// The reinstall line the default binary under test prints: its own features plus `rocksdb`.
#[cfg(not(feature = "rocksdb"))]
fn reinstall_line() -> String {
    let defaults = cfg!(feature = "ipc");
    let mut features: Vec<&str> = Vec::new();
    if !defaults {
        features.push("embedded");
    }
    if cfg!(feature = "quic") {
        features.push("quic");
    }
    if cfg!(feature = "web") {
        features.push("web");
    }
    features.push("rocksdb");
    let mut line = "Reinstall with: cargo install --locked ikigai-cli".to_string();
    if !defaults {
        line.push_str(" --no-default-features");
    }
    line.push_str(" --features ");
    line.push_str(&features.join(","));
    line
}

/// A default build on a store `store`: exit 2 (not a panic's 101), one line naming the store
/// and ending with the reinstall command, nothing on stdout, and every file the same.
#[cfg(not(feature = "rocksdb"))]
fn refuses_and_touches_nothing(test: &str, store: &str) {
    let dir = scratch(test, store);
    let path = dir.join("browse-store");
    let before = digest(&path);
    assert!(
        before.contains_key("CURRENT"),
        "the fixture has a store: {before:?}"
    );
    let out = run(&dir, "source urn:kernel:threads");
    let text = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!text.contains("panicked at"), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "one line: {text}");
    assert!(
        lines[0].starts_with(&format!(
            "ikigai: browse.store `{}` needs RocksDB",
            path.display()
        )),
        "{text}"
    );
    assert!(lines[0].ends_with(&reinstall_line()), "{text}");
    assert!(out.stdout.is_empty(), "nothing ran: {out:?}");
    assert_eq!(digest(&path), before, "the store directory changed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Test 1 of the design's upgrade list: a default build refuses the store 0.7.0 wrote, and
/// touches nothing in it.
#[cfg(not(feature = "rocksdb"))]
#[test]
fn a_default_build_refuses_a_browse_store_0_7_0_wrote() {
    refuses_and_touches_nothing("refuse-070", "browse-store-0.7.0/browse-store");
}

/// The downgrade step: after a `rocksdb` build has opened the 0.7.0 store (the committed
/// state it leaves), a default build still refuses it and touches nothing.
#[cfg(not(feature = "rocksdb"))]
#[test]
fn a_default_build_refuses_the_store_after_a_rocksdb_build_reopened_it() {
    refuses_and_touches_nothing("refuse-reopened", "browse-store-0.7.0-reopened-0.8.0");
}

/// Read the annotation 0.7.0 wrote back through the browse family (the file's annotation
/// listing, which carries the id, the target and the body), and return the store's digest
/// after the run.
#[cfg(feature = "rocksdb")]
fn reads_the_annotation(dir: &Path) -> BTreeMap<String, String> {
    let out = run(dir, "source urn:repo:demo:annotations");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("panicked at"),
        "{out:?}"
    );
    assert!(
        text.contains(ANNOTATION),
        "the annotation 0.7.0 wrote: {text}"
    );
    assert!(text.contains(BODY), "its body: {text}");
    assert!(
        text.contains("urn:repo:demo:file:a.rs"),
        "its target: {text}"
    );
    digest(&dir.join("browse-store"))
}

/// What an open by a `rocksdb` build does to a store: 0.8.0 migrates nothing, so the store's
/// `IDENTITY` is the one 0.7.0 wrote and every file that was added, changed or removed is of a
/// kind RocksDB itself manages. On every open, by any version, 0.7.0 included, RocksDB replays
/// and flushes its write-ahead log into new sorted tables, may compact older tables into
/// one, and writes a new manifest, options file, info log and `CURRENT`; the host loads its
/// bundled vocabulary on each start, which is most of those bytes. Measured on the fixture:
/// the first open by 0.8.0 kept 0.7.0's one table and added eleven; a second open compacted
/// some of them. The data surviving is what `reads_the_annotation` shows.
#[cfg(feature = "rocksdb")]
fn only_rocksdb_bookkeeping_changed(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) {
    assert_eq!(
        after.get("IDENTITY"),
        before.get("IDENTITY"),
        "IDENTITY changed"
    );
    let names = before.keys().chain(after.keys());
    for name in names.filter(|n| before.get(*n) != after.get(*n)) {
        let rocksdb_own = name == "CURRENT"
            || name == "LOCK"
            || name.starts_with("LOG")
            || name.starts_with("OPTIONS-")
            || name.starts_with("MANIFEST-")
            || name.ends_with(".log")
            || name.ends_with(".sst");
        assert!(rocksdb_own, "an open wrote or removed {name}: {after:?}");
    }
}

/// Test 2 of the design's upgrade list: a `rocksdb` build opens the store 0.7.0 wrote and
/// reads its annotation back, and changes only RocksDB's bookkeeping.
#[cfg(feature = "rocksdb")]
#[test]
fn a_rocksdb_build_reopens_the_store_0_7_0_wrote() {
    let dir = scratch("reopen-070", "browse-store-0.7.0/browse-store");
    let before = digest(&dir.join("browse-store"));
    assert!(before.keys().any(|n| n.ends_with(".sst")), "{before:?}");
    let after = reads_the_annotation(&dir);
    only_rocksdb_bookkeeping_changed(&before, &after);
    // 0.7.0's data file must survive the open byte for byte: an open that rewrote the data,
    // rather than only adding logs and a manifest, fails here.
    assert!(before.contains_key("000010.sst"), "{before:?}");
    assert_eq!(
        after.get("000010.sst"),
        before.get("000010.sst"),
        "the open rewrote or removed 0.7.0's 000010.sst"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The re-upgrade step: the store as a `rocksdb` build left it (the committed reopened
/// state, which `a_default_build_refuses_the_store_after_a_rocksdb_build_reopened_it` shows a
/// default build refuses without touching) opens again and still reads.
#[cfg(feature = "rocksdb")]
#[test]
fn a_rocksdb_build_reopens_the_store_after_a_default_build_refused_it() {
    let dir = scratch("reopen-again", "browse-store-0.7.0-reopened-0.8.0");
    let before = digest(&dir.join("browse-store"));
    let after = reads_the_annotation(&dir);
    only_rocksdb_bookkeeping_changed(&before, &after);
    let _ = std::fs::remove_dir_all(&dir);
}
