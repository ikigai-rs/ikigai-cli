//! What a build says when the config home asks for a durable store (ledger #5133, #5146).
//!
//! Since 0.8.0 RocksDB is the opt-in `rocksdb` feature (`store` implies it). So:
//!
//! - a `browse.root` in a build without `rocksdb` stops the start: exit 2, one `ikigai:` line
//!   naming the store and the exact reinstall command, and nothing in the store directory is
//!   opened or created;
//! - `store = true` in a build without `store` is said once on stderr and the run carries on
//!   (before 0.8.0 it was silently ignored);
//! - a build WITH RocksDB, started in a `HOME` that has no `~/.ikigai` and no `~/.config`,
//!   creates the store directory and its parents instead of aborting with RocksDB's
//!   `While mkdir if missing`.
//!
//! Which tests compile depends on the features: the ordinary test job on default features
//! runs the refusal and the warning; CI's all-features job runs the `rocksdb` and `store`
//! halves.
#![cfg(all(feature = "embedded", unix))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A scratch directory holding an EMPTY `home/` (no `~/.ikigai`, no `~/.config`), a config
/// home `config/` outside it, and a one-directory browse root `repos/demo`.
fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iki-durable-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::create_dir_all(dir.join("repos/demo")).unwrap();
    std::fs::write(dir.join("repos/demo/README"), "demo\n").unwrap();
    dir
}

/// Run `ikigai [extra] -c <command>` with `config` as `config.toml`.
fn run(dir: &Path, config: &str, extra: &[&str], command: &str) -> Output {
    std::fs::write(dir.join("config/config.toml"), config).unwrap();
    Command::new(env!("CARGO_BIN_EXE_ikigai"))
        .arg("--config-home")
        .arg(dir.join("config"))
        .args(extra)
        .args(["-c", command])
        .env("HOME", dir.join("home"))
        .env("XDG_CONFIG_HOME", dir.join("decoy"))
        .env_remove("IKIGAI_FILES")
        .env_remove("IKIGAI_GRANTS")
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("the binary under test runs")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The `--features` list the binary under test would print for its own reinstall line, plus
/// `extra`: the features this test was compiled with, which are the binary's.
#[cfg(any(not(feature = "rocksdb"), not(feature = "store")))]
fn reinstall_line(extra: &str) -> String {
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
    if cfg!(feature = "rocksdb") && extra != "store" {
        features.push("rocksdb");
    }
    features.push(extra);
    let mut line = "Reinstall with: cargo install --locked ikigai-cli".to_string();
    if !defaults {
        line.push_str(" --no-default-features");
    }
    line.push_str(" --features ");
    line.push_str(&features.join(","));
    line
}

/// A build without RocksDB refuses a configured browse archive: exit 2 (not a panic's 101),
/// one plain line naming the store and the reinstall command, and nothing in the store's
/// directory, or the data home above it, is created. With `--quiet` too.
#[cfg(not(feature = "rocksdb"))]
#[test]
fn a_build_without_rocksdb_refuses_browse_root_and_touches_nothing() {
    let dir = scratch("refuse");
    let store = dir.join("home/.ikigai/browse-store");
    let config = format!("browse.root = \"{}\"\n", dir.join("repos/demo").display());
    for extra in [&[][..], &["--quiet"][..]] {
        let out = run(&dir, &config, extra, "source urn:kernel:threads");
        let text = stderr(&out);
        assert_eq!(out.status.code(), Some(2), "{extra:?}: {out:?}");
        assert!(!text.contains("panicked at"), "{text}");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "one line: {text}");
        let line = lines[0];
        assert!(
            line.starts_with(&format!(
                "ikigai: browse.store `{}` needs RocksDB, and this build does not have it;",
                store.display()
            )),
            "{line}"
        );
        assert!(
            line.ends_with(&reinstall_line("rocksdb")),
            "ends with `{}`: {line}",
            reinstall_line("rocksdb")
        );
        assert!(!store.exists(), "the store directory was created");
        assert!(out.stdout.is_empty(), "nothing ran: {out:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// …and a store directory that already exists (as 0.7.0 left it) is not opened or changed:
/// every file name and byte is the same after the refusal.
#[cfg(not(feature = "rocksdb"))]
#[test]
fn a_build_without_rocksdb_leaves_an_existing_browse_store_alone() {
    let dir = scratch("existing");
    let store = dir.join("browse-store");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("CURRENT"), "MANIFEST-000005\n").unwrap();
    std::fs::write(store.join("IDENTITY"), "an identity\n").unwrap();
    let before = listing(&store);
    let config = format!(
        "browse.root = \"{}\"\nbrowse.store = \"{}\"\n",
        dir.join("repos/demo").display(),
        store.display()
    );
    let out = run(&dir, &config, &[], "source urn:kernel:threads");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        stderr(&out).starts_with(&format!("ikigai: browse.store `{}`", store.display())),
        "{out:?}"
    );
    assert_eq!(listing(&store), before, "the store directory changed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every file under `dir`, by name, with its bytes.
#[cfg(not(feature = "rocksdb"))]
fn listing(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

/// A build WITH RocksDB, started in a `HOME` that has no `~/.ikigai` and no config home of
/// its own, creates the default store and its parents and runs. Before, RocksDB made only the
/// last component, and the start aborted with `IO error: … While mkdir if missing`.
#[cfg(feature = "rocksdb")]
#[test]
fn a_browse_store_under_a_missing_data_home_is_created() {
    let dir = scratch("create");
    assert!(!dir.join("home/.ikigai").exists());
    assert!(!dir.join("home/.config").exists());
    let config = format!("browse.root = \"{}\"\n", dir.join("repos/demo").display());
    let out = run(&dir, &config, &["--quiet"], "source urn:kernel:threads");
    let text = stderr(&out);
    assert!(out.status.success(), "{out:?}");
    assert!(!text.contains("mkdir"), "{text}");
    assert!(!text.contains("panicked at"), "{text}");
    assert!(
        dir.join("home/.ikigai/browse-store/CURRENT").is_file(),
        "the store was created and opened"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `store = true` in a build without `store` is said once and the run carries on: exit 0,
/// exactly one stderr line naming the dataset and the reinstall command, the dataset not
/// created. Printed under `--quiet` too: it is about a missing function, not chatter.
#[cfg(not(feature = "store"))]
#[test]
fn store_true_without_the_store_feature_says_so_once() {
    let dir = scratch("store-warn");
    let dataset = dir.join("home/.ikigai/store");
    for extra in [&[][..], &["--quiet"][..]] {
        let out = run(&dir, "store = true\n", extra, "source urn:kernel:threads");
        let text = stderr(&out);
        assert!(out.status.success(), "{extra:?}: {out:?}");
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("ikigai: store = true"))
            .collect();
        assert_eq!(lines.len(), 1, "{extra:?}: {text}");
        let line = lines[0];
        assert!(
            line.contains(&format!(
                "the dataset at `{}` was not opened",
                dataset.display()
            )),
            "{line}"
        );
        assert!(
            line.ends_with(&reinstall_line("store")),
            "ends with `{}`: {line}",
            reinstall_line("store")
        );
        assert!(!dataset.exists(), "the dataset was created");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// …and a `store` build opens it, under a data home that did not exist, saying nothing about
/// a missing store.
#[cfg(feature = "store")]
#[test]
fn store_true_with_the_store_feature_opens_and_says_nothing() {
    let dir = scratch("store-open");
    let out = run(
        &dir,
        "store = true\n",
        &["--quiet"],
        "source urn:iki:ledger:ledgers",
    );
    let text = stderr(&out);
    assert!(out.status.success(), "{out:?}");
    assert!(!text.contains("ikigai: store = true"), "{text}");
    assert!(!text.contains("panicked at"), "{text}");
    assert!(dir.join("home/.ikigai/store/CURRENT").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `serve --http … --routes` builds the full local root without `arm_local_root`, so it makes
/// the same check: exit 2, one `ikigai: browse.store` line, no panic, nothing created.
#[cfg(all(not(feature = "rocksdb"), feature = "web"))]
#[test]
fn serve_http_routes_without_rocksdb_refuses_browse_root() {
    let dir = scratch("routes");
    let store = dir.join("home/.ikigai/browse-store");
    let routes = dir.join("routes.ttl");
    std::fs::write(&routes, "").unwrap();
    std::fs::write(
        dir.join("config/config.toml"),
        format!("browse.root = \"{}\"\n", dir.join("repos/demo").display()),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ikigai"))
        .arg("--config-home")
        .arg(dir.join("config"))
        .args(["serve", "--http", "127.0.0.1:0", "--routes"])
        .arg(format!("urn:file:{}", routes.display()))
        .env("HOME", dir.join("home"))
        .env("XDG_CONFIG_HOME", dir.join("decoy"))
        .env_remove("IKIGAI_FILES")
        .env_remove("IKIGAI_GRANTS")
        .current_dir(&dir)
        .stdin(Stdio::null())
        .output()
        .expect("the binary under test runs");
    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!text.contains("panicked at"), "{text}");
    // `serve` prints its own posture lines first; the refusal is the one browse.store line.
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("ikigai: browse.store"))
        .collect();
    assert_eq!(lines.len(), 1, "one refusal line: {text}");
    assert!(
        lines[0].starts_with(&format!(
            "ikigai: browse.store `{}` needs RocksDB",
            store.display()
        )),
        "{text}"
    );
    assert!(!store.exists(), "the store directory was created");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store path that cannot be created (a parent is a regular file, so this holds even as
/// root) stops the start: exit 2, one line, no panic.
#[cfg(feature = "rocksdb")]
#[test]
fn an_uncreatable_browse_store_is_refused_in_one_line() {
    let dir = scratch("uncreatable");
    std::fs::write(dir.join("afile"), "not a directory\n").unwrap();
    let store = dir.join("afile/store");
    let config = format!(
        "browse.root = \"{}\"\nbrowse.store = \"{}\"\n",
        dir.join("repos/demo").display(),
        store.display()
    );
    let out = run(&dir, &config, &["--quiet"], "source urn:kernel:threads");
    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!text.contains("panicked at"), "{text}");
    assert_eq!(text.lines().count(), 1, "one line: {text}");
    assert!(
        text.starts_with(&format!(
            "ikigai: browse.store `{}` does not exist and cannot be created",
            store.display()
        )),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
