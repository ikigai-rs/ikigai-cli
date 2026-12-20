//! A default build has no C++ in it (ledger #5133, #5146): `oxrocksdb-sys` is not in
//! `ikigai-cli`'s normal or build dependency graph on the default features, nor with
//! `--features quic,web`, the install most docs name.
//!
//! RocksDB is the opt-in `rocksdb` feature (`store` implies it). A dependency that later turns
//! `oxigraph/rocksdb` on (`ikigai-browse/migrate`, say) fails here, in the PR that adds it.
//! The check reads the graph with `cargo tree`, so it is the same whatever features THIS test
//! was compiled with; it runs in the ordinary test job and in the all-features job alike.
//!
//! cargo answers a package that is not in the graph with a failing status and "did not match
//! any packages". Any other failure (a lock that is out of date, a registry it cannot read) is
//! a failure here, never "absent".

use std::path::Path;
use std::process::Command;

/// `cargo tree -p ikigai-cli [--features …] -e normal,build -i oxrocksdb-sys`, at the
/// workspace root: `Ok(())` when it names no package, else what it printed.
fn rocksdb_in_graph(features: Option<&str>) -> Result<(), String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut command = Command::new(cargo);
    command
        .current_dir(&root)
        .args(["tree", "--locked", "-p", "ikigai-cli"]);
    if let Some(features) = features {
        command.args(["--features", features]);
    }
    command.args(["-e", "normal,build", "-i", "oxrocksdb-sys"]);
    let out = command.output().expect("cargo runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() && stdout.trim().is_empty() {
        return Ok(());
    }
    if !out.status.success() && stderr.contains("did not match any packages") {
        return Ok(());
    }
    Err(format!(
        "cargo tree -i oxrocksdb-sys ({}): status {}\n{stdout}\n{stderr}",
        features.unwrap_or("default features"),
        out.status
    ))
}

#[test]
fn the_default_build_has_no_rocksdb() {
    rocksdb_in_graph(None).unwrap();
}

#[test]
fn a_quic_web_build_has_no_rocksdb() {
    rocksdb_in_graph(Some("quic,web")).unwrap();
}

/// The check can see RocksDB when it is there: `--features rocksdb` brings it back, so an
/// empty answer above is about the graph, not a command that answers nothing.
#[test]
fn the_rocksdb_feature_brings_it_back() {
    assert!(rocksdb_in_graph(Some("rocksdb")).is_err());
    assert!(rocksdb_in_graph(Some("store")).is_err());
}
