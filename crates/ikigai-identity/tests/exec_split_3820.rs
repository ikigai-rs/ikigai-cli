//! Ported from `ikigai-gonk`'s `tests/exec_split_3820.rs` (ledger #3820), the parts that test
//! the library: `respell_exec` is `migration::respell_grants` here. What a running server
//! admits or refuses after the switch, and `client refresh`, are gonk's and stay there.

mod common;

use std::path::PathBuf;

use common::{gonk_host, owned};
use ikigai_identity::{migration, Host};

const CAP_EXEC_READ_GIT: &str = "urn:cap:exec:read:git";
const CAP_EXEC_READ_GH: &str = "urn:cap:exec:read:gh";

fn backups(host: &Host, why: &str) -> Vec<PathBuf> {
    let mut found: Vec<_> = std::fs::read_dir(host.dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(&format!("-{why}"))
        })
        .collect();
    found.sort();
    found
}

fn write_scopes() -> Vec<String> {
    owned(&[
        "urn:cap:ledger:read:default",
        "urn:cap:ledger:write:default",
    ])
}

/// ★ A `grants.json` holding the old spellings is rewritten in place, at their positions,
/// keeping every other token and field, and backed up; what the next start runs finds nothing
/// to rewrite and makes no second backup.
#[test]
fn the_switch_rewrites_stored_grants() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    std::fs::create_dir_all(host.dir()).unwrap();
    let write = write_scopes();
    let mut alpha = vec!["urn:cap:exec:git".to_string()];
    alpha.extend(write.clone());
    alpha.push("urn:cap:exec:gh".to_string());
    let doc = serde_json::json!({
        "alpha": alpha,
        // Already holding the new spelling: the old one goes, the new one is held once.
        "both": ["urn:cap:exec:read:git", "urn:cap:exec:git"],
        // The object form keeps its other fields.
        "obj": { "scopes": ["urn:cap:exec:gh"], "note": "by hand" },
    });
    let before = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    std::fs::write(host.grants_json(), &before).unwrap();

    let (moved, backup) = migration::respell_grants(&host, 1_763_248_500_000)
        .unwrap()
        .expect("a rewrite");
    assert_eq!(moved.len(), 4);
    assert_eq!(
        (
            moved[0].grant.as_str(),
            moved[0].from.as_str(),
            moved[0].to.as_str()
        ),
        ("alpha", "urn:cap:exec:git", CAP_EXEC_READ_GIT)
    );
    assert_eq!(
        backup.file_name().unwrap().to_string_lossy(),
        "grants.json.bak-2025-11-15T231500Z-exec-split"
    );

    let stored =
        ikigai_identity::files::parse_grants(&std::fs::read_to_string(host.grants_json()).unwrap())
            .unwrap();
    let mut alpha = vec![CAP_EXEC_READ_GIT.to_string()];
    alpha.extend(write.clone());
    alpha.push(CAP_EXEC_READ_GH.to_string());
    assert_eq!(stored["alpha"], alpha, "rewritten in place");
    assert_eq!(stored["both"], [CAP_EXEC_READ_GIT]);
    assert_eq!(stored["obj"], [CAP_EXEC_READ_GH]);
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(host.grants_json()).unwrap()).unwrap();
    assert_eq!(doc["obj"]["note"], "by hand");
    let found = backups(&host, "exec-split");
    assert_eq!(found, [backup], "one backup");
    assert_eq!(
        std::fs::read_to_string(&found[0]).unwrap(),
        before,
        "the backup is the file as it was"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [host.grants_json(), found[0].clone()] {
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", file.display());
        }
    }

    // What the next start runs finds nothing to rewrite and makes no second backup.
    assert_eq!(migration::respell_grants(&host, 1).unwrap(), None);
    assert_eq!(backups(&host, "exec-split").len(), 1);
}

/// ★ A second `respell_grants` writes nothing: the file's bytes and modification time, and
/// the directory's listing, are as the first left them (ledger #5515).
#[test]
fn a_second_respelling_writes_nothing_by_bytes_and_mtime() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    std::fs::create_dir_all(host.dir()).unwrap();
    std::fs::write(
        host.grants_json(),
        serde_json::json!({ "a": ["urn:cap:exec:git"] }).to_string(),
    )
    .unwrap();
    assert!(migration::respell_grants(&host, 0).unwrap().is_some());
    let listing = |host: &Host| {
        let mut names: Vec<_> = std::fs::read_dir(host.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let bytes = std::fs::read(host.grants_json()).unwrap();
    let modified = std::fs::metadata(host.grants_json())
        .unwrap()
        .modified()
        .unwrap();
    let files = listing(&host);
    // A coarse clock would hide a rewrite in the same tick; wait one out.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(migration::respell_grants(&host, 2_000).unwrap(), None);
    assert_eq!(std::fs::read(host.grants_json()).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(host.grants_json())
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
    assert_eq!(listing(&host), files);
}

/// `respell_grants` on a file with nothing to rewrite, or no file, touches nothing.
#[test]
fn nothing_to_rewrite_writes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    assert_eq!(migration::respell_grants(&host, 0).unwrap(), None);
    std::fs::create_dir_all(host.dir()).unwrap();
    let text = serde_json::json!({ "r": [CAP_EXEC_READ_GIT] }).to_string();
    std::fs::write(host.grants_json(), &text).unwrap();
    assert_eq!(migration::respell_grants(&host, 0).unwrap(), None);
    assert_eq!(std::fs::read_to_string(host.grants_json()).unwrap(), text);
    assert!(backups(&host, "exec-split").is_empty());
}
