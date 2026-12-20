//! Which durable stores THIS build can open, and what a host says when its configuration
//! asks for one it cannot (ledger #5133, #5146).
//!
//! Since 0.8.0 RocksDB is a feature, `rocksdb`, off by default and implied by `store`. Two
//! settings in the config home need it:
//!
//! * **`browse.root`** (the browse archive). In a build without `rocksdb`,
//!   [`arm_browse_store`] refuses: the host must stop at startup rather than run with an
//!   archive that forgets. Nothing in the store directory is opened, read or changed. In a
//!   build with it, [`arm_browse_store`] creates the store directory and its missing parents
//!   first, because RocksDB creates only the last component and a missing `~/.ikigai` used
//!   to abort the start with `IO error: … While mkdir if missing`.
//! * **`store = true`** (the durable store and the ledger). In a build without `store`,
//!   [`unbuilt_store_switch`] names the dataset that was not opened, so the host can say so
//!   once. The ledger is bound by nothing else, so this is a warning, not a refusal.
//!
//! Both act on configuration only, never on a scan of the disk: an unconfigured leftover
//! directory is not opened by any build, and is used again after a reinstall.
//!
//! The words are the binary's to choose (it knows its own reinstall command); this module
//! only says what was found.

use std::path::{Path, PathBuf};

/// Whether this build links RocksDB (the `rocksdb` feature, or `store`, which implies it).
pub const ROCKSDB: bool = cfg!(feature = "rocksdb");

/// Whether this build has the durable store and the ledger (the `store` feature).
pub const STORE: bool = cfg!(feature = "store");

/// Why a browse archive that applies to this instance cannot be used, so the start stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowseRefusal {
    /// `browse.root` applies to this instance and the build has no RocksDB. `store` is the
    /// configured (or default) `browse.store` directory, which was not touched.
    NeedsRocksdb {
        /// The `browse.store` directory.
        store: PathBuf,
    },
    /// The `browse.store` directory does not exist and could not be created.
    Uncreatable {
        /// The `browse.store` directory.
        store: PathBuf,
        /// The operating system's reason.
        reason: String,
    },
}

/// Check, before the first kernel is built, that the browse archive this instance is
/// configured for can be opened by this build, and create its directory when it can.
///
/// `Ok(())` when no `browse.root` applies to this instance (nothing to open), or when the
/// build has RocksDB and the store directory exists or was just created. A refusal is for
/// the binary to print and exit on; see the module note.
///
/// # Panics
///
/// On the misconfigurations `browse` already refuses loud: mixed scoped and unscoped
/// `browse.root` lines, a `browse.store` with a `~` that cannot be expanded, or no home to
/// put the default store in.
pub fn arm_browse_store() -> Result<(), BrowseRefusal> {
    let Some(store) = crate::browse::configured_store() else {
        return Ok(());
    };
    if !ROCKSDB {
        return Err(BrowseRefusal::NeedsRocksdb { store });
    }
    create_store_dir(&store).map_err(|reason| BrowseRefusal::Uncreatable { store, reason })
}

/// Create `dir` and every missing parent. RocksDB's `create_if_missing` makes the last
/// component only, so a store under a data home that does not exist yet (a new account, a
/// scratch `HOME`) failed with `While mkdir if missing` instead of starting.
pub(crate) fn create_store_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())
}

/// The dataset directory a `store = true` switch names for this instance, when the switch
/// is on and this build has no `store` feature to open it with. `None` when the build has
/// the feature, or the switch is off or does not name this instance.
///
/// The directory is not created, opened or read: only `store.toml`'s `path` is, to name it.
///
/// # Panics
///
/// On the misconfigurations a `store` build refuses as well: a `store` value that is neither
/// `true` nor `false`, or scoped and unscoped switches in one file.
pub fn unbuilt_store_switch() -> Option<PathBuf> {
    if STORE {
        return None;
    }
    let instance = crate::instance_name();
    let on = enabled_in(
        crate::config::get(&format!("{instance}.store")),
        crate::config::get("store"),
        &crate::config::scoping_instances("store"),
    );
    if !on {
        return None;
    }
    let data = ikigai_core::config::data_home()?;
    Some(match crate::config::config_home() {
        Some(home) => dataset_path_in(&home, &data, instance),
        None => data.join("store"),
    })
}

/// Where `ikigai-store` would put the dataset: the last `path` in `store.toml` then
/// `<instance>.store.toml`, an absolute path as written and a relative one under the data
/// home, else `<data home>/store`. The same rule as `ikigai_store::StoreConfig::load_in`,
/// read here because a build without `store` does not link that crate. A layer that cannot
/// be read or parsed is passed over: this only names a directory in a warning, and a `store`
/// build reports the broken file itself.
fn dataset_path_in(config_home: &Path, data_home: &Path, instance: &str) -> PathBuf {
    let mut path = data_home.join("store");
    for file in ikigai_core::config::layered_paths_in(config_home, "store.toml", Some(instance)) {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let Ok(table) = text.parse::<toml::Table>() else {
            continue;
        };
        if let Some(p) = table.get("path").and_then(toml::Value::as_str) {
            if p.is_empty() {
                continue;
            }
            let p = PathBuf::from(p);
            path = if p.is_absolute() {
                p
            } else {
                data_home.join(p)
            };
        }
    }
    path
}

/// Which `store` spelling governs this instance: scoped lines when ANY instance scopes
/// the key — and then an unscoped line is refused loud, because every process honours one
/// and two processes cannot hold one directory — unscoped otherwise (the single-process
/// setup).
///
/// The twin of `browse::root_lines`, deliberately: one machine, one rule for "who holds
/// the lock", whichever exclusive resource is being held. Every build reads the switch, so a
/// build without `store` can say that it was not honoured.
pub(crate) fn enabled_in(
    scoped: Option<String>,
    unscoped: Option<String>,
    scoping: &[String],
) -> bool {
    if scoping.is_empty() {
        return truthy("store", unscoped.as_deref());
    }
    assert!(
        unscoped.is_none(),
        "ikigai: `store` is scoped to {} but the config also has an unscoped `store` \
         line — every process honours an unscoped line, so this would put a second \
         process on the dataset's exclusive lock. Scope ALL of them \
         (`<instance>.store = true`), designate ONE serving instance, and point every \
         other process at it: mount = \"prefer urn:iki:store:=<serve socket>\".",
        scoping
            .iter()
            .map(|i| format!("`{i}.store`"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    truthy("store", scoped.as_deref())
}

/// A boolean switch, with **no third answer**: a value that is neither `true` nor `false`
/// is a typo, and a typo that silently means "off" looks exactly like a configuration
/// that is in effect.
pub(crate) fn truthy(key: &str, value: Option<&str>) -> bool {
    match value {
        None => false,
        Some("true") => true,
        Some("false") => false,
        Some(other) => panic!(
            "ikigai: `{key} = {other}` is neither true nor false — fix the config (a \
             value nobody can read would silently mean off, which looks the same as a \
             setting that is working)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{create_store_dir, dataset_path_in};
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ikigai-durable-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The warning names the directory `ikigai-store` would open: the default under the data
    /// home, an absolute `path` as written, a relative one under the data home, and the
    /// instance's layer over the shared one.
    #[test]
    fn the_dataset_path_follows_store_toml() {
        let config = scratch("config");
        let data = PathBuf::from("/data/.ikigai");
        assert_eq!(dataset_path_in(&config, &data, "repl"), data.join("store"));
        std::fs::write(config.join("store.toml"), "path = \"big\"\n").unwrap();
        assert_eq!(dataset_path_in(&config, &data, "repl"), data.join("big"));
        std::fs::write(config.join("serve.store.toml"), "path = \"/srv/rdf\"\n").unwrap();
        assert_eq!(
            dataset_path_in(&config, &data, "serve"),
            PathBuf::from("/srv/rdf")
        );
        assert_eq!(dataset_path_in(&config, &data, "repl"), data.join("big"));
        let _ = std::fs::remove_dir_all(&config);
    }

    /// A store under a data home that does not exist yet gets every missing parent, which
    /// RocksDB does not make (ledger #5146).
    #[test]
    fn a_store_directory_gets_its_missing_parents() {
        let home = scratch("home");
        let store = home.join(".ikigai").join("browse-store");
        create_store_dir(&store).expect("created");
        assert!(store.is_dir());
        create_store_dir(&store).expect("an existing directory is fine");
        let _ = std::fs::remove_dir_all(&home);
    }
}
