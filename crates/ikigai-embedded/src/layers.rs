//! The layer host a served QUIC door links (`ikigai-layers`, ledger #1188).
//!
//! **The switch is a directory.** When the config home holds `layers/`, `serve quic://` opens
//! an [`ikigai_layers::Host`] over the config home (the layer definitions under `layers/`,
//! `participants.ttl`, `collabs/*.toml`) and a STATE directory, and binds
//! [`ikigai_layers::space`], alone, on a kernel with a clock. Without `layers/` nothing here
//! runs, and the served kernel is built exactly as before.
//!
//! **Where the state lives** — config home for the setting, data home for the bytes, and no
//! environment variable names either (the store's rule, `store.rs`):
//!
//! 1. `--layers-state <dir>` on `serve` ([`StateSource::Flag`]), relative to the working
//!    directory;
//! 2. `<instance>.layers.state` in the config home's `config.toml`, else `layers.state`
//!    ([`StateSource::Config`]), relative to the config home;
//! 3. `<data home>/layers/<instance>`, i.e. `~/.ikigai/layers/<instance>`
//!    ([`StateSource::Default`]). The instance name (`--name`) must then be one plain file
//!    name ([`ikigai_resolve::is_plain_file_name`]); any other is refused at start, naming the
//!    flag and the key that set the directory instead.
//!
//! **The state is sealed at rest** (ikigai-layers 0.3.0, ledger #2011): every file the host
//! writes is age ciphertext sealed to the host's key, an age identity FILE (`age-keygen -pq -o`)
//! whose path comes from
//!
//! 1. `--layers-key <path>` on `serve` ([`KeySource::Flag`]), relative to the working directory;
//! 2. `<instance>.layers.key` in the config home's `config.toml`, else `layers.key`
//!    ([`KeySource::Config`]), relative to the config home.
//!
//! There is no default and no environment variable: a door that hosts layers and is given no
//! key refuses to start, naming the flag, and never serves its state unsealed. A path, not the
//! key itself, so a deployment can hand the file over from an in-memory credential store
//! (systemd's `LoadCredentialEncrypted`). A wrong key is refused at open, before anything is
//! read. A state directory written before 0.3.0 holds plaintext, and the host refuses it until
//! ONE start with `--layers-reseal` ([`ikigai_layers::Migration::Reseal`]) seals it in place;
//! that start then serves normally, and running it again is safe (it resumes an interrupted
//! run, and over a sealed directory it changes nothing). The same flag rotates the key: put
//! the new identity FIRST in the file, keep the old one after it, start once with
//! `--layers-reseal`, then drop the old line.
//!
//! **The key must begin with a post-quantum hybrid identity** (ikigai-layers 0.14, ledger
//! #5505): `AGE-SECRET-KEY-PQ-1…`, as `age-keygen -pq` writes one. Older X25519 identities may
//! follow it, so files sealed to them still open. A plain start over a key file whose first
//! identity is X25519 (what every earlier release used) is refused, saying both ways out:
//!
//! - **A key file on disk is upgraded in place**: start ONCE with `--layers-reseal`. The host
//!   copies the key file to `<key>.before-hybrid`, writes a new hybrid identity on its first
//!   line (the old lines after it), copies the state directory to
//!   `<state>/.before-hybrid-<time>/` and seals every file to the new identity.
//! - **A key handed over in memory must be changed where it is stored first.** A deployment
//!   that decrypts the key into `/run`, `/var/run`, `/dev/shm`, `$XDG_RUNTIME_DIR` or
//!   `$CREDENTIALS_DIRECTORY` at each start (systemd's `LoadCredentialEncrypted`) has a key
//!   file the host CAN write, so an in-place upgrade would put the new identity in memory,
//!   seal every file to it, and lose it when the unit stops. [`open`] refuses
//!   `--layers-reseal` over such a key, changing nothing ([`held_in_memory`]; on Linux also a
//!   key on `tmpfs` or `ramfs`, or on a file system it cannot identify): run `age-keygen -pq`
//!   (age 1.3.0 or newer), put its line first in the STORED key with the old identity after
//!   it, store that, delete the new key file, and start once with `--layers-reseal`. That
//!   start, over a key that now begins hybrid and is still in memory, warns once with the
//!   public recipient the STORED key must begin with.
//! - **Going back** (0.8.2 cannot read a hybrid key, so the key and the program change
//!   together): restore `<key>.before-hybrid`, or for a key in memory, where none is written,
//!   the old stored credential. Then stop the door and move everything else in `<state>/`
//!   out FIRST: it is sealed to the hybrid key, so moving the copy over it stops on folders
//!   that are not empty, and a merge leaves files that keep 0.8.2 from starting. Only then
//!   move the copy back:
//!
//!   ```sh
//!   S=<state>
//!   mkdir "$S.after-hybrid"
//!   find "$S" -mindepth 1 -maxdepth 1 ! -name '.before-hybrid-*' ! -name host.lock \
//!       -exec mv {} "$S.after-hybrid/" \;
//!   B=$(ls -d "$S"/.before-hybrid-* | tail -1)
//!   find "$B" -mindepth 1 -maxdepth 1 -exec mv {} "$S/" \;
//!   rmdir "$B"
//!   ```
//!
//!   Entries written after the upgrade stay in `<state>.after-hybrid`; the old release does
//!   not have them.
//!
//! The default is per INSTANCE because a layer host is one host per state directory, and the
//! host enforces it: [`ikigai_layers::Host::open`] holds `<state>/host.lock` exclusively while
//! the host lives and refuses a second host over the same directory, in this process or
//! another, naming the holder's pid. So two doors with different `--name`s reading one config
//! home get two directories, and anything that reopens a host (a test, a reload) drops the old
//! one first. The operating system releases the lock when the holder exits, however it exits.
//!
//! **Admission is the host's own call, so the door binds no validator** (ledger #1295,
//! ikigai-layers 0.2.1). The host links ikigai-shacl and validates every `say` and `out`
//! itself; a layer whose shapes the validator cannot compile stops the host at [`open`]. Until
//! 0.2.1 admission composed `urn:shacl:validate`, so this door bound it beside the layers, and
//! that endpoint declares no capability: every participant was offered a validator. It is not
//! bound here any more, and `tests/layers_serve.rs` holds every participant's manifold to that.
//!
//! **Who writes is the door's business.** Participants are the config home's `clients.json` /
//! `grants.json`, as `ikigai-layers grants <config home>` generates them: each certificate's
//! entry names its grant (`urn:cap:layer:{verb}:{layer}` scopes) and its `principal` (the
//! participant's IRI), which the door mints into the connection's capability exactly as it
//! does for every other client ([`crate::clients`]). Nothing here reads either file.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ikigai_core::{EndpointSpace, Iri, Space, SystemClock};

/// The directory under the config home whose presence switches the layer host on.
pub const DIR: &str = "layers";

/// The config-home key naming the state directory, instance-scoped as
/// `<instance>.layers.state`. A relative path is resolved against the config home; `~/`
/// against `$HOME`.
pub const STATE_KEY: &str = "layers.state";

/// The flag naming the state directory, on `serve quic://`.
pub const STATE_FLAG: &str = "--layers-state";

/// The config-home key naming the host's age identity file, instance-scoped as
/// `<instance>.layers.key`. A relative path is resolved against the config home; `~/` against
/// `$HOME`.
pub const KEY_KEY: &str = "layers.key";

/// The flag naming the host's age identity file, on `serve quic://`.
pub const KEY_FLAG: &str = "--layers-key";

/// The one-time flag that seals a state directory written before ikigai-layers 0.3.0 in place,
/// rotates the key, and upgrades a key file that begins with an X25519 identity to a hybrid one
/// (refused for a key handed over in memory: see the module docs), on `serve quic://`:
/// [`ikigai_layers::Migration::Reseal`].
pub const RESEAL_FLAG: &str = "--layers-reseal";

/// The name the served root gives the layer space: the space answers what its host was
/// handed, so it claims no name of its own and the host names it (core's `SPACE-NAME` rule).
pub const SPACE: &str = "urn:ikigai:space:served:layers";

/// Which channel named the state directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateSource {
    /// `--layers-state <dir>`.
    Flag,
    /// `layers.state` (or `<instance>.layers.state`) in the config home.
    Config,
    /// Neither: `<data home>/layers/<instance>`.
    Default,
}

impl StateSource {
    /// `flag` / `config` / `default`, as the banner says it.
    pub fn as_str(self) -> &'static str {
        match self {
            StateSource::Flag => "flag",
            StateSource::Config => "config",
            StateSource::Default => "default",
        }
    }
}

/// Which channel named the host's key file. There is no default: see the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// `--layers-key <path>`.
    Flag,
    /// `layers.key` (or `<instance>.layers.key`) in the config home.
    Config,
}

impl KeySource {
    /// `flag` / `config`, as the banner says it.
    pub fn as_str(self) -> &'static str {
        match self {
            KeySource::Flag => "flag",
            KeySource::Config => "config",
        }
    }
}

/// What `serve quic://` was told about the layer host, every flag already absolute.
#[derive(Clone, Copy, Debug, Default)]
pub struct Flags<'a> {
    /// `--layers-state <dir>`.
    pub state: Option<&'a Path>,
    /// `--layers-key <path>`.
    pub key: Option<&'a Path>,
    /// `--layers-reseal`.
    pub reseal: bool,
}

impl Flags<'_> {
    /// The flags given, by name, for a refusal that says which ones do nothing.
    fn given(&self) -> Vec<&'static str> {
        let mut given = Vec::new();
        if self.state.is_some() {
            given.push(STATE_FLAG);
        }
        if self.key.is_some() {
            given.push(KEY_FLAG);
        }
        if self.reseal {
            given.push(RESEAL_FLAG);
        }
        given
    }
}

/// An opened layer host and where it came from.
pub struct Hosted {
    /// The host [`ikigai_layers::space`] binds.
    pub host: Arc<ikigai_layers::Host>,
    /// The config home it was opened over (its `layers/` holds the definitions).
    pub config: PathBuf,
    /// The state directory it writes.
    pub state: PathBuf,
    /// Which channel named [`state`](Self::state).
    pub source: StateSource,
    /// The age identity file the state is sealed with.
    pub key: PathBuf,
    /// Which channel named [`key`](Self::key).
    pub key_source: KeySource,
    /// The recipient (`age1…`, public) every state file is sealed to now.
    pub recipient: String,
    /// Whether this open sealed the state in place (`--layers-reseal`).
    pub resealed: bool,
    /// `--layers-reseal` ran over a key that already begins hybrid and is held in memory: why
    /// it counts as memory (see [`held_in_memory`]). The door warns that the STORED key must
    /// begin with [`Hosted::recipient`].
    pub reseal_over_memory: Option<String>,
}

impl Hosted {
    /// One banner line per layer: `talk (channel)`, `tasks-bobby (tuplespace)`.
    pub fn layer_lines(&self) -> Vec<String> {
        self.host
            .layers()
            .iter()
            .map(|(name, state)| format!("{name} ({})", state.def.model.as_str()))
            .collect()
    }
}

/// `<config home>/layers/` when it is a directory: the switch.
pub fn configured() -> Option<PathBuf> {
    configured_in(&crate::config::config_home()?)
}

/// [`configured`] for an explicit config home.
pub fn configured_in(home: &Path) -> Option<PathBuf> {
    let dir = home.join(DIR);
    dir.is_dir().then_some(dir)
}

/// Where the state lives, by the precedence in the module docs. `flag` is `--layers-state`,
/// already absolute (the binary absolutizes what was typed).
pub fn state_dir(flag: Option<&Path>) -> Result<(PathBuf, StateSource), String> {
    let instance = crate::instance_name();
    let configured = crate::config::get(&format!("{instance}.{STATE_KEY}"))
        .or_else(|| crate::config::get(STATE_KEY));
    state_dir_from(
        flag,
        configured.as_deref(),
        crate::config::config_home().as_deref(),
        crate::config::user_home().as_deref(),
        instance,
    )
}

/// [`state_dir`] with every input passed in, so the precedence is testable without touching
/// the process environment.
pub fn state_dir_from(
    flag: Option<&Path>,
    configured: Option<&str>,
    config_home: Option<&Path>,
    home: Option<&Path>,
    instance: &str,
) -> Result<(PathBuf, StateSource), String> {
    if let Some(dir) = flag {
        return Ok((dir.to_path_buf(), StateSource::Flag));
    }
    if let Some(value) = configured.map(str::trim).filter(|v| !v.is_empty()) {
        // The workspace's one `~` rule (ledger #1379): a `~` it cannot expand is refused
        // here, by key, rather than resolved against the config home as a directory named `~`.
        let path = ikigai_resolve::expand_home(value, home)
            .map_err(|e| format!("`{STATE_KEY}` in the config home: {e}"))?;
        let path = match config_home {
            Some(base) if path.is_relative() => base.join(path),
            _ => path,
        };
        return Ok((path, StateSource::Config));
    }
    let home = home.filter(|h| !h.as_os_str().is_empty()).ok_or_else(|| {
        format!(
            "layers are configured but no state directory is: pass {STATE_FLAG} <dir>, set \
             `{STATE_KEY}` in the config home, or set HOME so the default \
             (~/.ikigai/layers/{instance}) has somewhere to be"
        )
    })?;
    // The default joins the instance name as one directory under `layers/`, so the name has
    // to be one plain file name: a separator, `..`, a drive prefix or a device name would put
    // the state somewhere other than its own directory there.
    if !ikigai_resolve::is_plain_file_name(instance) {
        return Err(format!(
            "the instance name {instance:?} (--name) is not a plain file name, so it cannot \
             name the default layer state directory (~/.ikigai/layers/<instance>): pass a \
             name without separators, `..` or a drive prefix, or name the state directory \
             with {STATE_FLAG} <dir> or `{STATE_KEY}` in the config home"
        ));
    }
    Ok((
        ikigai_core::config::data_home_in(home)
            .join("layers")
            .join(instance),
        StateSource::Default,
    ))
}

/// Where the host's age identity file is, by the precedence in the module docs. `flag` is
/// `--layers-key`, already absolute (the binary absolutizes what was typed).
pub fn key_path(flag: Option<&Path>) -> Result<(PathBuf, KeySource), String> {
    let instance = crate::instance_name();
    let configured = crate::config::get(&format!("{instance}.{KEY_KEY}"))
        .or_else(|| crate::config::get(KEY_KEY));
    key_path_from(
        flag,
        configured.as_deref(),
        crate::config::config_home().as_deref(),
        crate::config::user_home().as_deref(),
    )
}

/// [`key_path`] with every input passed in, so the precedence is testable without touching
/// the process environment. Neither channel naming a key is refused, naming both: a door
/// that hosts layers never serves their state unsealed.
pub fn key_path_from(
    flag: Option<&Path>,
    configured: Option<&str>,
    config_home: Option<&Path>,
    home: Option<&Path>,
) -> Result<(PathBuf, KeySource), String> {
    if let Some(path) = flag {
        return Ok((path.to_path_buf(), KeySource::Flag));
    }
    if let Some(value) = configured.map(str::trim).filter(|v| !v.is_empty()) {
        let path = ikigai_resolve::expand_home(value, home)
            .map_err(|e| format!("`{KEY_KEY}` in the config home: {e}"))?;
        let path = match config_home {
            Some(base) if path.is_relative() => base.join(path),
            _ => path,
        };
        return Ok((path, KeySource::Config));
    }
    Err(format!(
        "layers are configured, and their state is sealed at rest with the host's key, but no \
         key is named: pass {KEY_FLAG} <file> or set `{KEY_KEY}` in the config home. The file \
         holds age identities, the first a post-quantum hybrid one, as `age-keygen -pq -o \
         <file>` writes it. No environment variable names it, and the host does not serve its \
         state unsealed"
    ))
}

/// Open the layer host when the config home configures one: `Ok(None)` without `layers/`
/// (and then no flag may be given: a state directory, a key or a reseal for layers nobody
/// configured is a flag that does nothing, and is refused rather than ignored).
pub fn open(flags: Flags<'_>) -> Result<Option<Hosted>, String> {
    let given = flags.given();
    let Some(home) = crate::config::config_home() else {
        return match given.is_empty() {
            false => Err(format!(
                "{} need{} a config home holding `{DIR}/`",
                given.join(" and "),
                if given.len() == 1 { "s" } else { "" }
            )),
            true => Ok(None),
        };
    };
    if configured_in(&home).is_none() {
        return match given.is_empty() {
            false => Err(format!(
                "{} appl{} to a door that hosts layers, but {} does not exist, so no layer is \
                 configured",
                given.join(" and "),
                if given.len() == 1 { "ies" } else { "y" },
                home.join(DIR).display()
            )),
            true => Ok(None),
        };
    }
    let (state, source) = state_dir(flags.state)?;
    let (key, key_source) = key_path(flags.key)?;
    let opened = ikigai_layers::StateKey::load(&key).map_err(|e| e.to_string())?;
    // ledger #5505: an in-place upgrade of a key handed over in memory would seal every file
    // to an identity that is gone at the next start. Refused before the host touches anything.
    if flags.reseal && !opened.is_post_quantum() {
        if let Some(why) = held_in_memory(&key) {
            return Err(refuse_in_memory_upgrade(&key, &why));
        }
    }
    let migration = if flags.reseal {
        ikigai_layers::Migration::Reseal
    } else {
        ikigai_layers::Migration::None
    };
    let host = ikigai_layers::Host::open_with(&home, &state, &opened, migration).map_err(|e| {
        // The library names its option; this door's operator holds a flag.
        let e = e.to_string();
        if !flags.reseal && !opened.is_post_quantum() && e.contains("Migration::Reseal") {
            // The library's refusal names an option of its API; say it once, in this door's
            // words.
            return format!(
                "layers are configured in {} but the host cannot open: the state identity {} \
                 begins with an X25519 identity, and {}",
                home.join(DIR).display(),
                key.display(),
                upgrade_both_ways()
            );
        }
        let e = e.replace("`Migration::Reseal`", RESEAL_FLAG);
        let hint = if !flags.reseal && e.contains(RESEAL_FLAG) {
            format!(
                ". For this door: start it ONCE with {RESEAL_FLAG} beside the same key, which \
                 seals them in place and then serves"
            )
        } else {
            String::new()
        };
        format!(
            "layers are configured in {} but the host cannot open: {e}{hint}",
            home.join(DIR).display()
        )
    })?;
    // An upgrade (`--layers-reseal` over an X25519 key) rewrote the key file with a hybrid
    // identity first, so the recipient the state is sealed to now is read back from it.
    let recipient = if flags.reseal && !opened.is_post_quantum() {
        ikigai_layers::StateKey::load(&key)
            .map(|k| k.recipient())
            .map_err(|e| e.to_string())?
    } else {
        opened.recipient()
    };
    Ok(Some(Hosted {
        host,
        config: home,
        state,
        source,
        recipient,
        // A key that already begins hybrid is not rewritten, so the reseal goes ahead; but in
        // memory, the stored key is what the next start reads.
        reseal_over_memory: (flags.reseal && opened.is_post_quantum())
            .then(|| held_in_memory(&key))
            .flatten(),
        key,
        key_source,
        resealed: flags.reseal,
    }))
}

/// The steps for a key handed over in memory: change the STORED key, then reseal once.
pub const MEMORY_KEY_STEPS: &str = "make a hybrid identity with `age-keygen -pq -o new.key` \
     (age 1.3.0 or newer), put its AGE-SECRET-KEY-PQ-1… line FIRST in the STORED key (the \
     encrypted credential, or wherever the key is copied from at each start) with the old \
     identity after it, store that, delete new.key, and start the door once with \
     --layers-reseal";

/// Both ways out of a key file whose first identity is X25519, as the refused plain open and
/// `--layers-reseal`'s help say them.
pub fn upgrade_both_ways() -> String {
    format!(
        "this release seals layer state only to a post-quantum hybrid identity. A key file on \
         disk is upgraded in place: start the door ONCE with {RESEAL_FLAG} beside the same key \
         (it keeps a copy of the key file and of the state, adds a hybrid identity on the key's \
         first line and seals every file to it). A key handed over in memory (under /run, \
         /var/run, /dev/shm, $XDG_RUNTIME_DIR or $CREDENTIALS_DIRECTORY) must be changed where \
         it is stored first: {MEMORY_KEY_STEPS}"
    )
}

fn refuse_in_memory_upgrade(key: &Path, why: &str) -> String {
    format!(
        "{RESEAL_FLAG} refused, and nothing was changed: the state identity {} begins with an \
         X25519 identity and is {why}, so it is treated as a key handed over in memory. \
         Upgrading it in place \
         would write the new hybrid identity into memory, seal every state file to it, and lose \
         it when the door stops: nothing written after that could ever be read again. Instead, \
         {MEMORY_KEY_STEPS}",
        key.display()
    )
}

/// Whether the key file at `key` is held in memory, and if so why (a sentence fragment naming
/// the folder or file system): its resolved path is under `/run`, `/var/run`, `/dev/shm`,
/// `$XDG_RUNTIME_DIR` or `$CREDENTIALS_DIRECTORY`, or (on Linux) it is on `tmpfs` or `ramfs`.
pub fn held_in_memory(key: &Path) -> Option<String> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    held_in_memory_under(key, runtime.as_deref(), credentials.as_deref())
        .or_else(|| memory_file_system(key))
}

/// [`held_in_memory`]'s folder rule with the two environment variables passed in, so it is
/// testable without touching the process environment. Both the path as given and as resolved
/// (links followed) are checked, against each folder as given and as resolved.
pub fn held_in_memory_under(
    key: &Path,
    runtime: Option<&Path>,
    credentials: Option<&Path>,
) -> Option<String> {
    let fixed = [
        ("/run", "/run"),
        ("/var/run", "/var/run"),
        ("/dev/shm", "/dev/shm"),
    ];
    let mut roots: Vec<(PathBuf, String)> = fixed
        .iter()
        .map(|(p, name)| (PathBuf::from(p), (*name).to_string()))
        .collect();
    for (dir, name) in [
        (runtime, "$XDG_RUNTIME_DIR"),
        (credentials, "$CREDENTIALS_DIRECTORY"),
    ] {
        if let Some(dir) = dir.filter(|d| d.is_absolute()) {
            roots.push((dir.to_path_buf(), format!("{name} ({})", dir.display())));
        }
    }
    let keys = [Some(key.to_path_buf()), std::fs::canonicalize(key).ok()];
    for (root, name) in &roots {
        let resolved = std::fs::canonicalize(root).ok();
        for candidate in keys.iter().flatten() {
            for root in std::iter::once(root).chain(resolved.as_ref()) {
                if candidate.starts_with(root) {
                    return Some(format!("under {name}"));
                }
            }
        }
    }
    None
}

/// On Linux: whether the file is on `tmpfs` or `ramfs` (`statfs`'s magic numbers), the file
/// systems that keep their files only in memory. A file system this cannot identify (a failed
/// `statfs`, a path that is not a C string) counts as memory too: a false refusal costs the
/// operator one manual step, a wrong pass loses the key.
#[cfg(target_os = "linux")]
fn memory_file_system(key: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    let unknown = |why: &str| {
        Some(format!(
            "on a file system this door could not identify ({why})"
        ))
    };
    let Ok(path) = std::ffi::CString::new(key.as_os_str().as_bytes()) else {
        return unknown("its path holds a NUL byte");
    };
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `path` is a NUL-terminated string and `stat` points at a `statfs` the call fills.
    let found = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    if found != 0 {
        return unknown(&format!("statfs: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `statfs` returned 0, so it filled `stat`.
    let stat = unsafe { stat.assume_init() };
    // `f_type`'s width and sign differ by target; the magic numbers are 32 bits.
    #[allow(clippy::unnecessary_cast)]
    let kind = (stat.f_type as u64) & 0xffff_ffff;
    match kind {
        TMPFS_MAGIC => Some("on tmpfs".to_string()),
        RAMFS_MAGIC => Some("on ramfs".to_string()),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn memory_file_system(_key: &Path) -> Option<String> {
    None
}

/// The spaces a hosting kernel binds: the layer space, alone. Admission validates inside the
/// host, so no validator is bound beside it (see the module docs).
pub fn spaces(host: &Arc<ikigai_layers::Host>) -> Vec<Arc<dyn Space>> {
    let layers: EndpointSpace = ikigai_layers::space(host)
        .named(Iri::parse(SPACE).expect("the layer space's name is an IRI"));
    vec![Arc::new(layers) as Arc<dyn Space>]
}

/// The clock a hosting kernel carries: every entry, tuple and receipt is stamped with the
/// kernel's time, and a layer refuses a write when it has none.
pub fn clock() -> Arc<dyn ikigai_core::Clock> {
    Arc::new(SystemClock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_wins_then_the_config_home_then_the_data_home() {
        let flag = Path::new("/srv/flagged");
        let home = Path::new("/home/b");
        let config = Path::new("/home/b/.config/ikigai");
        assert_eq!(
            state_dir_from(
                Some(flag),
                Some("ignored"),
                Some(config),
                Some(home),
                "layers"
            ),
            Ok((flag.to_path_buf(), StateSource::Flag))
        );
        // Relative to the config home, `~/` to HOME, absolute as written.
        assert_eq!(
            state_dir_from(None, Some("state"), Some(config), Some(home), "layers"),
            Ok((config.join("state"), StateSource::Config))
        );
        assert_eq!(
            state_dir_from(
                None,
                Some("~/layer-state"),
                Some(config),
                Some(home),
                "layers"
            ),
            Ok((home.join("layer-state"), StateSource::Config))
        );
        assert_eq!(
            state_dir_from(
                None,
                Some("/var/layers"),
                Some(config),
                Some(home),
                "layers"
            ),
            Ok((PathBuf::from("/var/layers"), StateSource::Config))
        );
        // The default is per instance, under the data home.
        assert_eq!(
            state_dir_from(None, None, Some(config), Some(home), "layers"),
            Ok((home.join(".ikigai/layers/layers"), StateSource::Default))
        );
        assert_eq!(
            state_dir_from(None, Some("  "), Some(config), Some(home), "edge"),
            Ok((home.join(".ikigai/layers/edge"), StateSource::Default)),
            "a blank setting is no setting"
        );
        let err = state_dir_from(None, None, Some(config), None, "layers").unwrap_err();
        assert!(err.contains(STATE_FLAG) && err.contains(STATE_KEY), "{err}");
    }

    /// The default state directory joins the instance name onto `~/.ikigai/layers`, so a name
    /// that is not one plain file name is refused, naming `--name`, rather than joined. A flag
    /// or configured directory does not join the name and is unaffected.
    #[test]
    fn the_default_state_directory_takes_only_a_plain_instance_name() {
        let home = Path::new("/home/b");
        let config = Path::new("/home/b/.config/ikigai");
        for name in [
            "../../elsewhere",
            "..",
            ".",
            "a/b",
            "a\\b",
            "C:x",
            "",
            "nul",
            "x.",
        ] {
            let err = state_dir_from(None, None, Some(config), Some(home), name).unwrap_err();
            assert!(
                err.contains("--name") && err.contains(STATE_FLAG),
                "{name:?}: {err}"
            );
        }
        assert_eq!(
            state_dir_from(None, None, Some(config), Some(home), "edge.2"),
            Ok((home.join(".ikigai/layers/edge.2"), StateSource::Default))
        );
        let flag = Path::new("/srv/flagged");
        assert_eq!(
            state_dir_from(Some(flag), None, Some(config), Some(home), "a/b"),
            Ok((flag.to_path_buf(), StateSource::Flag))
        );
        assert_eq!(
            state_dir_from(None, Some("state"), Some(config), Some(home), "a/b"),
            Ok((config.join("state"), StateSource::Config))
        );
    }

    /// ledger #1379: the state key takes the workspace's one `~` rule. A bare `~` is the
    /// home; another user's `~name` and a `~` with no home are refused naming the key,
    /// where before they became a directory named `~…` under the config home.
    #[test]
    fn the_state_key_takes_the_shared_tilde_rule() {
        let home = Path::new("/home/b");
        let config = Path::new("/home/b/.config/ikigai");
        assert_eq!(
            state_dir_from(None, Some("~"), Some(config), Some(home), "layers"),
            Ok((home.to_path_buf(), StateSource::Config))
        );
        let err =
            state_dir_from(None, Some("~bob/s"), Some(config), Some(home), "layers").unwrap_err();
        assert!(
            err.contains(STATE_KEY) && err.contains("another user's home"),
            "{err}"
        );
        let err = state_dir_from(None, Some("~/s"), Some(config), None, "layers").unwrap_err();
        assert!(
            err.contains(STATE_KEY) && err.contains("HOME is not set"),
            "{err}"
        );
    }

    /// ledger #2011: the key comes from the flag, then the config home, and from nowhere else.
    /// No channel naming one is a refusal that names both, never a host that serves unsealed.
    #[test]
    fn the_key_is_the_flag_then_the_config_home_and_never_a_default() {
        let flag = Path::new("/run/credentials/edge/layers.key");
        let home = Path::new("/home/b");
        let config = Path::new("/home/b/.config/ikigai");
        assert_eq!(
            key_path_from(Some(flag), Some("ignored"), Some(config), Some(home)),
            Ok((flag.to_path_buf(), KeySource::Flag))
        );
        assert_eq!(
            key_path_from(None, Some("layers.key"), Some(config), Some(home)),
            Ok((config.join("layers.key"), KeySource::Config))
        );
        assert_eq!(
            key_path_from(None, Some("~/keys/l.key"), Some(config), Some(home)),
            Ok((home.join("keys/l.key"), KeySource::Config))
        );
        assert_eq!(
            key_path_from(None, Some("/etc/l.key"), Some(config), Some(home)),
            Ok((PathBuf::from("/etc/l.key"), KeySource::Config))
        );
        for configured in [None, Some(""), Some("   ")] {
            let err = key_path_from(None, configured, Some(config), Some(home)).unwrap_err();
            assert!(
                err.contains(KEY_FLAG) && err.contains(KEY_KEY) && err.contains("age-keygen"),
                "{configured:?}: {err}"
            );
        }
        let err = key_path_from(None, Some("~bob/k"), Some(config), Some(home)).unwrap_err();
        assert!(err.contains(KEY_KEY), "{err}");
    }

    /// ledger #5505: a key under a runtime or credentials folder is held in memory, by the
    /// path as given or as resolved; one under the config home is not.
    #[test]
    fn a_key_under_a_runtime_folder_is_held_in_memory() {
        let none = None;
        for key in [
            "/run/credentials/edge.service/layers.key",
            "/var/run/ikigai/layers.key",
            "/dev/shm/layers.key",
        ] {
            assert!(
                held_in_memory_under(Path::new(key), none, none).is_some(),
                "{key}"
            );
        }
        let runtime = Path::new("/home/b/.runtime");
        let why = held_in_memory_under(
            Path::new("/home/b/.runtime/ikigai/layers.key"),
            Some(runtime),
            none,
        )
        .unwrap();
        assert!(why.contains("$XDG_RUNTIME_DIR"), "{why}");
        let creds = Path::new("/srv/creds");
        let why =
            held_in_memory_under(Path::new("/srv/creds/layers.key"), none, Some(creds)).unwrap();
        assert!(why.contains("$CREDENTIALS_DIRECTORY"), "{why}");
        assert_eq!(
            held_in_memory_under(
                Path::new("/home/b/.config/ikigai/layers.key"),
                Some(runtime),
                Some(creds)
            ),
            None
        );
        // `/running` is not under `/run`: whole components, not a string prefix.
        assert_eq!(
            held_in_memory_under(Path::new("/running/layers.key"), none, none),
            None
        );
        // A relative variable names no folder.
        assert_eq!(
            held_in_memory_under(Path::new("rel/layers.key"), Some(Path::new("rel")), none),
            None
        );
    }

    /// ledger #5505: on Linux, a file on tmpfs is held in memory by its file system alone, and
    /// a file system the door cannot identify counts as memory too (a wrong pass loses the
    /// key; a false refusal costs one manual step).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_system_that_cannot_be_told_counts_as_memory() {
        let gone = Path::new("/nonexistent-iki-5505/layers.key");
        let why = memory_file_system(gone).expect("an unidentified file system refuses");
        assert!(why.contains("could not identify"), "{why}");
        let nul = Path::new(std::ffi::OsStr::new("/run/a\0b"));
        let why = memory_file_system(nul).expect("a path that is no C string refuses");
        assert!(why.contains("could not identify"), "{why}");
        if Path::new("/dev/shm").is_dir() {
            let dir = Path::new("/dev/shm").join(format!("iki-5505-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let key = dir.join("layers.key");
            std::fs::write(&key, "test").unwrap();
            let why = memory_file_system(&key);
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(why.as_deref(), Some("on tmpfs"));
        }
        // A file on the build's own disk passes.
        assert_eq!(
            memory_file_system(Path::new(env!("CARGO_MANIFEST_DIR"))),
            None
        );
    }

    /// Both ways out are in the words a refused plain open and the help give.
    #[test]
    fn the_upgrade_words_say_both_ways() {
        let words = upgrade_both_ways();
        for needle in [
            RESEAL_FLAG,
            "on disk is upgraded in place",
            "handed over in memory",
            "age-keygen -pq",
            "STORED key",
        ] {
            assert!(words.contains(needle), "{needle}: {words}");
        }
        assert!(!words.contains("Migration::Reseal"), "{words}");
        let refusal = refuse_in_memory_upgrade(Path::new("/run/k"), "under /run");
        assert!(
            refusal.contains("nothing was changed") && refusal.contains("age-keygen -pq"),
            "{refusal}"
        );
    }

    #[test]
    fn only_a_directory_switches_the_host_on() {
        let dir = std::env::temp_dir().join(format!("iki-layers-switch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(configured_in(&dir), None);
        std::fs::write(dir.join(DIR), "not a directory").unwrap();
        assert_eq!(
            configured_in(&dir),
            None,
            "a FILE named layers is not a configuration"
        );
        std::fs::remove_file(dir.join(DIR)).unwrap();
        std::fs::create_dir(dir.join(DIR)).unwrap();
        assert_eq!(configured_in(&dir), Some(dir.join(DIR)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
