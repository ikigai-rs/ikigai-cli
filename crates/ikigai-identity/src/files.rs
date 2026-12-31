//! The state directory: where each identity file lives, the per-file locks, and how every
//! file is read and written.
//!
//! ★ Every write is atomic and private: a temporary file beside the target, created 0600,
//! `sync_all`, renamed over it, under that file's [`FileLock`]. The certificate and grant
//! writers and [`crate::operator::invite`] make the directory 0700 first ([`private_dir`]); the
//! passkey commands, [`crate::invite::redeem`] and the people migration need it to be there and
//! leave its mode alone, so a host calls [`Host::keep_private`] as it starts. The locks are taken
//! in ONE order: clients, then grants, then invites.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::{GrantName, Host, IdentityError};

impl Host {
    /// The host's own directory, what everything else here is under.
    pub fn dir(&self) -> &Path {
        &self.state_dir
    }

    /// Make the state directory if it is missing, and set it to 0700. A host calls this as it
    /// starts, before anything it makes inside the directory with the umask's mode.
    pub fn keep_private(&self) -> Result<(), IdentityError> {
        private_dir(&self.state_dir)
    }

    /// `<state>/quic`.
    pub fn quic_dir(&self) -> PathBuf {
        self.state_dir.join("quic")
    }

    /// The server certificate, which every client pins.
    pub fn server_cert(&self) -> PathBuf {
        self.quic_dir().join("server.crt")
    }

    /// The server's private key.
    pub fn server_key(&self) -> PathBuf {
        self.quic_dir().join("server.key")
    }

    /// One directory per trusted client.
    ///
    /// ★ A client fingerprint here is one peer's view of a principal: treat it as opaque, and
    /// never assume another peer sees the same string (ledger #4555, the rule at
    /// [`crate::certificate::client_iri`]).
    pub fn clients_dir(&self) -> PathBuf {
        self.quic_dir().join("clients")
    }

    /// Fingerprint → grant name, and the passkeys and people.
    ///
    /// ★ The fingerprint key is one peer's view of a principal: treat it as opaque, and never
    /// assume another peer sees the same string (ledger #4555, the rule at
    /// [`crate::certificate::client_iri`]).
    pub fn clients_json(&self) -> PathBuf {
        self.state_dir.join("clients.json")
    }

    /// Hold [`FileLock`] for one read-modify-write of [`clients_json`](Self::clients_json),
    /// blocking until no other writer, in this process or another, holds it.
    pub fn lock_clients(&self) -> Result<FileLock, IdentityError> {
        self.lock_beside("clients.json")
    }

    /// Hold [`FileLock`] for one read-modify-write of [`grants_json`](Self::grants_json)
    /// (ledger #2777).
    pub fn lock_grants(&self) -> Result<FileLock, IdentityError> {
        self.lock_beside("grants.json")
    }

    /// Hold [`FileLock`] for one read-modify-write of [`invites_json`](Self::invites_json)
    /// (ledger #2777).
    pub fn lock_invites(&self) -> Result<FileLock, IdentityError> {
        self.lock_beside("invites.json")
    }

    /// The exclusive lock on `.<name>.lock` beside the authority file `name`. With no
    /// directory there is no file to write, and nothing to hold: the write itself will fail.
    /// A writer that can be the first command in an empty state directory makes it first with
    /// [`private_dir`], so it is left at 0700, not the umask's mode (ledger #5472).
    ///
    /// ★ **Taken in one order: clients, then grants, then invites**, never the reverse, so two
    /// writers that each need two of them cannot wait on each other. And never twice in one
    /// thread: a second `flock` on a second descriptor of the same file waits on the first.
    fn lock_beside(&self, name: &str) -> Result<FileLock, IdentityError> {
        let path = self.state_dir.join(format!(".{name}.lock"));
        let file = match open_private(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FileLock(None)),
            Err(e) => {
                return Err(IdentityError::File(format!(
                    "opening {}: {e}",
                    path.display()
                )))
            }
        };
        file.lock()
            .map_err(|e| IdentityError::File(format!("locking {}: {e}", path.display())))?;
        Ok(FileLock(Some(file)))
    }

    /// Grant name → scopes: what a fingerprint in [`clients_json`](Self::clients_json) or a
    /// passkey is granted.
    pub fn grants_json(&self) -> PathBuf {
        self.state_dir.join("grants.json")
    }

    /// The live passkey sessions: SHA-256 of each token → principal, grant, issued, last used
    /// and end (ledger #3229).
    pub fn sessions_json(&self) -> PathBuf {
        self.state_dir.join("sessions.json")
    }

    /// Outstanding passkey invites: SHA-256 of the code → grant and expiry.
    pub fn invites_json(&self) -> PathBuf {
        self.state_dir.join("invites.json")
    }
}

/// Every change to `clients.json`, `grants.json` or `invites.json` reads the file, decides,
/// and writes the whole file back; two at once would each write what they read, and the later
/// rename would silently undo the earlier change (ledger #2776: a sign-in writing its counter
/// back re-enrolled a passkey `passkey revoke` had just removed; ledger #2777: a
/// `passkey invite` wrote back an invite a registration had just redeemed). So each holds
/// this, an exclusive `flock` on a lock file beside the file it changes, from its read to its
/// rename. It is a SEPARATE file because the rename replaces the target's inode, and a lock on
/// the old one would exclude nobody. Released when dropped.
#[derive(Debug)]
pub struct FileLock(#[allow(dead_code)] Option<std::fs::File>);

/// Parse `grants.json`: grant name → an array of scopes, or an object with a `scopes` array.
pub fn parse_grants(text: &str) -> Result<BTreeMap<String, Vec<String>>, IdentityError> {
    let v: Value = serde_json::from_str(text)
        .map_err(|e| IdentityError::Invalid(format!("not valid JSON: {e}")))?;
    let map = v.as_object().ok_or(IdentityError::Invalid(
        "grants must be an object of grant name → scopes".to_string(),
    ))?;
    let mut grants = BTreeMap::new();
    for (name, entry) in map {
        let array = match entry {
            Value::Array(_) => entry,
            Value::Object(_) => entry
                .get("scopes")
                .ok_or_else(|| IdentityError::Invalid(format!("grant `{name}` has no `scopes`")))?,
            _ => {
                return Err(IdentityError::Invalid(format!(
                    "grant `{name}` must be an array of scopes"
                )))
            }
        };
        let scopes = array
            .as_array()
            .ok_or_else(|| {
                IdentityError::Invalid(format!("grant `{name}`: `scopes` must be an array"))
            })?
            .iter()
            .map(|s| {
                s.as_str().map(str::to_string).ok_or_else(|| {
                    IdentityError::Invalid(format!("grant `{name}`: every scope must be a string"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        grants.insert(name.clone(), scopes);
    }
    Ok(grants)
}

/// Refuse a grants map in which any grant names scopes the host's policy refuses.
pub fn check_grants(
    host: &Host,
    grants: &BTreeMap<String, Vec<String>>,
) -> Result<(), IdentityError> {
    for (name, scopes) in grants {
        host.scope_policy
            .refuse(&GrantName::read(name.as_str()), scopes)
            .map_err(IdentityError::Refused)?;
    }
    Ok(())
}

/// A JSON object file, or an empty object when the file does not exist.
pub fn read_object(path: &Path) -> Result<Map<String, Value>, IdentityError> {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(IdentityError::File(format!(
                "{}: must be a JSON object",
                path.display()
            ))),
            Err(e) => Err(IdentityError::File(format!(
                "{}: not valid JSON: {e}",
                path.display()
            ))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(IdentityError::File(format!(
            "reading {}: {e}",
            path.display()
        ))),
    }
}

/// Pretty JSON with a trailing newline — how every authority file here is written.
pub fn pretty(value: &Value) -> Result<String, IdentityError> {
    serde_json::to_string_pretty(value)
        .map(|text| text + "\n")
        .map_err(|e| IdentityError::File(e.to_string()))
}

/// A bundle name is a directory name and a grant name: lowercase letters, digits, `-`, `_`.
pub fn valid_name(name: &str) -> Result<(), IdentityError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(IdentityError::Name {
            name: name.to_string(),
        })
    }
}

/// Lowercase, no colons or whitespace.
pub(crate) fn normalize(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .flat_map(char::to_lowercase)
        .collect()
}

pub(crate) fn read(path: &Path) -> Result<String, IdentityError> {
    std::fs::read_to_string(path)
        .map_err(|e| IdentityError::File(format!("reading {}: {e}", path.display())))
}

/// Write `contents` to `path`, readable by this user only, **atomically**.
///
/// Written to a temporary file beside the target and renamed over it, because
/// `clients.json` and `grants.json` are re-read on every QUIC connection: a plain write
/// truncates first, and a connection arriving in that window would read a partial file and
/// refuse a client that is enrolled. A rename is seen as the old file or the new one. The
/// temporary file is created `0600` rather than restricted afterwards, so a key is never
/// briefly readable at the process umask.
pub fn write_private(path: &Path, contents: &str) -> Result<(), IdentityError> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // A temporary of its own, so two writes of one file at once (whoever forgot its lock)
    // never rename each other's bytes or find theirs already gone (ledger #2777).
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = path.with_file_name(format!(".{name}.{}-{n}.tmp", std::process::id()));
    let written = create_private(&temp, contents)
        .map_err(|e| IdentityError::File(format!("writing {}: {e}", temp.display())))
        .and_then(|()| {
            std::fs::rename(&temp, path)
                .map_err(|e| IdentityError::File(format!("replacing {}: {e}", path.display())))
        });
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

/// Open (or create, 0600) a file for writing without truncating it: a lock file.
#[cfg(unix)]
pub fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// Open (or create) a file for writing without truncating it: a lock file.
#[cfg(not(unix))]
pub fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// Create (or truncate) `path` at 0600, write `contents` and `sync_all`.
#[cfg(unix)]
pub fn create_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` applies only when the file is created; a leftover temporary keeps its old mode.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}

/// Create (or truncate) `path` and write `contents`.
#[cfg(not(unix))]
pub fn create_private(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)
}

/// Make `path` (and any missing parent) and set it to 0700, narrowing one that already exists
/// wider. A missing PARENT is made with the umask's mode, so a caller that needs the state
/// directory private calls this on it first (ledger #5472).
pub fn private_dir(path: &Path) -> Result<(), IdentityError> {
    std::fs::create_dir_all(path)
        .map_err(|e| IdentityError::File(format!("creating {}: {e}", path.display())))?;
    restrict(path, 0o700)
}

/// Set `path`'s mode.
#[cfg(unix)]
pub fn restrict(path: &Path, mode: u32) -> Result<(), IdentityError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| IdentityError::File(format!("restricting {}: {e}", path.display())))
}

/// Modes are Unix's: nothing to set.
#[cfg(not(unix))]
pub fn restrict(_path: &Path, _mode: u32) -> Result<(), IdentityError> {
    Ok(())
}

/// `grants.json` parsed, or an empty map when there is none; a file that does not parse is
/// named in the refusal.
pub fn read_grants(path: &Path) -> Result<BTreeMap<String, Vec<String>>, IdentityError> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_grants(&text)
            .map_err(|e| IdentityError::Invalid(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(IdentityError::File(format!(
            "reading {}: {e}",
            path.display()
        ))),
    }
}

/// The scopes `grant` holds in `grants`, fail-closed: an unknown grant, one with no scopes, or
/// one the host's [`ScopePolicy::refuse`](crate::ScopePolicy::refuse) refuses is an error. The
/// per-use copy of the rule [`check_grants`] applies at startup.
pub fn scopes_for_grant(
    host: &Host,
    grants: &BTreeMap<String, Vec<String>>,
    grant: &str,
) -> Result<Vec<String>, IdentityError> {
    let scopes = grants
        .get(grant)
        .filter(|scopes| !scopes.is_empty())
        .ok_or_else(|| IdentityError::GrantUnknown {
            grant: grant.to_string(),
        })?;
    host.scope_policy
        .refuse(&GrantName::read(grant), scopes)
        .map_err(IdentityError::Refused)?;
    Ok(scopes.clone())
}

/// The SHA-256 of `bytes` as lowercase hex: how an invite code is kept.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `bytes` random bytes from the host's source, base64url without padding.
pub(crate) fn random_b64(host: &Host, bytes: usize) -> Result<String, IdentityError> {
    use base64::Engine;
    let mut buf = vec![0u8; bytes];
    fill_random(host, &mut buf)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf))
}

/// The sentence a draw that came back all zeros is refused with.
pub(crate) const ZERO_RANDOM: &str = "the random source returned only zero bytes";

/// Fill `buf` from the host's source, and refuse a buffer that comes back all zeros.
///
/// ★ Not a copy (ledger #5517): the owner asked that every code, token and challenge the
/// library draws refuse an all-zero buffer, the shape of a source that returned `Ok` without
/// filling it ([`Random::fill`](crate::Random::fill)'s buffer arrives zeroed).
pub(crate) fn fill_random(host: &Host, buf: &mut [u8]) -> Result<(), IdentityError> {
    host.random.fill(buf).map_err(IdentityError::Random)?;
    if !buf.is_empty() && buf.iter().all(|b| *b == 0) {
        return Err(IdentityError::Random(ZERO_RANDOM.to_string()));
    }
    Ok(())
}
