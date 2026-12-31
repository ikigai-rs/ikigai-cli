//! People and passkeys in `clients.json`, and the people migration (ledger #4305, #4368,
//! #4432).
//!
//! ★ **People** live in `clients.json`, not a file of their own:
//! `"people": { "<id>": { "label": "brian", "grants": ["brian"] } }`, and each passkey entry
//! names `"person": "<person IRI>"` and `"rp_id"` in place of its own grants (its `grants`,
//! and `grant` for a person with one, stay as a copy of its person's that only an older release
//! of the host reads, so a downgrade still starts, ledger #4368). A passkey and the person it
//! names are written together, under the one clients lock, in one rename: no reader ever sees a
//! passkey naming a person who is not there yet. An entry from before people is read as a
//! person of its own ([`parse_passkeys`]) and written so at the next start, or before the next
//! write ([`migrate_people`]). What follows says "a passkey's grants": they are its person's.
//!
//! Copied from `ikigai-gonk`'s `src/identity.rs` at `4d5d4d6f` (ledger #5516): every rule,
//! check order and sentence as it was there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::certificate::parse_enrolment;
use crate::files::{pretty, read_object, write_private, FileLock};
use crate::{Host, IdentityError, PersonId};

/// The relying-party id a passkey entry with no `rp_id` was registered at: every passkey
/// enrolled before sites (ledger #4367) was registered at `localhost`.
pub const LOCAL_RP_ID: &str = "localhost";

impl Host {
    /// The stable IRI of the passkey enrolled under `credential_id` (base64url, so the tail
    /// needs no escaping).
    pub fn passkey_iri(&self, credential_id: &str) -> String {
        format!("{}{credential_id}", self.iri.passkey)
    }

    /// The credential id a [`passkey_iri`](Self::passkey_iri) names, or `None` for any other
    /// text — a plain-name author written by hand, or by the cli.
    pub fn passkey_credential<'a>(&self, author: &'a str) -> Option<&'a str> {
        author.strip_prefix(self.iri.passkey.as_str())
    }

    /// The IRI of the person `id` names.
    pub fn person_iri(&self, id: &str) -> String {
        format!("{}{id}", self.iri.person)
    }

    /// The id a [`person_iri`](Self::person_iri) names, or `None` for any other text.
    pub fn person_id<'a>(&self, iri: &'a str) -> Option<&'a str> {
        iri.strip_prefix(self.iri.person.as_str())
            .filter(|id| !id.is_empty())
    }

    /// The file [`migrate_people`] keeps the pre-migration `clients.json` in.
    pub fn people_backup(&self) -> PathBuf {
        self.clients_json()
            .with_file_name("clients.json.before-people")
    }
}

/// The person id an enrollment from before people existed is migrated to: the first 9 bytes
/// of the SHA-256 of its credential id, base64url (12 characters). Derived, not random, so a
/// file read before its migration is written names the same person the migration writes, and
/// a second migration has nothing to decide.
fn migrated_person_id(credential_id: &str) -> String {
    let digest = Sha256::digest(credential_id.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..9])
}

/// A fresh person id: 9 random bytes from the host's [`Random`](crate::Random), base64url
/// (12 characters).
pub fn new_person_id(host: &Host) -> Result<PersonId, IdentityError> {
    crate::files::random_b64(host, 9).map(PersonId::new)
}

/// One enrolled passkey, as `clients.json` holds it (gonk's `identity::Enrolled`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    /// base64url of the credential id.
    pub credential_id: String,
    /// The person this passkey names ([`Host::person_iri`]). Several passkeys may name one
    /// person.
    pub person: String,
    /// The WebAuthn relying-party id this passkey was registered at. A passkey signs in only
    /// at that relying party.
    pub rp_id: String,
    /// ★ Its PERSON's grant names (ledger #4305): grants live on the person, so every passkey
    /// of one person holds the same list, in the order they were added, never empty. A grant is
    /// shared by every passkey that holds it, so a passkey is WIDENED by adding a grant to its
    /// own list, never by editing a shared grant (ledger #3388).
    pub grants: Vec<String>,
    /// A human label.
    pub label: String,
    /// base64url of the SPKI DER public key.
    pub public_key: String,
    /// The highest signature counter seen.
    pub sign_count: u32,
}

impl Passkey {
    /// The grant names as one line for a person: `brian`, or `brian, reviewer`.
    pub fn grant_names(&self) -> String {
        self.grants.join(", ")
    }
}

/// One person, as the `people` section of `clients.json` holds it (ledger #4305).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The person's label: what an author naming the person, or any of its passkeys, reads as.
    pub label: String,
    /// The grant names every passkey of this person holds, never empty.
    pub grants: Vec<String>,
}

/// Every enrolled passkey, by credential id. Absent file or key: none.
pub fn read_passkeys(host: &Host) -> Result<BTreeMap<String, Passkey>, IdentityError> {
    let doc = read_object(&host.clients_json())?;
    parse_passkeys(host, &doc).map_err(IdentityError::Invalid)
}

/// The passkeys of a `clients.json` document, by credential id, each with its person's grants
/// and label. An entry from before people is read as the person [`migrate_people`] will write.
pub fn parse_passkeys(
    host: &Host,
    doc: &Map<String, Value>,
) -> Result<BTreeMap<String, Passkey>, String> {
    let mut out = BTreeMap::new();
    let Some(map) = doc.get("passkeys") else {
        return Ok(out);
    };
    let map = map
        .as_object()
        .ok_or("`passkeys` in clients.json must be an object of credential id → entry")?;
    let people = parse_people(doc)?;
    for (id, entry) in map {
        let field = |name: &str| {
            entry
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("passkey `{id}` has no `{name}`"))
        };
        let (person, grants, label) = match entry.get("person") {
            None | Some(Value::Null) => {
                // An enrollment from before people (ledger #4305): its own person, carrying
                // its grants, exactly as [`migrate_people`] writes it.
                let grants = entry_grants(id, entry)?;
                let label = field("label").unwrap_or_else(|_| grants[0].clone());
                let pid = migrated_person_id(id);
                // ★ Unless that person already exists (ledger #4368): an old-form entry put
                // back by hand, or rewritten by an older release, holds its PERSON's grants, as
                // the migration will make it, never a list of its own beside the person's.
                let grants = people.get(&pid).map_or(grants, |p| p.grants.clone());
                (host.person_iri(&pid), grants, label)
            }
            Some(Value::String(iri)) => {
                let who = host
                    .person_id(iri)
                    .and_then(|pid| people.get(pid))
                    .ok_or_else(|| {
                        format!("passkey `{id}` names person `{iri}`, who is not in `people`")
                    })?;
                let label = field("label").unwrap_or_else(|_| who.label.clone());
                (iri.clone(), who.grants.clone(), label)
            }
            Some(_) => return Err(format!("passkey `{id}`'s `person` must be a person IRI")),
        };
        out.insert(
            id.clone(),
            Passkey {
                credential_id: id.clone(),
                person,
                rp_id: field("rp_id").unwrap_or_else(|_| LOCAL_RP_ID.to_string()),
                label,
                grants,
                public_key: field("public_key")?,
                sign_count: entry
                    .get("sign_count")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0),
            },
        );
    }
    Ok(out)
}

/// The `people` section of `clients.json`, by person id. Absent: none.
pub fn parse_people(doc: &Map<String, Value>) -> Result<BTreeMap<String, Person>, String> {
    let mut out = BTreeMap::new();
    let Some(map) = doc.get("people") else {
        return Ok(out);
    };
    let map = map
        .as_object()
        .ok_or("`people` in clients.json must be an object of person id → entry")?;
    for (id, entry) in map {
        let grants = entry_grants(id, entry).map_err(|e| e.replacen("passkey", "person", 1))?;
        let label = entry
            .get("label")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| grants[0].clone());
        out.insert(id.clone(), Person { label, grants });
    }
    Ok(out)
}

/// What one [`migrate`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Migration {
    /// How many passkey entries from before people now name a person.
    pub migrated: usize,
    /// The file holding `clients.json` as it was before them: [`Host::people_backup`], or a
    /// stamped `clients.json.before-people-<UTC>` beside it when that one already held an
    /// older file (a re-upgrade after a rollback, ledger #4368). `None` when none migrated.
    pub backup: Option<PathBuf>,
    /// How many migrated entries' compatibility `grants` were rewritten to their person's.
    pub mirrored: usize,
}

/// Give every enrollment from before people its person (ledger #4305), under the clients
/// lock. Returns how many passkeys were migrated.
pub fn migrate_people(host: &Host) -> Result<usize, IdentityError> {
    migrate(host).map(|m| m.migrated)
}

/// Give every enrollment from before people its own person (ledger #4305): a new `people`
/// entry carrying that passkey's label and grants, and `person` and `rp_id` on the passkey.
/// Nothing is merged: two passkeys become two people, and `passkey attach` is how an operator
/// makes them one. The new file is written whole and renamed into place. A file with nothing
/// to change is not written, so a second run changes nothing.
///
/// ★ **The backup is always a file from before people** (ledger #4368). Every writer of
/// `clients.json` that holds passkeys runs this first, under the lock it holds, so no new-form
/// entry is written before the first backup. The first is [`Host::people_backup`], never
/// overwritten while it can be read as text; when it is there and differs from the file being migrated now (a rollback
/// restored it, an older release changed it, and this is the re-upgrade), the file is kept as a
/// stamped one beside it and that is the one [`Migration::backup`] names.
///
/// ★ **An old-form entry whose person already exists** (put back by hand from a backup, or
/// written by `passkey attach` or an older release) is pointed at that person: its own grants
/// are dropped, never copied over the person's, and a difference is reported.
///
/// ★ **Every migrated entry keeps its person's grants as `grants`** (`mirror_grants`), so
/// an older release still starts on the file. A mirror that differs from its person's list is
/// rewritten here, with a warning.
///
/// Takes the clients lock. Returns what it did and which backup holds the file before.
pub fn migrate(host: &Host) -> Result<Migration, IdentityError> {
    match std::fs::metadata(host.clients_json()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Migration::default()),
        _ => {}
    }
    let lock = host.lock_clients()?;
    migrate_locked(host, &lock)
}

/// The sentence a start (or a cli write) prints after a migration that did something.
pub fn migration_line(host: &Host, done: &Migration) -> Option<String> {
    let backup = done.backup.as_ref()?;
    Some(format!(
        "{} gave {} passkey(s) a person each in {} (the file before is {})",
        host.log_prefix_short,
        done.migrated,
        host.clients_json().display(),
        backup.display()
    ))
}

/// Set a passkey entry's compatibility grants to its person's (ledger #4368): `grants`, and
/// `grant` too when the person holds exactly one. This library ignores both on an entry that
/// names a person; every release of the host from before people reads them (gonk
/// ledger-v0.18.0 through v0.24.x read `grant`, v0.25.0 `grants`, refusing the two when they
/// disagree), so a downgrade starts and signs each passkey in with its person's grants. Returns
/// whether it changed.
pub(crate) fn mirror_grants(object: &mut Map<String, Value>, grants: &[String]) -> bool {
    let before = (object.get("grants").cloned(), object.get("grant").cloned());
    object.insert("grants".to_string(), json!(grants));
    match grants {
        [one] => object.insert("grant".to_string(), Value::String(one.clone())),
        _ => object.remove("grant"),
    };
    before != (object.get("grants").cloned(), object.get("grant").cloned())
}

/// [`migrate`], under a clients lock the caller holds.
pub(crate) fn migrate_locked(host: &Host, lock: &FileLock) -> Result<Migration, IdentityError> {
    let staged = Staged::read(host, lock)?;
    if !staged.due() {
        return Ok(staged.done);
    }
    let doc = staged.doc.clone();
    staged.commit(host, doc)
}

/// `clients.json` read under the clients lock and migrated IN MEMORY ([`migrate_doc`]), not
/// yet written (ledger #4432). A command validates itself against [`Staged::doc`], the file
/// as the migration leaves it, and only a command that will succeed calls [`Staged::commit`]:
/// ONE write of the file, the migration and the change together, with the pre-people backup
/// taken just before it. A refusal returns before any write, so it leaves the file
/// byte-identical and takes no backup.
pub(crate) struct Staged {
    /// The file as it is on disk; `None` when there is none.
    before: Option<String>,
    /// The file as the migration leaves it (unchanged when none is due).
    pub(crate) doc: Map<String, Value>,
    /// What the migration will have done once committed (no backup yet).
    done: Migration,
}

impl Staged {
    pub(crate) fn read(host: &Host, _lock: &FileLock) -> Result<Staged, IdentityError> {
        let path = host.clients_json();
        let before = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Staged {
                    before: None,
                    doc: Map::new(),
                    done: Migration::default(),
                })
            }
            Err(e) => {
                return Err(IdentityError::File(format!(
                    "reading {}: {e}",
                    path.display()
                )))
            }
        };
        let doc = read_object(&path)?;
        let (doc, done) = migrate_doc(host, &path, doc).map_err(IdentityError::Invalid)?;
        Ok(Staged {
            before: Some(before),
            doc,
            done,
        })
    }

    /// Whether the migration has anything to write.
    fn due(&self) -> bool {
        self.done.migrated > 0 || self.done.mirrored > 0
    }

    /// The enrolled passkeys of the migrated file, checked as [`checked_passkeys`] checks
    /// the file on disk: the file as it is must parse as the QUIC door reads it.
    pub(crate) fn checked_passkeys(
        &self,
        host: &Host,
    ) -> Result<BTreeMap<String, Passkey>, IdentityError> {
        let path = host.clients_json();
        if let Some(text) = &self.before {
            parse_enrolment(text)
                .map_err(|e| IdentityError::Invalid(format!("{}: {e}", path.display())))?;
        }
        parse_passkeys(host, &self.doc)
            .map_err(|e| IdentityError::Invalid(format!("{}: {e}", path.display())))
    }

    /// Write `doc` (the migrated file with the command's change) as the new `clients.json`:
    /// checked first, then the pre-people backup when this write migrates, then the file.
    pub(crate) fn commit(
        self,
        host: &Host,
        doc: Map<String, Value>,
    ) -> Result<Migration, IdentityError> {
        let text = pretty(&Value::Object(doc))?;
        // What is written must still be what the QUIC door reads.
        parse_enrolment(&text)?;
        let mut done = self.done;
        if done.migrated > 0 {
            if let Some(before) = &self.before {
                done.backup = Some(people_backup_of(host, before)?);
            }
        }
        write_private(&host.clients_json(), &text)?;
        Ok(done)
    }
}

/// Keep `before` (the file from before people) as [`Host::people_backup`], or as a stamped
/// file beside it when that one already holds a different file. Returns the file it is in.
fn people_backup_of(host: &Host, before: &str) -> Result<PathBuf, IdentityError> {
    let first = host.people_backup();
    match std::fs::read_to_string(&first) {
        Ok(kept) if kept == before => Ok(first),
        Ok(_) => {
            let stamp = crate::migration::stamp_compact(now_seconds() * 1000);
            let mut fresh = first.with_file_name(format!("clients.json.before-people-{stamp}"));
            let mut n = 1;
            while fresh.exists() {
                n += 1;
                fresh = first.with_file_name(format!("clients.json.before-people-{stamp}-{n}"));
            }
            write_private(&fresh, before)?;
            Ok(fresh)
        }
        Err(_) => {
            write_private(&first, before)?;
            Ok(first)
        }
    }
}

/// Seconds since the epoch, from the wall clock: the stamp of a second people backup, as gonk
/// stamps it (copied, not changed: the migration takes no clock).
#[allow(clippy::disallowed_methods)] // A file-writing migration: native only, never wasm.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The migration [`migrate_locked`] describes, on `doc` in memory: returns the file as it
/// leaves it and what it did. Writes nothing but a warning on standard error.
fn migrate_doc(
    host: &Host,
    path: &Path,
    mut doc: Map<String, Value>,
) -> Result<(Map<String, Value>, Migration), String> {
    let enrolled = parse_passkeys(host, &doc)?;
    let mut passkeys = match doc.remove("passkeys") {
        Some(Value::Object(map)) => map,
        other => {
            if let Some(value) = other {
                doc.insert("passkeys".to_string(), value);
            }
            return Ok((doc, Migration::default()));
        }
    };
    let had_people = doc.contains_key("people");
    let mut people = match doc.remove("people") {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Err("`people` in clients.json must be an object".to_string()),
    };
    let mut done = Migration::default();
    let had_person: BTreeSet<String> = passkeys
        .iter()
        .filter(|(_, entry)| entry.get("person").is_some_and(|p| !p.is_null()))
        .map(|(id, _)| id.clone())
        .collect();
    for (id, entry) in passkeys.iter_mut() {
        let Some(object) = entry.as_object_mut() else {
            continue;
        };
        if object.get("person").is_some_and(|p| !p.is_null()) {
            continue;
        }
        let e = &enrolled[id];
        let pid = host.person_id(&e.person).unwrap_or_default().to_string();
        if people.contains_key(&pid) {
            // `e.grants` are already the person's (`parse_passkeys`); the entry's own are
            // reported when they differ, then dropped.
            let own = entry_grants(id, &Value::Object(object.clone())).unwrap_or_default();
            if own != e.grants {
                eprintln!(
                    "{} passkey `{id}` in {} was an entry from before people (put back by hand, \
                     or written by an older {}) whose person `{}` already exists: it now names \
                     that person and holds its grants ({}); its own ({}) were dropped",
                    host.log_prefix,
                    path.display(),
                    host.name,
                    e.person,
                    e.grant_names(),
                    own.join(", ")
                );
            }
        } else {
            people.insert(pid, json!({ "label": e.label, "grants": e.grants }));
        }
        object.insert("person".to_string(), Value::String(e.person.clone()));
        object.insert("rp_id".to_string(), Value::String(e.rp_id.clone()));
        done.migrated += 1;
    }
    // The mirror on every entry naming a person, the just-migrated ones included.
    let lists = parse_people(&Map::from_iter([(
        "people".to_string(),
        Value::Object(people.clone()),
    )]))?;
    for (id, entry) in passkeys.iter_mut() {
        let Some(object) = entry.as_object_mut() else {
            continue;
        };
        let Some(person) = object
            .get("person")
            .and_then(Value::as_str)
            .and_then(|iri| host.person_id(iri))
            .and_then(|pid| lists.get(pid))
        else {
            continue;
        };
        let had = object.get("grants").cloned();
        if mirror_grants(object, &person.grants) {
            if had.is_some() && had_person.contains(id) {
                eprintln!(
                    "{} passkey `{id}`'s `grants` in {} differed from its person's; rewrote \
                     them to {} (only an older {} reads them)",
                    host.log_prefix,
                    path.display(),
                    person.grants.join(", "),
                    host.name
                );
            }
            done.mirrored += 1;
        }
    }
    if done.migrated > 0 || done.mirrored > 0 || had_people {
        doc.insert("people".to_string(), Value::Object(people));
    }
    doc.insert("passkeys".to_string(), Value::Object(passkeys));
    Ok((doc, done))
}

/// A passkey entry's grant names: the list form `"grants": ["a", "b"]` this library writes, or
/// the single-name form `"grant": "a"` every earlier release wrote (still read; written only as
/// the mirror an older release reads, [`mirror_grants`]).
/// Refused when it names none, when a name is not a string, or when both forms disagree.
fn entry_grants(id: &str, entry: &Value) -> Result<Vec<String>, String> {
    let single = match entry.get("grant") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) => Some(name.clone()),
        Some(_) => return Err(format!("passkey `{id}`'s `grant` must be a name")),
    };
    let listed = match entry.get("grants") {
        None | Some(Value::Null) => None,
        Some(Value::Array(names)) => Some(
            names
                .iter()
                .map(|name| name.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(|| format!("passkey `{id}`'s `grants` must be a list of names"))?,
        ),
        Some(_) => return Err(format!("passkey `{id}`'s `grants` must be a list of names")),
    };
    let grants = match (listed, single) {
        (Some(listed), Some(single)) if listed != [single.clone()] => {
            return Err(format!(
                "passkey `{id}` has both `grant` and `grants`, and they disagree"
            ))
        }
        (Some(listed), _) => listed,
        (None, Some(single)) => vec![single],
        (None, None) => return Err(format!("passkey `{id}` has no `grants`")),
    };
    if grants.is_empty() || grants.iter().any(String::is_empty) {
        return Err(format!("passkey `{id}` names no grant"));
    }
    let mut seen = BTreeSet::new();
    if let Some(twice) = grants.iter().find(|name| !seen.insert(name.as_str())) {
        return Err(format!("passkey `{id}` names grant `{twice}` twice"));
    }
    Ok(grants)
}

/// Write one passkey entry into `clients.json`, keeping every other key (the QUIC clients,
/// the default) exactly as it was. The caller holds `lock` from the read it decided on to
/// here, so no other change to the file lands in between and is undone (ledger #2776).
///
/// ★ Not public: it asks no policy, checks no grant name and writes no `passkeys.log` line, and
/// nothing says `lock` is this host's clients lock. Its callers do all four.
pub(crate) fn write_passkey(
    host: &Host,
    lock: &FileLock,
    entry: &Passkey,
) -> Result<(), IdentityError> {
    // ★ The migration first, under this lock (ledger #4368), so the backup it keeps is the
    // file from before people, never one this write already changed; and in the same write
    // as the change (ledger #4432).
    let staged = Staged::read(host, lock)?;
    write_staged(host, staged, entry)
}

/// [`write_passkey`] on a file already [`Staged`]: the migration and this entry, one write.
pub(crate) fn write_staged(
    host: &Host,
    staged: Staged,
    entry: &Passkey,
) -> Result<(), IdentityError> {
    let mut doc = staged.doc.clone();
    put_passkey(host, &mut doc, entry).map_err(IdentityError::Invalid)?;
    committed_by_cli(host, staged, doc)
}

/// Put one passkey entry, and its person's grants, into a `clients.json` document.
fn put_passkey(host: &Host, doc: &mut Map<String, Value>, entry: &Passkey) -> Result<(), String> {
    let mut passkeys = match doc.remove("passkeys") {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Err("`passkeys` in clients.json must be an object".to_string()),
    };
    let mut people = match doc.remove("people") {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Err("`people` in clients.json must be an object".to_string()),
    };
    let pid = host
        .person_id(&entry.person)
        .ok_or_else(|| format!("passkey `{}` names no person", entry.label))?;
    // ★ Grants are the person's (ledger #4305): writing this passkey's list writes its
    // person's, which every other passkey of that person reads. The person's label stays.
    let label = people
        .get(pid)
        .and_then(|p| p.get("label"))
        .and_then(Value::as_str)
        .unwrap_or(&entry.label)
        .to_string();
    people.insert(
        pid.to_string(),
        json!({ "label": label, "grants": entry.grants }),
    );
    passkeys.insert(
        entry.credential_id.clone(),
        json!({
            "person": entry.person,
            "rp_id": entry.rp_id,
            "label": entry.label,
            "public_key": entry.public_key,
            "sign_count": entry.sign_count,
        }),
    );
    // Every passkey of the person keeps its grants as an older release reads them.
    for other in passkeys.values_mut() {
        if let Some(object) = other.as_object_mut() {
            if object.get("person").and_then(Value::as_str) == Some(entry.person.as_str()) {
                mirror_grants(object, &entry.grants);
            }
        }
    }
    doc.insert("people".to_string(), Value::Object(people));
    doc.insert("passkeys".to_string(), Value::Object(passkeys));
    Ok(())
}

/// [`Staged::commit`] from a writer, printing what the migration did as a start does.
pub(crate) fn committed_by_cli(
    host: &Host,
    staged: Staged,
    doc: Map<String, Value>,
) -> Result<(), IdentityError> {
    let done = staged.commit(host, doc)?;
    if let Some(line) = migration_line(host, &done) {
        eprintln!("{line}");
    }
    Ok(())
}

/// Every enrolled passkey, checked the way a change to the file is checked: `clients.json`
/// must parse as the QUIC door reads it AND every passkey entry must be whole. A file that is
/// not is reported, never repaired: `Err` names what is wrong.
pub fn checked_passkeys(host: &Host) -> Result<BTreeMap<String, Passkey>, IdentityError> {
    let path = host.clients_json();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            parse_enrolment(&text)
                .map_err(|e| IdentityError::Invalid(format!("{}: {e}", path.display())))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            return Err(IdentityError::File(format!(
                "reading {}: {e}",
                path.display()
            )))
        }
    }
    read_passkeys(host).map_err(|e| IdentityError::Invalid(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{common::gonk_host, operator, Which};

    /// Ledger #2776, the library's part of `a_revoke_is_not_undone_by_a_concurrent_sign_in`: a
    /// sign-in writes its counter back holding the clients lock from its read to its write, and
    /// only for a passkey still enrolled. A revoke racing it waits for that lock, so it is never
    /// undone; a sign-in after it finds the passkey gone and writes nothing back.
    #[test]
    fn a_revoke_is_not_undone_by_a_concurrent_counter_write() {
        for round in 0..30 {
            let home = tempfile::tempdir().unwrap();
            let host = gonk_host(home.path());
            std::fs::create_dir_all(host.dir()).unwrap();
            std::fs::write(
                host.clients_json(),
                r#"{"passkeys":{"cGhvbmU":{"grant":"viewer","label":"phone","public_key":"BBBB"}}}"#,
            )
            .unwrap();
            migrate(&host).unwrap();
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    barrier.wait();
                    // What a sign-in does with a moved counter (part 3 moves the sign-in itself).
                    let lock = host.lock_clients().unwrap();
                    if let Some(mut phone) = read_passkeys(&host).unwrap().remove("cGhvbmU") {
                        phone.sign_count += 1;
                        write_passkey(&host, &lock, &phone).unwrap();
                    }
                });
                s.spawn(|| {
                    barrier.wait();
                    operator::revoke(&host, Which::Label("phone"), 0).unwrap();
                });
            });
            assert!(
                !read_passkeys(&host).unwrap().contains_key("cGhvbmU"),
                "round {round}: the revoked passkey is enrolled again"
            );
        }
    }
}
