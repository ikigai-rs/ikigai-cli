//! What an operator's command writes, with no session open: the grant writers, invites, and
//! the passkey commands (`revoke`, `end_sessions`, `attach`, `add_grant`, `remove_grant`).
//!
//! ★ **A function here that writes `clients.json` runs the people step in memory first**
//! ([`crate::people`]'s `Staged`), checks its own change against the file as the migration
//! leaves it, and writes the migration only with its own change, in one rename: a refusal
//! leaves the file byte for byte as it was and takes no backup (ledger #4432).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::files::{
    check_grants, parse_grants, pretty, private_dir, random_b64, read_grants, read_object,
    scopes_for_grant, sha256_hex, valid_name, write_private,
};
use crate::passkeys_log::{encoded, record, record_with, LogClass, BY_OWNER};
use crate::people::{
    checked_passkeys, parse_passkeys, parse_people, read_passkeys, write_passkey, write_staged,
    Passkey, Person, Staged,
};
use crate::{GrantName, Host, IdentityError, Unrecorded};

/// What writing a scope list under a grant name would do to the grant already there.
///
/// ★ **A silent narrowing of authority is the same class of defect as a silent widening, and
/// arguably worse**, because nothing fails until someone clicks a button (ledger #435). A
/// forced invite used to rewrite a hand-widened grant back to what its flags could express
/// and say nothing about what it dropped. So every rewrite of an existing grant is described
/// in both directions — a refusal names what it WOULD remove and add, and a forced write
/// prints what it DID.
///
/// Compared as SETS: a reordering is no change, so it is neither refused nor reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantDiff {
    /// Whether a grant of that name was already in the file.
    pub existed: bool,
    /// Scopes the existing grant holds that the new list does not — what a write takes away.
    pub removed: Vec<String>,
    /// Scopes the new list holds that the existing grant does not — what a write hands out.
    pub added: Vec<String>,
}

impl GrantDiff {
    /// The change from `existing` (a grant's JSON value, if there is one) to `wanted`.
    ///
    /// A malformed existing value — not an array, or with non-string members — is read as
    /// the strings it does hold, so a forced write can still replace it and say what it
    /// replaced.
    pub fn against(existing: Option<&Value>, wanted: &[String]) -> GrantDiff {
        let Some(existing) = existing else {
            return GrantDiff::default();
        };
        // A grant stored as an object holds its list under `scopes` ([`parse_grants`]).
        let held: Vec<String> = existing
            .as_array()
            .or_else(|| existing.get("scopes").and_then(Value::as_array))
            .map(|scopes| {
                scopes
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        GrantDiff {
            existed: true,
            removed: held
                .iter()
                .filter(|scope| !wanted.contains(scope))
                .cloned()
                .collect(),
            added: wanted
                .iter()
                .filter(|scope| !held.contains(scope))
                .cloned()
                .collect(),
        }
    }

    /// Whether the write would change an EXISTING grant — what needs `--force`.
    pub fn changes(&self) -> bool {
        self.existed && !(self.removed.is_empty() && self.added.is_empty())
    }

    /// Whether the write would take authority away from an existing grant.
    pub fn narrows(&self) -> bool {
        self.existed && !self.removed.is_empty()
    }

    /// One line per scope, `removes` first: what an operator reads before (or after) a
    /// `--force`.
    ///
    /// ```
    /// use ikigai_identity::GrantDiff;
    /// let existing = serde_json::json!(["urn:cap:net:localhost", "urn:cap:annotate"]);
    /// let change = GrantDiff::against(
    ///     Some(&existing),
    ///     &["urn:cap:annotate".to_string(), "urn:cap:net:127.0.0.1".to_string()],
    /// );
    /// assert_eq!(
    ///     change.lines(),
    ///     "    removes  urn:cap:net:localhost\n    adds     urn:cap:net:127.0.0.1"
    /// );
    /// ```
    pub fn lines(&self) -> String {
        self.removed
            .iter()
            .map(|scope| format!("    removes  {scope}"))
            .chain(
                self.added
                    .iter()
                    .map(|scope| format!("    adds     {scope}")),
            )
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The refusal for a change written without `--force`, naming every scope it would move.
    pub fn refusal(&self, grant: &str, grants_json: &Path) -> String {
        let how = match (self.removed.is_empty(), self.added.is_empty()) {
            (false, true) => "NARROW it",
            (false, false) => "NARROW it and widen it",
            _ => "widen it",
        };
        format!(
            "grant `{grant}` already exists in {} with different scopes — nothing was \
             written. Replacing it would {how}:\n{}\nUse --force to replace it, which \
             changes every identity enrolled under it",
            grants_json.display(),
            self.lines()
        )
    }

    /// This change as the refusal [`IdentityError::GrantChanged`].
    pub(crate) fn refused(self, grant: &str, grants_json: &Path) -> IdentityError {
        IdentityError::GrantChanged {
            grant: grant.to_string(),
            file: grants_json.to_path_buf(),
            change: self,
        }
    }
}

/// The change writing `scopes` under `grant` would make to `grants.json` as it is now — read
/// BEFORE anything is written, so a command can refuse (or describe) the rewrite before it
/// mints a bundle or an invite.
pub fn grant_change(
    host: &Host,
    grant: &GrantName,
    scopes: &[String],
) -> Result<GrantDiff, IdentityError> {
    let grants = read_object(&host.grants_json())?;
    Ok(GrantDiff::against(grants.get(grant.as_str()), scopes))
}

/// Write one grant into `grants.json` alone — for an identity that is not a certificate (a
/// passkey invite). The same refusals as [`crate::certificate::enrol`]: the host's
/// [`ScopePolicy::refuse`](crate::ScopePolicy::refuse) always, and an existing grant with
/// different scopes unless `force`, because a grant name may be shared by a certificate and a
/// passkey and replacing it changes both.
pub fn put_grant(
    host: &Host,
    grant: &GrantName,
    scopes: &[String],
    force: bool,
) -> Result<(), IdentityError> {
    let grant = grant.as_str();
    valid_name(grant)?;
    host.scope_policy
        .refuse(&GrantName::read(grant), scopes)
        .map_err(IdentityError::Refused)?;
    private_dir(&host.state_dir)?;
    let _lock = host.lock_grants()?;
    let mut grants = read_object(&host.grants_json())?;
    let change = GrantDiff::against(grants.get(grant), scopes);
    if change.changes() && !force {
        return Err(change.refused(grant, &host.grants_json()));
    }
    grants.insert(grant.to_string(), json!(scopes));
    let text = pretty(&Value::Object(grants))?;
    parse_grants(&text)?;
    write_private(&host.grants_json(), &text)
}

/// What [`set_grant`] did (or, refused, would have done) to one grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSet {
    /// What the write changes against the grant already there ([`GrantDiff`]).
    pub change: GrantDiff,
    /// Whether `grants.json` was written. An existing grant already holding exactly these
    /// scopes is left alone: nothing to write, no backup.
    pub wrote: bool,
    /// The copy of the file as it was, when there was a file to copy.
    pub backup: Option<PathBuf>,
}

/// ★ **`grant set`** (ledger #3852): write `scopes` as grant `grant` in the host's
/// `grants.json` and touch nothing else — no bundle, no enrollment, no invite, and
/// `clients.json` is never read.
///
/// The exact-scope rules of every grant writer ([`put_grant`], [`crate::certificate::enrol`]):
/// a scope the host's policy refuses is refused; a NEW grant is written; an existing grant
/// with a different set is refused without `force`, naming every scope it would remove and
/// add ([`GrantDiff::refusal`]); with `force` its scopes are written whole. A grant stored as
/// an object (`{"scopes": [...]}`) keeps its other fields.
///
/// Under the grants lock, the file backed up beside itself as
/// `grants.json.bak-{stamp}-grant-set` (`stamp` from `now_millis`, UTC), the result checked as
/// a server would check it at startup, then written through a temporary renamed over it.
///
/// # Errors
///
/// A name that cannot be a grant, a refused scope, an unreadable or unparsable file, a
/// rewrite without `force`, or a failed write. On any error nothing is written.
pub fn set_grant(
    host: &Host,
    grant: &GrantName,
    scopes: &[String],
    force: bool,
    now_millis: u64,
) -> Result<GrantSet, IdentityError> {
    let grant = grant.as_str();
    valid_name(grant)?;
    if scopes.is_empty() {
        return Err(IdentityError::NoScope {
            grant: grant.to_string(),
        });
    }
    host.scope_policy
        .refuse(&GrantName::read(grant), scopes)
        .map_err(IdentityError::Refused)?;
    let file = host.grants_json();
    // The directory first: with none there is no lock to take (a first grant on a fresh home).
    private_dir(host.dir())?;
    let _lock = host.lock_grants()?;
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(IdentityError::File(format!(
                "reading {}: {e}",
                file.display()
            )))
        }
    };
    let mut doc = match &text {
        None => serde_json::Map::new(),
        Some(text) => match serde_json::from_str(text)
            .map_err(|e| IdentityError::File(format!("{}: not valid JSON: {e}", file.display())))?
        {
            Value::Object(doc) => doc,
            _ => {
                return Err(IdentityError::File(format!(
                    "{}: must be a JSON object",
                    file.display()
                )))
            }
        },
    };
    let change = GrantDiff::against(doc.get(grant), scopes);
    if change.changes() && !force {
        return Err(change.refused(grant, &file));
    }
    if change.existed && !change.changes() {
        return Ok(GrantSet {
            change,
            wrote: false,
            backup: None,
        });
    }
    let list = Value::Array(scopes.iter().cloned().map(Value::String).collect());
    match doc.get_mut(grant) {
        Some(Value::Object(fields)) => {
            fields.insert("scopes".to_string(), list);
        }
        _ => {
            doc.insert(grant.to_string(), list);
        }
    }
    let written = pretty(&Value::Object(doc))?;
    // What is written must be what the server will read, and start on.
    check_grants(host, &parse_grants(&written)?)?;
    let backup = match &text {
        Some(text) => {
            let backup = crate::migration::backup_path(&file, now_millis, "grant-set");
            write_private(&backup, text)?;
            Some(backup)
        }
        None => None,
    };
    write_private(&file, &written)?;
    Ok(GrantSet {
        change,
        wrote: true,
        backup,
    })
}

/// Create an invite for `grant`, writing the grant's scopes into `grants.json` first
/// ([`put_grant`]). Returns the one-time code — the only copy; the file keeps its SHA-256. The
/// code's 24 bytes come from the host's [`Random`](crate::Random).
///
/// An existing grant with DIFFERENT scopes is refused unless `force`, exactly as a
/// certificate's enrollment refuses — the same grant name may be shared by a certificate and a
/// passkey, and that sharing is the point, so silently replacing it would change the other
/// identity's authority too.
///
/// The grant is written before the invite: when the random source or `invites.json` then fails,
/// the grant stays as written. `minutes` is not bounded here; the host's command bounds it (gonk:
/// 1 to 1440).
pub fn invite(
    host: &Host,
    grant: &GrantName,
    scopes: &[String],
    force: bool,
    minutes: u64,
    now: u64,
) -> Result<String, IdentityError> {
    put_grant(host, grant, scopes, force)?;
    let code = random_b64(host, 24)?;
    // Held from the read to the rename, so a redeem landing in between is not undone (#2777).
    let _lock = host.lock_invites()?;
    let mut doc = read_object(&host.invites_json())?;
    // Expired invites are dropped whenever the file is written, so it does not grow.
    doc.retain(|_, entry| entry.get("expires").and_then(Value::as_u64).unwrap_or(0) > now);
    doc.insert(
        sha256_hex(code.as_bytes()),
        json!({ "grant": grant.as_str(), "expires": now + minutes * 60 }),
    );
    write_private(&host.invites_json(), &pretty(&Value::Object(doc))?)?;
    Ok(code)
}

/// An invite that enrolls a new passkey of an EXISTING person (`passkey invite --person`,
/// ledger #4305) instead of a person of its own: the enrollment names that person and holds
/// its grants, at once. Returns the code, the person's IRI and the person. No grant is
/// written; the invite records the person's first grant beside it, which is what an unlabeled
/// enrollment is labeled and what the sign-in page shows.
pub fn invite_person(
    host: &Host,
    person: &str,
    minutes: u64,
    now: u64,
) -> Result<(String, String, Person), IdentityError> {
    let (iri, who) = resolve_person(host, person)?;
    let code = random_b64(host, 24)?;
    let _lock = host.lock_invites()?;
    let mut doc = read_object(&host.invites_json())?;
    doc.retain(|_, entry| entry.get("expires").and_then(Value::as_u64).unwrap_or(0) > now);
    doc.insert(
        sha256_hex(code.as_bytes()),
        json!({ "grant": who.grants[0], "person": iri, "expires": now + minutes * 60 }),
    );
    write_private(&host.invites_json(), &pretty(&Value::Object(doc))?)?;
    Ok((code, iri, who))
}

/// Which passkey a command names: its label (a display name, so possibly shared) or its
/// credential id (exact).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which<'a> {
    /// Every passkey whose label is this; refused unless exactly one.
    Label(&'a str),
    /// The passkey with this credential id (base64url, as `passkey list` prints it).
    Credential(&'a str),
}

/// Remove ONE passkey from `clients.json` and append a [`LogClass::Revoked`] line to
/// [`Host::passkeys_log`] — what `passkey revoke` runs (ledger #313). Returns the passkey
/// removed.
///
/// ★ **Checked before and after, or nothing is written.** The file as it is must be whole
/// ([`checked_passkeys`]); a label must name exactly one passkey (two can share one, and
/// guessing between them would remove the wrong person); and the file as it WILL be must still
/// parse as both doors read it. A malformed file is refused rather than rewritten, so this
/// command can never be the edit that leaves the doors reading garbage.
///
/// A running host, reading this command's line, DELETES every session of the passkey, so
/// enrolling the same credential again or restoring the file cannot revive one (ledger #1824).
/// `grants.json` is left alone, as removing a client leaves it: a grant name may be shared.
///
/// The line is written AFTER the change, so it never claims a revocation that did not
/// happen; if it cannot be written the change stands and the error says so.
pub fn revoke(host: &Host, which: Which<'_>, now_ms: u64) -> Result<Passkey, IdentityError> {
    let lock = host.lock_clients()?;
    // ★ Migrated in memory, checked, and written only if it will succeed (ledger #4432).
    let staged = Staged::read(host, &lock)?;
    let target = pick_from(host, &staged.checked_passkeys(host)?, which)?;
    let mut doc = staged.doc.clone();
    let Some(Value::Object(mut passkeys)) = doc.remove("passkeys") else {
        return Err(IdentityError::Invalid(
            "`passkeys` in clients.json must be an object".to_string(),
        ));
    };
    passkeys.remove(&target.credential_id);
    doc.insert("passkeys".to_string(), Value::Object(passkeys));
    crate::people::committed_by_cli(host, staged, doc)?;
    drop(lock);
    record(host, LogClass::Revoked, &target, now_ms).map_err(|e| IdentityError::NotRecorded {
        what: Unrecorded::Revoked,
        label: target.label.clone(),
        file: host.passkeys_log(),
        error: e.to_string(),
    })?;
    Ok(target)
}

/// End every session of ONE passkey without revoking it — what `passkey logout --all` runs
/// (ledger #1824). Returns the passkey.
///
/// The sessions live in the server's memory and this runs in another process, so it appends a
/// [`LogClass::SessionsEnded`] line to [`Host::passkeys_log`] and the server ends them when it
/// next reads the log. `clients.json` is not written, so the passkey can sign in again at once.
/// A passkey is named exactly as [`revoke`] names one, and refused the same way.
pub fn end_sessions(host: &Host, which: Which<'_>, now_ms: u64) -> Result<Passkey, IdentityError> {
    let target = pick(host, which)?;
    record(host, LogClass::SessionsEnded, &target, now_ms).map_err(|e| {
        IdentityError::NotRecorded {
            what: Unrecorded::NothingEnded,
            label: target.label.clone(),
            file: host.passkeys_log(),
            error: e.to_string(),
        }
    })?;
    Ok(target)
}

/// Take ONE grant off the PERSON a passkey names in `clients.json` and append a
/// [`LogClass::GrantRemoved`] line to [`Host::passkeys_log`] — what `passkey remove-grant`
/// runs (ledger #3388). The person is named through one of its passkeys. Returns that passkey
/// as it is now.
///
/// ★ Grants are the person's (ledger #4305), so the person's list changes, and with it what
/// EVERY passkey of that person holds. Other people, the grant itself in `grants.json` (which
/// others may hold) and the person's other grants are left exactly as they were. The LAST
/// grant is refused — a person with none could never sign in; `passkey revoke` is the command
/// for a passkey. Checked before and after, as [`revoke`] is.
pub fn remove_grant(
    host: &Host,
    which: Which<'_>,
    grant: &str,
    now_ms: u64,
) -> Result<Passkey, IdentityError> {
    let lock = host.lock_clients()?;
    let staged = Staged::read(host, &lock)?;
    let mut target = pick_from(host, &staged.checked_passkeys(host)?, which)?;
    if !target.grants.iter().any(|g| g == grant) {
        return Err(IdentityError::GrantNotHeld {
            label: target.label.clone(),
            grant: grant.to_string(),
            holds: target.grant_names(),
        });
    }
    if target.grants.len() == 1 {
        return Err(IdentityError::OnlyGrant {
            label: target.label.clone(),
            grant: grant.to_string(),
            cli_name: host.cli_name.clone(),
        });
    }
    target.grants.retain(|g| g != grant);
    write_staged(host, staged, &target)?;
    drop(lock);
    record_with(
        host,
        LogClass::GrantRemoved,
        &target,
        now_ms,
        &format!(" removed={}", encoded(grant)),
    )
    .map_err(|e| IdentityError::NotRecorded {
        what: Unrecorded::GrantRemoved {
            grant: grant.to_string(),
        },
        label: target.label.clone(),
        file: host.passkeys_log(),
        error: e.to_string(),
    })?;
    Ok(target)
}

/// Add ONE grant to the PERSON a passkey names in `clients.json` and append a
/// [`LogClass::GrantAdded`] line to [`Host::passkeys_log`] — what `passkey grant add` runs
/// (ledger #3400). Returns the passkey as it is now.
///
/// The person is named through one of its passkeys, as [`revoke`] and [`remove_grant`] name
/// one, and only the person's list grows — which every passkey of that person reads (ledger
/// #4305). A grant `grants.json` does not define (or that resolves to no scopes, or to a
/// refused token) is refused, and so is one the person already holds; nothing is written then.
/// `grants.json` and every other person are unchanged.
///
/// The line is the one an invite's widening writes, with `by=owner` where that one has
/// `invite=sha256:…`. It is written under the clients lock with the change, and if it cannot
/// be written the change is undone.
///
/// ★ **No session is ended.** A live session simply holds the wider grant at its next request.
pub fn add_grant(
    host: &Host,
    which: Which<'_>,
    grant: &str,
    now_ms: u64,
) -> Result<Passkey, IdentityError> {
    let lock = host.lock_clients()?;
    let staged = Staged::read(host, &lock)?;
    let mut target = pick_from(host, &staged.checked_passkeys(host)?, which)?;
    if target.grants.iter().any(|g| g == grant) {
        return Err(IdentityError::GrantAlreadyHeld {
            label: target.label.clone(),
            grant: grant.to_string(),
            holds: target.grant_names(),
        });
    }
    let grants = read_grants(&host.grants_json())?;
    scopes_for_grant(host, &grants, grant).map_err(|e| IdentityError::GrantUndefined {
        why: Box::new(e),
        grant: grant.to_string(),
        cli_name: host.cli_name.clone(),
        file: host.grants_json(),
    })?;
    let before = target.clone();
    target.grants.push(grant.to_string());
    write_staged(host, staged, &target)?;
    let extra = format!(" added={} by={BY_OWNER}", encoded(grant));
    if let Err(e) = record_with(host, LogClass::GrantAdded, &target, now_ms, &extra) {
        // ★ No widening goes unrecorded: undone, under the same lock.
        write_passkey(host, &lock, &before)?;
        return Err(IdentityError::NotRecorded {
            what: Unrecorded::GrantNotAdded {
                grant: grant.to_string(),
            },
            label: target.label.clone(),
            file: host.passkeys_log(),
            error: e.to_string(),
        });
    }
    drop(lock);
    Ok(target)
}

/// The person `key` names (ledger #4305): a person IRI (as `passkey list` prints it), or the
/// label of exactly one person. Returns the IRI and the person.
pub fn resolve_person(host: &Host, key: &str) -> Result<(String, Person), IdentityError> {
    resolve_person_in(host, &read_object(&host.clients_json())?, key)
}

/// [`resolve_person`] in a `clients.json` document.
fn resolve_person_in(
    host: &Host,
    doc: &Map<String, Value>,
    key: &str,
) -> Result<(String, Person), IdentityError> {
    // Read through the passkeys too, so a person is found even in a file not yet migrated.
    let mut people: BTreeMap<String, Person> = parse_people(doc)
        .map_err(IdentityError::Invalid)?
        .into_iter()
        .map(|(id, p)| (host.person_iri(&id), p))
        .collect();
    for e in parse_passkeys(host, doc)
        .map_err(IdentityError::Invalid)?
        .into_values()
    {
        people.entry(e.person.clone()).or_insert(Person {
            label: e.label.clone(),
            grants: e.grants.clone(),
        });
    }
    let key = key.trim();
    if host.person_id(key).is_some() {
        return people
            .remove_entry(key)
            .ok_or_else(|| IdentityError::NoPersonIri {
                key: key.to_string(),
                cli_name: host.cli_name.clone(),
            });
    }
    let mut named: Vec<(String, Person)> =
        people.into_iter().filter(|(_, p)| p.label == key).collect();
    match named.len() {
        1 => Ok(named.remove(0)),
        0 => Err(IdentityError::NoPersonLabeled {
            key: key.to_string(),
            cli_name: host.cli_name.clone(),
        }),
        _ => Err(IdentityError::ManyPeopleLabeled {
            key: key.to_string(),
            iris: named.into_iter().map(|(iri, _)| iri).collect(),
        }),
    }
}

/// Attach the enrolled passkey `which` names to the person `person` names ([`resolve_person`]),
/// in place of the person it named — what `passkey attach` runs (ledger #4305), and how two
/// passkeys enrolled as two people become one. The passkey then holds that person's grants,
/// and its writes from now on are that person's. The person it named before is kept, with its
/// label and grants, even when no passkey names it any more: the record still names it, and
/// this passkey no longer signs in as it. Returns the passkey and the person IRI it
/// named before.
pub fn attach(
    host: &Host,
    which: Which<'_>,
    person: &str,
    now_ms: u64,
) -> Result<(Passkey, String), IdentityError> {
    let lock = host.lock_clients()?;
    let staged = Staged::read(host, &lock)?;
    let mut target = pick_from(host, &staged.checked_passkeys(host)?, which)?;
    let (iri, to) = resolve_person_in(host, &staged.doc, person)?;
    if target.person == iri {
        return Err(IdentityError::AlreadyAttached {
            label: target.label.clone(),
            person_label: to.label,
            iri,
        });
    }
    let before = target.clone();
    target.person = iri;
    target.grants = to.grants;
    write_staged(host, staged, &target)?;
    let extra = format!(
        " person={} before={} by={BY_OWNER}",
        encoded(&target.person),
        encoded(&before.person)
    );
    if let Err(e) = record_with(host, LogClass::Attached, &target, now_ms, &extra) {
        write_passkey(host, &lock, &before)?;
        return Err(IdentityError::NotRecorded {
            what: Unrecorded::NotAttached,
            label: target.label.clone(),
            file: host.passkeys_log(),
            error: e.to_string(),
        });
    }
    drop(lock);
    Ok((target, before.person))
}

/// The ONE enrolled passkey `which` names, from a file that is whole ([`checked_passkeys`]).
fn pick(host: &Host, which: Which<'_>) -> Result<Passkey, IdentityError> {
    pick_from(host, &checked_passkeys(host)?, which)
}

/// The ONE passkey of `enrolled` that `which` names.
fn pick_from(
    host: &Host,
    enrolled: &BTreeMap<String, Passkey>,
    which: Which<'_>,
) -> Result<Passkey, IdentityError> {
    let matches: Vec<&Passkey> = enrolled
        .values()
        .filter(|entry| match which {
            Which::Label(label) => entry.label == label,
            Which::Credential(id) => entry.credential_id == id,
        })
        .collect();
    let target = match (matches.as_slice(), which) {
        ([one], _) => (*one).clone(),
        ([], Which::Label(label)) => {
            return Err(IdentityError::NoPasskeyLabeled {
                label: label.to_string(),
                cli_name: host.cli_name.clone(),
            })
        }
        ([], Which::Credential(id)) => {
            return Err(IdentityError::NoPasskeyCredential {
                id: id.to_string(),
                cli_name: host.cli_name.clone(),
            })
        }
        (many, _) => {
            return Err(IdentityError::ManyPasskeysLabeled {
                ids: many.iter().map(|e| e.credential_id.clone()).collect(),
            });
        }
    };
    Ok(target)
}

/// Every enrolled passkey's IRI and the person IRI it names now (ledger #4305): what a
/// principal recorded before people is read as since. Read through the old form too, which
/// names the person the migration writes ([`crate::people::migrate_people`]).
pub fn passkey_people(host: &Host) -> Result<BTreeMap<String, String>, IdentityError> {
    Ok(read_passkeys(host)?
        .into_values()
        .map(|e| (host.passkey_iri(&e.credential_id), e.person))
        .collect())
}

/// The principals `principal` was known by before people (ledger #4305): for a person IRI,
/// the passkey IRI of each passkey that names it; nothing for any other principal, and nothing
/// when `clients.json` cannot be read.
pub fn former_principals(host: &Host, principal: &str) -> Vec<String> {
    if host.person_id(principal).is_none() {
        return Vec::new();
    }
    read_passkeys(host)
        .map(|enrolled| {
            enrolled
                .values()
                .filter(|e| e.person == principal)
                .map(|e| host.passkey_iri(&e.credential_id))
                .collect()
        })
        .unwrap_or_default()
}
