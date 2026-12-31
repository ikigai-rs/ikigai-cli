//! What an operator's command writes, with no session open: the grant writers.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::files::{
    check_grants, parse_grants, pretty, private_dir, read_object, valid_name, write_private,
};
use crate::{GrantName, Host, IdentityError};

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
