//! The migrations of a host's identity files that run before anything reads them as
//! authority. Part 1 holds the first step of the chain, the grants respelling.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::files::{pretty, write_private};
use crate::{Host, IdentityError};

/// One retired spelling rewritten in one grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Respelling {
    /// The grant's name, a key of `grants.json`.
    pub grant: String,
    /// The retired spelling, which is gone from the grant.
    pub from: String,
    /// The spelling that replaced it, at its position (or already there, then kept once).
    pub to: String,
}

/// The scope list of one grant's entry in `grants.json`: the entry itself, or its `scopes`.
fn scopes_of<'a>(grant: &str, entry: &'a mut Value) -> Result<&'a mut Vec<Value>, String> {
    match entry {
        Value::Array(list) => Ok(list),
        Value::Object(fields) => match fields.get_mut("scopes") {
            Some(Value::Array(list)) => Ok(list),
            _ => Err(format!("grant `{grant}`: `scopes` must be an array")),
        },
        _ => Err(format!("grant `{grant}` must be an array of scopes")),
    }
}

/// Rewrite every retired spelling in a parsed `grants.json` to the one that replaced it, at
/// the same position; a grant already holding the new spelling just loses the old one, so it
/// is held once. Every other field and token is untouched. Returns what moved, in grant order.
fn respell_doc(
    respellings: &[(String, String)],
    doc: &mut serde_json::Map<String, Value>,
) -> Result<Vec<Respelling>, String> {
    let respelling = |scope: &str| {
        respellings
            .iter()
            .find(|(old, _)| old == scope)
            .map(|(_, new)| new.as_str())
    };
    let mut moved = Vec::new();
    for (grant, entry) in doc.iter_mut() {
        let list = scopes_of(grant, entry)?;
        let mut kept: Vec<Value> = Vec::with_capacity(list.len());
        for token in list.drain(..) {
            let respelled = token.as_str().and_then(respelling);
            if let (Some(old), Some(new)) = (token.as_str(), respelled) {
                moved.push(Respelling {
                    grant: grant.clone(),
                    from: old.to_string(),
                    to: new.to_string(),
                });
            }
            let token = respelled.map_or(token, |new| Value::String(new.to_string()));
            // The new spelling held twice (beside the old, or already respelled): keep the first.
            let new_spelling = token
                .as_str()
                .is_some_and(|t| respellings.iter().any(|(_, new)| new == t));
            if !(new_spelling && kept.contains(&token)) {
                kept.push(token);
            }
        }
        *list = kept;
    }
    Ok(moved)
}

/// ★ **The respelling switch** (ledger #3820): rewrite every stored grant naming a spelling
/// the host's [`ScopePolicy::respellings`](crate::ScopePolicy::respellings) retired to the one
/// that replaced it, in place, before anything reads the grants as authority. A host calls it
/// at startup, before it checks its grants, which refuse the old spellings from then on.
///
/// Under the grants lock: the file is read, rewritten, backed up beside itself as
/// `grants.json.bak-{stamp}-exec-split` (`stamp` from `now_millis`, UTC) and written whole
/// through a temporary renamed over it. A file with no old spelling, or none at all, is not
/// touched and makes no backup, so every later start is a no-op. `Ok(None)` then; otherwise
/// what moved and the backup.
///
/// # Errors
///
/// An unreadable file, one that is not a JSON object of grants, or a failed write. On any
/// error nothing is written, and the startup check that follows refuses what it finds.
pub fn respell_grants(
    host: &Host,
    now_millis: u64,
) -> Result<Option<(Vec<Respelling>, PathBuf)>, IdentityError> {
    let file = host.grants_json();
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(IdentityError::File(format!(
                "reading {}: {e}",
                file.display()
            )))
        }
    };
    let respellings = host.scope_policy.respellings();
    // The cheap test first, so an ordinary start takes no lock and parses nothing twice.
    if !respellings
        .iter()
        .any(|(old, _)| text.contains(&format!("\"{old}\"")))
    {
        return Ok(None);
    }
    let _lock = host.lock_grants()?;
    // Read again under the lock: a writer may have finished between the two reads.
    let text = std::fs::read_to_string(&file)
        .map_err(|e| IdentityError::File(format!("reading {}: {e}", file.display())))?;
    let Value::Object(mut doc) = serde_json::from_str(&text)
        .map_err(|e| IdentityError::File(format!("{}: not valid JSON: {e}", file.display())))?
    else {
        return Err(IdentityError::File(format!(
            "{}: must be a JSON object",
            file.display()
        )));
    };
    let moved = respell_doc(&respellings, &mut doc)
        .map_err(|e| IdentityError::Invalid(format!("{}: {e}", file.display())))?;
    if moved.is_empty() {
        return Ok(None);
    }
    let written = pretty(&Value::Object(doc))?;
    let backup = backup_path(&file, now_millis, "exec-split");
    write_private(&backup, &text)?;
    write_private(&file, &written)?;
    Ok(Some((moved, backup)))
}

/// `grants.json.bak-2026-11-15T231500Z-{why}` beside `file`, or with `-2`, `-3`, … when a run
/// in the same second already made one.
pub(crate) fn backup_path(file: &Path, now_millis: u64, why: &str) -> PathBuf {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "grants.json".to_string());
    let stem = format!("{name}.bak-{}-{why}", stamp_compact(now_millis));
    let mut candidate = file.with_file_name(&stem);
    let mut n = 2;
    while candidate.exists() {
        candidate = file.with_file_name(format!("{stem}-{n}"));
        n += 1;
    }
    candidate
}

/// `2026-09-16T172813Z`: a UTC instant as a file name holds it.
pub(crate) fn stamp_compact(millis: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(millis);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// `2026-09-16T17:28:13.042Z`: a UTC instant to the millisecond, as a `passkeys.log` line
/// starts.
pub(crate) fn stamp_iso_ms(millis: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(millis);
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:03}Z",
        millis % 1000
    )
}

/// Milliseconds since the epoch → UTC civil time (Howard Hinnant's `civil_from_days`). The
/// crate's one copy: [`stamp_compact`] and [`stamp_iso_ms`] both read it.
fn civil(millis: u64) -> (i64, u32, u32, u64, u64, u64) {
    let days = (millis / 86_400_000) as i64;
    let rest = millis % 86_400_000;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        rest / 3_600_000,
        (rest % 3_600_000) / 60_000,
        (rest % 60_000) / 1000,
    )
}
