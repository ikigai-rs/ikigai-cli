//! `passkeys.log`: one line per operator change to a passkey, appended, never rewritten.
//!
//! A line is `<UTC to the millisecond> <class> <passkey IRI> label=<label> grant=<grants>`,
//! then the class's own fields. Each value is [`encoded`] so a label with a space cannot split
//! the line. The classes are the host's short log prefix ([`Host::log_prefix_short`], `gonk:`)
//! followed by a fixed name ([`LogClass`]); a running host reads them back to end sessions.
//!
//! Copied from `ikigai-gonk`'s `src/identity.rs` at `4d5d4d6f` (ledger #5516).

use std::path::{Path, PathBuf};

use crate::people::Passkey;
use crate::{Host, IdentityError};

/// The `by=` value of a [`LogClass::GrantAdded`] line [`crate::operator::add_grant`] writes:
/// the box's owner, at the command line, widened the passkey; no invite was redeemed.
pub const BY_OWNER: &str = "owner";

/// The kinds of `passkeys.log` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogClass {
    /// [`crate::operator::revoke`] removed a passkey.
    Revoked,
    /// [`crate::operator::end_sessions`] asked the server to end a passkey's sessions.
    SessionsEnded,
    /// A PERSON was widened by a grant, and with it every passkey of that person. It names the
    /// passkey the change was made through, then `label`, `grant` (every grant the person holds
    /// now), `added` (the one added), `invite` (`sha256:<hex>` of the code, as `invites.json`
    /// keys it — never the code; absent for the owner's), `by` (the owner's) and `person` (the
    /// person's IRI, ledger #4363).
    GrantAdded,
    /// `removed` names the grant, taken off the PERSON `person` names, and so off every
    /// passkey of that person.
    GrantRemoved,
    /// [`crate::operator::attach`] pointed a passkey at another person.
    Attached,
}

impl LogClass {
    /// The class's name after the host's prefix.
    fn name(self) -> &'static str {
        match self {
            LogClass::Revoked => "PasskeyRevoked",
            LogClass::SessionsEnded => "PasskeySessionsEnded",
            LogClass::GrantAdded => "PasskeyGrantAdded",
            LogClass::GrantRemoved => "PasskeyGrantRemoved",
            LogClass::Attached => "PasskeyAttached",
        }
    }
}

impl Host {
    /// The file the operator's passkey commands append one line to per change:
    /// `<state>/passkeys.log`.
    pub fn passkeys_log(&self) -> PathBuf {
        self.clients_json().with_file_name("passkeys.log")
    }

    /// A class as a line spells it: `gonk:PasskeyRevoked` with gonk's values.
    pub fn log_class(&self, class: LogClass) -> String {
        format!("{}{}", self.log_prefix_short, class.name())
    }
}

/// Append one `class` line naming `target` to [`Host::passkeys_log`].
pub(crate) fn record(
    host: &Host,
    class: LogClass,
    target: &Passkey,
    now_ms: u64,
) -> std::io::Result<()> {
    record_with(host, class, target, now_ms, "")
}

/// `record`, with `extra` (` name=value` fields, each already [`encoded`]) at the end.
/// `grant=` lists every grant the passkey holds, each encoded, joined by `,` (which
/// [`encoded`] never leaves bare, so the list splits back unambiguously). A
/// [`LogClass::GrantAdded`] or [`LogClass::GrantRemoved`] line ends with
/// `person=<person IRI>` (ledger #4363): the grant list is the person's, so the change is every
/// passkey of that person's.
pub(crate) fn record_with(
    host: &Host,
    class: LogClass,
    target: &Passkey,
    now_ms: u64,
    extra: &str,
) -> std::io::Result<()> {
    let grants: Vec<String> = target.grants.iter().map(|g| encoded(g)).collect();
    let person = if matches!(class, LogClass::GrantAdded | LogClass::GrantRemoved) {
        format!(" person={}", encoded(&target.person))
    } else {
        String::new()
    };
    let line = format!(
        "{} {} {} label={} grant={}{extra}{person}\n",
        crate::migration::stamp_iso_ms(now_ms),
        host.log_class(class),
        host.passkey_iri(&target.credential_id),
        encoded(&target.label),
        grants.join(","),
    );
    append_line(&host.passkeys_log(), &line)
}

/// One grant change [`Host::passkeys_log`] holds for a passkey: what `passkey list` prints
/// under it (gonk's `identity::GrantChange`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantLogLine {
    /// The line's timestamp, as written.
    pub at: String,
    /// The passkey's credential id.
    pub credential_id: String,
    /// `true` for a [`LogClass::GrantAdded`] line, `false` for a [`LogClass::GrantRemoved`]
    /// one.
    pub added: bool,
    /// The grant added or removed, decoded.
    pub grant: String,
    /// The invite an addition redeemed (`sha256:<hex>`); `None` for a removal, or for an
    /// addition the owner made at the command line.
    pub invite: Option<String>,
    /// Who made the change, when the line says (`by=`): [`BY_OWNER`] for the owner's.
    pub by: Option<String>,
    /// The person whose grants changed (`person=`, ledger #4363); `None` for a line written
    /// before people, which changed the passkey alone.
    pub person: Option<String>,
}

/// Every [`LogClass::GrantAdded`] and [`LogClass::GrantRemoved`] line in
/// [`Host::passkeys_log`], in the order written. No log: none. A line that does not parse is
/// skipped: the log is a record, not a source of authority (that is `clients.json`).
pub fn grant_changes(host: &Host) -> Result<Vec<GrantLogLine>, IdentityError> {
    let path = host.passkeys_log();
    let text = match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(IdentityError::File(format!(
                "reading {}: {e}",
                path.display()
            )))
        }
    };
    let added_class = host.log_class(LogClass::GrantAdded);
    let removed_class = host.log_class(LogClass::GrantRemoved);
    let mut out = Vec::new();
    for line in text.lines() {
        let mut fields = line.split(' ');
        let (Some(at), Some(class), Some(iri)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (added, key) = if class == added_class {
            (true, "added=")
        } else if class == removed_class {
            (false, "removed=")
        } else {
            continue;
        };
        let Some(credential) = host.passkey_credential(iri) else {
            continue;
        };
        let rest: Vec<&str> = fields.collect();
        let field = |prefix: &str| rest.iter().find_map(|f| f.strip_prefix(prefix));
        let Some(grant) = field(key).map(decoded) else {
            continue;
        };
        out.push(GrantLogLine {
            at: at.to_string(),
            credential_id: credential.to_string(),
            added,
            grant,
            invite: field("invite=").map(str::to_string),
            by: field("by=").map(decoded),
            person: field("person=").map(decoded),
        });
    }
    Ok(out)
}

/// A value as one audit-line token: everything but unreserved IRI characters percent-encoded,
/// so a label with a space (`Touch ID`) cannot split the line.
///
/// ⚠ **Deliberately NOT a URL rule**: it keeps `:` and `@` so a grant IRI or a principal reads
/// plainly in the line, and spells an empty value `-`, the log's own "none".
pub fn encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() {
        "-".to_string()
    } else {
        out
    }
}

/// The inverse of [`encoded`]: `%XX` back to its byte, `-` back to empty.
pub fn decoded(text: &str) -> String {
    if text == "-" {
        return String::new();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(b)) => {
                out.push(b);
                i += 3;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Append `line` to `path`, creating it readable by this user only.
fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(line.as_bytes())
}
