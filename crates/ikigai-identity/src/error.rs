//! [`IdentityError`]: every refusal and failure, typed, each rendering the sentence its host
//! wrote before the move.

use std::fmt;
use std::path::PathBuf;

use crate::operator::GrantDiff;

/// Why an identity call refused or failed. Its `Display` is the sentence a person reads, the
/// same bytes the host wrote before the move (ledger #5515).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityError {
    /// A name that cannot be a bundle directory or a grant.
    Name {
        /// The name refused.
        name: String,
    },
    /// The host's [`ScopePolicy`](crate::ScopePolicy) refused the scopes; its sentence.
    Refused(String),
    /// A write would change an existing grant, and was not forced.
    GrantChanged {
        /// The grant.
        grant: String,
        /// The grants file.
        file: PathBuf,
        /// What the write would remove and add.
        change: GrantDiff,
    },
    /// The certificate is enrolled under another grant (or none), and the write was not forced.
    EnrolledElsewhere {
        /// The grant its entry names, if any.
        current: Option<String>,
    },
    /// A rotation's new certificate is already enrolled under another grant.
    RotatedOntoEnrolled {
        /// The grant its entry names, `None` for one served under the default.
        current: Option<String>,
    },
    /// A rotation's old enrollment names no grant, and the file sets no default.
    NoGrantNamed,
    /// No client bundle of that name.
    NoClient {
        /// The name asked for.
        name: String,
        /// The certificate that is not there.
        crt: PathBuf,
        /// The host's command, which lists the clients.
        cli_name: String,
    },
    /// No certificate with that fingerprint is enrolled.
    NotEnrolled {
        /// The fingerprint, normalized.
        fingerprint: String,
        /// `clients.json`.
        file: PathBuf,
    },
    /// `grant set` named no scope.
    NoScope {
        /// The grant.
        grant: String,
    },
    /// A file that could not be read, written, locked or parsed as JSON; the sentence names it.
    File(String),
    /// A file's content is not the shape it must be; the sentence says how.
    Invalid(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityError::Name { name } => write!(
                f,
                "client name `{name}`: use lowercase letters, digits, `-` and `_` (at most 64)"
            ),
            IdentityError::Refused(why) => f.write_str(why),
            IdentityError::GrantChanged {
                grant,
                file,
                change,
            } => f.write_str(&change.refusal(grant, file)),
            IdentityError::EnrolledElsewhere { current } => write!(
                f,
                "this certificate is already enrolled under grant `{}` — nothing was \
                 written (use --force to replace it)",
                current.as_deref().unwrap_or("?")
            ),
            IdentityError::RotatedOntoEnrolled { current } => write!(
                f,
                "the new certificate is already enrolled under grant `{}` — nothing was written",
                current.as_deref().unwrap_or("(the default)")
            ),
            IdentityError::NoGrantNamed => {
                f.write_str("the old certificate's enrollment names no grant")
            }
            IdentityError::NoClient {
                name,
                crt,
                cli_name,
            } => write!(
                f,
                "there is no client `{name}` (no {}) — `{cli_name} client list` shows what there is",
                crt.display()
            ),
            IdentityError::NotEnrolled { fingerprint, file } => write!(
                f,
                "no certificate with fingerprint {fingerprint} is enrolled in {}",
                file.display()
            ),
            IdentityError::NoScope { grant } => write!(
                f,
                "grant set {grant}: these flags name no scope; nothing was written. Name one with \
                 --ledger, --browse, --browse-graph, --script or --scope"
            ),
            IdentityError::File(why) | IdentityError::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for IdentityError {}
