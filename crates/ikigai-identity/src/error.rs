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
    /// The host's [`Random`](crate::Random) source failed; its sentence.
    Random(String),
    /// A grant name `grants.json` does not define, or defines with no scopes.
    GrantUnknown {
        /// The grant.
        grant: String,
    },
    /// An invite code that was never issued, or has been used.
    InviteInvalid,
    /// A challenge or proof nonce this server did not seal, or one already answered.
    ChallengeNotIssued,
    /// A challenge past its expiry, or sealed for another ceremony.
    ChallengeExpiredOrOther,
    /// The session table's lock was poisoned by a panic.
    StatePoisoned,
    /// A passkey ceremony (registration or sign-in) refused; gonk's sentence.
    Ceremony(String),
    /// A passkey that holds no grant at all.
    NoGrantHeld,
    /// The session table's lock was poisoned by a panic, as a sign-out says it.
    SessionTablePoisoned,
    /// `<prefix>http.session_max_hours` is not a whole number of hours from 1 to 720.
    SessionMaxHours {
        /// The host's configuration prefix, which names the key.
        config_prefix: String,
        /// The value refused, as given.
        value: String,
    },
    /// `<prefix>http.session_idle_minutes` is not a whole number of minutes from 1 to the
    /// absolute lifetime.
    SessionIdleMinutes {
        /// The host's configuration prefix, which names the key.
        config_prefix: String,
        /// The value refused, as given.
        value: String,
        /// The absolute lifetime, in minutes.
        most: u64,
    },
    /// An invite whose entry names no grant.
    InviteNamesNoGrant,
    /// An invite past its expiry (spent by the attempt).
    InviteExpired,
    /// A person's invite offered to widen a passkey already enrolled.
    InviteEnrollsPerson {
        /// The person's IRI.
        person: String,
    },
    /// A passkey registered at another relying party than the page's.
    OtherSite {
        /// The passkey's label.
        label: String,
        /// The relying party it was registered at.
        registered: String,
        /// The relying party of the page.
        site: String,
    },
    /// An invite redeemed to add a grant the signed-in passkey already holds.
    InviteGrantHeld {
        /// The signed-in passkey's label.
        label: String,
        /// The grant.
        grant: String,
    },
    /// An enrollment's label already names another passkey.
    LabelTaken {
        /// The label.
        label: String,
    },
    /// No passkey has that label.
    NoPasskeyLabeled {
        /// The label.
        label: String,
        /// The host's command, which lists the passkeys.
        cli_name: String,
    },
    /// No passkey has that credential id.
    NoPasskeyCredential {
        /// The credential id.
        id: String,
        /// The host's command, which lists the passkeys.
        cli_name: String,
    },
    /// More than one passkey has that label.
    ManyPasskeysLabeled {
        /// Their credential ids.
        ids: Vec<String>,
    },
    /// `remove-grant` of a grant the passkey does not hold.
    GrantNotHeld {
        /// The passkey's label.
        label: String,
        /// The grant.
        grant: String,
        /// Every grant it holds, joined.
        holds: String,
    },
    /// `remove-grant` of a passkey's only grant.
    OnlyGrant {
        /// The passkey's label.
        label: String,
        /// The grant.
        grant: String,
        /// The host's command.
        cli_name: String,
    },
    /// `grant add` of a grant the passkey already holds.
    GrantAlreadyHeld {
        /// The passkey's label.
        label: String,
        /// The grant.
        grant: String,
        /// Every grant it holds, joined.
        holds: String,
    },
    /// `grant add` of a grant that does not resolve to scopes.
    GrantUndefined {
        /// Why it does not resolve.
        why: Box<IdentityError>,
        /// The grant.
        grant: String,
        /// The host's command.
        cli_name: String,
        /// `grants.json`.
        file: PathBuf,
    },
    /// No person has that IRI.
    NoPersonIri {
        /// The IRI.
        key: String,
        /// The host's command.
        cli_name: String,
    },
    /// No person has that label.
    NoPersonLabeled {
        /// The label.
        key: String,
        /// The host's command.
        cli_name: String,
    },
    /// More than one person has that label.
    ManyPeopleLabeled {
        /// The label.
        key: String,
        /// Their IRIs.
        iris: Vec<String>,
    },
    /// `attach` to the person the passkey already names.
    AlreadyAttached {
        /// The passkey's label.
        label: String,
        /// The person's label.
        person_label: String,
        /// The person's IRI.
        iri: String,
    },
    /// A change made, or not, whose `passkeys.log` line could not be written.
    NotRecorded {
        /// What happened to the change.
        what: Unrecorded,
        /// The passkey's label.
        label: String,
        /// `passkeys.log`.
        file: PathBuf,
        /// Why the line could not be written.
        error: String,
    },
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
            IdentityError::File(why)
            | IdentityError::Invalid(why)
            | IdentityError::Random(why) => f.write_str(why),
            IdentityError::GrantUnknown { grant } => write!(
                f,
                "grant `{grant}` is unknown or grants no scopes (check grants.json)"
            ),
            IdentityError::ChallengeNotIssued => f.write_str(
                "that challenge was not issued here, or has already been answered",
            ),
            IdentityError::ChallengeExpiredOrOther => {
                f.write_str("that challenge has expired or was issued for another ceremony")
            }
            IdentityError::StatePoisoned => f.write_str("passkey state poisoned"),
            IdentityError::Ceremony(why) => f.write_str(why),
            IdentityError::NoGrantHeld => f.write_str("this passkey holds no grant"),
            IdentityError::SessionTablePoisoned => f.write_str("the session table is poisoned"),
            IdentityError::SessionMaxHours {
                config_prefix,
                value,
            } => {
                let most = crate::bounds::READ_ONLY_SESSION_SECONDS / 3600;
                let write = crate::bounds::SESSION_SECONDS / 3600;
                write!(
                    f,
                    "{config_prefix}http.session_max_hours = `{value}` is not a whole number of \
                     hours from 1 to {most} (a passkey session ends that long after its sign-in; \
                     its write lapses {write} hours after the sign-in whatever this says)"
                )
            }
            IdentityError::SessionIdleMinutes {
                config_prefix,
                value,
                most,
            } => write!(
                f,
                "{config_prefix}http.session_idle_minutes = `{value}` is not a whole number of \
                 minutes from 1 to {most} (a passkey session with no request for that long \
                 ends; it always ends {most} minutes after its sign-in, \
                 `{config_prefix}http.session_max_hours`)"
            ),
            IdentityError::InviteInvalid => f.write_str(
                "this invite is not valid — it was never issued, or it has been used",
            ),
            IdentityError::InviteNamesNoGrant => f.write_str("the invite names no grant"),
            IdentityError::InviteExpired => f.write_str(
                "this invite has expired — ask the person who sent it to you for a new one",
            ),
            IdentityError::InviteEnrollsPerson { person } => write!(
                f,
                "this invite enrolls a new passkey of person {person}, and adds no grant to one \
                 already enrolled — sign out and create the passkey with it; the invite is still \
                 good"
            ),
            IdentityError::OtherSite {
                label,
                registered,
                site,
            } => write!(
                f,
                "passkey `{label}` was registered for the site `{registered}`, and this page is \
                 `{site}`: a passkey signs in only at the site it was registered for"
            ),
            IdentityError::InviteGrantHeld { label, grant } => write!(
                f,
                "the passkey you are signed in with (`{label}`) already holds grant `{grant}`; \
                 the invite is still good"
            ),
            IdentityError::LabelTaken { label } => write!(
                f,
                "another passkey is already labeled `{label}` — choose a different label; the \
                 invite is still good"
            ),
            IdentityError::NoPasskeyLabeled { label, cli_name } => write!(
                f,
                "no passkey is labeled `{label}` — `{cli_name} passkey list` shows what there is"
            ),
            IdentityError::NoPasskeyCredential { id, cli_name } => write!(
                f,
                "no passkey has credential id `{id}` — `{cli_name} passkey list` shows what \
                 there is"
            ),
            IdentityError::ManyPasskeysLabeled { ids } => write!(
                f,
                "{} passkeys are labeled that way ({}): name one with --credential <id>, and \
                 nothing was written",
                ids.len(),
                ids.join(", ")
            ),
            IdentityError::GrantNotHeld {
                label,
                grant,
                holds,
            } => write!(
                f,
                "passkey `{label}` does not hold grant `{grant}` (it holds {holds}); nothing was \
                 written"
            ),
            IdentityError::OnlyGrant {
                label,
                grant,
                cli_name,
            } => write!(
                f,
                "`{grant}` is the only grant passkey `{label}` holds, and a passkey with none \
                 cannot sign in: `{cli_name} passkey revoke` removes the passkey. Nothing was \
                 written"
            ),
            IdentityError::GrantAlreadyHeld {
                label,
                grant,
                holds,
            } => write!(
                f,
                "passkey `{label}` already holds grant `{grant}` (it holds {holds}); nothing was \
                 written"
            ),
            IdentityError::GrantUndefined {
                why,
                grant,
                cli_name,
                file,
            } => write!(
                f,
                "{why} — `{cli_name} passkey invite {grant} …` defines a grant in {}; nothing \
                 was written",
                file.display()
            ),
            IdentityError::NoPersonIri { key, cli_name } => write!(
                f,
                "no person is `{key}` — `{cli_name} passkey list` shows who there is"
            ),
            IdentityError::NoPersonLabeled { key, cli_name } => write!(
                f,
                "no person is labeled `{key}` — `{cli_name} passkey list` shows who there is"
            ),
            IdentityError::ManyPeopleLabeled { key, iris } => write!(
                f,
                "{} people are labeled `{key}` ({}): name one by its IRI, and nothing was written",
                iris.len(),
                iris.join(", ")
            ),
            IdentityError::AlreadyAttached {
                label,
                person_label,
                iri,
            } => write!(
                f,
                "passkey `{label}` already names person `{person_label}` ({iri}); nothing was \
                 written"
            ),
            IdentityError::NotRecorded {
                what,
                label,
                file,
                error,
            } => {
                let file = file.display();
                match what {
                    Unrecorded::Revoked => write!(
                        f,
                        "passkey `{label}` WAS revoked, but its audit line could not be written \
                         to {file}: {error}"
                    ),
                    Unrecorded::NothingEnded => write!(
                        f,
                        "nothing was ended: the line for passkey `{label}` could not be written \
                         to {file}: {error}"
                    ),
                    Unrecorded::GrantRemoved { grant } => write!(
                        f,
                        "grant `{grant}` WAS removed from passkey `{label}`, but its audit line \
                         could not be written to {file}: {error}"
                    ),
                    Unrecorded::GrantNotAdded { grant } => write!(
                        f,
                        "grant `{grant}` was NOT added to passkey `{label}`: its line could not \
                         be written to {file}: {error}"
                    ),
                    Unrecorded::NotAttached => write!(
                        f,
                        "passkey `{label}` was NOT attached: its line could not be written to \
                         {file}: {error}"
                    ),
                }
            }
        }
    }
}

impl std::error::Error for IdentityError {}

/// What became of a change whose `passkeys.log` line could not be written
/// ([`IdentityError::NotRecorded`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unrecorded {
    /// `revoke`: the passkey was removed; the line is missing.
    Revoked,
    /// `end_sessions`: nothing was ended, since the line is how a server hears of it.
    NothingEnded,
    /// `remove_grant`: the grant was removed; the line is missing.
    GrantRemoved {
        /// The grant.
        grant: String,
    },
    /// `add_grant`: the change was undone, since no widening goes unrecorded.
    GrantNotAdded {
        /// The grant.
        grant: String,
    },
    /// `attach`: the change was undone.
    NotAttached,
}
