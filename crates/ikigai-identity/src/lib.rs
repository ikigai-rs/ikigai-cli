//! A host's identity files as a library: where they live, how each is written (a temporary
//! file, `sync_all`, a rename, mode 0600, under that file's lock), the QUIC certificate map in
//! `clients.json` ([`certificate`]), the grant writers ([`operator`]) and the grants file's
//! migration ([`migration`]).
//!
//! Everything a host decides is a field of [`Host`]: its state directory, its IRI prefixes,
//! its command's name for a refusal, and its [`ScopePolicy`]. Two hosts over two state
//! directories never see each other's files.
//!
//! ★ **Copied, not changed** (ledger #5515): every rule, limit, order of checks and sentence
//! is the host's that it was moved from. With that host's values in [`Host`], every
//! [`IdentityError`] renders today's sentence byte for byte.
//!
//! This is part 1 of 4: files, certificates and grants. People, passkeys, invites and
//! sessions follow, and add fields to [`Host`].

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

pub mod certificate;
mod error;
pub mod file_cache;
pub mod files;
pub mod migration;
pub mod operator;

pub use error::IdentityError;
pub use operator::GrantDiff;

/// Everything a host decides about its identity files.
#[derive(Clone)]
pub struct Host {
    /// The host's own directory, where every identity file is kept (made 0700 before the
    /// first write).
    pub state_dir: PathBuf,
    /// The IRI prefixes the host names its principals with.
    pub iri: IriScheme,
    /// The prefix of the host's configuration keys, used only to name a key in a refusal.
    pub config_prefix: String,
    /// The command an operator runs, named in a refusal (`<cli_name> client list`).
    pub cli_name: String,
    /// The prefix of the host's own log lines.
    pub log_prefix: String,
    /// The short prefix of the host's own log lines.
    pub log_prefix_short: String,
    /// What the host refuses to grant, and how it respells a retired scope.
    pub scope_policy: Arc<dyn ScopePolicy>,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("state_dir", &self.state_dir)
            .field("iri", &self.iri)
            .field("config_prefix", &self.config_prefix)
            .field("cli_name", &self.cli_name)
            .field("log_prefix", &self.log_prefix)
            .field("log_prefix_short", &self.log_prefix_short)
            .finish_non_exhaustive()
    }
}

/// The IRI prefixes a host names its principals with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IriScheme {
    /// A person: the prefix of `<prefix><id>`.
    pub person: String,
    /// A passkey operation's resource: the prefix of `<prefix><op>`.
    pub passkey: String,
    /// A QUIC client, by its certificate's fingerprint: the prefix every client IRI is minted
    /// with.
    pub client: String,
    /// The prefix a QUIC client was named by before [`client`](Self::client): recognized,
    /// never minted, never rewritten.
    pub legacy_client: String,
}

impl IriScheme {
    /// Both spellings a QUIC client's name has had, the current one first.
    pub fn client_prefixes(&self) -> [&str; 2] {
        [&self.client, &self.legacy_client]
    }
}

/// What a host refuses to grant, and how it respells a scope it retired.
pub trait ScopePolicy: Send + Sync {
    /// `Err(sentence)` when no identity this host admits may hold `scopes` under `grant`.
    /// Every writer of `grants.json` asks it before it writes.
    fn refuse(&self, grant: &GrantName, scopes: &[String]) -> Result<(), String>;

    /// Every retired spelling and the one that replaced it, `(retired, new)`, which
    /// [`migration::respell_grants`] rewrites. None by default.
    fn respellings(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// The spelling that replaced `scope`, if `scope` is one [`respellings`](Self::respellings)
    /// names.
    fn respelling(&self, scope: &str) -> Option<String> {
        self.respellings()
            .into_iter()
            .find(|(old, _)| old == scope)
            .map(|(_, new)| new)
    }
}

/// A grant's name: a key of `grants.json`. [`GrantName::new`] admits lowercase letters,
/// digits, `-` and `_`, at most 64; a name read back from a file is carried as it is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantName(String);

impl GrantName {
    /// A grant name, refused as [`files::valid_name`] refuses it.
    pub fn new(name: impl Into<String>) -> Result<GrantName, IdentityError> {
        let name = name.into();
        files::valid_name(&name)?;
        Ok(GrantName(name))
    }

    /// A name read from a file, carried unchecked.
    pub(crate) fn read(name: impl Into<String>) -> GrantName {
        GrantName(name.into())
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GrantName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A person's id: the tail of the person's IRI ([`IriScheme::person`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PersonId(String);

impl PersonId {
    /// A person id as stored.
    pub fn new(id: impl Into<String>) -> PersonId {
        PersonId(id.into())
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The person's IRI under `iri`.
    pub fn iri(&self, iri: &IriScheme) -> String {
        format!("{}{}", iri.person, self.0)
    }
}

impl fmt::Display for PersonId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
