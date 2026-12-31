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
//! It landed in four parts. Part 1 moved the files, certificates and grants; part 2 the people
//! and passkeys in `clients.json` and their migration ([`people`]), `passkeys.log`
//! ([`passkeys_log`]), invites ([`invite`]) and the operator's passkey commands
//! ([`operator`]). Part 3 moves the sessions: the ceremonies, `authenticate`, the sign-outs, the
//! session proof and `sessions.json` ([`sessions`]), the site a ceremony runs at and its cookies
//! ([`site`]), and a session's bounds ([`bounds`]).
//! Part 4 added no code: the upgrade fixtures each gonk tag's own binary wrote, and the tests
//! that run over them.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

// The integration tests' `Host` with gonk's values, for the unit tests too.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(test)]
extern crate self as ikigai_identity;

pub mod bounds;
pub mod certificate;
mod error;
pub mod file_cache;
pub mod files;
pub mod invite;
pub mod migration;
pub mod operator;
pub mod passkeys_log;
pub mod people;
pub mod sessions;
pub mod site;
#[cfg(test)]
mod unit_tests;

pub use bounds::Bounds;
pub use error::{IdentityError, Unrecorded};
pub use operator::{GrantDiff, Which};
pub use passkeys_log::GrantLogLine;
pub use people::{Passkey, Person};
pub use sessions::{
    AuditClass, AuditRecord, AuditSink, Authenticated, Purpose, SessionSignOut, SessionStore,
    SignedIn,
};
pub use site::Site;

/// Everything a host decides about its identity files.
#[derive(Clone)]
pub struct Host {
    /// The host's own directory, where every identity file is kept. [`Host::keep_private`]
    /// makes it, and sets it to 0700.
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
    /// The host's own name, as a sentence names an older release of it (`an older gonk`).
    pub name: String,
    /// Where an invite code's and a new person id's bytes come from: [`OsRandom`] everywhere
    /// but a snapshot test, which passes fixed bytes (ledger #5011).
    pub random: Arc<dyn Random>,
    /// The session cookie's name (`gonk_session` for gonk). Two hosts on one machine need two
    /// names: a browser sends both hosts' cookies to either, and a request carrying two
    /// cookies of one name has no session.
    pub cookie_name: String,
    /// Where sign-in and sign-out lines go (gonk: its access log); `None` records nothing.
    pub audit: Option<Arc<dyn sessions::AuditSink>>,
    /// A session's absolute lifetime and idle bound, from [`Bounds::parse`].
    pub bounds: Bounds,
    /// The tag a session proof signs first (`gonk-proof-1` for gonk): its domain separator,
    /// so a proof made for one host is never a proof for another.
    pub proof_domain: String,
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
            .field("name", &self.name)
            .field("cookie_name", &self.cookie_name)
            .field("bounds", &self.bounds)
            .field("proof_domain", &self.proof_domain)
            .finish_non_exhaustive()
    }
}

/// The IRI prefixes a host names its principals with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IriScheme {
    /// A person: the prefix of `<prefix><id>`.
    pub person: String,
    /// A passkey, by its credential id: the prefix [`Host::passkey_iri`] mints with, and what a
    /// `passkeys.log` line names. gonk's passkey operations share it, `<prefix><op>`.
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
    /// [`migration::respell_grants`] rewrites; an empty list for a host that retired none.
    /// Required, and the only place a host states them: a host that left it out would keep
    /// its old spellings and hear nothing.
    fn respellings(&self) -> Vec<(String, String)>;

    /// Whether a request with no proof of possession keeps `scope` (the proof gate,
    /// [`SessionStore::gate`]). gonk's rule is [`bounds::kept_without_proof`] plus its own
    /// fixed reads, spelled with `read` LAST (`urn:cap:gonk:layers:read`). Required: a host
    /// states its own reads here or holds them back.
    ///
    /// ★ The library checks no answer: `true` for a scope that writes lets a copied session
    /// cookie write, and `true` for everything turns the proof off.
    fn keeps_without_proof(&self, scope: &str) -> bool;
}

/// A source of random bytes: it fills the buffer it is given, or says why it could not.
///
/// ★ An invite code is these bytes and nothing else, so a server uses [`OsRandom`]. Anything
/// predictable here lets a stranger enroll; fixed bytes are for a snapshot test.
pub trait Random: Send + Sync {
    /// Fill EVERY byte of `bytes`; `Err(sentence)` when the source failed. The buffer arrives
    /// zeroed and is used as it is left, so `Ok` without filling it is a code of zeros.
    fn fill(&self, bytes: &mut [u8]) -> Result<(), String>;
}

/// The operating system's random source, failing with the sentence gonk has always given.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), String> {
        getrandom::fill(bytes).map_err(|e| format!("the OS random source failed: {e}"))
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
