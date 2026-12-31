//! The QUIC certificate map in `clients.json`: which certificate is enrolled under which
//! grant.
//!
//! ★ None of these functions migrates people: each reads `clients.json` as a plain object
//! and writes it back, leaving its passkeys and people exactly as they were.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::files::{
    normalize, parse_grants, pretty, private_dir, read, read_object, valid_name, write_private,
};
use crate::operator::GrantDiff;
use crate::{GrantName, Host, IdentityError};

/// The parsed `clients.json`: fingerprint → the grant its entry names (`None`: it names none),
/// plus an explicit default for an entry that names none.
///
/// ★ **`default` applies only to an enrolled client that names no grant** (ledger #1825), and
/// never to anyone else: a certificate with no entry is refused whatever `default` says.
///
/// ★ Each fingerprint key is one peer's view of a principal: treat it as opaque, and never
/// assume another peer sees the same string (ledger #4555, the rule at [`client_iri`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Enrolment {
    clients: BTreeMap<String, Option<String>>,
    default_grant: Option<String>,
}

impl Enrolment {
    /// How many certificates are enrolled.
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    /// Whether this file admits any client certificate at all: one enrolled fingerprint. A
    /// `default` alone admits nobody, since it covers enrolled entries only. Passkeys do not
    /// count — they are the HTTP door's.
    pub fn admits_certificates(&self) -> bool {
        !self.clients.is_empty()
    }

    /// Every enrolled fingerprint, normalized, with the grant its own entry names (`None`: it
    /// names none, and is served under the default), in fingerprint order: what a host lists.
    pub fn clients(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.clients
            .iter()
            .map(|(fingerprint, grant)| (fingerprint.as_str(), grant.as_deref()))
    }

    /// The explicitly configured default, if any: the grant an enrolled entry that names none
    /// is served under. Absence is never a default.
    pub fn default_grant(&self) -> Option<&str> {
        self.default_grant.as_deref()
    }

    /// Whether `fingerprint` has an entry of its own (normalized the way every key is).
    pub fn is_enrolled(&self, fingerprint: &str) -> bool {
        self.clients.contains_key(&normalize(fingerprint))
    }

    /// The grant for a fingerprint: the one its own entry names, else the explicit default
    /// when its entry names none. `None` for a fingerprint with no entry, whatever `default`
    /// says: `default` applies only to an enrolled client that names no grant.
    ///
    /// ```
    /// use ikigai_identity::certificate::parse_enrolment;
    /// let fp = "6f1c00000000000000000000000000000000000000000000000000000000abcd";
    /// let stranger = "0".repeat(64);
    /// let e = parse_enrolment(&format!(
    ///     r#"{{"clients": {{"{fp}": {{"label": "spare laptop"}}}}, "default": "shared"}}"#
    /// ))
    /// .unwrap();
    /// assert_eq!(e.grant_for(fp), Some("shared"));
    /// assert_eq!(e.grant_for(&stranger), None);
    /// ```
    pub fn grant_for(&self, fingerprint: &str) -> Option<&str> {
        self.clients
            .get(&normalize(fingerprint))?
            .as_deref()
            .or(self.default_grant.as_deref())
    }
}

/// Parse `clients.json`: `{"clients": {fp: "grant" | {"grant": …} | {"label": …}},
/// "default": "grant"}`. Fingerprints are normalized, so `openssl`'s `AB:CD:…` pastes in. An
/// object entry that names no grant is served under `default`, and is refused with the file
/// when the file sets none.
pub fn parse_enrolment(text: &str) -> Result<Enrolment, IdentityError> {
    let invalid = IdentityError::Invalid;
    let v: Value =
        serde_json::from_str(text).map_err(|e| invalid(format!("not valid JSON: {e}")))?;
    let has_default = matches!(v.get("default"), Some(Value::String(_)));
    let mut clients = BTreeMap::new();
    if let Some(map) = v.get("clients") {
        let map = map.as_object().ok_or(invalid(
            "`clients` must be an object of fingerprint → grant".to_string(),
        ))?;
        for (fingerprint, entry) in map {
            let grant = match entry {
                Value::String(name) => Some(name.clone()),
                Value::Object(_) => match entry.get("grant") {
                    Some(Value::String(name)) => Some(name.clone()),
                    None | Some(Value::Null) if has_default => None,
                    None | Some(Value::Null) => {
                        return Err(invalid(format!(
                            "client `{fingerprint}` has no `grant`, and the file sets no \
                             `default` to serve it under"
                        )))
                    }
                    Some(_) => {
                        return Err(invalid(format!(
                            "client `{fingerprint}`'s `grant` must be a name"
                        )))
                    }
                },
                _ => {
                    return Err(invalid(format!(
                        "client `{fingerprint}` must be a grant name or an object with one"
                    )))
                }
            };
            clients.insert(normalize(fingerprint), grant);
        }
    }
    let default_grant = match v.get("default") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) => Some(name.clone()),
        Some(_) => return Err(invalid("`default` must be a grant name".to_string())),
    };
    Ok(Enrolment {
        clients,
        default_grant,
    })
}

fn not_an_object() -> IdentityError {
    IdentityError::Invalid("`clients` must be an object".to_string())
}

/// Every refusal [`enrol`] makes, checked against the files as they are now and writing
/// nothing — so a command can refuse before it mints a key pair. Returns the change the grant
/// write would make. `fingerprint` is `None` when the certificate does not exist yet (a new
/// identity, so it cannot already be enrolled under anything).
///
/// # Errors
///
/// A name that cannot be a grant, any scope the host's policy refuses, an existing grant
/// with different scopes without `force`, or a fingerprint already enrolled under a different
/// grant without `force`.
pub fn enrol_refusal(
    host: &Host,
    grant: &GrantName,
    fingerprint: Option<&str>,
    scopes: &[String],
    force: bool,
) -> Result<GrantDiff, IdentityError> {
    let grant = grant.as_str();
    valid_name(grant)?;
    host.scope_policy
        .refuse(&GrantName::read(grant), scopes)
        .map_err(IdentityError::Refused)?;
    let grants = read_object(&host.grants_json())?;
    let change = GrantDiff::against(grants.get(grant), scopes);
    if change.changes() && !force {
        return Err(change.refused(grant, &host.grants_json()));
    }
    if let Some(fingerprint) = fingerprint {
        let mut clients_doc = read_object(&host.clients_json())?;
        let clients = match clients_doc.remove("clients") {
            None => Map::new(),
            Some(Value::Object(map)) => map,
            Some(_) => return Err(not_an_object()),
        };
        if let Some(existing) = clients.get(&normalize(fingerprint)) {
            let current = existing
                .as_str()
                .or_else(|| existing.get("grant").and_then(Value::as_str));
            if current != Some(grant) && !force {
                return Err(IdentityError::EnrolledElsewhere {
                    current: current.map(str::to_string),
                });
            }
        }
    }
    Ok(change)
}

/// Enroll `fingerprint` under a grant called `grant` holding `scopes`, writing both files.
///
/// Both files are checked before either is written ([`enrol_refusal`]): any scope the host's
/// policy refuses always, and an existing grant with different scopes, or a fingerprint
/// already enrolled under a different grant, unless `force`.
pub fn enrol(
    host: &Host,
    grant: &GrantName,
    fingerprint: &str,
    scopes: &[String],
    force: bool,
) -> Result<(), IdentityError> {
    private_dir(&host.state_dir)?;
    let _lock = host.lock_clients()?;
    let _grants = host.lock_grants()?;
    enrol_refusal(host, grant, Some(fingerprint), scopes, force)?;
    let grant = grant.as_str();
    let mut grants = read_object(&host.grants_json())?;
    let mut clients_doc = read_object(&host.clients_json())?;
    let key = normalize(fingerprint);
    let mut clients = match clients_doc.remove("clients") {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(not_an_object()),
    };
    grants.insert(grant.to_string(), json!(scopes));
    clients.insert(key, json!({ "grant": grant, "label": grant }));
    clients_doc.insert("clients".to_string(), Value::Object(clients));

    let grants_text = pretty(&Value::Object(grants))?;
    let clients_text = pretty(&Value::Object(clients_doc))?;
    // What is written must be what the server will read.
    parse_grants(&grants_text)?;
    parse_enrolment(&clients_text)?;
    write_private(&host.grants_json(), &grants_text)?;
    write_private(&host.clients_json(), &clients_text)
}

/// Take `fingerprint` out of `clients.json`'s `clients`, leaving passkeys, the default and
/// `grants.json` alone. `Ok(false)` when it was not enrolled.
///
/// Takes effect at the fingerprint's next call, on the connection it already holds, for a
/// door that re-reads `clients.json` on every call (ledger #1710).
pub fn unenrol(host: &Host, fingerprint: &str) -> Result<bool, IdentityError> {
    private_dir(&host.state_dir)?;
    let _lock = host.lock_clients()?;
    let mut doc = read_object(&host.clients_json())?;
    let Some(Value::Object(mut clients)) = doc.remove("clients") else {
        return Ok(false);
    };
    let removed = clients.remove(&normalize(fingerprint)).is_some();
    doc.insert("clients".to_string(), Value::Object(clients));
    if removed {
        let text = pretty(&Value::Object(doc))?;
        parse_enrolment(&text)?;
        write_private(&host.clients_json(), &text)?;
    }
    Ok(removed)
}

/// Move `old`'s enrollment in `clients.json` to `new`, in ONE write: the same grant, the same
/// label, nothing in `grants.json` touched. `Ok(Some(grant))` names the grant the new
/// certificate is now served under (its entry's, or the file's `default` for an entry that
/// names none); `Ok(None)` when `old` had no entry of its own, in which case nothing is
/// written.
///
/// ★ A rotation replaces a client's IDENTITY, and its authority goes with it (ledger #918).
pub fn rotate_enrolment(
    host: &Host,
    old: &str,
    new: &str,
) -> Result<Option<GrantName>, IdentityError> {
    private_dir(&host.state_dir)?;
    let _lock = host.lock_clients()?;
    let mut doc = read_object(&host.clients_json())?;
    let mut clients = match doc.remove("clients") {
        None => return Ok(None),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(not_an_object()),
    };
    let Some(entry) = clients.remove(&normalize(old)) else {
        return Ok(None);
    };
    let named = |entry: &Value| {
        entry
            .as_str()
            .or_else(|| entry.get("grant").and_then(Value::as_str))
            .map(str::to_string)
    };
    // An entry that names no grant is served under `default` (ledger #1825), and is carried
    // the same way: the new certificate is served under it too.
    let grant = named(&entry)
        .or_else(|| {
            doc.get("default")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or(IdentityError::NoGrantNamed)?;
    if let Some(existing) = clients.get(&normalize(new)) {
        if named(existing) != named(&entry) {
            return Err(IdentityError::RotatedOntoEnrolled {
                current: named(existing),
            });
        }
    }
    clients.insert(normalize(new), entry);
    doc.insert("clients".to_string(), Value::Object(clients));
    let text = pretty(&Value::Object(doc))?;
    parse_enrolment(&text)?;
    write_private(&host.clients_json(), &text)?;
    Ok(Some(GrantName::read(grant)))
}

/// What [`remove_client`] did.
#[derive(Debug)]
pub struct Removed {
    /// The bundle directory removed, when there was one.
    pub bundle: Option<PathBuf>,
    /// The fingerprint taken out of `clients.json`, when it was enrolled.
    pub unenrolled: Option<String>,
}

/// Remove a client: its bundle (`by_name`), or an enrolled fingerprint with no bundle
/// (`by_name` false, `key` a fingerprint) — what `client remove` runs.
///
/// `grants.json` is left alone: a grant name may be shared by other certificates and by
/// passkeys, so dropping it would change identities this command was not asked about.
pub fn remove_client(host: &Host, key: &str, by_name: bool) -> Result<Removed, IdentityError> {
    if !by_name {
        let fingerprint = normalize(key);
        return if unenrol(host, &fingerprint)? {
            Ok(Removed {
                bundle: None,
                unenrolled: Some(fingerprint),
            })
        } else {
            Err(IdentityError::NotEnrolled {
                fingerprint,
                file: host.clients_json(),
            })
        };
    }
    valid_name(key)?;
    let dir = host.clients_dir().join(key);
    let crt = dir.join("client.crt");
    if !crt.is_file() {
        return Err(no_client(host, key, crt));
    }
    let fingerprint = fingerprint_of(&read(&crt)?, key)?;
    let unenrolled = unenrol(host, &fingerprint)?.then_some(fingerprint);
    std::fs::remove_dir_all(&dir)
        .map_err(|e| IdentityError::File(format!("removing {}: {e}", dir.display())))?;
    Ok(Removed {
        bundle: Some(dir),
        unenrolled,
    })
}

fn no_client(host: &Host, name: &str, crt: PathBuf) -> IdentityError {
    IdentityError::NoClient {
        name: name.to_string(),
        crt,
        cli_name: host.cli_name.clone(),
    }
}

/// The stable IRI of the client whose certificate has `fingerprint` (normalized: lowercase
/// hex, no colons), under the host's [`IriScheme::client`](crate::IriScheme::client) prefix.
///
/// ★ **Opaque, never keyed across sectors** (ledger #4555): the key is ONE peer's view of a
/// principal. Treat it as opaque, and never assume another peer sees the same string. Every
/// table keyed by it is read by this host alone: no allowlist, registry or grant table keyed
/// by it is ever to be shared with a service in another sector.
pub fn client_iri(host: &Host, fingerprint: &str) -> String {
    format!("{}{}", host.iri.client, normalize(fingerprint))
}

/// The IRI of the client `name`, read from the certificate of its bundle.
pub fn client_iri_of(host: &Host, name: &str) -> Result<String, IdentityError> {
    valid_name(name)?;
    let crt = host.clients_dir().join(name).join("client.crt");
    if !crt.is_file() {
        return Err(no_client(host, name, crt));
    }
    Ok(client_iri(host, &fingerprint_of(&read(&crt)?, name)?))
}

fn fingerprint_of(pem: &str, name: &str) -> Result<String, IdentityError> {
    ikigai_quic::fingerprint_of_pem(pem)
        .map(|fingerprint| normalize(&fingerprint))
        .map_err(|e| IdentityError::Invalid(format!("client `{name}`: not a PEM certificate: {e}")))
}
