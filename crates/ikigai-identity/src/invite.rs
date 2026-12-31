//! Reading and redeeming an invite, and the refusals a registration or a widening checks
//! against it. The operator's side, writing one, is [`crate::operator::invite`] and
//! [`crate::operator::invite_person`].
//!
//! `invites.json` maps the SHA-256 of each code (lowercase hex) to its grant, its expiry and,
//! for a person's invite, the person's IRI. The code itself is never written anywhere.
//!
//! ★ **An invite is checked before anything about the passkeys enrolled** (ledger #5398): a
//! registration asks [`invite_grant`] first and only then `refuse_taken_label`, so a stranger
//! whose code was never issued, or has been redeemed, learns nothing about the labels enrolled.
//! The registration is [`crate::SessionStore::register`] (part 3, ledger #5517); these are the
//! checks it calls, in that order. `redeem` and the `refuse_*` checks are private to the
//! crate: a host registers through `register`, which never makes a person from a person's
//! invite.
//!
//! Copied from `ikigai-gonk`'s `src/identity.rs` at `4d5d4d6f` (ledger #5516).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::files::{pretty, read_object, sha256_hex, write_private};
use crate::people::Passkey;
use crate::{Host, IdentityError};

/// The person an invite enrolls under ([`crate::operator::invite_person`]), read without
/// redeeming it, or `None` for an invite that makes a person of its own.
pub fn invite_person_of(host: &Host, code: &str) -> Result<Option<String>, IdentityError> {
    let _lock = host.lock_invites()?;
    let doc = read_object(&host.invites_json())?;
    Ok(doc
        .get(&sha256_hex(code.as_bytes()))
        .and_then(|entry| entry.get("person"))
        .and_then(Value::as_str)
        .map(str::to_string))
}

/// Consume an invite: its grant, if the code is live. Single use — removed on success, under
/// the invites lock from the read to the rename, so no concurrent invite writes it back
/// (ledger #2777). A registration calls this holding the clients lock, which is the order the
/// locks are taken in ([`crate::files`]).
///
/// An expired code is spent too: it is removed, and then refused.
///
/// ★ The answer is the grant alone. A person's invite
/// ([`crate::operator::invite_person`]) enrolls under that person, whose grants are read then:
/// ask [`invite_person_of`] before redeeming, since the entry is gone afterward.
pub(crate) fn redeem(host: &Host, code: &str, now: u64) -> Result<String, IdentityError> {
    let _lock = host.lock_invites()?;
    let mut doc = read_object(&host.invites_json())?;
    let key = sha256_hex(code.as_bytes());
    let entry = doc.remove(&key).ok_or(IdentityError::InviteInvalid)?;
    let expires = entry.get("expires").and_then(Value::as_u64).unwrap_or(0);
    let grant = entry
        .get("grant")
        .and_then(Value::as_str)
        .ok_or(IdentityError::InviteNamesNoGrant)?
        .to_string();
    write_private(&host.invites_json(), &pretty(&Value::Object(doc))?)?;
    if expires <= now {
        // Read by the person who opened the link, who may never have seen the host: who to
        // ask, not the command the box's owner runs (ledger #5369).
        return Err(IdentityError::InviteExpired);
    }
    Ok(grant)
}

/// The grant the invite `code` names, read WITHOUT redeeming it: what an enrollment with no
/// label is labeled, checked before the invite is spent. Unknown codes are refused as
/// `redeem` refuses them; expiry is left to `redeem`.
pub fn invite_grant(host: &Host, code: &str) -> Result<String, IdentityError> {
    let _lock = host.lock_invites()?;
    let doc = read_object(&host.invites_json())?;
    doc.get(&sha256_hex(code.as_bytes()))
        .ok_or(IdentityError::InviteInvalid)?
        .get("grant")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or(IdentityError::InviteNamesNoGrant)
}

/// Refuse redeeming a person's invite ([`crate::operator::invite_person`]) to widen a
/// signed-in passkey: it enrolls a new passkey of that person, and widens nobody.
// Called by `add_grant`, which moves in the rest of part 3 (ledger #5517); tested meanwhile.
#[allow(dead_code)]
pub(crate) fn refuse_person_invite(host: &Host, code: &str) -> Result<(), IdentityError> {
    match invite_person_of(host, code)? {
        Some(iri) => Err(IdentityError::InviteEnrollsPerson { person: iri }),
        None => Ok(()),
    }
}

/// Refuse a passkey registered at a relying party other than the listener's own,
/// `site_rp_id` (ledger #4305, #4367): a passkey is bound to the site it was made for, so the
/// local listener takes only `localhost` passkeys and the public one only those registered at
/// its host, whatever the signature says.
pub(crate) fn refuse_other_rp(enrolled: &Passkey, site_rp_id: &str) -> Result<(), IdentityError> {
    if enrolled.rp_id != site_rp_id {
        return Err(IdentityError::OtherSite {
            label: enrolled.label.clone(),
            registered: enrolled.rp_id.clone(),
            site: site_rp_id.to_string(),
        });
    }
    Ok(())
}

/// Refuse adding `grant` to a passkey that already holds it: nothing would change, and the
/// invite is better kept for someone it would widen.
// Called by `add_grant`, which moves in the rest of part 3 (ledger #5517); tested meanwhile.
#[allow(dead_code)]
pub(crate) fn refuse_held(enrolled: &Passkey, grant: &str) -> Result<(), IdentityError> {
    if enrolled.grants.iter().any(|g| g == grant) {
        return Err(IdentityError::InviteGrantHeld {
            label: enrolled.label.clone(),
            grant: grant.to_string(),
        });
    }
    Ok(())
}

/// Refuse `label` if an enrolled passkey already has it (ledger #3384): `passkey revoke
/// <label>` refuses a label two passkeys share, and the system's passkey picker cannot tell
/// them apart, so enrollment must not create the ambiguity. Labels compare exactly, as
/// [`crate::operator::revoke`] compares them.
pub(crate) fn refuse_taken_label(
    enrolled: &BTreeMap<String, Passkey>,
    label: &str,
) -> Result<(), IdentityError> {
    match enrolled.values().find(|e| e.label == label) {
        Some(_) => Err(IdentityError::LabelTaken {
            label: label.to_string(),
        }),
        None => Ok(()),
    }
}
