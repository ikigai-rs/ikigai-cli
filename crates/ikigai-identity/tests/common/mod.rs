//! A `Host` with gonk's values, and a policy standing in for gonk's grant refusal.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use ikigai_identity::{GrantName, Host, IriScheme, OsRandom, ScopePolicy};

/// The two retired exec spellings and what replaced them (gonk's `grants::RETIRED_EXEC`).
pub const RETIRED_EXEC: [(&str, &str); 2] = [
    ("urn:cap:exec:git", "urn:cap:exec:read:git"),
    ("urn:cap:exec:gh", "urn:cap:exec:read:gh"),
];

/// Refuses the store's broad read token and the retired exec spellings, and respells the
/// latter: enough of gonk's `grant_refusal` and `exec_respelling` to exercise the library.
pub struct TestPolicy;

impl ScopePolicy for TestPolicy {
    fn refuse(&self, grant: &GrantName, scopes: &[String]) -> Result<(), String> {
        for scope in scopes {
            if scope == "urn:cap:store:read" {
                return Err(format!("grant `{grant}` names the broad `{scope}`"));
            }
            if let Some((_, new)) = RETIRED_EXEC.iter().find(|(old, _)| old == scope) {
                return Err(format!(
                    "grant `{grant}` names `{scope}`, retired: use `{new}` instead"
                ));
            }
        }
        Ok(())
    }

    /// gonk's `split_unproven` rule.
    fn keeps_without_proof(&self, scope: &str) -> bool {
        ikigai_identity::bounds::kept_without_proof(scope)
            // gonk's own fixed reads are spelled with `read` LAST (`urn:cap:gonk:layers:read`).
            || (scope.starts_with("urn:cap:gonk:") && scope.ends_with(":read"))
    }

    fn respellings(&self) -> Vec<(String, String)> {
        RETIRED_EXEC
            .iter()
            .map(|(old, new)| (old.to_string(), new.to_string()))
            .collect()
    }
}

/// gonk's values: `<config home>/gonk`, its IRI prefixes, prefixes and command name.
pub fn gonk_host(config_home: &Path) -> Host {
    Host {
        state_dir: config_home.join("gonk"),
        iri: IriScheme {
            person: "urn:iki:gonk:person:id:".into(),
            passkey: "urn:iki:gonk:passkey:".into(),
            client: "urn:iki:host:gonk:client:".into(),
            legacy_client: "urn:iki:gonk:client:".into(),
        },
        config_prefix: "gonk.".into(),
        cli_name: "ikigai-gonk".into(),
        log_prefix: "ikigai-gonk:".into(),
        log_prefix_short: "gonk:".into(),
        scope_policy: Arc::new(TestPolicy),
        name: "gonk".into(),
        random: Arc::new(OsRandom),
        cookie_name: "gonk_session".into(),
        audit: None,
        bounds: ikigai_identity::Bounds::default(),
        proof_domain: "gonk-proof-1".into(),
    }
}

pub fn owned(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}
