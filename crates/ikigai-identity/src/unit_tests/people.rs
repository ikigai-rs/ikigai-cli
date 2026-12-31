//! People and passkeys in `clients.json`, their migration, invites and the operator's passkey
//! commands: the unit tests of `ikigai-gonk`'s `src/identity.rs` at `4d5d4d6f` that test what
//! moved, and the library's part of `passkey_grants_3388.rs` and `invite_scope_3401.rs`
//! (ledger #5516).

use crate::common;

use common::{gonk_host, owned};
use ikigai_identity::files::{pretty, read_object};
use ikigai_identity::invite::{invite_grant, redeem};
use ikigai_identity::passkeys_log::{grant_changes, LogClass, BY_OWNER};
use ikigai_identity::people::{migrate_people, parse_people, read_passkeys};
use ikigai_identity::{operator, GrantName, Host, IdentityError, SessionStore, Which};
use serde_json::{json, Value};

const READ: [&str; 3] = [
    "urn:cap:ledger:read:default",
    "urn:cap:store:read:graph:urn:iki:ledger:graph:default",
    "urn:cap:store:read:graph:urn:iki:ledger:graph:default:session",
];
const WRITE: [&str; 2] = [
    "urn:cap:ledger:write:default",
    "urn:cap:store:write:graph:urn:iki:ledger:graph:default",
];

fn name(n: &str) -> GrantName {
    GrantName::new(n).unwrap()
}

/// An old `clients.json`: two passkeys, each with its own grants and no person.
fn old_clients(host: &Host) -> String {
    let text = r#"{
  "passkeys": {
    "bGFwdG9w": { "grants": ["brian", "reviewer"], "label": "laptop", "public_key": "AAAA", "sign_count": 3 },
    "cGhvbmU": { "grant": "brian", "label": "phone", "public_key": "BBBB" }
  }
}
"#;
    std::fs::create_dir_all(host.dir()).unwrap();
    std::fs::write(host.clients_json(), text).unwrap();
    text.to_string()
}

/// ★ Ledger #4305: an old file migrates to one person per passkey, carrying its label and
/// grants, at `rp_id = "localhost"`; the old file is kept beside it; a second run is a no-op.
#[test]
fn an_old_file_migrates_to_one_person_per_passkey_once() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    let before = old_clients(&host);
    let read_before = read_passkeys(&host).unwrap();
    assert_eq!(migrate_people(&host).unwrap(), 2);
    assert_eq!(
        std::fs::read_to_string(host.people_backup()).unwrap(),
        before
    );
    let doc = read_object(&host.clients_json()).unwrap();
    let people = parse_people(&doc).unwrap();
    assert_eq!(people.len(), 2, "nothing is merged");
    let passkeys = read_passkeys(&host).unwrap();
    assert_eq!(
        passkeys, read_before,
        "the old form reads as the migrated one"
    );
    let laptop = &passkeys["bGFwdG9w"];
    let phone = &passkeys["cGhvbmU"];
    assert_ne!(laptop.person, phone.person);
    assert_eq!(laptop.rp_id, "localhost");
    assert_eq!(phone.rp_id, "localhost");
    assert_eq!(laptop.sign_count, 3);
    let mine = &people[host.person_id(&laptop.person).unwrap()];
    assert_eq!(mine.label, "laptop");
    assert_eq!(mine.grants, ["brian", "reviewer"]);
    assert_eq!(
        people[host.person_id(&phone.person).unwrap()].grants,
        ["brian"]
    );
    assert!(laptop.person.len() < 64, "short: {}", laptop.person);
    let migrated = std::fs::read_to_string(host.clients_json()).unwrap();
    assert_eq!(
        doc["passkeys"]["bGFwdG9w"]["grants"],
        json!(["brian", "reviewer"]),
        "grants are the person's, mirrored for an older gonk (ledger #4368)"
    );
    assert!(
        doc["passkeys"]["bGFwdG9w"].get("grant").is_none(),
        "two: no `grant`"
    );
    assert_eq!(
        doc["passkeys"]["cGhvbmU"]["grant"], "brian",
        "one: `grant` too"
    );
    assert_eq!(
        migrate_people(&host).unwrap(),
        0,
        "a second run changes nothing"
    );
    assert_eq!(
        std::fs::read_to_string(host.clients_json()).unwrap(),
        migrated
    );
    assert_eq!(
        std::fs::read_to_string(host.people_backup()).unwrap(),
        before
    );
}

/// ★ Ledger #4363, #4368: an old-form entry put back by hand for a credential whose person is
/// already in `people` is pointed at that person, and holds its grants, not its own.
#[test]
fn a_hand_edited_old_entry_never_overwrites_its_person() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    old_clients(&host);
    migrate_people(&host).unwrap();
    let mut doc = read_object(&host.clients_json()).unwrap();
    let laptop = read_passkeys(&host).unwrap()["bGFwdG9w"].clone();
    let pid = host.person_id(&laptop.person).unwrap().to_string();
    let passkeys = doc.get_mut("passkeys").unwrap().as_object_mut().unwrap();
    // The phone joins the laptop's person; then the laptop's old entry is put back.
    passkeys["cGhvbmU"]["person"] = Value::String(laptop.person.clone());
    passkeys["bGFwdG9w"] = json!({
        "grant": "root-ish", "label": "laptop", "public_key": "AAAA", "sign_count": 3
    });
    let edited = pretty(&Value::Object(doc)).unwrap();
    std::fs::write(host.clients_json(), &edited).unwrap();
    assert_eq!(
        read_passkeys(&host).unwrap()["bGFwdG9w"].grants,
        ["brian", "reviewer"],
        "read before its migration, the entry already holds its person's grants"
    );
    assert_eq!(migrate_people(&host).unwrap(), 1, "pointed at its person");
    let doc = read_object(&host.clients_json()).unwrap();
    assert_eq!(
        doc["passkeys"]["bGFwdG9w"]["person"],
        laptop.person.as_str()
    );
    assert_eq!(
        doc["passkeys"]["bGFwdG9w"]["grants"],
        json!(["brian", "reviewer"])
    );
    assert!(doc["passkeys"]["bGFwdG9w"].get("grant").is_none());
    assert_eq!(
        parse_people(&doc).unwrap()[&pid].grants,
        ["brian", "reviewer"],
        "the person's grants are kept"
    );
    assert_eq!(
        read_passkeys(&host).unwrap()["cGhvbmU"].grants,
        ["brian", "reviewer"],
        "the person's other passkey keeps its authority"
    );
}

/// ★ Ledger #4305: a passkey's grants are its person's, so two passkeys naming one person
/// hold one list and are known by one label.
#[test]
fn two_passkeys_of_one_person_share_its_grants_and_label() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    old_clients(&host);
    migrate_people(&host).unwrap();
    let mut doc = read_object(&host.clients_json()).unwrap();
    let laptop = read_passkeys(&host).unwrap()["bGFwdG9w"].clone();
    let passkeys = doc.get_mut("passkeys").unwrap().as_object_mut().unwrap();
    passkeys["cGhvbmU"]["person"] = Value::String(laptop.person.clone());
    std::fs::write(host.clients_json(), pretty(&Value::Object(doc)).unwrap()).unwrap();
    let phone = read_passkeys(&host).unwrap()["cGhvbmU"].clone();
    assert_eq!(phone.person, laptop.person);
    assert_eq!(phone.grants, ["brian", "reviewer"], "the person's grants");
    // What a principal recorded before people is read as since.
    let people = operator::passkey_people(&host).unwrap();
    assert_eq!(people[&host.passkey_iri("cGhvbmU")], laptop.person);
    assert_eq!(
        operator::former_principals(&host, &laptop.person),
        [host.passkey_iri("bGFwdG9w"), host.passkey_iri("cGhvbmU")]
    );
    assert!(operator::former_principals(&host, &host.passkey_iri("cGhvbmU")).is_empty());
    let labels = SessionStore::open(host.clone(), 0).labels();
    assert_eq!(labels[&laptop.person], "laptop");
    assert_eq!(labels[&host.passkey_iri("bGFwdG9w")], "laptop");
    assert_eq!(
        labels[&host.passkey_iri("cGhvbmU")],
        "laptop",
        "a principal recorded before people"
    );
}

#[test]
fn an_invite_is_single_use_and_expires() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    let scopes = owned(&READ);
    let code = operator::invite(&host, &name("brian"), &scopes, false, 30, 1_000).unwrap();
    assert!(
        !std::fs::read_to_string(host.invites_json())
            .unwrap()
            .contains(&code),
        "the file keeps a hash, never the code"
    );
    assert_eq!(invite_grant(&host, &code).unwrap(), "brian");
    assert_eq!(redeem(&host, &code, 1_001).unwrap(), "brian");
    assert_eq!(
        redeem(&host, &code, 1_002).unwrap_err(),
        IdentityError::InviteInvalid,
        "single use"
    );
    let late = operator::invite(&host, &name("brian"), &scopes, false, 1, 1_000).unwrap();
    assert!(redeem(&host, &late, 1_000 + 61)
        .unwrap_err()
        .to_string()
        .contains("expired"));
    assert_eq!(
        redeem(&host, &late, 1_000).unwrap_err(),
        IdentityError::InviteInvalid,
        "an expired code is spent by the attempt"
    );
    // The same grant name with different scopes is refused without --force.
    let mut wider = scopes.clone();
    wider.extend(owned(&WRITE));
    assert!(matches!(
        operator::invite(&host, &name("brian"), &wider, false, 30, 1_000),
        Err(IdentityError::GrantChanged { .. })
    ));
}

/// Two old-form passkeys under `viewer`, and a `writer` grant defined beside it.
fn two_passkeys(host: &Host) {
    operator::put_grant(host, &name("viewer"), &owned(&READ), false).unwrap();
    operator::put_grant(host, &name("writer"), &owned(&WRITE), false).unwrap();
    std::fs::write(
        host.clients_json(),
        json!({
            "passkeys": {
                "bGFwdG9w": { "grant": "viewer", "label": "laptop", "public_key": "AAAA" },
                "cGhvbmU": { "grant": "viewer", "label": "phone", "public_key": "BBBB" },
            }
        })
        .to_string(),
    )
    .unwrap();
}

fn grants_of(host: &Host, id: &str) -> Vec<String> {
    read_passkeys(host).unwrap()[id].grants.clone()
}

fn log(host: &Host) -> String {
    std::fs::read_to_string(host.passkeys_log()).unwrap_or_default()
}

/// Ledger #3388, the library's part of `the_single_name_form_still_loads_and_the_list_form_is_written`:
/// the single-name form is read, and the first write writes the list form on its person,
/// keeping the mirror an older gonk reads (ledger #4368).
#[test]
fn the_single_name_form_still_loads_and_the_list_form_is_written() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    two_passkeys(&host);
    assert_eq!(grants_of(&host, "bGFwdG9w"), ["viewer"]);
    operator::add_grant(&host, Which::Label("laptop"), "writer", 0).unwrap();
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(host.clients_json()).unwrap()).unwrap();
    let entry = &written["passkeys"]["bGFwdG9w"];
    assert_eq!(entry["grants"], json!(["viewer", "writer"]), "{written}");
    assert!(entry.get("grant").is_none(), "{written}");
    let phone = &written["passkeys"]["cGhvbmU"];
    assert_eq!(phone["grants"], json!(["viewer"]), "{written}");
    assert_eq!(phone["grant"], json!("viewer"), "{written}");
    let person = entry["person"].as_str().expect("names its person");
    let id = host.person_id(person).expect("a person IRI");
    assert_eq!(
        written["people"][id]["grants"],
        json!(["viewer", "writer"]),
        "{written}"
    );
}

/// Ledger #3388: taking one grant off one passkey leaves its other grants, every other passkey
/// and `grants.json` alone; its last grant is refused; and `revoke` still removes one.
#[test]
fn removing_one_grant_from_a_passkey_touches_nothing_else() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    two_passkeys(&host);
    operator::add_grant(&host, Which::Credential("bGFwdG9w"), "writer", 0).unwrap();
    let grants = std::fs::read_to_string(host.grants_json()).unwrap();

    let now = operator::remove_grant(&host, Which::Credential("bGFwdG9w"), "viewer", 0).unwrap();
    assert_eq!(now.grants, ["writer"]);
    assert_eq!(grants_of(&host, "bGFwdG9w"), ["writer"]);
    assert_eq!(grants_of(&host, "cGhvbmU"), ["viewer"], "the other passkey");
    assert_eq!(
        std::fs::read_to_string(host.grants_json()).unwrap(),
        grants,
        "no grant was edited"
    );
    assert!(log(&host).contains(&format!(
        "{} {} label=laptop grant=writer removed=viewer person={}",
        host.log_class(LogClass::GrantRemoved),
        host.passkey_iri("bGFwdG9w"),
        now.person
    )));

    let refused =
        operator::remove_grant(&host, Which::Credential("bGFwdG9w"), "writer", 0).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "`writer` is the only grant passkey `laptop` holds, and a passkey with none cannot sign \
         in: `ikigai-gonk passkey revoke` removes the passkey. Nothing was written"
    );
    let refused = operator::remove_grant(&host, Which::Label("phone"), "writer", 0).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "passkey `phone` does not hold grant `writer` (it holds viewer); nothing was written"
    );

    let revoked = operator::revoke(&host, Which::Credential("bGFwdG9w"), 0).unwrap();
    assert_eq!(revoked.label, "laptop");
    assert_eq!(read_passkeys(&host).unwrap().len(), 1);
    assert_eq!(grants_of(&host, "cGhvbmU"), ["viewer"]);
}

/// Ledger #3388, #3400: the owner's grant additions and removals are read back from the log
/// in order, with `by=owner` and the person, and a line of another class is skipped.
#[test]
fn the_log_lists_every_grant_change() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    two_passkeys(&host);
    operator::add_grant(&host, Which::Label("laptop"), "writer", 1_000).unwrap();
    operator::end_sessions(&host, Which::Label("laptop"), 2_000).unwrap();
    let now = operator::remove_grant(&host, Which::Label("laptop"), "viewer", 3_000).unwrap();
    let changes = grant_changes(&host).unwrap();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(changes[0].at, "1970-01-01T00:00:01.000Z");
    assert!(changes[0].added);
    assert_eq!(changes[0].grant, "writer");
    assert_eq!(changes[0].by.as_deref(), Some(BY_OWNER));
    assert_eq!(changes[0].invite, None);
    assert_eq!(changes[0].person.as_deref(), Some(now.person.as_str()));
    assert!(!changes[1].added);
    assert_eq!(changes[1].grant, "viewer");
    assert_eq!(changes[1].credential_id, "bGFwdG9w");
    assert!(log(&host).contains(&format!(
        "1970-01-01T00:00:02.000Z gonk:PasskeySessionsEnded {} label=laptop grant=viewer,writer\n",
        host.passkey_iri("bGFwdG9w")
    )));
}

/// `add_grant` refuses a grant `grants.json` does not define, and one already held, with
/// nothing written.
#[test]
fn adding_an_undefined_or_held_grant_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    two_passkeys(&host);
    let before = std::fs::read(host.clients_json()).unwrap();
    let refused = operator::add_grant(&host, Which::Label("laptop"), "nobody", 0).unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!(
            "grant `nobody` is unknown or grants no scopes (check grants.json) — `ikigai-gonk \
             passkey invite nobody …` defines a grant in {}; nothing was written",
            host.grants_json().display()
        )
    );
    let refused = operator::add_grant(&host, Which::Label("laptop"), "viewer", 0).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "passkey `laptop` already holds grant `viewer` (it holds viewer); nothing was written"
    );
    assert_eq!(std::fs::read(host.clients_json()).unwrap(), before);
    assert!(!host.people_backup().exists(), "a refusal takes no backup");
    assert!(!host.passkeys_log().exists());
}

/// Ledger #4305: `attach` makes two people one; the person it left is kept.
#[test]
fn attaching_a_passkey_to_another_person() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    two_passkeys(&host);
    operator::add_grant(&host, Which::Label("laptop"), "writer", 0).unwrap();
    let laptop = read_passkeys(&host).unwrap()["bGFwdG9w"].clone();
    let (phone, before) = operator::attach(&host, Which::Label("phone"), "laptop", 0).unwrap();
    assert_eq!(phone.person, laptop.person);
    assert_eq!(phone.grants, ["viewer", "writer"]);
    let doc = read_object(&host.clients_json()).unwrap();
    let people = parse_people(&doc).unwrap();
    assert!(
        people.contains_key(host.person_id(&before).unwrap()),
        "kept"
    );
    assert!(log(&host).contains(&format!(
        " gonk:PasskeyAttached {} label=phone grant=viewer,writer person={} before={} by=owner\n",
        host.passkey_iri("cGhvbmU"),
        laptop.person,
        before
    )));
    let again = operator::attach(&host, Which::Label("phone"), &laptop.person, 0).unwrap_err();
    assert_eq!(
        again.to_string(),
        format!(
            "passkey `phone` already names person `laptop` ({}); nothing was written",
            laptop.person
        )
    );
}

/// The ways a passkey or a person is named, and refused.
#[test]
fn a_passkey_or_person_named_wrongly_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    two_passkeys(&host);
    let said = |e: IdentityError| e.to_string();
    assert_eq!(
        said(operator::revoke(&host, Which::Label("tablet"), 0).unwrap_err()),
        "no passkey is labeled `tablet` — `ikigai-gonk passkey list` shows what there is"
    );
    assert_eq!(
        said(operator::end_sessions(&host, Which::Credential("eA"), 0).unwrap_err()),
        "no passkey has credential id `eA` — `ikigai-gonk passkey list` shows what there is"
    );
    let mut doc = read_object(&host.clients_json()).unwrap();
    doc["passkeys"]["cGhvbmU"]["label"] = json!("laptop");
    std::fs::write(host.clients_json(), pretty(&Value::Object(doc)).unwrap()).unwrap();
    assert_eq!(
        said(operator::revoke(&host, Which::Label("laptop"), 0).unwrap_err()),
        "2 passkeys are labeled that way (bGFwdG9w, cGhvbmU): name one with --credential <id>, \
         and nothing was written"
    );
    assert_eq!(
        said(operator::resolve_person(&host, "tablet").unwrap_err()),
        "no person is labeled `tablet` — `ikigai-gonk passkey list` shows who there is"
    );
    let iri = host.person_iri("nobody");
    assert_eq!(
        said(operator::resolve_person(&host, &iri).unwrap_err()),
        format!("no person is `{iri}` — `ikigai-gonk passkey list` shows who there is")
    );
    let refused = said(operator::resolve_person(&host, "laptop").unwrap_err());
    assert!(
        refused.starts_with("2 people are labeled `laptop` (")
            && refused.ends_with("): name one by its IRI, and nothing was written"),
        "{refused}"
    );
}

/// Ledger #3401, the library's part: an invite with `force` writes the grant WHOLE from the
/// scopes it is given, a scope beside the flags' included; a scope the host refuses is
/// refused with nothing written, neither the grant nor an invite; and the same list again is
/// no change, needing no `force`.
#[test]
fn an_invites_grant_is_written_whole_or_not_at_all() {
    let home = tempfile::tempdir().unwrap();
    let host = gonk_host(home.path());
    let mut first = owned(&READ);
    first.push("urn:cap:ledger:read:notes".to_string());
    operator::invite(&host, &name("guest"), &first, false, 30, 1_000).unwrap();
    let mut forced = owned(&READ);
    forced.push("urn:cap:exec:read:git".to_string());
    operator::invite(&host, &name("guest"), &forced, true, 30, 1_000).unwrap();
    let doc = read_object(&host.grants_json()).unwrap();
    assert_eq!(doc["guest"], json!(forced), "written whole");
    operator::invite(&host, &name("guest"), &forced, false, 30, 1_000).unwrap();

    let fresh = tempfile::tempdir().unwrap();
    let host = gonk_host(fresh.path());
    for bad in ["urn:cap:store:read", "urn:cap:exec:git"] {
        let mut scopes = owned(&READ);
        scopes.push(bad.to_string());
        let refused = operator::invite(&host, &name("dana"), &scopes, false, 30, 1_000);
        assert!(
            matches!(refused, Err(IdentityError::Refused(_))),
            "{bad}: {refused:?}"
        );
        assert!(!host.grants_json().exists(), "{bad}: no grant");
        assert!(!host.invites_json().exists(), "{bad}: no invite");
    }
}

/// ★ Ledger #4368: a rollback that restores the very file the first backup holds, then a
/// re-upgrade, reuses that backup and writes no stamped one; a rollback to a different file
/// keeps the first backup and writes a stamped one beside it.
#[test]
fn a_re_upgrade_keeps_the_first_backup_and_stamps_a_different_file() {
    let dir = tempfile::tempdir().unwrap();
    let host = gonk_host(dir.path());
    let before = old_clients(&host);
    let backups = |host: &Host| {
        let mut names: Vec<String> = std::fs::read_dir(host.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("clients.json.before-people"))
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        ikigai_identity::people::migrate(&host).unwrap().backup,
        Some(host.people_backup())
    );
    std::fs::write(host.clients_json(), &before).unwrap();
    assert_eq!(
        ikigai_identity::people::migrate(&host).unwrap().backup,
        Some(host.people_backup()),
        "the same file: the same backup"
    );
    assert_eq!(backups(&host), ["clients.json.before-people"]);

    let other = before.replace("\"sign_count\": 3", "\"sign_count\": 4");
    std::fs::write(host.clients_json(), &other).unwrap();
    let done = ikigai_identity::people::migrate(&host).unwrap();
    let stamped = done.backup.unwrap();
    assert_ne!(stamped, host.people_backup());
    assert_eq!(std::fs::read_to_string(&stamped).unwrap(), other);
    assert_eq!(
        std::fs::read_to_string(host.people_backup()).unwrap(),
        before,
        "the first backup is never overwritten"
    );
    assert_eq!(backups(&host).len(), 2);
    assert_eq!(
        ikigai_identity::people::migration_line(
            &host,
            &ikigai_identity::people::Migration {
                migrated: 2,
                backup: Some(stamped.clone()),
                mirrored: 0,
            }
        )
        .unwrap(),
        format!(
            "gonk: gave 2 passkey(s) a person each in {} (the file before is {})",
            host.clients_json().display(),
            stamped.display()
        )
    );
}
