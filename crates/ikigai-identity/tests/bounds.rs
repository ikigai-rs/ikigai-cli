//! `Bounds::parse`: gonk's `config::session_max_seconds` and `session_idle_seconds` doctests,
//! ported, and their refusals byte for byte with gonk's prefix (ledger #5517).

use ikigai_identity::bounds::{split_past_write, Bounds, SESSION_SECONDS};

fn max(value: Option<&str>) -> Result<u64, String> {
    Bounds::parse("gonk.", value, None)
        .map(|b| b.max_seconds())
        .map_err(|e| e.to_string())
}

fn idle(value: Option<&str>, max_hours: &str) -> Result<u64, String> {
    Bounds::parse("gonk.", Some(max_hours), value)
        .map(|b| b.idle_seconds())
        .map_err(|e| e.to_string())
}

#[test]
fn session_max_hours_is_one_to_720_and_absent_twelve() {
    assert_eq!(max(None), Ok(43_200));
    assert_eq!(max(Some("240")), Ok(864_000));
    assert_eq!(max(Some("720")), Ok(2_592_000));
    for bad in ["0", "721", "-5", "12h", ""] {
        let refusal = max(Some(bad)).unwrap_err();
        assert!(refusal.contains("gonk.http.session_max_hours"), "{refusal}");
        assert!(refusal.contains(&format!("`{bad}`")), "{refusal}");
        assert!(refusal.contains("from 1 to 720"), "{refusal}");
    }
    assert_eq!(
        max(Some("0")).unwrap_err(),
        "gonk.http.session_max_hours = `0` is not a whole number of hours from 1 to 720 (a \
         passkey session ends that long after its sign-in; its write lapses 12 hours after the \
         sign-in whatever this says)"
    );
}

#[test]
fn session_idle_minutes_is_one_to_the_lifetime_and_absent_an_hour() {
    assert_eq!(idle(None, "12"), Ok(3600));
    assert_eq!(idle(Some("15"), "12"), Ok(900));
    assert_eq!(idle(Some("720"), "12"), Ok(43_200));
    assert_eq!(idle(Some("1440"), "24"), Ok(86_400));
    for bad in ["0", "721", "-5", "1h", ""] {
        let refusal = idle(Some(bad), "12").unwrap_err();
        assert!(
            refusal.contains("gonk.http.session_idle_minutes"),
            "{refusal}"
        );
        assert!(refusal.contains("from 1 to 720"), "{refusal}");
    }
    assert_eq!(
        idle(Some("0"), "12").unwrap_err(),
        "gonk.http.session_idle_minutes = `0` is not a whole number of minutes from 1 to 720 \
         (a passkey session with no request for that long ends; it always ends 720 minutes \
         after its sign-in, `gonk.http.session_max_hours`)"
    );
    // An hour-long lifetime makes the default idle bound the whole lifetime.
    assert_eq!(idle(None, "1"), Ok(3600));
}

#[test]
fn only_reads_outlive_twelve_hours_and_the_write_bound_is_derived() {
    let bounds = Bounds::parse("gonk.", Some("720"), None).unwrap();
    assert_eq!(bounds.write_seconds(), SESSION_SECONDS);
    let read = vec!["urn:cap:ledger:read:acme".to_string()];
    let write = vec!["urn:cap:ledger:write:acme".to_string()];
    let budget = vec!["urn:cap:store:budget:15000".to_string()];
    assert_eq!(bounds.lifetime(&read), 720 * 3600);
    assert_eq!(bounds.lifetime(&write), SESSION_SECONDS);
    assert_eq!(bounds.lifetime(&budget), SESSION_SECONDS);
    let short = Bounds::parse("gonk.", Some("2"), None).unwrap();
    assert_eq!(short.write_seconds(), 7200);
    assert_eq!(short.lifetime(&read), 7200);
    assert_eq!(
        Bounds::default(),
        Bounds::parse("gonk.", None, None).unwrap()
    );
    // gonk's `only_the_budget_family_itself_is_kept`, its scope half.
    let scopes: Vec<String> = [
        "urn:cap:store:budget:",
        "urn:cap:store:budget:*",
        "urn:cap:store:budget:forever",
        "urn:cap:store:budget",
        "urn:cap:store:budgetary:5",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (kept, lapsed) = split_past_write(&scopes);
    assert_eq!(kept.len(), 3);
    assert_eq!(
        lapsed,
        ["urn:cap:store:budget", "urn:cap:store:budgetary:5"]
    );
}

/// A second host's prefix names its own keys.
#[test]
fn a_second_hosts_prefix_names_its_keys() {
    let refusal = Bounds::parse("second.", Some("0"), None)
        .unwrap_err()
        .to_string();
    assert!(
        refusal.starts_with("second.http.session_max_hours = `0`"),
        "{refusal}"
    );
}
