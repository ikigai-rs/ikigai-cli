//! `Site` and its cookies: gonk's `Set-Cookie` values byte for byte with gonk's values in
//! `Host`, and two hosts' cookies never share a name (ledger #5517).

mod common;

use common::gonk_host;
use ikigai_identity::Site;

#[test]
fn the_local_site_is_localhost_at_its_port_and_its_cookie_has_no_secure() {
    let host = gonk_host(std::path::Path::new("/nonexistent"));
    let site = Site::local(&host, 1062);
    assert_eq!(site.rp_id, "localhost");
    assert_eq!(site.origin, "http://localhost:1062");
    assert!(!site.secure);
    assert_eq!(
        site.session_cookie("tok", 43200),
        "gonk_session=tok; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200"
    );
    assert_eq!(
        site.clear_session_cookie(),
        "gonk_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    );
}

#[test]
fn the_public_site_is_its_whole_host_and_its_cookie_is_secure() {
    let host = gonk_host(std::path::Path::new("/nonexistent"));
    let site = Site::public(&host, " HTTPS://Box.Tail1.ts.net:8443/ ");
    assert_eq!(site.rp_id, "box.tail1.ts.net");
    assert_eq!(site.origin, "https://box.tail1.ts.net:8443");
    assert!(site.secure);
    assert_eq!(
        site.session_cookie("tok", 5),
        "gonk_session=tok; Path=/; HttpOnly; SameSite=Strict; Max-Age=5; Secure"
    );
    assert_eq!(
        site.clear_session_cookie(),
        "gonk_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure"
    );
}

#[test]
fn two_hosts_set_cookies_of_two_names() {
    let gonk = gonk_host(std::path::Path::new("/a"));
    let other = ikigai_identity::Host {
        cookie_name: "second_session".into(),
        ..gonk_host(std::path::Path::new("/b"))
    };
    let a = Site::local(&gonk, 1062).session_cookie("t", 1);
    let b = Site::local(&other, 1063).session_cookie("t", 1);
    assert!(a.starts_with("gonk_session="));
    assert!(b.starts_with("second_session="));
}
