//! ★ A `Host` with gonk's values writes the bytes gonk's own snapshots hold (ledger #5516).
//!
//! `tests/snapshots/invite-race.txt`, `person-invite.txt` and `backups.txt` are copies of
//! `ikigai-gonk`'s `tests/snapshots/identity/` files at `4d5d4d6f`, and
//! `tests/fixtures/identity_snapshots/v0.24.2` and `v0.25.0` copies of its fixtures there.
//! gonk's test (`tests/identity_snapshots_5011.rs`) records every file of the state directory,
//! with its mode, after each step. This test makes the library's calls of the steps that moved
//! here and compares every file the library writes:
//!
//! - `invite-race.txt`, `### invite`: `operator::invite` on an empty home;
//! - `person-invite.txt`, `### invite --person software`: `operator::invite_person` from the
//!   files of the section before it;
//! - `backups.txt`, the starts over `v0.24.2` and `v0.25.0`: the respelling and the people
//!   migration, a second start that writes nothing, and the start after a rollback that keeps
//!   a stamped second backup.
//!
//! The sessions files (`sessions.json`, `sessions.json.format-1.bak`) are part 3's, and are
//! left out of both sides; the HTTP steps are a server's, and are not compared.
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::gonk_host;
use ikigai_identity::{migration, operator, people, GrantName, Host, Random};

const INVITE_RACE: &str = include_str!("snapshots/invite-race.txt");
const PERSON_INVITE: &str = include_str!("snapshots/person-invite.txt");
const BACKUPS: &str = include_str!("snapshots/backups.txt");

/// The fixed `now` of these steps: what gonk's snapshot names `<now>`.
const NOW: u64 = 1_800_000_000;

/// gonk's `FIXTURE_NOW`, the clock its starts over the fixtures were given.
const FIXTURE_NOW: u64 = 1_790_000_000;

/// gonk's `fixed_random`: the n-th draw fills byte `i` with `n * 31 + i`.
struct FixedRandom(AtomicU64);

impl Random for FixedRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), String> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (n as u8).wrapping_mul(31).wrapping_add(i as u8);
        }
        Ok(())
    }
}

/// gonk's values over `config`, drawing from fixed bytes starting at draw `first`.
fn host_at(config: &Path, first: u64) -> Host {
    Host {
        random: Arc::new(FixedRandom(AtomicU64::new(first))),
        ..gonk_host(config)
    }
}

/// The text of section `### {head}` of `snapshot`, to the next section.
fn section<'a>(snapshot: &'a str, head: &str) -> &'a str {
    let head = format!("### {head}\n");
    let at = snapshot.find(&head).unwrap_or_else(|| panic!("{head}")) + head.len();
    let rest = &snapshot[at..];
    &rest[..rest.find("\n### ").map_or(rest.len(), |end| end + 1)]
}

/// The files a section lists, by path: each `== <path> <mode>` line and the text under it,
/// without part 3's sessions files.
fn files_of(section: &str) -> BTreeMap<String, String> {
    let at = section.find("files:\n").expect("files") + "files:\n".len();
    let mut files = section[at..].to_string();
    if let Some(end) = files.find("access log:") {
        files.truncate(end);
    }
    blocks(files.trim_end_matches('\n'))
}

fn blocks(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        if let Some(head) = line.strip_prefix("== ") {
            if let Some((path, body)) = current.take() {
                out.insert(path, body);
            }
            current = Some((head.to_string(), String::new()));
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    if let Some((path, body)) = current {
        out.insert(path, body);
    }
    out.retain(|head, _| !head.contains("sessions.json"));
    out
}

/// Every file and directory under `config` as gonk's `tree` prints it, its mode and text,
/// with `now`-relative times, stamps and the config path named as gonk names them.
fn tree(config: &Path, now: u64) -> BTreeMap<String, String> {
    use std::os::unix::fs::PermissionsExt;
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, u32, Option<String>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path.strip_prefix(root).unwrap().display().to_string();
            let meta = std::fs::metadata(&path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            if meta.is_dir() {
                out.push((format!("{rel}/"), mode, None));
                walk(&path, root, out);
            } else {
                out.push((rel, mode, Some(std::fs::read_to_string(&path).unwrap())));
            }
        }
    }
    let mut files = Vec::new();
    walk(config, config, &mut files);
    files.sort();
    let mut text = String::new();
    for (path, mode, body) in files {
        text.push_str(&format!("== {} {mode:o}\n", replace_stamps(&path)));
        if let Some(body) = body {
            let body = body
                .replace(&(now + 1800).to_string(), "<now+1800>")
                .replace(&config.display().to_string(), "<config>");
            text.push_str(&replace_stamps(&body));
            if !body.ends_with('\n') && !body.is_empty() {
                text.push_str("\n<no newline at end>\n");
            }
        }
    }
    blocks(&text)
}

/// gonk's `replace_stamps`: an RFC 3339 stamp, or a backup name's, as `<stamp>`.
fn replace_stamps(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let digit = |k: usize| k < b.len() && b[k].is_ascii_digit();
    while i < b.len() {
        let date = (0..4).all(|k| digit(i + k))
            && b.get(i + 4) == Some(&b'-')
            && digit(i + 5)
            && digit(i + 6)
            && b.get(i + 7) == Some(&b'-')
            && digit(i + 8)
            && digit(i + 9)
            && b.get(i + 10) == Some(&b'T');
        if date {
            let mut j = i + 11;
            while j < b.len() && (b[j].is_ascii_digit() || b":.".contains(&b[j])) {
                j += 1;
            }
            if b.get(j) == Some(&b'Z') {
                j += 1;
            }
            out.push_str("<stamp>");
            i = j;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Write the files a section lists under `config`, at their modes (lock files empty).
fn seed(config: &Path, files: &BTreeMap<String, String>, now: u64) {
    use std::os::unix::fs::PermissionsExt;
    for (head, body) in files {
        let (path, mode) = head.rsplit_once(' ').unwrap();
        let mode = u32::from_str_radix(mode, 8).unwrap();
        let to = config.join(path);
        if path.ends_with('/') {
            std::fs::create_dir_all(&to).unwrap();
        } else {
            let body = body.replace("<now+1800>", &(now + 1800).to_string());
            let body = match body.strip_suffix("\n<no newline at end>\n") {
                Some(body) => body.to_string(),
                None => body,
            };
            std::fs::write(&to, body).unwrap();
        }
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

fn config_home() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().canonicalize().unwrap();
    (tmp, config)
}

/// The scopes of `grant` in a section's `grants.json`.
fn scopes_in(files: &BTreeMap<String, String>, grant: &str) -> Vec<String> {
    let doc: serde_json::Value = serde_json::from_str(&files["gonk/grants.json 600"]).unwrap();
    doc[grant]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn an_invite_writes_gonks_files_and_code() {
    let (_tmp, config) = config_home();
    let host = host_at(&config, 0);
    let expected = section(INVITE_RACE, "invite");
    let files = files_of(expected);
    let code = operator::invite(
        &host,
        &GrantName::new("writer").unwrap(),
        &scopes_in(&files, "writer"),
        false,
        30,
        NOW,
    )
    .unwrap();
    assert!(expected.starts_with(&format!("code {code}\n")), "{code}");
    assert_eq!(tree(&config, NOW), files);
}

#[test]
fn a_person_invite_writes_gonks_files_and_answer() {
    let (_tmp, config) = config_home();
    // The invite of the section before drew the first bytes; this one draws the second.
    let host = host_at(&config, 1);
    seed(
        &config,
        &files_of(section(
            PERSON_INVITE,
            "`software` enrolled under `writer`, unrecorded",
        )),
        NOW,
    );
    let expected = section(PERSON_INVITE, "invite --person software");
    let (code, iri, person) = operator::invite_person(&host, "software", 30, NOW).unwrap();
    let said = format!("code {code}\nperson {iri}\n{person:?}\n");
    assert!(expected.starts_with(&said), "{said}");
    assert_eq!(tree(&config, NOW), files_of(expected));
}

/// gonk's start over the identity files, as far as it has moved: the respelling, then people.
fn start(host: &Host) -> String {
    let respelled = migration::respell_grants(host, FIXTURE_NOW * 1000).unwrap();
    people::migrate(host).unwrap();
    match respelled {
        Some((_, backup)) => format!(
            "exec respelling backed grants.json up to {}\n",
            replace_stamps(&backup.file_name().unwrap().to_string_lossy())
        ),
        None => "exec respelling: nothing to respell\n".to_string(),
    }
}

#[test]
fn the_starts_over_older_shapes_leave_gonks_files_and_backups() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/identity_snapshots");
    for tag in ["v0.24.2", "v0.25.0"] {
        let (_tmp, config) = config_home();
        let host = gonk_host(&config);
        let committed = files_of(section(
            BACKUPS,
            &format!("the fixture {tag}, as committed"),
        ));
        seed(&config, &committed, FIXTURE_NOW);
        for file in ["clients.json", "grants.json", "invites.json"] {
            assert_eq!(
                std::fs::read(host.dir().join(file)).unwrap(),
                std::fs::read(fixtures.join(tag).join(file)).unwrap(),
                "{tag}/{file} is the fixture"
            );
        }

        let starts = section(BACKUPS, "gonk starts");
        // `section` finds the first; the v0.25.0 one follows its own fixture.
        let starts = if tag == "v0.24.2" {
            starts
        } else {
            let after = BACKUPS.find("### the fixture v0.25.0").unwrap();
            section(&BACKUPS[after..], "gonk starts")
        };
        let said = start(&host);
        assert!(starts.starts_with(&said), "{tag}: {said}");
        let first = tree(&config, FIXTURE_NOW);
        assert_eq!(first, files_of(starts), "{tag}: the first start");

        assert_eq!(start(&host), "exec respelling: nothing to respell\n");
        assert_eq!(
            tree(&config, FIXTURE_NOW),
            first,
            "{tag}: nothing is written"
        );

        if tag == "v0.24.2" {
            let old = std::fs::read_to_string(fixtures.join(tag).join("clients.json"))
                .unwrap()
                .replace("\"sign_count\": 7", "\"sign_count\": 8");
            std::fs::write(host.clients_json(), old).unwrap();
            let rolled = section(
                BACKUPS,
                "a rolled-back v0.24.2 writes clients.json in its own shape (sign_count 8)",
            );
            assert_eq!(tree(&config, FIXTURE_NOW), files_of(rolled), "the rollback");
            start(&host);
            assert_eq!(
                tree(&config, FIXTURE_NOW),
                files_of(section(BACKUPS, "gonk starts after the rollback")),
                "the start after the rollback"
            );
        }
    }
}
