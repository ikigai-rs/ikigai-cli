//! `--shed-principal` on an IPC mount stops the cli at start, with the reason in words
//! (ledger #4554).
//!
//! Shedding the carried principal is only for a QUIC peer that applies a scoped ceiling. An
//! IPC peer applies none and resolves under the capability as sent, so a shed principal
//! there would make every request anonymous. The refusal is one plain `ikigai:` line on
//! stderr, from the command line and from the config home's `mount` line alike, and nothing
//! is dialed.
//!
//! Hermetic by the child's environment, as `retired_exec_scopes.rs` is.
#![cfg(all(feature = "embedded", unix))]

use std::path::PathBuf;
use std::process::{Command, Output};

/// The sentence after the target, word for word.
const WHY: &str = "An IPC peer does not clamp the carried capability to a ceiling; it \
                   resolves under that capability as sent, so shedding the principal would \
                   make every request through this mount anonymous instead of only \
                   withholding the caller's name.";

fn scratch(case: &str, config: Option<&str>) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iki-shed-{}-{case}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let home = dir.join("config").join("ikigai");
    std::fs::create_dir_all(&home).expect("scratch config home");
    if let Some(config) = config {
        std::fs::write(home.join("config.toml"), config).expect("scratch config.toml");
    }
    dir
}

fn ikigai(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ikigai"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("IKIGAI_FILES", home.join("files"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary under test runs")
}

#[test]
fn a_shed_principal_ipc_mount_flag_is_refused_in_words() {
    let home = scratch("flag", None);
    let out = ikigai(
        &home,
        &[
            "--plain",
            "--mount",
            "urn:a:=/tmp/iki-shed-absent.sock",
            "--shed-principal",
            "-c",
            "source urn:a:x",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    let first = stderr.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        format!(
            "ikigai: --mount: --shed-principal applies only to a QUIC mount, and \
             `/tmp/iki-shed-absent.sock` is a Unix socket (IPC). {WHY}"
        )
    );
    assert!(!stderr.contains('\u{1b}'), "no color escapes: {stderr:?}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_shed_principal_ipc_mount_line_is_refused_in_words() {
    let line = "alias urn:a:=/tmp/iki-shed-absent.sock --shed-principal";
    let home = scratch("line", Some(&format!("mount = \"{line}\"\n")));
    let out = ikigai(&home, &["--plain", "-c", "source urn:a:x"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    let first = stderr.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        format!(
            "ikigai: mount `{line}`: --shed-principal applies only to a QUIC mount, and \
             `/tmp/iki-shed-absent.sock` is a Unix socket (IPC). {WHY}"
        )
    );
    assert!(!stderr.contains('\u{1b}'), "no color escapes: {stderr:?}");
    let _ = std::fs::remove_dir_all(&home);
}
