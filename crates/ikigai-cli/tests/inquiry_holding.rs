#![cfg(all(feature = "embedded", unix))]

use std::path::PathBuf;
use std::process::{Command, Output};

struct Home(PathBuf);

impl Home {
    fn new(case: &str) -> Self {
        let home =
            Self(std::env::temp_dir().join(format!("iki-holding-{}-{case}", std::process::id())));
        let _ = std::fs::remove_dir_all(&home.0);
        std::fs::create_dir_all(home.0.join("config/ikigai")).unwrap();
        home
    }

    fn configure(&self, text: &str) {
        std::fs::write(self.0.join("config/ikigai/inquiry-holding.json"), text).unwrap();
    }

    fn describe(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ikigai"))
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("IKIGAI_FILES", self.0.join("files"))
            .env_remove("IKIGAI_LLM_CONFIG")
            .args(["-c", "describe urn:iki:inquiry:stage:name:holding"])
            .output()
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn holding_mount_is_opt_in() {
    let home = Home::new("mount");
    let absent = home.describe();
    assert!(!absent.status.success(), "{absent:?}");
    assert!(String::from_utf8_lossy(&absent.stderr).contains("no endpoint resolved"));
    home.configure(r#"{"owner":"b","layer_door":"peer:layers","classifier":"inquiry-b"}"#);
    let present = home.describe();
    assert!(present.status.success(), "{present:?}");
    assert!(String::from_utf8_lossy(&present.stdout).contains("inquiry-holding-stage"));
}

#[test]
fn malformed_holding_config_refuses_startup_and_names_the_key_in_plain_text() {
    let home = Home::new("malformed");
    home.configure(
        r#"{"owner":"b","layer_door":"peer:layers","classifier":"inquiry-b","mode":"activate"}"#,
    );
    let output = home.describe();
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(output.stdout.is_empty());
    assert!(
        error.starts_with("ikigai: ") && error.contains("inquiry-holding.json"),
        "{error}"
    );
    assert!(error.contains("`mode`"), "{error}");
    assert!(!error.contains('\x1b'), "{error}");
}
