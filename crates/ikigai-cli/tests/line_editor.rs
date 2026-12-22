//! The line REPL's line editor (ledger #5191), through the REAL binary.
//!
//! Before it, `--plain` read each line with `read_line`: Up put `ESC [ A` into the line and the
//! line failed as an unknown command. Now a person at a terminal (stdin AND stdout a terminal,
//! `TERM` not `dumb`) gets history recall and movement along the line, sharing the full-screen
//! REPL's persisted history, and everything else reads exactly as before.
//!
//! The terminal cases run the binary on a pseudo-terminal (`openpty`); the pipe cases pin the
//! bytes a piped session writes, escape sequence in the input included.
//!
//! ★ HERMETIC BY THE CHILD'S ENVIRONMENT: `HOME`, `XDG_CONFIG_HOME` and `IKIGAI_FILES` are set
//! on the spawned process only.
#![cfg(all(feature = "embedded", unix))]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const UP: &[u8] = b"\x1b[A";
const HOME: &[u8] = b"\x1b[H";
const END: &[u8] = b"\x1b[F";
const CTRL_D: &[u8] = b"\x04";

fn scratch(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iki-le-{}-{case}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("config").join("ikigai")).expect("scratch config home");
    std::fs::create_dir_all(dir.join("files")).expect("scratch workspace");
    dir
}

/// A home whose history is on (the marker `history on` writes) and holds `lines`, as the
/// full-screen REPL would have left it.
fn with_history(home: &Path, lines: &[&str]) {
    let dot = home.join(".ikigai");
    std::fs::create_dir_all(&dot).expect("~/.ikigai");
    File::create(dot.join("history.on")).expect("history marker");
    let mut text = String::new();
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    std::fs::write(dot.join("history"), text).expect("history file");
}

fn history(home: &Path) -> String {
    std::fs::read_to_string(home.join(".ikigai").join("history")).unwrap_or_default()
}

fn ikigai(home: &Path, term: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ikigai"));
    command
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("IKIGAI_FILES", home.join("files"))
        .env("TERM", term)
        .env_remove("NO_COLOR");
    command
}

/// Children are spawned one at a time, so no sibling inherits a pty or pipe end made for
/// another (see `scripted_session.rs`, ledger #1626).
static SPAWN: Mutex<()> = Mutex::new(());

fn spawn(command: &mut Command) -> Child {
    let _one_at_a_time = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn().expect("spawn ikigai")
}

/// A pseudo-terminal pair, 80 columns by 24 rows: (controller, terminal).
fn pty() -> (OwnedFd, OwnedFd) {
    let mut controller = -1;
    let mut terminal = -1;
    let mut size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: two out-parameters for the descriptors, no name buffer, default termios and a
    // valid window size; on success both descriptors are new and owned by us alone.
    let made = unsafe {
        libc::openpty(
            &mut controller,
            &mut terminal,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::addr_of_mut!(size),
        )
    };
    assert_eq!(made, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: openpty succeeded, so both are open descriptors nothing else owns.
    unsafe {
        (
            OwnedFd::from_raw_fd(controller),
            OwnedFd::from_raw_fd(terminal),
        )
    }
}

/// A child on a terminal: what it writes to the terminal, read on a thread as it comes.
struct Session {
    child: Child,
    keys: File,
    screen: Arc<Mutex<Vec<u8>>>,
}

impl Session {
    /// Start `command` with stdin on a terminal, and stdout on the same terminal when
    /// `stdout_on_terminal`, else on a pipe. stderr is always on the terminal, so an error
    /// line is seen in order.
    fn start(mut command: Command, stdout_on_terminal: bool) -> Self {
        let (controller, terminal) = pty();
        command
            .stdin(Stdio::from(terminal.try_clone().expect("dup terminal")))
            .stderr(Stdio::from(terminal.try_clone().expect("dup terminal")));
        if stdout_on_terminal {
            command.stdout(Stdio::from(terminal.try_clone().expect("dup terminal")));
        } else {
            command.stdout(Stdio::piped());
        }
        let child = spawn(&mut command);
        drop(command); // the parent's copies of the terminal end
        drop(terminal);
        let keys = File::from(controller.try_clone().expect("dup controller"));
        let screen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&screen);
        std::thread::spawn(move || {
            let mut from = File::from(controller);
            let mut buf = [0u8; 4096];
            // Ends at EIO (Linux) or EOF once the child has closed the terminal.
            while let Ok(n) = from.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(&buf[..n]);
            }
        });
        Session {
            child,
            keys,
            screen,
        }
    }

    fn screen(&self) -> String {
        let bytes = self.screen.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Wait until the terminal has shown `needle` `times` times.
    // A native-only test (pseudo-terminals, `cfg(unix)`): it never runs on wasm, so the real
    // clock is safe for its deadline.
    #[allow(clippy::disallowed_methods)]
    fn wait_for(&self, needle: &str, times: usize) {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let screen = self.screen();
            if screen.matches(needle).count() >= times {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "waited for {times} × {needle:?}; the terminal showed:\n{screen:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn type_keys(&mut self, keys: &[u8]) {
        self.keys.write_all(keys).expect("type on the terminal");
        self.keys.flush().expect("flush the terminal");
    }

    /// Reap the child: its exit status and piped stdout, if any, and what the terminal showed.
    fn finish(self) -> (Output, String) {
        let output = self.child.wait_with_output().expect("reap ikigai");
        // Let the reader thread take what was left on the terminal.
        std::thread::sleep(Duration::from_millis(100));
        let bytes = self.screen.lock().unwrap_or_else(PoisonError::into_inner);
        (output, String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// In a terminal, Up recalls the full-screen REPL's history and the line can be edited; each
/// line is added to the same history; Ctrl-D at an empty line ends the session.
#[test]
fn a_terminal_recalls_the_shared_history_and_edits_the_line() {
    let home = scratch("terminal");
    with_history(&home, &["recalled-from-the-tui"]);
    let mut session = Session::start(ikigai(&home, "xterm", &["--plain"]), true);
    session.wait_for("ikigai> ", 1);

    // Up recalls the persisted line, which is then evaluated (and fails as a command).
    session.type_keys(&[UP, b"\r"].concat());
    session.wait_for("error: unknown command `recalled-from-the-tui`", 1);
    session.wait_for("ikigai> ", 2);

    // Home and End move along the line: `elp`, Home, `h`, End is `help`.
    session.type_keys(&[b"elp".as_slice(), HOME, b"h", END, b"\r"].concat());
    session.wait_for("commands:", 1);
    session.wait_for("ikigai> ", 3);

    // Up twice steps back past `help` to the persisted line.
    session.type_keys(&[UP, UP, b"\r"].concat());
    session.wait_for("error: unknown command `recalled-from-the-tui`", 2);
    session.wait_for("ikigai> ", 4);

    // A line longer than the terminal's 80 columns wraps, typed and then recalled: the redraw
    // moves the cursor up or down between the rows of that one line.
    let long = format!("source urn:iki:fn:toUpper{}", " wrap".repeat(20));
    let answer = "WRAP ".repeat(20);
    let answer = answer.trim_end();
    assert!(long.len() + "ikigai> ".len() > 80);
    session.type_keys(format!("{long}\r").as_bytes());
    session.wait_for(answer, 1);
    session.wait_for("ikigai> ", 5);
    // Recalled, then Home (up to the prompt's row) and End (back down) on the wrapped line.
    session.type_keys(&[UP, HOME, END, b"\r"].concat());
    session.wait_for(answer, 2);
    session.wait_for("ikigai> ", 6);

    session.type_keys(CTRL_D);
    let (output, screen) = session.finish();
    // A line failed, so the session's exit code is 1, as before.
    assert_eq!(output.status.code(), Some(1), "{screen}");
    // No escape sequence reached the evaluator.
    assert!(!screen.contains("unknown command `\u{1b}"), "{screen}");
    // Nothing but line-local control: every control sequence written erases to the end of the
    // line (`K`) or moves the cursor within the line being typed, left or right (`C`, `D`), or
    // up or down between the rows of a line that wraps past 80 columns (`A`, `B`). No color, no
    // mode switch, no screen clear.
    let sequences = control_sequences(&screen);
    for sequence in &sequences {
        assert!(
            line_local(sequence),
            "{sequence:?} written to the terminal: {screen:?}"
        );
    }
    for kind in ['K', 'C', 'D', 'A', 'B'] {
        assert!(
            sequences.iter().any(|s| s.ends_with(kind)),
            "no `ESC [ … {kind}` was written, so the case is not covered: {sequences:?}"
        );
    }
    assert_eq!(
        history(&home),
        format!(
            "recalled-from-the-tui\nrecalled-from-the-tui\nhelp\nrecalled-from-the-tui\n{long}\n{long}\n"
        ),
        "each line is appended to the shared history"
    );
}

/// Lines pasted into the terminal in one write all run, as they did with `read_line` (rework of
/// PR 808): rustyline reads the terminal through a buffer, and without its `buffer-redux`
/// feature the bytes after the first Enter were dropped with that buffer at the end of
/// `readline`, so only the first pasted line ran.
#[test]
fn lines_pasted_in_one_write_are_each_evaluated() {
    let home = scratch("paste");
    let mut session = Session::start(ikigai(&home, "xterm", &["--plain"]), true);
    session.wait_for("ikigai> ", 1);
    session.type_keys(b"help\rnot-a-command-1\rhelp\rnot-a-command-2\r");
    session.wait_for("error: unknown command `not-a-command-2`", 1);
    session.wait_for("ikigai> ", 5);
    session.type_keys(CTRL_D);
    let (output, screen) = session.finish();
    assert_eq!(output.status.code(), Some(1), "{screen}");
    assert_eq!(screen.matches("commands:").count(), 2, "{screen:?}");
    assert_eq!(
        screen
            .matches("error: unknown command `not-a-command-1`")
            .count(),
        1,
        "{screen:?}"
    );
}

/// Lines typed ahead, each its own write sent without waiting for the answer to the one
/// before, all run in order: whether they arrive while `readline` is reading or while the line
/// before is being evaluated, none is dropped.
#[test]
fn lines_typed_ahead_of_the_answer_are_each_evaluated() {
    let home = scratch("type-ahead");
    let mut session = Session::start(ikigai(&home, "xterm", &["--plain"]), true);
    session.wait_for("ikigai> ", 1);
    for line in [
        b"help\r".as_slice(),
        b"not-a-command-1\r",
        b"help\r",
        b"not-a-command-2\r",
    ] {
        session.type_keys(line);
    }
    session.wait_for("error: unknown command `not-a-command-2`", 1);
    session.wait_for("ikigai> ", 5);
    session.type_keys(CTRL_D);
    let (output, screen) = session.finish();
    assert_eq!(output.status.code(), Some(1), "{screen}");
    assert_eq!(screen.matches("commands:").count(), 2, "{screen:?}");
    let first = screen
        .find("error: unknown command `not-a-command-1`")
        .expect("the second line ran");
    let last = screen
        .find("error: unknown command `not-a-command-2`")
        .expect("the fourth line ran");
    assert!(first < last, "in order: {screen:?}");
}

/// A CSI that stays on the line being typed: `ESC [`, an optional count, then erase to end of
/// line (`K`) or a cursor move up, down, right or left (`A`, `B`, `C`, `D`).
fn line_local(sequence: &str) -> bool {
    sequence
        .strip_prefix("\u{1b}[")
        .and_then(|rest| rest.strip_suffix(['A', 'B', 'C', 'D', 'K']))
        .is_some_and(|count| count.bytes().all(|b| b.is_ascii_digit()))
}

/// Every escape sequence in `screen`: a CSI (`ESC [`, parameters, one final byte) whole, any
/// other `ESC` with the character after it.
fn control_sequences(screen: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut chars = screen.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            continue;
        }
        let mut sequence = String::from(c);
        if let Some(next) = chars.next() {
            sequence.push(next);
            if next == '[' {
                for c in chars.by_ref() {
                    sequence.push(c);
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        break;
                    }
                }
            }
        }
        found.push(sequence);
    }
    found
}

/// With history off, the editor recalls this session's lines only and writes no history file.
#[test]
fn history_off_keeps_recall_to_the_session() {
    let home = scratch("history-off");
    let mut session = Session::start(ikigai(&home, "xterm", &["--plain"]), true);
    session.wait_for("ikigai> ", 1);
    session.type_keys(b"help\r");
    session.wait_for("commands:", 1);
    session.wait_for("ikigai> ", 2);
    session.type_keys(&[UP, b"\r"].concat());
    session.wait_for("commands:", 2);
    session.wait_for("ikigai> ", 3);
    session.type_keys(CTRL_D);
    let (output, screen) = session.finish();
    assert_eq!(output.status.code(), Some(0), "{screen}");
    assert!(!home.join(".ikigai").join("history").exists());
}

/// `TERM=dumb` reads as a pipe does: the arrow's bytes reach the line, exactly as before.
#[test]
fn a_dumb_terminal_reads_plainly() {
    let home = scratch("dumb");
    with_history(&home, &["recalled-from-the-tui"]);
    let mut session = Session::start(ikigai(&home, "dumb", &["--plain"]), true);
    session.wait_for("ikigai> ", 1);
    session.type_keys(&[UP, b"\r"].concat());
    session.wait_for("error: unknown command `\u{1b}[A`", 1);
    session.wait_for("ikigai> ", 2);
    session.type_keys(CTRL_D);
    let (output, screen) = session.finish();
    assert_eq!(output.status.code(), Some(1), "{screen}");
    // No redraw at all: the only escapes on the terminal are the arrow's own bytes, in the
    // error line (and in the terminal's echo of the key, where it does not echo `^[`).
    let sequences = control_sequences(&screen);
    assert!(
        !sequences.is_empty() && sequences.iter().all(|s| s == "\u{1b}[A"),
        "{screen:?}"
    );
    assert_eq!(
        history(&home),
        "recalled-from-the-tui\n",
        "nothing appended"
    );
}

/// stdin on a terminal but stdout on a pipe: no editor, so no redraw lands in the pipe.
#[test]
fn stdout_on_a_pipe_reads_plainly() {
    let home = scratch("stdout-pipe");
    let mut session = Session::start(ikigai(&home, "xterm", &["--plain"]), false);
    // The prompt goes to the pipe, so wait on the error line, which is on the terminal.
    session.type_keys(&[UP, b"\r"].concat());
    session.wait_for("error: unknown command `\u{1b}[A`", 1);
    session.type_keys(CTRL_D);
    let (output, screen) = session.finish();
    assert_eq!(output.status.code(), Some(1), "{screen}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!(
            "ikigai {} — REPL. Type `help`, or `quit` to exit.\nikigai> ikigai> \n",
            env!("CARGO_PKG_VERSION")
        )
    );
}

/// Spawn with a piped stdin holding `input`, closed; reap with `wait`.
fn piped(mut command: Command, input: &[u8]) -> Output {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn(&mut command);
    let mut stdin = child.stdin.take().expect("piped stdin");
    stdin.write_all(input).expect("write stdin");
    drop(stdin);
    child.wait_with_output().expect("reap ikigai")
}

/// A piped session writes exactly what it wrote before the editor: the banner, one prompt per
/// line read and one at EOF, then the newline that ends it; an arrow's bytes are read as
/// bytes. Pinned to the byte, for `--plain` and for `--quiet` (no banner, no prompt).
#[test]
fn piped_input_is_read_exactly_as_before() {
    let home = scratch("piped");
    with_history(&home, &["recalled-from-the-tui"]);
    let input = [UP, b"\nhelp\n"].concat();

    let help = piped(ikigai(&home, "xterm", &["--quiet", "-c", "help"]), b"");
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).expect("utf-8 help");

    let plain = piped(ikigai(&home, "xterm", &["--plain"]), &input);
    assert_eq!(plain.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(plain.stdout).expect("utf-8 stdout"),
        format!(
            "ikigai {} — REPL. Type `help`, or `quit` to exit.\nikigai> ikigai> {help}ikigai> \n",
            env!("CARGO_PKG_VERSION")
        )
    );
    let stderr = String::from_utf8_lossy(&plain.stderr);
    assert!(
        stderr.contains("error: unknown command `\u{1b}[A`"),
        "{stderr}"
    );

    let quiet = piped(ikigai(&home, "xterm", &["--quiet"]), &input);
    assert_eq!(quiet.status.code(), Some(1));
    assert_eq!(String::from_utf8(quiet.stdout).expect("utf-8 stdout"), help);

    // A piped line is not a typed one: the shared history is untouched.
    assert_eq!(history(&home), "recalled-from-the-tui\n");
}
