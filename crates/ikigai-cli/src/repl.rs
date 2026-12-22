//! Plain line REPL — one request per line, no full-screen UI.
//!
//! Used when stdout is not a terminal (piping, scripts, CI) or with `--plain`. `--quiet` is
//! this REPL without its greeting, and without a prompt when stdin is not a terminal.

use std::collections::BTreeMap;
use std::io;

use crate::output::{print, println};

use ikigai_engine::{Action, CacheStats, Engine, ScriptError, HELP};

use crate::script;
use crate::session::Session;

/// The line REPL's prompt.
const PROMPT: &str = "ikigai> ";

/// Where the line REPL's lines come from (ledger #5191).
///
/// A person at a terminal gets a line editor: Up/Down through history, Left/Right/Home/End
/// along the line, Ctrl-R to search, Ctrl-D at an empty line (or Ctrl-C, as in the full-screen
/// REPL) to end. Its history is the full-screen REPL's: loaded at start and appended per line
/// under the same `history on` setting. Anything else (a pipe, a file, a script, `TERM=dumb`,
/// stdout redirected) reads stdin exactly as before, so a transcript stays byte-identical.
enum Lines {
    Plain {
        stdin: io::Stdin,
        prompting: bool,
    },
    #[cfg(not(target_family = "wasm"))]
    Editor(Box<rustyline::DefaultEditor>),
}

impl Lines {
    fn open(prompting: bool) -> Self {
        #[cfg(not(target_family = "wasm"))]
        {
            use std::io::IsTerminal;
            let term = std::env::var("TERM").ok();
            if line_editor_fits(
                io::stdin().is_terminal(),
                io::stdout().is_terminal(),
                term.as_deref(),
            ) {
                if let Some(editor) = line_editor() {
                    return Lines::Editor(Box::new(editor));
                }
            }
        }
        Lines::Plain {
            stdin: io::stdin(),
            prompting,
        }
    }

    /// Read the next line into `line`, with its newline as `read_line` keeps it; `false` at
    /// the end of input (EOF, Ctrl-D, or Ctrl-C in the editor).
    fn next(&mut self, line: &mut String) -> bool {
        match self {
            Lines::Plain { stdin, prompting } => {
                if *prompting {
                    print!("{PROMPT}");
                }
                if stdin.read_line(line).unwrap_or(0) == 0 {
                    // End the prompt's line, which EOF (Ctrl-D) left open. No prompt, no line.
                    if *prompting {
                        println!();
                    }
                    return false;
                }
                true
            }
            #[cfg(not(target_family = "wasm"))]
            Lines::Editor(editor) => match editor.readline(PROMPT) {
                Ok(read) => {
                    if !read.trim().is_empty() {
                        let _ = editor.add_history_entry(read.as_str());
                        // Persist across sessions when history is on (a no-op otherwise),
                        // as the full-screen REPL does.
                        #[cfg(feature = "embedded")]
                        ikigai_embedded::append_history(&read);
                    }
                    line.push_str(&read);
                    line.push('\n');
                    true
                }
                // The editor has already ended the prompt's line.
                Err(rustyline::error::ReadlineError::Eof)
                | Err(rustyline::error::ReadlineError::Interrupted) => false,
                Err(error) => {
                    eprintln!("ikigai: could not read the line: {error}");
                    false
                }
            },
        }
    }
}

/// Whether the line REPL reads through the line editor: only for a person at a terminal on
/// both ends, and never for a terminal that cannot take its line redraw (`TERM=dumb`, and the
/// other names rustyline itself refuses). Those read as a pipe does.
#[cfg(not(target_family = "wasm"))]
fn line_editor_fits(stdin_tty: bool, stdout_tty: bool, term: Option<&str>) -> bool {
    const NO_REDRAW: [&str; 3] = ["dumb", "cons25", "emacs"];
    stdin_tty
        && stdout_tty
        && !term.is_some_and(|term| NO_REDRAW.iter().any(|n| n.eq_ignore_ascii_case(term)))
}

/// The editor, configured to write nothing beyond the current line (and Ctrl-L's clear screen,
/// when asked): no color, no bracketed-paste or synchronized-output modes, and no
/// cursor-position query. A pasted block, or lines typed ahead, run line by line as before:
/// bracketed paste is off, so each Enter ends a line, and the `buffer-redux` feature keeps the
/// bytes read past one Enter for the next `readline`. Its recall holds the persisted history
/// when history is on. `None` if the terminal cannot be set up; the caller then reads plainly.
#[cfg(not(target_family = "wasm"))]
fn line_editor() -> Option<rustyline::DefaultEditor> {
    use rustyline::config::Configurer;
    let config = rustyline::Config::builder()
        .max_history_size(HISTORY_RECALL)
        .ok()?
        .history_ignore_dups(false)
        .ok()?
        .history_ignore_space(false)
        .auto_add_history(false)
        .color_mode(rustyline::ColorMode::Disabled)
        .bracketed_paste(false)
        .check_cursor_position(false)
        .build();
    let mut editor = rustyline::DefaultEditor::with_config(config).ok()?;
    editor.enable_synchronized_output(false);
    #[cfg(feature = "embedded")]
    if ikigai_embedded::history_flag().load(std::sync::atomic::Ordering::Relaxed) {
        for line in ikigai_embedded::load_history() {
            let _ = editor.add_history_entry(line);
        }
    }
    Some(editor)
}

/// How many of the most recent lines the editor recalls.
#[cfg(not(target_family = "wasm"))]
const HISTORY_RECALL: usize = 10_000;

/// Execute each command non-interactively, then return a process exit code
/// (`1` if any command errored, else `0`). Output goes to stdout, errors to
/// stderr, so `ikigai -c '…'` composes in a shell. A refused `cap` stops the batch
/// immediately. A `quit` ends the batch.
///
/// Across a multi-command batch, the cache outcomes are tallied and a one-line
/// summary names the command count and request outcomes (including pipeline and
/// fan-out stages) at the end on stderr — so `ikigai -c … -c …`, especially
/// `--connect`'d to a server with a warm cache, shows how much of the batch was
/// served from cache rather than recomputed.
pub fn run_commands(engine: Engine, commands: &[String]) -> i32 {
    let engine = Session::new(engine);
    let mut code = 0;
    let mut total = CacheStats::default();
    let mut ran = 0u32;
    for command in commands {
        if let Some(invocation) = script::command(command) {
            if run_stored_script(&engine, invocation).is_err() {
                code = 1;
                if engine.is_refusing() {
                    break;
                }
            }
            continue;
        }
        match engine.eval(command) {
            Action::Output(entry) => {
                match &entry.result {
                    Ok(output) => println!("{output}"),
                    Err(err) => {
                        eprintln!("error: {err}");
                        code = 1;
                        if engine.is_refusing() {
                            break;
                        }
                    }
                }
                // Cache outcome goes to stderr so stdout stays clean for pipes.
                if let Some(label) = entry.cache.label() {
                    eprintln!("[{label}]");
                }
                report_fan_out(&engine);
                report_contract_notes(&engine);
                total.merge(entry.cache);
                ran += 1;
            }
            Action::Help => println!("{HELP}"),
            // No screen to clear in a non-interactive batch.
            Action::Clear => {}
            Action::Quit => break,
            Action::Noop => {}
        }
    }
    // Batch caching summary — only when a batch resolved more than one command.
    if ran > 1 {
        if let Some(label) = total.label() {
            eprintln!("— batch: {ran} commands · request outcomes: {label}");
        }
    }
    code
}

/// Read-eval-print loop over the kernel until EOF or `quit`.
/// Continues after errors and returns `1` if any line failed, otherwise `0`.
///
/// `topology` is what this kernel composed — one line per mount. It goes to STDERR beside
/// the version line, because a session that is silently resolving `urn:iki:ledger:` through
/// another machine should say so before the first answer, not after a confusing one. Every
/// serving door printed a mount line and this face printed none (ledger #418).
///
/// `quiet` (`--quiet`, ledger #1310) drops that greeting — the banner and the topology
/// lines — and prompts only a person: when stdin is not a terminal there is no prompt at
/// all, so what a piped session prints is its answers (and their `[cache]` notes), in order,
/// and nothing a replay has to strip.
pub fn run(engine: Engine, topology: &[String], quiet: bool) -> i32 {
    let engine = Session::new(engine);
    let mut code = 0;
    let prompting = !quiet || stdin_is_a_terminal();
    if !quiet {
        println!(
            "ikigai {} — REPL. Type `help`, or `quit` to exit.",
            env!("CARGO_PKG_VERSION")
        );
        for line in topology {
            eprintln!("ikigai: {line}");
        }
    }
    let mut lines = Lines::open(prompting);
    let mut line = String::new();
    loop {
        line.clear();
        if !lines.next(&mut line) {
            break;
        }
        if let Some(invocation) = script::command(&line) {
            if run_stored_script(&engine, invocation).is_err() {
                code = 1;
            }
            continue;
        }
        match engine.eval(&line) {
            Action::Quit => break,
            Action::Help => println!("{HELP}"),
            // Clear the terminal screen and home the cursor (ANSI). The shell's
            // scrollback and the kernel's state are untouched.
            Action::Clear => {
                print!("\x1b[2J\x1b[H");
            }
            Action::Output(entry) => {
                match &entry.result {
                    Ok(out) => println!("{out}"),
                    Err(err) => {
                        eprintln!("error: {err}");
                        code = 1;
                    }
                }
                // Cache outcome goes to stderr so stdout stays clean for pipes.
                if let Some(label) = entry.cache.label() {
                    eprintln!("[{label}]");
                }
                report_fan_out(&engine);
                report_contract_notes(&engine);
            }
            Action::Noop => {}
        }
    }
    code
}

/// Run a script file from the shell (`ikigai <file>.iki [key=value …]`, ledger #2649) and
/// return the process exit code: `0` when every line ran, `1` at the first line that failed,
/// and `2` when the script ran no line because its parameters were refused (a name it does not
/// declare, or one with no default left out).
///
/// Each answer goes to stdout as its line finishes; a failure goes to stderr once, as
/// `error: line N: …`. Without `quiet` each line's cache, fan-out and contract notes go to
/// stderr as in a `-c` batch; `--quiet` prints only the answers, as a replay does.
pub fn run_script(
    engine: Engine,
    text: &str,
    params: &BTreeMap<String, String>,
    quiet: bool,
) -> i32 {
    let engine = Session::new(engine);
    let ran = script::run(&engine, text, params, |_, _, action| {
        show(&engine, action, quiet)
    });
    match ran {
        Ok(()) => 0,
        Err(error) => {
            report_script_error(&error);
            if error.line.is_some() {
                1
            } else {
                2
            }
        }
    }
}

/// The REPL's `script <iri> [key=value …]` (and the same line in a `-c` batch): run the
/// script stored at `<iri>` as [`run_script`] runs a file, and report where it stopped. Its
/// lines keep their notes, as every line the REPL runs does.
fn run_stored_script(
    engine: &Session,
    invocation: Result<script::Invocation, String>,
) -> Result<(), ScriptError> {
    script::run_command(engine, invocation, |_, _, action| {
        show(engine, action, false)
    })
    .inspect_err(report_script_error)
}

/// Print one script line's answer. A failing line's error is not printed here: the script's
/// own error says it once, with the line's number.
fn show(engine: &Session, action: Action, quiet: bool) {
    match action {
        Action::Output(entry) => {
            if let Ok(out) = &entry.result {
                println!("{out}");
            }
            if !quiet {
                if let Some(label) = entry.cache.label() {
                    eprintln!("[{label}]");
                }
                report_fan_out(engine);
                report_contract_notes(engine);
            }
        }
        Action::Help => println!("{HELP}"),
        Action::Clear | Action::Quit | Action::Noop => {}
    }
}

fn report_script_error(error: &ScriptError) {
    eprintln!("error: {error}");
}

/// Report what a fan-out actually did — `[fan-out 10 → 1 wide]` — beside the cache
/// outcome, on stderr like it.
///
/// Printed for every line that fanned out, routed or not. The unrouted number is the
/// valuable one: a ten-branch fork on the default `single` scheduler is ONE wide, and
/// from outside the process that is indistinguishable from a slow server. When a width
/// hint was applied the note names the term, so the routing decision is visible rather
/// than inferred from which backend happened to answer.
fn report_fan_out(engine: &Session) {
    if let Some(fan_out) = engine.last_fan_out() {
        eprintln!("[{fan_out}]");
    }
}

/// Say which targets' argument contracts the line could not read (ledger #98) — one
/// `[contract unavailable for …]` line each, on stderr beside the cache and fan-out notes.
/// Without a contract the engine routes a value to `in` and leaves an undeclared
/// `key=value` as text; that still works, and this is what says it happened.
fn report_contract_notes(engine: &Session) {
    for note in engine.last_contract_notes() {
        eprintln!("[{note}]");
    }
}

/// Whether a person could be typing: stdin is a terminal. Off wasm only; a wasm build has no
/// such question to ask, and prompts as it always did.
fn stdin_is_a_terminal() -> bool {
    #[cfg(not(target_family = "wasm"))]
    {
        use std::io::IsTerminal;
        io::stdin().is_terminal()
    }
    #[cfg(target_family = "wasm")]
    {
        true
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::line_editor_fits;

    #[test]
    fn the_editor_is_for_a_terminal_on_both_ends() {
        assert!(line_editor_fits(true, true, Some("xterm-256color")));
        assert!(line_editor_fits(true, true, None));
        // A pipe or file on either end reads as before.
        assert!(!line_editor_fits(false, true, Some("xterm")));
        assert!(!line_editor_fits(true, false, Some("xterm")));
        assert!(!line_editor_fits(false, false, None));
    }

    #[test]
    fn a_dumb_terminal_reads_plainly() {
        for term in ["dumb", "DUMB", "cons25", "emacs"] {
            assert!(!line_editor_fits(true, true, Some(term)), "{term}");
        }
    }
}

#[cfg(test)]
mod script_lisp_tests {
    use super::*;

    #[test]
    fn stored_script_runs_without_changing_lisp_buffer() {
        let engine = script::lisp_script_fixture();
        engine.eval(":lisp");
        engine.eval("(define (twice n) (+ n n))");
        let invocation = script::command("script urn:test:script").unwrap();
        assert!(run_stored_script(&engine, invocation).is_ok());
        let Action::Output(entry) = engine.eval("") else {
            panic!("expected output")
        };
        assert_eq!(entry.result.unwrap(), "ok: (define (twice n) (+ n n))");
    }
}
