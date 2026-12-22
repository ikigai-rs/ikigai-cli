//! Running a `.iki` script (ledger #2649): from the shell, `ikigai <file>.iki [key=value …]`
//! or `--script <file>` (the shebang form), and from either REPL, `script <iri> [key=value …]`.
//!
//! The script format is the engine's ([`ikigai_engine::script`], ledger #2485): REPL lines in
//! file order, `#` comments (so a `#!` shebang is one), `# @param <name> [= <default>]`
//! declarations used as `{name}`, and stop at the first failure or `quit`. [`run`] parses and
//! binds with [`Script`], then shows each answer with its fan-out and contract notes as it
//! finishes. Ordinary commands bypass the REPL's Lisp buffer. A script collects its own
//! `:lisp` … `:end` blocks and evaluates each as one program through [`Session::eval_lisp`].
//!
//! The REPL command is `script`, not `run`: the engine still reads `run` as the old name of
//! `execute` (ledger #104), so `run urn:file:plan.ttl` keeps running a stored plan.

use std::collections::BTreeMap;

use ikigai_engine::{Action, Script, ScriptError};

use crate::session::Session;

/// The REPL command that runs a stored script.
pub const COMMAND: &str = "script";

/// What the REPL's `script` command does, for its usage line.
pub const USAGE: &str = "usage: `script <iri> [key=value …]` runs the `.iki` script stored at \
                         <iri>, one line at a time, stopping at the first that fails";

/// A REPL `script` line: the script's IRI and the parameters it was given.
#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    pub iri: String,
    pub params: BTreeMap<String, String>,
}

/// Whether `line` is the REPL's `script` command: `None` when it is not (the engine answers
/// it), else the invocation or why it is malformed.
pub fn command(line: &str) -> Option<Result<Invocation, String>> {
    let line = line.trim();
    let rest = match line.split_once(char::is_whitespace) {
        Some((COMMAND, rest)) => rest,
        None if line == COMMAND => "",
        _ => return None,
    };
    Some(invocation(rest))
}

fn invocation(rest: &str) -> Result<Invocation, String> {
    let mut words = words(rest)?.into_iter();
    let iri = words.next().ok_or_else(|| USAGE.to_string())?;
    if iri.contains('=') && !iri.contains(':') {
        return Err(format!(
            "`{iri}` is a parameter; the script's IRI comes first. {USAGE}"
        ));
    }
    if iri.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err(format!("`{iri}` is not an IRI. {USAGE}"));
    }
    Ok(Invocation {
        iri,
        params: params(words)?,
    })
}

/// The words of a REPL `script` line: split at whitespace, where `"…"` keeps a span together
/// and `\"` and `\\` inside it are a quote and a backslash, as the engine reads them. So
/// `who="two words"` gives `who` the value `two words`.
fn words(text: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => words.extend(word.take()),
            '"' => {
                let word = word.get_or_insert_with(String::new);
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(e @ ('"' | '\\')) => word.push(e),
                            Some(other) => {
                                word.push('\\');
                                word.push(other);
                            }
                            None => return Err("an unterminated `\\` escape".to_string()),
                        },
                        Some(c) => word.push(c),
                        None => return Err("an unterminated `\"`".to_string()),
                    }
                }
            }
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

/// `key=value` arguments as a script's parameters. A word with no `=` and a name given twice
/// are refused; whether the script declares each name is the script's to say ([`run`]).
pub fn params(args: impl IntoIterator<Item = String>) -> Result<BTreeMap<String, String>, String> {
    let mut params = BTreeMap::new();
    for arg in args {
        let Some((name, value)) = arg.split_once('=') else {
            return Err(format!(
                "`{arg}` is not a parameter: give a script's parameters as `name=value`"
            ));
        };
        if name.is_empty() {
            return Err(format!("`{arg}` names no parameter: write `name=value`"));
        }
        if params.insert(name.to_string(), value.to_string()).is_some() {
            return Err(format!("the parameter `{name}` is given twice"));
        }
    }
    Ok(params)
}

/// Run `text` as a script with `supplied` for its parameters. A script that does not parse,
/// or that refuses `supplied`, runs no line. Pass each action to `each` with the substituted
/// line and its number. A Lisp block produces one action on its `:end` line. Blank lines
/// inside the block are ignored and a second bare `:lisp` cancels it. An unmatched delimiter,
/// a failed action or `quit` stops the run.
pub fn run(
    engine: &Session,
    text: &str,
    supplied: &BTreeMap<String, String>,
    mut each: impl FnMut(usize, &str, Action),
) -> Result<(), ScriptError> {
    let lines = Script::parse(text)?.bind(supplied)?;
    let mut block: Option<(usize, Vec<&str>)> = None;
    for &(number, ref line) in &lines {
        let text = line.trim();
        let action = match (text, &mut block) {
            (":lisp", None) => {
                block = Some((number, Vec::new()));
                continue;
            }
            (":lisp", Some(_)) => {
                block = None;
                continue;
            }
            (":end", None) => {
                return Err(ScriptError {
                    line: Some(number),
                    message: "there is no Lisp block to end with `:end`, so remove this line \
                              or open a block with `:lisp`"
                        .into(),
                });
            }
            (":end", Some((_, program))) => {
                let action = engine.eval_lisp(&program.join("\n"));
                block = None;
                action
            }
            (_, Some((_, program))) => {
                if !text.is_empty() {
                    program.push(text);
                }
                continue;
            }
            (_, None) => {
                // Background evaluation silently ignores both commands with arguments.
                if let Some(command @ (":lisp" | ":end")) = text.split_whitespace().next() {
                    return Err(ScriptError {
                        line: Some(number),
                        message: format!("write `{command}` on a line by itself"),
                    });
                }
                engine.eval_background(line)
            }
        };
        let failed = match &action {
            Action::Output(entry) => entry.result.as_ref().err().cloned(),
            _ => None,
        };
        let quit = matches!(action, Action::Quit);
        each(number, line, action);
        if let Some(message) = failed {
            return Err(ScriptError {
                line: Some(number),
                message,
            });
        }
        if quit {
            break;
        }
    }
    if let Some((start, _)) = block {
        return Err(ScriptError {
            line: Some(start),
            message: "close the open `:lisp` block with `:end`".into(),
        });
    }
    Ok(())
}

/// Read the script stored at `iri` through the engine (`source <iri>`), under the session's
/// capability, as any other read from the REPL is.
pub fn read(engine: &Session, iri: &str) -> Result<String, String> {
    match engine.eval_background(&format!("source {iri}")) {
        Action::Output(entry) => entry
            .result
            .map_err(|e| format!("cannot read the script {iri}: {e}")),
        _ => Err(format!("cannot read the script {iri}")),
    }
}

/// The REPL's `script <iri> [key=value …]`: read the script and [`run`] it. The refusal of a
/// malformed command or an unreadable script belongs to no line (`line: None`).
pub fn run_command(
    engine: &Session,
    invocation: Result<Invocation, String>,
    each: impl FnMut(usize, &str, Action),
) -> Result<(), ScriptError> {
    let refused = |message| ScriptError {
        line: None,
        message,
    };
    let invocation = invocation.map_err(refused)?;
    let text = read(engine, &invocation.iri).map_err(refused)?;
    run(engine, &text, &invocation.params, each)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // internal: this fixture routes only its own fixed requests
pub(crate) fn lisp_script_fixture() -> Session {
    use ikigai_core::{
        EndpointSpace, Exact, FnEndpoint, Invocation, Kernel, ReprType, Representation,
    };
    let lisp = FnEndpoint::new("lisp", |inv: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            format!("ok: {}", inv.inline_str("in")?).into_bytes(),
        ))
    });
    let script = FnEndpoint::new("script", |_: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"source urn:test:answer".to_vec(),
        ))
    });
    let block = FnEndpoint::new("block", |_: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            include_bytes!("../tests/fixtures/sum.iki").to_vec(),
        ))
    });
    let mode_script = FnEndpoint::new("mode script", |_: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"source urn:test:answer\n:end".to_vec(),
        ))
    });
    let answer = FnEndpoint::new("answer", |_: &Invocation<'_>| {
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"script ran".to_vec(),
        ))
    });
    let space = EndpointSpace::new()
        .bind(Exact::new("urn:lisp:eval"), lisp)
        .bind(Exact::new("urn:test:script"), script)
        .bind(Exact::new("urn:test:block"), block)
        .bind(Exact::new("urn:test:mode-script"), mode_script)
        .bind(Exact::new("urn:test:answer"), answer);
    Session::new(ikigai_engine::Engine::new(Kernel::new(
        std::sync::Arc::new(space),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invoked(line: &str) -> Option<Result<Invocation, String>> {
        command(line)
    }

    #[test]
    fn stored_script_evaluates_one_lisp_block_without_touching_the_user_program() {
        let engine = lisp_script_fixture();
        engine.eval(":lisp");
        engine.eval("(define (twice n) (+ n n))");
        let mut answers = Vec::new();
        run_command(
            &engine,
            command("script urn:test:block").unwrap(),
            |number, _, action| {
                let Action::Output(entry) = action else {
                    panic!("expected block output")
                };
                answers.push((number, entry.result.unwrap()));
            },
        )
        .unwrap();
        assert_eq!(answers, [(5, "ok: (+ 20\n22)".to_string())]);
        let Action::Output(entry) = engine.eval("") else {
            panic!("expected user program")
        };
        assert_eq!(entry.result.unwrap(), "ok: (define (twice n) (+ n n))");
    }

    #[test]
    fn a_second_lisp_cancels_only_the_script_block() {
        let engine = lisp_script_fixture();
        let mut lines = Vec::new();
        run(
            &engine,
            ":lisp\n(discard)\n:lisp\nsource urn:test:answer",
            &BTreeMap::new(),
            |number, _, _| lines.push(number),
        )
        .unwrap();
        assert_eq!(lines, [4]);
    }

    #[test]
    fn malformed_lisp_blocks_are_refused_with_their_line_number() {
        for (command, expected) in [
            (":lisp\n(unfinished)", "close the open `:lisp` block with `:end`"),
            (":end", "there is no Lisp block to end with `:end`, so remove this line or open a block with `:lisp`"),
            (":lisp extra", "write `:lisp` on a line by itself"),
            (":end extra", "write `:end` on a line by itself"),
        ] {
            let engine = lisp_script_fixture();
            engine.eval(":lisp");
            engine.eval("(original)");
            let error = run(
                &engine,
                &format!("# comment\n{command}"),
                &BTreeMap::new(),
                |_, _, _| {},
            )
            .unwrap_err();
            assert_eq!(error.line, Some(2));
            assert_eq!(error.message, expected);
            let Action::Output(entry) = engine.eval("") else {
                panic!("expected output")
            };
            assert_eq!(entry.result.unwrap(), "ok: (original)");
        }
    }

    #[test]
    fn only_the_script_command_is_taken() {
        assert!(invoked("source urn:file:a.iki").is_none());
        assert!(invoked("scripts urn:file:a.iki").is_none());
        assert!(invoked("run urn:file:plan.ttl").is_none());
        assert_eq!(invoked("script"), Some(Err(USAGE.to_string())));
        assert_eq!(invoked("  script  "), Some(Err(USAGE.to_string())));
    }

    #[test]
    fn parameters_follow_the_iri() {
        let Some(Ok(invocation)) =
            invoked(r#"script urn:file:refresh.iki since=2026-10-01 who="two words" q="a \"b\"""#)
        else {
            panic!("a script command");
        };
        assert_eq!(invocation.iri, "urn:file:refresh.iki");
        assert_eq!(invocation.params["since"], "2026-10-01");
        assert_eq!(invocation.params["who"], "two words");
        assert_eq!(invocation.params["q"], r#"a "b""#);
    }

    #[test]
    fn a_malformed_command_is_refused() {
        for line in [
            "script who=brian",
            "script urn:file:a.iki brian",
            "script urn:file:a.iki who=a who=b",
            "script urn:file:a.iki =x",
            r#"script urn:file:a.iki who="open"#,
        ] {
            assert!(
                matches!(invoked(line), Some(Err(_))),
                "{line} should be refused"
            );
        }
    }
}
