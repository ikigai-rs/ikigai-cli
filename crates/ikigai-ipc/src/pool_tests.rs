//! A mount over a Unix socket holds a pool of connections, and a run's time left bounds both
//! the wait for one and every exchange on it (ledger #5603, `docs/design/mount-crossing.md`
//! 1.2, 4 and build item 1).
//!
//! Each test measures wall-clock time: what is under test is how long a caller waits.

use super::*;
use ikigai_core::{EndpointSpace, Exact, FnEndpoint, Iri, ReprType, Verb};
use ikigai_resolve::MountedRemote;
use std::sync::mpsc;
use std::thread;

// `now()` is the crate's native-only clock (this crate is `#![cfg(unix)]`).

/// What a test allows beyond the bound under test: scheduling, a dial and a hello on a busy
/// CI machine, never a second deadline.
const MARGIN: Duration = Duration::from_secs(1);

fn socket(name: &str) -> PathBuf {
    test_socket_dir().join(format!("ik-pool-{}-{name}.sock", std::process::id()))
}

fn source(iri: &str) -> Request {
    Request::new(Verb::Source, Iri::parse(iri).unwrap())
}

fn text(body: &str) -> Representation {
    Representation::new(ReprType::new("text/plain"), body.as_bytes().to_vec())
}

fn one_second_left() -> RunContext {
    RunContext {
        retries: None,
        time_left: Some(Duration::from_secs(1)),
    }
}

/// A kernel server on `path` (every connection served, as `ikigai serve` does) with
/// `urn:test:slow`, which answers after `delay`, and `urn:test:fast`, which answers at once.
#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn serve_slow_and_fast(path: &Path, delay: Duration) {
    let slow = FnEndpoint::new("slow", move |_: &ikigai_core::Invocation<'_>| {
        thread::sleep(delay);
        Ok(text("slow"))
    });
    let fast = FnEndpoint::new("fast", |_: &ikigai_core::Invocation<'_>| Ok(text("fast")));
    let kernel = Kernel::new(Arc::new(
        EndpointSpace::new()
            .bind(Exact::new("urn:test:slow"), slow)
            .bind(Exact::new("urn:test:fast"), fast),
    ));
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    // Serves until the test process ends; each test has its own socket.
    thread::spawn(move || serve_shared_on(Arc::new(kernel), listener));
}

/// A peer that answers every hello with `version` and closes when the offer was another, as a
/// server that speaks only `version` does; then, on each connection, reads calls and answers
/// each after `delay`, or never when `delay` is `None`. It reports every call it reads.
fn older_peer(
    path: &Path,
    version: u32,
    delay: Option<Duration>,
) -> mpsc::Receiver<(u32, &'static str)> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let (heard, calls) = mpsc::channel();
    thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let heard = heard.clone();
            thread::spawn(move || {
                let mut s = &stream;
                let Some(hello) = read_frame(&mut s).ok().and_then(|f| decode_hello(&f)) else {
                    return;
                };
                let answer = Hello {
                    version,
                    mode: HelloMode::Verbatim,
                };
                if write_hello(&mut s, &answer).is_err() || hello.version != version {
                    return; // an older server closes on a version it does not speak
                }
                while let Ok(call) = read_message::<_, Call>(&mut s) {
                    let kind = match call {
                        Call::Issue(..) => "Issue",
                        Call::IssueAs(..) => "IssueAs",
                        Call::IssueTraced(..) => "IssueTraced",
                        Call::IssueWith(..) => "IssueWith",
                        Call::IsCached(..) => "IsCached",
                        Call::Entries => "Entries",
                    };
                    let _ = heard.send((version, kind));
                    let Some(delay) = delay else {
                        // Silent: hold the call until the client hangs up.
                        let mut rest = [0u8; 1];
                        let _ = io::Read::read(&mut s, &mut rest);
                        return;
                    };
                    thread::sleep(delay);
                    let reply = Reply::Resolved(text("from an older peer"), CacheStatus::Miss);
                    if write_message(&mut s, &reply).is_err() {
                        return;
                    }
                }
            });
        }
    });
    calls
}

/// ★ The first test of build item 1: a slow read through a mount does not hold a second read
/// of ANOTHER name through it. Before the pool, the mount's one connection was held for the
/// slow read's whole round trip, and the fast read waited the slow one out.
#[test]
#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn a_slow_read_through_a_mount_does_not_hold_a_read_of_another_name() {
    let path = socket("slow-and-fast");
    let slow_for = Duration::from_secs(4);
    serve_slow_and_fast(&path, slow_for);
    let client = connect(&path).unwrap();
    let mounting = Arc::new(Kernel::new(Arc::new(MountedRemote::overriding(
        Arc::new(client),
        "urn:test:",
        format!("ipc:{}", path.display()),
    ))));

    let (started, slow_started) = mpsc::channel();
    let slow = {
        let mounting = Arc::clone(&mounting);
        thread::spawn(move || {
            started.send(()).unwrap();
            Resolver::issue_as(&*mounting, source("urn:test:slow"), &Capability::root())
        })
    };
    slow_started.recv().unwrap();
    // Let the slow read reach the peer and hold its connection.
    thread::sleep(Duration::from_millis(300));

    let start = now();
    let (answer, _) = Resolver::issue_as(&*mounting, source("urn:test:fast"), &Capability::root())
        .expect("the fast read answers");
    let took = start.elapsed();
    assert_eq!(answer.bytes, b"fast");
    assert!(
        took < Duration::from_secs(2),
        "the fast read answered in {took:?}, beside a slow read of {slow_for:?}, not after it"
    );

    let (slow_answer, _) = slow.join().unwrap().expect("the slow read answers too");
    assert_eq!(slow_answer.bytes, b"slow");
    let _ = std::fs::remove_file(&path);
}

/// A run with 1 s left that finds every connection busy gets `Timeout` within 1 s, the
/// [`RUN_GRACE`] and a margin, saying the connections were busy and that nothing was sent. The pool is the
/// default 16, each held by a slow call.
#[test]
fn a_run_with_one_second_left_that_finds_the_pool_full_times_out_in_time() {
    let path = socket("pool-full");
    let slow_for = Duration::from_secs(6);
    serve_slow_and_fast(&path, slow_for);
    let client = Arc::new(connect(&path).unwrap());
    assert_eq!(client.connections(), DEFAULT_CONNECTIONS);
    assert_eq!(DEFAULT_CONNECTIONS, 16);

    let holders: Vec<_> = (0..DEFAULT_CONNECTIONS)
        .map(|_| {
            let client = Arc::clone(&client);
            thread::spawn(move || client.issue_as(source("urn:test:slow"), &Capability::root()))
        })
        .collect();
    // Let all sixteen dial, say hello and send their calls.
    thread::sleep(Duration::from_millis(1_000));

    let start = now();
    let refused = client
        .issue_as_in_run(
            source("urn:test:fast"),
            &Capability::root(),
            &one_second_left(),
        )
        .expect_err("no connection came free within the run's time left");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(refused.is_transient(), "{refused:?}");
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(1) + RUN_GRACE + MARGIN,
        "refused after {took:?}: the run's 1 s, not the slow calls' {slow_for:?}"
    );
    let said = refused.to_string();
    assert!(
        said.contains(&path.display().to_string())
            && said.contains("all 16 of its connections")
            && said.contains("the time the run had left")
            && said.contains("never sent"),
        "the refusal names the peer, the busy connections, the run and what was sent: {said}"
    );

    for holder in holders {
        let (answer, _) = holder.join().unwrap().expect("each slow call answers");
        assert_eq!(answer.bytes, b"slow");
    }
    // The connections came back: the same call now answers.
    let (answer, _) = client
        .issue_as_in_run(
            source("urn:test:fast"),
            &Capability::root(),
            &one_second_left(),
        )
        .expect("a free connection answers");
    assert_eq!(answer.bytes, b"fast");
    let _ = std::fs::remove_file(&path);
}

/// A call with no run waits for a free connection no longer than its CALL deadline either.
#[test]
fn the_wait_for_a_connection_is_bounded_by_the_call_deadline() {
    let path = socket("pool-full-call");
    serve_slow_and_fast(&path, Duration::from_secs(4));
    let client = Arc::new(
        connect(&path)
            .unwrap()
            .with_connections(1)
            .with_call_timeout(Some(Duration::from_millis(500))),
    );
    assert_eq!(client.connections(), 1);
    let holder = {
        let client = Arc::clone(&client);
        thread::spawn(move || {
            client.issue_as_within(
                source("urn:test:slow"),
                &Capability::root(),
                Duration::from_secs(10),
            )
        })
    };
    thread::sleep(Duration::from_millis(300));

    let start = now();
    let refused = client
        .issue_as(source("urn:test:fast"), &Capability::root())
        .expect_err("the one connection stays busy past the call deadline");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(took < Duration::from_millis(500) + MARGIN, "{took:?}");
    let said = refused.to_string();
    assert!(
        said.contains("its one connection") && !said.contains("run had left"),
        "{said}"
    );
    holder.join().unwrap().expect("the slow call answers");
    let _ = std::fs::remove_file(&path);
}

/// A run with 1 s left whose peer is silent gets `Timeout` within 1 s, the [`RUN_GRACE`] and a
/// margin, not at the
/// connection's 300 s: the run's time left bounds the exchange's I/O.
#[test]
fn a_run_with_one_second_left_whose_peer_is_silent_times_out_in_time() {
    let path = socket("silent");
    let calls = older_peer(&path, PROTOCOL_VERSION, None);
    let client = connect(&path).unwrap();
    assert_eq!(client.call_timeout(), Some(DEFAULT_TIMEOUT));

    let start = now();
    let refused = client
        .issue_as_in_run(
            source("urn:test:anything"),
            &Capability::root(),
            &one_second_left(),
        )
        .expect_err("a silent peer does not answer");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(1) + RUN_GRACE + MARGIN,
        "refused after {took:?}, not at {DEFAULT_TIMEOUT:?}"
    );
    let said = refused.to_string();
    assert!(
        said.contains(&path.display().to_string())
            && said.contains("within 1s, the time its run had left")
            && said.contains("canceled"),
        "{said}"
    );
    assert_eq!(
        calls.recv_timeout(Duration::from_secs(5)),
        Ok((PROTOCOL_VERSION, "IssueWith"))
    );
    // A missed deadline spends the connection: nothing is kept for the next call.
    assert!(client.pool.with_idle(|idle| idle.is_empty()));
    let _ = std::fs::remove_file(&path);
}

/// A run whose time is already gone still reaches the peer, which is told so and answers
/// (as `crates/ikigai-cli/tests/prefer_run_context.rs` pins through a door); a silent peer
/// costs such a run only [`RUN_GRACE`].
#[test]
fn a_run_with_no_time_left_is_answered_by_the_peer_or_costs_only_the_grace() {
    let spent = RunContext {
        retries: None,
        time_left: Some(Duration::ZERO),
    };
    let path = socket("spent");
    let calls = older_peer(&path, PROTOCOL_VERSION, Some(Duration::ZERO));
    let client = connect(&path).unwrap();
    let (answer, _) = client
        .issue_as_in_run(source("urn:test:anything"), &Capability::root(), &spent)
        .expect("the peer answers a spent run");
    assert_eq!(answer.bytes, b"from an older peer");
    assert_eq!(
        calls.recv_timeout(Duration::from_secs(5)),
        Ok((PROTOCOL_VERSION, "IssueWith"))
    );
    let _ = std::fs::remove_file(&path);

    let path = socket("spent-silent");
    let _calls = older_peer(&path, PROTOCOL_VERSION, None);
    let client = connect(&path).unwrap();
    let start = now();
    let refused = client
        .issue_as_in_run(source("urn:test:anything"), &Capability::root(), &spent)
        .expect_err("a silent peer does not answer");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(took < RUN_GRACE + MARGIN, "{took:?}");
    let _ = std::fs::remove_file(&path);
}

/// ★ Every older peer keeps working (`docs/design/mount-crossing.md` 6.3): nothing on the
/// wire changes, and each pooled connection says its own hello. A v7-only server, which
/// answers a newer hello with 7 and closes, is redialed at 7 on EVERY connection the pool
/// opens, serves two calls at once as the `IssueAs` it has always decoded, and a run with 1 s
/// left is still bounded locally when such a peer is silent. A v8 server, which cannot decode
/// `IssueWith`, gets `IssueAs` on each of its connections too.
#[test]
fn older_peers_answer_on_every_pooled_connection() {
    for version in [7, 8] {
        let path = socket(&format!("v{version}"));
        let delay = Duration::from_millis(800);
        let calls = older_peer(&path, version, Some(delay));
        let client = Arc::new(connect(&path).unwrap());
        let run = RunContext {
            retries: Some(1),
            time_left: Some(Duration::from_secs(10)),
        };

        let start = now();
        let both: Vec<_> = (0..2)
            .map(|_| {
                let client = Arc::clone(&client);
                thread::spawn(move || {
                    client.issue_as_in_run(source("urn:test:old"), &Capability::root(), &run)
                })
            })
            .collect();
        for call in both {
            let (answer, _) = call.join().unwrap().expect("the older peer answers");
            assert_eq!(answer.bytes, b"from an older peer");
        }
        let took = start.elapsed();
        assert!(
            took < delay * 2,
            "v{version}: two calls of {delay:?} each ran side by side, in {took:?}"
        );
        for _ in 0..2 {
            assert_eq!(
                calls.recv_timeout(Duration::from_secs(5)),
                Ok((version, "IssueAs")),
                "v{version}: the call is shaped for the peer"
            );
        }
        let _ = std::fs::remove_file(&path);

        let path = socket(&format!("v{version}-silent"));
        let _calls = older_peer(&path, version, None);
        let client = connect(&path).unwrap();
        let start = now();
        let refused = client
            .issue_as_in_run(
                source("urn:test:old"),
                &Capability::root(),
                &one_second_left(),
            )
            .expect_err("a silent older peer does not answer");
        let took = start.elapsed();
        assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
        assert!(
            took < Duration::from_secs(1) + RUN_GRACE + MARGIN,
            "v{version}: the run's time left bounds the call locally, in {took:?}"
        );
        let _ = std::fs::remove_file(&path);
    }
}

/// A resolver built with more or fewer connections keeps the one it already dialed, and a
/// pool is never empty.
#[test]
fn with_connections_keeps_the_dialed_connection_and_at_least_one_place() {
    let path = socket("resize");
    serve_slow_and_fast(&path, Duration::ZERO);
    let client = connect(&path).unwrap().with_connections(0);
    assert_eq!(client.connections(), 1);
    assert_eq!(client.pool.with_idle(|idle| idle.len()), 1);
    let (answer, _) = client
        .issue_as(source("urn:test:fast"), &Capability::root())
        .unwrap();
    assert_eq!(answer.bytes, b"fast");
    let client = client.with_connections(4);
    assert_eq!(client.connections(), 4);
    assert_eq!(client.pool.with_idle(|idle| idle.len()), 1);
    let _ = std::fs::remove_file(&path);
}
