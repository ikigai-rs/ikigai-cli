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

// --- the second round (ledger #5603, 2027-01-01) ---------------------------------------------

/// A kernel server on `path`, at most `cap` connections, with `urn:test:slow` (answers after
/// `delay`), `urn:test:fast`, and `urn:test:left`, which answers the ms its run had left on
/// arrival (`-` for none).
#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn serve_capped(path: &Path, delay: Duration, cap: usize) {
    let slow = FnEndpoint::new("slow", move |_: &ikigai_core::Invocation<'_>| {
        thread::sleep(delay);
        Ok(text("slow"))
    });
    let fast = FnEndpoint::new("fast", |_: &ikigai_core::Invocation<'_>| Ok(text("fast")));
    let left = FnEndpoint::new("left", |inv: &ikigai_core::Invocation<'_>| {
        let left = inv
            .time_left()
            .map(|left| left.as_millis().to_string())
            .unwrap_or_else(|| "-".to_string());
        Ok(text(&left))
    });
    let kernel = Kernel::new(Arc::new(
        EndpointSpace::new()
            .bind(Exact::new("urn:test:slow"), slow)
            .bind(Exact::new("urn:test:fast"), fast)
            .bind(Exact::new("urn:test:left"), left),
    ))
    .with_clock(Arc::new(SystemClock));
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let limits = Limits::default().with_max_connections(cap);
    thread::spawn(move || serve_shared_on_with(Arc::new(kernel), listener, limits));
}

/// Run `n` calls of `iri` at once through `client`, each under `within`, and return them.
fn at_once(
    client: &Arc<IpcResolver>,
    n: usize,
    iri: &'static str,
    within: Duration,
) -> Vec<Result<(Representation, CacheStatus), Error>> {
    let calls: Vec<_> = (0..n)
        .map(|_| {
            let client = Arc::clone(client);
            thread::spawn(move || client.issue_as_within(source(iri), &Capability::root(), within))
        })
        .collect();
    calls.into_iter().map(|call| call.join().unwrap()).collect()
}

/// ★ A busy moment does not fill the peer's door afterwards: with nobody waiting, a
/// connection given back while two are already idle is closed and its place freed.
#[test]
fn a_burst_leaves_at_most_two_connections_idle() {
    let path = socket("burst-idle");
    serve_capped(&path, Duration::from_millis(300), MAX_CONNECTIONS);
    let client = Arc::new(connect(&path).unwrap());
    for answer in at_once(&client, 6, "urn:test:slow", Duration::from_secs(10)) {
        assert_eq!(answer.expect("each call answers").0.bytes, b"slow");
    }
    assert_eq!(
        client.pool.counts(),
        (pool::MAX_IDLE, pool::MAX_IDLE),
        "(idle, places taken) after the burst"
    );
    let _ = std::fs::remove_file(&path);
}

/// ★ The measured case, scaled: a door with 8 places behind 4 mounts, each reading 4 slow
/// names at once. A refused fresh connection waits for one its pool already holds, so every
/// read is answered; and after the burst a new client is admitted.
#[test]
fn a_full_door_is_waited_out_on_the_pools_own_connections() {
    let path = socket("full-door");
    serve_capped(&path, Duration::from_millis(300), 8);
    let mounts: Vec<_> = (0..4).map(|_| Arc::new(connect(&path).unwrap())).collect();
    let bursts: Vec<_> = mounts
        .iter()
        .map(|mount| {
            let mount = Arc::clone(mount);
            thread::spawn(move || at_once(&mount, 4, "urn:test:slow", Duration::from_secs(10)))
        })
        .collect();
    let mut answered = 0;
    for burst in bursts {
        for answer in burst.join().unwrap() {
            assert_eq!(answer.expect("every read is answered").0.bytes, b"slow");
            answered += 1;
        }
    }
    assert_eq!(answered, 16);
    // Each mount keeps at most two idle: 8 places at most, and the door's idle connections
    // are the mounts' own, so a mount that closes some leaves room. Close one mount.
    drop(mounts);
    thread::sleep(Duration::from_millis(200));
    let fresh = connect(&path).expect("a new client is admitted after the burst");
    let (answer, _) = fresh
        .issue_as(source("urn:test:fast"), &Capability::root())
        .expect("and answered");
    assert_eq!(answer.bytes, b"fast");
    let _ = std::fs::remove_file(&path);
}

/// A tracer for the calling thread's call only.
#[test]
fn a_traced_call_traces_only_itself_while_another_call_overlaps() {
    let path = socket("trace-own");
    serve_capped(&path, Duration::from_millis(600), MAX_CONNECTIONS);
    let client = Arc::new(connect(&path).unwrap());
    let collector = Arc::new(SpanCollector::default());
    let traced = {
        let (client, collector) = (Arc::clone(&client), Arc::clone(&collector));
        thread::spawn(move || {
            client.set_tracer(collector);
            let answer = client.issue_as(source("urn:test:slow"), &Capability::root());
            client.clear_tracer();
            answer
        })
    };
    // While the traced call is in flight, untraced calls of another name through one client.
    thread::sleep(Duration::from_millis(150));
    for _ in 0..3 {
        let (answer, _) = client
            .issue_as(source("urn:test:fast"), &Capability::root())
            .expect("the untraced call answers");
        assert_eq!(answer.bytes, b"fast");
    }
    assert_eq!(traced.join().unwrap().unwrap().0.bytes, b"slow");
    let events = collector.take();
    assert!(
        events.iter().any(|e| e.target == "urn:test:slow"),
        "the traced call's own span: {events:?}"
    );
    assert!(
        events.iter().all(|e| e.target != "urn:test:fast"),
        "no span of the other caller's call: {events:?}"
    );
    let _ = std::fs::remove_file(&path);
}

/// A streamed call's wait for a connection is bounded by the call deadline, as a plain
/// call's is. Measured before: pool of 1 held, call deadline 300 ms, a streamed call waited
/// 3.59 s.
#[test]
fn a_streamed_calls_wait_for_a_connection_is_bounded_by_the_call_deadline() {
    let path = socket("stream-wait");
    serve_capped(&path, Duration::from_secs(3), MAX_CONNECTIONS);
    let client = Arc::new(
        connect(&path)
            .unwrap()
            .with_connections(1)
            .with_call_timeout(Some(Duration::from_millis(300))),
    );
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
    thread::sleep(Duration::from_millis(200));
    let start = now();
    let refused = client
        .issue_streamed(
            source("urn:test:fast"),
            &Capability::root(),
            &RunContext::default(),
            None,
        )
        .err()
        .expect("the one connection stays busy past the call deadline");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(took < Duration::from_millis(300) + MARGIN, "{took:?}");
    holder.join().unwrap().expect("the slow call answers");
    let _ = std::fs::remove_file(&path);
}

/// The ms the peer says its run had left, from `urn:test:left`'s answer.
fn peer_left(bytes: &[u8]) -> u64 {
    String::from_utf8_lossy(bytes)
        .parse()
        .expect("the peer saw a deadline")
}

/// The peer is told the time left when the call is SENT, not when its wait began: plain and
/// streamed. Measured before: a write with 1 s left waited 650 ms and was sent with 1000 ms.
#[test]
fn the_peer_is_told_the_time_left_when_the_call_is_sent() {
    let path = socket("left-at-send");
    serve_capped(&path, Duration::from_millis(900), MAX_CONNECTIONS);
    let client = Arc::new(connect(&path).unwrap().with_connections(1));
    let hold = |client: &Arc<IpcResolver>| {
        let client = Arc::clone(client);
        let holder = thread::spawn(move || {
            client.issue_as_within(
                source("urn:test:slow"),
                &Capability::root(),
                Duration::from_secs(10),
            )
        });
        thread::sleep(Duration::from_millis(100));
        holder
    };
    let run = RunContext {
        retries: None,
        time_left: Some(Duration::from_secs(2)),
    };

    let holder = hold(&client);
    let (answer, _) = client
        .issue_as_in_run(source("urn:test:left"), &Capability::root(), &run)
        .expect("the plain call answers once the connection is free");
    holder.join().unwrap().unwrap();
    let plain = peer_left(&answer.bytes);
    assert!(plain <= 1_500, "sent after a ~800 ms wait, told {plain} ms");

    let holder = hold(&client);
    let mut streamed = client
        .issue_streamed(source("urn:test:left"), &Capability::root(), &run, None)
        .expect("the streamed call answers once the connection is free");
    let mut body = Vec::new();
    io::Read::read_to_end(&mut streamed, &mut body).unwrap();
    drop(streamed);
    holder.join().unwrap().unwrap();
    let left = peer_left(&body);
    assert!(left <= 1_500, "sent after a ~800 ms wait, told {left} ms");
    let _ = std::fs::remove_file(&path);
}

/// A spent connection frees its place: spend more connections than the pool holds, and a
/// later call still finds one.
#[test]
fn spent_connections_free_their_places() {
    let path = socket("spent-places");
    serve_capped(&path, Duration::from_secs(2), MAX_CONNECTIONS);
    let client = connect(&path).unwrap().with_connections(2);
    for _ in 0..3 {
        let missed = client
            .issue_as_within(
                source("urn:test:slow"),
                &Capability::root(),
                Duration::from_millis(100),
            )
            .expect_err("the slow call misses its deadline and spends its connection");
        assert!(matches!(missed, Error::Timeout(_)), "{missed:?}");
    }
    let start = now();
    let (answer, _) = client
        .issue_as_within(
            source("urn:test:fast"),
            &Capability::root(),
            Duration::from_secs(1),
        )
        .expect("a spent connection's place was freed");
    assert_eq!(answer.bytes, b"fast");
    assert!(start.elapsed() < Duration::from_secs(1));
    let _ = std::fs::remove_file(&path);
}

/// A connection given back, and a place freed, each wake a waiter: with a pool of two, one
/// waiter is answered on the connection a completed call returns, the other in the place a
/// spent call frees.
#[test]
fn a_returned_connection_and_a_freed_place_each_wake_a_waiter() {
    let path = socket("wake");
    serve_capped(&path, Duration::from_millis(800), MAX_CONNECTIONS);
    let client = Arc::new(connect(&path).unwrap().with_connections(2));
    let completes = {
        let client = Arc::clone(&client);
        thread::spawn(move || {
            client.issue_as_within(
                source("urn:test:slow"),
                &Capability::root(),
                Duration::from_secs(10),
            )
        })
    };
    let spends = {
        let client = Arc::clone(&client);
        thread::spawn(move || {
            client.issue_as_within(
                source("urn:test:slow"),
                &Capability::root(),
                Duration::from_millis(400),
            )
        })
    };
    thread::sleep(Duration::from_millis(100));
    let start = now();
    let waiters = at_once(&client, 2, "urn:test:fast", Duration::from_secs(5));
    let took = start.elapsed();
    for answer in waiters {
        assert_eq!(answer.expect("each waiter is answered").0.bytes, b"fast");
    }
    assert!(took < Duration::from_millis(800) + MARGIN, "{took:?}");
    completes.join().unwrap().expect("the slow call answers");
    assert!(matches!(spends.join().unwrap(), Err(Error::Timeout(_))));
    let _ = std::fs::remove_file(&path);
}

/// A peer that answers the hello and then says nothing, whatever it is sent.
fn silent_peer(path: &Path) {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            thread::spawn(move || {
                let mut s = &stream;
                if read_frame(&mut s)
                    .ok()
                    .and_then(|f| decode_hello(&f))
                    .is_none()
                {
                    return;
                }
                let answer = Hello {
                    version: PROTOCOL_VERSION,
                    mode: HelloMode::Verbatim,
                };
                if write_hello(&mut s, &answer).is_err() {
                    return;
                }
                let mut sink = [0u8; 4096];
                while matches!(io::Read::read(&mut s, &mut sink), Ok(n) if n > 0) {}
            });
        }
    });
}

/// A streamed call honors the run's time left: 1 s left and a silent peer is `Timeout`
/// within 1 s, the grace and a margin, not the call deadline.
#[test]
fn a_streamed_call_with_one_second_left_whose_peer_is_silent_times_out_in_time() {
    let path = socket("stream-silent");
    silent_peer(&path);
    let client = connect(&path).unwrap();
    let start = now();
    let refused = client
        .issue_streamed(
            source("urn:test:anything"),
            &Capability::root(),
            &one_second_left(),
            None,
        )
        .err()
        .expect("a silent peer does not answer");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(
        took < Duration::from_secs(1) + RUN_GRACE + MARGIN,
        "{took:?}"
    );
    let _ = std::fs::remove_file(&path);
}

/// The redial after a dead connection runs inside the run's time left: the established
/// connection is closed by the peer, and the peer then never answers a new hello.
#[test]
fn the_redial_after_a_dead_connection_is_bounded_by_the_run() {
    let path = socket("redial-dead");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut held = Vec::new();
        let mut first = true;
        while let Ok((stream, _)) = listener.accept() {
            if first {
                first = false;
                let mut s = &stream;
                let _ = read_frame(&mut s);
                let answer = Hello {
                    version: PROTOCOL_VERSION,
                    mode: HelloMode::Verbatim,
                };
                let _ = write_hello(&mut s, &answer);
                // Then hang up: the client's idle connection is dead.
                drop(stream);
            } else {
                // Accepted and never answered.
                held.push(stream);
            }
        }
    });
    let client = connect(&path).unwrap();
    thread::sleep(Duration::from_millis(100));
    let start = now();
    let refused = client
        .issue_as_in_run(
            source("urn:test:anything"),
            &Capability::root(),
            &one_second_left(),
        )
        .expect_err("the redial's hello is never answered");
    let took = start.elapsed();
    assert!(matches!(refused, Error::Timeout(_)), "{refused:?}");
    assert!(
        took < Duration::from_secs(1) + RUN_GRACE + MARGIN,
        "{took:?}"
    );
    let _ = std::fs::remove_file(&path);
}

/// `time_left: Some(Duration::MAX)` does not panic a streamed call.
#[test]
fn a_streamed_call_with_the_longest_time_left_does_not_panic() {
    let path = socket("stream-max");
    serve_capped(&path, Duration::ZERO, MAX_CONNECTIONS);
    let client = connect(&path).unwrap();
    let run = RunContext {
        retries: None,
        time_left: Some(Duration::MAX),
    };
    let mut streamed = client
        .issue_streamed(source("urn:test:fast"), &Capability::root(), &run, None)
        .expect("answered");
    let mut body = Vec::new();
    io::Read::read_to_end(&mut streamed, &mut body).unwrap();
    assert_eq!(body, b"fast");
    let _ = std::fs::remove_file(&path);
}

/// A reply over the frame size limit leaves the stream mid-frame: its connection is closed,
/// not given back to the pool.
#[test]
fn a_reply_over_the_size_limit_closes_its_connection() {
    let path = socket("oversize");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            let mut s = &stream;
            let _ = read_frame(&mut s);
            let answer = Hello {
                version: PROTOCOL_VERSION,
                mode: HelloMode::Verbatim,
            };
            let _ = write_hello(&mut s, &answer);
            let _ = read_frame(&mut s);
            // A length past `MAX_FRAME`, and nothing after it.
            let _ = io::Write::write_all(&mut s, &u32::MAX.to_be_bytes());
            held.push(stream);
        }
    });
    let client = connect(&path).unwrap();
    assert_eq!(client.pool.counts(), (1, 1), "the dialed connection, idle");
    client
        .issue_as_within(
            source("urn:test:anything"),
            &Capability::root(),
            Duration::from_secs(5),
        )
        .expect_err("a reply over the size limit is refused");
    assert_eq!(
        client.pool.counts(),
        (0, 0),
        "(idle, taken): closed, place freed"
    );
    let _ = std::fs::remove_file(&path);
}

/// A panic in the caller's upload reader closes the connection the call held.
#[test]
fn a_panic_in_the_upload_reader_closes_its_connection() {
    struct Panics;
    impl io::Read for Panics {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("the caller's upload reader panics");
        }
    }
    let path = socket("upload-panic");
    serve_capped(&path, Duration::ZERO, MAX_CONNECTIONS);
    let client = connect(&path).unwrap();
    assert_eq!(client.pool.counts(), (1, 1), "the dialed connection, idle");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut body = Panics;
        let _ = client.issue_streamed(
            source("urn:test:fast"),
            &Capability::root(),
            &RunContext::default(),
            Some(Upload::content(&mut body)),
        );
    }));
    assert!(panicked.is_err(), "the reader's panic reaches the caller");
    assert_eq!(
        client.pool.counts(),
        (0, 0),
        "(idle, taken): closed, place freed"
    );
    let _ = std::fs::remove_file(&path);
}

/// A streamed call to a peer older than v10 goes as the collected exchange, with the run's
/// own time left: not the local deadline, which already holds [`RUN_GRACE`], so the grace is
/// not added twice.
#[test]
fn a_streamed_call_to_a_pre_v10_peer_passes_on_the_runs_own_time_left() {
    const V9: u32 = 9;
    assert!(speaks(V9) && !streams(V9));
    let path = socket("pre-v10-left");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let (told, heard) = mpsc::channel();
    thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let told = told.clone();
            thread::spawn(move || {
                let mut s = &stream;
                let Some(hello) = read_frame(&mut s).ok().and_then(|f| decode_hello(&f)) else {
                    return;
                };
                let answer = Hello {
                    version: V9,
                    mode: HelloMode::Verbatim,
                };
                if write_hello(&mut s, &answer).is_err() || hello.version != V9 {
                    return;
                }
                while let Ok(call) = read_message::<_, Call>(&mut s) {
                    if let Call::IssueWith(_, _, with) = call {
                        let _ = told.send(with.time_left_ms);
                    }
                    let reply = Reply::Resolved(text("v9"), CacheStatus::Miss);
                    if write_message(&mut s, &reply).is_err() {
                        return;
                    }
                }
            });
        }
    });
    let client = connect(&path).unwrap();
    let mut streamed = client
        .issue_streamed(
            source("urn:test:anything"),
            &Capability::root(),
            &one_second_left(),
            None,
        )
        .expect("a v9 peer answers collected");
    let mut body = Vec::new();
    io::Read::read_to_end(&mut streamed, &mut body).unwrap();
    assert_eq!(body, b"v9");
    let left = heard
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .expect("a deadline crossed");
    assert!(
        left <= 1_000,
        "told {left} ms: the run's 1 s, not the run and the grace"
    );
    let _ = std::fs::remove_file(&path);
}

// --- the third round (ledger #5603, 2027-01-01) ----------------------------------------------

/// A kernel server on `path`, at most `cap` connections, with `urn:test:slow` (answers after
/// `delay`) and `urn:test:record`, which answers every verb: it counts the call in `ran` and
/// then, when `upstream` is given, reads `urn:test:fast` from a fresh client of it and answers
/// with what that gave, a refusal included, passed on unchanged as any endpoint's error is.
#[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
fn serve_recording(
    path: &Path,
    delay: Duration,
    cap: usize,
    upstream: Option<PathBuf>,
    ran: Arc<AtomicUsize>,
) {
    let slow = FnEndpoint::new("slow", move |_: &ikigai_core::Invocation<'_>| {
        thread::sleep(delay);
        Ok(text("slow"))
    });
    let record = FnEndpoint::new("record", move |_: &ikigai_core::Invocation<'_>| {
        ran.fetch_add(1, Ordering::SeqCst);
        match &upstream {
            None => Ok(text("recorded")),
            Some(upstream) => {
                let client = connect(upstream).map_err(|e| Error::Endpoint(e.to_string()))?;
                client
                    .issue_as(source("urn:test:fast"), &Capability::root())
                    .map(|(answer, _)| answer)
            }
        }
    });
    let kernel = Kernel::new(Arc::new(
        EndpointSpace::new()
            .bind(Exact::new("urn:test:slow"), slow)
            .bind(Exact::new("urn:test:record"), record),
    ));
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let limits = Limits::default().with_max_connections(cap);
    thread::spawn(move || serve_shared_on_with(Arc::new(kernel), listener, limits));
}

fn write_record() -> Request {
    Request::new(Verb::Sink, Iri::parse("urn:test:record").unwrap())
        .with_arg("content", ikigai_core::ArgRef::Inline(b"x".to_vec()))
}

fn read_record() -> Request {
    source("urn:test:record")
}

/// Whether `error` is a door's refusal as full, as the caller sees it.
fn is_full_door(error: &Error) -> bool {
    matches!(error, Error::Unavailable(message) if message.starts_with(FULL_DOOR))
}

/// The reproduced case: A mounts B, B's endpoint records the call and then reads from C, whose
/// door is full, and passes C's refusal back. A has another call in flight, so this one goes
/// on a fresh connection. B must run it once, and A must answer with the refusal. With
/// `redialed`, the fresh connection is the one dialed after a dead idle one.
fn a_refusal_passed_on_is_not_sent_again(name: &str, request: Request, redialed: bool) {
    let c = socket(&format!("{name}-c"));
    serve_capped(&c, Duration::ZERO, 1);
    let _holds_cs_one_place = connect(&c).unwrap();
    let b = socket(&format!("{name}-b"));
    let ran = Arc::new(AtomicUsize::new(0));
    serve_recording(
        &b,
        Duration::from_millis(600),
        MAX_CONNECTIONS,
        Some(c.clone()),
        Arc::clone(&ran),
    );
    let a = Arc::new(connect(&b).unwrap());
    let in_flight = {
        let a = Arc::clone(&a);
        thread::spawn(move || a.issue_as(source("urn:test:slow"), &Capability::root()))
    };
    thread::sleep(Duration::from_millis(100));
    if redialed {
        // Its other end is gone, as after the peer's idle limit.
        a.pool.put_idle_unheard(vec![link()]);
    }
    let refused = a
        .issue_as_within(request, &Capability::root(), Duration::from_secs(5))
        .expect_err("C's refusal is the answer");
    assert!(is_full_door(&refused), "{refused:?}");
    in_flight.join().unwrap().expect("the other call answers");
    assert_eq!(
        ran.load(Ordering::SeqCst),
        1,
        "times B ran a call A sent once"
    );
    let _ = std::fs::remove_file(&b);
    let _ = std::fs::remove_file(&c);
}

/// ★ A write runs once: a refusal as full that the peer passed on from further away, keeping
/// the connection open, is not the peer's own door, and the write is not sent again.
#[test]
fn a_write_refused_further_on_runs_once() {
    a_refusal_passed_on_is_not_sent_again("passed-write", write_record(), false);
}

/// The same when the idle connection it was lent is dead and the call goes on a redialed one.
#[test]
fn a_write_refused_further_on_after_a_redial_runs_once() {
    a_refusal_passed_on_is_not_sent_again("redialed-write", write_record(), true);
}

/// The same for a read: not certain that nothing ran, so not sent again either.
#[test]
fn a_read_refused_further_on_runs_once() {
    a_refusal_passed_on_is_not_sent_again("passed-read", read_record(), false);
}

/// The peer's OWN full door is still waited out: B has 2 places, one held by another client
/// and one by A's call in flight, so A's fresh connection is refused and closed, and the call
/// goes, once, on A's connection when it comes back.
fn the_peers_own_full_door_is_waited_out(name: &str, request: Request) {
    let b = socket(name);
    let ran = Arc::new(AtomicUsize::new(0));
    serve_recording(&b, Duration::from_millis(400), 2, None, Arc::clone(&ran));
    let a = Arc::new(connect(&b).unwrap());
    let _holds_bs_other_place = connect(&b).unwrap();
    let in_flight = {
        let a = Arc::clone(&a);
        thread::spawn(move || a.issue_as(source("urn:test:slow"), &Capability::root()))
    };
    thread::sleep(Duration::from_millis(100));
    let (answer, _) = a
        .issue_as_within(request, &Capability::root(), Duration::from_secs(5))
        .expect("answered on the connection A already holds");
    assert_eq!(answer.bytes, b"recorded");
    in_flight.join().unwrap().expect("the other call answers");
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_file(&b);
}

#[test]
fn the_peers_own_full_door_is_waited_out_for_a_write() {
    the_peers_own_full_door_is_waited_out("own-door-write", write_record());
}

#[test]
fn the_peers_own_full_door_is_waited_out_for_a_read() {
    the_peers_own_full_door_is_waited_out("own-door-read", read_record());
}

/// A lone refused call is answered with the refusal at once: with no other connection of
/// its pool out, there is nothing to wait for, whatever its deadline.
#[test]
fn a_lone_call_at_a_full_door_is_refused_at_once() {
    let b = socket("lone-refused");
    serve_recording(&b, Duration::ZERO, 1, None, Arc::new(AtomicUsize::new(0)));
    let a = connect(&b).unwrap();
    // A holds nothing: its dialed connection is closed, and the door's one place goes to X.
    a.pool.with_idle(|idle| idle.clear());
    thread::sleep(Duration::from_millis(200));
    let _holds_bs_one_place = connect(&b).unwrap();
    let start = now();
    let refused = a
        .issue_as_within(read_record(), &Capability::root(), Duration::from_secs(5))
        .expect_err("the door is full");
    let took = start.elapsed();
    assert!(is_full_door(&refused), "{refused:?}");
    assert!(took < MARGIN, "refused after {took:?}, not at once");
    let _ = std::fs::remove_file(&b);
}

/// At most two stay idle also when callers waited: 20 slow calls through a pool of 16, so
/// four wait, all ending close together.
#[test]
fn calls_that_end_together_with_waiters_leave_at_most_two_idle() {
    let path = socket("waiters-idle");
    serve_capped(&path, Duration::from_millis(300), MAX_CONNECTIONS);
    let client = Arc::new(connect(&path).unwrap());
    for answer in at_once(&client, 20, "urn:test:slow", Duration::from_secs(10)) {
        assert_eq!(answer.expect("each call answers").0.bytes, b"slow");
    }
    let (idle, taken) = client.pool.counts();
    assert!(idle <= pool::MAX_IDLE, "{idle} idle");
    assert_eq!(idle, taken, "no connection is out");
    let _ = std::fs::remove_file(&path);
}

/// An established connection, for a test of the pool alone.
fn link() -> Link {
    Link {
        stream: UnixStream::pair().unwrap().0,
        version: PROTOCOL_VERSION,
    }
}

/// Wait until `pool` has `n` callers waiting.
fn until_waiting(pool: &Pool, n: usize) {
    let start = now();
    while pool.waiting() < n {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "never {n} waiting"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// A connection given back is kept for each waiter: three wait for an established connection,
/// two were given back before any of them woke, and the third given back is kept, not closed
/// as a third idle one would be when nobody waits.
#[test]
fn a_connection_given_back_is_kept_for_each_waiter() {
    let pool = Pool::new(4, Vec::new());
    let mut out = pool.lend(None).ok().expect("a place");
    *out = Some(link());
    thread::scope(|scope| {
        let waiters: Vec<_> = (0..3)
            .map(|_| scope.spawn(|| pool.lend_established(Some(now() + Duration::from_secs(2)))))
            .collect();
        until_waiting(&pool, 3);
        pool.put_idle_unheard(vec![link(), link()]);
        drop(out);
        // Each lease is held until all have answered, so none is lent twice.
        let leases: Vec<_> = waiters
            .into_iter()
            .map(|waiter| waiter.join().unwrap())
            .collect();
        for lease in &leases {
            let lease = lease.as_ref().ok().expect("every waiter has a connection");
            assert!(lease.is_some(), "an established one");
        }
    });
    // Each waiter's lease went back once it was done, with nobody waiting.
    assert_eq!(pool.counts(), (pool::MAX_IDLE, pool::MAX_IDLE));
}

/// A freed place wakes a waiter that can use it, even when one that cannot (a call waiting
/// for an established connection) began waiting first.
#[test]
fn a_freed_place_wakes_the_waiter_that_can_use_it() {
    let pool = Pool::new(1, Vec::new());
    let out = pool.lend(None).ok().expect("a place");
    thread::scope(|scope| {
        let established = scope.spawn(|| {
            pool.lend_established(Some(now() + Duration::from_secs(3)))
                .is_ok()
        });
        until_waiting(&pool, 1);
        let place = scope.spawn(|| {
            let lent = pool.lend(Some(now() + Duration::from_secs(3))).is_ok();
            (lent, now())
        });
        until_waiting(&pool, 2);
        let freed = now();
        drop(out);
        let (lent, at) = place.join().unwrap();
        assert!(lent, "the place is lent");
        let took = at.saturating_duration_since(freed);
        assert!(took < MARGIN, "woken after {took:?}");
        // It waits for a connection that never comes; its answer is not under test.
        let _ = established.join().unwrap();
    });
}

/// Kept for a waiter, and for no more than one each: one waits, three were given back before
/// it woke, and a fourth given back is closed. Once the waiter is done, two stay idle.
#[test]
fn at_most_two_stay_idle_once_the_waiters_have_theirs() {
    let pool = Pool::new(5, Vec::new());
    let mut out = pool.lend(None).ok().expect("a place");
    *out = Some(link());
    thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            pool.lend_established(Some(now() + Duration::from_secs(2)))
                .is_ok()
        });
        until_waiting(&pool, 1);
        pool.put_idle_unheard(vec![link(), link(), link()]);
        drop(out);
        assert!(waiter.join().unwrap(), "the waiter has a connection");
    });
    assert_eq!(pool.counts(), (pool::MAX_IDLE, pool::MAX_IDLE));
}
