//! A host-selected resource and the listener's one route answer the same request.
mod common;

use async_trait::async_trait;
use http_body_util::BodyExt;
use ikigai_core::{
    ActionSpec, Body, ByteStream, Bytes, ContentId, Description, Endpoint, EndpointSpace, Error,
    Exact, Invocation, Iri, Kernel, Replay, ReprType, Representation, Verb, DEFAULT_STREAM_MEMORY,
};
use ikigai_web::{
    public_cap, read_request, write_http_door_answer, Answering, CorsPolicy, EdgeConfig, HttpDoor,
    HttpDoorBody, HttpRequest, ReadRedirect, Refusal, Route, RouteTable,
};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DATA: &[u8] = b"0123456789";
struct File;

impl Replay for File {
    fn open(&self) -> ByteStream {
        self.open_at(0).unwrap()
    }
    fn open_at(&self, offset: u64) -> Option<ByteStream> {
        let bytes = &DATA[offset as usize..];
        Some(Box::pin(futures::stream::iter(
            bytes.chunks(2).map(|part| Ok(Bytes::from_static(part))),
        )))
    }
    fn len_hint(&self) -> Option<u64> {
        Some(DATA.len() as u64)
    }
    fn validator(&self) -> Option<ContentId> {
        Some(ContentId::of(DATA))
    }
}

#[derive(Clone, Default)]
struct Resource {
    seen: Arc<std::sync::Mutex<Vec<ikigai_core::Capability>>>,
    described: Arc<AtomicUsize>,
    produced: Arc<AtomicUsize>,
    held: Arc<AtomicUsize>,
    quiet: Arc<std::sync::Mutex<Option<ByteStream>>>,
}

#[async_trait]
impl Endpoint for Resource {
    fn describe(&self) -> Description {
        self.described.fetch_add(1, SeqCst);
        Description::new("doc")
            .action(ActionSpec::new(Verb::Source).output("application/json"))
            .action(ActionSpec::new(Verb::Sink))
            .action(ActionSpec::new(Verb::Delete))
    }

    async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
        self.invoke_body(inv).await?.collect(1024).await
    }

    async fn invoke_body(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation<Body>> {
        self.seen.lock().unwrap().push(inv.capability.clone());
        let body = match inv.request.target.as_str() {
            "urn:t:quiet" => Body::once(self.quiet.lock().unwrap().take().unwrap()),
            "urn:t:slow" => Body::once(futures::stream::unfold(0, |i| async move {
                if i == 8 {
                    return None;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Some((Ok(Bytes::from_static(b"x")), i + 1))
            })),
            "urn:t:caller" => Body::Bytes(Bytes::copy_from_slice(
                inv.capability.principal().unwrap_or("anonymous").as_bytes(),
            )),
            "urn:t:broken" => Body::once(futures::stream::iter([
                Ok(Bytes::from_static(b"part")),
                Err(Error::Endpoint("stream failed".into())),
            ])),
            "urn:t:file" => Body::replay(File),
            "urn:t:stream" => Body::once(futures::stream::iter([Ok(Bytes::from_static(DATA))])),
            "urn:t:large" => {
                let produced = self.produced.clone();
                let held = self.held.clone();
                Body::once(futures::stream::iter((0..CHUNKS).map(move |_| {
                    produced.fetch_add(1, SeqCst);
                    assert_eq!(held.fetch_add(CHUNK, SeqCst), 0);
                    Ok(Bytes::from_owner(Chunk(vec![0; CHUNK], held.clone())))
                })))
            }
            "urn:t:private" if !inv.capability.allows("urn:cap:test") => {
                return Err(Error::Denied("sign in to read <this>".into()))
            }
            _ if inv.request.verb == Verb::Delete => Body::Bytes(Bytes::new()),
            _ => Body::Bytes(Bytes::from_static(br#"{"a":1}"#)),
        };
        Ok(Representation::from_body(
            ReprType::new("application/json"),
            body,
        ))
    }
}

#[allow(clippy::disallowed_methods)] // internal: test fixture with fixed bindings
fn kernel(resource: Resource) -> Arc<Kernel> {
    let mut space = EndpointSpace::new();
    for name in [
        "doc", "file", "stream", "large", "private", "broken", "slow", "caller", "quiet",
    ] {
        space = space.bind(Exact::new(format!("urn:t:{name}")), resource.clone());
    }
    Arc::new(Kernel::new(Arc::new(space)))
}

fn config() -> EdgeConfig {
    EdgeConfig {
        routes_only: true,
        routes: RouteTable::new(vec![Route {
            pattern: "/{name}".into(),
            iri_template: "urn:t:{name}".into(),
            cap: None,
            cors: None,
            csp: None,
            redirect: None,
        }]),
        cors: CorsPolicy {
            allowed_origins: vec!["https://client.test".into()],
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn parse(raw: &str) -> HttpRequest {
    let (mut client, mut server) = tokio::io::duplex(4096);
    client.write_all(raw.as_bytes()).await.unwrap();
    read_request(&mut server, None, &EdgeConfig::default())
        .await
        .unwrap()
        .unwrap()
}

async fn wire(answer: http::Response<HttpDoorBody>) -> String {
    let (result, out) = write_to_client(answer, &config()).await;
    result.unwrap();
    String::from_utf8(out).unwrap()
}

async fn write_to_client(
    answer: http::Response<HttpDoorBody>,
    cfg: &EdgeConfig,
) -> (std::io::Result<()>, Vec<u8>) {
    let (mut client, mut server) = tokio::io::duplex(4096);
    let mut out = Vec::new();
    let (result, read) = tokio::join!(
        async {
            let result =
                write_http_door_answer(&mut server, http::Version::HTTP_11, answer, cfg).await;
            drop(server);
            result
        },
        client.read_to_end(&mut out)
    );
    read.unwrap();
    (result, out)
}

// HTTP field names are case insensitive and the two writers order fields differently.
fn normalized(raw: &str) -> (&str, Vec<(String, &str)>, &str) {
    let (lines, body) = common::split(raw);
    let mut headers: Vec<_> = lines[1..]
        .iter()
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim())
        })
        .collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    (lines[0], headers, body)
}

#[tokio::test]
async fn same_answers() {
    let mut cfg = config();
    cfg.principal_fn = Some(Arc::new(|req| {
        (req.path == "/caller").then(|| "urn:user:alice".into())
    }));
    let addr = common::start(kernel(Resource::default()), cfg.clone(), public_cap()).await;
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), cfg);
    let get = common::send(addr, b"GET /doc HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let tag = common::header(&get, "etag").unwrap();
    for (method, path, extra, body, status) in [
        ("GET", "doc", "", "", 200),
        ("HEAD", "doc", "", "", 200),
        ("OPTIONS", "doc", "", "", 204),
        ("TRACE", "doc", "", "", 405),
        ("GET", "doc?description", "", "", 200),
        ("GET", "doc", "Accept: application/json", "", 200),
        ("GET", "doc", "Accept: image/png", "", 406),
        ("GET", "doc", &format!("If-None-Match: {tag}"), "", 304),
        ("PUT", "doc", &format!("If-Match: {tag}"), "{}", 200),
        ("PUT", "doc", "If-Match: \"old\"", "{}", 412),
        ("PUT", "doc", "Content-Type: application/json", "{}", 200),
        ("DELETE", "doc", "", "", 204),
        (
            "PATCH",
            "doc",
            "Content-Type: application/merge-patch+json",
            "{\"b\":2}",
            200,
        ),
        ("PATCH", "doc", "Content-Type: text/plain", "x", 415),
        ("GET", "file", "Range: bytes=3-7", "", 206),
        ("GET", "stream", "", "", 200),
        ("HEAD", "stream", "", "", 200),
        ("GET", "file", "Range: bytes=100-", "", 416),
        ("GET", "caller", "", "", 200),
        ("GET", "missing", "", "", 404),
        ("GET", "private", "", "", 403),
        ("GET", "missing", "Accept: text/html", "", 404),
        ("HEAD", "missing", "Accept: text/html", "", 404),
    ] {
        let extra = if extra.is_empty() {
            String::new()
        } else {
            format!("{extra}\r\n")
        };
        let raw = format!(
            "{method} /{path} HTTP/1.1\r\nHost: x\r\nOrigin: https://client.test\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            body.len()
        );
        let expected = common::send(addr, raw.as_bytes()).await;
        let iri = Iri::parse(format!("urn:t:{}", path.split('?').next().unwrap())).unwrap();
        let answer = door.answer_at(parse(&raw).await, iri).await;
        assert_eq!(answer.status(), status, "{raw}\n{expected}");
        assert_eq!(
            answer.headers()["access-control-allow-origin"],
            "https://client.test"
        );
        if path == "caller" {
            assert_eq!(common::split(&expected).1, "urn:user:alice");
        }
        let actual = wire(answer).await;
        assert_eq!(normalized(&actual), normalized(&expected), "{raw}");
    }
}

struct Chunk(Vec<u8>, Arc<AtomicUsize>);

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.1.fetch_sub(self.0.len(), SeqCst);
    }
}

const CHUNK: usize = 64 * 1024;
const CHUNKS: usize = DEFAULT_STREAM_MEMORY as usize / CHUNK + 1;

#[tokio::test]
async fn only_the_requested_chunk_is_produced() {
    let resource = Resource::default();
    let door = HttpDoor::new(kernel(resource.clone()), public_cap(), config());
    let req = parse("GET /doc HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let mut body = door
        .answer_at(req, Iri::parse("urn:t:large").unwrap())
        .await
        .into_body();
    assert_eq!(resource.produced.load(SeqCst), 0);
    for n in 1..=CHUNKS {
        let frame = body.frame().await.unwrap().unwrap();
        assert_eq!(frame.data_ref().unwrap().len(), CHUNK);
        assert_eq!(resource.produced.load(SeqCst), n);
        assert_eq!(resource.held.load(SeqCst), CHUNK);
    }
    assert!(body.frame().await.is_none());
    assert_eq!(resource.held.load(SeqCst), 0);
}

#[tokio::test]
async fn intake_then_admission_before_description() {
    let resource = Resource::default();
    let admitted = Arc::new(AtomicUsize::new(0));
    let calls = admitted.clone();
    let door = HttpDoor::new(
        kernel(resource.clone()),
        Arc::new(|_| panic!("capability before admission")),
        EdgeConfig {
            max_body_bytes: 2,
            admit_fn: Some(Arc::new(move |_| {
                calls.fetch_add(1, SeqCst);
                Some(Refusal {
                    status: 403,
                    reason: "no access".into(),
                    challenge: None,
                })
            })),
            around_fn: Some(Arc::new(|_, _| panic!("around before admission"))),
            ..config()
        },
    );
    let before = resource.described.load(SeqCst);
    for (body, status) in [("abc", 413), ("ab", 403)] {
        let mut req = parse("GET /doc?description HTTP/1.1\r\nHost: x\r\n\r\n").await;
        req.body = body.as_bytes().to_vec();
        let answer = door.answer_at(req, Iri::parse("urn:t:doc").unwrap()).await;
        assert_eq!(answer.status(), status);
        assert_eq!(resource.described.load(SeqCst), before);
    }
    assert_eq!(admitted.load(SeqCst), 1);
}

#[tokio::test]
async fn only_the_host_selects_the_resource_and_grants_scopes() {
    let mut config = config();
    config.routes.routes[0].cap = Some(vec!["urn:cap:test".into()]);
    config.principal_fn = Some(Arc::new(|_| Some("urn:user:alice".into())));
    config.read_redirects = vec![ReadRedirect::exact("/old", "/doc").unwrap()];
    config.push = Some(ikigai_web::PushConfig {
        path: "/events".into(),
        max_streams: 0,
        ..Default::default()
    });
    let wrapped = Arc::new(AtomicUsize::new(0));
    let calls = wrapped.clone();
    config.around_fn = Some(Arc::new(move |_, answer| {
        let calls = calls.clone();
        Answering::new(async move {
            let result = answer.await;
            calls.fetch_add(1, SeqCst);
            result
        })
    }));
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), config);
    for path in ["/doc", "/old", "/events", "/no/route"] {
        let req = parse(&format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")).await;
        let answer = door
            .answer_at(req, Iri::parse("urn:t:private").unwrap())
            .await;
        assert_eq!(answer.status(), 403, "{path}");
        assert!(wire(answer).await.contains("sign in to read <this>"));
    }
    assert_eq!(wrapped.load(SeqCst), 4);
}

#[tokio::test]
async fn a_range_reports_remaining_bytes_after_each_frame() {
    use http_body::Body as _;
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), config());
    let req = parse("GET /doc HTTP/1.1\r\nHost: x\r\nRange: bytes=3-7\r\n\r\n").await;
    let mut body = door
        .answer_at(req, Iri::parse("urn:t:file").unwrap())
        .await
        .into_body();
    for (remaining, bytes) in [(5, "34"), (3, "56"), (1, "7")] {
        assert_eq!(body.size_hint().exact(), Some(remaining));
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            bytes
        );
    }
    assert_eq!(body.size_hint().exact(), Some(0));
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn writer_leaves_a_failed_stream_incomplete() {
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), config());
    let req = parse("GET /doc HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let answer = door
        .answer_at(req, Iri::parse("urn:t:broken").unwrap())
        .await;
    let (result, out) = write_to_client(answer, &config()).await;
    result.unwrap_err();
    assert!(out.ends_with(b"\r\n\r\n4\r\npart\r\n"));
}

#[tokio::test]
async fn incomplete_put_stops_before_admission_and_invocation() {
    let resource = Resource::default();
    let admissions = Arc::new(AtomicUsize::new(0));
    let count = admissions.clone();
    let mut cfg = config();
    cfg.admit_fn = Some(Arc::new(move |_| {
        count.fetch_add(1, SeqCst);
        None
    }));
    let door = HttpDoor::new(kernel(resource.clone()), public_cap(), cfg);
    let mut req = parse("PUT /doc HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello").await;
    req.body.clear();
    let answer = door.answer_at(req, Iri::parse("urn:t:doc").unwrap()).await;
    assert_eq!(
        (
            answer.status().as_u16(),
            admissions.load(SeqCst),
            resource.seen.lock().unwrap().len()
        ),
        (400, 0, 0)
    );
    assert_eq!(
        common::split(&wire(answer).await).1,
        "incomplete request body"
    );
}

#[tokio::test(start_paused = true)]
async fn slow_producer_outlives_write_timeout() {
    let mut cfg = config();
    cfg.write_timeout = std::time::Duration::from_millis(300);
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), cfg.clone());
    let req = parse("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let answer = door.answer_at(req, Iri::parse("urn:t:slow").unwrap()).await;
    let (result, out) = write_to_client(answer, &cfg).await;
    result.unwrap();
    assert!(out.ends_with(format!("{}0\r\n\r\n", "1\r\nx\r\n".repeat(8)).as_bytes()));
}

#[tokio::test(start_paused = true)]
async fn stalled_client_times_out() {
    let cfg = config();
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), cfg.clone());
    let req = parse("GET /stream HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let answer = door
        .answer_at(req, Iri::parse("urn:t:stream").unwrap())
        .await;
    let (_client, mut server) = tokio::io::duplex(1);
    let err = write_http_door_answer(&mut server, http::Version::HTTP_11, answer, &cfg)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn http10_stream_ends_at_close() {
    let cfg = config();
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), cfg.clone());
    let (mut client, mut server) = tokio::io::duplex(4096);
    client
        .write_all(b"GET /stream HTTP/1.0\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let (req, version) = ikigai_web::read_request_with_version(&mut server, None, &cfg)
        .await
        .unwrap()
        .unwrap();
    let answer = door
        .answer_at(req, Iri::parse("urn:t:stream").unwrap())
        .await;
    let mut out = Vec::new();
    write_http_door_answer(&mut server, version, answer, &cfg)
        .await
        .unwrap();
    drop(server);
    client.read_to_end(&mut out).await.unwrap();
    let raw = String::from_utf8(out).unwrap();
    assert!(raw.starts_with("HTTP/1.0 200 "));
    assert!(common::header(&raw, "transfer-encoding").is_none(), "{raw}");
    assert_eq!(common::split(&raw).1.as_bytes(), DATA);
}

#[tokio::test]
async fn principal_preserves_every_permission() {
    use ikigai_core::Capability;
    let resource = Resource::default();
    let permissions = Capability::scoped(["urn:cap:read:*", "urn:cap:edit:doc"]);
    let mut cfg = config();
    for named in [false, true] {
        if named {
            cfg.principal_fn = Some(Arc::new(|_| Some("urn:user:alice".into())));
        }
        let cap = permissions.clone();
        let door = HttpDoor::new(
            kernel(resource.clone()),
            Arc::new(move |_| cap.clone()),
            cfg.clone(),
        );
        let req = parse("GET /caller HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let answer = door
            .answer_at(req, Iri::parse("urn:t:caller").unwrap())
            .await;
        assert_eq!(answer.status(), 200);
    }
    let seen = resource.seen.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        &[
            permissions,
            Capability::scoped([
                "urn:cap:read:*",
                "urn:cap:edit:doc",
                "urn:cap:principal:urn:user:alice"
            ])
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn buffered_writer_flushes_while_the_producer_waits() {
    use tokio::io::{AsyncReadExt, BufWriter};
    let cfg = config();
    let door = HttpDoor::new(kernel(Resource::default()), public_cap(), cfg.clone());
    let req = parse("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let answer = door.answer_at(req, Iri::parse("urn:t:slow").unwrap()).await;
    let (mut client, server) = tokio::io::duplex(4096);
    let writer = tokio::spawn(async move {
        write_http_door_answer(
            &mut BufWriter::new(server),
            http::Version::HTTP_11,
            answer,
            &cfg,
        )
        .await
    });
    let mut buf = [0u8; 4096];
    let n = client.read(&mut buf).await.unwrap();
    assert!(buf[..n].ends_with(b"\r\n\r\n"));
    for _ in 0..8 {
        tokio::time::timeout(
            std::time::Duration::from_millis(150),
            client.read_exact(&mut buf[..6]),
        )
        .await
        .expect("each chunk should arrive before the next is produced")
        .unwrap();
        assert_eq!(&buf[..6], b"1\r\nx\r\n");
    }
    writer.await.unwrap().unwrap();
}

async fn quiet_stream() -> (
    tokio::io::DuplexStream,
    futures::channel::mpsc::UnboundedSender<ikigai_core::Result<Bytes>>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (tx, rx) = futures::channel::mpsc::unbounded();
    let resource = Resource::default();
    *resource.quiet.lock().unwrap() = Some(Box::pin(rx));
    let cfg = config();
    let door = HttpDoor::new(kernel(resource), public_cap(), cfg.clone());
    let req = parse("GET /quiet HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let answer = door
        .answer_at(req, Iri::parse("urn:t:quiet").unwrap())
        .await;
    let (mut client, mut server) = tokio::io::duplex(4096);
    tx.unbounded_send(Ok(Bytes::from_static(b"x"))).unwrap();
    let writer = tokio::spawn(async move {
        write_http_door_answer(&mut server, http::Version::HTTP_11, answer, &cfg).await
    });
    let mut received = Vec::new();
    while !received.ends_with(b"\r\n\r\n1\r\nx\r\n") {
        received.push(client.read_u8().await.unwrap());
    }
    (client, tx, writer)
}

#[tokio::test(start_paused = true)]
async fn disconnect_drops_quiet_producer() {
    let (client, tx, writer) = quiet_stream().await;
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(1), writer)
        .await
        .expect("writer missed disconnect")
        .unwrap()
        .unwrap_err();
    assert!(tx.is_closed());
}

#[tokio::test(start_paused = true)]
async fn connected_client_receives_resumed_stream() {
    let (mut client, tx, writer) = quiet_stream().await;
    client
        .write_all(b"GET /ignored HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(config().write_timeout * 2).await;
    tx.unbounded_send(Ok(Bytes::from_static(b"y"))).unwrap();
    drop(tx);
    writer.await.unwrap().unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"1\r\ny\r\n0\r\n\r\n");
}

#[tokio::test(start_paused = true)]
async fn half_close_ends_quiet_stream() {
    let (mut client, tx, writer) = quiet_stream().await;
    client.shutdown().await.unwrap();
    let error = writer.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(tx.is_closed());
}

#[tokio::test(start_paused = true)]
async fn extra_input_is_bounded_across_producer_pauses() {
    let (mut client, tx, writer) = quiet_stream().await;
    let input = [0; 32 * 1024];
    client.write_all(&input).await.unwrap();
    tx.unbounded_send(Ok(Bytes::from_static(b"y"))).unwrap();
    let mut chunk = [0; 6];
    client.read_exact(&mut chunk).await.unwrap();
    assert_eq!(&chunk, b"1\r\ny\r\n");
    client.write_all(&input).await.unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), writer)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(tx.is_closed());
}
