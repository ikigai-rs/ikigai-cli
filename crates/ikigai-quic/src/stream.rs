//! Wire v10 on QUIC (ledger #2242): a streamed answer and a streamed call on ONE
//! bidirectional stream, as the same frames the IPC socket carries ([`ikigai_wire::stream`]).
//!
//! A plain call is still one unframed message ended by FIN. A stream of frames opens with
//! [`STREAM_MAGIC`], then carries length-prefixed frames both ways: the caller's head (and
//! its body's chunks and END or ABORT), then the answer's one plain reply frame, or its
//! head, chunks and END or ABORT. QUIC's own flow control is the backpressure. Canceling
//! is the existing [`CANCELED`] STOP_SENDING (and RESET of a half-written request), so a
//! reader that drops an answer part-way stops the producer, whose Drop releases what it
//! holds.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::Arc;

use futures::StreamExt;
use ikigai_core::{
    Body, BodyIssue, Bytes, Capability, Error, Expiry, Kernel, Representation, Request,
};
use ikigai_resolve::{CacheStatus, Resolver, RunContext, SpanCollector};
use ikigai_wire::{
    decode_call_frame, decode_reply_frame, encode_call_frame, encode_reply_for_peer,
    encode_reply_frame, frame_limit, refusal, streams, with_body_arg, write_body_frame,
    write_chunks, write_frame, BodyFrame, BodyState, CallFrame, CallHead, IssueWith, Reply,
    ReplyFrame, ReplyHead, TraceContext, Upload, WireError, MAX_CHUNK, MAX_FRAME, STREAM_MAGIC,
};

use crate::{admit, drive, other, quic_error, QuicResolver, Session, CANCELED};

/// The most of a caller's streamed body a QUIC door holds in memory: 64 MiB, what one message
/// carried before v10. The door attaches the body to the request as it arrives (ledger
/// #2454), so an endpoint that reads it as a body takes it a chunk at a time, at any size,
/// and one that reads it as bytes has core collect it under the run's byte budget. What the
/// door itself holds is the part an answer reads only after the request is resolved, read
/// off the stream before the answer is written; past this the call is refused with
/// `OverBudget`.
pub const MAX_UPLOAD: usize = ikigai_core::DEFAULT_STREAM_MEMORY as usize;

/// Room for a streamed answer's head (its representation without the bytes: type, headers,
/// expiry) on top of a caller's byte limit, when the first frame is read under one. A head
/// frame, or a collected reply carrying at most the limit in bytes, fits; a frame past the
/// limit and this room is refused from its length prefix.
const HEAD_ALLOWANCE: usize = 64 * 1024;

/// Room for the spans of a TRACED call, which its collected reply carries in the same frame as
/// the answer: without it a long trace would refuse an answer inside the caller's limit, and
/// say the answer was too large.
const TRACE_ALLOWANCE: usize = 8 * 1024 * 1024;

/// A streamed answer ran past the byte limit its caller set ([`QuicResolver::issue_streamed_within`]).
/// Carried inside an `io::Error` so a [`Read`] can report it, and typed as `OverBudget` by
/// [`read_error`].
#[derive(Debug)]
struct OverLimit(u64);

impl std::fmt::Display for OverLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the streamed answer is larger than the {}-byte limit the caller set; the stream was canceled",
            self.0
        )
    }
}

impl std::error::Error for OverLimit {}

/// `Error::OverBudget` naming `limit`, as [`OverLimit`] words it.
fn over_limit(limit: u64) -> Error {
    Error::OverBudget {
        detail: OverLimit(limit).to_string(),
    }
}

/// `answer`, or `OverBudget` when its head declares more than `limit`. A collected answer
/// (from an older peer, or a traced call) arrives whole and is refused rather than handed
/// over; a streamed one is refused before a byte of its body is read, and dropping it
/// cancels the stream.
fn within(answer: QuicStreamed<'_>, limit: Option<u64>) -> Result<QuicStreamed<'_>, Error> {
    match (limit, answer.head.len) {
        (Some(limit), Some(len)) if len > limit => Err(over_limit(limit)),
        _ => Ok(answer),
    }
}

/// The frame cap for a caller's `limit`: a chunk is never larger than [`MAX_CHUNK`], so this
/// only ever tightens the first frame, which may be a whole collected reply, with the spans of
/// a `traced` call beside it.
fn frame_cap(limit: Option<u64>, traced: bool) -> Option<(usize, u64)> {
    let room = HEAD_ALLOWANCE + if traced { TRACE_ALLOWANCE } else { 0 };
    limit.map(|limit| {
        let cap = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .saturating_add(room);
        (cap, limit)
    })
}

/// How much of a body a peer older than v10 takes, inline in one message: the message's
/// bound, less room for the request around it.
const INLINE_BODY_BOUND: usize = MAX_FRAME - 64 * 1024;

// --- reading frames off a QUIC stream -----------------------------------------------------

/// Read one length-prefixed frame off `recv`, at most what its tag allows
/// ([`frame_limit`]), refused before allocating for more. `Ok(None)` is a clean FIN before
/// the frame began; a FIN part-way through one is `UnexpectedEof`.
pub(crate) async fn read_frame(recv: &mut quinn::RecvStream) -> io::Result<Option<Vec<u8>>> {
    read_frame_within(recv, None).await
}

/// [`read_frame`] with a caller's own cap on top of the tag's (ledger #5272): a frame longer
/// than `cap` is refused from its length prefix, before anything is allocated for it, with
/// an [`OverLimit`] that names the caller's byte limit.
async fn read_frame_within(
    recv: &mut quinn::RecvStream,
    cap: Option<(usize, u64)>,
) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match recv.read(&mut len[..1]).await.map_err(other)? {
        None => return Ok(None),
        Some(_) => read_exact(recv, &mut len[1..]).await?,
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "an empty frame"));
    }
    let mut tag = [0u8; 1];
    read_exact(recv, &mut tag).await?;
    if len > frame_limit(tag[0]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "framed message exceeds the size limit",
        ));
    }
    if let Some((cap, limit)) = cap {
        if len > cap {
            return Err(io::Error::other(OverLimit(limit)));
        }
    }
    let mut payload = vec![0u8; len];
    payload[0] = tag[0];
    read_exact(recv, &mut payload[1..]).await?;
    Ok(Some(payload))
}

async fn read_exact(recv: &mut quinn::RecvStream, buf: &mut [u8]) -> io::Result<()> {
    recv.read_exact(buf).await.map_err(|error| match error {
        quinn::ReadExactError::FinishedEarly(_) => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the stream finished part-way through a frame",
        ),
        quinn::ReadExactError::ReadError(error) => other(error),
    })
}

/// Read up to the first four bytes of a call stream: the magic, or the start of a plain
/// call (which may be shorter than four bytes: `Entries` is one).
pub(crate) async fn read_prefix(recv: &mut quinn::RecvStream) -> io::Result<Vec<u8>> {
    let mut prefix = vec![0u8; STREAM_MAGIC.len()];
    let mut filled = 0;
    while filled < prefix.len() {
        match recv.read(&mut prefix[filled..]).await.map_err(other)? {
            None => break,
            Some(n) => filled += n,
        }
    }
    prefix.truncate(filled);
    Ok(prefix)
}

/// `payload` framed: its `u32` big-endian length, then it.
fn framed(payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + payload.len());
    write_frame(&mut out, payload)?;
    Ok(out)
}

// --- the server half ----------------------------------------------------------------------

/// Answer one stream of frames from a v10 peer (it opened with [`STREAM_MAGIC`], already
/// read): its head, then the answer, streamed. A body the head announces is ATTACHED to the
/// request as it arrives ([`BodyIssue::attach`], ledger #2454), so an endpoint that reads its
/// argument as a body takes the upload a chunk at a time; nothing of the answer is written
/// before the upload is read to its END ([`Inflow::settle`]), since a caller sends its whole
/// body before it reads. A failure before the answer's first byte, and a TRACED call (core
/// records no trace for a streamed issue), is one plain reply frame.
///
/// Returns the send half once the answer is written and finished, so the door can let it
/// land before an age bound closes the connection; `None` when the stream broke.
pub(crate) async fn answer_streamed(
    kernel: &Kernel,
    session: &Session,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    version: u32,
) -> Option<quinn::SendStream> {
    let head = match read_frame(&mut recv).await {
        Ok(Some(payload)) => match decode_call_frame(&payload) {
            Ok(CallFrame::Head(head)) => head,
            _ => {
                let malformed = Error::Endpoint(
                    "malformed call: a stream of frames must open with a head".into(),
                );
                return reply(send, Some(recv), failed(&malformed), version).await;
            }
        },
        _ => return None,
    };
    let CallHead {
        mut request,
        capability,
        with,
        body,
    } = head;
    admit(&mut request, session);
    let capability = session.authority().clamp(&capability);
    let context = match with.run_on(kernel) {
        Ok(context) => context,
        Err(error) => return reply(send, Some(recv), failed(&error), version).await,
    };
    let mut recv = Some(recv);
    let mut inflow = None;
    let mut issue = Err(context);
    if let Some(body) = body {
        let mut recv = recv.take().expect("held");
        if resolves_off_worker() {
            let attached = Inflow::new(recv, body.len);
            let context = issue.expect_err("nothing attached yet");
            issue = Ok(BodyIssue::new()
                .with_context(context)
                .attach(body.arg, attached.body()));
            inflow = Some(attached);
        } else {
            // A resolution on the runtime's only thread could not wait on the stream it
            // blocks: the body is collected first, as before ledger #2454.
            let collected = match collect_upload(&mut recv, body.len, MAX_UPLOAD).await {
                Ok(Ok(bytes)) => with_body_arg(request, &body.arg, bytes),
                Ok(Err(refused)) => Err(refused.into()),
                Err(_) => return None,
            };
            request = match collected {
                Ok(request) => request,
                Err(error) => return reply(send, Some(recv), failed(&error), version).await,
            };
        }
    }
    if with.trace.is_some() {
        let answer = off_worker(|| {
            let collector = Arc::new(SpanCollector::default());
            let resolved = match issue {
                Err(context) => ikigai_resolve::issue_traced_as_with_context(
                    kernel,
                    request,
                    &capability,
                    collector.clone(),
                    context,
                ),
                Ok(issue) => futures::executor::block_on(kernel.issue_with(
                    request,
                    &capability,
                    issue.traced(collector.clone()),
                ))
                .map(|representation| {
                    let status = uploaded_status(&representation);
                    (representation, status)
                }),
            };
            match resolved {
                Ok((representation, status)) => {
                    Reply::ResolvedTraced(representation, status, collector.take())
                }
                Err(error) => failed(&error),
            }
        });
        let mut answer = answer.unwrap_or_else(|panic| failed(&panic));
        if let Some(inflow) = inflow {
            match inflow.settle(None).await {
                Ok(Ok(())) => {}
                Ok(Err(refused)) => answer = failed(&refused),
                Err(_) => return None,
            }
            recv = inflow.into_recv();
        }
        return reply(send, recv, answer, version).await;
    }
    let attached = inflow.is_some();
    let resolved = off_worker(|| {
        // An attached body gives the request a content id of its own: never a cached answer.
        let was_cached = !attached && Kernel::is_cached(kernel, &request, &capability);
        let issue = issue.unwrap_or_else(|context| BodyIssue::new().with_context(context));
        futures::executor::block_on(kernel.issue_body_with(request, &capability, issue))
            .map(|answer| ReplyHead::of(answer, was_cached))
    });
    let mut resolved = resolved.and_then(|answer| answer);
    if let Some(inflow) = inflow {
        // The answer may still read the upload; what it has not read yet is held for it,
        // under the door's bound.
        let hold = resolved.is_ok().then_some(MAX_UPLOAD);
        match inflow.settle(hold).await {
            Ok(Ok(())) => {}
            Ok(Err(refused)) => resolved = Err(refused),
            Err(_) => return None,
        }
        if let Err(error) = &resolved {
            // A refused answer is already dropped, and with it its hold on the stream.
            let failure = failed(error);
            return reply(send, inflow.into_recv(), failure, version).await;
        }
    }
    let (head, body) = match resolved {
        Ok(split) => split,
        Err(error) => return reply(send, recv, failed(&error), version).await,
    };
    let head = encode_reply_frame(&ReplyFrame::Head(head))
        .and_then(|p| framed(&p))
        .ok()?;
    send.write_all(&head).await.ok()?;
    pump(body, &mut send, version).await.ok()?;
    send.finish().ok()?;
    Some(send)
}

/// Whether a resolution here runs off the runtime's workers ([`off_worker`]), so that a body
/// it reads off a stream can wait for the runtime to deliver it.
fn resolves_off_worker() -> bool {
    tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
}

/// The cache status of an answer resolved with a body attached: its content id is fresh, so
/// it was never a hit.
fn uploaded_status<B>(representation: &Representation<B>) -> CacheStatus {
    if representation.expiry == Expiry::Always {
        CacheStatus::Uncacheable
    } else {
        CacheStatus::Miss
    }
}

/// A caller's body as it comes off the call's stream: the receive half and the state of its
/// frames, shared between the door and the [`Body`] attached to the request
/// ([`body`](Self::body)), which pulls chunks through it while the endpoint reads.
struct Inflow(Arc<tokio::sync::Mutex<Incoming>>);

struct Incoming {
    recv: quinn::RecvStream,
    state: BodyState,
    /// What [`Inflow::settle`] read on behalf of a body that had not read it yet.
    held: VecDeque<Bytes>,
    /// How the body ended once it has: `Ok` at END, the caller's ABORT (or a broken
    /// stream) as an error, handed to the body once, after the chunks it held.
    ended: Option<Result<(), Error>>,
    /// The stream itself failed while the body was read: nobody is left to answer.
    broken: bool,
}

impl Incoming {
    /// The body's next chunk; `None` after its END, and after an error it has handed over.
    async fn next(&mut self) -> Option<Result<Bytes, Error>> {
        if let Some(chunk) = self.held.pop_front() {
            return Some(Ok(chunk));
        }
        match self.ended.as_mut() {
            Some(Ok(())) => return None,
            Some(Err(_)) => {
                let error = self.ended.replace(Ok(()));
                return error.and_then(Result::err).map(Err);
            }
            None => {}
        }
        match self.read().await {
            Some(Ok(chunk)) => Some(Ok(chunk)),
            Some(Err(error)) => {
                self.ended = Some(Ok(()));
                Some(Err(error))
            }
            None => None,
        }
    }

    /// Read the next chunk off the stream, recording the END or the failure.
    async fn read(&mut self) -> Option<Result<Bytes, Error>> {
        let fed = loop {
            let payload = match read_frame(&mut self.recv).await {
                Ok(Some(payload)) => payload,
                Ok(None) => break Err(self.state.ended_early()),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    break Err(self.state.ended_early())
                }
                Err(error) => break Err(error),
            };
            match self.state.feed(payload) {
                // An empty chunk carries nothing; read on.
                Ok(Some(chunk)) if chunk.is_empty() => continue,
                other => break other,
            }
        };
        match fed {
            Ok(Some(chunk)) => Some(Ok(chunk)),
            Ok(None) => {
                self.ended = Some(Ok(()));
                None
            }
            Err(error) => {
                let error = match refusal(&error) {
                    Some(aborted) => aborted.clone().into(),
                    None => {
                        self.broken = true;
                        Error::Endpoint(format!("the caller's body broke off: {error}"))
                    }
                };
                self.ended = Some(Err(error.clone()));
                Some(Err(error))
            }
        }
    }
}

impl Inflow {
    fn new(recv: quinn::RecvStream, len: Option<u64>) -> Self {
        Inflow(Arc::new(tokio::sync::Mutex::new(Incoming {
            recv,
            state: BodyState::new(len),
            held: VecDeque::new(),
            ended: None,
            broken: false,
        })))
    }

    /// The body attached to the request: one-shot, each chunk read off the stream when it
    /// is pulled, delivered by the runtime while the resolution waits off its workers.
    fn body(&self) -> Body {
        Body::once(futures::stream::unfold(
            Arc::clone(&self.0),
            |incoming| async move {
                let next = incoming.lock().await.next().await;
                next.map(|chunk| (chunk, incoming))
            },
        ))
    }

    /// Read the upload to its END once the request is resolved, before the answer is
    /// written. When the attached body is gone (read whole, or dropped unread) the rest is
    /// not read: the receive half is stopped instead. When the answer still holds it, up to
    /// `hold` bytes are kept for it to read (`None`: nothing may be held), and past that
    /// the call is refused with `OverBudget` and the receive half stopped.
    ///
    /// `Err` when the stream broke while the body was read: nobody is left to answer.
    async fn settle(&self, hold: Option<usize>) -> io::Result<Result<(), Error>> {
        let still_read = Arc::strong_count(&self.0) > 1;
        let mut incoming = self.0.lock().await;
        let mut held = 0usize;
        let mut refused = None;
        while incoming.ended.is_none() {
            if !still_read {
                let _ = incoming.recv.stop(0u32.into());
                break;
            }
            let Some(Ok(chunk)) = incoming.read().await else {
                break;
            };
            held += chunk.len();
            match hold {
                Some(hold) if held <= hold => incoming.held.push_back(chunk),
                _ => {
                    incoming.held.clear();
                    let _ = incoming.recv.stop(0u32.into());
                    refused = Some(Error::OverBudget {
                        detail: format!(
                            "the answer reads the caller's body after it is resolved, and \
                             more of it is left than the {}-byte bound this door holds",
                            hold.unwrap_or(0)
                        ),
                    });
                    break;
                }
            }
        }
        if incoming.broken {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the caller's body broke off",
            ));
        }
        Ok(refused.map_or(Ok(()), Err))
    }

    /// The receive half back, once nothing else holds the body.
    fn into_recv(self) -> Option<quinn::RecvStream> {
        Arc::try_unwrap(self.0)
            .ok()
            .map(|incoming| incoming.into_inner().recv)
    }
}

/// Write `body` as chunk frames, then END, or an ABORT carrying the producer's error the
/// moment it fails; a producer that yields more or fewer bytes than its length hint ends in
/// an ABORT too. `Err` when the peer stopped reading (CANCELED): the body is dropped here,
/// and with it whatever the producer holds.
async fn pump(body: Body, send: &mut quinn::SendStream, version: u32) -> io::Result<()> {
    let declared = body.len_hint();
    let mut chunks = body.into_stream();
    let mut sent: u64 = 0;
    let mut frames = Vec::new();
    while let Some(item) = chunks.next().await {
        let bytes = match item {
            Ok(bytes) => bytes,
            Err(error) => return abort(send, &error, version).await,
        };
        sent += bytes.len() as u64;
        if declared.is_some_and(|declared| sent > declared) {
            return abort(send, &miscounted(declared, sent), version).await;
        }
        frames.clear();
        write_chunks(&mut frames, &bytes)?;
        send.write_all(&frames).await.map_err(other)?;
    }
    if declared.is_some_and(|declared| sent != declared) {
        return abort(send, &miscounted(declared, sent), version).await;
    }
    frames.clear();
    write_body_frame(&mut frames, &BodyFrame::End)?;
    send.write_all(&frames).await.map_err(other)
}

fn miscounted(declared: Option<u64>, sent: u64) -> Error {
    Error::Endpoint(format!(
        "the body's producer declared {} bytes and produced {sent}",
        declared.unwrap_or_default()
    ))
}

async fn abort(send: &mut quinn::SendStream, error: &Error, version: u32) -> io::Result<()> {
    let mut frame = Vec::new();
    let error = WireError::from(error).for_peer(version);
    write_body_frame(&mut frame, &BodyFrame::Abort(error))?;
    send.write_all(&frame).await.map_err(other)
}

/// The caller's body, collected under `max_bytes`: `Ok(Err(refusal))` when the caller
/// aborted it or it ran past the bound (the rest is not read: the stream's receive half is
/// stopped instead), `Err` when the stream broke.
async fn collect_upload(
    recv: &mut quinn::RecvStream,
    len: Option<u64>,
    max_bytes: usize,
) -> io::Result<Result<Vec<u8>, WireError>> {
    let over = |seen: u64| {
        WireError::OverBudget(format!(
            "the body is larger than the {max_bytes}-byte bound this door collects (at least \
             {seen} bytes)"
        ))
    };
    if let Some(len) = len.filter(|len| *len > max_bytes as u64) {
        let _ = recv.stop(0u32.into());
        return Ok(Err(over(len)));
    }
    let mut state = BodyState::new(len);
    let mut out = Vec::new();
    loop {
        let payload = match read_frame(recv).await {
            Ok(Some(payload)) => payload,
            Ok(None) => return Err(state.ended_early()),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(state.ended_early())
            }
            Err(error) => return Err(error),
        };
        match state.feed(payload) {
            Ok(Some(chunk)) => {
                if out.len() + chunk.len() > max_bytes {
                    let _ = recv.stop(0u32.into());
                    return Ok(Err(over((out.len() + chunk.len()) as u64)));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(Ok(out)),
            Err(error) => {
                return match refusal(&error) {
                    Some(aborted) => Ok(Err(aborted.clone())),
                    None => Err(error),
                }
            }
        }
    }
}

/// Run a resolution off the runtime's workers (see `dispatch_off_worker`), a panic in it
/// costing this call only: it arrives as a typed error, never as a dead stream.
fn off_worker<T>(work: impl FnOnce() -> T) -> Result<T, Error> {
    let caught = || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).map_err(|payload| {
            Error::Endpoint(format!(
                "the server panicked handling this call: {}",
                crate::panic_message(payload)
            ))
        })
    };
    let multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    if multi_thread {
        tokio::task::block_in_place(caught)
    } else {
        caught()
    }
}

fn failed(error: &Error) -> Reply {
    Reply::ErrorTyped(WireError::from(error))
}

/// Write one plain reply as a frame (within one frame's bound, at the peer's version),
/// finish, and stop reading whatever the caller is still sending.
async fn reply(
    mut send: quinn::SendStream,
    recv: Option<quinn::RecvStream>,
    reply: Reply,
    version: u32,
) -> Option<quinn::SendStream> {
    if let Some(mut recv) = recv {
        let _ = recv.stop(0u32.into());
    }
    let frame = encode_reply_for_peer(reply, version)
        .and_then(|p| framed(&p))
        .ok()?;
    send.write_all(&frame).await.ok()?;
    send.finish().ok()?;
    Some(send)
}

/// Turn away a stream of frames because the connection is full: the typed refusal as one
/// reply frame, without reading the caller's body.
pub(crate) async fn refuse_streamed(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    refusal: Reply,
    version: u32,
) {
    let _ = reply(send, Some(recv), refusal, version).await;
}

// --- the client half ----------------------------------------------------------------------

/// A streamed answer from [`QuicResolver::issue_streamed`]: its [`head`](Self::head), and
/// its body as an [`io::Read`], frame by frame off the call's own QUIC stream, so a body of
/// any size crosses in the memory of one chunk ([`MAX_CHUNK`]).
///
/// Dropped before END, it stops the stream with [`CANCELED`], and the server drops the
/// producer. Each frame is waited for under the resolver's call deadline, which here bounds
/// the silence between frames, not the whole body. A read fails, never ends short, on the
/// producer's ABORT (its typed error is [`ikigai_wire::refusal`]'s), on a stream that ends
/// before END, and on a body other than its declared length.
pub struct QuicStreamed<'a> {
    resolver: &'a QuicResolver,
    head: ReplyHead,
    source: Source,
    /// The caller's byte limit for the body, and how much of it has been delivered.
    limit: Option<u64>,
    delivered: u64,
}

enum Source {
    Stream {
        recv: Option<quinn::RecvStream>,
        state: BodyState,
        pending: Bytes,
    },
    Buffered(io::Cursor<Vec<u8>>),
}

impl QuicStreamed<'_> {
    /// The answer's head: the representation without its bytes, its cache status, and its
    /// length when the producer knew it.
    pub fn head(&self) -> &ReplyHead {
        &self.head
    }

    /// Read the body to its end into `out`; a failure is typed.
    pub fn copy_to<W: io::Write + ?Sized>(&mut self, out: &mut W) -> Result<u64, Error> {
        io::copy(self, out).map_err(read_error)
    }

    /// Collect the body into a representation, refusing with `OverBudget` past `max_bytes`,
    /// never truncating.
    pub fn collect(mut self, max_bytes: usize) -> Result<(Representation, CacheStatus), Error> {
        let mut bytes = Vec::new();
        let read = (&mut self)
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(read_error)?;
        if read > max_bytes {
            return Err(Error::OverBudget {
                detail: format!("the streamed answer is larger than the {max_bytes}-byte bound"),
            });
        }
        let status = self.head.status;
        Ok((self.head.clone().into_representation(bytes), status))
    }

    fn buffered(
        resolver: &QuicResolver,
        representation: Representation,
        status: CacheStatus,
    ) -> QuicStreamed<'_> {
        let len = representation.bytes.len() as u64;
        let mut bytes = None;
        let representation = representation.map_body(|b| bytes = Some(b));
        QuicStreamed {
            resolver,
            head: ReplyHead {
                representation,
                status,
                len: Some(len),
            },
            source: Source::Buffered(io::Cursor::new(bytes.expect("map_body calls it"))),
            limit: None,
            delivered: 0,
        }
    }
}

impl Read for QuicStreamed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = self.resolver.call_timeout;
        let runtime = self.resolver.runtime();
        let limit = self.limit;
        let cap = frame_cap(limit, false);
        match &mut self.source {
            Source::Buffered(cursor) => cursor.read(buf),
            Source::Stream {
                recv,
                state,
                pending,
            } => {
                if buf.is_empty() {
                    return Ok(0);
                }
                while pending.is_empty() {
                    if state.is_ended() {
                        return Ok(0);
                    }
                    let Some(mut stream) = recv.take() else {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "the streamed answer's stream was already spent",
                        ));
                    };
                    let wire = Arc::clone(&self.resolver.wire);
                    let (stream, next) = drive(runtime, async move {
                        let next = match deadline {
                            Some(deadline) => {
                                match tokio::time::timeout(
                                    deadline,
                                    read_frame_within(&mut stream, cap),
                                )
                                .await
                                {
                                    Ok(next) => next,
                                    // Silent for a whole deadline: the next call redials
                                    // rather than trusting this connection (ledger #1092).
                                    Err(_) => Err(stale(
                                        &wire,
                                        io::Error::new(
                                            io::ErrorKind::TimedOut,
                                            format!(
                                            "the peer sent no frame of the streamed answer within \
                                             {deadline:?}; the stream was canceled"
                                        ),
                                        ),
                                    )),
                                }
                            }
                            None => read_frame_within(&mut stream, cap).await,
                        };
                        (stream, next)
                    })?;
                    *recv = Some(stream);
                    let step = match next {
                        Ok(Some(payload)) => state.feed(payload),
                        Ok(None) => Err(state.ended_early()),
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                            Err(state.ended_early())
                        }
                        Err(error) => Err(error),
                    };
                    match step {
                        Ok(Some(chunk)) => {
                            // Past the caller's limit the answer fails; Drop cancels the
                            // stream, so the producer stops too. Only this one chunk (at
                            // most `MAX_CHUNK`) was ever held.
                            let seen = self.delivered.saturating_add(chunk.len() as u64);
                            // Counted before the check, so every later read fails too.
                            self.delivered = seen;
                            if let Some(limit) = limit.filter(|&limit| seen > limit) {
                                return Err(io::Error::other(OverLimit(limit)));
                            }
                            *pending = chunk;
                        }
                        Ok(None) => return Ok(0),
                        Err(error) => return Err(error),
                    }
                }
                let n = buf.len().min(pending.len());
                buf[..n].copy_from_slice(&pending[..n]);
                let _ = pending.split_to(n);
                Ok(n)
            }
        }
    }
}

impl Drop for QuicStreamed<'_> {
    fn drop(&mut self) {
        if let Source::Stream { recv, state, .. } = &mut self.source {
            if let Some(recv) = recv.as_mut() {
                if !state.is_ended() {
                    let _ = recv.stop(quinn::VarInt::from_u32(CANCELED));
                }
            }
        }
    }
}

/// Mark the resolver's connection stale (the next call redials) and pass `error` on: what a
/// missed deadline does, as it does for a plain call.
fn stale(wire: &crate::Wire, error: io::Error) -> io::Error {
    wire.stale.store(true, std::sync::atomic::Ordering::SeqCst);
    error
}

/// A streamed call's opening that missed its `deadline`: the connection is marked stale and
/// the error names the peer, worded as a plain call's missed deadline is.
fn missed(wire: &crate::Wire, deadline: std::time::Duration) -> io::Error {
    let addr = wire.addr;
    stale(
        wire,
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the peer at quic://{addr} did not answer within {deadline:?}; the call was canceled"),
        ),
    )
}

/// A failure reading a streamed body, typed: the producer's own error after an ABORT,
/// otherwise the transport's.
fn read_error(error: io::Error) -> Error {
    if let Some(OverLimit(limit)) = error.get_ref().and_then(|e| e.downcast_ref::<OverLimit>()) {
        return over_limit(*limit);
    }
    match refusal(&error) {
        Some(refused) => refused.clone().into(),
        None if error.kind() == io::ErrorKind::InvalidData => Error::Endpoint(error.to_string()),
        None => quic_error(error),
    }
}

/// The two halves of a call's stream while the call is being written, CANCELED on the
/// wire if dropped before the request was finished (a reset, never a truncated body).
struct CallStream {
    send: Option<quinn::SendStream>,
    recv: Option<quinn::RecvStream>,
}

impl Drop for CallStream {
    fn drop(&mut self) {
        let code = quinn::VarInt::from_u32(CANCELED);
        if let Some(send) = self.send.as_mut() {
            let _ = send.reset(code);
        }
        if let Some(recv) = self.recv.as_mut() {
            let _ = recv.stop(code);
        }
    }
}

impl QuicResolver {
    /// Resolve `request` under `capability` as part of `run`, with the answer STREAMED (wire
    /// v10, ledger #2242) on the call's own QUIC stream: its head now, its body frame by
    /// frame ([`QuicStreamed`]). With an `upload`, the caller's own body is sent the same way
    /// as the value of its argument (`content` for a Sink); the server attaches it to the
    /// request as it arrives, so an endpoint that reads it as a body takes it a chunk at a
    /// time.
    ///
    /// Against a peer older than v10 this is the collected exchange that peer has always
    /// served, presented as a body: the upload goes inline (refused with `OverBudget` past
    /// one message), and the answer is the peer's `Resolved` (or its `OverBudget`).
    ///
    /// A streamed exchange is not replayed after a failure: the body may be one-shot on
    /// either side. When a tracer is installed the call is recorded, and a traced call is
    /// answered collected (core records no trace for a streamed issue).
    ///
    /// # Errors
    ///
    /// A typed [`Error`]: the server's refusal, the transport's failure, or `OverBudget`
    /// for a body past a bound.
    pub fn issue_streamed(
        &self,
        request: Request,
        capability: &Capability,
        run: &RunContext,
        upload: Option<Upload<'_>>,
    ) -> Result<QuicStreamed<'_>, Error> {
        self.issue_streamed_under(request, capability, run, upload, None)
    }

    /// [`issue_streamed`](Self::issue_streamed) for a caller that expects at most `max_bytes`
    /// of answer (ledger #5272). Past the limit the call, or the read of its body, ends with
    /// `OverBudget` naming the limit, and the call's stream is canceled so the producer stops.
    ///
    /// The answer is never held whole to find out: a head declaring a longer body is refused
    /// at once; a first frame longer than the limit (plus room for the head) is refused from
    /// its length prefix, before anything is allocated for it; and a streamed body is counted
    /// a chunk (at most [`MAX_CHUNK`]) at a time. Against a peer older than v10 the collected
    /// answer is read under that peer's one-message bound, as before, and then refused.
    ///
    /// When a tracer is installed the reply is collected and carries the call's spans, so its
    /// frame gets 8 MiB more room; the answer in it is still held to `max_bytes`.
    ///
    /// The limit is on what comes back. A write refused this way may already have happened.
    ///
    /// # Errors
    ///
    /// As [`issue_streamed`](Self::issue_streamed), and `OverBudget` past `max_bytes`.
    pub fn issue_streamed_within(
        &self,
        request: Request,
        capability: &Capability,
        run: &RunContext,
        upload: Option<Upload<'_>>,
        max_bytes: u64,
    ) -> Result<QuicStreamed<'_>, Error> {
        self.issue_streamed_under(request, capability, run, upload, Some(max_bytes))
    }

    fn issue_streamed_under(
        &self,
        request: Request,
        capability: &Capability,
        run: &RunContext,
        upload: Option<Upload<'_>>,
        limit: Option<u64>,
    ) -> Result<QuicStreamed<'_>, Error> {
        if !streams(self.wire.version()) {
            let request = match upload {
                Some(upload) => {
                    let arg = upload.arg.clone();
                    let bytes = upload.read_bounded(INLINE_BODY_BOUND).map_err(read_error)?;
                    with_body_arg(request, &arg, bytes)?
                }
                None => request,
            };
            let (representation, status) =
                Resolver::issue_as_in_run(self, request, capability, run)?;
            return within(QuicStreamed::buffered(self, representation, status), limit);
        }
        let tracer = self.tracer().clone();
        let trace = tracer.as_ref().map(|_| TraceContext {
            trace_id: 1,
            parent_span: None,
        });
        let head = CallHead {
            request,
            capability: self.carried(capability).into_owned(),
            with: IssueWith {
                trace,
                retries: run.retries,
                time_left_ms: run.time_left_millis(),
            },
            body: upload.as_ref().map(Upload::head),
        };
        let mut opening = STREAM_MAGIC.to_vec();
        let head_frame = encode_call_frame(&CallFrame::Head(head)).map_err(quic_error)?;
        write_frame(&mut opening, &head_frame).map_err(quic_error)?;
        let first = self
            .exchange_head(opening, upload, frame_cap(limit, tracer.is_some()))
            .map_err(read_error)?;
        let (payload, recv) = first;
        match decode_reply_frame(&payload) {
            Ok(ReplyFrame::Head(head)) => {
                let len = head.len;
                // A head declaring more than the limit is refused before a byte of the body
                // is read; dropping the answer cancels the stream.
                within(
                    QuicStreamed {
                        resolver: self,
                        head,
                        source: Source::Stream {
                            recv: Some(recv),
                            state: BodyState::new(len),
                            pending: Bytes::new(),
                        },
                        limit,
                        delivered: 0,
                    },
                    limit,
                )
            }
            Ok(ReplyFrame::Reply(Reply::Resolved(representation, status))) => {
                within(QuicStreamed::buffered(self, representation, status), limit)
            }
            Ok(ReplyFrame::Reply(Reply::ResolvedTraced(representation, status, events))) => {
                if let Some(tracer) = &tracer {
                    for event in events {
                        tracer.record(event);
                    }
                }
                within(QuicStreamed::buffered(self, representation, status), limit)
            }
            Ok(ReplyFrame::Reply(Reply::ErrorTyped(error))) => Err(error.into()),
            Ok(ReplyFrame::Reply(Reply::Error(message))) => Err(Error::Endpoint(message)),
            other => Err(Error::Endpoint(format!(
                "unexpected answer to a streamed call: {other:?}"
            ))),
        }
    }

    /// Open the call's stream (redialing once when the connection is dead: nothing was sent),
    /// write `opening` (the magic and the head), the caller's body as chunks and END (an
    /// ABORT when it fails to read or reads to the wrong length), finish, and read the first
    /// frame of the answer. When a write fails because the door refused the call and
    /// stopped reading, the answer it wrote is still read, so its typed refusal reaches the
    /// caller rather than a stopped stream.
    ///
    /// ★ ONE call deadline bounds the whole opening (ledger #5271): the redial, `open_bi`,
    /// writing the head and reading the first frame, as [`QuicResolver::exchange`] bounds a
    /// plain call's whole round trip. A peer that accepts the connection and then grants no
    /// stream would otherwise be waited for without end: the client's keep-alive pings are
    /// acknowledged, so the connection's idle timer never fires. Bounding each step on its
    /// own would let such a peer cost several deadlines. The caller's upload body is not
    /// on this clock: each of its writes waits for the peer's flow control, unbounded, as
    /// before, and the first frame then gets what the opening left of the deadline.
    fn exchange_head(
        &self,
        opening: Vec<u8>,
        upload: Option<Upload<'_>>,
        cap: Option<(usize, u64)>,
    ) -> io::Result<(Vec<u8>, quinn::RecvStream)> {
        let deadline = self.call_timeout;
        let wire = Arc::clone(&self.wire);
        let open = async move {
            use std::sync::atomic::Ordering;
            if wire.stale.swap(false, Ordering::SeqCst) {
                if let Err(error) = wire.reconnect().await {
                    // Still stale: the next call tries the redial again.
                    wire.stale.store(true, Ordering::SeqCst);
                    return Err(error);
                }
            }
            // The connection is cloned out of its lock in a statement of its own, so the
            // guard is not held across the await.
            let connection = wire.connection().clone();
            let (send, recv) = match connection.open_bi().await {
                Ok(halves) => halves,
                Err(_) => {
                    wire.reconnect().await?;
                    let connection = wire.connection().clone();
                    connection.open_bi().await.map_err(other)?
                }
            };
            // Held as a `CallStream` while the head is written, so a deadline that drops
            // this future mid-write resets the stream rather than finishing a cut head.
            let mut call = CallStream {
                send: Some(send),
                recv: Some(recv),
            };
            call.send
                .as_mut()
                .expect("the send half is held")
                .write_all(&opening)
                .await
                .map_err(other)?;
            Ok::<_, io::Error>(call)
        };
        let wire = Arc::clone(&self.wire);
        // What the opening spent comes off the first frame's share of the deadline: `left`.
        // Tokio's clock, as the timers it is compared with (this crate is native-only).
        let (mut call, left) = drive(self.runtime(), async move {
            match deadline {
                Some(deadline) => {
                    let started = tokio::time::Instant::now();
                    match tokio::time::timeout(deadline, open).await {
                        Ok(call) => call
                            .map(|call| (call, Some(deadline.saturating_sub(started.elapsed())))),
                        Err(_) => Err(missed(&wire, deadline)),
                    }
                }
                None => open.await.map(|call| (call, None)),
            }
        })??;
        let sent = match upload {
            Some(upload) => self.send_body(&mut call, upload),
            None => Ok(()),
        };
        let sent = sent.and_then(|()| {
            let mut send = call.send.take().expect("the send half is held");
            send.finish().map_err(other)
        });
        let mut recv = call.recv.take().expect("the receive half is held");
        let wire = Arc::clone(&self.wire);
        let (recv, first) = drive(self.runtime(), async move {
            let first = match (deadline, left) {
                (Some(deadline), Some(left)) => {
                    tokio::time::timeout(left, read_frame_within(&mut recv, cap))
                        .await
                        .unwrap_or_else(|_| Err(missed(&wire, deadline)))
                }
                _ => read_frame_within(&mut recv, cap).await,
            };
            (recv, first)
        })?;
        let mut guard = CallStream {
            send: None,
            recv: Some(recv),
        };
        match first {
            Ok(Some(payload)) => {
                let recv = guard.recv.take().expect("held");
                Ok((payload, recv))
            }
            Ok(None) => Err(sent.err().unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the peer finished without an answer",
                )
            })),
            Err(read) => Err(sent.err().unwrap_or(read)),
        }
    }

    /// Send `upload` on `call`'s stream as chunks of at most [`MAX_CHUNK`], then END; or
    /// ABORT when it fails to read or reads to the wrong length.
    fn send_body(&self, call: &mut CallStream, upload: Upload<'_>) -> io::Result<()> {
        let Upload { arg, body, len } = upload;
        let mut buf = vec![0u8; MAX_CHUNK];
        let mut sent: u64 = 0;
        let ending = loop {
            let n = match body.read(&mut buf) {
                Ok(0) => break None,
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    break Some(Error::Endpoint(format!(
                        "the caller's body failed to read: {error}"
                    )))
                }
            };
            sent += n as u64;
            if len.is_some_and(|len| sent > len) {
                break None;
            }
            let mut frame = Vec::with_capacity(n + 8);
            write_chunks(&mut frame, &buf[..n])?;
            self.write(call, frame)?;
        };
        let ending = ending.or_else(|| match len {
            Some(len) if len != sent => Some(Error::InvalidArgument {
                name: arg,
                detail: format!("the body announced {len} bytes and its reader gave {sent}"),
            }),
            _ => None,
        });
        let mut frame = Vec::new();
        match ending {
            Some(error) => {
                write_body_frame(&mut frame, &BodyFrame::Abort(WireError::from(&error)))?
            }
            None => write_body_frame(&mut frame, &BodyFrame::End)?,
        }
        self.write(call, frame)
    }

    /// Write `bytes` on `call`'s send half, on the resolver's runtime.
    fn write(&self, call: &mut CallStream, bytes: Vec<u8>) -> io::Result<()> {
        let mut send = call.send.take().expect("the send half is held");
        let (send, written) = drive(self.runtime(), async move {
            let written = send.write_all(&bytes).await.map_err(other);
            (send, written)
        })?;
        call.send = Some(send);
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use async_trait::async_trait;
    use ikigai_core::{
        ArgRef, Endpoint, EndpointSpace, Exact, FnEndpoint, Invocation, Iri, ReprType, Verb,
    };
    use ikigai_wire::{decode, encode, Call, PROTOCOL_VERSION};
    use tokio::runtime::Runtime;

    use crate::{
        alpn_protocols, client_config_offering, connect, generate, negotiated_version,
        serve_connection, server_config_accepting, Identity, DEFAULT_IDLE_TIMEOUT, MAX_MESSAGE,
    };

    const BIG: usize = 1_000_010;

    fn pattern(total: usize) -> Vec<u8> {
        (0..total).map(|i| i as u8).collect()
    }

    /// Answers `total` bytes in 100 000-byte pieces as a one-shot body, failing with
    /// `OverBudget` from `fail_after` on; `total: None` never ends, and sets `dropped` when
    /// its stream is dropped (what canceling must reach).
    struct Generate {
        total: Option<usize>,
        fail_after: Option<usize>,
        dropped: Arc<AtomicBool>,
    }

    struct SetOnDrop(Arc<AtomicBool>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl Endpoint for Generate {
        async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
            let body = self.invoke_body(inv).await?;
            let bytes = inv.collect(body.bytes).await?;
            Ok(Representation::new(
                ReprType::new("application/octet-stream"),
                bytes.to_vec(),
            ))
        }

        async fn invoke_body(
            &self,
            _inv: &Invocation<'_>,
        ) -> ikigai_core::Result<Representation<Body>> {
            let body = match self.total {
                Some(total) => {
                    let data = Bytes::from(pattern(total));
                    let fail_after = self.fail_after;
                    let pieces: Vec<ikigai_core::Result<Bytes>> = (0..total)
                        .step_by(100_000)
                        .map(|at| {
                            if fail_after.is_some_and(|f| at >= f) {
                                Err(Error::OverBudget {
                                    detail: "the producer ran past its bound".into(),
                                })
                            } else {
                                Ok(data.slice(at..(at + 100_000).min(data.len())))
                            }
                        })
                        .collect();
                    Body::once(futures::stream::iter(pieces))
                }
                None => {
                    let guard = SetOnDrop(Arc::clone(&self.dropped));
                    Body::once(futures::stream::unfold(guard, |guard| async move {
                        Some((Ok(Bytes::from_static(&[1u8; 65_536])), guard))
                    }))
                }
            };
            Ok(Representation::from_body(
                ReprType::new("application/octet-stream"),
                body,
            ))
        }
    }

    /// A Sink that reads `content` as a body, a chunk at a time, and answers how many bytes
    /// it read (`stream_count`), or answers the body itself, unread until the answer is
    /// (`stream_pass`).
    struct BodyReading {
        pass: bool,
    }

    struct Exhausted;

    fn exhaustion() -> Error {
        Error::GaveUp {
            attempts: u32::MAX,
            elapsed: std::time::Duration::MAX,
            detail: "\"quoted\"\n雪".into(),
        }
    }

    #[async_trait]
    impl Endpoint for Exhausted {
        async fn invoke(&self, _: &Invocation<'_>) -> ikigai_core::Result<Representation> {
            Err(exhaustion())
        }

        async fn invoke_body(
            &self,
            _: &Invocation<'_>,
        ) -> ikigai_core::Result<Representation<Body>> {
            Ok(Representation::from_body(
                ReprType::new("application/octet-stream"),
                Body::once(futures::stream::iter([
                    Ok(Bytes::from_static(b"partial")),
                    Err(exhaustion()),
                ])),
            ))
        }
    }

    #[async_trait]
    impl Endpoint for BodyReading {
        async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
            let body = self.invoke_body(inv).await?;
            let bytes = inv.collect(body.bytes).await?;
            Ok(Representation::new(body.repr_type, bytes.to_vec()))
        }

        async fn invoke_body(
            &self,
            inv: &Invocation<'_>,
        ) -> ikigai_core::Result<Representation<Body>> {
            let body = inv.content_body("content").await?;
            let kind = ReprType::new("application/octet-stream");
            if self.pass {
                return Ok(Representation::from_body(kind, body));
            }
            let mut chunks = body.into_stream();
            let mut n = 0u64;
            while let Some(chunk) = chunks.next().await {
                n += chunk?.len() as u64;
            }
            Ok(Representation::from_body(
                kind,
                Body::from(n.to_string().into_bytes()),
            ))
        }

        fn describe(&self) -> ikigai_core::Description {
            ikigai_core::Description::new("body")
                .verb(Verb::Sink)
                .input(ikigai_core::ArgSpec::new("content").reads_body())
        }
    }

    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn kernel(dropped: Arc<AtomicBool>) -> Kernel {
        let echo = FnEndpoint::new("echo", |inv: &Invocation<'_>| {
            Ok(Representation::new(
                ReprType::new("application/octet-stream"),
                inv.inline_arg("content")?.to_vec(),
            ))
        });
        let huge = FnEndpoint::new("huge", |_: &Invocation<'_>| {
            Ok(Representation::new(
                ReprType::new("application/octet-stream"),
                vec![7u8; MAX_FRAME + 1],
            ))
        });
        let generate = |total, fail_after| Generate {
            total,
            fail_after,
            dropped: Arc::clone(&dropped),
        };
        Kernel::new(Arc::new(
            EndpointSpace::new()
                .bind(Exact::new("urn:test:big"), generate(Some(BIG), None))
                .bind(
                    Exact::new("urn:test:broken"),
                    generate(Some(BIG), Some(300_000)),
                )
                .bind(Exact::new("urn:test:endless"), generate(None, None))
                .bind(Exact::new("urn:test:echo"), echo)
                .bind(Exact::new("urn:test:huge"), huge)
                .bind(Exact::new("urn:test:exhausted"), Exhausted)
                .bind(
                    Exact::new("urn:test:stream_count"),
                    BodyReading { pass: false },
                )
                .bind(
                    Exact::new("urn:test:stream_pass"),
                    BodyReading { pass: true },
                ),
        ))
    }

    fn read(target: &str) -> Request {
        Request::new(Verb::Source, Iri::parse(target).unwrap())
    }

    fn sink(target: &str) -> Request {
        Request::new(Verb::Sink, Iri::parse(target).unwrap())
    }

    /// Serve ONE connection of [`kernel`] on a server accepting `alpns` (port 0, read back),
    /// returning its address and a handle that yields the version it negotiated.
    fn serve(
        server_id: &Identity,
        client_id: &Identity,
        alpns: Vec<Vec<u8>>,
        dropped: Arc<AtomicBool>,
    ) -> (SocketAddr, thread::JoinHandle<Option<u32>>) {
        let cfg = server_config_accepting(
            server_id,
            std::slice::from_ref(&client_id.cert_pem),
            DEFAULT_IDLE_TIMEOUT,
            alpns,
        )
        .unwrap();
        let rt = Runtime::new().unwrap();
        let endpoint = rt
            .block_on(async { quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()) })
            .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let server = thread::spawn(move || {
            rt.block_on(async move {
                let incoming = endpoint.accept().await?;
                let connection = incoming.await.ok()?;
                let version = negotiated_version(&connection);
                let session = Session {
                    capability: Capability::root(),
                    file_segment: String::new(),
                    principal: None,
                };
                serve_connection(&Arc::new(kernel(dropped)), connection, session).await;
                endpoint.wait_idle().await;
                version
            })
        });
        (addr, server)
    }

    fn pair() -> (Identity, Identity) {
        (generate(), generate())
    }

    #[test]
    fn a_streamed_answer_crosses_on_one_stream_and_is_whole_at_end() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let mut answer = client
            .issue_streamed(
                read("urn:test:big"),
                &Capability::root(),
                &RunContext::default(),
                None,
            )
            .unwrap();
        assert_eq!(answer.head().status, CacheStatus::Uncacheable);
        let mut body = Vec::new();
        assert_eq!(answer.copy_to(&mut body).unwrap(), BIG as u64);
        assert_eq!(body, pattern(BIG));
        drop(answer);
        let (plain, _) = client
            .issue_as(
                sink("urn:test:echo").with_arg("content", ArgRef::Inline(b"ok".to_vec())),
                &Capability::root(),
            )
            .unwrap();
        assert_eq!(plain.bytes, b"ok");
        drop(client);
        assert_eq!(server.join().unwrap(), Some(PROTOCOL_VERSION));
    }

    #[test]
    fn a_producer_failure_ends_the_quic_stream_in_a_typed_abort() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let answer = client
            .issue_streamed(
                read("urn:test:broken"),
                &Capability::root(),
                &RunContext::default(),
                None,
            )
            .unwrap();
        let error = answer.collect(usize::MAX).unwrap_err();
        assert!(
            matches!(error, Error::OverBudget { ref detail } if detail.contains("its bound")),
            "{error:?}"
        );
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn a_trailing_gave_up_crosses_quic_at_the_negotiated_version() {
        for version in [10, 11] {
            let (server_id, client_id) = pair();
            let (addr, server) = serve(
                &server_id,
                &client_id,
                vec![ikigai_wire::alpn_for(version)],
                Arc::new(AtomicBool::new(false)),
            );
            let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
            let mut answer = client
                .issue_streamed(
                    read("urn:test:exhausted"),
                    &Capability::root(),
                    &RunContext::default(),
                    None,
                )
                .unwrap();
            let mut partial = [0; 7];
            answer.read_exact(&mut partial).unwrap();
            assert_eq!(&partial, b"partial");
            let error = answer.collect(usize::MAX).unwrap_err();
            let expected = if version == 10 {
                WireError::Endpoint(exhaustion().to_string())
            } else {
                WireError::from(&exhaustion())
            };
            assert_eq!(WireError::from(&error), expected);
            drop(client);
            assert_eq!(server.join().unwrap(), Some(version));
        }
    }

    /// The caller's body crosses as chunks and is the Sink's `content`; a Sink that reads it
    /// as bytes has core collect it under the run's byte budget, and past that it is refused.
    #[test]
    fn a_streamed_call_carries_the_body_and_an_announced_overrun_is_refused() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let data = pattern(700_000);
        let mut reader = &data[..];
        let upload = Upload {
            arg: "content".into(),
            body: &mut reader,
            len: Some(data.len() as u64),
        };
        let (echoed, _) = client
            .issue_streamed(
                sink("urn:test:echo"),
                &Capability::root(),
                &RunContext::default(),
                Some(upload),
            )
            .unwrap()
            .collect(usize::MAX)
            .unwrap();
        assert_eq!(echoed.bytes, data);

        let mut endless = io::repeat(0).take(MAX_UPLOAD as u64 + 1);
        let upload = Upload {
            arg: "content".into(),
            body: &mut endless,
            len: Some(MAX_UPLOAD as u64 + 1),
        };
        let error = client
            .issue_streamed(
                sink("urn:test:echo"),
                &Capability::root(),
                &RunContext::default(),
                Some(upload),
            )
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::OverBudget { .. }), "{error:?}");
        drop(client);
        server.join().unwrap();
    }

    /// An endpoint that reads its argument as a body takes the upload as it arrives: the
    /// door collects none of it, so an upload past the door's bound crosses whole. Before
    /// ledger #2454 the door collected it and refused it here.
    #[test]
    fn an_upload_streams_to_a_body_reader_past_the_door_bound() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let total = MAX_UPLOAD as u64 + 1;
        for len in [Some(total), None] {
            let mut zeros = io::repeat(0).take(total);
            let upload = Upload {
                arg: "content".into(),
                body: &mut zeros,
                len,
            };
            let (counted, _) = client
                .issue_streamed(
                    sink("urn:test:stream_count"),
                    &Capability::root(),
                    &RunContext::default(),
                    Some(upload),
                )
                .unwrap()
                .collect(64)
                .unwrap();
            assert_eq!(counted.bytes, total.to_string().into_bytes());
        }
        drop(client);
        server.join().unwrap();
    }

    /// An answer that reads the upload only after it is resolved (here, the upload itself)
    /// is not written over an unread upload: the door reads the rest first and holds it for
    /// the answer, up to its bound, and past that refuses the call.
    #[test]
    fn an_answer_reading_the_upload_late_gets_what_the_door_held_up_to_its_bound() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let data = pattern(5_000_000);
        let mut reader = &data[..];
        let (passed, _) = client
            .issue_streamed(
                sink("urn:test:stream_pass"),
                &Capability::root(),
                &RunContext::default(),
                Some(Upload::content(&mut reader)),
            )
            .unwrap()
            .collect(usize::MAX)
            .unwrap();
        assert_eq!(passed.bytes, data);

        let mut endless = io::repeat(0).take(MAX_UPLOAD as u64 + 1);
        let error = client
            .issue_streamed(
                sink("urn:test:stream_pass"),
                &Capability::root(),
                &RunContext::default(),
                Some(Upload::content(&mut endless)),
            )
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::OverBudget { .. }), "{error:?}");
        // The connection serves the next call.
        let mut small = &b"four"[..];
        let (counted, _) = client
            .issue_streamed(
                sink("urn:test:stream_count"),
                &Capability::root(),
                &RunContext::default(),
                Some(Upload::content(&mut small)),
            )
            .unwrap()
            .collect(16)
            .unwrap();
        assert_eq!(counted.bytes, b"4");
        drop(client);
        server.join().unwrap();
    }

    /// ★ Canceling is the existing STOP_SENDING: a reader that drops an endless answer
    /// part-way stops the server's pump, and the producer is dropped (its Drop is what
    /// releases a spill or a wasm instance). The connection serves the next call.
    #[test]
    fn dropping_an_answer_cancels_the_producer() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(
            &server_id,
            &client_id,
            alpn_protocols(),
            Arc::clone(&dropped),
        );
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let mut answer = client
            .issue_streamed(
                read("urn:test:endless"),
                &Capability::root(),
                &RunContext::default(),
                None,
            )
            .unwrap();
        let mut some = vec![0u8; 300_000];
        answer.read_exact(&mut some).unwrap();
        drop(answer);
        let mut waited = Duration::ZERO;
        while !dropped.load(Ordering::SeqCst) && waited < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(20));
            waited += Duration::from_millis(20);
        }
        assert!(dropped.load(Ordering::SeqCst), "the producer was dropped");
        let (plain, _) = client
            .issue_as(
                sink("urn:test:echo").with_arg("content", ArgRef::Inline(b"next".to_vec())),
                &Capability::root(),
            )
            .unwrap();
        assert_eq!(plain.bytes, b"next");
        drop(client);
        server.join().unwrap();
    }

    // ---- the downgrade, both directions ----

    /// This build's client against a v9-only server (accepting just `ikigai/9`): the call
    /// goes plain, the upload inline, and the collected answer is read as a body.
    #[test]
    fn against_a_v9_server_the_client_sends_the_plain_call_with_the_body_inline() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, vec![b"ikigai/9".to_vec()], dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let mut bytes = &b"inline for v9"[..];
        let mut answer = client
            .issue_streamed(
                sink("urn:test:echo"),
                &Capability::root(),
                &RunContext::default(),
                Some(Upload::content(&mut bytes)),
            )
            .unwrap();
        let mut body = String::new();
        answer.read_to_string(&mut body).unwrap();
        assert_eq!(body, "inline for v9");
        drop(answer);
        drop(client);
        assert_eq!(server.join().unwrap(), Some(9));
    }

    /// A v9 (and a v8) client — raw quinn, offering only its own id — sends a plain call and
    /// gets the collected answer; past one message, a typed `OverBudget` (for v8 the Endpoint
    /// text it has always received), never a message its reader refuses.
    #[test]
    fn a_v9_client_gets_the_collected_answer_or_over_budget() {
        for (version, typed) in [(9u32, true), (8, false)] {
            let (server_id, client_id) = pair();
            let dropped = Arc::new(AtomicBool::new(false));
            let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
            let rt = Runtime::new().unwrap();
            let reply = rt.block_on(async {
                let cfg = client_config_offering(
                    &client_id,
                    &server_id.cert_pem,
                    DEFAULT_IDLE_TIMEOUT,
                    vec![format!("ikigai/{version}").into_bytes()],
                )
                .unwrap();
                let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                endpoint.set_default_client_config(cfg);
                let connection = endpoint.connect(addr, "ikigai").unwrap().await.unwrap();
                assert_eq!(negotiated_version(&connection), Some(version));
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                let call = Call::IssueAs(read("urn:test:huge"), Capability::root());
                send.write_all(&encode(&call).unwrap()).await.unwrap();
                send.finish().unwrap();
                let bytes = recv.read_to_end(MAX_MESSAGE).await.unwrap();
                connection.close(0u32.into(), b"done");
                decode::<Reply>(&bytes).unwrap()
            });
            match reply {
                Reply::ErrorTyped(WireError::OverBudget(detail)) if typed => {
                    assert!(detail.contains("streams it"), "{detail}")
                }
                Reply::ErrorTyped(WireError::Endpoint(text)) if !typed => {
                    assert!(text.starts_with("over budget: "), "{text}")
                }
                other => panic!("v{version}: {other:?}"),
            }
            assert_eq!(server.join().unwrap(), Some(version));
        }
    }

    /// How the first connection of [`serve_turning_away`] misbehaves.
    #[derive(Clone, Copy, Debug)]
    enum Stall {
        /// The handshake grants no bidirectional stream (`max_concurrent_bidi_streams` 0),
        /// so `open_bi` waits for a credit that never comes.
        NoStreams,
        /// The call's stream is accepted and then never read nor answered.
        NeverReads,
    }

    /// Serve [`kernel`]: the FIRST connection misbehaves as `stall` says and stays open (a
    /// live peer acknowledges the client's pings), every later one is served normally.
    /// Returns the address and the number of connections accepted so far.
    fn serve_turning_away(
        server_id: &Identity,
        client_id: &Identity,
        stall: Stall,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let pems = std::slice::from_ref(&client_id.cert_pem);
        let cfg = server_config_accepting(server_id, pems, DEFAULT_IDLE_TIMEOUT, alpn_protocols())
            .unwrap();
        let mut stalled = cfg.clone();
        if let Stall::NoStreams = stall {
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_bidi_streams(0u32.into());
            stalled.transport_config(Arc::new(transport));
        }
        let stalled = Arc::new(stalled);
        let rt = Runtime::new().unwrap();
        let endpoint = rt
            .block_on(async { quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()) })
            .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&accepted);
        thread::spawn(move || {
            rt.block_on(async move {
                let kernel = Arc::new(kernel(Arc::new(AtomicBool::new(false))));
                while let Some(incoming) = endpoint.accept().await {
                    let first = counted.fetch_add(1, Ordering::SeqCst) == 0;
                    let connecting = if first {
                        incoming.accept_with(Arc::clone(&stalled))
                    } else {
                        incoming.accept()
                    };
                    let Ok(connecting) = connecting else { continue };
                    let kernel = Arc::clone(&kernel);
                    tokio::spawn(async move {
                        let Ok(connection) = connecting.await else {
                            return;
                        };
                        if first {
                            // Hold every stream the client opens, unread, until it leaves.
                            let mut held = Vec::new();
                            while let Ok(halves) = connection.accept_bi().await {
                                held.push(halves);
                            }
                            return;
                        }
                        let session = Session {
                            capability: Capability::root(),
                            file_segment: String::new(),
                            principal: None,
                        };
                        serve_connection(&kernel, connection, session).await;
                    });
                }
            })
        });
        (addr, accepted)
    }

    /// Run `scenario` on a thread of its own and wait for it at most `limit`: a call that
    /// hangs fails the test rather than wedging the run.
    fn within<T: Send + 'static>(
        limit: Duration,
        scenario: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(scenario());
        });
        rx.recv_timeout(limit)
            .unwrap_or_else(|_| panic!("the streamed call was still waiting after {limit:?}"))
    }

    /// A peer that accepts the connection and then lets no call through (ledger #5271): the
    /// streamed call's ONE deadline covers opening the stream, writing the request and the
    /// first frame of the answer, so it times out within that deadline, naming the peer;
    /// and the next call redials instead of waiting on the same connection.
    // The elapsed time is measured on a real monotonic clock; this test runs native only.
    #[allow(clippy::disallowed_methods)]
    fn a_stalled_opening_times_out_and_the_next_call_redials(stall: Stall) {
        const DEADLINE: Duration = Duration::from_millis(500);
        let (server_id, client_id) = pair();
        let (addr, accepted) = serve_turning_away(&server_id, &client_id, stall);
        let (first, elapsed, next) = within(Duration::from_secs(20), move || {
            let client = connect(addr, &client_id, &server_id.cert_pem)
                .unwrap()
                .with_call_timeout(Some(DEADLINE));
            let started = std::time::Instant::now();
            let first = client
                .issue_streamed(
                    read("urn:test:big"),
                    &Capability::root(),
                    &RunContext::default(),
                    None,
                )
                .map(|_| ());
            let elapsed = started.elapsed();
            let next = client
                .issue_streamed(
                    read("urn:test:big"),
                    &Capability::root(),
                    &RunContext::default(),
                    None,
                )
                .and_then(|answer| answer.collect(usize::MAX))
                .map(|(representation, _)| representation.bytes.len());
            (first, elapsed, next)
        });
        match first {
            Err(Error::Timeout(said)) => {
                assert!(
                    said.contains(&format!("quic://{addr}")),
                    "{stall:?}: {said}"
                );
                assert!(said.contains("did not answer within"), "{stall:?}: {said}");
            }
            other => panic!("{stall:?}: expected a timeout, got {other:?}"),
        }
        assert!(
            elapsed < DEADLINE + Duration::from_secs(2),
            "{stall:?}: timed out after {elapsed:?}"
        );
        assert_eq!(next.unwrap(), BIG, "{stall:?}");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "{stall:?}: the next call redialed"
        );
    }

    #[test]
    fn a_streamed_call_to_a_peer_granting_no_stream_times_out() {
        a_stalled_opening_times_out_and_the_next_call_redials(Stall::NoStreams);
    }

    #[test]
    fn a_streamed_call_to_a_peer_that_never_reads_times_out() {
        a_stalled_opening_times_out_and_the_next_call_redials(Stall::NeverReads);
    }

    /// The deadline bounds the OPENING and each silence after it, never the whole answer: an
    /// answer streaming steadily for several deadlines is read on to the end the reader picks.
    #[test]
    // The answer is read for several deadlines of real time; this test runs native only.
    #[allow(clippy::disallowed_methods)]
    fn a_steady_answer_runs_past_the_deadline() {
        const DEADLINE: Duration = Duration::from_millis(300);
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(&server_id, &client_id, alpn_protocols(), dropped);
        let client = connect(addr, &client_id, &server_id.cert_pem)
            .unwrap()
            .with_call_timeout(Some(DEADLINE));
        let started = std::time::Instant::now();
        let mut answer = client
            .issue_streamed(
                read("urn:test:endless"),
                &Capability::root(),
                &RunContext::default(),
                None,
            )
            .unwrap();
        let mut buf = vec![0u8; 65_536];
        let mut read_bytes = 0u64;
        while started.elapsed() < DEADLINE * 4 {
            let n = answer.read(&mut buf).unwrap();
            assert!(n > 0, "the endless answer ended");
            read_bytes += n as u64;
        }
        assert!(read_bytes > 0);
        drop(answer);
        drop(client);
        server.join().unwrap();
    }

    /// The length prefix and tag of a `Resolved` reply frame of `announced` bytes, and nothing
    /// more: how a peer holding a huge collected answer starts. A reader that commits to the
    /// frame waits on it (and has allocated it); one under a smaller limit refuses it.
    fn announcing(announced: u32) -> Vec<u8> {
        let resolved = encode_reply_frame(&ReplyFrame::Reply(Reply::Resolved(
            Representation::new(ReprType::new("application/octet-stream"), vec![1]),
            CacheStatus::Uncacheable,
        )))
        .unwrap();
        let mut prefix = announced.to_be_bytes().to_vec();
        prefix.push(resolved[0]);
        prefix
    }

    /// Answer every streamed call with `reply`'s bytes as they are, and hold the stream open.
    fn serve_bytes(server_id: &Identity, client_id: &Identity, reply: Vec<u8>) -> SocketAddr {
        let pems = std::slice::from_ref(&client_id.cert_pem);
        let cfg = server_config_accepting(server_id, pems, DEFAULT_IDLE_TIMEOUT, alpn_protocols())
            .unwrap();
        let rt = Runtime::new().unwrap();
        let endpoint = rt
            .block_on(async { quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()) })
            .unwrap();
        let addr = endpoint.local_addr().unwrap();
        thread::spawn(move || {
            rt.block_on(async move {
                while let Some(incoming) = endpoint.accept().await {
                    let Ok(connection) = incoming.await else {
                        continue;
                    };
                    let reply = reply.clone();
                    tokio::spawn(async move {
                        let mut held = Vec::new();
                        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                            let _ = recv.read_to_end(MAX_MESSAGE).await;
                            let _ = send.write_all(&reply).await;
                            held.push((send, recv));
                        }
                    });
                }
            })
        });
        addr
    }

    /// Ledger #5272, claim 1. A peer announces a 32 MiB collected answer. Without a limit the
    /// reader commits to the whole frame (allocated from the prefix) and waits for it until
    /// the call deadline; with a 1 MiB limit the call ends at once, `OverBudget`, naming the
    /// limit, and the frame was never allocated.
    // The elapsed time is measured on a real monotonic clock; this test runs native only.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn a_limit_refuses_an_announced_frame_past_it_without_holding_it() {
        const DEADLINE: Duration = Duration::from_secs(3);
        const ANNOUNCED: u32 = 32 * 1024 * 1024;
        const LIMIT: u64 = 1024 * 1024;
        let (server_id, client_id) = pair();
        let addr = serve_bytes(&server_id, &client_id, announcing(ANNOUNCED));
        let (unbounded, bounded, elapsed) = within(Duration::from_secs(30), move || {
            let client = connect(addr, &client_id, &server_id.cert_pem)
                .unwrap()
                .with_call_timeout(Some(DEADLINE));
            let unbounded = client
                .issue_streamed(
                    read("urn:test:anything"),
                    &Capability::root(),
                    &RunContext::default(),
                    None,
                )
                .map(|_| ());
            let started = std::time::Instant::now();
            let bounded = client
                .issue_streamed_within(
                    read("urn:test:anything"),
                    &Capability::root(),
                    &RunContext::default(),
                    None,
                    LIMIT,
                )
                .map(|_| ());
            (unbounded, bounded, started.elapsed())
        });
        assert!(
            matches!(unbounded, Err(Error::Timeout(_))),
            "without a limit the reader waits for the whole frame: {unbounded:?}"
        );
        match bounded {
            Err(Error::OverBudget { detail }) => {
                assert!(detail.contains(&format!("{LIMIT}-byte limit")), "{detail}");
            }
            other => panic!("expected OverBudget naming the limit, got {other:?}"),
        }
        assert!(
            elapsed < DEADLINE,
            "refused from the prefix, not after waiting: {elapsed:?}"
        );
    }

    /// A traced call's reply carries its spans beside the answer. A long trace does not refuse
    /// an answer inside the limit, and an answer past it is still refused.
    #[test]
    fn a_long_trace_does_not_refuse_an_answer_within_the_limit() {
        let spans: Vec<ikigai_core::TraceEvent> = (0..5_000)
            .map(|span| ikigai_core::TraceEvent {
                target: format!("urn:test:part:id:{span}"),
                thread: "worker".into(),
                started: None,
                ended: None,
                cache_hit: false,
                span,
                parent: None,
                capability: Some(vec!["urn:cap:test:read".into()]),
                notes: Vec::new(),
            })
            .collect();
        let reply = encode_reply_frame(&ReplyFrame::Reply(Reply::ResolvedTraced(
            Representation::new(ReprType::new("text/plain"), b"short".to_vec()),
            CacheStatus::Uncacheable,
            spans,
        )))
        .unwrap();
        assert!(reply.len() > HEAD_ALLOWANCE, "{} bytes", reply.len());
        let (server_id, client_id) = pair();
        let addr = serve_bytes(&server_id, &client_id, framed(&reply).unwrap());
        let (fits, past, recorded) = within(Duration::from_secs(30), move || {
            let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
            let collector = Arc::new(SpanCollector::default());
            client.set_tracer(collector.clone());
            let ask = |limit| {
                client
                    .issue_streamed_within(
                        read("urn:test:anything"),
                        &Capability::root(),
                        &RunContext::default(),
                        None,
                        limit,
                    )
                    .and_then(|answer| answer.collect(usize::MAX))
                    .map(|(representation, _)| representation.bytes)
            };
            (ask(5), ask(4), collector.take().len())
        });
        assert_eq!(fits.unwrap(), b"short");
        match past {
            Err(Error::OverBudget { detail }) => {
                assert!(detail.contains("4-byte limit"), "{detail}");
            }
            other => panic!("expected OverBudget naming the limit, got {other:?}"),
        }
        assert!(recorded >= 5_000, "{recorded} spans recorded");
    }

    /// A streamed body past the limit fails its read once the limit is passed, counted a
    /// chunk at a time, and dropping it cancels the producer. An answer exactly at the limit
    /// is read whole, and the connection serves it after the refusals.
    #[test]
    fn a_limit_ends_a_streamed_body_past_it_and_passes_one_within_it() {
        let (server_id, client_id) = pair();
        let dropped = Arc::new(AtomicBool::new(false));
        let (addr, server) = serve(
            &server_id,
            &client_id,
            alpn_protocols(),
            Arc::clone(&dropped),
        );
        let client = connect(addr, &client_id, &server_id.cert_pem).unwrap();
        let run = RunContext::default();

        // Read each answer under a limit below its size: the call, or the read of its body,
        // ends in `OverBudget` naming the limit, and never delivers past it.
        for (target, limit) in [("urn:test:big", 1000u64), ("urn:test:endless", 600_000)] {
            let mut sink = Vec::new();
            let outcome = client
                .issue_streamed_within(read(target), &Capability::root(), &run, None, limit)
                .and_then(|mut answer| answer.copy_to(&mut sink));
            match outcome {
                Err(Error::OverBudget { detail }) => {
                    assert!(
                        detail.contains(&format!("{limit}-byte limit")),
                        "{target}: {detail}"
                    );
                }
                other => panic!("{target}: expected OverBudget, got {other:?}"),
            }
            assert!(
                sink.len() as u64 <= limit,
                "{target}: {} delivered",
                sink.len()
            );
        }

        let (whole, _) = client
            .issue_streamed_within(
                read("urn:test:big"),
                &Capability::root(),
                &run,
                None,
                BIG as u64,
            )
            .unwrap()
            .collect(usize::MAX)
            .unwrap();
        assert_eq!(whole.bytes, pattern(BIG));
        drop(client);
        server.join().unwrap();
    }
}
