//! The IPC wire protocol: length-prefixed [postcard](https://postcard.jamesmunns.com)
//! messages between a REPL client and a kernel server.
//!
//! [`Call`] and [`Reply`] mirror the [`Resolver`](ikigai_resolve::Resolver) surface,
//! and the framing ([`write_message`] / [`read_message`]) is a `u32` big-endian length
//! followed by the postcard payload. The codec is non-self-describing — client
//! and server ship together at the same version — and the core types already
//! derive `Serialize`/`Deserialize`, so nothing here re-describes them.

use std::io::{self, Read, Write};

use ikigai_core::{
    Capability, IssueContext, Kernel, Representation, Request, SpaceEntry, Time, TraceEvent,
};
use ikigai_resolve::{CacheStatus, RunContext};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod stream;
pub use stream::{
    decode_body_frame, decode_call_frame, decode_reply_frame, encode_body_frame, encode_call_frame,
    encode_reply_for_peer, encode_reply_frame, frame_limit, read_tagged_frame, refusal, streams,
    tag, with_body_arg, write_body_frame, write_chunks, write_frame, BodyFrame, BodyHead,
    BodyReader, BodyState, CallFrame, CallHead, Refusal, ReplyFrame, ReplyHead, Upload, MAX_CHUNK,
    STREAMS_SINCE, STREAM_MAGIC,
};

pub mod w3c;
pub use w3c::{W3cContext, TRACEPARENT_MAX_LEN};

/// Bumped when the on-wire shape changes incompatibly. v2 adds [`Call::IssueAs`]
/// (capability-on-the-wire); v3 adds [`Call::IssueTraced`] /
/// [`Reply::ResolvedTraced`] (trace-over-the-wire); v5 changes `TraceEvent`'s
/// postcard layout (core 0.1.48 adds `notes` — endpoint span annotations);
/// **v6 adds the [`Hello`] exchange**, so version (and mount mode) finally
/// CROSS the wire instead of being assumed — see `docs/wire-hello-design.md`;
/// **v7 adds [`Reply::ErrorTyped`]** (the error TAXONOMY crosses, not a flat
/// string — a remote denial is a denial, a remote timeout is transient) and
/// **removes the v6 tolerances**: the hello is REQUIRED and the legacy ALPN is
/// gone. A v6 peer still fails CLEANLY (the hello exchange itself reports the
/// mismatch naming both versions); only pre-v6 peers fail without explanation.
/// **v8 adds [`WireError::Conflict`]** (core's `Error::Conflict`: the state refuses
/// the request) and is the first **backward-compatible** revision: a v8 peer also
/// speaks v7 ([`MIN_PROTOCOL_VERSION`]), remembers which one each connection
/// negotiated, and [downgrades](Reply::for_peer) a `Conflict` to the untyped
/// `Endpoint("conflict: …")` a v7 peer has always received. Nothing else changed
/// shape, so a v7 client, server or mount keeps working against a v8 one.
/// **v9 carries the failure classes** (core 0.1.108, ledger #1546), backward
/// compatible like v8: five [`WireError`] variants appended, `DepthExceeded` (9),
/// `RetryAfter` (10, the delay as whole milliseconds), `OverBudget` (11), `Refused`
/// (12) and `Unsupported` (13, the verb as an optional field), each
/// [downgraded](WireError::for_peer) for a v7 or v8 peer to the `Endpoint(display)` it
/// receives today; and [`Call::IssueWith`] appended, the call that carries the run's
/// context, its retry pool's remaining count and its deadline as TIME LEFT in whole
/// milliseconds, never an instant, since peer clocks differ. A client sends it only to a
/// v9 peer ([`Call::for_peer`]); a v7 or v8 peer that sends no context gets today's
/// behavior.
/// **v10 streams a body** (ledger #2242), backward compatible like v8 and v9: a streamed
/// call and a streamed reply, each a head, chunks of at most 256 KiB, then `End` or a typed
/// `Abort`, appended to the [`Call`] and [`Reply`] discriminant spaces as tags 6 to 9 and
/// built from new types ([`CallFrame`], [`ReplyFrame`]) so the enums keep their meaning;
/// see the [`stream`] module. A v7 to v9 peer never sends a head, so it never
/// meets a frame, and gets the collected answer or `OverBudget`
/// ([`encode_reply_for_peer`]).
/// **v11 carries retry exhaustion** as [`WireError::GaveUp`] (variant 14), preserving
/// attempts, elapsed time and detail. A v7 to v10 peer gets `Endpoint(display)`.
pub const PROTOCOL_VERSION: u32 = 11;

/// The oldest wire version this build still speaks. A hello (or ALPN id) in
/// `MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION` is accepted and served AT THAT
/// VERSION; anything outside it is refused naming both versions, as before.
pub const MIN_PROTOCOL_VERSION: u32 = 7;

/// The first version whose peers can decode [`WireError::Conflict`].
const CONFLICT_SINCE: u32 = 8;

/// The first version whose peers can decode the failure-class variants
/// ([`WireError::DepthExceeded`] through [`WireError::Unsupported`]) and
/// [`Call::IssueWith`].
const FAILURE_CLASSES_SINCE: u32 = 9;

/// Whether this build speaks wire `version`.
///
/// ```
/// use ikigai_wire::{speaks, MIN_PROTOCOL_VERSION, PROTOCOL_VERSION};
/// assert!(speaks(7) && speaks(8) && speaks(9) && speaks(10));
/// assert!(!speaks(6) && !speaks(12));
/// assert!(speaks(MIN_PROTOCOL_VERSION) && speaks(PROTOCOL_VERSION));
/// ```
pub fn speaks(version: u32) -> bool {
    (MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&version)
}

/// The version a server answers a client's hello with. ★ An accepted hello is
/// answered with the CLIENT's version, not ours: a v7 client refuses any answer
/// that is not exactly 7, so answering 8 would make "a v8 server accepts v7"
/// false in practice. A hello outside the spoken range gets our own version, so
/// the client can name both in its error, and the server then closes.
///
/// ```
/// use ikigai_wire::answer_to;
/// assert_eq!(answer_to(7), 7);
/// assert_eq!(answer_to(8), 8);
/// assert_eq!(answer_to(9), 9);
/// assert_eq!(answer_to(10), 10);
/// assert_eq!(answer_to(6), 11);
/// assert_eq!(answer_to(12), 11);
/// ```
pub fn answer_to(offered: u32) -> u32 {
    if speaks(offered) {
        offered
    } else {
        PROTOCOL_VERSION
    }
}

/// The ALPN protocol id for QUIC at wire `version`: `ikigai/{version}`.
pub fn alpn_for(version: u32) -> Vec<u8> {
    format!("ikigai/{version}").into_bytes()
}

/// The ALPN protocol id for the current version — `ikigai/{PROTOCOL_VERSION}`.
pub fn alpn() -> Vec<u8> {
    alpn_for(PROTOCOL_VERSION)
}

/// Every ALPN id this build offers and accepts, NEWEST FIRST: the TLS handshake
/// is the version gate on QUIC, and the preference order is what makes a v11
/// pair choose 11 while a v10, v9, v8 or v7 peer still finds its own.
///
/// ```
/// assert_eq!(
///     ikigai_wire::alpns(),
///     vec![
///         b"ikigai/11".to_vec(),
///         b"ikigai/10".to_vec(),
///         b"ikigai/9".to_vec(),
///         b"ikigai/8".to_vec(),
///         b"ikigai/7".to_vec()
///     ]
/// );
/// ```
pub fn alpns() -> Vec<Vec<u8>> {
    (MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION)
        .rev()
        .map(alpn_for)
        .collect()
}

/// The wire version a negotiated ALPN id names, when it is one this build
/// speaks. `None` for anything else, including no id at all — the caller
/// refuses the connection rather than guess a version.
pub fn version_of_alpn(id: &[u8]) -> Option<u32> {
    let digits = id.strip_prefix(b"ikigai/")?;
    // Digits only: `u32::from_str` accepts a leading `+`, and `ikigai/+8` is not an id
    // anyone offers, so it must not be read as one.
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let version = std::str::from_utf8(digits).ok()?.parse::<u32>().ok()?;
    speaks(version).then_some(version)
}

/// The magic prefix of a hello payload. A first frame that does NOT start with
/// it is a legacy (≤v5) [`Call`] — that contrast is what makes the hello
/// detectable without the postcard codec whose version it negotiates.
pub const HELLO_MAGIC: [u8; 4] = *b"IKWH";

/// How the dialing side will address this connection — a HINT for peers whose
/// canonical IRIs carry a namespace prefix (ikigai-python's `urn:py:hello`),
/// which otherwise cannot know what form `Entries` should list. The Rust
/// server ignores it: a served kernel speaks canonical IRIs, and alias
/// rewriting happens client-side in `MountedRemote`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum HelloMode {
    /// A plain client, `--connect`, or an `--override`/`--prefer` mount:
    /// IRIs arrive canonical, entries wanted canonical.
    #[default]
    Verbatim,
    /// An alias `--mount`: IRIs arrive prefix-stripped, entries wanted
    /// prefix-stripped (the mount re-prefixes them).
    Alias,
}

/// One side's hello. The payload is deliberately NOT postcard — the codec
/// whose version is being negotiated must not be needed to negotiate it:
/// `"IKWH" + u32 BE version + u8 mode`, and readers IGNORE trailing bytes
/// (that is the extension mechanism). The server's answer omits the mode
/// byte; [`decode_hello`] defaults it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hello {
    pub version: u32,
    pub mode: HelloMode,
}

/// Encode a hello payload (frame it with [`write_message`]'s framing via
/// [`write_hello`], or your own on self-framing transports).
pub fn encode_hello(hello: &Hello) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9);
    bytes.extend_from_slice(&HELLO_MAGIC);
    bytes.extend_from_slice(&hello.version.to_be_bytes());
    bytes.push(match hello.mode {
        HelloMode::Verbatim => 0,
        HelloMode::Alias => 1,
    });
    bytes
}

/// Decode a hello payload: `None` if the magic is absent (a legacy first
/// frame — treat it as a ≤v5 [`Call`]). A missing mode byte defaults to
/// [`HelloMode::Verbatim`] (the server's answer carries none); an unknown
/// mode value also falls back to verbatim rather than failing — the mode is
/// a hint, and a NEWER peer's new mode must not break an older reader.
/// Trailing bytes beyond the known prefix are ignored, by design.
pub fn decode_hello(payload: &[u8]) -> Option<Hello> {
    if payload.len() < 8 || payload[..4] != HELLO_MAGIC {
        return None;
    }
    let version = u32::from_be_bytes(payload[4..8].try_into().expect("4 bytes"));
    let mode = match payload.get(8) {
        Some(1) => HelloMode::Alias,
        _ => HelloMode::Verbatim,
    };
    Some(Hello { version, mode })
}

/// Write a length-framed hello.
pub fn write_hello<W: Write>(writer: &mut W, hello: &Hello) -> io::Result<()> {
    let payload = encode_hello(hello);
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Read one length-framed payload WITHOUT decoding it — the server's first
/// read, which must distinguish a hello from a legacy [`Call`] before it
/// knows which decoder applies. Pair with [`decode_hello`] / [`decode`].
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "framed message exceeds the size limit",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// The largest framed message accepted: the cap on any ONE frame. Guards [`read_message`]
/// against a bogus length header demanding a huge allocation. Since v10 it bounds a frame,
/// not an answer: a streamed body crosses as many chunk frames ([`MAX_CHUNK`] each), and the
/// run's byte budget governs the total; a collected answer past it is refused with
/// `OverBudget` ([`encode_reply_for_peer`]), never sent as a frame no reader accepts.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

/// A trace context carried on a traced call, so a remote kernel can record into
/// the caller's trace. `parent_span` is `None` for a whole-session `--connect`
/// trace (the remote root *is* the trace root); a future mount-stitch sets it to
/// the local span that issued the call, to re-parent the returned subtree.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TraceContext {
    /// Identifies the overall trace this call belongs to.
    pub trace_id: u64,
    /// The caller's span to parent the returned subtree under, or `None` for a
    /// whole-session trace (the returned root has no parent).
    pub parent_span: Option<u64>,
}

/// A client → server call, mirroring the [`Resolver`](ikigai_resolve::Resolver) methods.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Call {
    Issue(Request),
    IsCached(Request),
    Entries,
    /// Resolve `Request` under an explicit `Capability` (capability-on-the-wire).
    /// Appended after the existing variants so the postcard discriminants of
    /// `Issue`/`IsCached`/`Entries` are unchanged. A server clamps the carried
    /// capability to the principal the channel authenticated.
    IssueAs(Request, Capability),
    /// Resolve under `Capability` **and record the resolution**, answered with
    /// [`Reply::ResolvedTraced`] carrying the recorded spans. The [`TraceContext`]
    /// lets a future mount stitch the remote subtree under a local span. Appended
    /// so existing discriminants are unchanged.
    IssueTraced(Request, Capability, TraceContext),
    /// Resolve under `Capability` carrying the caller's RUN CONTEXT (wire v9, ledger
    /// #1546): what is left of its retry pool and of its deadline, plus a trace context
    /// when the caller is recording. Appended as variant **5**. A v7 or v8 peer never
    /// receives it: see [`Call::for_peer`]. The server narrows what it carries to the
    /// clamped capability's own entitlement, so a peer can shorten its budget and never
    /// lengthen it.
    IssueWith(Request, Capability, IssueWith),
}

/// The run context a [`Call::IssueWith`] carries (wire v9): three optional fields, in this
/// order on the wire, each `None` when the caller has nothing to say about it.
///
/// ★ **The deadline travels as time LEFT, never as an instant.** Two peers' clocks differ,
/// and a deadline in milliseconds since the epoch would be early on one and late on the
/// other; a remaining duration is the same length on both. The server adds it to its own
/// `now` when it builds the run's `IssueContext`.
///
/// The postcard layout, pinned by `issue_with_encodes_its_three_optional_fields_in_order`
/// and mirrored by ikigai-python and ikigai-deno: `Option<TraceContext>` (`00`, or `01` +
/// `trace_id` varint + `Option<u64>` parent span), `Option<u32>` retries (`00`, or `01` +
/// varint), `Option<u64>` time left in ms (`00`, or `01` + varint).
///
/// ```
/// use ikigai_wire::{encode, IssueWith};
///
/// let carried = IssueWith { trace: None, retries: Some(2), time_left_ms: Some(1_500) };
/// assert_eq!(encode(&carried).unwrap(), [0x00, 0x01, 0x02, 0x01, 0xdc, 0x0b]);
/// assert_eq!(encode(&IssueWith::default()).unwrap(), [0x00, 0x00, 0x00]);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct IssueWith {
    /// The caller's trace context when it is recording, so the server answers
    /// [`Reply::ResolvedTraced`] with its spans, exactly as for [`Call::IssueTraced`].
    pub trace: Option<TraceContext>,
    /// How many re-issues the caller's run has left (`RetryBudget::remaining`), the limit
    /// the server puts on the pool it mints for this call. `None`: the caller runs under no
    /// pool, and the server's own policy decides.
    pub retries: Option<u32>,
    /// How long the caller's run has left, in whole milliseconds (`Invocation::time_left`,
    /// rounded up so a sub-millisecond remainder is not read as expired). `None`: the
    /// caller's run has no deadline.
    pub time_left_ms: Option<u64>,
}

impl IssueWith {
    /// Whether anything is carried at all: a context with no pool and no deadline is
    /// nothing a [`Call::IssueAs`] does not already say.
    pub fn carries_context(&self) -> bool {
        self.retries.is_some() || self.time_left_ms.is_some()
    }

    /// Rebuild the server's run on the serving kernel's clock. A carried deadline
    /// requires that clock; without a deadline no clock is needed. The protocol cannot
    /// measure transit time, so time spent on the way is not subtracted.
    pub fn run_on(&self, kernel: &Kernel) -> ikigai_core::Result<IssueContext> {
        let mut context = IssueContext::new();
        if let Some(retries) = self.retries {
            context = context.with_retry_limit(retries);
        }
        if let Some(left) = self.time_left_ms {
            context =
                context.with_not_after(kernel.deadline_in(std::time::Duration::from_millis(left))?);
        }
        Ok(context)
    }

    /// The run context a SERVER rebuilds from what crossed, at its own `now`: the retries
    /// as the pool's limit (the kernel narrows it again to the clamped capability's
    /// entitlement, and drops it on a kernel with no retry budget), the time left added to
    /// `now` as the deadline. Nothing carried is an empty context, today's behavior.
    ///
    /// ```
    /// #![allow(deprecated)]
    /// use ikigai_core::Time;
    /// use ikigai_wire::IssueWith;
    ///
    /// let with = IssueWith { trace: None, retries: Some(1), time_left_ms: Some(250) };
    /// let run = with.issue_context(Time::from_millis(1_000));
    /// assert_eq!(run.not_after(), Some(Time::from_millis(1_250)));
    /// assert_eq!(run.retry_budget().map(|pool| pool.remaining()), Some(1));
    /// let none = IssueWith::default().issue_context(Time::from_millis(1_000));
    /// assert_eq!(none.not_after(), None);
    /// assert!(none.retry_budget().is_none());
    /// ```
    #[deprecated(note = "use IssueWith::run_on to use the serving kernel clock")]
    pub fn issue_context(&self, now: Time) -> IssueContext {
        let mut context = IssueContext::new();
        if let Some(retries) = self.retries {
            context = context.with_retry_limit(retries);
        }
        if let Some(left) = self.time_left_ms {
            context = context.with_not_after(now.plus_millis(left));
        }
        context
    }
}

impl Call {
    /// The call a CLIENT sends to resolve `request` under `capability` as part of `run`,
    /// recording into `trace` when given: [`IssueWith`](Call::IssueWith) when the run
    /// carries a pool or a deadline, else exactly the pre-v9 call
    /// ([`IssueTraced`](Call::IssueTraced) or [`IssueAs`](Call::IssueAs)), so a peer is sent
    /// nothing it does not need. The call still goes through [`for_peer`](Self::for_peer)
    /// for a peer that negotiated an older version.
    ///
    /// ```
    /// use std::time::Duration;
    /// use ikigai_core::{Capability, Iri, Request, Verb};
    /// use ikigai_resolve::RunContext;
    /// use ikigai_wire::{Call, IssueWith};
    ///
    /// let read = Request::new(Verb::Source, Iri::parse("urn:x").unwrap());
    /// let plain = Call::issue_in_run(read.clone(), &Capability::root(), None, &RunContext::default());
    /// assert_eq!(plain, Call::IssueAs(read.clone(), Capability::root()));
    /// let run = RunContext { retries: Some(1), time_left: Some(Duration::from_millis(1_500)) };
    /// let carried = Call::issue_in_run(read.clone(), &Capability::root(), None, &run);
    /// let with = IssueWith { trace: None, retries: Some(1), time_left_ms: Some(1_500) };
    /// assert_eq!(carried, Call::IssueWith(read, Capability::root(), with));
    /// ```
    pub fn issue_in_run(
        request: Request,
        capability: &Capability,
        trace: Option<TraceContext>,
        run: &RunContext,
    ) -> Call {
        if run.carries_context() {
            return Call::IssueWith(
                request,
                capability.clone(),
                IssueWith {
                    trace,
                    retries: run.retries,
                    time_left_ms: run.time_left_millis(),
                },
            );
        }
        match trace {
            Some(trace) => Call::IssueTraced(request, capability.clone(), trace),
            None => Call::IssueAs(request, capability.clone()),
        }
    }

    /// This call as a peer speaking wire `peer_version` must receive it — the client's
    /// twin of [`Reply::for_peer`]. A peer older than v9 cannot decode
    /// [`IssueWith`](Call::IssueWith), so the context is DROPPED and the call goes as the
    /// [`IssueTraced`](Call::IssueTraced) or [`IssueAs`](Call::IssueAs) the peer has always
    /// served: the peer then runs it under its own policy, which is what it did before.
    /// Everything else passes through unchanged.
    ///
    /// ```
    /// use ikigai_core::{Capability, Iri, Request, Verb};
    /// use ikigai_wire::{Call, IssueWith, TraceContext};
    ///
    /// let read = Request::new(Verb::Source, Iri::parse("urn:x").unwrap());
    /// let with = IssueWith { trace: None, retries: Some(1), time_left_ms: None };
    /// let call = Call::IssueWith(read.clone(), Capability::root(), with);
    /// assert_eq!(call.clone().for_peer(9), call);
    /// assert_eq!(call.for_peer(8), Call::IssueAs(read.clone(), Capability::root()));
    ///
    /// let ctx = TraceContext { trace_id: 1, parent_span: None };
    /// let traced = Call::IssueWith(read.clone(), Capability::root(), IssueWith { trace: Some(ctx), ..with });
    /// assert_eq!(traced.for_peer(7), Call::IssueTraced(read, Capability::root(), ctx));
    /// ```
    pub fn for_peer(self, peer_version: u32) -> Call {
        match self {
            Call::IssueWith(request, capability, with) if peer_version < FAILURE_CLASSES_SINCE => {
                match with.trace {
                    Some(trace) => Call::IssueTraced(request, capability, trace),
                    None => Call::IssueAs(request, capability),
                }
            }
            other => other,
        }
    }

    /// [`for_peer`](Self::for_peer) by reference: borrowed when the peer receives this call
    /// as it is (every call but an `IssueWith` to a pre-v9 peer), cloned and downgraded
    /// otherwise. What a transport that holds the call by reference at send time uses.
    pub fn as_sent_to(&self, peer_version: u32) -> std::borrow::Cow<'_, Call> {
        if matches!(self, Call::IssueWith(..)) && peer_version < FAILURE_CLASSES_SINCE {
            std::borrow::Cow::Owned(self.clone().for_peer(peer_version))
        } else {
            std::borrow::Cow::Borrowed(self)
        }
    }
}

/// A server → client reply. [`ErrorTyped`](Reply::ErrorTyped) is how a v7+
/// server answers failures; the flat [`Error`](Reply::Error) variant remains
/// decodable (discriminants are append-only) but is no longer sent.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Reply {
    Resolved(Representation, CacheStatus),
    Cached(bool),
    Entries(Option<Vec<SpaceEntry>>),
    Error(String),
    /// A resolved representation plus the [`TraceEvent`]s the server recorded for
    /// the call — the answer to [`Call::IssueTraced`]. Appended so existing
    /// discriminants are unchanged.
    ResolvedTraced(Representation, CacheStatus, Vec<TraceEvent>),
    /// A failure with its TAXONOMY intact (v7): the client rebuilds the same
    /// `ikigai_core::Error` variant the server saw, so a remote denial stays a
    /// permanent `Denied` (a Failover must NOT paper over it with a weaker
    /// local answer), a remote timeout stays TRANSIENT (a Failover MAY act),
    /// and an HTTP face can say 403/404/400 instead of a blanket 502.
    ErrorTyped(WireError),
}

impl Reply {
    /// This reply as a peer speaking wire `peer_version` must receive it — the
    /// one place a server honors the version its peer negotiated. Every door
    /// that encodes a reply for a peer passes it through here.
    pub fn for_peer(self, peer_version: u32) -> Reply {
        match self {
            Reply::ErrorTyped(error) => Reply::ErrorTyped(error.for_peer(peer_version)),
            other => other,
        }
    }
}

/// The error taxonomy on the wire — a field-for-field mirror of
/// `ikigai_core::Error`, kept wire-local so a taxonomy addition is a WIRE
/// version event (this codec is a public ABI with independent
/// implementations), not a silent core cascade. Variant order is the postcard
/// contract: append only.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum WireError {
    /// Kernel found no binding for the target (the IRI, as text).
    Unresolved(String),
    MissingArgument(String),
    InvalidArgument {
        name: String,
        detail: String,
    },
    Endpoint(String),
    /// Permanent: the capability did not authorize it.
    Denied(String),
    /// Permanent: a bound endpoint reports the fronted thing absent.
    NotFound(String),
    /// Transient.
    Timeout(String),
    /// Transient.
    Unavailable(String),
    /// Permanent: well-formed, authorized, the thing exists, and its CURRENT
    /// STATE refuses the request (core's `Error::Conflict`; HTTP 409). Since v8 —
    /// variant **8**, appended. A v7 peer never receives it: see
    /// [`WireError::for_peer`].
    Conflict(String),
    /// Permanent: a sub-request would nest past the kernel's depth budget (core's
    /// `Error::DepthExceeded`). Since v9 — variant **9**: `depth` as a varint, then the
    /// canonical target as text. A v7 or v8 peer gets `Endpoint(display)`.
    DepthExceeded {
        depth: u32,
        target: String,
    },
    /// Retry-after: the same request may succeed, not before the delay (core's
    /// `Error::RetryAfter`). Since v9 — variant **10**: the delay as WHOLE MILLISECONDS,
    /// rounded up (`Error::retry_after_millis`), `None` when none is known; then the
    /// detail. Not transient: an overlay built before v9 treats it as permanent, which is
    /// today's behavior for a rate limit and the safe one.
    RetryAfter {
        delay_ms: Option<u64>,
        detail: String,
    },
    /// Over-budget: the input exceeds a bound someone holds (core's `Error::OverBudget`).
    /// Since v9 — variant **11**. Nobody in the chain retries it.
    OverBudget(String),
    /// Refused: a REMOTE authority refused the credential the endpoint presented (core's
    /// `Error::Refused`; an origin's 401/403). Since v9 — variant **12**. Distinct from
    /// [`Denied`](WireError::Denied), the capability floor's word.
    Refused(String),
    /// Unsupported: the endpoint does not answer this verb, or the host lacks a facility
    /// (core's `Error::Unsupported`). Since v9 — variant **13**: the verb as an optional
    /// field (the postcard variant index of `Verb`, `Source` 0 … `Meta` 4, as a `Request`
    /// carries it), then the detail.
    Unsupported {
        verb: Option<ikigai_core::Verb>,
        detail: String,
    },
    /// Transient: retry exhaustion. Since v11 — variant **14**: attempts, elapsed
    /// seconds and nanoseconds (serde's Duration layout), then detail. Older peers
    /// receive `Endpoint(display)`, retaining their previous untyped behavior.
    GaveUp {
        attempts: u32,
        elapsed: std::time::Duration,
        detail: String,
    },
}

impl WireError {
    /// This error as a peer speaking wire `peer_version` must receive it. A
    /// peer older than v8 cannot decode [`Conflict`](WireError::Conflict), so it
    /// gets `Endpoint("conflict: {msg}")` — byte-identical to what a v7 server
    /// sent for the same core error, because that is core's `Display` and v7 fell
    /// back to it. A peer older than v9 cannot decode the five failure-class variants,
    /// so each goes as `Endpoint(display)`, byte-identical to what a v8 server sends for
    /// the same core error (its `From<&Error>` fell back to `Endpoint(other.to_string())`).
    /// A peer older than v11 receives retry exhaustion as `Endpoint(display)` too.
    /// Everything else passes through unchanged.
    ///
    /// ```
    /// use ikigai_wire::WireError;
    /// let conflict = WireError::Conflict("1,1 is taken".into());
    /// assert_eq!(conflict.clone().for_peer(8), conflict);
    /// assert_eq!(
    ///     conflict.for_peer(7),
    ///     WireError::Endpoint("conflict: 1,1 is taken".into())
    /// );
    /// let refused = WireError::Refused("api.example.com answered 401".into());
    /// assert_eq!(refused.clone().for_peer(9), refused);
    /// assert_eq!(
    ///     refused.for_peer(8),
    ///     WireError::Endpoint("refused: api.example.com answered 401".into())
    /// );
    /// ```
    pub fn for_peer(self, peer_version: u32) -> WireError {
        match self {
            WireError::GaveUp { .. } if peer_version < 11 => {
                let core: ikigai_core::Error = self.into();
                WireError::Endpoint(core.to_string())
            }
            WireError::Conflict(message) if peer_version < CONFLICT_SINCE => {
                WireError::Endpoint(format!("conflict: {message}"))
            }
            WireError::DepthExceeded { .. }
            | WireError::RetryAfter { .. }
            | WireError::OverBudget(_)
            | WireError::Refused(_)
            | WireError::Unsupported { .. }
                if peer_version < FAILURE_CLASSES_SINCE =>
            {
                // The display a v8 server sends is core's, so it is read from core: the
                // wire error becomes the core error again and renders itself.
                let core: ikigai_core::Error = self.into();
                WireError::Endpoint(core.to_string())
            }
            other => other,
        }
    }
}

impl From<&ikigai_core::Error> for WireError {
    fn from(error: &ikigai_core::Error) -> Self {
        use ikigai_core::Error as E;
        match error {
            E::Unresolved(iri) => WireError::Unresolved(iri.as_str().to_string()),
            E::MissingArgument(name) => WireError::MissingArgument(name.clone()),
            E::InvalidArgument { name, detail } => WireError::InvalidArgument {
                name: name.clone(),
                detail: detail.clone(),
            },
            E::GaveUp {
                attempts,
                elapsed,
                detail,
            } => WireError::GaveUp {
                attempts: *attempts,
                elapsed: *elapsed,
                detail: detail.clone(),
            },
            E::Endpoint(message) => WireError::Endpoint(message.clone()),
            E::Denied(denial) => WireError::Denied(denial.message().to_string()),
            E::NotFound(message) => WireError::NotFound(message.clone()),
            E::Timeout(message) => WireError::Timeout(message.clone()),
            E::Unavailable(message) => WireError::Unavailable(message.clone()),
            E::Conflict(message) => WireError::Conflict(message.clone()),
            E::DepthExceeded { depth, target } => WireError::DepthExceeded {
                depth: *depth,
                target: target.as_str().to_string(),
            },
            E::RetryAfter { detail, .. } => WireError::RetryAfter {
                delay_ms: error.retry_after_millis(),
                detail: detail.clone(),
            },
            E::OverBudget { detail } => WireError::OverBudget(detail.clone()),
            E::Refused(message) => WireError::Refused(message.clone()),
            E::Unsupported { verb, detail } => WireError::Unsupported {
                verb: *verb,
                detail: detail.clone(),
            },
            // Core's Error is non_exhaustive: a variant newer than this wire
            // revision degrades to Endpoint (message preserved) until the wire
            // catches up — a taxonomy addition is a wire-version event, and an
            // old peer meanwhile sees a correct-if-untyped failure.
            other => WireError::Endpoint(other.to_string()),
        }
    }
}

impl From<WireError> for ikigai_core::Error {
    fn from(error: WireError) -> Self {
        use ikigai_core::Error as E;
        match error {
            // An IRI that crossed the wire came FROM an Iri, so a parse failure
            // here means corruption; degrade to Endpoint rather than panic.
            WireError::Unresolved(iri) => match ikigai_core::Iri::parse(&iri) {
                Ok(iri) => E::Unresolved(iri),
                Err(_) => E::Endpoint(format!("no endpoint resolved for {iri}")),
            },
            WireError::MissingArgument(name) => E::MissingArgument(name),
            WireError::InvalidArgument { name, detail } => E::InvalidArgument { name, detail },
            WireError::GaveUp {
                attempts,
                elapsed,
                detail,
            } => E::GaveUp {
                attempts,
                elapsed,
                detail,
            },
            WireError::Endpoint(message) => E::Endpoint(message),
            WireError::Denied(message) => E::Denied(message.into()),
            WireError::NotFound(message) => E::NotFound(message),
            WireError::Timeout(message) => E::Timeout(message),
            WireError::Unavailable(message) => E::Unavailable(message),
            WireError::Conflict(message) => E::Conflict(message),
            // Same rule as `Unresolved`: the target came FROM an Iri, so a parse failure
            // is corruption, and the error degrades to Endpoint carrying core's own
            // display of it rather than panicking.
            WireError::DepthExceeded { depth, target } => match ikigai_core::Iri::parse(&target) {
                Ok(target) => E::DepthExceeded { depth, target },
                Err(_) => E::Endpoint(format!(
                    "nesting budget exceeded: sub-request for {target} would run at depth {depth}"
                )),
            },
            WireError::RetryAfter { delay_ms, detail } => E::RetryAfter {
                delay: delay_ms.map(std::time::Duration::from_millis),
                detail,
            },
            WireError::OverBudget(detail) => E::OverBudget { detail },
            WireError::Refused(message) => E::Refused(message),
            WireError::Unsupported { verb, detail } => E::Unsupported { verb, detail },
        }
    }
}

/// Serialize `message` and write it length-prefixed (`u32` big-endian length,
/// then the postcard payload), flushing the writer.
pub fn write_message<W: Write, T: Serialize>(writer: &mut W, message: &T) -> io::Result<()> {
    let bytes = postcard::to_allocvec(message).map_err(codec_error)?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "message too large to frame"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

/// Read one length-prefixed message and deserialize it. Rejects a frame larger
/// than the private `MAX_FRAME` before allocating for it.
pub fn read_message<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<T> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "framed message exceeds the size limit",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    postcard::from_bytes(&buf).map_err(codec_error)
}

/// Serialize a message to postcard bytes, with no length prefix — for transports
/// that frame messages themselves (e.g. one QUIC stream per call).
pub fn encode<T: Serialize>(message: &T) -> io::Result<Vec<u8>> {
    postcard::to_allocvec(message).map_err(codec_error)
}

/// Deserialize a postcard message from a complete, self-framed byte slice (the
/// counterpart to [`encode`]).
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    postcard::from_bytes(bytes).map_err(codec_error)
}

fn codec_error(error: postcard::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikigai_core::{ArgRef, Iri, ReprType, Verb};

    #[test]
    fn gave_up_round_trip_preserves_transient_class_and_fields() {
        let elapsed = std::time::Duration::new(120, 123_456_789);
        let original = ikigai_core::Error::GaveUp {
            attempts: 9,
            elapsed,
            detail: "down".into(),
        };
        let reply = Reply::ErrorTyped(WireError::from(&original));
        let decoded: Reply = decode(&encode(&reply).unwrap()).unwrap();
        let Reply::ErrorTyped(wire) = decoded else {
            panic!("expected typed error")
        };
        let rebuilt: ikigai_core::Error = wire.into();
        assert_eq!(rebuilt.class(), ikigai_core::FailureClass::Transient);
        assert_eq!(rebuilt.attempts(), Some(9));
        assert!(matches!(rebuilt, ikigai_core::Error::GaveUp {
            attempts: 9, elapsed: got, detail
        } if got == elapsed && detail == "down"));
    }

    #[test]
    fn gave_up_downgrades_for_every_older_peer() {
        let original = ikigai_core::Error::GaveUp {
            attempts: 9,
            elapsed: std::time::Duration::from_secs(120),
            detail: "down".into(),
        };
        for version in MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION {
            let reply = Reply::ErrorTyped(WireError::from(&original));
            let decoded: Reply =
                decode(&encode_reply_for_peer(reply.clone(), version).unwrap()).unwrap();
            if version < 11 {
                assert_eq!(
                    decoded,
                    Reply::ErrorTyped(WireError::Endpoint(original.to_string()))
                );
            } else {
                assert_eq!(decoded, reply);
            }
        }
    }

    #[test]
    fn gave_up_boundary_fields_survive_replies_and_body_aborts() {
        use std::time::Duration;

        for attempts in [0, 127, 128, u32::MAX] {
            for elapsed in [Duration::ZERO, Duration::new(1, 999_999_999), Duration::MAX] {
                for detail in [
                    String::new(),
                    "\"quoted\"\n雪\0".into(),
                    "long\n".repeat(200_000),
                ] {
                    let error = WireError::GaveUp {
                        attempts,
                        elapsed,
                        detail,
                    };
                    let reply = Reply::ErrorTyped(error.clone());
                    assert_eq!(decode::<Reply>(&encode(&reply).unwrap()).unwrap(), reply);
                    let abort = BodyFrame::Abort(error.clone());
                    assert_eq!(
                        decode_body_frame(&encode_body_frame(&abort)).unwrap(),
                        abort
                    );
                    let rebuilt: ikigai_core::Error = error.clone().into();
                    assert_eq!(WireError::from(&rebuilt), error);
                }
            }
        }
    }

    fn request() -> Request {
        Request::new(Verb::Source, Iri::parse("urn:test:upper").unwrap())
            .with_arg("in", ArgRef::Inline(b"hi".to_vec()))
    }

    #[test]
    fn calls_and_replies_round_trip_through_a_pipe() {
        // A buffer plays both ends: write each message, then read it back.
        let messages = [
            Reply::Resolved(
                Representation::new(ReprType::new("text/plain"), b"HI".to_vec()),
                CacheStatus::Miss,
            ),
            Reply::Cached(true),
            Reply::Entries(None),
            Reply::Error("boom".to_string()),
            Reply::ResolvedTraced(
                Representation::new(ReprType::new("text/plain"), b"HI".to_vec()),
                CacheStatus::Miss,
                vec![TraceEvent {
                    target: "urn:test:upper".to_string(),
                    thread: "ikigai-sched-0".to_string(),
                    started: None,
                    ended: None,
                    cache_hit: false,
                    span: 0,
                    parent: None,
                    capability: Some(vec!["urn:cap:demo".to_string()]),
                    notes: vec![("model".to_string(), "llama3.2:3b".to_string())],
                }],
            ),
        ];
        let mut buf: Vec<u8> = Vec::new();
        for message in &messages {
            write_message(&mut buf, message).unwrap();
        }
        let mut cursor = std::io::Cursor::new(buf);
        for expected in &messages {
            let got: Reply = read_message(&mut cursor).unwrap();
            assert_eq!(&got, expected);
        }
    }

    #[test]
    fn a_call_round_trips() {
        let mut buf = Vec::new();
        write_message(&mut buf, &Call::Issue(request())).unwrap();
        write_message(&mut buf, &Call::Entries).unwrap();
        let traced = Call::IssueTraced(
            request(),
            Capability::root(),
            TraceContext {
                trace_id: 7,
                parent_span: None,
            },
        );
        write_message(&mut buf, &traced).unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        assert_eq!(
            read_message::<_, Call>(&mut cursor).unwrap(),
            Call::Issue(request())
        );
        assert_eq!(read_message::<_, Call>(&mut cursor).unwrap(), Call::Entries);
        assert_eq!(read_message::<_, Call>(&mut cursor).unwrap(), traced);
    }

    #[test]
    fn framing_is_length_prefixed() {
        let mut buf = Vec::new();
        write_message(&mut buf, &Call::Entries).unwrap();
        let declared = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
        assert_eq!(declared, buf.len() - 4, "header counts the payload bytes");
    }

    #[test]
    fn an_oversized_length_header_is_rejected_before_allocating() {
        // A frame claiming > MAX_FRAME bytes must error, not try to allocate it.
        let mut framed = ((MAX_FRAME + 1) as u32).to_be_bytes().to_vec();
        framed.push(0); // a single body byte; read should fail on the length first
        let err = read_message::<_, Call>(&mut std::io::Cursor::new(framed)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_hello_round_trips_and_names_its_version() {
        let hello = Hello {
            version: PROTOCOL_VERSION,
            mode: HelloMode::Alias,
        };
        let mut buf = Vec::new();
        write_hello(&mut buf, &hello).unwrap();
        let payload = read_frame(&mut std::io::Cursor::new(buf)).unwrap();
        assert_eq!(decode_hello(&payload), Some(hello));
    }

    /// The golden bytes: the hello layout is a PUBLIC contract (ikigai-python
    /// mirrors it byte-for-byte), so lock it against accidental drift.
    #[test]
    fn the_hello_payload_bytes_are_the_documented_layout() {
        let payload = encode_hello(&Hello {
            version: 6,
            mode: HelloMode::Alias,
        });
        assert_eq!(payload, b"IKWH\x00\x00\x00\x06\x01");
    }

    #[test]
    fn a_legacy_first_frame_is_not_a_hello() {
        // A ≤v5 client's first frame is a Call; the magic must not match it.
        let mut buf = Vec::new();
        write_message(&mut buf, &Call::Entries).unwrap();
        let payload = read_frame(&mut std::io::Cursor::new(buf)).unwrap();
        assert_eq!(decode_hello(&payload), None);
    }

    /// Trailing bytes are the extension mechanism: a future hello with more
    /// fields must decode on THIS reader, prefix-only.
    #[test]
    fn a_longer_future_hello_still_decodes() {
        let mut payload = encode_hello(&Hello {
            version: 9,
            mode: HelloMode::Verbatim,
        });
        payload.extend_from_slice(b"future-extension-bytes");
        let hello = decode_hello(&payload).expect("prefix decodes");
        assert_eq!(hello.version, 9);
        // An unknown future MODE byte falls back to verbatim, never errors.
        let mut odd = encode_hello(&Hello {
            version: 9,
            mode: HelloMode::Verbatim,
        });
        odd[8] = 7;
        assert_eq!(decode_hello(&odd).unwrap().mode, HelloMode::Verbatim);
    }

    #[test]
    fn the_alpn_id_tracks_the_protocol_version() {
        assert_eq!(alpn(), format!("ikigai/{PROTOCOL_VERSION}").into_bytes());
    }

    #[test]
    fn every_spoken_version_has_an_alpn_id_and_nothing_else_does() {
        for version in MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION {
            assert_eq!(version_of_alpn(&alpn_for(version)), Some(version));
        }
        assert_eq!(alpns().first(), Some(&alpn()), "newest first");
        assert_eq!(version_of_alpn(b"ikigai/6"), None);
        assert_eq!(version_of_alpn(b"ikigai/10"), Some(10));
        assert_eq!(version_of_alpn(b"ikigai/12"), None);
        assert_eq!(version_of_alpn(b"ikigai/0"), None);
        assert_eq!(version_of_alpn(b"ikigai/+8"), None);
        assert_eq!(version_of_alpn(b"h3"), None);
        assert_eq!(version_of_alpn(b""), None);
    }

    /// The v8 reference vector, pinned byte-exact beside the Denied one: the same
    /// bytes are pinned in ikigai-python and ikigai-deno.
    #[test]
    fn conflict_is_wire_variant_8_and_encodes_as_05_08_01_78() {
        let bytes = encode(&Reply::ErrorTyped(WireError::Conflict("x".into()))).unwrap();
        assert_eq!(bytes, [0x05, 0x08, 0x01, 0x78]);
        assert_eq!(
            decode::<Reply>(&[0x05, 0x08, 0x01, 0x78]).unwrap(),
            Reply::ErrorTyped(WireError::Conflict("x".into()))
        );
    }

    /// What a v7 peer receives for a Conflict is EXACTLY what a v7 server sent for
    /// the same core error: `Endpoint(Display)`, which is `05 03 0b "conflict: x"`.
    #[test]
    fn a_conflict_is_downgraded_byte_identically_for_a_v7_peer() {
        let error = ikigai_core::Error::Conflict("x".into());
        let for_v7 = Reply::ErrorTyped(WireError::from(&error)).for_peer(7);
        let v7_would_send = Reply::ErrorTyped(WireError::Endpoint(error.to_string()));
        assert_eq!(for_v7, v7_would_send);
        let mut expected = vec![0x05, 0x03, 0x0b];
        expected.extend_from_slice(b"conflict: x");
        assert_eq!(encode(&for_v7).unwrap(), expected);
        // A v8 peer gets it typed, and every other reply passes through for either.
        assert_eq!(
            Reply::ErrorTyped(WireError::from(&error)).for_peer(8),
            Reply::ErrorTyped(WireError::Conflict("x".into()))
        );
        for version in [7, 8, 9] {
            assert_eq!(Reply::Cached(true).for_peer(version), Reply::Cached(true));
            assert_eq!(
                Reply::ErrorTyped(WireError::Denied("x".into())).for_peer(version),
                Reply::ErrorTyped(WireError::Denied("x".into()))
            );
        }
    }

    /// The five v9 core errors, as ikigai-vocab's `failure_class_vectors.json` states them:
    /// the error, its wire tag, and the display a v8 peer receives inside `Endpoint`.
    fn failure_class_cases() -> Vec<(ikigai_core::Error, u8, &'static str)> {
        use ikigai_core::Error as E;
        use std::time::Duration;
        vec![
            (
                E::DepthExceeded {
                    depth: 65,
                    target: Iri::parse("urn:x:self").unwrap(),
                },
                9,
                "nesting budget exceeded: sub-request for urn:x:self would run at depth 65",
            ),
            (
                E::RetryAfter {
                    delay: Some(Duration::from_secs(30)),
                    detail: "rate-limited: 5 requests per minute".into(),
                },
                10,
                "retry after 30000 ms: rate-limited: 5 requests per minute",
            ),
            (
                E::RetryAfter {
                    delay: None,
                    detail: "not now".into(),
                },
                10,
                "retry later: not now",
            ),
            (
                E::OverBudget {
                    detail: "the query ran past its 5000 ms budget".into(),
                },
                11,
                "over budget: the query ran past its 5000 ms budget",
            ),
            (
                E::Refused("api.example.com answered 401".into()),
                12,
                "refused: api.example.com answered 401",
            ),
            (
                E::Unsupported {
                    verb: Some(Verb::Sink),
                    detail: "the log is append-only".into(),
                },
                13,
                "unsupported: the log is append-only",
            ),
            (
                E::Unsupported {
                    verb: None,
                    detail: "the host configured no clock".into(),
                },
                13,
                "unsupported: the host configured no clock",
            ),
        ]
    }

    /// The v9 reference vectors, byte-exact, the same bytes ikigai-python and ikigai-deno
    /// pin: `Reply::ErrorTyped` is `05`, then the variant, then its fields in order.
    #[test]
    fn the_failure_classes_are_wire_variants_9_to_13_with_pinned_bytes() {
        let vectors: Vec<(WireError, Vec<u8>)> = vec![
            (
                WireError::DepthExceeded {
                    depth: 65,
                    target: "urn:x".into(),
                },
                vec![0x05, 0x09, 0x41, 0x05, b'u', b'r', b'n', b':', b'x'],
            ),
            (
                WireError::RetryAfter {
                    delay_ms: Some(30_000),
                    detail: "x".into(),
                },
                // 30000 as a varint is b0 ea 01.
                vec![0x05, 0x0a, 0x01, 0xb0, 0xea, 0x01, 0x01, 0x78],
            ),
            (
                WireError::RetryAfter {
                    delay_ms: None,
                    detail: "x".into(),
                },
                vec![0x05, 0x0a, 0x00, 0x01, 0x78],
            ),
            (
                WireError::OverBudget("x".into()),
                vec![0x05, 0x0b, 0x01, 0x78],
            ),
            (WireError::Refused("x".into()), vec![0x05, 0x0c, 0x01, 0x78]),
            (
                WireError::Unsupported {
                    verb: Some(Verb::Sink),
                    detail: "x".into(),
                },
                // The verb is its postcard variant index: Sink is 1.
                vec![0x05, 0x0d, 0x01, 0x01, 0x01, 0x78],
            ),
            (
                WireError::Unsupported {
                    verb: None,
                    detail: "x".into(),
                },
                vec![0x05, 0x0d, 0x00, 0x01, 0x78],
            ),
        ];
        for (error, bytes) in vectors {
            let reply = Reply::ErrorTyped(error.clone());
            assert_eq!(encode(&reply).unwrap(), bytes, "{error:?}");
            assert_eq!(decode::<Reply>(&bytes).unwrap(), reply, "{error:?}");
        }
        for (error, tag, _) in failure_class_cases() {
            let bytes = encode(&Reply::ErrorTyped(WireError::from(&error))).unwrap();
            assert_eq!(bytes[1], tag, "{error:?} is wire variant {tag}");
        }
    }

    /// What a v7 or v8 peer receives for a v9 error is EXACTLY what a v8 server sends for
    /// the same core error: `Endpoint(Display)`, the fallback its `From<&Error>` took.
    #[test]
    fn a_failure_class_is_downgraded_byte_identically_for_a_v8_peer() {
        for (error, _, display) in failure_class_cases() {
            let v8_would_send = Reply::ErrorTyped(WireError::Endpoint(display.to_string()));
            let expected = encode(&v8_would_send).unwrap();
            for peer in [7, 8] {
                let for_peer = Reply::ErrorTyped(WireError::from(&error)).for_peer(peer);
                assert_eq!(for_peer, v8_would_send, "{error:?} for a v{peer} peer");
                assert_eq!(
                    encode(&for_peer).unwrap(),
                    expected,
                    "{error:?} for v{peer}"
                );
            }
            // A v9 peer gets it typed.
            let typed = Reply::ErrorTyped(WireError::from(&error)).for_peer(9);
            assert_eq!(
                typed,
                Reply::ErrorTyped(WireError::from(&error)),
                "{error:?}"
            );
            // And the display a v8 peer sees is the one the shared vectors state.
            assert_eq!(error.to_string(), display);
        }
    }

    /// A v9 client never RECONSTRUCTS a typed error from a v8 server's text.
    #[test]
    fn a_v8_failure_class_message_stays_an_untyped_endpoint_error() {
        for (_, _, display) in failure_class_cases() {
            let rebuilt: ikigai_core::Error = WireError::Endpoint(display.to_string()).into();
            assert!(
                matches!(rebuilt, ikigai_core::Error::Endpoint(_)),
                "{rebuilt:?}"
            );
        }
    }

    /// The class survives the wire, and so does the delay in whole milliseconds.
    #[test]
    fn a_failure_class_and_its_delay_survive_the_wire() {
        for (error, _, _) in failure_class_cases() {
            let rebuilt: ikigai_core::Error = WireError::from(&error).into();
            assert_eq!(rebuilt.class(), error.class(), "{error:?}");
            assert_eq!(rebuilt.kind(), error.kind(), "{error:?}");
            assert_eq!(
                rebuilt.retry_after_millis(),
                error.retry_after_millis(),
                "{error:?}"
            );
            assert_eq!(rebuilt.to_string(), error.to_string(), "{error:?}");
        }
        // A sub-millisecond delay rounds UP on the wire, so it is not read as expired.
        let short = ikigai_core::Error::RetryAfter {
            delay: Some(std::time::Duration::from_micros(1_200)),
            detail: "held off".into(),
        };
        assert_eq!(
            WireError::from(&short),
            WireError::RetryAfter {
                delay_ms: Some(2),
                detail: "held off".into()
            }
        );
    }

    /// `IssueWith` is `Call` variant 5, and its three optional fields encode in order:
    /// the trace context, the retries left, the time left in ms.
    #[test]
    fn issue_with_encodes_its_three_optional_fields_in_order() {
        let none = IssueWith::default();
        assert_eq!(encode(&none).unwrap(), [0x00, 0x00, 0x00]);
        assert!(!none.carries_context());
        let plain = IssueWith {
            trace: None,
            retries: Some(2),
            time_left_ms: Some(1_500),
        };
        assert_eq!(
            encode(&plain).unwrap(),
            [0x00, 0x01, 0x02, 0x01, 0xdc, 0x0b]
        );
        assert!(plain.carries_context());
        let traced = IssueWith {
            trace: Some(TraceContext {
                trace_id: 7,
                parent_span: None,
            }),
            retries: Some(2),
            time_left_ms: Some(1_500),
        };
        assert_eq!(
            encode(&traced).unwrap(),
            [0x01, 0x07, 0x00, 0x01, 0x02, 0x01, 0xdc, 0x0b]
        );
        // On the call it sits after the request and the capability, where IssueTraced's
        // TraceContext sits; the call's own discriminant is 5.
        let call = Call::IssueWith(request(), Capability::root(), plain);
        let bytes = encode(&call).unwrap();
        assert_eq!(bytes[0], 5, "Call::IssueWith is variant 5");
        assert!(
            bytes.ends_with(&[0x00, 0x01, 0x02, 0x01, 0xdc, 0x0b]),
            "{bytes:?}"
        );
        assert_eq!(decode::<Call>(&bytes).unwrap(), call);
        // The prefix is exactly an IssueAs's payload with the discriminant changed.
        let as_bytes = encode(&Call::IssueAs(request(), Capability::root())).unwrap();
        assert_eq!(&bytes[1..bytes.len() - 6], &as_bytes[1..]);
    }

    /// A v8 client's decoder never RECONSTRUCTS a typed Conflict from a v7
    /// server's text: guessing a type from a message prefix is not typing.
    #[test]
    fn a_v7_conflict_message_stays_an_untyped_endpoint_error() {
        let rebuilt: ikigai_core::Error = WireError::Endpoint("conflict: x".into()).into();
        assert!(
            matches!(rebuilt, ikigai_core::Error::Endpoint(_)),
            "{rebuilt:?}"
        );
    }

    #[test]
    fn a_conflict_is_permanent_across_the_wire() {
        let rebuilt: ikigai_core::Error = WireError::Conflict("x".into()).into();
        assert!(matches!(rebuilt, ikigai_core::Error::Conflict(_)));
        assert!(!rebuilt.is_transient(), "a Retry overlay must not retry it");
    }

    /// Every taxonomy variant crosses and comes back as the SAME core variant,
    /// with transience preserved — the property the reliability overlays and
    /// the HTTP faces depend on.
    #[test]
    fn typed_errors_round_trip_with_taxonomy_intact() {
        use ikigai_core::Error as E;
        let cases: Vec<ikigai_core::Error> = vec![
            E::Unresolved(Iri::parse("urn:x:y").unwrap()),
            E::MissingArgument("in".into()),
            E::InvalidArgument {
                name: "n".into(),
                detail: "not a number".into(),
            },
            E::Endpoint("boom".into()),
            E::Denied("needs urn:cap:x".into()),
            E::NotFound("no such row".into()),
            E::Timeout("5s elapsed".into()),
            E::Unavailable("connection refused".into()),
            E::Conflict("1,1 is taken".into()),
        ];
        let cases: Vec<ikigai_core::Error> = cases
            .into_iter()
            .chain(failure_class_cases().into_iter().map(|(error, _, _)| error))
            .collect();
        for original in cases {
            let mut buf = Vec::new();
            write_message(&mut buf, &Reply::ErrorTyped(WireError::from(&original))).unwrap();
            let got: Reply = read_message(&mut std::io::Cursor::new(buf)).unwrap();
            let Reply::ErrorTyped(wire_error) = got else {
                panic!("expected ErrorTyped");
            };
            let rebuilt: ikigai_core::Error = wire_error.into();
            assert_eq!(
                rebuilt.is_transient(),
                original.is_transient(),
                "transience must survive the wire: {original:?}"
            );
            assert_eq!(
                std::mem::discriminant(&rebuilt),
                std::mem::discriminant(&original),
                "variant must survive the wire: {original:?}"
            );
            assert_eq!(
                rebuilt.class(),
                original.class(),
                "the class must survive the wire: {original:?}"
            );
        }
    }

    /// ErrorTyped's postcard discriminant is part of the public ABI — lock it.
    #[test]
    fn error_typed_wire_discriminant_is_five() {
        let bytes = encode(&Reply::ErrorTyped(WireError::Endpoint("x".into()))).unwrap();
        assert_eq!(bytes[0], 5, "Reply::ErrorTyped is variant 5");
        let inner = encode(&Reply::ErrorTyped(WireError::Denied("x".into()))).unwrap();
        assert_eq!(inner[1], 4, "WireError::Denied is variant 4");
    }

    #[test]
    fn a_truncated_frame_errors() {
        let mut buf = Vec::new();
        write_message(&mut buf, &Call::Entries).unwrap();
        buf.truncate(buf.len() - 1); // lose the last payload byte
        let err = read_message::<_, Call>(&mut std::io::Cursor::new(buf)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
