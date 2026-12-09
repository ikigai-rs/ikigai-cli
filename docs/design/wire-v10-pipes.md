# Wire v10 pipes across a connection

Ledger #4833. Design only. The full path crosses the published `ikigai-resolve`
boundary, so this change leaves the CLI, wire protocol, versions, and runtime output alone.

## What happens today

| Call path | Where bytes are collected | Proposed v10 path and older-peer fallback |
|---|---|---|
| `source A` ends the line | `ikigai-engine` uses `run_repr_for` and `Resolver::issue_as_async_in`, not a body hook. The server resolves a collected answer, fits it to one frame, and the client decodes it for rendering. | Leave it collected. Enabling a network stream only to retain the entire answer for display adds no bounded-memory path. |
| `source A \| sink B` over a direct connection | `issue_stage_for` asks for a body via `issue_body_attached_in`. Both transports inherit its collected default. If the answer fits, the engine receives `Body::Bytes` and sends the next stage its bytes by value. If handed a live body instead, the final Sink uses `issue_attached_in`, whose default collects the attachment before issuing the request. | Override both pipe hooks. Stream the first response as an owned, demand-driven body. Send that body as the named `content` upload and collect only the Sink's final answer under a bound. If negotiation picks v7–v9, keep the old methods and limits, including the old inline-attachment behavior and refusal. Choose before polling the body. |
| A mounted Source read through a host | `ForwardingEndpoint::invoke_body` already calls `issue_body_as_in_run` with the caller's capability and run. IPC inherits the collected default. QUIC explicitly wraps its collected async answer as a body. A lazy CLI mount also inherits the collected default instead of delegating the body hook. The core kernel calls `invoke_body` internally even for a byte consumer, then collects under its run budget. | For a downstream body consumer and a non-replayable forward, delegate the hook through the wrapper and stream it on the v10 outbound leg. Keep the collected path if the next peer is older, the consumer needs bytes, or trace/retry policy requires it. In a chain of hosts, each leg must qualify separately. |
| A mounted Sink (or another mounted stage with a body argument) | Before either transport hook runs, `ForwardingEndpoint::wire_request` collects locally held content and references into inline arguments. In the published resolver this happens even for the body-answer hook. | Let the forwarding endpoint pass an eligible local body separately from the request, with its name, caller, and run intact. A local ID or reference must never be sent as a name for the peer to resolve. Collect as today if the peer is older or the request cannot be represented as one live upload. |

These are the paths in the locked engine and resolver 0.8.0. The CLI's
`TerminalResolver` already delegates both pipe hooks. The engine also has a
by-reference shortcut for eligible incremental Source-to-Source pipes. That
shortcut isn't the Source-to-Sink path here.

## Reproduction

On base `abcdd07d298bb63804d5e23f082662f2ab1275a0`, the IPC and QUIC
`*_stream_rss` examples' `plain` mode negotiated with the current doors and
refused a lazy 100 MiB source. To exercise the exact pipe boundary, temporary
variants of each example used the same fixture and root capability, empty scope,
and no incoming provenance:

- `block_on(client.issue_body_attached_in(source_request, &cap, None,
  Default::default(), None))` returned typed `OverBudget` on both. The
  answer size was 104857600 bytes and the frame bound was 67108864 bytes.
  The probe asserted the variant and the frame bound.
- `block_on(client.issue_attached_in(sink_request, &cap, None,
  Default::default(), Some(("content".into(), body))))` with a separate
  100 MiB one-shot producer in 256 KiB chunks returned typed `OverBudget`
  on both at the 67108864-byte collection bound. This independently exercises
  the upload side, which a failed Source cannot reach in an actual pipe.
- The examples' existing `upload` mode delivered 104857600 bytes to the
  counting Sink on both transports. Their existing `streamed` mode consumed
  a 104857600-byte download on both. Neither mode proves a CLI pipe works.

For context, one `/usr/bin/time -l` run per mode on macOS 27.2.1 arm64 using
debug examples reported the following peak resident sizes. The examples put
client and server in the **same process**. These are transport baselines, not
client-only measurements or a before/after CLI result. The `collected` mode
drains a v10 download into a buffer so it can measure the same body size.
The legacy plain path refuses that size and cannot provide a successful
same-size comparison.

| Transport | Streamed to a discard sink, bytes | Collected in memory, bytes |
|---|---:|---:|
| IPC | 5,996,544 | 112,984,064 |
| QUIC | 17,530,880 | 126,320,640 |

## Where streaming stops

- Keep ordinary terminal answers, cacheable values that need to be stored whole,
  fork inputs, map inputs, and other byte-oriented paths on their existing
  collected methods. Never promote a received one-shot stream to a cacheable
  value. A v10 call with an upload normally replies with a streamed envelope
  even for a small final receipt. When the consumer needs bytes, collect that
  receipt under a bound. Do not route unrelated byte-only calls through v10
  HEAD just to get it back as chunks.
- Keep calls that can be retried or failed over on the collected path. This
  includes governed CLI connects and mounts unless the applicable policy can
  explicitly rule out replay. A nonzero shared retry pool is not itself a
  declaration that this specific call can be resent. Healing an IPC connection
  before a head can reach the peer is different from replaying after dispatch.
  Never switch modes or resubmit after a body starts.
- Keep traced calls on the existing collected-answer path, including traced
  forwarding and its remote subtree. The current v10 handlers intentionally
  return `ResolvedTraced` in one frame. Do not suppress tracing to enable
  streaming. Carry the caller's capability, apply the existing admission and
  capability clamps, and carry the v9 run budget/deadline fields on v10 calls
  as on collected forwarding. Do not silently drop a nonempty local scope.
- Stream an upload only to a stage that declares the argument as a body
  reader and on a server execution path that can consume it incrementally.
  A by-value endpoint still needs bytes, and QUIC's single-worker fallback
  already collects. Existing door and run bounds still apply to collection
  and retained data. Keep metadata, probes, reference settlement to byte
  inputs, and calls with multiple live arguments collected. A v10 call
  carries only one named upload.

## Choices for the hub

1. Extend the published `ikigai-resolve::Resolver` contract for forwarding
   with a named attachment **and** a `RunContext`. The body-in-run method
   carries the run but has no upload slot. The attached methods carry one
   body but cannot carry the forwarded run's deadline and retry budget.
   Prefer an additive entry point with an opt-in and an unchanged collected
   default. It must distinguish a consumer that can read a body from one
   asking for bytes and preserve explicit authorization to consume a one-shot
   input. Update `ForwardingEndpoint` in the same release to use it before
   `wire_request` collects the selected argument. Retain settlement under
   the local caller's capability, duplicate-argument checks and collected
   forwarding for ineligible cases. Resolve the replay decision at the
   policy boundary rather than attempting to infer it from the verb alone.
   For mounted replies, propagate the caller's body-versus-bytes intent to
   the forwarding endpoint as well. Core 0.5.7 calls `invoke_body` inside
   its common answer path, so entering that method does not on its own
   prove a downstream streaming consumer. If there is no suitable
   invocation signal, add one in core or keep that path collected.
2. The direct CLI pipe already has the attached hooks and could be built
   independently if the hub chooses to split the work. Make the reply reader
   owned and `Send` for core's `Body`. IPC's current reader holds a
   resolver-borrowed mutex guard through END. It cannot be used as the upload
   producer for a second call on that sequential connection. Give a pipe
   two independently admitted connections with the same destination, hello
   mode, peer identity expectations and caller authority, or change IPC
   multiplexing in a later wire version. Prefer two connections for v10.
   QUIC can use independent streams, but its reader also borrows the
   resolver. Give it owned transport state and make nested upload/download
   progress without blocking the runtime that drives either stream. Use
   bounded, demand-driven handoffs where blocking I/O needs a worker.
3. Translate typed ABORT/transport failures at the body boundary. Turn an
   upstream read failure into an upload ABORT and cancel both legs on
   drop or refusal. Do not surface a Sink receipt as success without a
   complete upload and a valid reply END (or a complete collected reply).
   A Sink that makes side effects as it reads must handle staging or rollback
   itself. The transport cannot promise to undo those writes.
4. In the implementation PR, test the actual CLI with at least 80 MiB both
   down and up on each transport, and measure client peak RSS with the
   server in a separate process. Compare with a forced collection of the
   same-size body and observe the legacy frame refusal separately. Test
   v9 client/new server and new client/v9 server, including the typed
   refusal, and keep existing v7/v8 downgrade coverage. Exercise typed
   failures after chunks in both directions, a Sink that cannot report
   success on a broken input, and an attempt counter that proves no
   replay. Cover capability clamping and run limits across a forwarded
   hop, and show that traced and governed calls still use their existing
   paths. Leave the wire refusal sentence unchanged.
