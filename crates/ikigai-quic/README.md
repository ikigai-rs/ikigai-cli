# ikigai-quic

The **QUIC transport** for [ikigai](https://crates.io/crates/ikigai-core): a
`Resolver` over QUIC (TLS 1.3), so the `ikigai` REPL can drive a kernel across the
**network** the same way [ikigai-ipc](https://crates.io/crates/ikigai-ipc) drives
one across a local socket. It implements the
[ikigai-resolve](https://crates.io/crates/ikigai-resolve) `Resolver` seam and
carries the [ikigai-wire](https://crates.io/crates/ikigai-wire) `Call`/`Reply`
protocol — one bidirectional QUIC stream per call, the stream boundary framing the
message.

```rust
let id = ikigai_quic::generate();                 // a self-signed Identity

// server — minting a per-connection Session from the authenticated client cert
ikigai_quic::serve(kernel, addr, &id, &[client_cert_pem], minter)?;

// client — a QuicResolver the engine drives like any other Resolver
let resolver = ikigai_quic::connect(addr, &id, &server_cert_pem)?;
```

## Trust: mutual certificate pinning, no CA

Each side is configured with its own self-signed identity (`generate`) and the
**exact peer certificate** it will accept — the client pins the server's cert, and
the server requires and pins the client's. A wrong pin fails the handshake. The
subject name is cosmetic; only the certificate identity is pinned (signature
checking is delegated to the `aws-lc-rs` crypto provider).

`generate()` writes an ECDSA P-256 key, as it always has. `generate_with(KeyAlgorithm)`
chooses the key: `KeyAlgorithm::EcdsaP256` (the default) or `KeyAlgorithm::EcdsaP384`
(ECDSA over SHA-384, for a policy that asks for the CNSA classical suite). `KeyAlgorithm`
parses from and displays as `ecdsa-p256` / `ecdsa-p384`, and is `#[non_exhaustive]` so a
post-quantum signature can join it later. A door and a client of either key connect in any
pairing, and the fingerprint a door enrolls (`fingerprint_of_pem`) is the SHA-256 of the
certificate's DER whatever the key.

```rust
let id = ikigai_quic::generate_with(ikigai_quic::KeyAlgorithm::EcdsaP384);
```

## Capability- and tenant-on-the-wire

The mTLS handshake authenticates *which* client cert connected, so `serve` mints a
per-connection `Session` from it:

- **`capability`** bounds every call on the connection; a carried `IssueAs`
  capability is clamped to the session (a peer can only narrow its own authority,
  never widen past the authenticated principal).
- The client CARRIES the caller's capability on every resolution (`IssueAs`, or
  `IssueTraced` when tracing), so the server answers at the NARROWER of the
  connection's session and the caller's own authority — a `cap`-narrowed `--connect`
  session, or a mount forwarding an agent's attenuated grant, stays narrowed across
  the hop. A root caller clamps to the session, exactly as an uncarried call did.
  Every v7+ server has answered `IssueAs` this way since wire v2.
- A client built `with_principal_shed(true)` (a mount's `--shed-principal`, ledger #4554;
  off by default) sends `shed_principal(carried)` instead: the carried grants without the
  principal scope, so the frame names no caller. ONLY for a server whose session is SCOPED:
  its clamp keeps the session's principal and drops a carried one, so the answer is the same.
  Under a ROOT session the clamp returns the carried capability principal included, so the
  carried name is the attribution, and shed it is gone: the request names nobody.
- **`file_segment`** transparently roots the connection's `urn:file:` namespace at
  `<segment>/…`, so each tenant addresses files as if its segment were the root and
  never sees another's.
- **`principal`** names WHO the connection is from (an IRI the minter derives from the
  certificate), and is never authority. The door stamps it on every request of the
  connection as the inline argument `principal` (`PRINCIPAL_ARG`), on every verb,
  replacing anything the client sent under that name; `None` stamps nothing and still
  removes a client's. It reaches the endpoint whatever capability the client carries,
  which a name hidden inside the session capability does not: the clamp intersects it
  away under a narrower carried capability (ledger #879). ⚠ Since an argument is part of
  the cache key, two clients reading one resource under one capability no longer share a
  cached answer.

## Two deadlines: patience for work, a bound for self-description

`DEFAULT_IDLE_TIMEOUT` is **five minutes**, because what it bounds is a call's SILENCE and
a resolution is silent while it works — a 70B model loads ~40GB before its first token,
and a bound that cannot tell *hung* from *busy* reports the wrong thing confidently. It is
the default per-call deadline (`with_call_timeout`), and a server's idle timeout.

**The client pings** (since cli 0.1.56, ledger #1359). Its connection runs under
`LIVENESS_TIMEOUT` (**15s**) with a PING every `KEEP_ALIVE_INTERVAL` (**5s**) of quiet, so a
peer that vanishes without closing (power, network) is found in seconds by both ends rather
than at the five-minute bound, while a live peer working on a long call keeps the
connection up and the call keeps its full deadline. QUIC negotiates the smaller of the two
idle timeouts, so the client's bound governs the server too. The SERVER does not ping: a
client older than 0.1.55 has no call deadline, and a pinging server whose kernel wedged
would hold it for ever, so such a client keeps the idle bound it always had. And a door
runs each resolution off its runtime worker (`block_in_place`), because a blocked worker
froze the connection's driver and its acknowledgments with it; ⚠ so a client that pings,
against a door older than 0.1.56, can lose a call silent for longer than 15s. Upgrade doors
before their clients.

Nothing is ever working during a **self-description**, so those calls run under
`DEFAULT_DESCRIBE_TIMEOUT` (**30s**, `describe.timeout` in the config home) instead: a
`Call::Entries`, and a `Meta` issue — the one `MountedRemote`'s forwarding endpoint
sends to read a peer's contract. Without that split, one silent peer took out
`urn:kernel:catalog` and `urn:kernel:actions` for every kernel that could reach it,
and the manifold is the resource an agent must read before it can do anything at all.

⚠ Enumeration is **transitive**, so the bound is per hop and per-hop bounds do not
compose: three kernels deep, the outer hop cuts off at exactly the moment the inner hop
would have answered with its own degraded catalog. A deep federation raises
`describe.timeout` at the outermost kernel. Carrying a decrementing *budget* on the wire
is the real answer and is a protocol change. Until then the `ikigai` binary orders the
common two-hop case by role: a process that SERVES a door gives its own mounts two thirds of
`describe.timeout` (20 s by default), so when a client asks a host about a silent peer, the
host's deadline fires inside the client's and its answer names the peer
(`the peer at quic://… did not describe itself within 20s`) instead of the client blaming
the host (ledger #1288).

## Draining a door

A process that stops ends every call in flight, and a client whose write fails with a
transport error cannot tell whether it applied. A host that means to stop or restart serves
through `serve_draining_on` with a `Drain`, and calls `drain.trigger(cap)` once:

```rust
let drain = ikigai_quic::Drain::new();
// hand a clone to whatever notices the shutdown signal, then:
let served = ikigai_quic::serve_draining_on(kernel, socket, &id, admission, minter, idle, None, &drain)?;
// `Served::Drained { cut_off: 0 }` is a clean drain; `Err` is a door that failed.
```

Triggering sends every live connection down the path a connection past its age bound takes:
calls in progress finish and their replies are delivered, a new call is turned away unread
(its stream reset under code 3), and the connection closes. A handshake that arrives is
ignored rather than refused, so the client retransmits and connects to the next process on
the port. The serve function returns once its connections have closed or `cap` has passed;
a connection still working at the cap is closed, and counted in `cut_off`.

A client treats a stream reset under code 3 as a call that never ran, so a turned-away Sink
or Delete is sent again on a new connection. Any other lost reply stays the caller's to
decide, as before. The streamed form (`issue_streamed`) does not re-send; a call turned away
there fails as a transient. ⚠ The re-send's redial is bounded by the five-second connect
timeout, so a next process that takes longer surfaces as a transient error.

## Build

Native only, opt-in behind the CLI's `quic` feature. Built on **quinn + rustls +
rcgen + tokio**, all on the **`aws-lc-rs`** crypto provider (ledger #2014). Every door
offers the **X25519MLKEM768** post-quantum hybrid key exchange first and still accepts a
peer that offers only classical X25519. aws-lc-sys builds with the `cc` crate and the
platform C compiler: no cmake, and no nasm on Windows (prebuilt objects). The async stack is hidden behind the synchronous
`Resolver`, just as the embedded kernel hides its executor.

## License

MIT OR Apache-2.0.
