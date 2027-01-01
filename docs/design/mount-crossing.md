# What crosses a mount next: the path a request took, the owner's changes, and the context

**Status:** design note, 2026-12-31 (ledger #5570), second round, with section 7 added (ledger #5618). The
owner accepted all fifteen decisions in section 8 on 2026-12-31, as recommended. Nothing here is
built yet; section 9 lists the build items.

**Checked against.** This repository's `main` at `f985206` (ikigai 0.8.2, wire v11). Its lock
holds ikigai-core 0.5.7, ikigai-resolve 0.8.1 and ikigai-engine 0.8.1. The note was also checked
against ikigai-core `main` at `2469829` (workspace 0.5.20; 0.5.19 is the published release) and
ikigai-engine `main` at `a82c722` (0.8.3). Each claim about core or the engine below names the
file it comes from on those `main` branches. Where `main` and this repository's lock differ on a
point the note relies on, the note says so. On the points used here they did not differ.

**Why now.** ikigai-hearth routes for other hosts: many hosts mount one router, and the router
mounts them. That makes three gaps ordinary:

1. **A loop hangs.** Nothing that bounds a request inside one kernel crosses a mount. Core's
   depth budget (`Kernel::with_max_depth`, default 64) is per kernel and starts again at 0 on
   every host (ledger #1666).
2. **A mounted answer is never cached on the mounting host.** The owner's changes do not cross
   the mount, so every mounted read is `uncacheable` with the reason `mounted` (ikigai-resolve
   `as_held_here`). Ledger #1569 decided on 2026-10-15 that changes should cross, and #4113 is
   the build. In a chain of hosts, each host must also pass the changes on.

3. **A context is dropped at a mount.** A request that runs as of an instant, or in any other
   context, reaches the peer without it, and the answer does not say so (7.1).

Read with: ikigai-core `docs/design/push.md` (the delivered-answer record, its four-step
handshake, and "Decisions", where the host owns the record), `docs/design/events-and-resources.md`
section 9 item 2 (a peer's cuts cross a mount), `docs/design/immutable-mounted-answers.md` (pins
and peer epochs); in this repository `docs/mount-over-wire-design.md`,
`docs/wire-hello-design.md` and `crates/ikigai-wire/src/lib.rs` (the `PROTOCOL_VERSION`
history).

---

## 1. The loop, reproduced on main

### 1.1 Two hosts, each overriding one prefix to the other

Two hosts, each serving a Unix socket and each overriding `urn:shared:` to the other. The hosts
use `--pending` because neither can dial its peer before the peer is up. Run in a directory with
mode 0700, because `serve` refuses a socket in a directory that others can write.

```sh
cargo build -p ikigai-cli --bin ikigai          # "ikigai 0.8.2"
B=$PWD/target/debug/ikigai
D=$(mktemp -d) && chmod 0700 "$D" && mkdir "$D/a" "$D/b" "$D/home" && cd "$D"
export HOME=$D/home
$B --config-home $D/a serve $D/a.sock --override urn:shared:=$D/b.sock --pending > a.log 2>&1 &
$B --config-home $D/b serve $D/b.sock --override urn:shared:=$D/a.sock --pending > b.log 2>&1 &
sleep 4
time timeout 120 $B --config-home $D/a --connect $D/a.sock -c "source urn:shared:x"
```

What happened (first round, 2026-12-31, Linux, debug build):

```
exit=124
elapsed 120.008084780
```

The client got **no answer and no error within 120 seconds**, and `timeout` killed it. Each host
logged the same pair of lines about the other (`secrets:` lines left out, paths shortened to
`$D`):

```
--- a.log
ikigai: mount   override urn:shared: -> $D/b.sock  [pending: dials on first use, Unavailable until the peer answers]
ikigai: the socket admits only this user, as the owner: root authority, no principal (a client-supplied one is removed)
ikigai: serving on $D/a.sock  (Ctrl-C to stop)
ikigai: $D/b.sock did not answer with a contract for `urn:shared:x` — it refused the Meta request: timeout: the peer at $D/b.sock did not describe itself within 20s. Its endpoints will present no actions and named arguments will not be routed to them. (A peer needs a Meta renderer and `ikigai-vocab` >= 0.1.47 to serve the JSON Meta face.)
ikigai: $D/b.sock did not answer with a contract for `urn:shared:x` — timeout: the peer at $D/b.sock did not describe itself within 20s. Its endpoints will present no actions and named arguments will not be routed to them. (A peer needs a Meta renderer and `ikigai-vocab` >= 0.1.47 to serve the JSON Meta face.)
--- b.log
(the same two lines, with a.sock for b.sock)
```

A second read (`source urn:shared:y`) on the same two hosts, with the client's limit raised to
400 s, ended at the client's own transport deadline (`ikigai_ipc::DEFAULT_TIMEOUT`, 300 s):

```
$ timeout 400 $B --config-home $D/a --connect $D/a.sock -c "source urn:shared:y"
error: timeout: the peer at $D/a.sock did not answer within 300s; the call was canceled (its connection is dropped)
exit=1 elapsed=303s
```

So the hang is not 20 s, as first reported. It lasts until a deadline on a socket wait runs
out: the client's own (300 s here), or a host's own on its forward (337 s in 1.3, E4).

### 1.2 What holds the loop: a lock, not a spin

The second round measured what the hosts do during the loop (the runs are in 1.3). Every 5 seconds through a 120-second loop, host A had 4 threads and 10 open
descriptors, host B had 3 threads and 9, and neither used any CPU time. **The ring is not
spinning. It is waiting.** The source shows why:

- `IpcResolver` (this repository, `crates/ikigai-ipc/src/lib.rs`, `round_trip_under`) holds
  **one** connection per mount under a mutex for the **whole round trip**, because the protocol
  is strict request/reply on one stream. A mount over a Unix socket therefore forwards one call
  at a time.
- Before forwarding a name, a `MountedRemote` describes it. ikigai-resolve's
  `ForwardingEndpoint::lookup` sends `Meta` with `issue_as`, **with no run** (no deadline, no
  path), under the describe deadline: `DEFAULT_DESCRIBE_TIMEOUT` (30 s), or two thirds of it,
  20 s, for a host that serves a door (`inner_describe_deadline` in
  `crates/ikigai-cli/src/main.rs`). The forward itself runs under `call.timeout` from the host
  config, or the socket's standing 300 s when that key is absent, as here.
- So A's request thread takes A's mount lock and sends `Meta urn:shared:x` to B. B's thread
  takes B's mount lock and sends it back to A. A's second thread then **waits for A's own mount
  lock**, which the first thread holds while it waits for B. Nothing moves until a holder's I/O
  deadline fires: 20 s for a describe, then 300 s (`DEFAULT_TIMEOUT`) for the forward itself.
- The run's deadline does not shorten that wait. `IpcResolver::issue_as_in_run` sends the run's
  time left to the peer (`IssueWith`), but it does not bound its own I/O or its lock wait by it.
  The run's time is checked only once a call holds the lock (`issue_as_under` passes no
  explicit deadline).

Over QUIC the shape differs, from the source, not measured here: `QuicResolver` opens one stream
per call with no lock across the round trip (`crates/ikigai-quic/src/lib.rs`, `attempt`), and a
door answers at most `MAX_CALLS_PER_CONNECTION` (16) calls at once on one connection, refusing
the next **at once** with `Unavailable`. A ring over QUIC therefore laps until one connection has
16 calls in flight, and the 17th refusal unwinds the stack. That is the "bound on forwards" of
section 4, already present at the QUIC door, as a per-connection bound.

**Which calls loop.** `Issue*` (any verb, `Meta` included), the describe `Meta` a mount sends
before forwarding, and `Entries`. The server answers `Entries` with `scoped_entries(kernel, …)`,
which walks `kernel.entries()`. That calls `MountedRemote::entries`, which forwards `Call::Entries`
to the peer, and so on round the ring. `IsCached` does **not** loop: the server answers it from
its own cache (`Resolver::is_cached` on the kernel), and a mounted answer is never in the cache.

### 1.3 Second-round measurements

Run on 2026-12-31 with the same binary (`ikigai 0.8.2`, debug build, Linux), each on a fresh
pair of hosts in a fresh 0700 directory unless it says otherwise. Paths are shortened to `$D`.

**A deadline sent with the request.** The CLI client sends no deadline, so a scratch client (not
in this repository) sent one: `ikigai_ipc::connect_with_timeout(a.sock, 400 s)`, then
`issue_as_in_run(Source urn:shared:e4, root, RunContext { retries: None, time_left: 10 s })`,
which goes as `IssueWith` with `time_left_ms: 10000`, exactly what a mount sends its peer.

```
== E4 fresh hosts: probe with 10000 ms time left (IssueWith), client transport limit 400 s
elapsed 336.728s
error: timeout: the peer at $D/b.sock did not answer within 300s; the call was canceled (its connection is dropped)
```

The answer came at **337 s, not 10 s**: after the describes, A's own forward to B ran out its
300 s socket deadline. Both logs show the same describe lines as in 1.1. An earlier run of
the same client on fresh hosts (E1) was stopped by `timeout 120` with no answer. A monitor
sampled both hosts every 5 s through it: A held 4 threads and 10 descriptors, B 3 and 9, and
neither used CPU time (`/proc/<pid>/stat` utime + stime stayed 0 ticks). A second 10 s-deadline
read on those same hosts (E2), started 20 s after E1's client was killed, got **no answer within
its 400 s limit**. E1's abandoned forwards were still holding the mounts.

**Another name through the same mount, during a loop.** Host A overrides `urn:shared:` to B;
B overrides only `urn:shared:loop:` back to A. So `urn:shared:loop:x` loops and
`urn:shared:honest` does not: B binds nothing there and should say so.

```
== E3a honest read alone: source urn:shared:honest
error: no endpoint resolved for urn:shared:honest
exit=1 wall=20.085239524
== E3b loop read started; honest read 5 s later
error: timeout: the peer at $D/a.sock did not answer within 300s; the call was canceled (its connection is dropped)
honest exit=1 wall=325.227575771 (started 5 s after the loop)
error: timeout: the peer at $D/a.sock did not answer within 300s; the call was canceled (its connection is dropped)
loop exit=1 wall=330.230908880
```

- **Alone, the honest read took 20 s**, though no name loops. A's log says why:
  `$D/b.sock did not answer an enumeration — timeout: the peer at $D/b.sock did not describe
  itself within 20s`, and B's log says the same of A. The listing loops whenever the mounts form
  a cycle, whatever their prefixes, because an `Entries` walks every mount (2.4).
- **During a loop on another name, the honest read failed after 325 s**, with the client's own
  timeout. It waited behind the loop for A's one connection to B (1.2). One looping name takes every name through that mount
  with it.

Not measured: a loop over QUIC (section 4 reads it from the source), and any bound this note
proposes, since none is built.

---

## 2. The path a request has taken

### 2.1 What identifies a host on the path

The identifier has two requirements:

- **It must not be forgeable into a denial of someone else's request.** A host that finds
  itself on the path refuses. If an outsider could put host H on the path of a request it does
  not originate, it could make H refuse a stranger's request.
- **It must not tell a peer about hosts it should not know.** In a hearth topology, host C may
  sit behind router R, and must not learn that the request began at host A.

Stable host ids (a certificate fingerprint, `urn:iki:host:…`, an instance `--name`) fail the
second requirement. They name the hosts to every hop downstream.

**Recommendation: an opaque per-request tag that only its own host can recognize.**

- The first host that forwards a request draws a **path nonce**: 128 random bits, fresh for
  each forwarded request (not for each connection).
- Each host keeps a **path key**: 256 random bits, drawn at start and held only in memory.
- A host's **tag** for a request is the first 16 bytes of an HMAC-SHA-256 under its path key
  over the nonce and the request's identity (section 2.4 defines the identity for each call).
- When a host forwards a request, it appends its own tag. When it receives a request, it checks
  whether its own tag for that nonce and identity is already there. If it is, the request has
  come back round: a loop.

Why this meets both requirements:

- **Not forgeable into someone else's denial.** To make H refuse, a forger must put H's tag
  for the *right nonce* on the path, which takes H's path key. The only parties that see a
  request's path are the hosts the request passes through. Each of them could already refuse
  it, so a tag gives them no power they lacked. A caller who fills in its own path can deny only
  its own request.
- **Tells a peer nothing.** A tag is a pseudorandom 16 bytes, different for every request and
  unlinkable across requests. A downstream host learns *how many* hosts the request passed,
  nothing else. The count is also bounded and visible in the depth (2.2). A path key that is
  lost at restart costs nothing: a request in flight across a restart is lost anyway.

**What a host on the path can do to it.** A host the request passes through can drop the tags
and the depth, reset the depth to 0, or forward the request with no path at all, and nothing
downstream can tell. The path protects against honest misconfiguration, not against a host on
it. Against such a host, only the bounds that need no cooperation hold: the per-caller,
per-request bound on forwards and the deadline in section 4. The same is true of an older peer
that drops the path because it cannot read it (section 4).

### 2.2 What is carried, and how it is bounded

**Both tags and a depth.** A forwarded call carries a `Via`:

```
Via { nonce: [u8; 16], tags: Vec<[u8; 16]>, depth: u32 }
```

- `tags` detects the loop **at once**, on the first repeat.
- `depth` is the nesting depth *across hosts*. The receiving host runs the request at
  `depth + 1`, not at 0, so the kernel's depth budget (64 by default) holds across the whole
  chain. This handles what tags cannot. One case is a ring that is not a loop on any one name
  but grows without end (a mount that rewrites `urn:a:x` to `urn:a:x:x` and so on). The other
  is a path that passes a host that dropped the tags (2.1, section 4).
- **A very large depth.** A caller can send any `u32`. The receiving server computes
  `depth.checked_add(1)`. When that overflows, or the result is past its kernel's budget, it
  refuses at once with `DepthExceeded { depth, target }` before the kernel resolves anything
  (`depth` saturated at `u32::MAX`). It never wraps to 0. A caller that sends a large depth can
  only refuse its own request. Core's own arithmetic must not wrap either: build item 4 tests a
  request started at `u32::MAX`.
- **Bounds.** At most 32 tags (`MAX_VIA_TAGS`). A request that would carry a 33rd is refused
  with `DepthExceeded`, because a path that long is nesting across hosts, not a loop.
  Carrying the tags costs at most 32 × 16 + 16 + 5 bytes. A decoder refuses a `Via` with more
  than 32 tags as a malformed call before it allocates, as `MAX_FRAME` does for frames.

### 2.3 Which calls carry it

| Call | Carries `Via`? | Why |
|---|---|---|
| `Issue*` (`IssueAs`, `IssueTraced`, `IssueWith`, a streamed call) | **Yes**, through `IssueIn` (6.3) | It forwards through mounts; `Meta` is a verb of it. |
| the describe `Meta` a mount sends before forwarding | **Yes** | It is an `Issue` of verb `Meta`. Listed apart because it is the call that hung in section 1, and because today it goes with **no run** (`ForwardingEndpoint::lookup` uses `issue_as`). It must carry the path and the run of the request it describes for. |
| `Entries` | **Yes**, through a new `EntriesIn(Via, Option<prefix>)` | The server's enumeration walks every mount and forwards. Its identity is defined in 2.4. |
| `IsCached` | **No** | It is answered from the local cache and never forwards. If a later change made it forward, it would take a `Via` then. |

A host that **originates** a request (a REPL, `-c`, a door, a face's client) sends an empty
path and depth 0. A host that **forwards** one always sends a path, including itself.

**Where the path lives inside a host.** The mount endpoint that forwards must read the path of
the request it is serving. Today nothing carries host data from a server's inbound call to an
endpoint's `Invocation`: `IssueContext` (core `run.rs`) holds retries, a deadline, pools and an
attachment, all typed and core's own, and `Invocation::with_depth` is crate-private. So the path
needs two additive core seams (build item 4): a starting depth, and an opaque path value that a
request carries and its sub-requests inherit unchanged.

### 2.4 The tag of each call, and what counts as a repeat

| Call | Identity in the tag | A repeat is |
|---|---|---|
| `IssueIn` (every verb) | `"issue"`, the nonce, `Request::id` of the request **as this host received it**, in its own names, and the names of its contexts (7.2) | the same nonce, the same `Request::id` and the same contexts, back at this host |
| `EntriesIn` | `"entries"`, the nonce and the names of its contexts. **No prefix**, because an alias mount re-prefixes at each hop and the same listing can arrive under another prefix | **any** `EntriesIn` with the same nonce and contexts, back at this host, whatever its prefix |

Why `Request::id` "as received": the host checks the incoming request against its own tag. It
computes both from the request in its own namespace, before its mount rewrites the target, so
the comparison never depends on how another host names the thing.

Why any repeat of a listing is a loop: a host answers one enumeration with every row it can
list. When the same enumeration (the same nonce) reaches it again, the rows it would add are
already in that enumeration, under the first visit. Today such a ring does not end at all. The
refused leg is not an error for the whole listing. The mount that sent it shows its existing
placeholder row (`"… is mounted from …, and that peer did not answer an enumeration: …"`,
ikigai-resolve), with the loop sentence (3.1) as the reason. The listing loses only the
duplicate rows.

**A prefix prunes the walk, not only the rows.** `EntriesIn(_, Some(prefix))` must skip every
local mount whose prefix cannot hold a row under `prefix`, before it forwards anything.
Filtering after `scoped_entries` would still walk every mount and forward to each, so a listing
that cannot loop would still loop. With pruning, two hosts that mount *disjoint* prefixes of each
other (A mounts B's `urn:b:`, B mounts A's `urn:a:`) do not loop at all, because each mount asks
only for its own prefix.

**The describe `Meta` and the forward are different requests.** A `Source urn:shared:x` that
comes back as the describe `Meta urn:shared:x` has another `Request::id`, so the first host does
not catch it. The next host that sees either request a second time does, one lap later. The
loop is still refused, at most one lap late.

---

## 3. The refusal

### 3.1 Which error, and is it cached

**The requirement.** With no trace, the person who asked reads two things. First, that the
request came back to a host it had already passed. Second, that a mount is the thing to fix.
Core's `DepthExceeded` holds only `depth` and `target` and prints
`nesting budget exceeded: sub-request for urn:shared:x would run at depth 2` (core `error.rs`,
`Display`). For a loop that is misleading: nothing was nested too deep. A trace note reaches only
a caller who asked for a trace. So the refusal must carry the sentence itself.

The cache facts below are core's, on `main` (`kernel.rs`, the failure store, and `endpoint.rs`,
`Invocation::record`):

- The kernel stores a failure only when an endpoint stated an expiry with
  `Invocation::failure_expires_at`. Even then it **never** stores `Denied`, `NotFound`,
  `Unresolved`, `DepthExceeded`, `OverBudget`, `Timeout` or `GaveUp`. It may store every other
  error until the stated time, capped by `Kernel::with_failure_ceiling`.
- A composite that **catches** a sub-request's error and answers with a fallback becomes
  uncacheable (`Expiry::Always`). The one exception is a failure the kernel stored: then the
  fallback lives exactly as long as that stored failure. A caught `DepthExceeded` also makes the
  composite unclean (ledger #4581).
- A `MountedRemote` never states a failure expiry (ikigai-resolve has no call to
  `failure_expires_at`), so the mount itself never stores a peer's refusal. A composite above the
  mount that **propagates** the refusal and states its own expiry is the case that decides.

| Option | Permanent? | Stored by a kernel? (after `failure_expires_at` too) | What a v7 to v11 peer receives | What a composite that catches it may cache | Does the person read "loop" and "fix a mount"? |
|---|---|---|---|---|---|
| **`DepthExceeded` as it is** | Yes (`Permanent`) | Never | v9 to v11: typed `DepthExceeded`. v7 and v8: `Endpoint("nesting budget exceeded: …")` | Nothing (`Always`, unclean) | **No.** No field holds a sentence, and its display says "nesting budget". |
| **`Conflict(sentence)`** | Yes (`Permanent`) | **Yes**, when a composite propagates it and states an expiry: the loop refusal would outlive a fix to the mount until that expiry | v8 to v11: typed. v7: `Endpoint("conflict: …")` | A fallback that lives as long as the stored failure, when one was stored; otherwise nothing | Partly. It says `conflict:`, a door answers 409, and "the state of the resource refuses it" is the wrong reading. |
| **`OverBudget(sentence)`** | Its own class: nobody retries it | Never | v9 to v11: typed. v7 and v8: `Endpoint("over budget: …")` | Nothing (`Always`) | Partly. The sentence crosses whole, after `over budget:`, and a door answers 422, which blames the input. |
| **`Endpoint(sentence)`** | `Unknown` | **Yes**, as for `Conflict` | Typed at every version | As for `Conflict` | Partly. It says `endpoint error:`. |
| **A new `Looped { target, hosts, through }`** | Yes (`Permanent`) | Never: added to the kernel's never-stored list beside `DepthExceeded` | v12: typed (`WireError` variant 15). v9 to v11: `OverBudget(sentence)`, so nobody retries it and no kernel stores it. v7 and v8: `Endpoint(sentence)`, which a v7 or v8 composite that states an expiry could store, as it can every error it receives today | Nothing (`Always`) | **Yes.** It has its own display and its own door status, 508 Loop Detected (RFC 5842). |

**Recommendation: the new class, `Error::Looped`.** It is the only option whose refusal says
what happened in its own words, is never stored anywhere a v9+ host runs, and keeps a precise
door status. It costs a core release (an additive variant: `Error` is `#[non_exhaustive]`) and
a wire variant in v12. Until v12 ships, the repeat cannot be seen anyway, because seeing it needs
the path. So the new class costs no time the loop fix would otherwise save.

The refusal's display (drafted here, not emitted anywhere yet):

> `loop: the request for urn:shared:x came back to a host it had already passed, 2 hosts
> later. A mount sends it round; change the mount urn:shared: on this host (to b.sock), or a
> mount on a host it leads to. Each mount stays as it is until you do.`

When the caller may not learn the mount (3.2), the clause in the middle reads `change a mount
on a host this request passed`. **A peer below v12 always gets that form.** It passes the sentence
to its own caller as it stands, so it cannot replace a mount named for it with its own (3.2), and
"this host" would be the wrong host. The sentence follows `ACCESSIBILITY.md`: whole words, no
meaning carried by a symbol alone, and the target and the mount in the sentence itself.

### 3.2 Naming the hosts it passed, where the caller may know them

Only the refusing host sees the repeat, and it knows only its own tag. So the names are filled
in **on the way back**:

- `target` is rewritten at each host to the target of the request **that host** was serving,
  so the first host's caller reads its own name.
- `hosts` is the count of tags on the path when the repeat was seen. The caller can already
  learn it from the depth.
- `through` is **replaced, never appended to**, at each host. A host sets it to its own mount's
  prefix and origin label (the text `list` already shows for that mount) only when the
  capability it serves *its* caller under lets `scoped_entries` list at least one row under
  that prefix, since each such row already carries the mount's origin. Otherwise it sets
  `through` to none. A host never passes on a `through` it received, because a downstream
  host's mount was disclosed to *this host*, not to its caller. A router therefore never names
  the hosts behind it. The mount's own status resource (`<stem>:ikigai:mount-unavailable`) is
  not the test, because it is capability-free by design.
- The trace note of the first round (`TraceEvent` notes, as `DEPTH_NOTE` does today) stays, for
  a caller who asked for a trace, under the same rule.

So the person reads the first mount on their own side, the one they can change.

### 3.3 Both mounts stay valid; two names are not a loop

- A refusal changes nothing in either mount. It does not mark the peer unhealthy
  (`DescribeHealth` records transport failures only, and `Looped` is not one). It does not evict
  a contract. It does not stop the next request for another name.
- The path is **per request**, keyed by the nonce, never per pair of hosts. `urn:shared:x` from A
  through B and `urn:shared:y` from B through A carry different nonces, so each host's tag
  differs and neither is refused. The same name read twice in the same direction also carries
  two nonces: two requests, not a loop.
- **A request that legitimately visits a host twice for different names.** A forwards
  `urn:b:f` to B, and B's endpoint issues `urn:a:g` back to A. That is a sub-request of B's
  endpoint: the same nonce, one more depth, and **another `Request::id`**. With the identity in
  the tag (2.4), A does not find its tag for `urn:a:g` and answers it. The depth budget still ends
  any true recursion. Whether to key on identity at all is decision 2.

---

## 4. What ends a loop, and when

Section 1 already ended at 303 s, by the client's transport deadline. The first round claimed
that sending a deadline would stop the hang. It would not. The table says what ends the loop in
section 1's topology, for each combination. "Measured" rows ran on today's binaries (1.3).

| Case | What ends it | When |
|---|---|---|
| **Today** (Unix socket mounts) | The holder's I/O deadline on the mount's one connection: 20 s for each describe, then 300 s for the forward. The client's own 300 s transport deadline ends *its* wait. | Measured: the client gets `timeout` at 303 s. With no client deadline (a long-lived host or a face with none), the client waits as long as the hosts do. |
| **The deadline alone** (the mount sends its 300 s call deadline as time left when the run has none) | Nothing sooner. Every hop's wait is on a lock or on a describe that carries no run, and neither is bounded by the run's time left (1.2). | Measured with a **10 s** client deadline sent as time left (E4, 1.3): the answer came at **337 s**, a `timeout` from A's own 300 s socket deadline. A 300 s deadline cannot do better than a 10 s one. |
| **The bound on forwards alone** (a forward past the bound is refused at once) | Over QUIC: the door's existing 16-call bound per connection refuses the 17th lap, and the refusal unwinds every hop. Over a Unix socket: nothing, while the mount holds one connection under a lock, because the second lap waits for the lock and never reaches the bound. | QUIC: a few milliseconds (32 hops; read from the source, not measured). Unix: as today. |
| **Both, with the lock wait bounded** (build items 1 and 2) | The per-caller, per-request bound (below) is reached after a few laps, because each lap takes a connection from the mount's pool rather than waiting on one. | Milliseconds, the time of 8 laps. |
| **With v12** (the path) | The first repeat. | One lap. |

**What item 1 really buys.** It is not the deadline. It is that a mount over a Unix socket stops
waiting, unbounded, on its one connection: a small pool of connections per mount, and a wait for
a free one bounded by the run's time left. That makes the bound on forwards reachable, and stops
one slow or looping name from holding every other name through the same mount. Sending the
mount's call deadline as time left stays in item 2, for a smaller reason: work the client gave up
on stops on the peers by the same instant, instead of running to each hop's own deadline.

**Is a shorter bound needed for a peer below v12? No.** The per-caller, per-request bound on
forwards ends a loop through an older peer in a few laps, with no clock. So a slow honest answer
keeps today's 300 s call deadline: a language model that loads for minutes, or a large file,
answers as it does today. What it can meet instead is the concurrency bound below. A ninth
**identical request by the same caller, at once** is refused while the first
eight are in flight.

### 4.1 The bound on forwards

A router serves many callers through one mount. One bound per mount would refuse honest
traffic, and one looping name could take every slot and refuse all the others. A loop has a
shape that honest traffic rarely has: **the same request, from the same caller, nested**, one more
in flight at every lap. The same *name* is not enough: `urn:llm:ask` with nine questions, or an
item list with nine filters, is nine requests for one name. The options:

| Bound | A loop | Honest traffic it refuses |
|---|---|---|
| Per mount (first round: 64, refuse the 65th) | Stopped after 64 laps | Every other caller and every other name through that mount, while the loop holds its 64 slots |
| **Per name** (forwards of one target in flight) | Stopped after k laps | Any caller's k+1th concurrent read of a hot name |
| **Per caller** (forwards for one inbound principal) | Stopped after k laps | That caller's other names. Through a router, every caller of the router shares the router's principal |
| **Per caller and name** | Stopped after k laps | The same caller's k+1th concurrent request for that name, whatever its arguments |
| **Per caller and request** (`Request::id`: verb, target and arguments) | Stopped after k laps, unless the arguments change at every lap | Only the same caller's k+1th concurrent copy of one request |
| **By waiting** (queue past the bound) | Not stopped: a loop's slots free only at its deadline, so a wait only delays the refusal | Nothing, at the cost of the wait |

**Recommendation: per caller and request, k = 8, refused at once, with a per-mount total behind
it.**

- **Key.** The forwarding mount keys on the principal of the capability it forwards under
  (`inv.capability`, clamped by the server to the channel's principal) and the `Request::id` of
  the request it is about to send, with the names of its contexts, which is what a loop repeats (2.4). A ring that changes the
  arguments at every lap is not caught here. It fills the pool below and ends at the call
  deadline, or, from v12, at the depth budget. A socket owner with no principal (section 1's topology) is one caller.
- **Past k.** Refused at once with `RetryAfter { delay: None }`, naming the bound: "this host
  is already forwarding this request for urn:shared:x 8 times for this caller; one more is refused until
  one of them answers". `RetryAfter` with no delay is not transient, so no retry overlay re-sends
  it automatically into a loop, and the caller owns the wait. It is stored by no kernel, because
  the mount states no failure expiry. To a v7 or v8 peer it goes as `Endpoint(display)`, as today.
- **The total.** A pool of connections per mount (16, the QUIC door's per-connection bound)
  holds the forwards of every key. A forward that finds no free connection **waits** for one,
  bounded by the run's time left and by the call deadline. Past either, `Timeout`. A wait is
  right here, because the bound above has already stopped a loop on one request, so the pool
  fills with honest work.
- **The describe `Meta` counts** under the same key as the forward it describes for.
- **An operator can set both**, in the host config beside `describe.timeout`:
  `mount.forwards.per_request` (k) and `mount.connections` (the pool). `0` for the first removes
  the bound. A router whose callers send one identical request at once raises k, and accepts more laps
  before a loop is refused.

Whether to bound by caller and request, and whether the operator may change it, is decision 4.

---

## 5. Changes across a mount

This builds on core's delivered-answer record (`push.md`, ledger #4400): register, issue, hand
out, install, with the cut watermark as the order. Here the "page" is the mounting host's
cache.

### 5.1 The call that opens the stream

`Call::Changes(Capability, ChangesOpen { max_targets: u32 })` opens a subscription. The answer
is a long-lived stream of `ChangeFrame`s on its own QUIC stream, or its own connection on a Unix
socket. The first frame is `Opened { subscription: [u8; 16], watermark: u64 }`, where the
subscription id is random and the watermark is how many cuts the subscription has taken. The
peer clamps the capability to the channel's principal, exactly as for `IssueAs`, and the
subscription is bound to that clamped capability and lives as long as this stream.

The tracked reads travel elsewhere: on other QUIC streams, or on other connections of a Unix
socket's pool (build item 1). So a read names its subscription, and the peer accepts it only from
the same principal with the same clamped capability. Anything else is answered
`untracked(unknown subscription)`. Naming a subscription lets a caller add keys to it, never read
or close it. On QUIC the stream must not hold one of the connection's 16 call places
(`MAX_CALLS_PER_CONNECTION`) for as long as the mount lives.

A read that should be tracked goes as an `IssueIn` carrying `track: Some((subscription, key))`.
`key` is the **mounting side's own** opaque view key, 16 bytes it chose. The peer registers the
read under it before resolving, and answers with the representation and a coverage flag,
`tracked { left_ms }` or `untracked(reason)` (5.7).

### 5.2 What one message says

`ChangeFrame::Changed { keys: Vec<[u8; 16]> }`: the mounting side's own keys, coalesced. It
names **only keys the mounting side chose for reads it made**, never a thread name, never the
peer's target and never another subscriber's key. A thread name can reveal a peer's private
structure (a composite that read `urn:file:/home/…/salary.csv`). A key reveals nothing the
mounting side did not already know. This is core's target-matched subscription (`push.md`,
"Add target-matched subscriptions"), keyed by the delivered read's threads on the peer.

The other frames are `Degraded { lost: u64 }` (5.6), `Ended { why: WireError }` (5.3) and
`Ping` (liveness, every 5 s; 5.5 says what silence means).

### 5.3 How it ends when a grant is withdrawn

The peer rechecks the subscription's clamped capability whenever its grants change. Where a
host already re-reads its grants file live (as `mcp` narrows a running session today), that
re-read is the trigger. A host that reads grants only at start needs the trigger added (build
item 11). If the narrowed capability no longer covers a tracked read, the peer sends
`Ended { Denied(…) }` and closes the stream. It does not send a `Changed` for that read first:
after the grant is gone, nothing more is disclosed. This is `push.md`'s "Revocation is the
host's act, and it forgets everything". On `Ended`, for any reason, the mounting side cuts
**every** copy it holds through that subscription.

### 5.4 The order of subscribe, read and store

1. **Subscribe** (once for each mount connection, 5.1) and keep the `Opened` watermark.
2. **Register and read.** The `IssueIn` carries `track`. The peer registers the key at its
   current watermark *before* it resolves. The mounting side notes its own operational time
   just before it sends (5.7).
3. **Store.** The mounting side stores the answer only if all three hold: the reply says
   `tracked`, no `Changed` naming the key arrived between sending the call and receiving the
   reply, and the stream is still `Opened`. Otherwise it hands the answer to its caller
   uncached, as today.
4. **On `Changed`,** cut the local copy for each key named. The mounting kernel then re-reads
   on demand.

The race between a cut on the peer and the read is closed on the peer by `push.md`'s watermark.
A cut before registration is seen by the read. A cut between registration and install marks the
install stale, and the peer reports it as `Changed` at once. A cut after install goes through
the reverse map.

**On the mounting side no order is assumed.** A `Changed` and the reply it concerns travel on
different streams, so either may arrive first. Two rules make both orders safe. The key is in the
mount's table before the call is sent. And a `Changed` **always** cuts the key's thread, whether or
not a copy is held yet. Core takes a snapshot of its cut history before it invokes an endpoint
(`CutSnapshot`, core `cache.rs`) and declines to store an answer whose thread was cut since. So a
`Changed` that comes before the reply, or between the reply and the store, prevents the store, and
one that comes after removes the copy.

**How the mounting side cuts its copy.** The mount endpoint hangs each tracked answer on a
thread of its own (`Invocation::depends_on`, a name derived from the mount and the key), and a
`Changed` calls `Kernel::cut` on that thread. Both are exported by core today.

### 5.5 A lost connection

**Nothing is kept until the connection is back.** When the stream or its connection drops, the
mounting side cuts every copy held through it and stores nothing new from that mount until a
new `Opened` arrives. Each mounted read then reverts to today's `uncacheable (mounted)` rule,
and says so through `urn:kernel:uncached` with a new reason, `mount-untracked`. There is no
replay and no resume token: a reconnect starts a new subscription and re-reads on demand. A
peer that restarts is the same case (its subscription ids are gone), so no incarnation id is
needed for this.

**A connection that goes silent.** A peer that loses power or its network sends no end. The
mounting side treats 15 seconds with no frame as a lost connection and forgets as above. That is
three missed `Ping`s, the same bound as QUIC's `LIVENESS_TIMEOUT`. So **for up to 15 seconds after
a silent break, a copy may be served that the peer has already changed.** That is the price of
serving from a local copy at all, and it is part of decision 5. The silence is measured on a clock
that also runs while the machine sleeps, and it is checked when a copy is about to be served, not
only by a timer: a laptop that wakes after an hour must not answer from an hour-old copy while it
waits for its next timer. Whether the kernel can make that check today is an open question for
build item 12. Without it, the mount gives each copy an expiry of the last frame plus 15 seconds
and renews nothing, which caches less but is safe.

### 5.6 Bounds, and what happens past each

| Bound | Proposed | Past it |
|---|---|---|
| Subscriptions per connection | 1 | A second `Changes` on one QUIC connection is refused with `Conflict`. (A Unix-socket connection carries nothing else.) |
| Subscriptions per peer principal | 16 | Refused with `OverBudget`, naming the bound. |
| Tracked keys per subscription | `max_targets`, capped by the peer at 4096 | The read is answered `untracked(OverBudget)`. The mounting side does not cache it, and nothing else breaks. |
| Queued keys per subscription (peer side) | 1024 | The peer drops the queue and sends `Degraded { lost }`. The mounting side cuts every copy from that subscription, as in 5.5, but keeps the stream. |
| The peer's own cut listener queue (`ListenSpec::capacity`, 256 by default) | the host's setting | Overflow loses cuts the peer cannot name, so **every** subscription on that peer gets `Degraded`, as `push.md` says for a listener overflow. |
| A subscriber that does not read | 2 × `Ping` interval with a full queue | The peer sends `Ended { OverBudget }` and closes. Same as 5.5. |

No bound is ever met by silently dropping a change. Each one either refuses the tracking up
front or makes the mounting side forget what it can no longer vouch for.

### 5.7 What a tracked answer may say about time

Today a `Representation` crosses with its `expiry` as the peer computed it, and `Expiry::At`
holds an **instant**, milliseconds since the epoch on the peer's clock (core `repr.rs`, `Time`).
The mounting side then rewrites every mounted answer to `Always`, so the instant is never used.
A tracked answer would use it, and the two clocks may differ. The rules:

- **An answer the peer calls uncacheable is never tracked.** When its effective expiry is
  `Always`, the peer answers `untracked(uncacheable)` and registers nothing. A key for an answer
  that cannot be cached would only cost a slot.
- **`Never`** crosses as `tracked { left_ms: None }`: valid until a `Changed`.
- **`At(t)`** crosses as **time left**, not as an instant: `left_ms = t − now`, read on the
  peer's operational clock as it writes the reply, rounded **down**. When that is zero or less,
  the answer is `untracked(expired)`.
- **The mounting side** stores the copy until `sent + left_ms` on **its own** operational
  clock, where `sent` is the time it noted **before sending** the call (5.4, step 2). The
  round trip is charged against the copy, so it never outlives the peer's expiry, whatever the
  two clocks say. The instant inside the `Representation` is ignored for tracking.
- **A middle host** (6.1) holds its copy of C's answer until its own `sent + left`. When it
  answers A, the expiry of its answer is the meet of all its parts, as core computes it. It
  sends A the time left on **its** clock at the moment it replies. Each hop subtracts what it
  spent and charges the transit to the receiver, so A's copy never outlives C's.

---

## 6. Changes along a chain, listings, and versions

### 6.1 A chain of three hosts: A mounts B, and B mounts C

- **What B subscribes to.** B subscribes to C for the reads *B* makes through C, with B's own
  keys. B's copy of a C answer is cacheable on B only while that subscription is `Opened` and
  the read was `tracked`. In B's kernel the copy is an ordinary cached entry hung on B's own
  thread for that key (5.4), and the `Changed` from C cuts it.
- **What A subscribes to.** A subscribes to B. A's tracked read of `urn:x` is registered in B's
  delivered-answer record under A's key. When C's `Changed` cuts B's copy, B's record for A
  hears that cut through the threads of the answer B handed A, and sends A a `Changed` with A's
  key. No thread name and no key crosses more than one hop.
- **What B may claim to A.** B answers `tracked` only if **every** mounted part of the answer
  is tracked on B: each read through C was `tracked` and B's subscription to C is `Opened`.
  If any part is untracked (C is older, a bound was hit, or the subscription dropped), B answers
  `untracked(reason)`, and A does not cache. Coverage is the minimum along the chain, and a
  middle host never claims more than it holds. Its time left is the minimum too (5.7). When B's
  subscription to C drops, B cuts its copies (5.5). That cut reaches A as `Changed` for every
  key B handed A from them.

### 6.2 Listings

- **May a host keep a peer's directory until the peer says it changed? Yes, as a tracked read.**
  The mounting side reads the peer's `EntriesIn` with a `track` key on the thread
  `urn:kernel:bindings`, which the peer's kernel already cuts when its bindings change. It
  keeps the directory and the `RemoteNames` built from it until that key is `Changed` or the
  subscription drops. A peer that cannot track it falls back to today's rule
  (`ENTRIES_REDIAL_AFTER`, `CONTRACT_TTL`). Contracts read with `Meta` are tracked the same
  way, which can replace the 5-second `CONTRACT_TTL` for a tracked peer.
- **Can a listing be asked for by prefix? Yes.** `EntriesIn(Via, Some(prefix))` returns only
  the rows under the prefix, after the capability filter `scoped_entries` applies today, and
  prunes the walk to the mounts that can hold such rows (2.4). A mount then asks only for its
  own namespace. That costs less, and it discloses less: a router mounting `urn:shared:` no
  longer receives the peer's whole capability-scoped catalog. `None` is today's full listing.

### 6.3 What needs core, and one wire version or several

**What `push.md` already settles.** Its "Decisions" say the **host** owns the delivered-answer
record, and the kernel owns the facts and the order. Its prototype
(`crates/ikigai-core/tests/delivered_answers.rs`) is built only from what core exports today. It
hears through **one root `Kernel::listen` with an empty prefix**, because a listener under a
narrower capability hears a cut only when a resident entry in its own partition depends on the
thread, and the record must also cover answers that are uncached or evicted. The first round of
this note said v13 waits on core. It does not.

| Part | Where it can live today | What still needs core |
|---|---|---|
| The path: tags, nonce and the server's refusal of a repeat | The servers (this repository) and the mount (ikigai-resolve) | Two additive seams in `IssueContext`: a starting depth (`with_depth`, with `Invocation::depth` reading it back) and an opaque path that sub-requests inherit unchanged, so the mount endpoint can read the path of the request it serves. Today `Invocation::with_depth` is crate-private and `IssueContext` carries no host value. |
| The loop refusal | Can ship as `OverBudget(sentence)` with no core change (3.1, the fallback) | `Error::Looped`, recommended: an additive variant, never stored, with its JSON and Turtle faces and the shared vectors. |
| The W3C trace context (#5120) | This repository: `W3cContext` (`crates/ikigai-wire/src/w3c.rs`) exists, without a serde form | Nothing |
| **Changes, the peer side** | **A host library in this repository**: one root `CutListener` with an empty prefix, the record of `push.md` (view keys are the subscriber's own keys, the answer's threads come from `Representation::threads` before it is encoded, the watermark from the listener's cut order), a reverse map from thread to keys, and the bounds of 5.6 | Nothing to build it. Core's residency-free hearing path keyed by delivered threads (`push.md` follow-ups 2 and 3) is a **cost** fix, not a prerequisite. |
| **Changes, the mounting side** | ikigai-resolve: `Invocation::depends_on` and `Kernel::cut` on a thread of its own per key (5.4) | Nothing |

**What a host library costs.** Every cut in the peer's kernel is heard by the host and matched
there, whether or not any subscriber holds an answer on that thread. The kernel already walks
every listener on each cut, and one more costs one bounded queue push. The host drains the
queue and does one reverse-map lookup for each cut. A burst larger than the listener's queue
loses cuts the host cannot name, and then every subscription on that host is `Degraded` and its
subscribers re-read (5.6). Root hearing is safe only because the host discloses each
subscriber's own keys, and only for answers it handed that subscriber under its clamped
capability (`push.md`, the authority decision). That is the condition the build items test.
Moving to core's keyed hearing path later changes none of the wire.

**Recommendation: two wire versions, v12 and then v13.**

| Version | Carries | Waits on |
|---|---|---|
| **v12** | The path, the W3C context and the names of the contexts (7) in **one new call context**: `Call::IssueIn(Request, Capability, CallContext)`, appended as `Call` variant **6**, with `CallContext { trace, retries, time_left_ms, w3c: Option<W3cContext>, via: Option<Via>, contexts: Vec<Iri> }` (7.2). `Call::EntriesIn(Via, Option<prefix>, contexts)` as variant **7**. `WireError::Looped` as variant **15**. | Core's two `IssueContext` seams and `Error::Looped` (build item 4), and its contexts seam (item 16) |
| **v13** | Changes: `Call::Changes`, `ChangesOpen`, `ChangeFrame`, the `track` field and the `tracked { left_ms }` / `untracked(reason)` reply flag | Nothing in core |

(Today `Call` has variants 0 to 5, `IssueWith` being 5, and `WireError` has 0 to 14, `GaveUp`
being 14. The first round's "tag 10 and 11" were wrong.)

Bundling the path and the changes into one version would hold the loop fix behind the larger
feature. Three versions would cost every face three releases where two are enough. Each bump
stays backward compatible like v8 to v11: a host speaks `7..=13`, and `for_peer` downgrades
each new call to the old one. v13 does not depend on v12's core seams, so its build items can
run beside v12's. Only the version numbers are in order.

**How each face degrades.** The Python, TypeScript (Deno), .NET and Clojure faces mirror the
codec and negotiate their own highest version in the hello. As far as this repository shows
(`docs/wire-hello-design.md`), they are callers, not forwarding hosts; that has not been checked
in each face's repository.

- **A face below v12.** It sends what it sends today, and the host it reaches starts the path
  (depth 0, a fresh nonce). Nothing is lost, because a face that does not forward cannot close a
  loop. Its W3C context does not cross, so the host starts a new trace, as today. A loop refusal
  reaches it as `OverBudget` with the loop sentence (v9 to v11) or `Endpoint` with the same
  sentence (v7, v8).
- **A face at v12.** It may send `w3c`. It never sends a `via`, because it is not a hop. It
  decodes `Looped`.
- **Below v13.** A face never subscribes, and simply does not cache mounted answers, as today. A
  host meeting a v12 peer gets every read `untracked` and caches nothing from it, so the chain
  rule (6.1) holds.
- **A face that someday serves** is an older peer for the path (section 4) until it speaks v12.

---

## 7. The context a request runs in

Added on 2026-12-31 at the owner's direction: a context must work across hosts.

### 7.1 What happens today: a mount drops it

A request can run in a **context**: a chain of corridors that the host puts ahead of its own
names (core `Scope`), so that one name has a different answer in each. `as-of=` is one. Nothing
carries the chain to a peer, and the two ways to reach one behave differently:

| How the peer is reached | A request in a context |
|---|---|
| The whole session runs on the peer (`--connect`) | Refused, with a sentence |
| A prefix is mounted from the peer (`--mount`, `--override`, `--prefer`) | **The context is dropped, and nothing says so** |

Measured on 2026-12-31 with the released ikigai 0.8.2 on macOS, at 16:00 local time (UTC-8). Host
B is a plain `serve` on a Unix socket, and the client mounts all of it at `urn:far:`:

```
$ ikigai -c 'source urn:time:now as-of=2020-01-01T09:21:00Z'
01:21
$ ikigai --mount urn:far:=b.sock -c 'source urn:far:time:now as-of=2020-01-01T09:21:00Z'
16:00
```

The second answer is the live time. The cause is in ikigai-resolve: `ForwardingEndpoint::invoke`
forwards the request, the capability and the run, and never looks at the chain. It could not read
the names if it did: core lets an endpoint ask only whether time is pinned
(`Invocation::clock_pinned`), not which corridors it runs in.

**The pinned-time case needs no new wire version to stop being wrong.** A mount that refuses when
`clock_pinned()` is true turns a silent wrong answer into a sentence (build item 15). Carrying the
time then replaces the refusal (build item 19).

### 7.2 What crosses: names, never contents

A call carries the **names** of its contexts, in stacking order, outermost first:

```
CallContext { …, contexts: Vec<Iri> }        // for example urn:iki:context:screen-reader:jaws
```

- **The peer uses its own definition of each name.** No space, binding or rule crosses. A caller
  cannot make a peer resolve a name in a way the peer's owner did not write down.
- **Bounds:** at most 8 names of at most 1,024 bytes each. A decoder refuses more before it
  allocates.
- **Every call that resolves carries them:** `IssueIn` for every verb, the describe `Meta`, and
  `EntriesIn`. The listing matters. A mount decides what its peer has from the peer's directory, so
  a name that exists only in one context would otherwise be missing at the mount. The mount
  keeps one directory for each set of contexts.
- **They are part of what makes two requests the same.** A call back to a host for the same name in
  another context is not a loop, so the names join the identity in the path tag (2.4) and the key of
  the bound on forwards (4.1).

### 7.3 What a mount may send

A context can say something about a person. `screen-reader:jaws` tells a peer that someone uses a
screen reader, which browsers deliberately do not reveal. So **the mounting host's owner says which
contexts each mount may send**, by name or by prefix, and the default is none:

| The context | The mount |
|---|---|
| It crosses, and this mount may send it | Sends the name |
| It crosses, and this mount may not send it | Refuses, and names the context and the setting |
| It pins the time | Sends it once item 19 is built. Until then, refuses |
| It belongs to this host alone, such as a table of short names | Is not sent, as today. The trace says so |
| A confinement | Is unchanged: a corridor that contains a mount confines to whatever the mount reaches (core `resolution-scope.md`, decision 7) |

A host marks a corridor as one that crosses when it injects it. Unmarked means this host alone.

**To a peer below v12** the names cannot be sent, so the mount refuses. It never drops them.

### 7.4 What the peer does with a name

1. **Checks the grant.** Using a context needs `urn:cap:context:use:{name}`, held by the capability
   already clamped to the channel's principal. A name the caller may not use and a name this host
   does not define get the **same** refusal, `Denied`, so a caller cannot find out which contexts
   exist by guessing.
2. **Builds the chain** from its own definitions, in the order sent.
3. **Resolves under the caller's capability.** A context changes which answer a name has. It never
   adds access: each door it leads to still checks its own grant.

**A definition is data.** It is a space declaration (core `space-declarations.md`), and most need
no code. This one line makes a JAWS context out of names the host already has:

```
urn:skills:criteria:reader  ->  urn:skills:criteria:reader:jaws
```

A definition may also be a pattern with a checked value, such as
`urn:iki:context:time:at:{instant}`.

**A host in the middle.** A router may not define a context that the host behind it does. When the
request's own target lies under one of its mounts, the router passes the names on, under the rules of
7.3, and the last host decides. It never answers such a request itself.

### 7.5 Caching

- **On the peer,** the chain is already part of the cache key, by its names, so a JAWS answer is
  never served in an NVDA context.
- **A changed definition must be felt.** The key holds the name, not what it leads to. So every
  answer computed in a context depends on that context's definition, including an answer that fell
  through to the host's ordinary names because the context said nothing about it. Editing the
  definition cuts them all. With v13 the cut reaches a mounting host as a `Changed` like any other.
- **On the mounting side,** the local request ran in the same chain, so its copy is filed under it.
- **A caller cannot poison another's answer.** Core's `door-context.md` (decision 5) refuses to let
  a peer choose the cache partition of an answer. This is not that case: the peer picks from contexts
  this host defined, and the answer filed there was computed there.

### 7.6 When the server does not need to know

If the host that **puts the answer together** is the caller's own, nothing above is needed. It
resolves the name in its own context and asks peers only for plain names. That is the better shape
when a context is private, and it works on today's wire. It needs a host on the caller's machine,
which is one reason ikigai-hearth will also build for WASM. Even then, asking for
`…:reader:jaws` alone tells the peer what asking in the context would have. A caller that must not
reveal it asks for every reader's entry and picks at home.

---

## 8. Decisions for the owner

Accepted on 2026-12-31, each as recommended. The questions stay as they were asked, with the
alternatives.

1. **Is a host on the path an opaque per-request HMAC tag, not a host id?** Recommend yes
   (2.1): it cannot be turned into a denial of someone else's request, and it names no host. A
   host on the path can still drop it; only section 4's bounds hold against that.
2. **Is a loop the same request coming back, or any request on the same path?** Recommend the
   same request: `Request::id` as received in the tag of an `Issue`, and any revisit of the
   same listing for `Entries` (2.4). A host can then call back into its caller for another name,
   and the depth budget still ends true recursion.
3. **Which error refuses a loop?** The alternatives (3.1):
   - (a) `DepthExceeded` as it is: never stored and typed since v9, but it tells the person
     "nesting budget exceeded", which is false for a loop, and it holds no sentence.
   - (b) `Conflict(sentence)`: holds the sentence, but a composite that states a failure expiry
     can store it past a fix to the mount, and a door answers 409.
   - (c) `OverBudget(sentence)`: holds the sentence, is never stored and never retried, needs no
     core change, but says "over budget" and a door answers 422.
   - (d) a new `Error::Looped { target, hosts, through }`: says what happened, never stored,
     door status 508; costs a core variant and a wire variant.

   **Recommend (d)**, with (c) as what a v9 to v11 peer receives, and as the fallback if the
   owner wants no core change. The mounts are named only where the caller could list them, and
   only the first host's (3.2).
4. **How are forwards bounded against a loop through a peer that drops the path?** Recommend
   per caller and identical request, 8 in flight, refused at once with `RetryAfter`, behind a pool of 16
   connections per mount whose wait is bounded by the run's time left. Both numbers settable by
   the operator (`mount.forwards.per_request`, `mount.connections`) (section 4.1). The
   alternatives: one bound per mount (refuses every caller while one name loops), per name
   (refuses any caller of a hot name), per caller and name (refuses the ninth question to one
   language model), per caller (through a router, everyone is one caller),
   or waiting (does not stop a loop).
5. **Does the mounting side forget everything on a lost connection, with no replay, and after 15
   seconds of silence?** Recommend yes (5.5). It means that after a silent break a copy can be up
   to 15 seconds out of date. A shorter bound costs more pings and ends more healthy connections
   on a bad network.
6. **Does a change name only the subscriber's own keys, never thread names?** Recommend yes
   (5.2).
7. **Does a tracked answer carry its expiry as time left, charged from before the send?**
   Recommend yes (5.7), and never tracking an answer the peer calls uncacheable.
8. **May a middle host claim `tracked` only when every part is tracked?** Recommend yes (6.1).
9. **Are listings tracked on `urn:kernel:bindings`, asked for by prefix, and pruned by it?**
   Recommend yes (6.2, 2.4).
10. **Is the peer side of changes a host library on one root `Kernel::listen`, with core's keyed
    hearing path later and only if measured?** Recommend yes (6.3): it follows `push.md`'s
    decision that the host owns the record, and it unblocks v13 now.
11. **Two wire versions: v12 (path, W3C, contexts, `Looped`), then v13 (changes)?** Recommend yes
    (6.3).
12. **Does a request carry the names of its contexts, and the peer use its own definitions?**
    Recommend yes (7.2). Sending the contents would let a caller decide how a peer's names resolve.
13. **Does a mount send only the contexts its owner listed, and none by default?** Recommend yes
    (7.3). A context can reveal something about a person. The cost is one more line in the
    configuration, and a refusal that names it until it is there.
14. **Do an unknown context and one the caller may not use get the same refusal?** Recommend yes
    (7.4). The cost is that an honest mistake in a name reads as a missing grant, so the sentence says
    both are possible.
15. **Does a mount refuse a pinned time at once, before v12?** Recommend yes (7.1). A command that
    gives a wrong answer today gives an error instead.

## 9. Build items, one pull request each, in order

| # | Repository | Item | Tests |
|---|---|---|---|
| 1 | ikigai-cli (`ikigai-ipc`) | A Unix-socket mount stops waiting on one connection: a pool of connections per mount (16, `mount.connections`), and a wait for a free one bounded by the run's time left and the call deadline. Each exchange's I/O is bounded by the run's time left too. No wire change. | A slow read through a mount does not hold a second read of another name through it. A run with 1 s left that finds the pool full gets `Timeout` within 1 s plus a margin. A run with 1 s left whose peer is silent gets `Timeout` within 1 s plus a margin, not at 300 s. |
| 2 | ikigai-engine (`ikigai-resolve`) | The bound on forwards: per caller and identical request, 8 in flight (`mount.forwards.per_request`), refused at once with `RetryAfter { delay: None }` and a sentence naming the bound. The describe `Meta` counts under the key of the forward it describes for, and goes **with the run** of that request, not with none. A forwarding mount sends its call deadline as `time_left_ms` when the run has none. Wire v9, no version bump. | Two in-process kernels mounting each other over the item 1 transport: `source`, `meta` and `list` of a looping name end with the refusal within 1 s. The ninth concurrent copy of one request by one caller is refused, and an eighth is not. Another caller's copy of it, the same caller's read of another name, and the same caller's request for the same name with another argument all answer while eight are in flight. A read with its own deadline keeps that deadline. A describe carries the run's time left. |
| 3 | ikigai-cli | Pin the loop as a CLI test: the section 1 topology (two `serve` sockets, `--override` each way) answers `source`, `meta` and `list` within a few seconds. The host config reads `mount.forwards.per_request` and `mount.connections`. Lands with or after the engine release carrying item 2. | `tests/mount_loop.rs`: each of the three calls returns the refusal naming `urn:shared:x` within 5 s. A host configured with `mount.forwards.per_request = 2` refuses the third concurrent read. |
| 4 | ikigai-core | Additive: `IssueContext::with_depth(n)`, read back by `Invocation::depth` and refused by the existing budget, with no wrap at `u32::MAX`. An opaque path value in `IssueContext`, inherited unchanged by sub-requests and readable from the `Invocation`. `Error::Looped { target, hosts, through }`: class `Permanent`, never stored by the failure store, its kind word, display, JSON and Turtle faces, and vectors. | A request at `with_depth(63)` whose endpoint issues one sub-request is refused with `DepthExceeded { depth: 65 }` at `with_max_depth(64)` and is never stored. `with_depth(u32::MAX)` is refused, with no panic and no wrap. A sub-request sees its parent's path. A propagated `Looped` with a stated failure expiry is not stored. A composite that catches it is uncacheable. Its display matches 3.1 word for word. |
| 5 | ikigai-cli (`ikigai-wire`) | Wire v12 codec: `Via`, `CallContext` (with `w3c` and `contexts`), `Call::IssueIn` (variant 6), `Call::EntriesIn` (variant 7), `WireError::Looped` (variant 15), `MAX_VIA_TAGS`. `for_peer` downgrades to `IssueWith`, `IssueAs` and `Entries` when there are no contexts, and refuses when there are (7.3). It turns `Looped` into `OverBudget(sentence)` for v9 to v11 and `Endpoint(sentence)` for v7 and v8. Shared vectors for the faces. | Postcard layout pinned byte for byte. A 33-tag `Via` is refused before allocation. `for_peer(11)` drops `via` and `w3c` and keeps `IssueWith`'s fields. `Looped` reaches a v11 peer as `OverBudget` and a v8 peer as `Endpoint`, each with the same sentence, which names no mount even when `through` is set. Vector drift covers the new vectors. |
| 6 | ikigai-engine (`ikigai-resolve`) | The path in the mount: draw a nonce, append the tag for the request as received (2.4), carry depth, send it on the describe `Meta` too. On the way back, rewrite `Looped`'s `target` and replace `through` under the listing rule (3.2). An `EntriesIn` with a prefix prunes the walk. | A two-host ring refuses on the first repeat on `source`, `meta` and `list`. `urn:shared:x` one way and `urn:shared:y` the other way both answer. A callback for another name through the same two hosts answers. A forged tag from a third party does not refuse. A caller that cannot list the mount's rows reads no mount and no host. A `through` from downstream never reaches the caller. After a refusal, `<stem>:ikigai:mount-unavailable` still reports the peer as answering. Two hosts mounting disjoint prefixes of each other list without a loop. |
| 7 | ikigai-cli (`ikigai-ipc`, `ikigai-quic`) | The servers read `Via`: refuse a repeat with `Looped` before the kernel resolves, start the request at `depth.checked_add(1)` (refuse on overflow or past the budget), and install the path. `EntriesIn` with a prefix prunes, then filters after `scoped_entries`. | The item 3 test now asserts a refusal on the first lap. A `Via` with depth `u32::MAX` is refused with `DepthExceeded`, not wrapped. A v11 client gets the loop as `OverBudget` with the sentence. A prefix listing returns only that prefix's rows, and none outside the capability. |
| 8 | ikigai-cli (`ikigai-web`, the door) and the faces | #5120: a door's `traceparent` rides `CallContext::w3c` to a v12 peer. Each face adds `w3c` and `Looped` to its v12 codec. The door answers `Looped` with 508. | A traced door read through a mount shows the same W3C trace id on both hosts. A v11 peer gets no `w3c` and answers. A loop through the door is a 508 whose text and page carry the sentence. |
| 9 | ikigai-cli (a new host library crate) | The peer side's record, built from what core exports today: one root `CutListener` with an empty prefix, per-subscription records keyed by the subscriber's own keys, the watermark, the reverse map, the bounds of 5.6, and time left computed as in 5.7. | `push.md`'s list: a composite with differently named parts, uncached and evicted answers, cuts racing register and install, listener overflow giving `Degraded` to every subscription, two subscribers sharing a capability hearing only their own keys. An answer whose expiry is `Always` is never registered. An `At` answer's time left is `t − now` rounded down, and an expired one is untracked. |
| 10 | ikigai-cli (`ikigai-wire`) | Wire v13 codec: `Call::Changes`, `ChangesOpen`, `ChangeFrame` (`Opened`, `Changed`, `Degraded`, `Ended`, `Ping`), the `track` field, and the `tracked { left_ms }` / `untracked(reason)` reply flag. | Layout pinned, `for_peer(12)` drops `track`, and frames are bounded. |
| 11 | ikigai-cli (servers) | The peer side of changes on the wire, over item 9: a subscription per connection, keys registered before resolve, `Changed` from the record, `Ended { Denied }` on a narrowed grant, and the grants-changed trigger where a host lacks one. | One test for each row of 5.6. A cut racing the read reports `Changed`. A narrowed grant ends the stream with no `Changed` after it. Another principal that names the subscription registers nothing on it. A mount's open stream leaves all 16 call places free. **Time:** a peer answer that is uncacheable comes back `untracked(uncacheable)` with no key registered. A peer whose clock is an hour ahead or behind sends the same `left_ms` for the same expiry. |
| 12 | ikigai-engine (`ikigai-resolve`) | The mounting side: subscribe, store only when `tracked` and unraced, hang each copy on its own thread, cut on `Changed`, cut everything on `Ended`, `Degraded` or a drop, the `mount-untracked` uncached reason, and the expiry from 5.7. | A mounted read is a cache hit the second time, and fresh after the peer writes. A dropped connection makes the next read go to the peer. So does 15 seconds of silence, and a clock that jumps an hour ahead. A `Changed` delivered before its reply, and one delivered between the reply and the store, each leave nothing stored. Untracked replies are never stored. **Time:** a copy expires at `sent + left_ms` on the mounting side's clock, even when the instant in the representation says later. A reply delayed in transit expires that much sooner. An `untracked(uncacheable)` reply is never stored. |
| 13 | ikigai-engine + ikigai-cli | The chain: a middle host claims `tracked` only when every part is tracked, passes changes on, and sends the minimum time left. Tracked listings on `urn:kernel:bindings`. | Three hosts: a write on C reaches A's cache as a cut. C at v12 makes B answer `untracked`, so A caches nothing. A's copy never outlives C's expiry, with B's and C's clocks skewed. A binding added on the peer refreshes the mount's directory without waiting for `ENTRIES_REDIAL_AFTER`. |
| 14 | ikigai-core (later, only if measured) | The residency-free hearing path keyed by delivered threads (`push.md` follow-ups 2 and 3), so item 9 no longer hears every cut. | `push.md`'s measurement under fan-out and churn, against item 9's root listener. |
| 15 | ikigai-engine (`ikigai-resolve`) | **Now, no wire change.** A mount refuses a request whose time is pinned (`Invocation::clock_pinned`), with `Unsupported` and a sentence that names the mount and says the peer would answer with its live time. | The two commands of 7.1: the second is refused, and with no `as-of=` it answers as before. The same for `--override` and `--prefer`, where the refusal must not fall back to the local name as if the peer had none. A streamed read and a `Meta` are covered. |
| 16 | ikigai-core | Additive: a host marks a corridor as one that crosses when it injects it. An endpoint can read the **names** of those, in order, and never a space or an unmarked name. An answer computed in a marked context depends on that context's definition, whether or not the context bound the name. | An endpoint sees the marked names in stacking order and no unmarked one. An answer that fell through the context is cut when the definition is. An empty set of contexts leaves today's cache keys byte for byte as they are. |
| 17 | ikigai-cli (servers and host config) | The receiving side: contexts declared in the host config, the grant `urn:cap:context:use:{name}`, the chain built from the host's own definitions, and a router that passes on a name it does not define. Needs items 5 and 16. | One name gives two callers two answers in two contexts, both cached, and neither is served to the other. An undefined name and an ungranted one give the same bytes of refusal. A context that leads to a name the caller may not read is refused at that name. A router without the definition passes it on, and refuses when the target is its own. An edited definition changes the next answer. |
| 18 | ikigai-engine (`ikigai-resolve`) | The mounting side: send the names a mount may send (`mount.context`), refuse the others and refuse a peer below v12, and keep one directory for each set of contexts. Needs items 5 and 16. | A context that is not listed is refused, and the sentence names it and the setting. Nothing about it reaches the peer. A v11 peer gives a refusal, never a plain answer. A name bound only in the context is found through the mount. The ninth identical request in one context is refused while the same name in another answers. |
| 19 | ikigai-engine + ikigai-cli | The first shared context: `as-of=` crosses as `urn:iki:context:time:at:{instant}`, and replaces item 15's refusal for a v12 peer that grants it. | The second command of 7.1 answers `01:21`. Three hosts in a chain give the same instant. A malformed instant is refused. |

**Order.** Items 1 to 3 end the hang with no wire bump. Item 1 is the one that matters most on
Unix sockets: without it, the bound in item 2 is never reached (section 4). Item 4 (core) comes
before 5 to 8, which make the refusal immediate and say "loop". Items 9 to 13 are #4113. They
need nothing from core, so they may run beside 4 to 8. Only v13's version number comes after
v12's. Item 14 waits on a measurement. Item 15 needs nothing and can go first. Items 16 to 19 are the
context (section 7). They share v12 with the path, so item 5's codec carries the names from the start.
