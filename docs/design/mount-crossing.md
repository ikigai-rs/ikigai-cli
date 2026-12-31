# What crosses a mount next: the path a request took, and the owner's changes

**Status:** design note, 2026-12-31 (ledger #5570). Nothing here is built. The decisions at the
end are proposals until the owner accepts them. Written against `main` at `b6d5dba`
(ikigai 0.8.2, wire v11), ikigai-resolve 0.8.1, ikigai-engine 0.8.1 and ikigai-core 0.5.7.

**Why now.** ikigai-hearth routes for other hosts: many hosts mount one router, and the router
mounts them. That makes two gaps ordinary:

1. **A loop hangs.** Nothing that bounds a request inside one kernel crosses a mount. Core's
   depth budget (`DEFAULT_MAX_DEPTH`, 64) is per kernel and starts again at 0 on every host
   (ledger #1666).
2. **A mounted answer is never cached on the mounting host.** The owner's changes do not cross
   the mount, so every mounted read is `uncacheable` with the reason `mounted`. Ledger #1569
   decided on 2026-10-15 that changes should cross, and #4113 is the build. In a chain of hosts,
   each host must also pass the changes on.

Read with: ikigai-core `docs/design/push.md` (the delivered-answer record and its four-step
handshake, ledger #4400), `docs/design/events-and-resources.md` section 9 item 2 (a peer's cuts
cross a mount), `docs/design/immutable-mounted-answers.md` (pins and peer epochs); in this
repository `docs/mount-over-wire-design.md`, `docs/wire-hello-design.md` and
`crates/ikigai-wire/src/lib.rs` (the `PROTOCOL_VERSION` history).

---

## 1. The loop, reproduced on main

Two hosts, each serving a Unix socket and each overriding `urn:shared:` to the other. The hosts
use `--pending` because neither can dial its peer before the peer is up. Run in a directory with
mode 0700, because `serve` refuses a socket in a directory that others can write.

```sh
cargo build -p ikigai-cli --bin ikigai          # main at b6d5dba: "ikigai 0.8.2"
B=$PWD/target/debug/ikigai
D=$(mktemp -d) && chmod 0700 "$D" && mkdir "$D/a" "$D/b" "$D/home" && cd "$D"
export HOME=$D/home
$B --config-home $D/a serve $D/a.sock --override urn:shared:=$D/b.sock --pending > a.log 2>&1 &
$B --config-home $D/b serve $D/b.sock --override urn:shared:=$D/a.sock --pending > b.log 2>&1 &
sleep 4
time timeout 120 $B --config-home $D/a --connect $D/a.sock -c "source urn:shared:x"
```

What happened (2026-12-31, Linux, debug build):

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

This time only host B logged. Its two new lines say that **a.sock** failed to describe
`urn:shared:y` with an error about **b.sock**: B's own `Meta` had gone round to A and back to
B, and B's describe deadline fired on its own request.

```
ikigai: $D/a.sock did not answer with a contract for `urn:shared:y` — it refused the Meta request: timeout: the peer at $D/b.sock did not describe itself within 20s. […]
ikigai: $D/a.sock did not answer with a contract for `urn:shared:y` — timeout: the peer at $D/b.sock did not describe itself within 20s. […]
```

So the hang is not 20 s, as first reported. It lasts until the outermost caller's own deadline,
and with no deadline nothing ends it.

**What the log shows.** Before a `MountedRemote` forwards a name, it reads the name's contract
from the peer with a `Meta` request (ikigai-resolve 0.8.1, `ForwardingEndpoint::resolution`,
under the describe deadline). The peer's kernel resolves that `Meta` through its own override,
which sends a `Meta` back, and so on. Each host waits on the other until a describe deadline
fires. Then the forward itself goes out as an `Issue`, which loops in the same way. The run
carries no deadline (the `-c` client set none), so the only bound on each hop is the
transport's own call deadline (`ikigai_ipc::DEFAULT_TIMEOUT`, 300 s), and each hop waits on the
next. `Entries` loops too. The server
answers it with `scoped_entries(kernel, …)`, which walks `kernel.entries()`, which calls
`MountedRemote::entries` and forwards `Call::Entries` to the peer, and so on round the ring.
`IsCached` does **not** loop: the server answers it from its own cache (`Resolver::is_cached`
on the kernel), and a mounted answer is never in the cache.

So three calls can loop today: `Issue*` (any verb, `Meta` included), `Entries`, and the `Meta`
that describing a name sends. Nothing on the wire lets a host see that a request it is serving
is one it already forwarded.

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
- A host's **tag** for a request is the first 16 bytes of
  `HMAC-SHA-256(path key, path nonce)`.
- When a host forwards a request, it appends its own tag. When it receives a request, it checks
  whether its own tag for that nonce is already there. If it is, the request has come back
  round: a loop.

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

### 2.2 What is carried, and how it is bounded

**Both.** A forwarded call carries a `Via`:

```
Via { nonce: [u8; 16], tags: Vec<[u8; 16]>, depth: u32 }
```

- `tags` detects the loop **at once**, on the first repeat.
- `depth` is the nesting depth *across hosts*. The receiving host runs the request at
  `depth + 1`, not at 0, so the kernel's existing depth budget (64 by default) holds across the
  whole chain. This handles what tags cannot. One case is a ring that is not a loop on any one
  name but grows without end (a mount that rewrites `urn:a:x` to `urn:a:x:x` and so on). The
  other is a path that passes an older peer that dropped the tags (section 4).
- **Bounds.** At most 32 tags (`MAX_VIA_TAGS`). A request that would carry a 33rd is refused
  with the same refusal as depth (3.1), because a path that long is not a topology anyone
  meant. Carrying the tags costs at most 32 × 16 + 16 + 5 bytes. A decoder refuses a `Via`
  with more than 32 tags as a malformed call before it allocates, as `MAX_FRAME` does for
  frames.

The depth half needs one small, additive change in core: a way for a server to start a request
at a given depth (`IssueContext::with_depth(n)`, read back by `Invocation::depth`). Today the
depth always starts at 0.

### 2.3 Which calls carry it

| Call | Carries `Via`? | Why |
|---|---|---|
| `Issue*` (`IssueAs`, `IssueTraced`, `IssueWith`, a streamed call) | **Yes** | It forwards through mounts; `Meta` is a verb of it. |
| the describe `Meta` a mount sends before forwarding | **Yes** | It is an `Issue` of verb `Meta`, so it is covered by the row above. Listed apart because it is the call that hung in section 1. |
| `Entries` | **Yes**, through a new `EntriesIn(Via, Option<prefix>)` | The server's enumeration walks every mount and forwards. |
| `IsCached` | **No** | It is answered from the local cache and never forwards. If a later change made it forward, it would take a `Via` then. |

A host that **originates** a request (a REPL, `-c`, a door, a face's client) sends an empty
path and depth 0. A host that **forwards** one always sends a path, including itself.

---

## 3. The refusal

### 3.1 Which error, and is it cached

**Recommendation: core's existing `DepthExceeded { depth, target }`, wire variant 9, for both
the repeat and the over-long path.** No new error class.

- It is already **permanent** (`FailureClass::Permanent`): no `Retry` or `Failover` above the
  mount re-sends it, which is right because a re-send takes the same path.
- It is already **never cached**, not even under a failure expiry (core `error.rs`, on
  `DepthExceeded`). A refusal that described one topology must not outlive a fix to a mount,
  and a negative cache could be filled by one request and served to another.
- It already crosses typed to v9+ peers and as `Endpoint(display)` to v7 and v8 peers.
- `depth` is the depth the request reached. `target` is the name **as the refusing host saw
  it**, which the caller's host translates back as the refusal returns (an alias mount
  re-prefixes it, as it does catalog rows today).

The alternative is a new `Error::Loop` in core. It would separate "you made a loop" from "you
nested too deep", but it costs a core minor and a wire variant, and gives the caller nothing
to act on differently: in both cases, fix a mount.

### 3.2 Naming the hosts it passed, where the caller may know them

Only the refusing host sees the repeat, and it knows only its own tag. So the names are added
**on the way back**, each host adding what its own caller is allowed to see:

- As the refusal returns through a host, that host adds a **trace note**
  (`TraceEvent` notes, as `DEPTH_NOTE` does today) naming the mount it forwarded through: its
  prefix and its origin label, the text `list` already shows for that mount.
- It adds the note only when the caller could already learn that mount's origin label: when
  the capability it serves *its* caller under lets `scoped_entries` list at least one row under
  that prefix, since each row there carries the mount's origin. Otherwise it adds "a host you
  cannot see". A router therefore never names the hosts behind it to a caller that cannot list
  them. The mount's own status resource (`<stem>:ikigai:mount-unavailable`) is not the test,
  because it is capability-free by design.
- The refusal's sentence on the first host is
  `refused: urn:shared:x came back to this host after 2 hosts (a loop through the mount
  urn:shared: -> b.sock); each mount stays as it is`. The parts in parentheses are present only
  where the caller may know them. The sentence keeps the rules in `ACCESSIBILITY.md` (whole
  words, no symbol-only meaning). It is drafted here and is not yet emitted anywhere.

### 3.3 Both mounts stay valid; two names are not a loop

- A refusal changes nothing in either mount. It does not mark the peer unhealthy
  (`DescribeHealth` records transport failures only, and `DepthExceeded` is not one). It does
  not evict a contract. It does not stop the next request for another name.
- The path is **per request**, keyed by the nonce, never per pair of hosts. `urn:shared:x` from A
  through B and `urn:shared:y` from B through A carry different nonces, so each host's tag
  differs and neither is refused. The same name read twice in the same direction also carries
  two nonces: two requests, not a loop.
- **A request that legitimately visits a host twice for different names** is a different case.
  An example is A forwarding `urn:b:f` to B, whose endpoint issues `urn:a:g` back to A. That
  issue is a **new sub-request** of B's endpoint. It carries the parent's nonce and path and
  one more depth, so A sees its own tag and refuses it. **This is a decision for the owner**
  (decision 2). My recommendation is to refuse only when the repeat is for the **same request
  identity** (`Request::id` of the forwarded request equals the one this host forwarded under
  that tag). Each tag then becomes `HMAC(path key, nonce ‖ request id)`. A then answers the
  sub-request for `urn:a:g`, and the depth budget still ends any true recursion.

---

## 4. An older peer that drops the path

A v11 peer decodes no `Via`, so a v12 host sends it the v11 call (`Call::for_peer`, as for
`IssueWith` today), and the path ends there. Three things still stop the loop, in this order:

1. **The tags up to the older peer.** In a ring A (v12) → B (v11) → A, A receives the request
   back from B with no path and starts a fresh one. The tags do not see it.
2. **Time.** **Recommendation: a forwarding mount always sends a deadline.** When the run has
   none, it sends the mount's call deadline as `time_left_ms` (`IssueWith`, wire v9). Every
   v9+ peer then bounds the whole ring by that deadline, and the loop ends with `Timeout` in a
   bounded time instead of hanging, as it did in section 1. This works with v9 to v11 peers, so
   it can ship before v12 (build item 1).
3. **A per-mount bound on calls in flight.** Each `MountedRemote` admits at most N concurrent
   forwards (64 is proposed), and refuses the next with `Unavailable`. A loop through an older
   peer then consumes at most N slots on each host, not every thread the host has.

What the caller sees through an older peer is therefore `Timeout` after the deadline, not the
instant refusal. Section 6.3 covers how each face degrades.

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
subscription is bound to that clamped capability and to this connection. A second connection
cannot drain or close it.

A read that should be tracked goes as an `Issue*` carrying `track: Some((subscription, key))`.
`key` is the **mounting side's own** opaque view key, 16 bytes it chose. The peer registers the
read under it before resolving, and answers with the representation and a coverage flag,
`tracked` or `untracked(reason)`.

### 5.2 What one message says

`ChangeFrame::Changed { keys: Vec<[u8; 16]> }`: the mounting side's own keys, coalesced. It
names **only keys the mounting side chose for reads it made**, never a thread name, never the
peer's target and never another subscriber's key. A thread name can reveal a peer's private
structure (a composite that read `urn:file:/home/…/salary.csv`). A key reveals nothing the
mounting side did not already know. This is core's target-matched subscription (`push.md`,
"Add target-matched subscriptions"), keyed by the delivered read's threads on the peer.

The other frames are `Degraded { lost: u64 }` (5.6), `Ended { why: WireError }` (5.3) and
`Ping` (liveness, every 15 s, matching `LIVENESS_TIMEOUT` on QUIC).

### 5.3 How it ends when a grant is withdrawn

The peer rechecks the subscription's clamped capability whenever its grants change. Where a
host already re-reads its grants file live (as `mcp` narrows a running session today), that
re-read is the trigger. A host that reads grants only at start needs the trigger added (build
item 10). If the narrowed
capability no longer covers a tracked read, the peer sends `Ended { Denied(…) }` and closes the
stream. It does not send a `Changed` for that read first: after the grant is gone, nothing more
is disclosed. On `Ended`, for any reason, the mounting side cuts **every** copy it holds through
that subscription.

### 5.4 The order of subscribe, read and store

1. **Subscribe** (once for each mount connection, 5.1) and keep the `Opened` watermark.
2. **Register and read.** The `Issue` carries `track`. The peer registers the key at its current
   watermark *before* it resolves.
3. **Store.** The mounting side stores the answer only if all three hold: the reply says
   `tracked`, no `Changed` naming the key arrived between sending the `Issue` and receiving
   the reply, and the stream is still `Opened`. Otherwise it hands the answer to its caller
   uncached, as today.
4. **On `Changed`,** cut the local copy for each key named. The mounting kernel then re-reads
   on demand.

The race between a cut on the peer and the read is closed on the peer by `push.md`'s watermark.
A cut before registration is seen by the read. A cut between registration and install marks the
install stale, and the peer reports it as `Changed` at once. A cut after install goes through
the reverse map. On the mounting side, frames and replies for one connection are read in order
on one task, so a `Changed` cannot overtake the reply it follows.

### 5.5 A lost connection

**Nothing is kept until the connection is back.** When the stream or its connection drops, the
mounting side cuts every copy held through it and stores nothing new from that mount until a
new `Opened` arrives. Each mounted read then reverts to today's `uncacheable (mounted)` rule,
and says so through `urn:kernel:uncached` with a new reason, `mount-untracked`. There is no
replay and no resume token: a reconnect starts a new subscription and re-reads on demand. A
peer that restarts is the same case (its subscription ids are gone), so no incarnation id is
needed for this.

### 5.6 Bounds, and what happens past each

| Bound | Proposed | Past it |
|---|---|---|
| Subscriptions per connection | 1 | A second `Changes` on one connection is refused with `Conflict`. |
| Subscriptions per peer principal | 16 | Refused with `OverBudget`, naming the bound. |
| Tracked keys per subscription | `max_targets`, capped by the peer at 4096 | The read is answered `untracked(OverBudget)`. The mounting side does not cache it, and nothing else breaks. |
| Queued keys per subscription (peer side) | 1024 | The peer drops the queue and sends `Degraded { lost }`. The mounting side cuts every copy from that subscription, as in 5.5, but keeps the stream. |
| A subscriber that does not read | 2 × `Ping` interval with a full queue | The peer sends `Ended { OverBudget }` and closes. Same as 5.5. |

No bound is ever met by silently dropping a change. Each one either refuses the tracking up
front or makes the mounting side forget what it can no longer vouch for.

---

## 6. Changes along a chain, listings, and versions

### 6.1 A chain of three hosts: A mounts B, and B mounts C

- **What B subscribes to.** B subscribes to C for the reads *B* makes through C, with B's own
  keys. B's copy of a C answer is cacheable on B only while that subscription is `Opened` and
  the read was `tracked`. In B's kernel the copy is an ordinary cached entry whose thread is
  the mounted name, and the `Changed` from C cuts it.
- **What A subscribes to.** A subscribes to B. A's tracked read of `urn:x` is registered in B's
  delivered-answer record under A's key. When C's `Changed` cuts B's copy, B's record for A
  hears that cut through the threads of the answer B handed A, and sends A a `Changed` with A's
  key. No thread name and no key crosses more than one hop.
- **What B may claim to A.** B answers `tracked` only if **every** mounted part of the answer
  is tracked on B: each read through C was `tracked` and B's subscription to C is `Opened`.
  If any part is untracked (C is older, a bound was hit, or the subscription dropped), B answers
  `untracked(reason)`, and A does not cache. Coverage is the minimum along the chain, and a
  middle host never claims more than it holds. When B's subscription to C drops, B cuts its
  copies (5.5). That cut reaches A as `Changed` for every key B handed A from them.

### 6.2 Listings

- **May a host keep a peer's directory until the peer says it changed? Yes, as a tracked read.**
  The mounting side reads the peer's `Entries` with a `track` key on the thread
  `urn:kernel:bindings`, which the peer's kernel already cuts when its bindings change. It
  keeps the directory and the `RemoteNames` built from it until that key is `Changed` or the
  subscription drops. A peer that cannot track it falls back to today's rule
  (`ENTRIES_REDIAL_AFTER`, `CONTRACT_TTL`). Contracts read with `Meta` are tracked the same
  way, which can replace the 5-second `CONTRACT_TTL` for a tracked peer.
- **Can a listing be asked for by prefix? Yes.** `EntriesIn(Via, Some(prefix))` returns only
  the rows under the prefix, after the capability filter `scoped_entries` applies today. A
  mount then asks only for its own namespace. That costs less, and it discloses less: a router
  mounting `urn:shared:` no longer receives the peer's whole capability-scoped catalog.
  `None` is today's full listing.

### 6.3 One wire version or several

There are three wire changes, and ledger #5120 (carry a W3C trace context) also wants the next
version:

| Change | Needs core? | Size |
|---|---|---|
| The path (`Via`, `EntriesIn`) | Yes: `IssueContext::with_depth`, small and additive | Small |
| The W3C trace context (#5120) | No: `W3cContext` already exists here without a serde form | Small |
| Changes (`Changes`, `track`, `ChangeFrame`) | Yes: core's delivered-answer record and target-matched subscriptions, both unbuilt | Large |

**Recommendation: two versions, v12 and then v13.**

- **v12** carries the path and the W3C context together, in **one new call context**:
  `Call::IssueIn(Request, Capability, CallContext)` appended as call tag 10, with
  `CallContext { trace, retries, time_left_ms, w3c: Option<W3cContext>, via: Option<Via> }`.
  `EntriesIn` is tag 11, and the refusal is the existing `DepthExceeded`. Both are per-call
  context of the same shape, and neither waits on unbuilt work.
- **v13** carries changes, once core's record exists.

Bundling all three into v12 would hold a loop fix, a small safety change, behind the largest
unbuilt feature in the set. Bumping three times would cost every face three releases where two
are enough. Each bump stays backward compatible like v8 to v11: a host speaks `7..=13`, and
`for_peer` downgrades each new call to the old one.

**How each face degrades.** The Python, TypeScript (Deno), .NET and Clojure faces mirror the
codec and negotiate their own highest version in the hello. As far as this repository shows
(`docs/wire-hello-design.md`), they are callers, not forwarding hosts; that has not been checked
in each face's repository.

- **A face below v12.** It sends what it sends today, and the host it reaches starts the path
  (depth 0, a fresh nonce). Nothing is lost, because a face that does not forward cannot close a
  loop. Its W3C context does not cross, so the host starts a new trace, as today.
- **A face at v12.** It may send `w3c`. It never sends a `via`, because it is not a hop.
- **Below v13.** A face never subscribes, and simply does not cache mounted answers, as today. A
  host meeting a v12 peer gets every read `untracked` and caches nothing from it, so the chain
  rule (6.1) holds.
- **A face that someday serves** is an older peer for the path (section 4) until it speaks v12.

---

## 7. Decisions for the owner

1. **Is a host on the path an opaque per-request HMAC tag, not a host id?** Recommend yes
   (2.1): it cannot be turned into a denial of someone else's request, and it names no host.
2. **Is a loop the same request coming back, or any request on the same path?** Recommend the
   same request (`Request::id` in the tag, 3.3). A host can then call back into its caller for
   another name, and the depth budget still ends true recursion.
3. **Is the refusal core's existing `DepthExceeded`, never cached?** Recommend yes (3.1). There
   is no new error class, and the hosts are named only in trace notes the caller may read.
4. **Does a forwarding mount always send a deadline (its call deadline when the run has
   none)?** Recommend yes (section 4). It ends the loop through older peers, and it ships on v9.
5. **Does the mounting side forget everything on a lost connection, with no replay?** Recommend
   yes (5.5).
6. **Does a change name only the subscriber's own keys, never thread names?** Recommend yes
   (5.2).
7. **May a middle host claim `tracked` only when every part is tracked?** Recommend yes (6.1).
8. **Are listings tracked on `urn:kernel:bindings` and asked for by prefix?** Recommend yes
   (6.2).
9. **Two wire versions: v12 (path + W3C), then v13 (changes)?** Recommend yes (6.3).

## 8. Build items, one pull request each, in order

| # | Repository | Item | Tests |
|---|---|---|---|
| 1 | ikigai-engine (`ikigai-resolve`) | A forwarding mount sends its call deadline as `time_left_ms` when the run has none, and bounds concurrent forwards per mount (64), refusing the next with `Unavailable`. Wire v9, no version bump. | Two in-process kernels mounting each other over a test resolver: a read ends with `Timeout` within the deadline plus a margin, not a hang. The 65th concurrent forward is `Unavailable`. A read with its own deadline keeps that deadline. |
| 2 | ikigai-cli | Pin the loop as a CLI test: the section 1 topology (two `serve` sockets, `--override` each way) answers `source`, `meta` and `list` within the mount deadline. Lands with or after the engine release carrying item 1. | `tests/mount_loop.rs`: each of the three calls returns an error naming `urn:shared:x` within the deadline. |
| 3 | ikigai-core | `IssueContext::with_depth(n)`: a request that starts at depth `n`, read by `Invocation::depth`, refused by the existing budget. Additive. | A request at `with_depth(63)` whose endpoint issues one sub-request is refused with `DepthExceeded { depth: 65 }` at `with_max_depth(64)`, and is never cached. |
| 4 | ikigai-cli (`ikigai-wire`) | Wire v12 codec: `Via`, `CallContext` (with `w3c`), `Call::IssueIn` (tag 10), `Call::EntriesIn` (tag 11), `MAX_VIA_TAGS`, and `for_peer` downgrades to `IssueWith`/`IssueAs`/`Entries`. Shared vectors for the faces. | Postcard layout pinned byte for byte. A 33-tag `Via` is refused before allocation. `for_peer(11)` drops `via` and `w3c` and keeps `IssueWith`'s fields. Vector-drift covers the new vectors. |
| 5 | ikigai-engine (`ikigai-resolve`) | The path in the mount: draw a nonce, append the tag (`HMAC(path key, nonce ‖ request id)`), carry depth, refuse a repeat with `DepthExceeded`, and add the mount-naming trace note only under a capability that can list a row under the mount (3.2). | A two-host ring refuses at once (well under the deadline) on `source`, `meta` and `list`. `urn:shared:x` one way and `urn:shared:y` the other way both answer. A forged tag from a third party does not refuse. A caller that cannot list the mount's rows sees "a host you cannot see". After a refusal, `<stem>:ikigai:mount-unavailable` still reports the peer as answering. |
| 6 | ikigai-cli (`ikigai-ipc`, `ikigai-quic`) | The servers read `Via` and start the request at `depth + 1` with the path installed. `EntriesIn` with a prefix filters after `scoped_entries`. | The item 2 test now asserts an immediate refusal. A v11 client gets today's behavior. A prefix listing returns only that prefix's rows, and none outside the capability. |
| 7 | ikigai-cli (`ikigai-web`, the door) and the faces | #5120: a door's `traceparent` rides `CallContext::w3c` to a v12 peer. Each face adds `w3c` to its v12 codec. | A traced door read through a mount shows the same W3C trace id on both hosts. A v11 peer gets no `w3c` and answers. |
| 8 | ikigai-core | Delivered-answer record and target-matched subscriptions (`push.md` follow-ups 1 and 2). This is the prerequisite for v13. | As listed in `push.md`. |
| 9 | ikigai-cli (`ikigai-wire`) | Wire v13 codec: `Call::Changes`, `ChangesOpen`, `ChangeFrame` (`Opened`, `Changed`, `Degraded`, `Ended`, `Ping`), the `track` field, and the `tracked`/`untracked` reply flag. | Layout pinned, `for_peer(12)` drops `track`, and frames are bounded. |
| 10 | ikigai-cli (servers) | The peer side of changes: subscription per connection, keys registered before resolve, `Changed` from the record, the bounds in 5.6, and `Ended { Denied }` on a narrowed grant. | One test for each row of 5.6. A cut racing the read reports `Changed`. A narrowed grant ends the stream with no `Changed` after it. A second connection cannot drain the subscription. |
| 11 | ikigai-engine (`ikigai-resolve`) | The mounting side: subscribe, store only when `tracked` and unraced, cut on `Changed`, cut everything on `Ended`, `Degraded` or a drop, and the `mount-untracked` uncached reason. | A mounted read is a cache hit the second time, and fresh after the peer writes. A dropped connection makes the next read go to the peer. Untracked replies are never stored. |
| 12 | ikigai-engine + ikigai-cli | The chain: a middle host claims `tracked` only when every part is tracked, and passes changes on. Tracked listings on `urn:kernel:bindings`. | Three hosts: a write on C reaches A's cache as a cut. C at v12 makes B answer `untracked`, so A caches nothing. A binding added on the peer refreshes the mount's directory without waiting for `ENTRIES_REDIAL_AFTER`. |

Items 1 and 2 stop the hang on their own and need no wire bump. Items 3 to 6 make the refusal
immediate. Items 8 to 12 are #4113.
