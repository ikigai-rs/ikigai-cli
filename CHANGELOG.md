# Changelog

## Unreleased

**Grouped inputs in generated Lisp aliases** (ledger #5737). Scheme and Emacs Lisp aliases
now take a group's piped member after its required inputs. Pass `#f` in Scheme or `nil` in
Emacs Lisp for that slot, followed by another group member's name and value, to choose the
other member. The generated comments and docstrings explain this calling form.

**A PATCH with a query patched another document** (ledger #5749). In `ikigai-web`, a `PATCH`
with a query (`PATCH /doc?item=5`) replaced the item it named with a patched copy of another
document, the one read without the query, and answered `200`. It now reads and writes the same
item; an absent item is a `404`. An argument that the read and the write do not take alike
(one declares it and the other does not, or the write replaces it with its own, as `client`)
is refused by name, and nothing is written. Conditional writes are checked as before. See
`crates/ikigai-web/CHANGELOG.md`.

**`urn:time:schedule` runs at a wall-clock time, and by cron** (ledger #4518). Beside
`every=` and `after=`, a job can run once with `at=2027-02-01T09:00 zone=America/New_York` (an
`at=` with its own offset or `Z` needs no zone) or by the five standard cron fields with
`cron=0 9 * * 1-5 zone=America/New_York`, read by the `croner` crate (MIT, 5.1.3). Exactly one
of the four is allowed; none or two is refused by name (before, `every=` with `after=`
silently ran `every=`). Each run is a local time placed in its
zone by ikigai-tz's `resolve_local`: a time the clock skips runs at the instant after the gap,
and a time that happens twice runs once, the first time. The next run is worked out from the
wall clock each time, never by adding a day, and a clock set back or forward while a job waits
still runs it at its local time, once. `missed=run` runs a run missed while the machine slept
once on waking, however many were missed; `missed=skip` waits for the next (the default for
`cron=`; `run` is the default for `at=`). An `at=` already past is refused with the time the
host believes it is, and a rule that never runs (`0 0 31 2 *`) is refused when it is
registered. `urn:time:jobs` shows a wall-clock job's rule, zone and next run with its offset,
as text and as Turtle (`ik:at` or `ik:cron`, `ik:zone`, `ik:missed`, `ik:nextRunAt`); existing
lines and triples do not change. A wall-clock job runs under the permissions of whoever
scheduled it, as every job does. Jobs still live in memory only: a host that restarts has lost
them. `every=` and `after=` behave exactly as before. Every match of a rule is placed and the
earliest placed instant runs, so no run is lost where the clock skips (`*/15 2 * * *` runs four
times on New York's spring change). A time outside 1970 to 9999 is refused. A clock set back
by three hours or more is taken to have been wrong, and a run may then happen again.
`missed=skip` judges the latest due run, and a skip is said beside the last output. The cron
rule is the five standard fields (croner's `L`, `W`, `#`, `?` and `+` are refused), at most
256 bytes. `urn:host:health` no longer calls a weekday cron job stale at night. The API is
additive: `Schedule` is unchanged, and a wall-clock job is registered with
`JobRegistry::schedule_wall_clock`.

**`ikigai-quic`: a byte limit for one streamed answer** (ledger #5272).
`QuicResolver::issue_streamed_within` takes the most bytes of answer a caller expects. Past it
the call, or the read of its body, ends with `OverBudget` and a message that names the limit:
"the streamed answer is larger than the N-byte limit the caller set; the stream was canceled".
The call's stream is canceled, so the producer stops. The answer is never held whole to find
out. A first frame longer than the limit plus 64 KiB for its head is refused from its length
prefix, before anything is allocated; a traced call's gets 8 MiB more, for the spans beside
the answer. Before, a collected reply frame of up to 64 MiB was
allocated and read whole. A streamed body is counted one chunk (at most 256 KiB) at a time.
Against a peer older than wire v10 the collected message is still read under that peer's
64 MiB bound, then refused. `issue_streamed` is unchanged. The same report said `connect_with`
panics inside an async runtime. It does not: the dial already runs on the resolver's own
runtime. A new test dials, resolves and drops inside a current-thread runtime, beside the
multi-thread tests. Additive, a patch.

**Serving deadlines use the kernel clock** (ledger #4303). IPC and QUIC rebuild a
caller's remaining time on the serving kernel's clock. An external host serving a kernel
without a clock now refuses calls carrying a deadline with `Unsupported`; configure the
kernel with `with_clock(Arc::new(SystemClock))` to accept them. No wire version changes.

**Newer ikigai crates.** ikigai-layers 0.14.4, ikigai-rdf 0.7.3, ikigai-reason 0.7.1,
ikigai-sparql 0.7.3, ikigai-engine and ikigai-resolve 0.8.3, and ikigai-encrypt 0.7.1. What a
person can notice:

- A write to a layer, a conversion, and a query source are checked before they are parsed. One
  that comes to more than the limit once parsed is refused with the limit and what to change.
  Entries already stored still read.
- `delete` with nothing after the target sends no empty `content`. To send an empty value, write
  `content=""`.
- `sink` refuses a leading `name=value` word when the target does not declare that name. To write
  the word as text, use `content="a=b"`.
- A value given to a read that takes none is refused, as in `source urn:test:fixed hello`.
- `urn:encrypt:*` and a space key accept post-quantum hybrid keys (`age-keygen -pq`) beside X25519
  ones. Files and tuples sealed by older releases still open. An older release cannot open what
  was sealed to a hybrid key.

**Design note: what crosses a mount next** (ledger #5570). `docs/design/mount-crossing.md`
proposes three additions to what crosses a mount. The first is the path a request has taken: a
per-request opaque tag for each host plus a depth across hosts. A loop is refused with a new
error class that says the request came back and that a mount is the thing to fix. The second
is the owner's changes: a subscription whose messages name only the mounting side's own keys,
with each expiry sent as time left. The note reproduces on this release the hang it addresses:
two hosts that each `--override` one prefix to the other give no answer until the caller's
300-second transport deadline. It measures why. A Unix-socket mount forwards one call at a time
under a lock, so a deadline sent with the request does not end the loop. It proposes a bound on
forwards for each caller and identical request, set by the operator, and shows which parts of the changes a
host library can build on core's `Kernel::listen` today. The third is the
context a request runs in, sent by name: today a mounted prefix drops it, so `as-of=` through a
mount answers with the live time. It ends with fifteen decisions, all accepted, and
nineteen build items. Documentation only; nothing in the binary or the libraries changes.

**`ikigai mcp` lists a mounted host once per `tools/list`** (ledger #5569). Each templated
tool was described by `Kernel::describe_pattern`, which lists the whole space again to find
one entry. A mounted host answers every listing with its whole directory, so one mount took
35 s to list its tools. Each tool is now described by the same `Meta` probe the selection walk
made, and kept only if it is the contract the walk found. `tools/list` lists each mount once,
and `tools/call` lists it once, down from two or three: the grant and the evidence are applied
to that one listing. The tools, their names, schemas, descriptions and order, and every refusal
sentence are unchanged. With a peer that takes 200 ms per listing and 20 templated tools,
`tools/list` went from 4.61 s to 0.21 s and `tools/call` from 0.40 s to 0.21 s. Internal, a
patch.

**`ikigai-identity`, part 4 of 4: upgrade fixtures** (ledger #5518). The fixture generator,
`crates/ikigai-identity/tools/fixture-tag/` (a script and a software passkey authenticator,
run by hand, never in CI), and ten fixtures in `tests/fixtures/tag/`, from `ledger-v0.18.0` to
`ledger-v0.28.6`, each written by that tag's own binary. `tests/upgrade_fixtures.rs` runs over every directory there:
passkeys carried, a backup for each rewritten file, a second start that writes nothing, and
the tag's sessions still authenticating under the same token hash. Torn-file fixtures (an
empty `clients.json`, `log_seen` past the log's end, an unknown sessions format), and gonk's
`upgrade_from_tags` tests ported with their two crash tests. The crate gains a README and its
own CHANGELOG with a `0.1.0-rc.1` heading. It stays `publish = false`: the first release waits
for its owner's decisions. Nothing else in the workspace changes.

**`ikigai-identity`, part 3 of 4: sessions** (ledger #5517). Copied without change
from `ikigai-gonk` at `457bccd6`, in `sessions`, `site` and `bounds`:

- `sessions.json` with its format 1 to 2 step and its one-time backup, and `sessions_unsaved`
  (gonk's ledger #5514).
- Sealed challenges, and the session proof with its nonces.
- Registration, sign-in, re-assertion and widening by invite (`SessionStore::register`,
  `login`, `reassert`, `add_grant` and its preview), checked by `ikigai-passkey`.
- `authenticate` (gonk's `identity_at`, in its order) and `signed_in`.
- The `passkeys.log` tail, and every sign-out (`logout`, `logout_session` with
  `SessionSignOut`, `logout_all`, `logout_credential`).
- `Site` with its cookies, and `Bounds::parse`, which names each key under the host's prefix.
- The proof gate (`SessionStore::gate`) by a new required `ScopePolicy::keeps_without_proof`.

`Host` gains `cookie_name`, `audit` (an `AuditSink`), `bounds` and `proof_domain`. `invite::redeem`
and the `refuse_*` checks are now private to the crate: a host registers through `register`.

One change is not a copy: a random draw that comes back all zeros is refused, for an invite
code, a new person id, a challenge's seal key and nonce, and a session token.

`SessionStore::open` runs the people migration first, as gonk does. Open one per state
directory: `sessions.json` has no lock. Still `0.1.0-rc.1` and `publish = false`; nothing else
in the workspace changes.

**`ikigai-identity`, part 2 of 4: people, passkeys and invites** (ledger #5516). Copied
without change from `ikigai-gonk` at `4d5d4d6f`: people and passkeys in `clients.json` and the
people migration with its backups (`people::migrate`, `checked_passkeys`, …), `passkeys.log`
(`passkeys_log::grant_changes`), reading and redeeming an invite (`invite::redeem`,
`invite_grant`, the `refuse_*` checks) and the operator's passkey commands (`operator::invite`,
`invite_person`, `revoke`, `end_sessions`, `attach`, `add_grant`, `remove_grant`,
`resolve_person`, `passkey_people`, `former_principals`). `Host` gains `name` and `random` (a
`Random` trait, with `OsRandom`). An invite code is never written: `invites.json` keeps its
SHA-256. Still `0.1.0-rc.1` and `publish = false`; nothing else in the workspace changes.

**New crate `ikigai-identity`, part 1 of 4: files, certificates and grants** (ledger #5515).
A host's identity files as a library, copied without change from `ikigai-gonk` at `4d5d4d6f`: the
state directory's paths and per-file locks, the atomic private write (temporary file,
`sync_all`, rename, mode 0600; the directory 0700), the QUIC certificate map in `clients.json`
(`certificate::enrol`, `unenrol`, `rotate_enrolment`, `remove_client`, `client_iri`, …), the
grant writers (`operator::put_grant`, `set_grant`) and the grants respelling
(`migration::respell_grants`). Everything a host decides is a field of `Host`; errors are a
typed `IdentityError` whose text is the host's sentence before the move. It has its own version
line, `0.1.0-rc.1`, and is `publish = false` until part 4, so this release does not carry it.
Nothing else in the workspace changes.

**A mounted QUIC peer that is down is an error, not a dropped connection** (ledger #5506). A
`--pending` mount dials on first use. When that dial failed inside a door (`serve --http`), the
request's task panicked and the client got an empty reply. The door now answers 503, and the next
read dials again.

**`ikigai-web` refusals by `Accept`** (ledger #5417): with the new `ErrorBody::ByAccept` setting, a
door answers a refusal as JSON to a program that prefers JSON, as a page to a browser, and as a
sentence to htmx and anyone else, with `Vary: Accept`. It is off by default. Additive, a patch.
See `crates/ikigai-web/CHANGELOG.md`.

**⚠ A door with layers will NOT start on this version until a one-time step is done**
(ledger #5505). `ikigai serve quic://` now hosts layers through ikigai-layers 0.14.2 (from
0.13.0), which seals layer state only to a post-quantum hybrid identity: the key file's FIRST
identity must be `AGE-SECRET-KEY-PQ-1…` (`age-keygen -pq`), older X25519 identities may follow
it. A key file that begins with an X25519 identity, as every earlier release used, is refused at
start, saying both ways:
- a key file on disk: start the door ONCE with `--layers-reseal`; it keeps `<key>.before-hybrid`
  and `<state>/.before-hybrid-<time>/`, adds a hybrid identity on the key's first line and seals
  every file to it;
- a key handed over in memory (under `/run`, `/var/run`, `/dev/shm`, `$XDG_RUNTIME_DIR` or
  `$CREDENTIALS_DIRECTORY`, or on Linux on `tmpfs`/`ramfs` or a file system the door cannot
  identify): `--layers-reseal` is REFUSED there and changes nothing, since the new identity would
  be lost when the unit stops. With age 1.3.0 or newer (`-pq` arrived there), run
  `age-keygen -pq -o new.key`, put its line first in the STORED key with the old identity after
  it, store that, delete `new.key`, and start once with `--layers-reseal` (which then warns once,
  naming the public recipient the STORED key must begin with).

Going back to 0.8.2: the key and the program change together, since 0.8.2 cannot read a hybrid
key. A key file on disk: restore `<key>.before-hybrid`. A key held in memory has no
`.before-hybrid` copy: keep the old stored credential and put it back. Either way, stop the
door, then move everything else in `<state>/` out first (it is sealed to the hybrid key, which
0.8.2 cannot open; moving the copy over it stops on folders that are not empty, and merging
leaves files that keep 0.8.2 from starting), and only then move the copy back:

```sh
S=<state>
mkdir "$S.after-hybrid"
find "$S" -mindepth 1 -maxdepth 1 ! -name '.before-hybrid-*' ! -name host.lock -exec mv {} "$S.after-hybrid/" \;
B=$(ls -d "$S"/.before-hybrid-* | tail -1)
find "$B" -mindepth 1 -maxdepth 1 -exec mv {} "$S/" \;
rmdir "$B"
```

Entries written after the upgrade stay in `<state>.after-hybrid`, and the old release does not
have them.
Also from 0.14.1: `last=` reads and a byte bound on answers. From 0.14.2: feeds as RSS 2.0
(`as=application/rss+xml` on `urn:layer:{layer}:graph`); a write's feed event can be read at once
(ledger #5495); and a full hourly limit on the public join or the enrollment lobby is now a
retry-after refusal, HTTP 429 instead of 503, so a client that retries only on 503 must handle
429 too. The workspace's test-only `age` moves to 0.13.0
with `legacy`. A MINOR, not a patch: an existing deployment's door stops starting until an
operator acts, which is a break in what a running install does on upgrade.

**`ikigai-web` `?description` lists what the door accepts** (ledger #5424): a write is
listed under `post` and `put`, and `patch` where the caller may also read. Inputs the door supplies (`received`, `client`,
`principal`, `content-type`) are left out, and the responses include 409, 412 and the other
statuses the door can give. See `crates/ikigai-web/CHANGELOG.md`.

**`ikigai-wire`** (ledger #5463) no longer pulls in `heapless` or `atomic-polyfill`
through postcard. This patch leaves the wire format unchanged.

**`ikigai-web` event streams under a door's principal** (ledger #5416): a page served through a
door that sets `EdgeConfig::principal_fn` now hears cuts on `/_ikigai/push`; before, the stream
opened and stayed quiet. Additive, a patch. See `crates/ikigai-web/CHANGELOG.md`.

**Workspace and UI watchers** (ledger #5370): temporary staging names from file writes
no longer appear as kernel threads. Rename destinations and external edits and deletes still
invalidate their cached reads. Requires `ikigai-fs` 0.7.1 for its staging-name predicate.

**`curve25519-dalek` 5.0.0 → 5.1.1 in the lock** (ledger #5309, RUSTSEC-2026-0620). The
advisory covers the AVX-512 backend on x86_64 builds that turn it on; for signatures, its worst
stated result is that a valid signature is refused. The 5.x line is reached through
`ed25519-dalek` 3 by `ikigai-web` with its `oauth` feature (`jsonwebtoken`) and by `ikigai-p2p`
with `p2p` (`libp2p-identity`). The `ikigai` binary links neither under any feature. Only the
lock changes. The `curve25519-dalek` 4.1.3 that `ed25519-dalek` 2 brings in, which the
`ikigai` binary does link, is also covered by this advisory and is not moved here.

**MCP version negotiation** (ledger #5374): clients requesting `2025-03-26` now
receive `2024-11-05` and its tool result format. The server continues to offer
`2025-06-18` for newer or unknown versions and when no version is supplied.

**`ikigai-web` can act as an OAuth 2 resource server** (ledger #4246, #3645), behind the new
`oauth` feature, off by default. A host turns it on, builds an `ikigai_web::ResourceServer` with
a named issuer, the address of its key set and this door's audience, and sets
`EdgeConfig::oauth`. Nothing changes for a host that does neither: `Refusal` is unchanged, and the
new `EdgeConfig` field exists only with the feature and defaults to `None`. See
`crates/ikigai-web/CHANGELOG.md`.

## 0.8.2

Every workspace member moves to 0.8.2 in lockstep, a patch. Nothing persisted changes.
`ikigai-web` and `ikigai-wire` list their own changes in `crates/*/CHANGELOG.md`; the ones a
host may notice are a `415` with `Accept-Patch` where an unsupported `PATCH` type used to get a
`412`, and a `413` a sending client can read to its end.

**A streamed QUIC call no longer waits forever for a peer that allows no call** (ledger #5271;
`ikigai-quic`). If a peer accepted the connection but granted no stream,
a streamed call (`QuicResolver::issue_streamed`) waited for it forever. The client's keep-alive
pings were acknowledged, so the connection never went idle. Now one call deadline covers the
whole opening of a streamed call: the redial, opening the stream, writing the request and
reading the first frame of the answer. This is the same deadline that already covers a plain
call's whole round trip. When it runs out, the call fails with a timeout that names the peer
(`the peer at quic://… did not answer within …`), and the next call redials. An upload body
is not timed, as before: each write waits for the peer's flow control. A long answer that
keeps streaming is still read to the end, and `with_call_timeout(None)` still means no limit.

The layers HTTPS front now sends `Retry-After` on a `429` when the kernel specifies a
wait (ledger #5232). GET and HEAD report the same delay, rounded up to at least one
second. The JSON body is unchanged.

In either REPL, `script <iri>` runs without changing an open Lisp buffer. Lisp blocks
(`:lisp` through `:end`) keep working in stored scripts and shell scripts (`ikigai <file>.iki`
and `--script`). An unmatched delimiter now reports its line and how to fix it.

**Line editing in the plain REPL** (ledger #5191). In a terminal, `--plain` and `--quiet` now
read each line through a line editor ([`rustyline`](https://crates.io/crates/rustyline) 19):
`↑`/`↓` recall earlier lines, `←`/`→`/`Home`/`End` move along the line, `Ctrl-R` searches, and
`Ctrl-D` at an empty line or `Ctrl-C` ends the session. Before, the arrow keys put escape codes
such as `^[[A` into the line, which then failed as an unknown command. History is shared with
the full-screen REPL: with `history on`, both read `~/.ikigai/history` at start and append
each line to it. The editor redraws only the current line (and clears the screen on
`Ctrl-L`), writes no color, and runs each line of a pasted block in turn, as before. It is used
only when stdin and stdout are both terminals and `TERM` is not `dumb`; piped and scripted
input is read exactly as before, so transcripts and replays are byte-identical
(`tests/line_editor.rs`).

## 0.8.1

**Conditional HTTP writes** (ledger #5184). `ikigai-web` now checks `If-Match` and
`If-None-Match` against the view selected by `as=` or `Accept`. A current JSON
ETag works when you select JSON again on the write. On a write-only resource,
`If-Match` now returns `412` instead of `500` and explains why the check cannot
run. `If-None-Match: *` lets the write proceed because there is no readable view.
When no readable view matches the request, `If-Match` returns `412` and
`If-None-Match` lets the write proceed.
The check now carries GET’s query arguments; if its read cannot be formed,
`If-Match` returns `412` and `If-None-Match` lets the write proceed.

## 0.8.0

**0.8.0: a default build has no C++ in it; RocksDB is opt-in** (ledger #5133, #5146). RocksDB is
now the `rocksdb` feature of `ikigai-cli` and `ikigai-embedded`, off by default, and `store`
implies it. The default, `quic` and `quic,web` builds compile no C++: they need a C compiler,
and no longer a C++ compiler, libclang or `cmake`. Every workspace member moves to 0.8.0 in
lockstep, a minor because a default capability is removed. `--help` says whether this build
has `browse.store` and `store = true`. A start under a `HOME` with no `~/.ikigai` yet now creates
the store directory and its parents, where RocksDB used to abort with `While mkdir if missing`.

**Upgrade:** if you configured the browse archive (`browse.root`), reinstall with `rocksdb`
added to the features you use, for example
`cargo install --locked ikigai-cli --features quic,web,rocksdb`. A build without it refuses to
start when `browse.root` applies to the instance: exit 2 and one line naming the store and that
command. Nothing in the store directory is opened or changed, so the archive 0.7.0 wrote is used
again after the reinstall. A `store` build is unchanged, since `store` implies `rocksdb`.
`store = true` in a build without `store` was silently ignored; it now prints one line on stderr
naming the dataset that was not opened and the reinstall command, and the run carries on.
The tests that prove this start from a browse store the released 0.7.0 binary wrote
(`crates/ikigai-cli/tests/fixtures/browse-store-0.7.0/`, regenerated by its `make.sh`), in
`crates/ikigai-cli/tests/upgrade.rs`: `a_default_build_refuses_a_browse_store_0_7_0_wrote` and
`a_default_build_refuses_the_store_after_a_rocksdb_build_reopened_it` (exit 2, the reinstall
line, every file's SHA-256 unchanged), and `a_rocksdb_build_reopens_the_store_0_7_0_wrote` and
`a_rocksdb_build_reopens_the_store_after_a_default_build_refused_it` (the annotation 0.7.0 wrote
reads back; 0.8.0 migrates nothing, and only RocksDB's own files change). Going back to 0.7.0
after 0.8.0 has opened the store also works; that was checked by hand with the 0.7.0 binary.

**Full-screen Lisp programs are no longer altered by TUI reads** (ledger #5169). The
clock, Control tab, runbook and docs loads, and runbook steps no longer enter an open
`:lisp` buffer, so a multi-line program evaluates as typed. The build requires
ikigai-engine, ikigai-resolve, and ikigai-intray 0.8.1.

**Linux release binaries, and `cargo binstall`** (ledger #5157). An `ikigai-cli-v*` release now
carries `ikigai` for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` as well as
`aarch64-apple-darwin`, built with `--features quic,rocksdb`. The Linux builds run in the
manylinux_2_28 image, so they need glibc 2.28 or newer (RHEL, Rocky and Alma 8 and 9, Amazon
Linux 2023, Debian 10+, Ubuntu 20.04+, Fedora) and no compiler. They are not signed: check them
with their `.sha256` and attestation, as for darwin. `cargo binstall ikigai-cli` downloads the
release archive for those three targets instead of compiling. CI's `binstall template` job
checks that the binstall template names the archive the release workflow publishes.

**Upgrade:** nothing persisted changes, and existing darwin releases keep their assets.

**The release binary is signed and notarized** (ledger #4983). From this release on, the `ikigai`
binary attached to an `ikigai-cli-v*` release is signed with a Developer ID Application
certificate under the hardened runtime, with a secure timestamp, and notarized by Apple, so a copy
saved by a browser passes Gatekeeper (online, since a bare binary cannot carry a stapled ticket).
It holds one entitlement, calendars, which the hardened runtime requires for `urn:personal:*`'s
EventKit reads. `codesign -dv --verbose=2 ikigai` shows the Developer ID authority. The release
workflow also takes `publish=false` on a manual run: a dry run that keeps the signed archive as a
run artifact and touches no release.

**Upgrade:** nothing persisted changes. macOS asks once more for calendar access and for any
Keychain item an unsigned or self-built `ikigai` was allowed to use, because a different signer is
a different applicant; allow it again.

**A new install's secrets are encrypted at rest** (ledger #4548). With no `[secret]` section,
the embedded host now chooses its default secret store through ikigai-secret 0.6.0's
`found_install` and `SecretConfig::for_host`. An install from before (Keychain items, a file
store holding a secret, or `IKIGAI_SECRETS` set) keeps exactly the store it had, and an
interactive start prints ikigai-secret's one-line notice saying how to move to an age-file
store. A config home with nothing in it gets an `age-file` store in `~/.ikigai/secrets`, sealed
to an X25519 key file `secret.key` (`$CREDENTIALS_DIRECTORY`, else the config home) that the
host makes `0600` on the first write and never remakes: a store whose key file is gone refuses
every read and write, naming the file. That store has no recovery recipient yet, so an
interactive start says once that losing the key file loses the secrets, naming the file; real
identities and a recovery recipient come next (ledger #4495). A section's `age-file` store may
use `identity = "default"`; any other identity stops startup with exit 2. fnox is not used.

**Upgrade:** no secret moves, and an existing install keeps its store unchanged. A malformed
`[secret]` section still stops startup with exit 2. **A new install cannot downgrade past this
release:** an older release reads the same `~/.ikigai/secrets` directory as a plaintext file
store and would serve the age ciphertext as raw bytes, not the secrets. Going back means setting
each secret again in the older release's store.

**The contact-inquiry holding stage can run on a timer in shadow mode** (ledger #4861).
`<config home>/inquiry-holding.json` mounts `urn:iki:inquiry:stage:name:holding`, and its optional
`job` runs the stage on a timer in `ikigai serve`. The `mode` defaults to `shadow`, which is read-only
and writes one stderr line per eligible tuple with its ID, would-be class, score, and reason.
Shadow never takes or moves a tuple. Set `mode` to `live` explicitly to allow moves. Invalid settings
stop startup with exit 2 and name the key. New in `ikigai-embedded` are the public `inquiry_holding`
module with `start_for_serve` and `Clone` on `MountSpec`.

**Upgrade:** new configuration only. A config home without `inquiry-holding.json` runs exactly as before.

**QUIC identities take a key algorithm** (ledger #4709). `ikigai cert generate --key-algorithm
ecdsa-p256|ecdsa-p384` (and `cert add-client`, same flag) chooses the key; the default is
`ecdsa-p256`, unchanged. Another value is refused before anything is written. New in
`ikigai-quic`: `KeyAlgorithm` (`#[non_exhaustive]`) and `generate_with`; `generate()` still
writes P-256. The README describes re-enrolling a client with an overlap (two fingerprints, one
principal) and re-pinning a re-keyed door.
The upgrade test's fixture (a throwaway 0.7.0 certificate and its private key) and the one test
that reads it stay in the repository and are not part of the published `ikigai-quic` crate.

**Upgrade:** nothing persisted changes shape and existing P-256 identities keep working (a test
connects this build, as door and as client, to an identity written by the published 0.7.0). A
P-384 identity presented to an OLDER door or client works: measured against ikigai-cli 0.7.0 as
published on crates.io, a 0.7.0 door admits an enrolled P-384 client as its principal, a 0.7.0
client connects to a P-384 door it pins, and 0.7.0 itself serves and connects with P-384
certificate files. Releases before 0.7.0 were not measured.

**Layers HTTPS tokens expire, follow their certificate, and can be bound to it** (cli PR 777,
ledger #4544). A token minted with `ikigai layers-token mint` now has a lifetime:
`--lifetime <n>d|<n>h`, 90 days by default and 365 at most, and `mint` and `list` show when it
expires. On every request the front reads the QUIC door's live client trust list and refuses a
token whose bound certificate was removed from `clients/`, is not yet valid, or is past its
`notAfter`. The front's TLS now asks for a client certificate without requiring one: a
certificate that is presented must be the token's bound one, and `mint --require-cert` refuses
a request that presents none. A browser that holds client certificates may show its certificate
picker when it opens the front; choosing none still connects. Each refusal is a `401` whose
message says why and what to do next. New in `ikigai-quic`:
`https_server_tls_asking_client_cert`, `pinned_https_client_tls_presenting` and
`certificate_window`.

Upgrading: a token an older release wrote has no expiry. The front's first start on this
release gives each one the default 90 days, counted from the later of its mint time and that
first start (recorded once in `layer-tokens.json.first-start`). It first copies the file to
`layer-tokens.json.bak-<UTC time>` and prints one line on stderr saying how many tokens it
changed. There is nothing to do by hand, and an older release still reads the upgraded file.

## 0.7.0

Moved to ikigai-core 0.5.7 as part of the core 0.5 cascade (ledger #4674). Core's types are in
every member's public API, so a minor for each, in lockstep.

**Post-quantum key exchange on every QUIC door and the HTTPS face** (ledger #2014).
`ikigai-quic` moved from rustls's `ring` provider to `aws-lc-rs`, and offers the
X25519MLKEM768 hybrid first, so a recorded session between two peers on this release is not
open to harvest-now-decrypt-later. A peer that offers only classical X25519 (an older release,
or a client library without ML-KEM) still connects. Nothing persisted changes: the
stateless-reset key is the same HMAC-SHA256 under aws-lc-rs. Building now compiles
`aws-lc-sys` (a C library) with the platform C compiler; no cmake or nasm is needed.

**`trace` records one root per request** (cli PR 787). On a terminal the REPL's text-face
adapter read the target's contract again inside every issue, and `trace` printed that read as a
second root beside the real request, with the answer's preview, so one resolution looked like two
executions. The adapter now uses the engine's presentation hooks: the engine reads the contract
once, shared with argument routing, and the adapter issues nothing of its own. Which face a read
gets is unchanged.

**`urn:tz:now` reads the pinned or operational clock** (cli PR 785, ledger #4692), not the
invocation's `now()`.

**A decision passkey's assertion is bound to the one link it approves** (cli PR 776, ledger
#4545). Used-link claims now persist in `decision-claims.json` beside the verifying key, and an
enrolled host writes a `passkey-required` marker and fails closed if its credential file goes
missing; `urn:passkey:unrequire` lifts that deliberately. Upgrade: a host whose credential file
already holds a credential gets the marker on its first read under this release, with one stderr
line; a host that never enrolled stays as it was.

**The runbook's demo steps fetch `https://iriref.org/people/bsletten`** (ikigai-runbook 0.6.1)
instead of w3id.org.

Also: a table of every authority input per host (cli PR 680, ledger #2950). Persisted state
changes only for decision links and passkeys, as above. A deploy change: rebuild `--locked`.
