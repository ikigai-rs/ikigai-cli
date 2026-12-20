# Changelog

## Unreleased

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
