# Changelog

## Unreleased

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
