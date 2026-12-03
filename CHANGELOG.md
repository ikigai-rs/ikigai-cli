# Changelog

## Unreleased

**Post-quantum key exchange on every QUIC door and the HTTPS face** (ledger #2014).
`ikigai-quic` moved from rustls's `ring` provider to `aws-lc-rs`, and offers the
X25519MLKEM768 hybrid first, so a recorded session between two peers on this release is not
open to harvest-now-decrypt-later. A peer that offers only classical X25519 (an older release,
or a client library without ML-KEM) still connects. Nothing persisted changes: the
stateless-reset key is the same HMAC-SHA256 under aws-lc-rs. Building now compiles
`aws-lc-sys` (a C library) with the platform C compiler; no cmake or nasm is needed.

## 0.7.0

Moved to ikigai-core 0.5.7 as part of the core 0.5 cascade (ledger #4674).
