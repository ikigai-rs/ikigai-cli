# Changelog

## Unreleased

Wall-clock scheduling (ledger #4518): `urn:time:schedule` takes `at=` and `cron=` with
`zone=` and `missed=`, beside `every=` and `after=`.

- `Schedule` gains a `WallClock(WallClock)` variant. `Schedule` is not `#[non_exhaustive]`, so
  an exhaustive `match` on it no longer compiles: the next release is a minor, 0.11.0.
- New dependencies: `ikigai-tz` (its `resolve_local` places each local time), `chrono`,
  `chrono-tz`, and `croner` 5.1.3 (MIT) for the five cron fields. All build for
  `wasm32-unknown-unknown`.
- `JobRegistry::next_run` reads a wall-clock job's next run. `TimerHandle` is now `Clone`.
- `every=` and `after=`, their replies, their `urn:time:jobs` lines and triples, and every
  existing refusal are unchanged, except that giving two of `every=`/`after=` is now refused
  instead of `every=` silently winning.

## 0.10.0

Moved to ikigai-core 0.5.7 (the core 0.5 cascade, wave 3, ledger #4661), released from the
`release-leaves-core-0.5` branch.

- ikigai-core 0.4.3 -> 0.5.7. Core's types are in this crate's public API, so the move is a
  minor (0.9.1 -> 0.10.0).
- ikigai-resolve 0.7.1 -> 0.8.0, the published release on ikigai-core 0.5.
- No source change was needed, and no refusal or wire format reads differently.
