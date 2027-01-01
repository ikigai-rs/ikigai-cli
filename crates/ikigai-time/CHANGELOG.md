# Changelog

## Unreleased

Wall-clock scheduling (ledger #4518): `urn:time:schedule` takes `at=` and `cron=` with
`zone=` and `missed=`, beside `every=` and `after=`. Additive: the next release is a 0.10.x.

- `Schedule` is unchanged. A wall-clock job is registered with the new
  `JobRegistry::schedule_wall_clock` (and `schedule_wall_clock_with_timeout`), which takes a
  `WallClock`. New public items: `WallClock`, `Missed`, `WALL_CLOCK_POLL`, `MISSED_GRACE`,
  `CLOCK_BACK_LIMIT`, `CRON_HORIZON_YEARS`, `MAX_CRON_BYTES`, `MAX_AT_BYTES`, `FIRST_YEAR`,
  `LAST_YEAR`, `JobRegistry::next_run`. `TimerHandle` is now `Clone`.
- New dependencies: `ikigai-tz` (its `resolve_local` places each local time), `chrono`,
  `chrono-tz`, and `croner` 5.1.3 (MIT) for the five cron fields. All build for
  `wasm32-unknown-unknown`.
- The next run is the earliest PLACED match after the last run, so no run is lost where the
  clock skips (`*/15 2 * * *` runs four times on New York's spring change).
- A time outside 1970 to 9999 is refused before it is placed, and every instant shown or
  computed (a clock reading included) is held inside those years: nothing shown under the
  registry's lock can panic.
- A clock read earlier than at the last poll works the next run out again (see
  `CLOCK_BACK_LIMIT`). `missed=skip` judges the latest run due, and a skip is said beside the
  last output instead of replacing it.
- A cron rule is stored as its five fields joined by single spaces; croner's `L`, `W`, `#`,
  `?` and `+` are refused; `cron=` is limited to 256 bytes and `at=`/`zone=` to 64.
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
