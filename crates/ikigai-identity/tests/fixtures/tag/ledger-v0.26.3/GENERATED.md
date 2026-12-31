# ledger-v0.26.3

Written by `tools/fixture-tag/fixture-tag.sh ledger-v0.26.3`, by running that tag's own binary.

| Field | Value |
|---|---|
| Tag | `ledger-v0.26.3` |
| Commit | `f7ee4576deff6e8ccab92f08be77ddcad5dbe1c2` |
| Built with | `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| Run at | 2026-12-31T23:40:13Z |
| Served with | `ikigai-gonk serve --port 18072 --no-quic --no-backup` |
| Origin | `http://localhost:18072` |

What it did: invited `alice` (`--ledger default=write`) and `bob`
(`--ledger notes=read`), registered `laptop` and `phone` from them over HTTP,
signed `laptop` in with a session-proof key and `phone` without,
enrolled `tablet` as a second passkey of laptop's person (`passkey invite --person laptop`) and signed it in,
ran `passkey revoke phone`, and stopped the binary.

`tokens.json` holds each sign-in's session token: the only copy, so a test can
authenticate the session. They are a scratch run's, of throwaway keys, and name
nothing outside this fixture. `phone` was revoked after its sign-in, with the binary
still running and no request after: its session is still in `sessions.json`, and
the revoke line in `passkeys.log` past `log_seen` ends it at the next open.

Steps this tag lacked:

- none
