# ledger-v0.18.0

Written by `tools/fixture-tag/fixture-tag.sh ledger-v0.18.0`, by running that tag's own binary.

| Field | Value |
|---|---|
| Tag | `ledger-v0.18.0` |
| Commit | `d02ac2b2d500bdd00d6e1dcf6f5841b9a5dd2596` |
| Built with | `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| Run at | 2026-12-31T23:43:39Z |
| Served with | `ikigai-gonk serve --port 18071 --no-quic --no-backup` |
| Origin | `http://localhost:18071` |

What it did: invited `alice` (`--ledger default=write`) and `bob`
(`--ledger notes=read`), registered `laptop` and `phone` from them over HTTP,
signed `laptop` in with a session-proof key and `phone` without,
ran `passkey revoke phone`, and stopped the binary.

`tokens.json` holds each sign-in's session token: the only copy, so a test can
authenticate the session. They are a scratch run's, of throwaway keys, and name
nothing outside this fixture. `phone` was revoked after its sign-in, with the binary
still running and no request after: its session is still in `sessions.json`, and
the revoke line in `passkeys.log` past `log_seen` ends it at the next open.

Steps this tag lacked:

- `GET /auth/site` is not served at this tag: the origin used is http://localhost:18071
- no `passkey invite --person` at this tag: no second passkey of one person
- the tag wrote no `sessions.json`
