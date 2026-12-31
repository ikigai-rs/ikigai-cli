# Upgrade fixtures, one directory per tag (ledger #5518)

Each directory is named for the `ikigai-rs/ikigai-gonk` tag whose own binary wrote it, and
was made by `tools/fixture-tag/fixture-tag.sh <tag>`: built at the tag with
`cargo build --locked`, run against an empty scratch home, with the ceremonies answered over
HTTP by the software authenticator beside that script. `GENERATED.md` in each says which
commit and toolchain, what ran and which steps the tag lacked. Nothing here was written by
hand.

`tests/upgrade_fixtures.rs` reads every directory here, so a fixture added later is tested
with no change to the code. A directory holds what the tag left in its state directory
(`clients.json`, `grants.json`, `invites.json`, `sessions.json`, `passkeys.log`, each when the
tag wrote it), `tokens.json` (each sign-in's session token and when it was made, so a test
can authenticate it) and `GENERATED.md`. It may also hold `migrated/`, the files as the
library leaves them after its first start, which the test then compares: byte for byte, but
`sessions.json` as JSON, since its sessions are written in a hash map's order. A `migrated/`
is written by the library and checked by eye before it is committed. What an upgrade changes:

| Tags | `clients.json` | `sessions.json` |
|---|---|---|
| `ledger-v0.18.0` | each passkey gets its person | the tag wrote none: its sessions were in memory only |
| `v0.20.0`, `v0.21.6`, `v0.21.7`, `v0.25.0` | each passkey gets its person | format 1 to 2; the revoked passkey's session gone |
| `v0.25.1`, `v0.26.2` | unchanged | format 1 to 2; the revoked passkey's session gone |
| `v0.26.3`, `v0.27.2`, `v0.28.6` | unchanged | the revoked passkey's session gone |

No fixture holds a retired `exec` scope, so none changes `grants.json`;
`tests/upgrade_from_tags.rs` covers that step with hand-written files.

The generator is run by hand, never in CI. All of these were generated for ledger #5518.
