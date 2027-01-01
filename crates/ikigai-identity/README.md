# ikigai-identity

A host's identity files as a library: its people and their passkeys, the grants they hold,
their sessions and the session proof, invites, the QUIC certificate map, and the migrations
that carry files from older releases forward. It was moved out of `ikigai-gonk` (ledger #5515
to #5518) so that a second host can use the same rules.

**Status: `0.1.0-rc.1`, not published.** The crate keeps `publish = false` until its owner
decides what its first release exposes; see `CHANGELOG.md`.

## What it is, and what it is not

- It reads and writes files in ONE state directory the host names. It runs no server, serves
  no route and writes no page: the host owns its routes, pages and browser script.
- Every rule, limit, order of checks and sentence is gonk's, copied without change. With
  gonk's values in `Host`, every `IdentityError` renders the sentence gonk has always given,
  byte for byte.
- It verifies WebAuthn assertions through `ikigai-passkey` and depends on `ikigai-core` for
  the principal limits. It does not depend on `ikigai-gonk` or `ikigai-log`.

## What a host supplies

Everything a host decides is a field of `Host`:

| Field | What it is |
|---|---|
| `state_dir` | the host's own directory; `Host::keep_private` makes it 0700 |
| `iri` | its IRI prefixes: person, passkey, QUIC client, and a legacy client prefix |
| `config_prefix`, `cli_name`, `name` | words a refusal names (`gonk.`, `ikigai-gonk`, `gonk`) |
| `log_prefix`, `log_prefix_short` | the prefixes of its own log lines |
| `scope_policy` | a `ScopePolicy`: what it refuses to grant, the scopes it retired and their new spelling, and what a request without a session proof keeps |
| `random` | where code and id bytes come from (`OsRandom`) |
| `cookie_name` | its session cookie's name; two hosts on one machine need two |
| `audit` | an `AuditSink` for sign-in and sign-out records, or `None` |
| `bounds` | a session's absolute and idle bounds (`Bounds::parse`) |
| `proof_domain` | the tag a session proof signs first, so a proof for one host is never one for another |

A second host must use a state directory, IRI prefixes and a cookie name of its own, and be
served at a host name of its own: cookies ignore the port, so two hosts at `localhost` share
the relying party `localhost`.

## The pieces

- `certificate`: the QUIC certificate map in `clients.json` (enroll, unenroll, rotate,
  remove, a client's IRI).
- `operator`: what an operator's command does with no server running: grants
  (`put_grant`, `set_grant`), invites (`invite`, `invite_person`) and passkeys (`revoke`,
  `end_sessions`, `attach`, `add_grant`, `remove_grant`, `resolve_person`).
- `sessions`: `SessionStore`, the running host's sessions: the ceremonies (`challenge`,
  `register`, `login`, `reassert`, `add_grant`), `authenticate`, the sign-outs, the session
  proof (`proof_nonce`, `proven`) and its gate (`gate`). Open ONE per state directory, for as
  long as the host runs.
- `site`: a listener's relying party and origin, and its exact `Set-Cookie` lines.
- `people`, `invite`, `passkeys_log`, `migration`, `files`, `bounds`: the files, their
  readers and their migrations.

## The files

Every write is a temporary file, `sync_all` and a rename, mode 0600, under that file's lock,
taken in the order clients, grants, invites. No session token or invite code is ever written,
logged or put in an error: only its SHA-256.

| File | Holds |
|---|---|
| `clients.json` | people, passkeys and QUIC client certificates |
| `grants.json` | each grant's scopes |
| `invites.json` | open invites, by the SHA-256 of their code |
| `sessions.json` | sessions, by the SHA-256 of their token (no file lock: its one writer is the open `SessionStore`) |
| `passkeys.log` | one line per revoke, grant change, attach and sessions ended |

## Upgrade from older versions

The crate reads every shape a gonk release from `ledger-v0.18.0` to `ledger-v0.28.6` wrote. A
start runs, in this order: `migration::respell_grants` (retired scope spellings, backup
`grants.json.bak-<stamp>-exec-split`), then `SessionStore::open`, which gives each passkey from
before people its person (backup `clients.json.before-people` once, or
`clients.json.before-people-<stamp>` on a re-upgrade) and rewrites a format-1
`sessions.json` as format 2 (backup `sessions.json.format-1.bak` once). Each step writes
nothing when it has nothing to do. The certificate functions never run the people step; an
`operator` function that writes `clients.json` runs it in memory and writes it only with its
own change.

`tests/upgrade_fixtures.rs` runs over every directory in `tests/fixtures/tag/`, each written by
that tag's own binary (`tools/fixture-tag/fixture-tag.sh`); `tests/torn_files.rs` covers an
empty `clients.json`, a `log_seen` past the log's end and an unknown sessions format.

## License

MIT OR Apache-2.0, as the rest of this workspace.
