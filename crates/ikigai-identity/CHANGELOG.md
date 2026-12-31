# Changelog

This crate has its own version line, apart from the workspace's.

## 0.1.0-rc.1

Not published: the crate keeps `publish = false` until its owner decides what the first
release exposes (ledger #5518).

The move of a host's identity out of `ikigai-gonk`, copied without change, in four parts:

- Part 1 (ledger #5515): the state directory, its files, locks and private writes; the QUIC
  certificate map; the grant writers; the exec respelling of `grants.json`.
- Part 2 (ledger #5516): people and passkeys in `clients.json` and the people migration;
  `passkeys.log`; invites; the operator's passkey commands.
- Part 3 (ledger #5517): sessions, the ceremonies, `authenticate`, the sign-outs, the session
  proof and its gate, sites and cookies, and a session's bounds.
- Part 4 (ledger #5518): upgrade fixtures written by gonk's own tagged binaries and the
  generator that writes them (`tools/fixture-tag/`), the upgrade tests over every fixture,
  the torn-file fixtures, and gonk's `upgrade_from_tags` tests and their two crash tests.

One change is not a copy (part 3): a random draw that comes back all zeros is refused.
