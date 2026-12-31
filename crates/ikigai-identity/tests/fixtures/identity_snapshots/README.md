# Fixtures for `tests/identity_snapshots.rs`

`v0.24.2/` and `v0.25.0/` are byte-for-byte copies of `ikigai-gonk`'s
`tests/fixtures/identity_snapshots/` at `4d5d4d6f` (ledger #5516). gonk's README says they were
written BY HAND from the shapes its `tests/upgrade_from_tags.rs` records for ledger-v0.24.2 (one
`grant` per passkey, no people, format-1 sessions with `grant`, `urn:cap:exec:git`) and
ledger-v0.25.0 (`grants` lists, no people, format-1 sessions). No old tag's binary was built to
write them. The public keys, the session hash and the invite hash are placeholders, not real
credentials. `sessions.json` is part 3's and no test here reads it yet.
