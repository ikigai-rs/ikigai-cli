# Torn-file fixtures (ledger #5518)

Each directory is `../tag/ledger-v0.27.2/` (the files that tag's own binary wrote) with ONE
file torn, as a crash, a full disk, a hand edit or a newer release can leave it:

- `empty-clients/`: `clients.json` is empty (0 bytes).
- `log-seen-past-end/`: `sessions.json`'s `log_seen` is 1000000, past the end of
  `passkeys.log` (111 bytes): the log was replaced or cut.
- `unknown-sessions-format/`: `sessions.json` says `"format": 3`, a format no release reads
  yet.

Every other file, `tokens.json` included, is a byte-for-byte copy. `tests/torn_files.rs` reads
them.
