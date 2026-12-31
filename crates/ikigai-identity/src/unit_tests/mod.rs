//! Part 2's integration tests of the invite checks, moved in as unit tests when part 3 made
//! `redeem` and the `refuse_*` checks private to the crate (ledger #5517): registration is
//! here now, so a host never calls them. Unchanged but for `use crate::common`.

mod passkey_edge_rules;
mod passkey_writer_rules;
mod people;
mod refusals;
