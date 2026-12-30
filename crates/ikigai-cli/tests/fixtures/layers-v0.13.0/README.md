# Layer state as ikigai-layers 0.13.0 wrote it

The upgrade fixture for `tests/layers_fixture_013.rs` (ledger #5505): what a layer host of
ikigai-layers 0.13.0 left on disk, used to start this door on it.

- `state.key`: a THROWAWAY X25519 age identity that 0.13.0's own test helper minted when the
  fixture was generated. It is a test key, never a real one, and protects nothing but this
  fixture.
- `state/`: the layers' files, every one sealed to that key (without `host.lock`).

## How it was made

Copied unchanged from ikigai-layers' `tests/fixtures/older/v0.13.0/`, as published in the
ikigai-layers 0.14.2 crate (tag `v0.14.2`). There it was made, from the repository root of
ikigai-layers at tag `v0.14.2`, by:

    tests/fixtures/older/generate.sh 0.13.0

which downloads `ikigai-layers-0.13.0.crate` from crates.io, adds
`tests/fixtures/older/generate_fixture.rs` to its tests and runs it with 0.13.0's own test
helpers: two messages in `talk` (one by `bobby` with the body `canary-body-2011`, one by
`brian`), two offers in `tasks-bobby` and one take.

The participant and layer names (`bobby`, `brian`, the machine participant the generator calls
`gonk`, and the layers `talk`, `talk-bobby`, `notes`, `tasks-bobby`) are the generator's own.
Regenerating it with renamed, neutral participants was not done: that needs an edited copy of
0.13.0's test helpers, and it was left for lack of time. The configuration the test writes
beside it (`write_config` in ikigai-layers' `tests/common/mod.rs`) uses the same names.
