# Layer state as ikigai-layers 0.13.0 wrote it

The upgrade fixture for `tests/layers_fixture_013.rs` (ledger #5505): what a layer host of
ikigai-layers 0.13.0 left on disk, used to start this door on it.

- `state.key`: a THROWAWAY X25519 age identity that 0.13.0's own test helper minted when the
  fixture was generated. It is a test key, never a real one, and protects nothing but this
  fixture.
- `state/`: the layers' files, every one sealed to that key (without `host.lock`).

## How it was made

Generated with ikigai-layers' own fixture generator at tag `v0.14.2`, with the participants
given neutral names (`alice`, `carol`, `dave`). In a clone of ikigai-layers at `v0.14.2`:

1. in `tests/fixtures/older/generate_fixture.rs`, the participants are named `alice` and
   `carol`, and the machine participant's helper `alice_gonk()`;
2. in `tests/fixtures/older/generate.sh`, one line after `src=...` (once the 0.13.0 crate is
   unpacked) renames them in that release's `tests/common/mod.rs`:

       sed -i.orig -e 's/<old>/alice/g; s/<Old>/Alice/g; ...' "$src/tests/common/mod.rs"

   (the three participant names of 0.13.0's helpers become `alice`, `carol` and `dave`, in
   lower, title and upper case);
3. from the repository root:

       tests/fixtures/older/generate.sh 0.13.0

   which downloads `ikigai-layers-0.13.0.crate` from crates.io, adds the generator to its tests
   and runs it with 0.13.0's own (renamed) test helpers: two messages in `talk` (one by `alice`
   with the body `canary-body-2011`, one by `carol`), two offers in `tasks-alice` and one take;
4. `tests/fixtures/older/v0.13.0/state.key` and `state/` were copied here unchanged.

The layers are `talk`, `talk-alice`, `notes` and `tasks-alice`; the machine participant the
generator calls `gonk`. The configuration the test writes beside it (`write_config` in
0.13.0's `tests/common/mod.rs`, renamed the same way) uses the same names.

`.gitattributes` marks `state/**` as `-text`, so git never rewrites a sealed file.
