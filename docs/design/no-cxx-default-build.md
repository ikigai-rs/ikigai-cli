# A default build with no C++ in it (RocksDB opt-in)

Design spike, 2026-12-18 (ledger #5133). Design only: no production code changes in this
PR. Measured at host revision `99f1569` (`ikigai-cli` 0.7.0, the lock on `main`). Revised
the same day after the first review: it now covers the `quic` and `quic,web` installs, the
C side of the toolchain, the upgrade tests, and the prebuilt Linux binaries in flight.

## Recommendation

**Do it, in this workspace only, as one minor release (0.8.0), after the prebuilt Linux
binaries (ledger #5130) land.** No sibling library needs a release. The change touches three
files and keeps every RocksDB store, behind a `rocksdb` feature that `store` turns on.

- For the install that failed, `cargo install --locked ikigai-cli --features quic`, the build
  takes 33% less wall time and 47% less CPU time. It no longer needs a C++ compiler, the C++
  standard headers, libclang or a `cmake` binary. It built on a PATH with no `cmake`, `c++`,
  `g++` or `clang` on it. The result is 16% smaller and does not link `libstdc++`
  (section 4).
- **It still needs a C compiler.** On Linux, rustc needs `cc` to link anyway, and
  `aws-lc-sys`, `ring`, `psm` and `stacker` compile C or assembly, and so does `blake3` on aarch64 (on x86 and x86_64 it falls back to Rust without a C compiler). A fresh Ubuntu
  needs `build-essential`, but no longer `clang libclang-dev` (section 3).
- The Book's CLI tour gives the same results on the default build with and without RocksDB
  (section 4).
- Prebuilt Linux binaries (ikigai-rs/.github PR 20) will serve most newcomers on glibc 2.35
  or newer, and they matter more than this change. This change is for everyone who still
  builds from source: older glibc (RHEL 9 is at 2.34), musl, other architectures, Intel
  Macs, and every contributor and CI clean build (section 6).
- It does **not** free gonk readers from C++. The gonk server's own lock has
  `oxrocksdb-sys`, so gonk's runbook keeps C++ and libclang whatever the cli does.

## 1. What turns RocksDB on today

Running `cargo tree -p ikigai-cli -e features -i oxrocksdb-sys` on the default features
shows exactly **one** edge into `oxigraph feature "rocksdb"`:

```text
├── oxigraph feature "oxrocksdb-sys"
│   └── oxigraph feature "rocksdb"
│       └── ikigai-embedded v0.7.0 (crates/ikigai-embedded)
```

This is [`crates/ikigai-embedded/Cargo.toml`](../../crates/ikigai-embedded/Cargo.toml),
`oxigraph = { version = "0.5", default-features = false, features = ["rocksdb"] }`. The
item lists seven crates that reach oxigraph. All of them do. None turns RocksDB on:

| Crate (locked version) | How it takes oxigraph / ikigai-store | Turns on RocksDB? | Needs durability? |
|---|---|---|---|
| `ikigai-embedded` 0.7.0 (here) | `oxigraph`, `features = ["rocksdb"]`; `ikigai-store` optional behind `store` | **Yes**, always | Only the browse archive (`browse.root` configured) and the ledger (`store` feature, `store = true`) |
| `ikigai-browse` 0.25.0 | `default-features = false` on both; `migrate = ["oxigraph/rocksdb"]` | No (`migrate` is off) | Uses whichever `Store` the host gives it |
| `ikigai-sparql` 0.7.1 | `default-features = false`, `rdf-12` | No | No: one in-memory store per query unless the host shares one |
| `ikigai-store` 0.7.1 | `default-features = false`; `persistent = ["oxigraph/rocksdb"]` | Only through `persistent` | Its `DurableStore` does, by definition |
| `ikigai-engine` 0.8.0 | optional, `default-features = false` (`plan-reader`) | No | No: reads plan graphs in memory |
| `ikigai-intray` 0.8.0 | `default-features = false` | No | No (in-memory evaluation under a budget) |
| `ikigai-shacl` 0.8.1 (and rudof 0.3.42) | `default-features = false` | No | No |
| `ikigai-layers` 0.13.0 | `ikigai-store` default features (`default = []`) | No | No |

Only one thing turns on **`ikigai-store/persistent`**, and that is the workspace dependency
in the root [`Cargo.toml`](../../Cargo.toml) (`ikigai-store = { …, features = ["persistent"] }`).
The only crate that uses it is `ikigai-embedded`, behind its `store` feature, and that is
the cli's **non-default** `store` feature. `cargo tree -p ikigai-cli -e features -i ikigai-store`
lists no `persistent` feature on default features. With `-F store` it lists it, from
`ikigai-embedded`.

So the item's premise needs two corrections. First, `persistent` is not on in the default
cli. Second, the libraries already keep RocksDB opt-in. One line in this workspace
decides it. The root manifest comment near line 2097 says the same.

The libraries' manifests confirm this. Each locked manifest in the table was read from
the registry sources this lock resolves to. oxigraph's `Store::open` exists only under its
`rocksdb` feature, so none of these libraries can call it without turning that feature on
in its own manifest. `ikigai-ledger` 0.27.0 reaches the store only through `ikigai-store`,
and with `-F store` the `persistent` edge still comes only from `ikigai-embedded`.

**What needs durability.** The default build has two RocksDB stores:

1. **The browse archive.** See [`src/browse.rs`](../../crates/ikigai-embedded/src/browse.rs).
   It opens only when `browse.root` lines apply to this instance. Its default directory is
   `~/.ikigai/browse-store`. It already refuses, loudly, to fall back to memory.
2. **The durable store and the ledger.** See [`src/store.rs`](../../crates/ikigai-embedded/src/store.rs),
   behind the `store` feature *and* `store = true`. Its default directory is
   `~/.ikigai/store` (under the data home).

Both are opt-in through configuration. A user who has configured neither never opens a
RocksDB directory, but compiles RocksDB anyway.

Several other things persist, and none of them uses RocksDB. They are the file workspace
(`~/.ikigai/workspace/`), the names layer (a `names` or `names.ttl` file), the inquiry
`DirStore`, the bayes state directory and the secret stores.

## 2. What a newcomer's first hour needs persisted

The Book's CLI tour, *Twenty minutes with the CLI*
(`ikigai-tutorial/books/ikigai/src/front-door/cli.md`, at `fcc73db`), uses:

- the catalog and the manifold;
- a pipe through `urn:demo:split`, `toUpper` and `reverseList`;
- `describe … text/turtle`;
- `sink` and `source` on `urn:file:notes.txt`;
- the in-memory cache, cuts, `urn:kernel:threads` and `trace`.

The one write is a file in the workspace. Nothing in the tour, and nothing in a default
config home, opens RocksDB. Section 4 shows the tour's results on both builds.

**Could the default build use the in-memory store?** It already does everywhere a newcomer
looks. `urn:sparql:*` without browse builds a private in-memory store per query, and that
does not change. The proposal does **not** add an in-memory stand-in for the browse archive
or the ledger. The host rule stands: an archive that quietly forgets is the worst failure
shape. A build without RocksDB **refuses** at startup when configuration asks for a durable
store, as the browse archive already does for a store it cannot open.

What changes for a user of the default build:

| Situation | Today | Without RocksDB |
|---|---|---|
| No `browse.root`, no `store` (the tour, most users) | Works | Works, identically (section 4) |
| `browse.root` configured | Opens `browse-store` | Refuses to start: exit 2 and one plain `ikigai:` line naming the store and the exact reinstall command. The directory is left untouched. See the section on upgrades. |
| `store = true` (needs `--features store` already) | A `store` build opens it. A default build **silently ignores it**. | `store` implies `rocksdb`, so a `store` build is unchanged. A default build prints one stderr line and carries on. |
| Data lost at exit | Nothing in the default config | Nothing. There is no silent in-memory fallback. |

Commands that refuse: none, on their own. A process started with an applicable `browse.root`
refuses at startup, so every mode refuses, including the REPL, `-c`, `serve` and `mcp`. Other
processes reach the family over a `mount` from the serving instance, as the topology of record
already says. That serving instance needs the `rocksdb` build.

## 3. The feature plan

All of the change is in this workspace. The prototype patch in the appendix built and ran
for the measurements below.

| Crate | Change | Under 0.x |
|---|---|---|
| `ikigai-embedded` | `rocksdb = ["oxigraph/rocksdb"]`, **off** by default; `store = ["rocksdb", "dep:ikigai-store", "dep:ikigai-ledger"]`; `browse::setup` opens through a `cfg(feature = "rocksdb")` helper and otherwise returns an error the cli reports | Breaking: a library user that relied on `Store::open` through this crate's default features loses it. **Minor.** |
| `ikigai-cli` | `rocksdb = ["embedded", "ikigai-embedded/rocksdb"]`; `store` (already `ikigai-embedded/store`) implies it; `upgrade_command` and `build_transports` name `rocksdb` | Breaking for the binary: the default loses the browse archive. **Minor.** |
| `ikigai-browse`, `-sparql`, `-store`, `-engine`, `-intray`, `-shacl`, `-layers`, `-ledger` | None. Each already takes oxigraph with `default-features = false`, and nothing here turns on `persistent` or `migrate` by default. | No release |

The workspace releases in lockstep, so this is **one release**, `0.8.0`. "Additive is a
patch" does not apply, because the change takes a capability out of a default. The
non-breaking alternative would keep `rocksdb` on by default in `ikigai-embedded` and depend
on it from the cli with `default-features = false`. That would make the library side a patch.
I do not recommend it. `cargo test --workspace` unifies features across members, and
`ikigai-p2p` depends on `ikigai-embedded` with default features, so CI would build every
test with RocksDB and never build the cli's real default. The binary change is minor either
way.

Order: there is nothing to release first. Land the workspace change, then tag
`ikigai-cli-v0.8.0`. The [release workflow](../../.github/workflows/release.yml) builds the
archives; section 6 says which features and targets.

CI must also test the default on its own. Today `features: "*"` and `--no-default-features`
cover both ends, and `cargo test --workspace` unifies. Add two steps:

- `cargo build -p ikigai-cli --locked`, alone;
- a check that `cargo tree -p ikigai-cli -e normal,build -i oxrocksdb-sys` prints nothing,
  for the default and for `-F quic,web`. A dependency that later turns on `oxigraph/rocksdb`
  (for example `ikigai-browse/migrate`) is then caught at the PR that adds it.

The tests that open RocksDB need `#[cfg(feature = "rocksdb")]` or `required-features`. That
covers `tests/browse_graph.rs`, `tests/store.rs` and the browse tests in `ikigai-embedded`.
The all-features job keeps running them. The upgrade tests are in the section on upgrades.

### Docs that move with the release

Every line that tells a reader to install the cli, or which packages to install first:

| Where | Line | Change |
|---|---|---|
| ikigai-tutorial, the Book's `cli-source.md` | prerequisites | Drop C++ and libclang for the default and `quic,web`; keep them under "with `--features rocksdb` or `store`" |
| ikigai-cli [`README.md`](../../README.md):49 | `cargo install --locked ikigai-cli --features quic` | The command stays. Add "needs a C compiler; `rocksdb` or `store` also need C++ and libclang" |
| ikigai-cli [`docs/durable-store.md`](../durable-store.md) | install notes | Say that `store` brings RocksDB, and its C++ toolchain, with it |
| ikigai-cli [`docs/windows.md`](../windows.md):50–53 | native dependencies | `oxrocksdb-sys` only with `rocksdb` |
| ikigai-gonk `docs/fresh-machine.md`:22–29, 43 | "A C and C++ compiler and libclang" and `cargo install --locked ikigai-cli --features quic` | No change to the packages: the gonk server on line 42 still builds RocksDB. Say the cli line no longer needs them on its own |
| ikigai-gonk `README.md`:2977 | `cargo install --locked ikigai-cli --features quic` | None. This machine runs only the cli, so it now needs only `build-essential` |
| ikigai-gonk-starter `README.md`:325 | `cargo install --locked ikigai-cli --features quic` | None (it sits next to the gonk server install) |
| ikigai-gonk-starter `worker/README.md`:196, 410, 419–420, 477 | apt line with `clang libclang-dev`; two `--features quic` installs | A worker machine also builds gonk, so it keeps `clang libclang-dev`. Lines 419–420 should say RocksDB comes from gonk, not from the cli |
| ikigai-gonk-starter `tools/gonk.py`:1469 | tool hint `` `ikigai` is not on PATH: `cargo install --locked ikigai-cli --features quic` `` | None. The command is still right. Once Linux archives exist, the hint could name them first |
| ikigai-gonk-starter `tools/worker_onboard.py`:166 | the same hint, for `cert generate` | Same |

Read from ikigai-gonk at `88b5a26` and ikigai-gonk-starter at `1516b22`. The gonk server's
`Cargo.lock` has one `oxrocksdb-sys` entry, and gonk is outside this item.

### What still needs a native toolchain

The `cc` build dependencies in the graph, from `cargo tree -p ikigai-cli -e normal,build -i cc`
(with the appendix patch applied):

| Features | `cc` users | `cmake` crate | `oxrocksdb-sys`, `bindgen` (C++, libclang) | Links `libstdc++` |
|---|---|---|---|---|
| default (proposed) | `blake3`, `psm`, `ring`, `stacker` | no | no | no |
| `quic`, `quic,web` (proposed) | `aws-lc-sys`, `blake3`, `psm`, `ring`, `stacker` | yes, as a build dependency of `aws-lc-sys` | no | no |
| today, or proposed with `rocksdb` or `store` | as above, plus `oxrocksdb-sys` | with `quic` | yes | yes |

**The lighter build still needs a C compiler.** On Linux, rustc links through `cc`, so
`build-essential` (Debian, Ubuntu) or `gcc` (Fedora, RHEL) is needed for any Rust build. On
top of that, `aws-lc-sys` (with `quic`), `ring` and `psm` compile C and assembly.

**Does aws-lc-sys 0.45 need a `cmake` binary? No, on the targets here.** Its build script
(`builder/main.rs`, `get_builder`) picks the `cc` builder unless one of these holds: a FIPS
build, `AWS_LC_SYS_CMAKE_BUILDER=1`, `AWS_LC_SYS_NO_ASM`, a sanitizer, a target without
pregenerated bindings, or the `ssl` feature. ikigai-quic takes `aws-lc-rs` with
`default-features = false, features = ["aws-lc-sys", "prebuilt-nasm"]`, so none of these
holds on Linux or macOS. Measured: both patched builds in section 4 ran with `PATH` limited
to `~/.cargo/bin` and a directory that held every `/usr/bin` program except `cmake`, `ctest`,
`cpack`, `c++`, `g++`, `clang` and `clang++`. Both built. The `aws-lc-sys` build script's
own output says `Building with: CC`, and its out directory has 377 `cc` object files and no
`CMakeCache.txt`. The `cmake` *crate* is still compiled as a build dependency, but it is
Rust and runs nothing. On Windows the answer is different: a person needs the MSVC build
tools there anyway, which bring C++ (see `docs/windows.md`).

**The C-side options, costed.** Neither option removes the need for a C compiler, so I do
not recommend either:

- **rustls with `ring` instead of `aws-lc-rs`.** The saving is the `aws-lc-sys` build
  script: 101–112 s of one unit in these builds. That unit is **off the critical path**: in
  the patched `quic` build it ends at 115 s, while `ikigai-embedded` starts at 186 s. Over the
  whole build, `quic` costs 108 s of CPU (2040 s for the patched default against 2148 s for
  patched `quic`) and 4 s of wall time. What is lost:
  - the post-quantum key exchange. rustls 0.23.46's `ring` provider offers only X25519,
    P-256 and P-384, with no `X25519MLKEM768`. Every QUIC door and HTTPS face offers that
    hybrid first (`ikigai-quic` `provider()`, ledger #2014), and tests in
    `mod post_quantum` pin it. Changing provider would undo a security decision.
  - `ikigai-quic`'s own HMAC stateless-reset key and `rcgen` key generation are written
    against `aws_lc_rs`, so they would need porting.

  And `ring` is **already in the default graph**, through `reqwest`'s rustls, so `ring`
  needs a C compiler in every build anyway.
- **blake3's `pure` feature.** What blake3 1.8.7 needs depends on the architecture. On x86
  and x86_64 its build script (`build.rs`, the `NoCompiler` check inside the x86 branch,
  about lines 343-359) falls back to Rust intrinsics when it finds no C compiler, so there
  blake3 is not what makes a C compiler necessary. On little-endian aarch64 (about lines
  366-370) it always compiles `c/blake3_neon.c` with `cc`, unless the `pure` or `no_neon`
  feature is set. So on aarch64 Linux and Apple silicon blake3 **does** need a C compiler,
  and `pure` would remove that need, at the cost of the NEON path (Rust code stands in,
  and it is slower). On x86_64, `pure` loses the AVX-512 code and the assembly SSE4.1/AVX2
  paths, and would only make the build ignore a compiler that is there. It saves under 2 s
  of build time (build script 0.6 s, crate 0.8 s). Not worth it: the recommendation stands
  because `ring` compiles C on every target, so `pure` alone would not drop the C compiler.

## 4. Measurements

One machine. Each build used a fresh `CARGO_TARGET_DIR`, the same warm registry, and was
run one after the other:

- CPU: Intel i7-11800H, 16 threads, 62 GiB RAM, Linux 7.2.15;
- toolchain: rustc 1.100.1, GCC 13.3.0, Clang 18.1.3;
- command: `cargo build --release --locked -p ikigai-cli --bin ikigai [--features …]`, under
  `/usr/bin/time -v`;
- "Proposed" is the appendix patch applied to `99f1569`. The `quic` and `quic,web` proposed
  builds ran with no `cmake`, `c++`, `g++`, `clang` or `clang++` on `PATH`, as section 3 says.

The default rows are from the first round (two runs each, the second with `--timings`). The
`quic` and `quic,web` rows are one run each, with `--timings`.

| Features | Build | Wall | User CPU (s) | Peak RSS | Binary (B) | Stripped (B) | `NEEDED` has `libstdc++.so.6` |
|---|---|---|---|---|---|---|---|
| default | today | 4:42.4 / 4:41.6 | 3937 / 3923 | 1.27 GiB | 92,951,544 | 71,554,832 | yes |
| default | proposed | 3:14.1 / 3:14.6 | 2040 / 2070 | 1.19 GiB | 76,509,592 | 58,143,832 | no |
| `quic` | today | 4:54.7 | 4074 | 1.22 GiB | 103,758,872 | 80,336,720 | yes |
| `quic` | proposed | **3:18.5** (−33%) | **2148** (−47%) | 1.31 GiB | **87,394,928** (−16%) | 66,990,080 (−17%) | **no** |
| `quic,web` | today | 4:58.7 | 4126 | 1.30 GiB | 106,024,808 | 82,061,200 | yes |
| `quic,web` | proposed | **3:21.1** (−33%) | **2199** (−47%) | 1.31 GiB | **89,654,840** (−15%) | 68,714,400 (−16%) | **no** |

The `libstdc++` column is `readelf -d` on the unstripped binary. The proposed binaries need
only `libgcc_s.so.1`, `libm.so.6`, `libc.so.6` and the dynamic loader.

`cargo tree -p ikigai-cli -e normal,build -i oxrocksdb-sys` with the patch:

```text
$ cargo tree --locked -p ikigai-cli -F quic -e normal,build -i oxrocksdb-sys
error: package ID specification `oxrocksdb-sys` did not match any packages
$ cargo tree --locked -p ikigai-cli -F quic,web -e normal,build -i oxrocksdb-sys
error: package ID specification `oxrocksdb-sys` did not match any packages
$ cargo tree --locked -p ikigai-cli -F quic,rocksdb -e normal,build -i oxrocksdb-sys
oxrocksdb-sys v0.5.12
└── oxigraph v0.5.12
    ├── ikigai-browse v0.25.0
```

The default build gives the same "did not match" (first round).

`--timings` shows why. The `oxrocksdb-sys` build script runs for 211–222 s and is the
longest unit in every build that has it. `ikigai-embedded` cannot start until it finishes:
at 282–284 s with RocksDB (`quic`, `quic,web`), against 186–187 s without. `aws-lc-sys`'s
build script (101–112 s) runs at the same time and is hidden behind it. On a machine with
fewer cores the wall-time gap will likely widen, because RocksDB's C++ compiles in parallel
inside one build script. This was **not measured**: every run here had 16 threads.

**The `quic,web` binary works without RocksDB.** It is the proposed build, run in a scratch
`HOME`:

- `--version` prints `ikigai 0.7.0`;
- `--help` ends `this build: has Unix socket, quic://, serve --http, --layers-https`;
- `cert generate --dir …` exits 0 and writes the four PEM files. That exercises aws-lc-rs
  key generation, which the gonk runbooks use the `quic` install for.

**The Book's tour on the default build.** These checks are from the first round, on the
default build with and without RocksDB. They were not repeated for `quic,web`:

- **The REPL transcripts.** The tutorial's own replay (`cargo test -p book-urns --test
  book_transcripts -- --ignored`, at `ikigai-tutorial` `fcc73db`) ran with each binary first
  on `PATH`. Both runs gave 17 `ok`, 4 `MISS` and the same failing set. The two logs differ
  only in a temporary file's random name and in timings.
- **The tour's REPL miss is version drift, the same on both builds.** The Book pins cli
  0.2.9 and this is 0.7.0. The tour's only differing line is the `trace` header, where 0.7.0
  appends `· trace includes only this request's chain`.
- **The shell steps.** Steps 1 to 4 run in a scratch `HOME` (catalog, 9934 lines; actions,
  179 lines; the pipe, `B`/`A`/`[3 computed]`; `describe … text/turtle`). They exited 0 and
  printed **byte-identical** output from both binaries.

So, on this machine, a build without RocksDB passes the tour exactly as far as today's build
does.

## Upgrade from older versions

A release after a breaking change must upgrade from any older release. Here that means a
config home and data directories written by 0.7.0 or earlier, which had RocksDB in every
build. There are two ways to lose state:

- a user configured the browse archive, then installed the new default;
- a user built `--features store`, then ran a plain `cargo install --locked ikigai-cli`.

**Saying which store the build has.** Add a third clause to the `this build: has … lacks …`
line that `--help` already prints (`build_transports` in `main.rs`). A build without RocksDB
would print, for example:

```text
lacks … durable stores: browse.store, store = true (needs the `rocksdb` feature)
```

Keep `--version` as the single line scripts parse. `--version --verbose` already lists
linked crates, and could add `features: rocksdb, store, quic`. No startup line is added for
a user whose config asks for nothing durable, because that is noise for the newcomer.

**Detecting existing data.** Act only on configuration, never on a scan of the disk:

- **`browse.root` applies to this instance, and the build lacks `rocksdb`: refuse.** The
  refusal is a plain error, never a `panic!`. Today `browse::setup` panics when the store
  cannot open. The prototype kept that, and its refusal exited **101**, with `thread 'main'
  … panicked at crates/ikigai-embedded/src/browse.rs:121:9:` before the message. The
  implementation returns an error from `setup`. The cli prints one line on stderr and exits
  **2**, like every other configuration refusal at startup (ACCESSIBILITY.md's log: ledger #3684,
  ledger #3836, ledger #4709). For example:

  ```text
  ikigai: browse.store `/home/you/.ikigai/browse-store` needs RocksDB, and this build does not have it; nothing in that directory was opened or changed. Reinstall with: cargo install --locked ikigai-cli --features quic,web,rocksdb
  ```

  The features in the command come from `upgrade_command()`: this build's own features
  plus `rocksdb`. The prototype said `--features rocksdb` from a `quic,web` build, which
  would have dropped QUIC and the web door. The line drops the lock-topology advice, which
  is about a store another process holds. If the directory holds RocksDB's `CURRENT` and
  `IDENTITY` files, the sentence may say that it holds an archive. It never reads further.
- **`store = true` (or `<instance>.store = true`), and the build lacks `store`: one stderr
  line, then carry on.** **Today this is silent.** Here is today's default binary with
  `store = true` in a scratch config home:

  ```text
  $ ikigai --plain -c 'source urn:iki:ledger:ledgers'
  error: no endpoint resolved for urn:iki:ledger:ledgers
         this host is ikigai 0.7.0, and it binds no such name
         a newer release may bind it; if a release newer than this build is available: cargo install --locked ikigai-cli
  ```

  The ledger is bound by nothing else, so a warning is enough here, not a refusal. The
  dataset is not opened, so it cannot be lost. Every build reads the `store` switch. A build
  without the feature prints one line on stderr when the switch names this instance, for
  example:

  ```text
  ikigai: store = true, but this build has no durable store; the dataset at `/home/you/.ikigai/store` was not opened. Reinstall with: cargo install --locked ikigai-cli --features store
  ```

  The features come from `upgrade_command()`, as above. This is a defect in today's code,
  separate from this proposal, and the proposal makes it more likely to bite.
- **An unconfigured leftover** `~/.ikigai/browse-store` or `~/.ikigai/store` (under the data home) is not opened
  by any build. Say nothing: the data is safe on disk and is used again after a reinstall
  with the feature.

No path deletes, migrates or opens a RocksDB directory without the feature. The message
follows [ACCESSIBILITY.md](../../ACCESSIBILITY.md)'s terminal-text rules: one plain line, no
color, the path and the command in words. A side finding: today's build also panics when
`~/.ikigai` does not exist yet (`IO error: … While mkdir if missing`), because RocksDB does
not create parent directories. The implementation should create them.

**Measured by hand, with the appendix patch.** This was not a committed test:

1. A scratch `HOME` held `browse.root` naming a one-commit git repository. Today's `quic`
   binary (0.7.0, RocksDB) ran `-c 'source urn:kernel:threads'` and exited 0. It wrote
   `~/.ikigai/browse-store`: 9 files, 1,346,545 bytes (`CURRENT`, `IDENTITY`, `LOCK`, `LOG`,
   `MANIFEST-000005`, `OPTIONS-000007`, two `.log` files and one `.sst`).
2. The proposed `quic,web` binary refused it. Its exit status was 101, because the prototype
   panics. The SHA-256 over every file in the directory was the same before and after.
3. Today's binary then reopened the store and exited 0.

### The tests the implementation PR adds

In the implementation PR, these run in CI. Each test name says what it holds.

1. **`a_default_build_refuses_a_browse_store_0_7_0_wrote`** (`crates/ikigai-cli/tests/upgrade.rs`,
   `#![cfg(not(feature = "rocksdb"))]`, so it compiles only without the feature. The job that
   runs it is the ordinary test job on default features, which the `cargo test` step already
   uses; section 3's extra default-feature step is a `cargo build`, which runs no tests). It copies a fixture into a temporary directory: a config home with `browse.root`
   and a `browse-store` written by 0.7.0. It runs the binary with `-c 'source
   urn:kernel:threads'` and checks four things:
   - the exit status is 2, not 101;
   - stderr is one line, beginning `ikigai: browse.store`, with no `panicked at`;
   - that line ends with the exact `upgrade_command()` plus `rocksdb`;
   - a SHA-256 over every file name and byte in the fixture copy is the same before and
     after.

   The fixture is written once by the 0.7.0 release binary, with a script next to it that
   regenerates it. It holds about 1.3 MB, mostly one `.sst` of the bundled vocabulary. If
   that is too large to commit, the alternative is test 4.
2. **`a_rocksdb_build_reopens_the_store_0_7_0_wrote`** (same file,
   `#![cfg(feature = "rocksdb")]`, so it runs in the all-features job). The same fixture
   opens. A read through the browse family answers with data 0.7.0 wrote, such as an
   annotation that the fixture script made.
3. **`store_true_without_the_store_feature_says_so_once`** (`#![cfg(not(feature =
   "store"))]`). A config home holds `store = true` naming the instance, and the binary runs
   a `-c` batch. It checks four things:
   - the exit status is 0;
   - stderr has exactly one line beginning `ikigai: store = true`, naming the dataset path
     and ending with the reinstall command;
   - the dataset directory was not created;
   - with `--quiet`, the line is still printed, because it is about lost function and not
     chatter.

   The same test under the `store` feature checks that no such line is printed.
4. **A real upgrade job in CI.** `cargo install --locked ikigai-cli@0.7.0 --features quic`,
   cached by version, writes the config home and browse store with the released binary.
   Then the branch's default build and its `rocksdb` build run tests 1 and 2 against that
   directory. This proves "as 0.7.0 wrote them" with the real release rather than a fixture.
   It costs about 5 minutes on a cache miss. It could run only on release branches and tags.

## 6. Prebuilt binaries, and who still builds from source

Today [release.yml](../../.github/workflows/release.yml) builds one target with
`features: quic`. The 0.7.0 release carries only
`ikigai-ikigai-cli-v0.7.0-aarch64-apple-darwin.tar.gz`.

**In flight: ledger #5130, ikigai-rs/.github PR 20** (open, head `441b3b1`). It teaches
`release-binaries.yml` two more targets:

- `x86_64-unknown-linux-gnu` on `ubuntu-22.04`;
- `aarch64-unknown-linux-gnu` on `ubuntu-22.04-arm`.

Both have a glibc 2.35 floor, checked by running `--version` in an `ubuntu:22.04`
container. Any other target, musl included, fails the plan step. The cli opts in later, in
a separate PR, by passing `targets: aarch64-apple-darwin x86_64-unknown-linux-gnu
aarch64-unknown-linux-gnu`. PR 20 notes that GitHub retires the Ubuntu 22.04 runners on
2027-04-17, with brownouts from 2027-03-23. By then the floor either moves to 2.39 or the
build moves into a 22.04 container.

**Tie-in.** When this change lands, the cli's release.yml should set `features:
quic,rocksdb` for **all three** targets: `aarch64-apple-darwin` and PR 20's two Linux
targets. That way a downloaded binary keeps the browse archive and loses nothing against
0.7.0. Build time and size cost a downloader nothing. Leave `store` out, as today. Two
points to check in the caller PR's dry run:

- the Ubuntu 22.04 runner images carry `g++` and `clang`, so RocksDB should build. PR 20's
  selftest builds a fixture, not the cli, so the first real Linux RocksDB build is that dry
  run;
- a `rocksdb` binary links `libstdc++.so.6`. PR 20's `ubuntu:22.04` container check runs
  `--version`, so it also proves that the floor image has a new enough `libstdc++`. A
  machine without `libstdc++6` is rare on glibc distributions, but a README line could name
  it.

If Brian prefers, the Linux archives could ship without `rocksdb`. They would then need no
`libstdc++`, and a user who wants the browse archive would build from source. I recommend
`quic,rocksdb`. An archive is for the user who cannot build, so it should be the full one.

**Who still builds from source once PR 20 is in a release:**

| Reader | Why the archive does not serve them | Does the lighter build help? |
|---|---|---|
| glibc older than 2.35: RHEL/Rocky/Alma 9 (2.34), Debian 11 (2.31), Ubuntu 20.04 (2.31), Amazon Linux 2 (2.26) | Below the floor; `--version` fails to load | Yes. These hosts often lack `clang` and `libclang-dev`. RHEL 9 needs `clang-devel` from AppStream |
| musl (Alpine, static containers) | Target refused by PR 20 | Yes, as far as RocksDB goes. That the cli builds and runs on musl at all is **not measured** here |
| Other architectures: riscv64, armv7, ppc64le, s390x | No runner | Yes |
| Intel Macs (`x86_64-apple-darwin`) | PR 20 supports the target; the cli does not pass it today | Little. The Xcode command line tools already bring clang and C++. The saving is build time |
| Windows | No target | Little. MSVC build tools are needed anyway (`docs/windows.md`) |
| Contributors, CI, `--path` installs of a branch | They build from source by definition | Yes: −1:30 wall and −1900 s CPU per clean build on 16 threads |
| `cargo install` users who follow the docs as written | The Book and gonk docs say `cargo install` | Yes, until the docs point at the archives first |
| gonk readers | They build the gonk server from source, which needs RocksDB | **No**, as long as gonk itself needs RocksDB |

So the archives take away the original failure for the largest group: a newcomer on a
current x86_64 or ARM Linux laptop, once the Book points at them. What is left for this
change is a smaller group, and contributors. That changes the priority, not the answer.

**Recommendation: do it, second.** First, land PR 20 and the cli's caller PR, and point
the Book's install page at the archives. Then make this change in 0.8.0, with
`features: quic,rocksdb` on all three targets. It is a small change in one workspace and
removes a 3.5-minute C++ build from every default and `quic` source build. It also makes the
failing step of a source install a C compiler, which every Rust-on-Linux guide already
names.

Arguments against, and the trigger to revisit them:

- The browse archive leaves the default build, so anyone who configured `browse.root` must
  reinstall with `rocksdb` after the upgrade. The refusal says so.
- If the browse family becomes part of the newcomer path before this lands, defer it. The
  trigger would be the Book's tour or a first-run default writing `browse.root`.
- If PR 20 slips, this change alone fixes the reported install.

## Open questions for Brian

1. **Order.** Should this land after the Linux archives (my recommendation) or right away,
   since it alone fixes the reported `--features quic` install?
2. **Archive features.** Should the archives for all three targets be built `quic,rocksdb`
   (my recommendation), or `quic` only, with no `libstdc++` and no browse archive?
3. **Name.** Should the feature be `rocksdb` (it says what it costs) or `persistent`
   (matching `ikigai-store`)? This note uses `rocksdb`.
4. **Upgrade fixture.** Should the 0.7.0 browse-store fixture (about 1.3 MB) be committed, or
   should the cached `cargo install ikigai-cli@0.7.0` CI job be the only test of "as 0.7.0
   wrote it"?
5. **`store = true` without `store`.** Should it be a warning (proposed), or a refusal like
   `browse.root`?
6. **Ring.** Is keeping aws-lc-rs, and with it the post-quantum key exchange, the right call
   over a lighter `ring`-only TLS stack? Either way a C compiler is needed.
7. **gonk.** Should a separate item look at gonk's own RocksDB? Until it does, the gonk
   runbooks keep C++ and libclang.

## Appendix: the measurement patch

It was applied to `99f1569` only to build and run the "proposed" binaries, then reverted.
It is not part of this PR. The lock does not change, because `oxrocksdb-sys` stays in
`Cargo.lock` as an optional dependency. With the patch:

- `cargo tree -p ikigai-cli -i oxrocksdb-sys` reports "did not match any packages", for the
  default, `quic` and `quic,web`;
- `-F rocksdb` and `-F store` bring RocksDB back. The cli's `store` lists the cli's own
  `rocksdb`, so a `-F store` build also satisfies the `cfg(not(feature = "rocksdb"))` gate:
  test 1 is compiled out there instead of failing against a RocksDB-enabled
  `ikigai-embedded`.

The prototype's `open_store` error goes through the existing `panic!` in `browse::setup`.
That is why the prototype exits 101. The implementation replaces the panic, as the section
on upgrades says.

```diff
--- a/crates/ikigai-cli/Cargo.toml
+++ b/crates/ikigai-cli/Cargo.toml
-store = ["embedded", "ikigai-embedded/store"]
+store = ["rocksdb", "embedded", "ikigai-embedded/store"]
+rocksdb = ["embedded", "ikigai-embedded/rocksdb"]
--- a/crates/ikigai-embedded/Cargo.toml
+++ b/crates/ikigai-embedded/Cargo.toml
-store = ["dep:ikigai-store", "dep:ikigai-ledger"]
+store = ["rocksdb", "dep:ikigai-store", "dep:ikigai-ledger"]
+rocksdb = ["oxigraph/rocksdb"]
-oxigraph = { version = "0.5", default-features = false, features = ["rocksdb"] }
+oxigraph = { version = "0.5", default-features = false }
--- a/crates/ikigai-embedded/src/browse.rs
+++ b/crates/ikigai-embedded/src/browse.rs
-    let store = Arc::new(Store::open(&store_path).unwrap_or_else(|e| {
+    let store = Arc::new(open_store(&store_path).unwrap_or_else(|e| {
@@ (end of file)
+#[cfg(feature = "rocksdb")]
+fn open_store(path: &std::path::Path) -> Result<Store, String> {
+    Store::open(path).map_err(|e| e.to_string())
+}
+
+#[cfg(not(feature = "rocksdb"))]
+fn open_store(_path: &std::path::Path) -> Result<Store, String> {
+    Err("this build has no durable store (RocksDB); reinstall with \
+         `cargo install --locked ikigai-cli --features rocksdb`"
+        .to_string())
+}
```

The patch does not gate the tests that open RocksDB, so `cargo test --workspace` was not
run against it. Section 3 lists that work.
