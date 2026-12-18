# A default build with no C++ in it (RocksDB opt-in)

Design spike, 2026-12-18 (ledger #5133). Design only: no production code changes in this
PR. Measured at host revision `99f1569` (`ikigai-cli` 0.7.0, the lock on `main`).

## Recommendation

**Do it, in this workspace only, as one minor release (0.8.0).** No sibling library needs
a release. The change touches three files and keeps every RocksDB store, behind a
`rocksdb` feature that `store` turns on. Without RocksDB the default build takes 31% less
wall time and 48% less CPU time. It no longer needs a C++ compiler, the C++ standard
headers or libclang. On the machine below the Book's CLI tour gives the same results on
both builds. Prebuilt binaries do not make this redundant: today there is one archive,
`aarch64-apple-darwin`, and the install that failed was on Linux.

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

Only one thing turns on **`ikigai-store/persistent`**, and that is the workspace dependency in the root
[`Cargo.toml`](../../Cargo.toml) (`ikigai-store = { …, features = ["persistent"] }`).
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
   `<data home>/store`.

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
| `browse.root` configured | Opens `browse-store` | Refuses to start. The message names the store, says that this build has no RocksDB, and gives the exact reinstall command (section 5). The panic exits 101, and the directory is left untouched. |
| `store = true` (needs `--features store` already) | A `store` build opens it. A default build **silently ignores it** (section 5). | `store` implies `rocksdb`, so a `store` build is unchanged. A default build says why the ledger is absent. |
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
| `ikigai-embedded` | `rocksdb = ["oxigraph/rocksdb"]`, **off** by default; `store = ["rocksdb", "dep:ikigai-store", "dep:ikigai-ledger"]`; `browse::setup` opens through a `cfg(feature = "rocksdb")` helper and otherwise refuses | Breaking: a library user that relied on `Store::open` through this crate's default features loses it. **Minor.** |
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
`ikigai-cli-v0.8.0`. The [release workflow](../../.github/workflows/release.yml) should then
build with `features: quic,rocksdb`, so the downloadable binary keeps the browse archive.
Size and build time cost a downloader nothing.

CI must also test the default on its own. Today `features: "*"` and `--no-default-features`
cover both ends, and `cargo test --workspace` unifies. Add two steps:

- `cargo build -p ikigai-cli --locked`, alone;
- a check that `cargo tree -p ikigai-cli -e normal,build -i oxrocksdb-sys` prints nothing,
  so a dependency that later turns on `oxigraph/rocksdb` (for example `ikigai-browse/migrate`)
  is caught at the PR that adds it.

The tests that open RocksDB need `#[cfg(feature = "rocksdb")]` or `required-features`. That
covers `tests/browse_graph.rs`, `tests/store.rs` and the browse tests in `ikigai-embedded`.
The all-features job keeps running them.

Docs move with the release:

- the Book's `cli-source.md` drops C++ and libclang for the default build, and keeps them
  under "with `--features rocksdb` or `store`";
- the README's install section changes to match;
- `docs/durable-store.md` explains that `store` brings RocksDB with it.

### What still needs a native toolchain

Without RocksDB, the default graph still has four `cc` build dependencies: `ring`, `blake3`,
`psm` and `stacker`. They compile C and assembly, so a C compiler is still needed. A C++
compiler and libclang are not: `bindgen` and `oxrocksdb-sys` leave the graph. On Linux,
rustc already needs a `cc` to link, so this removes only what a fresh Linux install lacks
beyond `cc`. `quic` adds `aws-lc-sys`, which also has `cmake` among its build dependencies,
so `--features quic,web` keeps a native C build.

| Features | `oxrocksdb-sys` | `bindgen` (libclang) | `aws-lc-sys` |
|---|---|---|---|
| default (proposed) | no | no | no |
| default (today), `rocksdb`, `store` | yes | yes | no |
| `quic`, `quic,web` (proposed) | no | no | yes |

## 4. Measurements

One machine, two clean release builds per variant, run one after the other. Each build
used a fresh `CARGO_TARGET_DIR` and the same warm registry:

- CPU: Intel i7-11800H, 16 threads, 62 GiB RAM, Linux 7.2.15;
- toolchain: rustc 1.100.1, GCC 13.3.0, Clang 18.1.3;
- command: `cargo build --release --locked -p ikigai-cli --bin ikigai`, under `/usr/bin/time -v`.

The second run of each variant added `--timings`.

| Variant | Wall, run 1 | Wall, run 2 | User CPU (s), runs 1 / 2 | Peak RSS | Units | Binary | Stripped | Links `libstdc++` |
|---|---|---|---|---|---|---|---|---|
| Today (RocksDB) | 4:42.4 | 4:41.6 | 3937 / 3923 | 1.27 GiB | 878 | 92,951,544 B | 71,554,832 B | yes |
| Without RocksDB (appendix patch) | 3:14.1 | 3:14.6 | 2040 / 2070 | 1.19 GiB | 855 | 76,509,592 B | 58,143,832 B | no |
| Difference | −1:28 (−31%) | −1:27 | −48% | | −23 | −16.4 MB (−18%) | −13.4 MB (−19%) | |

`--timings` shows why. The `oxrocksdb-sys` build script runs for **211.5 s**, from 19 s to
231 s, and it is the longest unit in the build. `ikigai-embedded` cannot start until it
finishes: at 269 s with RocksDB, against 183 s without. On a machine with fewer cores the
wall-time gap will likely widen, because RocksDB's C++ compiles in parallel inside one build
script. This was **not measured**. Both runs here had 16 threads.

**The Book's tour on both builds.** Both binaries were checked the same way:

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

## 5. Upgrading from a build that had RocksDB

There are two ways to lose state. One user configured the browse archive. The other built
`--features store` and later ran a plain `cargo install --locked ikigai-cli`.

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

- `browse.root` applies to this instance, and the build lacks `rocksdb`: refuse at startup,
  as the prototype does. Name the path. If the directory holds `CURRENT` and `IDENTITY`,
  RocksDB's own marker files, add "this directory holds an archive written by a build with
  RocksDB, and it was not opened or changed". Give the reinstall command with the features
  the user needs.
- `store = true` (or `<instance>.store = true`), and the build lacks `store`: **today this is
  silent**. The measured behavior of today's default binary with `store = true` in a scratch
  config home:

  ```text
  $ ikigai --plain -c 'source urn:iki:ledger:ledgers'
  error: no endpoint resolved for urn:iki:ledger:ledgers
         this host is ikigai 0.7.0, and it binds no such name
         a newer release may bind it; if a release newer than this build is available: cargo install --locked ikigai-cli
  ```

  The suggested command drops `--features store` and would not bring the ledger back. This
  is a defect in today's code, separate from this proposal, and the proposal makes it more
  likely. The same release should read the `store` switch in every build. When the build
  lacks the feature, print one stderr line naming the dataset path and
  `cargo install --locked ikigai-cli --features store`.
- An unconfigured leftover `~/.ikigai/browse-store` or `<data home>/store` is not opened by
  any build. Say nothing: the data is safe on disk and is used again after a reinstall with
  the feature.

No path deletes, migrates or opens a RocksDB directory without the feature. The prototype
showed this: after the refusal, the 9 files of a populated `browse-store` were still there.

Prototype refusal, from the appendix patch, with `browse.root` configured:

```text
ikigai: browse.store `…/.ikigai/browse-store` cannot open: this build has no durable store
(RocksDB); reinstall with `cargo install --locked ikigai-cli --features rocksdb` — refusing
to run with an in-memory archive (explanations and annotations would be silently lost). …
```

The real message should drop the lock-topology advice that follows it, which is about a
held store, and should follow [ACCESSIBILITY.md](../../ACCESSIBILITY.md)'s terminal-text
rules. A side finding: today's build also panics when `~/.ikigai` does not exist yet
(`IO error: … While mkdir if missing`), because RocksDB does not create parent directories.
The implementation should create them.

## 6. Do prebuilt binaries make this unnecessary?

Not today. [release.yml](../../.github/workflows/release.yml) builds one target, and the
0.7.0 release carries only `ikigai-ikigai-cli-v0.7.0-aarch64-apple-darwin.tar.gz`. The Book
sends everyone else to `cargo install`, which is the path that failed. Linux x86_64 and
aarch64 archives would serve most newcomers who read the Book, and should be built anyway.
They would not serve:

- `cargo install` users;
- unsupported targets;
- contributors running `cargo build`;
- `--path` installs of a branch.

Nor would they recover the 211 s that every CI and developer clean build spends on RocksDB.

**Recommendation: do it**, as section 3 describes, in one 0.8.0 release. Then cover Linux
with prebuilt binaries as the separate item plans, and build release archives with
`quic,rocksdb` so downloads lose nothing.

Arguments against, and the trigger to revisit them: the browse archive leaves the default
build, so anyone who configured `browse.root` must reinstall with `--features rocksdb` after
the upgrade. The refusal says so. If the browse family becomes part of the newcomer path
before this lands, defer it. The trigger would be the Book's tour or a first-run default
writing `browse.root`.

## Appendix: the measurement patch

Applied to `99f1569` only to build and run the "without RocksDB" binary, then reverted. It
is not part of this PR. The lock does not change, because `oxrocksdb-sys` stays in
`Cargo.lock` as an optional dependency. With the patch:

- `cargo tree -p ikigai-cli -i oxrocksdb-sys` reports "did not match any packages";
- `-F rocksdb` and `-F store` bring RocksDB back.

```diff
--- a/crates/ikigai-cli/Cargo.toml
+++ b/crates/ikigai-cli/Cargo.toml
 store = ["embedded", "ikigai-embedded/store"]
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
