# The durable store and the work ledger on this host — who opens them, and what to do when you are not them

`ikigai-store` gives this host a dataset that survives a restart: `urn:iki:store:select`
/ `ask` / `construct` / `describe` / `info` / `update` / `load`, their per-graph twins
(`graph-select`, `graph-update`, …), and whatever is built on top of it. **`ikigai-ledger`
is what is built on top of it here** — `urn:iki:ledger:*`, the work items — and the two are
bound by the **same switch**, because the ledger owns no bytes: every read it makes is a
scoped SPARQL query at `urn:iki:store:graph-select` and every write a scoped UPDATE at
`urn:iki:store:graph-update`. A ledger without a store beside it is a set of resources that
resolve and then fail, so this host never binds one without the other.

It is **opt-in twice**, and this page is about the second switch, because the first
question it generates is *"why does my second terminal say the store is not bound?"*

## The rule the whole design hangs on

**RocksDB permits one writer per directory** and enforces it with a `LOCK` file. That is a
property of the storage engine. A second `DurableStore::open` on a held path is refused —
including from the same process — and `Store::open_read_only` is not a way around it: it
succeeds beside a live writer and hands back a **frozen snapshot** that never sees a later
commit. So exactly one process owns the dataset, for as long as it lives, and a second
process reaches the data **over the wire**. That is the ikigai answer and it needs nothing
new: IPC, QUIC and mount-over-wire already exist.

`ikigai-store`'s `docs/design/handle-model.md` has the measurements this was decided on
(`Store::open` is ~5 ms and flat in population; open-per-request was costed and rejected).

## Turning it on

Two switches, both deliberate.

**1. Build with the feature.** The code is behind `store`, like `quic` and `web`:

```sh
cargo install --locked --features store --path crates/ikigai-cli
```

`store` brings RocksDB with it (it implies the `rocksdb` feature), and with RocksDB its C++
toolchain: a C++ compiler and libclang, besides the C compiler every build needs. A build
without `store` that finds `store = true` for its instance prints one line on stderr naming the
dataset it did not open and the command to reinstall with, then carries on (since 0.8.0; before,
it said nothing).

**2. Name the process that holds the dataset**, in `~/.config/ikigai/config.toml`:

```toml
# (a) SOLO — every ikigai process on this machine opens the dataset at startup.
#     Right for one operator with no daemon. The moment two run at once, the second
#     finds the directory held and says so.
store = true
```

```toml
# (b) SERVED — one named instance holds the directory; everything else resolves
#     through its socket. This is the topology of record, and the same shape
#     `serve.browse.root` already uses for the browse archive.
serve.store = true
mount = "prefer urn:iki:store:=/Users/you/.ikigai/serve.sock"
# ⚠ A mount claims ONE prefix, so the ledger needs its own line — exactly as the browse
#   family needs one for urn:repo: and one for urn:iki:annotation:. One switch binds both
#   locally; two lines reach both remotely.
mount = "prefer urn:iki:ledger:=/Users/you/.ikigai/serve.sock"
```

and run the holder:

```sh
ikigai serve /Users/you/.ikigai/serve.sock
```

The instance name follows the MODE unless `--name` overrides it: `serve` for
`ikigai serve`, `daemon` for `--daemon`, `mcp` for `ikigai mcp`, and `repl` for everything
else — which includes both the interactive REPL and every `ikigai -c '…'` one-shot. So
`serve.store = true` needs no flag, and `repl.store = true` would give the dataset to
whichever terminal got there first, which is the solo case wearing a scoped spelling.
Mixing the two spellings — a scoped line for one instance plus an unscoped line every
other process still honours — is **refused at startup**, because it re-creates exactly the
collision the scoping exists to prevent.

`prefer` rather than `override`: the remote when it answers, quiet absence when it does
not. Mounts are tried after every local space, so on the holder itself the local binding
wins and the mount line is inert — one config file can serve every process on the machine.

## Where the dataset lives

Not here. `store.toml` in the same config home names it, and defaults to `~/.ikigai/store`
under the data home:

```toml
# ~/.config/ikigai/store.toml
path = "/Volumes/fast/ikigai-store"   # optional; relative paths resolve against the data home
```

`<instance>.store.toml` beside it overrides the key for one host. **No environment
variable names it**, ever: an env var is invisible to `ikigai config`, is not inherited by
a launchd agent, and two processes that disagree about it never meet.

Config home for the setting, data home for the bytes.

## What you see when somebody else has it

Three lines on stderr — the fact, the fix, the underlying error — and the store is
simply **not bound** in this process:

```text
ikigai: urn:iki:store:* and urn:iki:ledger:* are NOT bound here — the durable store at
/Users/you/.ikigai/store is held by another process, and RocksDB permits one writer per
directory.
  fix: this is topology, not a retry. Let ONE process hold the dataset and resolve through
  it — mount = "prefer urn:iki:store:=<its socket>" in /Users/you/.config/ikigai/config.toml,
  and a SECOND line for urn:iki:ledger: (a mount matches one prefix, so the ledger needs its
  own). See docs/durable-store.md.
  underlying: unavailable: … IO error: While lock file: …/store/LOCK: Resource temporarily
  unavailable
```

It is a warning and not a panic on purpose. A held directory is not a misconfiguration —
the config is right and another process is simply running — and it is the one failure the
system has an answer for: with a `mount` line naming the holder, the absent local binding
is precisely what lets the mount answer, and the resource resolves remotely with nothing
else to do.

★ **And once both mount lines are there, you see nothing at all.** In topology (b) a held
directory is not an event — it is *every command you will ever type* — so three lines of
stderr on each one would be a host teaching you to stop reading stderr. When a `mount`
covers both `urn:iki:store:` and `urn:iki:ledger:` (two lines, or one at a shorter prefix
such as `urn:iki:`), the message is suppressed entirely: the local binding is absent
because it is supposed to be, and the mount answers.

⚠ **One mount line out of two gets its own message**, because that is the mistake this
design actually generates and its symptom lies. The store answers over the wire, the ledger
does not, and a ledger failing on the store underneath it reads as a broken ledger rather
than a missing config line. The refusal names the prefix that is missing:

```text
  fix: a mount already reaches urn:iki:store:* but NOTHING reaches urn:iki:ledger:* — a
  mount claims one prefix, so the ledger needs its own line. Add
  mount = "prefer urn:iki:ledger:=<the holder's socket>" to /Users/you/.config/ikigai/config.toml.
```

Everything else **is** a misconfiguration and **panics**: an unwritable directory, a
`store.toml` that cannot be parsed, a `store` value that is neither `true` nor `false`. A
host that started anyway would be one whose durable store silently was not there.

## Several kernels in one process

The host opens one `DurableStore` per process and binds a fresh store and ledger space
for each kernel. Build all store-bearing kernels before the first store read. While
multiple kernels live, store reads are uncached because each kernel has its own cache
and cannot invalidate another kernel's reads after a write. A kernel bound after another
has cached a store read refuses store requests rather than risking stale answers.

Reuse kernels for later work, or drop every store-bearing kernel before constructing
replacements so no old cache remains. The public HTTP kernel binds no durable store;
its local route loaders run sequentially and drop between loads.

## Typing at it

```sh
# read — a named `query=` works, and so does a trailing value
ikigai -c 'source urn:iki:store:info'
ikigai -c 'source urn:iki:store:select query="SELECT ?s ?o WHERE { GRAPH <urn:demo:g> { ?s ?p ?o } }"'

# write — a named `content=` is the body, quotes stripped
ikigai -c 'sink urn:iki:store:update content="INSERT DATA { GRAPH <urn:demo:g> { <urn:demo:s> <urn:demo:p> \"it survives\" } }"'

# or the remainder after the IRI, which is VERBATIM and unquoted
ikigai -c 'sink urn:iki:store:update INSERT DATA { GRAPH <urn:demo:g> { <urn:demo:s> <urn:demo:p> "it survives" } }'

# or pipe the body in, which is what a heredoc or a file wants
echo 'INSERT DATA { <urn:a> <urn:b> 42 }' | ikigai -c 'sink urn:iki:store:update'
```

⚠ **Two engine behaviors to know before you write your first update.** Neither is this
module's: the REPL's `help` states both, under `quoting:` and `stdin`, and that is where they
are kept current (`ikigai -c help`, or `help` at the prompt).

* On `sink`, the text after the IRI is taken **verbatim**, with ONE exception (ledger
  #1069): a remainder that is a single quoted token is unquoted, by the same rules as
  `content="…"`. So `sink urn:iki:store:update "INSERT DATA { <urn:a> <urn:b> 42 }"` sends the
  update without its quotes. But a quoted body with an unescaped `"` inside it (any SPARQL or
  Turtle string literal) is not one token, so it is sent byte for byte, outer quotes and all,
  and the store reports "not a SPARQL update", which names the wrong problem. Leave the outer
  quotes off (the second example above), name the body with `content="…"`, or pipe it in.
* A `sink` with no remainder **reads piped stdin** in a `-c` batch, which is how a secret gets
  in without reaching the command line, and a `source` reads it for a single unfilled REQUIRED
  argument (so a query never has to be quoted onto the command line:
  `cat q.rq | ikigai -c 'source urn:iki:store:graph-select graph=urn:iki:ledger:graph:default'`).
  Where stdin is a pipe nobody writes (a supervisor, a CI step, an agent harness), the read
  waits 2 s for a first byte and then goes without it; redirect `< /dev/null` in scripts.
  When a query IS quoted, use `"…"`: the engine does not treat `'…'` as quotes, so a `;`,
  `|`, `(` or `)` inside single quotes still splits the line.

## Typing at the ledger

```sh
# file one — the text after the IRI is the item: first line the title, the rest the body
ikigai -c 'sink urn:iki:ledger:append Bind the ledger into the embedded host'
#=> #1 urn:iki:ledger:default:item:01m2h5t1z80m3b2f

ikigai -c 'sink urn:iki:ledger:append priority=0 labels=cli Say what to type'

# read — `items` lists the OPEN items; `status=` takes open (default), closed or all
ikigai -c 'source urn:iki:ledger:items'
ikigai -c 'source urn:iki:ledger:items status=all'
ikigai -c 'source urn:iki:ledger:item:1'

# comment, rank, close
ikigai -c 'sink urn:iki:ledger:comment item=#1 author=brian It resolves from a one-shot'
ikigai -c 'source urn:iki:ledger:next'
ikigai -c 'sink urn:iki:ledger:close item=#2 reason=done Shipped'

# a second ledger is a NAME in the IRI, not an argument and not a tag
ikigai -c 'sink urn:iki:ledger:acme:append Their Q4 migration'
ikigai -c 'source urn:iki:ledger:ledgers'

# query is the store's, not the ledger's — one graph per ledger
ikigai -c 'source urn:iki:store:graph-select graph=urn:iki:ledger:graph:default query="SELECT ?t WHERE { ?i <http://purl.org/dc/terms/title> ?t }"'
```

⚠ **`urn:iki:ledger:append` is the ledger called `default`**, not a ledger called
`append` — the bare forms are an alias for `urn:iki:ledger:default:*`, one binding under
one capability. The catalog lists the canonical template (`urn:iki:ledger:{ledger}:append`)
and never the sugar, so a tool reading the manifold expands the `ledger` argument's
declared default rather than looking for the short name.

⚠ The engine behaviors in the section above apply here unchanged: the text after the
IRI is **verbatim** unless it is one quoted token, and a `sink` with no remainder reads
piped stdin (`help`, under `quoting:` and `stdin`).

### Loading a batch

`-c` is repeatable and **`run_commands` returns exit 1 if any command failed**, so a batch
that must not half-apply goes in one process as a list of `-c` flags:

```sh
ikigai -c 'sink urn:iki:ledger:gonk:append First' \
       -c 'sink urn:iki:ledger:gonk:append Second' \
       -c 'sink urn:iki:ledger:gonk:link item=#2 type=blocks #1'
```

⚠ **A script on stdin (`ikigai --plain < items.iki`) has NO exit status.** That path is the
line REPL reading to EOF: a failed line prints `error: …` on stderr and the loop carries on,
and the process still exits 0. It is the convenient form for twenty appends and the wrong
form for a load you need to trust — so if you use it, verify afterwards with a count:

```sh
ikigai --plain < items.iki
ikigai -c 'source urn:iki:ledger:gonk:items status=all'   # does the count match the file?
```

## Capabilities

The REPL's own session is root, so nothing is needed for ordinary use. A narrowed session
(`cap`), a served connection or an agent needs scopes — and **which ones depends on which
door**, because the store has two families:

| scope | what it opens |
| --- | --- |
| `urn:cap:store:read` | the whole dataset: `select`, `ask`, `construct`, `describe`, `info` |
| `urn:cap:store:write` | the whole dataset: `update`, `load` — `DROP ALL` included |
| `urn:cap:store:read:graph:<G>` | `graph-select` / `graph-ask` / … over the one graph `<G>` |
| `urn:cap:store:write:graph:<G>` | `graph-update` over the one graph `<G>` |

⚠ **The broad pair is the keys to the whole dataset and the narrow doors REFUSE it.** They
are not a hierarchy: `urn:iki:store:graph-update` declares and enforces
`urn:cap:store:write:graph:*`, and `urn:cap:store:write` is not under that prefix, so a
grant list built around the powerful token opens the broad doors and **nothing else**.
Grant the broad pair to the host and to trusted local sessions; do not hand it down a wire.

### The ledger's grants

Every ledger read and write goes through the narrow doors, so a ledger caller needs **two
halves** — the ledger's own grant and the store's token for that ledger's graph. Per ledger
`L`:

| to do this in `L` | at the ledger | …and at the store |
| --- | --- | --- |
| read | `urn:cap:ledger:read:L` | `urn:cap:store:read:graph:urn:iki:ledger:graph:L` **and** `urn:cap:store:read:graph:urn:iki:ledger:graph:L:session` |
| write | `urn:cap:ledger:write:L` | the above **and** `urn:cap:store:write:graph:urn:iki:ledger:graph:L` **and** `urn:cap:store:write:graph:urn:iki:ledger:graph:L:session` |
| delete | `urn:cap:ledger:delete:L` | all four of those **and** `urn:cap:store:write:graph:urn:iki:ledger:graph:L:deleted` |
| purge | `urn:cap:ledger:purge:L` | the same five as delete **and** `urn:cap:store:read:graph:urn:iki:ledger:graph:L:deleted` |

⚠ **Delete and purge need write authority over THREE graphs**: the graveyard is a second
graph, the session graph a third, and a scoped write cannot reach across. That is the row
an operator gets wrong.

⚠ **Session summaries live in a graph of their own** (`ikigai-ledger` 0.23.0, ledger
#3661): `urn:iki:ledger:graph:L:session`. Reading an item's or the ledger's sessions needs
its read token, recording a summary and the `sessions` Sink that moves 0.22.0's summaries
need its write token too, and a delete moves an item's summaries to the graveyard, so every
row carries it. A grant file written for 0.22.0 still files and comments, and is refused
at the first summary, naming the token.

⚠ **And purge needs the graveyard's READ grant as well** (ledger #760): since
`ikigai-ledger` 0.3.0 a purge finds a deleted item through its tombstone and clears what the
delete archived, and since `ikigai-store` 0.2.6 an update whose WHERE reads a graph needs the
read grant on it. Without the token purge refuses before touching anything and names it. A
delete only writes into the graveyard, so it does not need it.

⚠ **The name goes LAST in the token** — `urn:cap:ledger:write:acme`, never
`urn:cap:ledger:acme:write`. The kernel matches a wildcard only as a trailing `*`, so a
parameter that is not last cannot be a family at all.

Rather than transcribe that table, compute it — `ikigai_embedded::store::grants_for("acme",
Authority::Write)` returns exactly the list, built from `ikigai-ledger`'s and
`ikigai-store`'s own spellings, so a host one version behind fails to compile instead of
handing you a grant list that silently denies.

⚠ **Why the floor is `ikigai-ledger = "0.2.1"` and not `"0.2"`.** Through 0.2.0,
`urn:iki:ledger:{ledger}:item:{id}` over-declared the *broad* `urn:cap:store:read` on its
`Source` and `Exists`, so a caller holding exactly the table above could list a ledger and
was **denied on reading one item out of it** — and the only thing that made it work was
handing over every graph in the dataset, which is the boundary this table exists to draw.
0.2.1 declares the per-graph family there too. The floor is what keeps that a checked
claim: `crates/ikigai-cli/tests/ledger.rs::the_narrow_per_graph_grants_work_and_the_broad_store_key_does_not`
reads one item under exactly these tokens, and goes red against 0.2.0.

That two-family split is also why the store is bound in the **embedded root space only** —
never in `served_space` and never behind the HTTP door. A peer reaches it by mounting this
kernel over IPC, under that connection's own clamped ceiling.

## Two RocksDB directories, not one

A host with `browse.root` configured already holds a second RocksDB directory
(`~/.ikigai/browse-store`, the explanation and annotation archive, shared with
`urn:sparql:*`). They are different datasets with different locks and they do not
interfere — but they are two exclusive resources, so if you designate a serving instance,
designate it for both.
