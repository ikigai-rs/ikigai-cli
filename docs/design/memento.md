# Memento over ikigai history

Design proposal, 2026-12-16. No HTTP behavior changes in this spike.

Start with a published script's **source** on a host that binds scripts. A publication
already pairs a time with a recoverable version. A browser can follow a link to that
version, and a crawler can discover every readable capture without speaking ikigai.
Use RFC 7089 pattern 2.1, with a distinct TimeGate that redirects to a stable version
URL. Keep the original's ordinary read live.

## What can we replay?

At host revision `88c7bc2`, `git grep -iE 'accept-datetime|memento-datetime|timegate' -- crates`
finds no matches. [time_doors](../../crates/ikigai-embedded/src/lib.rs#L839) binds
`urn:time:now` and `urn:tz:now`. The [host test](../../crates/ikigai-cli/src/main.rs#L8766)
checks that two pinned instants yield different clock readings and that the next line
is live again. Updating a graph between those instants gives the clock no way to
retrieve the overwritten triples. A repeatable historical read requires both a date
index and a way to recover the state at each entry.

[Cargo.lock](../../Cargo.lock) pins store 0.7.1 and ledger 0.27.0. Log and script
below describe sibling libraries, neither linked into this host at that revision.

| Source | Evidence available today | Honest unit of replay and missing work |
|---|---|---|
| Store graph | The [store owner](../durable-store.md) serves scoped graph queries. `snapshot_iter()` takes a consistent snapshot when called. A frozen reader has one view. | Start history at the first retained graph export. A new capture atom must associate a committed revision, capture instant and graph identity with retained bytes. A later query or a file modification time cannot recover an earlier graph. |
| ikigai-log | Entries have event times and segment-local sequence numbers. Segments have names, start times and seals chained across rotation. | A verified, retained closed segment can supply a document. For a growing segment, index only recorded checkpoints with an exact sealed prefix and capture time. The last event time does not establish seal time. Successive segments are different documents. A resolution log cannot reproduce every resolved body. |
| Ledger item | Filing, dated comments and ordered close/reopen `StatusEvent` records support a status timeline. Backfilled dates can be approximate. Purge removes events. | Offer a separate status resource only over reliable transitions. A historical item page would also need retained title, body, comment and other field revisions. Never fill earlier gaps with today's text or turn an estimate into an archival date. |
| Script | `Head.history` records ordered actions, optional epoch milliseconds and version digests. `urn:script:{name}:version:{digest}` reads immutable content. | Project only dated publish events onto the source representation. Verify the digest and read source without running it. Omit drafts, retirements and clockless events. Publishing A, B, A yields three captures and two stored versions. |

## Resource map

Use one configured key `K` per original and representation, for example
`forecast-source-v1` for the UTF-8 source of `urn:script:forecast`. The live view
projects the latest published source using the same encoding as its captures.
Keys are stable, never recycled, and restricted to lowercase ASCII letters, digits
and hyphens. Resolve them through a host allowlist. No client-supplied target IRI,
query, filesystem path or remote fetch. All HTTP paths below share a configured
canonical origin.

| Kind | Proposed ikigai name | Definition and HTTP view |
|---|---|---|
| Set | `urn:iki:original` | Configured originals visible to this caller. No public enumeration route. |
| Original composition (URI-R) | `urn:iki:original:id:{K}` | Current source projection at `/original/{K}`, with discovery links. |
| Set | `urn:iki:capture:original:{K}` | Ordered, currently readable capture descriptors for one original. |
| Atom or projection | `urn:iki:capture:original:{K}:datetime:{T}:revision:{R}` | Immutable binding of instant and stable source revision to bytes or a verified content reference. Derive it from script events and versions. Persist it where the source lacks that binding. |
| TimeGate composition (URI-G) | `urn:iki:timegate:original:{K}` | Select from the set with a typed instant argument at `/timegate/{K}`. |
| Memento composition (URI-M) | `urn:iki:memento:original:{K}:datetime:{T}:revision:{R}` | Exact capture read at `/memento/{K}/{T}/{R}`. No search on a miss. |
| TimeMap composition (URI-T) | `urn:iki:timemap:original:{K}` | Ordered link-format view of the set at `/timemap/{K}`. |

`T` is UTC epoch milliseconds in canonical decimal. `R` is a stable opaque revision
key, for example a hex digest of the original key and permanent publication event
identity. Use an append-only event ordinal internally only if it survives compaction
and restart. Otherwise assign and retain an ID at capture. Never expose a filtered
list offset or use a content digest alone to identify a publication. Keep the
source order for ties. No additional atom is needed for a redirect, neighbor or map.

### Selection and the corridor

Take one consistent, authorized index view per request. Order by full instant then
source sequence. Interpret a requested HTTP second as its **last millisecond**.
Choose the last visible capture at or before that cutoff. This makes all captures
in one second addressable through the map while negotiation picks the last one.
For example, captures at 12:00:00.100 and 12:00:00.900 both report 12:00:00 GMT.
A request for 12:00:00 selects the second. A request for 11:59:59 cannot see either.
This is a choice of granularity. Clients needing subsecond precision follow URI-M.

With no date, choose the latest visible capture. Before the first capture or with
no visible history, return 404. After the last, return the last. This answers
“latest recorded by then,” with no guarantee of continuous coverage between captures.
If a chosen reference fails verification, fail closed with 503 and no redirect.
Never substitute the live resource.

A direct immutable read needs no clock override. For a derived view, bind
`urn:ctx:time:<instant>` via `Scope::with_named_at` at the **selected capture**
and resolve every data dependency through a read-only space pinned to the same
recorded revision vector. Include that vector and representation version in cache
identity because two revisions can share a clock. Refuse any unpinned dependency,
including fallback to a live mount. Admit a derived view only when it reproduces
the captured state. Keep authentication, expiration and revocation on the live clock.

## HTTP contract in ikigai-web

Add an opt-in read handler after route checks and capability minting. Inspect all
`HttpRequest.headers` entries at the gate. Parse exactly one supplied
`Accept-Datetime` using RFC 7089 §2.1.1 (case-sensitive English date in GMT).
Reject malformed or duplicate fields with 400. Ignore this field on other routes.
Select time before media type. Use one fixed media type per original in the pilot.
HEAD returns GET's status and headers without the body.

| Request | Successful response | Link relations |
|---|---|---|
| Original | 200 live source, no `Memento-Datetime` | `timegate`, `timemap` when history is accessible |
| TimeGate | 302 Found, empty body, `Location` set to URI-M, `Vary: Accept-Datetime`, **no** `Memento-Datetime` | Exactly one `original`, plus `timemap` |
| Memento | 200 fixed bytes, `Memento-Datetime` set to the capture second in GMT, no datetime variation | Exactly one `original`, plus `timegate`, `timemap`, and available `prev memento` and `next memento` |
| TimeMap | 200 `application/link-format`, no datetime variation | Body lists `original`, `timegate`, typed `self` and each visible `memento` in order |

Emit absolute links. Tag map links with `type="application/link-format"` and
every Memento link with its quoted `datetime`. Mark map endpoints with `first`
and `last` alongside `memento`. Omit missing neighbors. Use a bounded pilot set
(at most 1,000 captures and 1 MiB of serialized map). Refuse an oversized map
with 503 instead of silently truncating it.

Build these fields from typed results in the door. [Static read redirects](../../crates/ikigai-web/src/read_redirect.rs)
run before resource dispatch. [Endpoint Location](../../crates/ikigai-web/src/lib.rs#L2662)
selects a write-side 303. Neither can select an authorized capture. Reuse
`Resp::add_vary` to merge names including any existing Accept, Origin, Authorization
and Cookie dimensions. Keep the endpoint header allowlist intact. Generate Location
and Link from validated keys and the configured origin, never raw Host or archived
headers. Serve script text as `text/plain; charset=utf-8` with sniffing disabled.

### Authority and caches

On **every** request, require current read access to the original, explicit history
access for that key and current permission to read each disclosed revision.
Filter before selection, counts, links, validators and map serialization. Use the
same checks for direct URLs, HEAD and conditional requests. Return an indistinguishable
404 without discovery metadata for denied or missing historical resources.
A revoked reader could otherwise recover deleted secrets by choosing a date before
revocation. Old publisher grants and logged capabilities are data. A URL confers
no authority. Recheck after a redirect even on the same connection.

Use `private, no-store` for protected reads including discovery, redirects and
errors. Disable shared internal reuse of caller-filtered results. For explicitly
public material, use `no-store` on the gate and `no-cache` with an ETag over the
serialized map on URI-T. Invalidate the set on publication, withdrawal or retention
changes. A Memento's bytes stay fixed even as its neighbors change. Revalidate
public URI-M with a byte validator and refresh links on 304. Reserve long-lived
`public, max-age=31536000, immutable` for irrevocably public bytes with stable
metadata. Never reuse a withdrawn URL for different content.

## Bounded build items and interoperability check

Each row can ship behind a disabled route independently of later rows.

1. Define a capture provider with ordered listing and exact read. Test a memory
   fixture for empty, exact, between, future, same-second and repeated-content cases.
2. Implement one script-source adapter on a script host. Test publish, draft,
   republish, missing clock, corrupted content and restart-stable URLs. No execution.
3. Add the four read compositions and current-authority filter. With two principals,
   prove that a hidden middle capture disappears from selection and both neighbors.
   Revoke between gate and fetch and assert 404 even with a matching validator.
4. Add the opt-in web routes, date parser and typed response writer. Test duplicate
   fields, HEAD parity, Vary merging, map bounds, growth and cache revalidation.
5. Add a loopback integration test in `crates/ikigai-web/tests/memento.rs` under
   `cargo test -p ikigai-web --test memento` and the workspace CI suite. Use a
   fixture provider and an HTTP client with automatic redirects off. No external
   server or ikigai client is needed.

For item 5, adapt RFC 7089 figures 10–14 and 27–28. Seed captures at 20:34,
20:35 and 20:36 GMT on March 20, 2001. HEAD the original, discover the gate,
then send figure 11's `Accept-Datetime: Tue, 20 Mar 2001 20:35:00 GMT`.
Assert the table's 302 headers and absence of a body. Follow Location with GET,
retaining the request header. Check the middle bytes, capture date, original and
both adjacent links. Repeat at 20:35:30 and expect the same URL and **20:35:00**
response date. The RFC illustrates a later match. Our floor policy deliberately
differs. Parse the discovered map as link-format, respecting quoted commas, and
compare the three URLs and dates with the responses. Append a fourth capture and
confirm that the map validator changes while the middle bytes stay fixed.
This is a proposed test, with no interoperability run claimed.

## Deferrals

Revisit on the trigger or by the date shown, whichever comes first.

| Deferred work | Trigger | Check by |
|---|---|---|
| Store and full ledger replay | A writer can atomically retain graph or item revisions and demonstrate purge propagation | 2027-03-31 |
| Log prefix and ledger status views | Verified checkpoint times or a bounded interval of exact status events becomes available on a participating host | 2027-03-31 |
| Paged maps (RFC 7089 §5) | A pilot set approaches either map limit | 2027-02-28 |
| Derived queries across resources | A provider can pin all inputs across a concurrent write | 2027-04-30 |

## Decisions for Brian

- Approve a published-source pilot on a script host? It exercises real version
  recovery without adding an archive writer to this CLI.
- Accept the end-of-second floor rule and 404 before the first capture? It favors
  reproducible past reads over a closer capture from a later second.
- Require explicit history access in addition to live read access? Recommended,
  because a newly granted reader may have no business seeing withdrawn content.

## Sources

All read 2026-12-16. Host links above refer to the
[reviewed revision](https://github.com/ikigai-rs/ikigai-cli/tree/88c7bc21cbdf3cd243e3ecd4691982172a213e18).

- [RFC 7089](https://www.rfc-editor.org/rfc/rfc7089), §§2–3, 4.2.1 and 5 for
  dates, selection freedom, discovery, redirects and link-format.
- [Linked Data Fragments client](https://github.com/KNowledgeOnWebScale/ldf-memento-client)
  and [server](https://github.com/KNowledgeOnWebScale/ldf-memento-server) for the
  client/server precedent. The protocol contract above follows the RFC.
- [Store 0.7.1](https://github.com/ikigai-rs/ikigai-store/blob/v0.7.1/README.md)
  and [ledger 0.27.0](https://github.com/ikigai-rs/ikigai-ledger/blob/v0.27.0/README.md)
  for snapshot and event semantics.
- [Log grammar and segment seals](https://github.com/ikigai-rs/ikigai-log/blob/a20aad9563ecf4368219a2dfe65bddf52ec7b64b/README.md).
- [Script resources and authority](https://github.com/ikigai-rs/ikigai-script/blob/9f2722aee53f5dbb3926f7038e1403f1fa62fbea/README.md)
  and [version, event and head fields](https://github.com/ikigai-rs/ikigai-script/blob/9f2722aee53f5dbb3926f7038e1403f1fa62fbea/src/model.rs#L114-L276).
