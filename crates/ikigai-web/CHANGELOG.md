# Changelog

## Unreleased

- **A PATCH with a query patched another document** (ledger #5749). A `PATCH` whose URL had
  a query replaced the item the query named with a patched copy of a different document: the
  door read the document to patch without the query (the default document), applied the patch
  to that, and wrote the result to the item the query named. So `PATCH /doc?item=5` answered
  `200` and item 5's own content was lost; a `PATCH` of an item that did not exist created it
  from the default document instead of answering `404`. Merge Patch and JSON Patch both did
  it, with and without `If-Match`. The patch now reads with the query the `If-Match` check
  forwards (one shared function, `current_read`), and of the face that `?as=` names or else
  the resource's default, as before: `Accept` does not choose what is patched. Both requests
  are formed before either is issued, and the `PATCH` is refused with `400`, naming the
  argument, when one of them carries or declares an argument the other does not: an argument
  only the write declares (`slot`), one only the read declares (`version`), or a name the
  write replaces with its own (`client`, `received`, which the door sets on every write).
  Nothing is read or written then. An argument neither declares reaches both requests, so it
  is left alone. A `PATCH` whose read cannot be formed is refused too: `405` when the resource
  cannot be read, `406` when `?as=` names a view the read does not serve, `400` for a query
  the read refuses. `If-Match` and `If-None-Match` on `PUT`, `POST`, `DELETE` and `PATCH` are
  checked exactly as before. A `PATCH` without a query is unchanged.

- **JSON Patch beside Merge Patch** (ledger #4229). `PATCH` takes `application/json-patch+json`
  (RFC 6902, with RFC 6901 pointers), read by the maintained `json-patch` crate (6.0.0,
  MIT/Apache-2.0), which applies `add`, `replace`, `copy` and `test`; `remove` and `move` are
  applied by the door so the members a patch did not name keep their order, as with Merge
  Patch. Each operation must be a JSON object (RFC 6902 section 3). A failed `test` answers
  `409`; a patch that is not JSON Patch or cannot be applied (a `test` on a missing path too)
  answers `422`, naming the operation and quoting at most 200 characters of the sender's text
  with control characters escaped; `If-Match` is checked first, as for any write; the patch runs
  on a copy, so any failure writes nothing. Four bounds are held before each operation, each a
  `422` naming it: 1024 operations; a document no larger than `max_body_bytes` (or its own
  serialized size, when larger), kept as an exact running total; no deeper than the 127 levels a
  request body may have; and a work budget (16 units per byte of the size bound) charged for
  every measure, depth walk, clone and array or object shift, so a short patch cannot hold a
  worker (the costliest measured shapes stop within about 50 ms on a 1 MiB document in a release
  build). The patched document is written again in serde_json's form (`1E2` becomes `100.0`).
  `Accept-Patch` (on `OPTIONS` and on a `415`) is now
  `application/merge-patch+json, application/json-patch+json`, and `?description` lists both
  bodies for `patch`. The conformance suite's three JSON Patch cases hold and their declared
  deviations are gone; `tests/vectors/json_patch_vectors.json` carries every example of RFC 6902
  appendix A and every pointer of RFC 6901 section 5. Merge Patch is unchanged. Additive, a
  patch.

- **A refusal as JSON to a program and as words to a page** (ledger #5417). `EdgeConfig::error_body`
  picked one form for the whole door. Under `Json`, a browser without an error page and htmx were
  shown raw JSON. Under `Text`, a program asking for JSON got a sentence. The new
  `ErrorBody::ByAccept` chooses per request. A client that names `application/json` and
  wants nothing more gets JSON. A tie goes to JSON, except with a named `text/html`, so the usual
  `application/json, text/plain, */*` of an HTTP library counts as asking. The JSON is a kernel error's `error_json` object
  or the rate limit's `rate-limited` object, exactly as `Json` writes them. A refusal the door
  makes itself (405, 406, 412, 413, an admission refusal) gets `{"kind","class","message"}`, with
  `kind` the reason phrase in kebab case. A browser gets the page, and htmx (`HX-Request: true`)
  gets the sentence whatever its `Accept`. Everyone else also gets the sentence. These answers
  carry `Vary: Accept, HX-Request`. `ErrorBody` was already `#[non_exhaustive]`, so the setting is
  a third variant rather than a new field: it is one choice among the forms, and a variant cannot
  be combined with `Json` in a way that means nothing. `Text` stays the default, so no present
  door changes. Additive, a patch.
- **`?description` lists what the door accepts** (ledger #5424). A Sink was listed as `post`
  only. It is now listed under every method the door takes for it: `post` and `put` with the
  action's inputs as the body, and, for a caller who may read there too, `patch` with an
  `application/merge-patch+json` body. The
  methods come from the same table as `Allow`. An input the door supplies itself on that verb is
  no longer listed: `principal` on every verb, `received` and `client` on a write, and
  `content-type` on a Sink. Before, a Sink's body schema and a read's parameters asked for them.
  The responses were always 200, 400 and 404. Now each operation lists the statuses the door can
  give for its method: 304 on a read; 204, 409, 412 and 413 on a write; 303 after a redirecting
  route's `POST`; 415 and 422 on a PATCH; 403, 406 and 410 on any method; and 429 when per-source
  limits are on. The statuses named by the action's declared `failures` classes (core's
  `FailureClass`) are added too. A status an endpoint sets through an `HTTP_ENTITY` envelope
  (such as 201) is not listed, because core has no way for a contract to declare one.
  Generated clients now see `put` and `patch` operations, and they no longer see the provenance
  fields.
- **An event stream hears the person the door names** (ledger #5416). With
  `EdgeConfig::principal_fn` set, `/_ikigai/push` opened its listener under the bare `CapFn`
  capability while reads resolved under that capability with the principal minted in, so the
  stream answered `ready` and then heard nothing. It now opens under the capability a read of the
  same request gets, built by the same function. Each signed-in person's stream hears only the
  cuts their own reads rest on. Token streams under the OAuth role are unchanged, and a route that
  pins its own capability is still not heard. Hosts whose `CapFn` minted the principal itself (the
  names console's workaround) are unaffected.
- **OAuth 2 resource-server role** (`ikigai_web::oauth`, feature `oauth`, off by default, ledger
  #4246). Set `EdgeConfig::oauth` to a `ResourceServer` and the door checks each request's bearer
  token once, after `admit_fn`: a JWT access token (RFC 9068) checked by `jsonwebtoken` 12
  (`rust_crypto`). Only asymmetric algorithms are accepted, `typ` must be `at+jwt`, `iss`, `aud`,
  `exp`, `iat` and `sub` are required, and the issuer is picked by the token's own `iss`. A token
  for another audience (RFC 8707), one with a `cnf` claim, one issued more than 30 seconds in the
  future, and one living longer than 5 minutes (`DEFAULT_MAX_LIFETIME`, which a host may lower) or
  expiring further from now than that are refused. A key whose `use` is not `sig`, or whose `alg`
  differs from the token's, is refused. Plain bearer tokens are accepted only over TLS
  (`over_tls`) or from a loopback peer. Without TLS, or with more than one `Authorization`
  header, the answer is `400 invalid_request`.
- Key sets are fetched through ikigai-http's `HttpTransport` with a deadline. Requests that
  arrive during a fetch wait for it, so a token with a new key id is answered after that one
  fetch. A set is fetched again after an hour (`keys_max_age`). One that cannot be fetched is
  kept for a 15-minute grace (`keys_grace`), and then the issuer's tokens are refused. Fetches for
  one issuer are at most one per `min_refetch` window. A token from an issuer that is not
  configured causes no fetch.
- The door serves the RFC 9728 metadata at its address to GET and HEAD. A refused token gets a
  `401` or `400` with `WWW-Authenticate` naming it. A request with no token still resolves under
  the host's `CapFn` (a session cookie keeps working). If that is refused, the answer is a `401`
  with a challenge that carries no `error`. A token without the grant gets a `403` with
  `insufficient_scope`. Scope becomes grants only through the host's table.
- Under the role, the event stream listens under an accepted token's capability, and an upload
  is admitted and its token checked before it is planned, so the spill is decided under the
  token. A token's request names no principal: the host's `PrincipalFn` is not asked. As a
  result an upload under a token is not spilled (a hold must name its reader). A signed-in
  person who lacks a grant, and a route that pins its own capability, keep the plain `403`.
- The key fetch runs as its own task, so a client that hangs up does not cancel it. Clock
  tolerance (`CLOCK_TOLERANCE`, 30 s, replacing `IAT_TOLERANCE`) applies to `iat`, `nbf` and how
  far `exp` lies from now; an expired token gets none. Fractional dates are refused.
- Behind a trusted proxy (`trust_proxy`), the forwarded protocol decides whether a token is
  accepted; without one, a loopback request carrying forwarding headers is refused unless
  `over_tls` is set. A key-set address must be `https` (or `http` on a loopback host).
- `ResourceServer::new` now checks the resource and returns `Result<_, InvalidResource>`; a
  query is refused. The metadata no longer lists `resource_signing_alg_values_supported`.
  `challenge` and `ASYMMETRIC` are private; `Verified`, `Refused` and `Checked` are
  `#[non_exhaustive]`. An unreadable key in a set is skipped; of keys sharing a `kid`, the one
  that fits the token is used; a key whose `key_ops` lacks `verify` is refused. The metadata
  address answers `OPTIONS` for a browser's preflight.
- Token introspection (RFC 7662) is not here; it is its own item. On wasm32, `jsonwebtoken`
  needs getrandom's `wasm_js` feature, which only the final application should enable.

## 0.8.2

A patch release.

- Extended the HTTP conformance suite to version 2 with range, CORS preflight,
  and concurrent expected-state write checks (ledger #5239). Serving behavior is unchanged.

- A `PATCH` with an unsupported or missing `Content-Type` and a failing precondition now
  returns `415 Unsupported Media Type` with `Accept-Patch` instead of `412 Precondition Failed`.
  Retrying with a current ETag could never make that patch succeed (ledger #5234).
- Added version 1 of the HTTP conformance suite (ledger #4237). The Rust runner
  replays shared cases against a fresh web-lib listener in CI. The README describes
  the reference resources and adapter. Serving behavior is unchanged.
- Hosts with their own router can use `HttpDoor::answer_at` to answer a fully read request
  for a chosen IRI under their `CapFn`. The returned `HttpDoorBody` streams through
  `http_body::Body`. On a plain socket, pass the version from `read_request_with_version`
  to `write_http_door_answer` for HTTP/1.0 or HTTP/1.1 framing (ledger #5236).

- HTTP/1.1 now uses the same bounded lingering close as a header timeout when it answers
  before reading the whole request body (ledger #2871). A client still sending can read a
  `413` or an upload refusal to the end without a connection reset on macOS.
- `EdgeConfig::around_fn` (an `AroundFn`, with the opaque `Answering`/`Answered` future it
  wraps): a host scopes a per-request value from the `HttpRequest` around the door's answer to
  an admitted request, for example a `tokio::task_local!` set from a header (ledger #5118, door
  tracing step 4). The kernel issue and the endpoint it invokes run on the task serving the
  connection, so the endpoint sees the value; it is not a request argument and not part of the
  cache key. It runs after admission and intake, so a refused or over-long request never
  reaches it; it does not reach the push stream's events or a sub-request a scheduled kernel's
  `fan_out` spawns. `None` (the default) changes nothing.
- An `EdgeConfig` written as a struct literal without `..EdgeConfig::default()` needs the new
  field; every one in this workspace already uses the default.
- `OPTIONS` on a resource that accepts `PATCH` now sends
  `Accept-Patch: application/merge-patch+json` (RFC 5789 section 3.1), and a `415` for an
  unknown or missing patch type sends the same header (section 2.2). JSON Merge Patch citations
  now name RFC 7396, which obsoleted RFC 7386; how a patch is applied is unchanged (ledger #4228).

## 0.7.0

Moved to ikigai-core 0.5.7 (the core 0.5 cascade, wave 3, ledger #4661), released from the
`release-leaves-core-0.5` branch.

- ikigai-core 0.4.3 -> 0.5.7. Core's types are in this crate's public API, so the move is a
  minor (0.6.3 -> 0.7.0).
- ikigai-fn 0.12.0 -> 0.13.0 and ikigai-http 0.8.0 -> 0.9.0, their releases on ikigai-core 0.5; ikigai-fs 0.6.0 -> 0.7.0 for the tests.
- No source change was needed, and no refusal or wire format reads differently.
