# Changelog

## Unreleased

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
