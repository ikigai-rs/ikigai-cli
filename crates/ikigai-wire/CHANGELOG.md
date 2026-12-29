# Changelog

## Unreleased

For a patch release (ledger #5463), the codec enables only postcard's `alloc` feature.
This removes the dependencies on `heapless` and `atomic-polyfill`.

**Upgrade:** the wire format is unchanged. No migration is needed.

## 0.8.2

Additive, for a patch release (ledger #5115, door tracing step 1).

- `W3cContext`, a caller's W3C `traceparent` (128-bit trace id, 64-bit parent id, `sampled`),
  with the strict `W3cContext::parse` and `W3cContext::parse_header` (a repeated header is no
  context) and `W3cContext::format`, plus `TRACEPARENT_MAX_LEN` (256). An invalid value is
  `None`, never an error. No wire format changes, the type has no serde form yet, and no
  dependency is added.
- `tests/vectors/traceparent.json`, the shared W3C vectors every face copies verbatim. A value
  is an HTTP field value with OWS (SP and HTAB) already removed from both ends (RFC 9110
  section 5.5); a face whose HTTP stack does not strip it must do so before parsing.

**Upgrade:** nothing persisted changes and nothing on the wire changes; nothing to do.

## 0.7.0

Moved to ikigai-core 0.5.7 (the core 0.5 cascade, wave 3, ledger #4661), released from the
`release-leaves-core-0.5` branch.

- ikigai-core 0.4.3 -> 0.5.7. Core's types are in this crate's public API, so the move is a
  minor (0.6.3 -> 0.7.0).
- ikigai-resolve 0.7.1 -> 0.8.0, the published release on ikigai-core 0.5.
- No source change was needed, and no refusal or wire format reads differently.
