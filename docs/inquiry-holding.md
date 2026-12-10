# Run the contact inquiry holding stage

Use `<config home>/inquiry-holding.json` on the worker host. It is independent of
`inquiry.json`, which configures the inquiry edge. An older config home with no
holding file has no holding mount or timer and runs as before.

```json
{
  "owner": "b",
  "layer_door": "peer:layers",
  "embed_model": "embeddinggemma",
  "classifier": "inquiry-b",
  "mode": "shadow",
  "min_age": 120,
  "job": {
    "instance": "holding-worker",
    "every": "30s",
    "principal": "urn:collab:participant:holding-worker"
  }
}
```

- `owner` sets the four layer names. For owner `b`, they are `inquiry-hold-b`,
  `inquiry-spam-b`, `inquiry-b` and `inquiry-example-b`.
- `layer_door` is the target of the worker's existing `urn:layer:` override or
  prefer mount. Use a `peer:` name, a `quic://` address or an absolute Unix socket
  path. The job uses only the named door for its layer calls.
- `embed_model` defaults to `embeddinggemma`. Install the model in Ollama. The job
  calls Ollama at `http://localhost:11434` regardless of the host's default
  provider. Its network grant covers only Ollama's tags and embed API paths.
- `classifier` selects the mounted backend, here
  `urn:iki:classify:inquiry-b:answer`. The backend receives the inquiry text and
  the closest examples when no example decides directly. Use a trusted backend.
- `mode` defaults to `shadow`. Shadow only reads. It logs a line on stderr per
  eligible inquiry with its ID, would-be class, reason and cosine score when a
  confirmed example decided. It says `score=unavailable` when the decision has
  no numeric score. No inquiry text is logged by the stage. To take tuples and
  send them on, set `mode` to `live` explicitly and restart.
- `min_age` is the minimum age in whole seconds, measured from the holding door's
  tuple creation time. It defaults to zero. Set a higher value on a fallback
  worker so the primary gets the first chance at a tuple.
- Omit `job` to mount without starting a timer. With a job, `instance` defaults
  to `serve`, and `every` sets the interval using the time scheduler's duration
  syntax. The first pass runs after that interval. Use one process per instance.
  `principal` identifies the worker. Keep it stable across restarts so live
  mode can recover its own takes whose destination write did not finish.
  If the classifier requires scopes, list its exact scope IRIs in
  `job.classifier_scopes`.

The existing mount configuration in `config.toml` can supply both connections.
For example, with the two peers enrolled and their certificates installed:

```toml
mount = "prefer urn:layer:=peer:layers"
mount = "prefer urn:iki:classify:=peer:classifier"
```

Run `ikigai serve --name holding-worker` (or use the HTTP or QUIC serve face).
Use a separate worker instance from the layer door itself. The timer runs in its
own kernel, not as an inbound route, and does not run the config home's general
`jobs` file. The job receives layer read scopes for holding and examples. Only
live mode receives take on holding and read and out on the two destination
layers. Enroll the worker's connection on the layer door with the matching
principal and those scopes. The door's grant remains the final authority.

For a manual pass, the local kernel exposes the stage at
`urn:iki:inquiry:stage:name:holding`. The caller supplies its own authority and
mounts. Use the same layer and classifier routes, and an Ollama-default LLM
registry for the manual path. Supply `min-age=` in whole seconds for a live
pass. A live caller needs a principal for receipt recovery.

The file is read at startup. Invalid settings refuse startup and name the key.
A configured timer also refuses to start if its layer or classifier mount is
missing. Restart after editing the holding config.
