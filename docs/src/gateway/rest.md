# REST API

The SPINE Gateway exposes a RESTful API with auto-generated OpenAPI documentation.

## Starting the Gateway

```bash
cargo run -p spine-gateway
```

The gateway reads the same configuration as the daemon (`spine.toml`, `SPINE_CONFIG_PATH`, environment overrides) for the backend `server.host` and `server.port`, and listens on `server.metrics_port + 1` (9091 by default). Swagger UI is at `http://localhost:9091/swagger-ui/`.

It refuses to start unless `SPINE_GATEWAY_BEARER_TOKEN` is set or `SPINE_GATEWAY_ALLOW_UNAUTH=1` is (a development override); every route then needs the bearer token.

### Credentials for a node in mode `required`

By default the gateway attaches no authority credentials, so a node in `[authority] mode = "required"` refuses everything it sends. The gateway can hold credentials of its own, opt-in (decision P67 of `docs/spec/03-authority.md`): set all three of `SPINE_GATEWAY_AUTH_CHAIN` (a chain file), `SPINE_GATEWAY_AUTH_KEY` (the key file of the chain's last audience; a path, not the key) and `SPINE_GATEWAY_AUTH_NODE_KEY` (the node's public key, as 64 hex characters or a file), or none. With only some set the gateway does not start. With all three set it signs every command it sends to the backend, and refuses a node whose mode is not `required`. The bearer token is still the only thing that authenticates an HTTP caller, so whoever holds it can do everything the gateway's chain grants; per-caller authority is not implemented. Issue the chain narrow and short-lived. The gateway reads the chain's validity window at start (the tightest across its grants): it refuses to start on an expired chain, warns when the chain expires within 24 hours or is not valid yet, and reports the expiry as `credentials_expires_at` (Unix seconds) in `GET /health`. After that time the node's refusals are answered 403 and the gateway has to be restarted with a fresh chain. While credentials are set a session may name only the configured backend address.

`POST /api/sessions` with a `backend_addr` other than the configured one is refused unless `SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE=1`.

## Endpoints

### Sessions

#### `POST /api/sessions` — Create session

```json
{ "backend_addr": "127.0.0.1:8080" }
```

Response (201):
```json
{ "session_id": "550e8400-e29b-41d4-a716-446655440000", "backend": "127.0.0.1:8080" }
```

#### `DELETE /api/sessions/{id}` — Delete session

Response: 204 No Content

### Browse

#### `POST /api/sessions/{id}/navigate` — Navigate

```json
{ "url": "https://example.com" }
```

#### `GET /api/sessions/{id}/ur` — Get Unified Representation

Response:
```json
{
  "title": "Example Domain",
  "element_count": 5,
  "metadata": { "charset": "utf-8" },
  "raw": { "title": "...", "elements": [...] }
}
```

#### `GET /api/sessions/{id}/html` — Get raw HTML

#### `GET /api/sessions/{id}/ping` — Ping

Response: `{ "round_trip_ms": 2 }`

### Compute

#### `POST /api/sessions/{id}/execute` — Execute HLS

```json
{ "script": "let x = 42 * 2\nreturn x" }
```

Response: `{ "result": { ... } }`, where the object is the serialised execution result: `elements`, `events`, `latent_streams`, `actions`, `stats` and `value`. `value` is the program's top-level `return` (here `84`), or `null`. The HLS grammar is in [HLS Scripting](../sdk/hls.md).

#### `POST /api/parse` — Parse HTML (stateless)

```json
{ "html": "<html><head><title>Test</title></head><body>Hello</body></html>" }
```

#### `POST /api/compile` — Compile HLS (stateless)

```json
{ "source": "let x = 1 + 2\nreturn x" }
```

Response:
```json
{
  "instruction_count": 5,
  "data_bytes": 0,
  "exported_functions": [],
  "capabilities": []
}
```

### Namespace and agentic routes

Beyond the session API above, the gateway also serves (see Swagger UI for schemas):

| Route | Purpose |
| --- | --- |
| `POST /v1/chat/completions` | OpenAI-compatible chat completions, streamed as SSE |
| `GET /v1/agentic/capabilities` | Capability discovery |
| `POST /v1/embeddings`, `GET /v1/agentic/codecs` | Answer `503` unless the gateway is built with the `research` feature (the codecs live in `spine-protocol-research`) |
| `GET`/`POST /v1/names/resolve` | Resolve one name or a batch |
| `GET /v1/names/providers` | Find providers of a capability |
| `POST /v1/names/publish` | Publish a signed name record |
| `GET /v1/names/endpoints` | Fetch a name's endpoints |
| `GET /v1/names/crawl` | Crawl names from a seed |
| `GET`/`POST /v1/resources` | Download or upload a signed resource |

A resource upload is refused with `400` when the record's `ttl_secs` exceeds
604800 (7 days) or its `published_at` is more than 300 seconds ahead of the
gateway's clock; name publication is refused the same way by the origin. A resolve
answer carries the name's succession log (`log`), which a client verifies from the
name's key. A retired or revoked name is `410` and a name with two conflicting
logs is `409`, each with the evidence (`x-spine-outcome`, `logs`, and for a
revoked name the tombstone in `record`); none is reported as invalid or missing.
A resource download verifies the log the same way, so a rotated name's resource is
served; an upload still refuses a rotated name's record, because it carries no log.

The gateway reaches a daemon over the native wire (spine-wire v1) through
`spine-agent`; the REST side is plain HTTP unless you terminate TLS in front of it.

### Operations

#### `GET /health`

```json
{ "status": "ok", "uptime_secs": 3600, "active_sessions": 12 }
```

`credentials_expires_at` is added when the gateway holds authority credentials.

#### `GET /ready`

```json
{ "ready": true, "available_slots": 988 }
```

#### `GET /metrics`

Prometheus text with `spine_gateway_uptime_seconds`, `spine_gateway_active_sessions`, `spine_gateway_requests_total`, `spine_gateway_errors_total` and `spine_gateway_idle_origin_connections`.
