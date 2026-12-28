# PatchKeep Collector API Reference

This document specifies the HTTP wire protocol between a PatchKeep collector client and PatchKeep servers. It is written for anyone building a custom collector, CI integration, or desktop/agent client from scratch.

A machine-readable OpenAPI 3.1 specification accompanies this guide in [collector-api.openapi.yaml](collector-api.openapi.yaml). For the local JSON input schema accepted by the reference `patkp` CLI, see [inventory-format.json](prompts/inventory-format.json).

---

## 1. Architecture and Service Origins

PatchKeep separates client interactions across isolated HTTPS origins so that write-only inventory credentials cannot read findings, and read-only count tokens cannot modify inventories or read package/project names:

| Origin (Production Default) | Purpose | Endpoints |
| --- | --- | --- |
| `https://app.patkp.com` | Browser pairing & add-only source provisioning | `POST /v1/pair`, `POST /v1/pair/poll`, `POST /v1/cli/sources` |
| `https://inbound.patkp.com` | Write-only inventory ingestion, fleet pruning & key check | `POST /v1/reports`, `POST /v1/ingest`, `POST /v1/ingest/prune`, `POST /v1/ingest/check` |
| `https://alert.patkp.com` | Async claim-check & read-only finding count summaries | `GET /v1/alerts/sources/{source_id}/claims/{run_id}`, `GET /v1/alerts/summary` |
| `https://diag.patkp.com` | Optional, user-opt-in CLI diagnostic intake | `GET /v1/diag/challenge`, `POST /v1/diag` |

### Choosing an Integration Path

Custom clients typically follow one of two paths:

1. **Source-scoped reporting (`POST /v1/reports`)** — Best for workstations, servers, desktop apps, and manually paired sources. Obtain a source-scoped Report token via browser pairing (`POST /v1/pair` -> `POST /v1/pair/poll`) or an exported setup file (`patchkeep_setup: 1`), then post minimized component snapshots to `POST /v1/reports`. Optionally poll `https://alert.patkp.com` with the accompanying Summary token to show evaluation progress and finding counts.
2. **API-key managed ingest (`POST /v1/ingest` and `POST /v1/ingest/prune`)** — Best for stateless CI/CD pipelines and Kubernetes fleet sync. Authenticate with a `pk_api_` API key from the environment (`PATKP_API_KEY`), identify workloads by a deterministic `external_key`, and optionally prune retired workloads after a complete fleet discovery.

---

## 2. Transport and Security Requirements

Every compliant client must enforce these transport rules:

- **HTTPS only (`TLS 1.2+`).** Reject `http://` origins, embedded URL credentials (`https://user:pass@...`), query strings, fragments, and unexpected paths on configured origins.
- **Custom CA roots.** Support loading a PEM CA bundle (for example `ca_pem` returned during pairing or in a setup file) to validate self-hosted or test endpoints.
- **Never follow HTTP redirects (`3xx`).** Configure your HTTP client to return redirects as responses without following `Location`. Following a redirect could forward bearer tokens or inventory payloads to another host. Treat any `3xx` response as an unconfirmed failure.
- **Strict JSON encoding.** Servers decode request bodies with unknown fields disallowed and trailing bytes rejected. Send `Content-Type: application/json` on every `POST` request, omit unknown keys, and never send `null` for optional string fields such as `declared`.
- **Forward-compatible JSON decoding.** Ignore unknown additive fields when decoding JSON responses from the server so newer server fields do not break older clients.
- **Protect secrets at rest and in transit.** Never pass tokens on command-line arguments (`argv`), in URL query parameters, or in logs. Store token and config files with owner-only permissions (`0600` files inside `0700` directories on POSIX).
- **No response caching.** All server responses include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

---

## 3. Credentials and Setup Files

| Credential | Format | Where Sent | Scope & Lifetime |
| --- | --- | --- | --- |
| **Report token** | 43-char unpadded base64url (32 random bytes, `^[A-Za-z0-9_-]{43}$`) | `Authorization: Bearer <token>` on `POST /v1/reports` | Write-only to one source. Valid until rotated or source removed. |
| **Ingest API key** | `pk_api_` + 43-char unpadded base64url (32 random bytes) | `Authorization: Bearer <key>` on `POST /v1/ingest`, `POST /v1/ingest/prune`, and `POST /v1/ingest/check` | Project-scoped (can auto-provision, update, and prune sources) or source-scoped (can only update its bound active source; `403` on prune or other sources). Both scopes can call `POST /v1/ingest/check` to verify key status. |
| **Summary token** | 43-char unpadded base64url (32 random bytes) | `Authorization: Bearer <token>` on `GET /v1/alerts/sources/{source_id}/claims/{run_id}` and `GET /v1/alerts/summary` | Read-only count summaries for a project or source. Cannot read package/project names or write reports. |
| **CLI grant (`cli_token`)** | Opaque base64url token (32–128 chars) | JSON body field `cli_token` on `POST /v1/cli/sources` (never in `Authorization` header) | Add-only, project-scoped, bound to the approving browser session (`expires_at`, up to `max_sources` new sources, typically 64). Cannot read, rotate, or delete sources. |
| **Pairing `poll_secret`** | Opaque base64url token (32–128 chars) | JSON body field `poll_secret` on `POST /v1/pair/poll` | Single-use secret proving the poller started the pairing session. Expires after `expires_in` seconds (600 s). |

### Downloaded Setup File (`patchkeep_setup: 1`)

Instead of interactive pairing, a user can download a JSON setup file for a single source from the PatchKeep Console. The same fields appear in the `mode: "source"` approval response from `POST /v1/pair/poll` and `POST /v1/cli/sources`:

```json
{
  "patchkeep_setup": 1,
  "folder": "api-prod-4b0e6a43",
  "project_name": "Production",
  "source_name": "api-prod",
  "source": "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001",
  "url": "https://inbound.patkp.com",
  "token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
}
```

Validation rules:
- `patchkeep_setup` must be `1`.
- `folder` matches `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` and must not be `"bin"`.
- `source` is a lowercase RFC 4122 UUID.
- `url` is an `https://` origin with no credentials, path (other than optional `/`), query, or fragment.
- `token` matches `^[A-Za-z0-9_-]{16,512}$` (servers mint 43-character base64url tokens).
- `ca_pem` is valid PEM certificate data (at most 16 KiB).
- `project_name` and `source_name` are optional local display labels (at most 256 bytes each; never echoed back to Inbound).
- Delete the setup file after extracting `token` and `ca_pem` into private storage.

---

## 4. Browser Pairing and Source Provisioning (`https://app.patkp.com`)

Interactive clients obtain credentials without handling the user's account password or OAuth session:

```text
Client                                 PatchKeep Console (app.patkp.com)        User Browser
  |                                                   |                              |
  |--- POST /v1/pair -------------------------------> |                              |
  |<-- 201 {pair_id, user_code, poll_secret, ...} --- |                              |
  |                                                   |                              |
  |    Open https://app.patkp.com/pair/<user_code> --------------------------------> |
  |                                                   | <--- User signs in & approves|
  |--- POST /v1/pair/poll {pair_id, poll_secret} ---> |                              |
  |<-- 202 {"status":"pending"} --------------------- |                              |
  |                  (repeat every `interval` s)      |                              |
  |--- POST /v1/pair/poll {pair_id, poll_secret} ---> |                              |
  |<-- 200 {status:"approved", mode:"source"|"project", token|cli_token, ...} ------ |
  |                                                   |                              |
  |   [If mode == "project", repeat per new source:]  |                              |
  |--- POST /v1/cli/sources {cli_token, name, covers}>|                              |
  |<-- 201 {source, url, token, ca_pem, remaining} -- |                              |
```

### 4.1 `POST /v1/pair`

Starts a short-lived pairing session (unauthenticated).

**Request headers**
- `Content-Type: application/json`
- `User-Agent`: set a custom client identifier (for example `my-collector/1.0`). Avoid `Go-http-client/...` (see [User-Agent note](#optional-summary-token-fields--user-agent-compatibility-note)).

**Request body**
```json
{}
```
Optionally pass `target_source_id` (a lowercase UUID) as a non-authoritative UI hint to pre-select an existing source in the browser:
```json
{
  "target_source_id": "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001"
}
```
> **Compatibility note:** Very old servers that reject `target_source_id` return `400`; retry once with `{}`.

**Response `201 Created`**
```json
{
  "pair_id": "base64url-16-bytes",
  "user_code": "ABCD-2345",
  "poll_secret": "base64url-32-bytes",
  "verify_path": "/pair/ABCD-2345",
  "expires_in": 600,
  "interval": 2
}
```

**Client verification rule:** Independently validate `user_code` (4–32 ASCII alphanumerics or `-`; servers generate `^[A-Z2-9]{4}-[A-Z2-9]{4}$`), uppercase it, and construct the browser URL strictly as `<console_origin>/pair/<canonical_user_code>`. Do not open arbitrary or external URLs from `verify_path`.

**Error responses**
| Status | Body | Meaning |
| --- | --- | --- |
| `400` | empty | Malformed JSON, unknown field, body > 64 KiB, or invalid `target_source_id` UUID |
| `415` | empty | `Content-Type` is not `application/json` |
| `429` | `{"status":"limit"}` or `{"status":"rate_limited"}` | Too many active pairing requests or rate limit exceeded |
| `503` | empty | Server is not configured for pairing (Inbound URL/CA unavailable) or transient store error |

---

### 4.2 `POST /v1/pair/poll`

Polls pairing status and claims the credentials **once** upon approval (unauthenticated; authorized by `poll_secret`).

**Request body**
```json
{
  "pair_id": "base64url-16-bytes",
  "poll_secret": "base64url-32-bytes"
}
```

**Response `202 Accepted` (still waiting)**
```json
{
  "status": "pending"
}
```
Wait `interval` seconds (minimum 1 s, default 2 s) before polling again.

**Response `200 OK` — `mode: "source"` (single source approved)**
```json
{
  "status": "approved",
  "mode": "source",
  "patchkeep_setup": 1,
  "folder": "api-prod-4b0e6a43",
  "project_id": "8e19d704-2d8a-4e27-9d2a-1e8b0a12c345",
  "project_name": "Production",
  "source_name": "api-prod",
  "source": "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001",
  "url": "https://inbound.patkp.com",
  "token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "summary_token": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
  "summary_token_status": "ok",
  "alert_url": "https://alert.patkp.com"
}
```

**Response `200 OK` — `mode: "project"` (add-only CLI grant approved)**
```json
{
  "status": "approved",
  "mode": "project",
  "project_id": "8e19d704-2d8a-4e27-9d2a-1e8b0a12c345",
  "project_name": "Production",
  "cli_token": "base64url-32-bytes",
  "expires_at": "2026-12-27T21:43:14Z",
  "max_sources": 64,
  "summary_token": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
  "summary_token_status": "ok",
  "alert_url": "https://alert.patkp.com"
}
```

#### Optional Summary Token Fields & User-Agent Compatibility Note
- `summary_token`, `summary_token_status` (`"ok"` or `"limit"`), and `alert_url` are optional additive fields. If a project has reached its 16-credential summary token cap, pairing still succeeds with `"summary_token_status": "limit"` and `summary_token` omitted.
- **User-Agent compatibility note:** Servers omit `summary_token`, `summary_token_status`, and `alert_url` whenever the `User-Agent` header starts with `Go-http-client/` (to protect legacy Go binaries that decoded `/v1/pair/poll` strictly). Custom Go clients that want summary tokens must set a non-default `User-Agent` header.
- Approval delivery is **one-shot**: once `200 OK` is returned, the server wipes the token from memory and marks the pairing `used`. Subsequent polls return `404` with `{"reason":"used"}`.

**Terminal / Error responses**
| Status | Body | Meaning |
| --- | --- | --- |
| `400` | empty | Malformed JSON or unknown field |
| `403` | `{"status":"denied","reason":"denied"}` | User explicitly denied pairing in the browser |
| `404` | `{"reason":"expired"}` | Code expired (after 10 minutes) before approval |
| `404` | `{"reason":"restarted"}` | Server restarted after approval before the client claimed the bundle; start a new pairing |
| `404` | `{"reason":"used"}` | Bundle was already claimed |
| `404` | `{"reason":"not_found"}` | Unknown `pair_id`, wrong `poll_secret`, or tombstone purged after 24 hours |
| `415` | empty | `Content-Type` is not `application/json` |
| `429` | `{"status":"rate_limited"}` | Rate limited; back off |
| `503` | empty | Transient server/database error; safe to retry |

---

### 4.3 `POST /v1/cli/sources`

Creates one net-new source inside the project authorized by a `mode: "project"` `cli_token`, mints its initial Report token, and returns the setup bundle once.

**Request body**
```json
{
  "cli_token": "base64url-32-bytes",
  "name": "payments-api",
  "covers": "requirement"
}
```

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `cli_token` | `string` | Yes | 32–128 chars, from `POST /v1/pair/poll` (`mode: "project"`). Sent only in the body. |
| `name` | `string` | Yes | Non-empty after trimming whitespace, at most 200 bytes, no ASCII control characters (`0x00`–`0x1f`, `0x7f`). |
| `covers` | `string` | No | Optional placement rung: `"requirement"`, `"installed"`, `"binary"`, `"image"`, `"host"`, or `"other"`. |

**Response `201 Created`**
```json
{
  "patchkeep_setup": 1,
  "folder": "payments-api-9c31ab20",
  "project_id": "8e19d704-2d8a-4e27-9d2a-1e8b0a12c345",
  "project_name": "Production",
  "source_name": "payments-api",
  "source": "9c31ab20-5c11-4f8b-8a01-334455667788",
  "url": "https://inbound.patkp.com",
  "token": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "remaining": 63
}
```

**Error responses**
| Status | Body | Meaning |
| --- | --- | --- |
| `400` | empty | Invalid JSON, invalid `name`, or invalid `covers` value |
| `401` | `{"status":"sign_in"}` | `cli_token` expired, invalid, or the approving browser session signed out; start a new pairing |
| `404` | `{"status":"not_found"}` | Target project no longer exists |
| `409` | empty | Concurrent project metadata update conflict; safe to retry |
| `415` | empty | `Content-Type` is not `application/json` |
| `429` | `{"status":"limit"}` or `{"status":"rate_limited"}` | Grant creation cap (`remaining == 0`), project source cap (64 sources via interactive CLI), or rate limit reached (`Retry-After` header on rate limit) |
| `503` | empty | Server provisioning disabled or transient backend error |

---

## 5. Source-Scoped Inventory Reports (`https://inbound.patkp.com`)

### 5.1 `POST /v1/reports`

Submits a complete or chunked inventory snapshot for the single source bound to the bearer Report token. The endpoint is strictly write-only and returns no response body on success (`202` or `204`).

**Request headers**
| Header | Required | Value |
| --- | --- | --- |
| `Authorization` | Yes | `Bearer <43-char-base64url-report-token>` (exactly one `Authorization` header) |
| `Content-Type` | Yes | `application/json` (optional parameters such as `; charset=utf-8` allowed) |
| `X-PK-Schedule` | No | Optional closed-enum trigger tag: `manual`, `launchd`, `cron`, `schtasks`, `ci`, or `desktop` (map Linux systemd timers to `cron`; omit if unknown) |

**Request body**
```json
{
  "run_id": "7f9c2a10-4b22-4a81-9e01-2b4d6f8a0c12",
  "sequence": 1798382594,
  "collected_at": "2026-12-27T14:43:14Z",
  "omitted_count": 5,
  "omitted_by_type": {
    "docker": 2,
    "other": 1
  },
  "components": [
    {"ecosystem": "npm", "name": "express", "version": "4.21.2"},
    {"ecosystem": "golang", "name": "golang.org/x/net", "version": "v0.33.0"},
    {"ecosystem": "golang", "name": "stdlib", "version": "", "declared": "1.23.4"}
  ]
}
```

| Field | Type | Required | Constraints |
| --- | --- | --- | --- |
| `run_id` | `string` | Yes | RFC 4122 UUID (`^[a-fA-F0-9]{8}-...$`). Generate a fresh UUIDv4 per run and keep it identical across all chunks and retries of that run. |
| `sequence` | `integer` (`int64`) | Yes | Strictly positive (`> 0`), monotonically increasing per source. Recommended: `max(last_sequence + 1, current_unix_seconds)` (or Unix milliseconds). |
| `collected_at` | `string` | Yes | Non-zero RFC 3339 timestamp with at most microsecond precision (`nanoseconds % 1000 == 0`). Use UTC (`Z`). |
| `omitted_count` | `integer` (`int32`) | Yes | `0 <= omitted_count <= 2147483647`. Total count of excluded/private/unmonitored rows kept local. |
| `omitted_by_type` | `object<string, integer>` | No | Optional breakdown of unmonitored package types counted in `omitted_count`. Max 32 keys; each key must be in [Counted-Only Keys](#83-counted-only-keys-omitted_by_type); each value `0 <= value <= 999,999,999`; sum of values `<= omitted_count`. Omit when empty. |
| `workload_class` | `string` | No | Optional coarse workload class (`"repo"`, `"host"`, or `"k8s"`). Omit when unknown (older servers without workload-class support reject unknown fields with `400`). |
| `chunk` | `object` | No | Required only for multi-request staged runs: `{"index": i, "count": n}` where `1 <= count <= 16` and `0 <= index < count`. Omit for single-request runs. |
| `components` | `array<Component>` | Yes | Non-null array (`[]` allowed for empty snapshots), `0..4096` rows per request. See [Section 8](#8-component-schema-ecosystems-and-privacy-projection). |

#### Staged Chunking and Size Limits
- **Max HTTP request body:** `1,048,576` bytes (`1 MiB`).
- **Max rows per request:** `4,096`.
- **Max chunks per run:** `16` (up to `65,536` rows per run).
- **JSONB expansion headroom:** The server also validates the chunk's `components` array as PostgreSQL `jsonb` text (which inserts spaces after colons and commas). Budget at most `1,047,552` bytes (`1 MiB - 1024`) per request and add `+6` bytes per row (`+8` when `declared` is present) when partitioning chunks.
- **Repeated header:** Every chunk in a staged run must repeat the exact same `run_id`, `sequence`, `collected_at`, `omitted_count`, `omitted_by_type`, and `workload_class`.
- **Chunk ordering:** Post chunks `index = 0 .. count - 1` sequentially. Intermediate chunks return `202 Accepted` (empty body). The chunk that completes the full set `0..count-1` returns `204 No Content`.

#### Idempotency, Spooling, and Replay Contract
1. **Spool before sending:** Persist the exact serialized JSON byte buffers for all chunks of a run (along with their SHA-256 digests, `run_id`, and `sequence`) before making the first HTTP request.
2. **Replay unchanged on failure:** If any request fails due to network error, timeout (`408`), rate limit (`429`), server error (`503`), redirect (`3xx`), or an incomplete final `202`, keep the spooled run and resend the **exact same bytes** (same `run_id`, `sequence`, `collected_at`, and chunks) on the next attempt before starting any new run.
3. **204 means committed:** Receiving `204 No Content` on *any* chunk (even chunk 0 during a retry after a lost acknowledgment) means the entire run is committed. Clear the pending spool immediately and advance `next_sequence = sequence + 1`.
4. **Never drop a spool silently on `409`:** `409 Conflict` means the server already holds a different payload for that `run_id` or a higher/conflicting `sequence`. Surface the conflict instead of silently discarding the run.

**Response codes**
| Status | Body | Meaning & Client Action |
| --- | --- | --- |
| `202 Accepted` | empty | Staged chunk stored (wait for remaining chunks). On the final chunk, treat `202` as incomplete and keep the run for retry. |
| `204 No Content` | empty | Run committed (or identical replay already committed). Retire pending run. |
| `400 Bad Request` | empty | Malformed JSON, unknown field, trailing data, body > 1 MiB, or schema validation failed. Do not blindly retry unchanged bytes without fixing the payload. |
| `401 Unauthorized` | empty | Missing, malformed, revoked, or rotated Report token. Re-pair or install a fresh setup file. |
| `408 Request Timeout` | empty | Server body read deadline exceeded (20 s). Keep spooled run and retry. |
| `409 Conflict` | empty | Conflicting `run_id` content or sequence conflict. Inspect local spool/sequence state. |
| `415 Unsupported Media Type` | empty | `Content-Type` is not `application/json`. |
| `429 Too Many Requests` | `{"status":"rate_limited"}` | Rate or in-flight limit reached (`Retry-After` header in seconds). Keep run and back off. |
| `503 Service Unavailable` | empty | Transient backend error. Keep run and retry later. |

---

## 6. API-Key Managed Ingest and Fleet Pruning (`https://inbound.patkp.com`)

API-key ingest supports stateless CI/CD pipelines and Kubernetes cluster synchronization without interactive pairing or local spool files. Sources are addressed by a caller-supplied deterministic `external_key` and auto-provisioned under the API key's project.

### 6.1 `POST /v1/ingest`

Creates or updates a managed source identified by `external_key` and submits a single or chunked inventory run.

**Request headers**
| Header | Required | Value |
| --- | --- | --- |
| `Authorization` | Yes | `Bearer pk_api_<43-char-base64url>` |
| `Content-Type` | Yes | `application/json` |
| `X-PK-Schedule` | No | Recommended: `ci` for CI/CD pipelines, or `manual` / `cron` / `launchd` / `schtasks` / `desktop` |

**Request body**
```json
{
  "external_key": "k8s/v1/k8s-uid-1234/production/deployment/api/app/linux-amd64",
  "sync_group": "k8s-uid-1234",
  "scope_key": "ns/production",
  "name": "production / deployment/api · app",
  "workload_class": "k8s",
  "cadence_mode": "on_deploy",
  "coverage_scope": "combined",
  "ingest_mode": "targeted",
  "change_reported": true,
  "placement": {
    "env": "production",
    "exposure": "internet",
    "covers": "image"
  },
  "run_id": "2c8d0f1a-61e0-49bc-a2d1-9876543210ab",
  "sequence": 1798382594123,
  "collected_at": "2026-12-27T14:43:14.123000Z",
  "omitted_count": 3,
  "omitted_by_type": {
    "oci": 1
  },
  "components": [
    {"ecosystem": "apk-alpine-3.22", "name": "openssl", "version": "3.5.4-r0"},
    {"ecosystem": "npm", "name": "express", "version": "4.21.2"}
  ]
}
```

#### Additional Ingest Fields (beyond `POST /v1/reports`)

| Field | Type | Required | Constraints & Semantics |
| --- | --- | --- | --- |
| `external_key` | `string` | Yes | Stable, unique key within the project (`<= 256` bytes, no ASCII control characters). Recommended schemes: `ci/v1/<slug>` (or `ci/v1h/<sha256>` when not a lowercase `[a-z0-9._-/]` slug or > 256 B), `k8s/v1/<sync_group>/<ns>/<kind>/<workload>/<container>/<platform>` (or `k8s/v1h/<sha256>`), or `neutral/v1/...` when hashing names client-side. |
| `sync_group` | `string` | No | Fleet/cluster grouping key (`<= 128` bytes, no ASCII control characters; avoid `/` as a client convention for readable `external_key` segments). Required when the source participates in `POST /v1/ingest/prune`. |
| `scope_key` | `string` | No | Optional sub-scope within `sync_group` (e.g. `ns/<namespace>`, `<= 128` bytes) so namespace-scoped fleet pruning only considers sources in that scope. |
| `name` | `string` | No | Human-readable display name (`1..200` UTF-8 bytes, no ASCII control characters). Omit or pass a hashed label (e.g. `ci-<12-hex>`) for zero-name / neutral-label pipelines. |
| `workload_class` | `string` | No | Coarse class: `"repo"`, `"host"`, or `"k8s"`. Required (`"k8s"`) when sending `evidence_level` or `is_cronjob`. |
| `cadence_mode` | `string` | No | Refresh expectation: `"scheduled"` or `"on_deploy"`. |
| `coverage_scope` | `string` | Yes | What layers this inventory covers: `"os_only"`, `"app_only"`, or `"combined"`. Prevents accidental downgrades (e.g. an OS-only scan overwriting a combined OS+app source returns `409 scope_mismatch`). |
| `ingest_mode` | `string` | No | `"targeted"` (single workload/CI push) or `"fleet"` (periodic cluster/fleet sweep). Recommended on every request. |
| `evidence_level` | `string` | No | Kubernetes observation evidence rung (only valid when `workload_class` is `"k8s"`): `"running"`, `"completed_pod"`, `"configured_digest"`, `"registry_verified"`, or `"unresolved"`. When `"unresolved"`, `components` must be `[]` and `chunk` must be omitted. |
| `unresolved_reason` | `string` | No | Closed-enum reason explaining why a Kubernetes workload image could not be verified (only valid when `evidence_level` is `"unresolved"`): `"mutable_tag_unverified"`, `"registry_auth_required"`, `"registry_unreachable"`, `"platform_unknown"`, `"unverifiable_image_id"`, or `"unsupported_image"`. |
| `is_cronjob` | `boolean` | No | `true` for Kubernetes CronJob-backed workloads (only valid when `workload_class` is `"k8s"`). CronJob sources are protected from default fleet pruning unless `include_cronjobs: true` is passed to `POST /v1/ingest/prune`. |
| `change_reported` | `boolean` | No | `true` for targeted deploy pushes reporting an intentional change; `false` (or omitted) for routine fleet sweeps. |
| `placement` | `object` | No | Optional placement metadata: `env` (`production`, `staging`, `development`, `build`, `other`), `exposure` (`internet`, `internal`, `isolated`, `unknown`), `covers` (`requirement`, `installed`, `binary`, `image`, `host`, `other`). Do not send `role` or `behind` on `POST /v1/ingest` (rejected with `400`). |

Chunking follows the same contract as `POST /v1/reports` (up to 16 chunks × 4,096 rows, max `1 MiB` per HTTP request — reserve ~4 KiB for metadata fields, i.e. target `<= 1 MiB - 4096` for rows). Repeat all header and ingest metadata fields identically on every chunk.

For `sequence`, use a positive integer that is monotonic per `external_key` (e.g. deploy-start timestamp in Unix milliseconds). Passing the same `--deploy-ts` sequence when retrying a CI job ensures safe idempotent retries and prevents older out-of-order CI jobs from overwriting newer deploys.

#### Response Codes, Headers, and Structured Status Values

Successful `202` and `204` responses include an `X-PK-Ingest-Status` header indicating the exact server disposition: `stored` (`202` staged chunk), `accepted`, `deduplicated`, `superseded`, `presence_only`, or `unresolved_recorded` (`204`).

Error responses on `403`, `409`, and `429` may include a JSON body `{"status": "<code_string>"}`:

| HTTP Status | JSON `status` | Retryable? | Meaning |
| --- | --- | --- | --- |
| `202` | — | Continue | Staged chunk accepted (`X-PK-Ingest-Status: stored`); send remaining chunks. |
| `204` | — | Done | Ingest committed or idempotently handled (`X-PK-Ingest-Status: accepted \| deduplicated \| superseded \| presence_only \| unresolved_recorded`). |
| `400` | — | No | Invalid JSON, unknown field, oversize body, or schema violation. |
| `401` | — | No | Invalid, expired, or revoked `pk_api_` API key. |
| `403` | `"forbidden"` | No | API key scope refused the upload (e.g. source-scoped key targeting another `external_key` or an auto-retired source). |
| `408` | — | **Yes** | Upload body read timed out. |
| `409` | `"ignored"` or `"removed"` | No | Workload was manually removed or excluded in PatchKeep Console. In fleet mode, treat as an expected skip rather than a hard failure. |
| `409` | `"deploy_managed_retired"` | No | Deploy-managed workload was auto-retired; restore in Console or redeploy with a project-scoped targeted sync. |
| `409` | `"scope_mismatch"` | No | `coverage_scope` would drop previously monitored OS or application packages (e.g. sending `os_only` to a `combined` source). |
| `409` | `"targeted_in_progress"` | **Yes** | A targeted deploy upload is currently in progress for this `external_key` (includes `Retry-After: 5`). Retry after brief backoff; suppress fleet pruning if unresolved. |
| `409` | `"historical_retired"` | No | `sequence` is older than the source's retirement watermark; use a newer timestamp/sequence. |
| `409` | `"conflict"` / *(other/empty)* | No | Conflicting `run_id` payload or sequence conflict. |
| `429` | `"limit"` | No | Hard project source cap (500 active sources) or open-upload cap reached. |
| `429` | `"rate_limited"` / *(other)* | **Yes** | Transient rate limit; honor `Retry-After` header (cap client wait as appropriate for CI deadlines). |
| `5xx` | — | **Yes** | Transient backend failure; retry with backoff. |

---

### 6.2 `POST /v1/ingest/prune`

Authoritatively reports the complete set of currently active `external_key` values for a `sync_group` (and optional `scope_key`), allowing the server to retire workloads absent from the fleet (subject to server-side grace periods, e.g. 24 h).

**Requires a project-scoped `pk_api_` API key.** Source-scoped keys receive `403 Forbidden` (`{"status":"forbidden"}`). Maximum request body size is **256 KiB**.

**Request body**
```json
{
  "sync_group": "k8s-uid-1234",
  "scope_key": "ns/production",
  "sync_seq": 1798382594123,
  "active_external_keys": [
    "k8s/v1/k8s-uid-1234/production/deployment/api/app/linux-amd64",
    "k8s/v1/k8s-uid-1234/production/deployment/worker/worker/linux-amd64"
  ],
  "allow_empty_prune": false
}
```

| Field | Type | Required | Rules |
| --- | --- | --- | --- |
| `sync_group` | `string` | Yes | Must match the `sync_group` sent on `POST /v1/ingest`. |
| `scope_key` | `string` | No | Omit (or `""`) for whole-group pruning (e.g. `--all-namespaces`); set to a specific scope (e.g. `ns/production`) to prune only that scope. |
| `sync_seq` | `integer` (`int64`) | Yes | Positive sequence matching the fleet sweep's `sequence`. A stale `sync_seq` (`<=` previous) is accepted as a no-op (`204`). |
| `active_external_keys` | `array<string>` | Yes | Non-null array (max `2000` entries, each `1..256` bytes with no ASCII control chars) of all active `external_key` values observed in this scope. Sending `[]` without `allow_empty_prune: true` returns `400`, and any key not already registered (or ignored) in this `(sync_group, scope_key)` returns `400`. |
| `allow_empty_prune` | `boolean` | No | Safety latch. Keep `false` (or omitted) unless explicitly confirming that zero active workloads in the scope should prune all previously tracked workloads. |
| `include_cronjobs` | `boolean` | No | Opt-in flag (default `false`) to allow pruning CronJob-backed sources (`is_cronjob: true`) absent from `active_external_keys`. |

**Client safety rule:** Never call `POST /v1/ingest/prune` if fleet discovery was degraded (partial API errors, non-ready pods, divergent rollout digests, missing node metadata) or if any target upload in the sweep failed (other than expected `409 ignored`/`removed` exclusions).

**Responses:** `204 No Content` on success (including stale-sequence no-ops); `400` (malformed JSON, body > 256 KiB, empty `active_external_keys` without `allow_empty_prune: true`, or any unregistered key), `401`, `403` (`{"status":"forbidden"}`), `408`, `415`, `429`, `503`.

---

### 6.3 `POST /v1/ingest/check`

Verifies that a `pk_api_` API key is valid and active without creating any source or observation and without exposing project IDs, labels, or inventory data.

**Request**
- `Authorization: Bearer pk_api_<43-char-base64url>`
- Body: empty or `{}` (at most `4 KiB`). If a `Content-Type` header is sent, it must be `application/json`. Any non-empty JSON object or trailing bytes return `400 Bad Request`.

**Response `200 OK`**
```json
{
  "schema": "patchkeep.key_self.v1",
  "status": "ok",
  "key_prefix": "pk_api_7x9Km2",
  "scope_kind": "project",
  "target_source_id": null,
  "grants": ["ingest:write", "ingest:prune"],
  "expires_at": "2027-06-01T00:00:00Z"
}
```
- `scope_kind` is `"project"` or `"source"`.
- `target_source_id` is present (UUID) when `scope_kind` is `"source"` and `null`/omitted for `"project"` keys.
- `grants` lists the key's active capability grants.
- `expires_at` (RFC 3339 UTC) is omitted when the key has no expiration date.

**Error responses:** `400` (unexpected body fields or > 4 KiB), `401` (invalid, expired, or revoked key), `408` (body read timeout), `415` (non-JSON `Content-Type`), `429` (rate limited), `503` (transient backend error).

---

## 7. Async Claim-Check and Count Summaries (`https://alert.patkp.com`)

Inventory evaluation runs asynchronously after `POST /v1/reports` returns `204`. Clients that hold a count-only **Summary token** (returned during pairing as `summary_token` alongside `alert_url`, or created in the Console) can poll evaluation progress and read finding counts without ever exposing package names, advisory IDs, or project names.

Both endpoints reject any query string (`?foo=bar` or trailing `?`) with `400 Bad Request`.

### 7.1 `GET /v1/alerts/sources/{source_id}/claims/{run_id}`

Returns the evaluation state and count summary for a specific submitted run.

**Request**
- `Authorization: Bearer <43-char-base64url-summary-token>`
- Path parameters: `{source_id}` and `{run_id}` must both be valid RFC 4122 UUIDs.
- No query string permitted.

**Response `200 OK`**
```json
{
  "schema": "patchkeep.claim.v1",
  "claim_id": "7f9c2a10-4b22-4a81-9e01-2b4d6f8a0c12",
  "source_id": "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001",
  "sequence": 1798382594,
  "state": "ready",
  "committed_at": "2026-12-27T14:43:14Z",
  "evaluated_at": "2026-12-27T14:43:18Z",
  "retry_after_seconds": 0,
  "summary": {
    "urgent": 1,
    "exploited": 0,
    "malware": 0,
    "open": 3,
    "unverified": 0,
    "waiting": 0
  },
  "freshness": {
    "feeds_healthy": true,
    "partial_gap": false,
    "waiting_groups": 0
  },
  "console_url": "https://app.patkp.com/source/4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001"
}
```

#### Claim States (`state`)

| State | `summary` | `retry_after_seconds` | Meaning |
| --- | --- | --- | --- |
| `"pending"` | `null` | `5`, `10`, `15`, or `30` | Run is queued or being evaluated; sleep `retry_after_seconds` and poll again. |
| `"ready"` | counts object | `0` | Evaluation completed cleanly (`freshness.partial_gap` is guaranteed `false`, `feeds_healthy` is `true`, and `unverified`, `waiting`, and `waiting_groups` are all `0`). |
| `"partial"` | counts object | `0` | Evaluation completed with a coverage or feed gap (`freshness.partial_gap` is `true` — triggered whenever `unverified > 0`, `waiting > 0`, `waiting_groups > 0`, or `feeds_healthy` is `false`). Do not display as fully verified clean. |
| `"failed"` | `null` | `0` | Evaluation failed; retry or inspect in Console. |
| `"superseded"` | `null` | `0` | A newer `sequence` for this source superseded this run before/after evaluation. |

#### Count Fields (`summary`)
All counts are non-negative integers:
- `urgent`: Findings meeting the urgent alert threshold (e.g. high/critical severity, exploited, or malware).
- `exploited`: Findings with known active exploitation (CISA KEV).
- `malware`: Malicious package findings.
- `open`: Total open vulnerability findings across the source.
- `unverified`: Components with unverified or unknown versions plus `omitted_count` (any non-zero value marks `partial_gap: true` and `state: "partial"`).
- `waiting`: Components in ecosystems currently waiting for advisory data.

**Error responses**
| Status | Meaning |
| --- | --- |
| `400` | Query string present, or `{source_id}` / `{run_id}` is not a valid UUID |
| `401` | Invalid, revoked, or unauthorized Summary token (Report tokens are always rejected with `401`) |
| `404` | Valid Summary token, but the `(source_id, run_id)` claim does not exist, is older than the 7-day claim retention window, or is outside the token's scope |
| `429` | Rate limited (`{"status":"rate_limited"}`, `Retry-After: 5`) |
| `503` | Transient backend error |

---

### 7.2 `GET /v1/alerts/summary`

Returns the latest evaluation status and counts across all sources visible to the Summary token (up to 64 sources per response).

**Request**
- `Authorization: Bearer <43-char-base64url-summary-token>`
- No query string permitted.

**Response `200 OK`**
```json
{
  "schema": "patchkeep.summary.v1",
  "as_of": "2026-12-27T14:45:00Z",
  "retry_after_seconds": 0,
  "feeds_healthy": true,
  "total_sources": 2,
  "truncated": false,
  "sources": [
    {
      "source_id": "4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001",
      "sequence": 1798382594,
      "state": "ready",
      "committed_at": "2026-12-27T14:43:14Z",
      "evaluated_at": "2026-12-27T14:43:18Z",
      "summary": {
        "urgent": 0,
        "exploited": 0,
        "malware": 0,
        "open": 1,
        "unverified": 0,
        "waiting": 0
      },
      "freshness": {
        "feeds_healthy": true,
        "partial_gap": false,
        "waiting_groups": 0
      },
      "console_url": "https://app.patkp.com/source/4b0e6a43-6f6e-4c4e-9b53-0d86b1f2a001"
    },
    {
      "source_id": "9c31ab20-5c11-4f8b-8a01-334455667788",
      "sequence": null,
      "state": "never_reported",
      "committed_at": null,
      "evaluated_at": null,
      "summary": null,
      "freshness": {
        "feeds_healthy": true,
        "partial_gap": true,
        "waiting_groups": 0
      },
      "console_url": "https://app.patkp.com/source/9c31ab20-5c11-4f8b-8a01-334455667788"
    }
  ]
}
```

- `sources[].state` uses the same values as claim-check plus `"never_reported"` (when a source has not yet received a report; `sequence`, `committed_at`, `evaluated_at`, and `summary` are `null`).
- `retry_after_seconds` is non-zero (`5`, `10`, `15`, or `30`) whenever any source in the scope is `"pending"`.
- If `total_sources > 64`, `truncated` is `true` and `sources` holds up to 64 items.

**Error responses:** `400` (query string present), `401` (invalid/revoked token), `429` (`Retry-After: 5`), `503`.

---

## 8. Component Schema, Ecosystems, and Privacy Projection

Every `components[]` entry in `POST /v1/reports` and `POST /v1/ingest` has the exact shape:

```json
{
  "ecosystem": "npm",
  "name": "@scope/pkg",
  "version": "1.2.3"
}
```

- `ecosystem` (`string`, required): One of the accepted ecosystem keys below.
- `name` (`string`, required): Normalized public package name. **Non-normalized names are rejected with `400`** so rows never silently miss advisories due to case or punctuation differences.
- `version` (`string`, required): Exact resolved version string, or `""` (empty string) when the version is unknown. **Never omit `version` or send `null`.** Never send ranges (`^1.2.0`, `~1.0`), tags, or branches.
- `declared` (`string`, optional): **Allowed only** when `ecosystem == "golang"`, `name == "stdlib"`, and `version == ""`. Must match `^1\.(2[1-9]|[3-9][0-9]|[1-9][0-9]{2,3})(\.(0|[1-9][0-9]{0,3})|rc[1-9][0-9]{0,3})?$` (no `"go"` prefix, Go `1.21` or newer). Only set `declared` when the `go.mod` file(s) strictly enforce that Go floor via a `toolchain` directive; omit the key otherwise (never send `"declared": null` or `"declared": ""`).

### 8.1 Covered Ecosystems

All ecosystems share the general character rules unless overridden in the table below:
- General name pattern: `^[@A-Za-z0-9][A-Za-z0-9@._/+~-]{0,254}$` (max 255 chars)
- General version pattern: `^[A-Za-z0-9._+~-]{0,128}$` (max 128 chars; `""` = unknown)

| Ecosystem Key | Normalization | Exact Name Rule | Version Rule / Format |
| --- | --- | --- | --- |
| `npm` | Exact (keep `@scope/name`) | General name rule | General version rule (no `v` prefix) |
| `golang` | Exact module path (`github.com/org/repo/v2`) | General name rule | General version rule (keep `v` prefix, e.g. `v0.33.0`). For `name == "stdlib"`: `^(go[0-9]+\.[0-9]+(\.[0-9]+)?((rc\|beta)[0-9]+)?)?$` (e.g. `go1.24.2` or `""`). |
| `cargo` | Lowercase | `^[a-z0-9][a-z0-9_-]{0,63}$` | General version rule |
| `pypi` | PEP 503: lowercase, collapse runs of `[-_.]+` to `-` | `^[a-z0-9]+(-[a-z0-9]+)*$` | `^[A-Za-z0-9._+~!-]{0,128}$` (allows `!` for PEP 440 epochs) |
| `gem` | Exact | `^[A-Za-z0-9][A-Za-z0-9._-]*$` (<= 255) | General version rule (strip platform suffix, e.g. `1.16.0`) |
| `nuget` | Lowercase | `^[a-z0-9][a-z0-9_]*([.-][a-z0-9_]+)*$` (<= 100; general rule forbids leading `_`) | General version rule |
| `composer` | Lowercase (`vendor/name`) | `^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]\|-{1,2})?[a-z0-9]+)*$` | General version rule (as in `composer.lock`) |
| `maven` | Exact (`groupId:artifactId`) | `^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$` (<= 255) | General version rule (omit `-SNAPSHOT`) |
| `hex` | Lowercase | `^[a-z][a-z0-9_]{0,99}$` | General version rule |
| `pub` | Lowercase | `^[a-z0-9][a-z0-9_]{0,99}$` (general rule forbids leading `_`) | General version rule |
| `githubactions` | Lowercase `owner/repo` (strip workflow subpaths) | `^[a-z0-9][a-z0-9_.-]*/[a-z0-9_.-]+$` (<= 255) | General version rule |
| `os-macos` | Lowercase (e.g. `macos`) | `^[a-z0-9][a-z0-9._-]{0,63}$` | General version rule (e.g. `15.3.1`) |
| `brew` | Lowercase formula token | `^[a-z0-9][a-z0-9@+._-]{0,99}$` | General version rule (only `homebrew/core` by default) |
| `brew-cask` | Lowercase cask token | `^[a-z0-9][a-z0-9@+._-]{0,99}$` | General version rule (only `homebrew/cask` by default) |
| `deb-ubuntu-NN.NN` | Exact Debian source pkg name | `^[a-z0-9][a-z0-9+.-]{1,99}$` | `^[A-Za-z0-9.+~:-]{0,128}$` (dpkg `[epoch:]upstream[-rev]`; Ubuntu release key `^deb-ubuntu-[0-9]{2}\.[0-9]{2}$`) |
| `deb-debian-N` | Exact Debian source pkg name | `^[a-z0-9][a-z0-9+.-]{1,99}$` | `^[A-Za-z0-9.+~:-]{0,128}$` (Debian major key `^deb-debian-[0-9]{1,2}$`) |
| `apk-alpine-N.N` | Exact Alpine origin (source) pkg name | `^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$` | `^[0-9a-z._~-]{0,128}$` (Alpine major.minor key `^apk-alpine-[0-9]{1,2}\.[0-9]{1,2}$`) |
| `rpm-<vendor>-<rel>` | Exact RPM source/package name | `^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$` | `^[A-Za-z0-9._+~:-]{0,128}$` (`^rpm-((rhel\|rocky\|alma\|centos\|ol)-[0-9]{1,2}\|amzn-(2\|20[0-9]{2})\|fedora-[0-9]{2,3}\|(opensuse\|sles)-[0-9]{2}\.[0-9])$`) |

### 8.2 Waiting Ecosystems (Accepted and Stored, Matched When Feed Arrives)

Inbound accepts and stores rows for these keys so matching activates automatically once advisory data is loaded:

| Ecosystem Key | Normalization | Name Rule |
| --- | --- | --- |
| `swift` | Exact (`host/org/repo`, e.g. `github.com/apple/swift-nio`) | General name rule |
| `cocoapods` | Exact | General name rule |
| `cran` | Exact | General name rule |
| `hackage` | Exact | General name rule |
| `luarocks` | Exact | General name rule |
| `os-windows` | Lowercase (e.g. `windows`) | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `os-linux-kernel` | Lowercase (e.g. `linux-kernel`) | `^[a-z0-9][a-z0-9._-]{0,63}$` |

### 8.3 Counted-Only Keys (`omitted_by_type`)

Package types that may contain private repository paths, container image references, or unmonitored artifacts must **never** be sent in `components[]`. Instead, omit them locally, increment `omitted_count`, and optionally report their count under `omitted_by_type` using only these keys:

```text
alpm, bitbucket, bitnami, conan, conda, cpan, docker, generic, github,
huggingface, julia, mlflow, oci, opam, otp, qpkg, swid, vscode-extension, other
```

*(Servers also continue accepting `githubactions` in `omitted_by_type` for backward compatibility with older clients.)*

### 8.4 Client-Side Privacy Projection Checklist

PatchKeep's privacy model relies on the client projecting inventories **before** sending:

1. **Deduplicate and sort** `components[]` by `(ecosystem, name, version)`.
2. **Exclude private packages and count them in `omitted_count`:**
   - The application's own root module/package (`metadata.component` in CycloneDX, `documentDescribes`/`DESCRIBES` in SPDX, main module in a Go binary, or local workspace members).
   - Packages installed from local file paths, Git URLs, or non-public registries/download hosts.
   - Go modules under internal/unqualified hostnames (`.internal`, `.local`, `.localhost`, `.lan`, `.corp`, `.home`, `.home.arpa`, `.intranet`, `.private`, `.test`, `.example`, `.invalid`) or matching the repository's own private org prefix / `GOPRIVATE` / user `private_patterns`.
   - Development/test-only dependencies when marked by the lockfile (e.g. npm `"dev": true`, Composer `packages-dev`).
   - Third-party OS packages (non-distro publishers, unknown origins, backports) and third-party Homebrew taps.
   - Names under the reserved drill prefix `patkp.com/drill/` (also rejected server-side with `400` on normal sources).
3. **Sanitize and filter versions before transmission (privacy vs. wire-valid characters):**
   The wire character regexes in Section 8.1 validate syntax on the server, **not** privacy.
   - **Distribution packages (`deb-*`, `apk-*`, `rpm-*`):** **Never** strip `+` or alter epochs/revisions — `+` suffixes (such as `1.2.3+dfsg-1`, `3.0.13-0ubuntu3.4+esm1`) are meaningful distribution version components. Validate against the distribution version grammar (`dpkg`, `apk`, or `rpm`) and preserve the complete version verbatim; hold non-distro-publisher, unknown-origin, or backport packages locally.
   - **Language ecosystems, Homebrew, and standalone OS rows:** Apply these version projection rules before sending:
     - **Strip SemVer build metadata (`+...`):** Drop `+` and everything after it (for example `4.17.21+build.ci.corp.internal` -> `4.17.21`), since build metadata often leaks internal CI/hostnames and does not affect version precedence.
       - *Go exception:* Keep `+incompatible` when `ecosystem == "golang"` (e.g. `v2.0.0+incompatible`).
       - *RubyGems exception:* Drop `Gemfile.lock` platform suffixes after `-` (`1.16.0-x86_64-linux` -> `1.16.0`).
     - **Withhold non-public or private-host versions locally** (omit the row and increment `omitted_count`):
       - Versions outside the ecosystem's public release grammar (such as Maven `-SNAPSHOT` / `SNAPSHOT`, Composer branch versions like `dev-main` / `1.x-dev`, GitHub Actions branch refs like `main` / `master` instead of SemVer tags or 40-hex commit SHAs, or local placeholder/stand-in versions).
       - Prerelease or qualifier labels containing internal host suffixes (`internal`, `local`, `localhost`, `lan`, `corp`, `home`, `arpa`, `intranet`, `private`, `test`, `example`, `invalid`) — for example `1.0.0-build.ci.corp.internal`.
       - Dotted hostname shapes inside prerelease/qualifier labels (a DNS label followed by a 2–63 character alphabetic TLD label, such as `1.0.0-ci.build.example.com` or `1.0.0-host.net`; standard prereleases like `1.0.0-rc.1` and numeric-preceded qualifiers like Maven `31.1.jre` or RubyGems `5.6.15.final` remain allowed).
4. **Never send source code, file paths, repository URLs, environment variables, or credentials.**

---

## 9. Optional: Opt-In Diagnostic Intake (`https://diag.patkp.com`)

This API is completely optional. Clients **must never** submit diagnostics automatically or in the background — only after explicit user consent (and for `expanded` tier, only after the user previews the exact JSON payload).

### 9.1 `GET /v1/diag/challenge`

Issues a signed Proof-of-Work challenge (unauthenticated).

**Response `200 OK`**
```json
{
  "challenge": "signed-challenge-token",
  "bits": 18,
  "expires_in": 60
}
```
Rate-limited callers receive `429 Too Many Requests` (`{"status":"rate_limited"}`, `Retry-After: 1`).

### 9.2 Proof-of-Work Computation

1. Serialize the diagnostic `bundle` object to JSON bytes (`raw_bundle`, max `65,536` bytes / 64 KiB, trimmed of leading/trailing ASCII whitespace).
2. Compute `bundle_hex = lowercase_hex(SHA-256(raw_bundle))`.
3. Verify `bits == 18`.
4. Find a canonical unsigned decimal integer string `nonce` (`"0"`, `"1"`, `"2"`, ..., matching `^(?:0|[1-9][0-9]{0,19})$` with no leading zeros) such that:
   ```text
   SHA-256(challenge + "|" + bundle_hex + "|" + nonce)
   ```
   starts with at least `bits` leading zero bits.
5. Embed `raw_bundle` **verbatim** as the JSON value of `"bundle"` inside the `POST /v1/diag` envelope without re-marshaling, pretty-printing, or reordering keys (the server hashes the exact incoming bytes of `"bundle"` after trimming whitespace).

### 9.3 `POST /v1/diag`

Submits the PoW-bound diagnostic bundle (`Content-Type: application/json`, max HTTP body `73,728` bytes / 72 KiB).

**Request body**
```json
{
  "challenge": "signed-challenge-token",
  "nonce": "148291",
  "bundle": {
    "schema_v": 1,
    "report_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
    "created_at": "2026-12-27T14:50:00Z",
    "tier": "standard",
    "trigger": "manual",
    "cli": {
      "version": "0.1.0",
      "mode": "manual",
      "args_shape": ["report-issue"]
    },
    "env": {
      "goos": "darwin",
      "goarch": "arm64",
      "shell": "zsh",
      "term": "xterm-256color",
      "term_program": "iTerm.app",
      "is_tty": true,
      "is_utf8": true,
      "term_width": 120,
      "ssh_session": false,
      "cwd_exists": true,
      "has_proxy_env": false
    }
  }
}
```

- `tier` is `"standard"` (`expanded` **must** be absent/null; closed enums and counts only) or `"expanded"` (adds user-previewed, secret-scrubbed `expanded` fields: `user_note` <= 500 runes, `sanitized_cwd`, `relative_manifests` <= 64, `path_dirs` <= 32, `helper_stderr` <= 4096 B, `error_message` <= 512 runes, `held_samples` <= 25).
- Every map and enum field in `standard` tier — including `cli.args_shape`, `env.tools`, `env.patchkeep_flags`, `discovery.scannable_by_type`, `discovery.other_by_type`, `sorting.recognized_top_keys`, `sorting.reason_counts` (26 fixed collector reason strings), `sorting.ecosystem_counts`, and `sorting.by_type` (accepted ecosystem or counted-only keys) — is validated against strict closed allowlists (`400 {"error":"invalid_bundle"}` on any unknown key or value). See [collector-api.openapi.yaml](collector-api.openapi.yaml) for the complete enumerations.
- Always scrub PEM blocks, `Bearer`/`Basic` auth headers, URL credentials, known token prefixes (`pk_`, `pkzk_`, `ghp_`, `github_pat_`, `AKIA`, `sk-`), JWTs, emails, and home directories before building an `expanded` bundle.

**Responses**
| Status | Body | Meaning |
| --- | --- | --- |
| `201 Created` | `{"report_id":"...","reference":"PK-DIAG-A1B2C3","received_at":"..."}` | Accepted (`reference` is `"PK-DIAG-"` + first 6 uppercase hex chars of `report_id`) |
| `200 OK` | Same as `201` | Idempotent duplicate (`report_id` + `bundle` SHA-256 already received) |
| `400 Bad Request` | `{"error":"invalid_body\|invalid_envelope\|missing_bundle\|invalid_bundle_json\|invalid_bundle"}` | Malformed request or bundle failed closed-enum validation |
| `403 Forbidden` | `{"error":"challenge_expired"}` or `{"error":"invalid_proof"}` | On `challenge_expired`, fetch a fresh challenge and retry once |
| `405 Method Not Allowed` | `{"error":"method_not_allowed"}` | Non-`POST` HTTP method |
| `409 Conflict` | `{"error":"conflict"}` | Same `report_id` submitted with different bundle bytes |
| `413 Payload Too Large` | `{"error":"request_too_large\|bundle_too_large"}` | Exceeds 72 KiB envelope or 64 KiB bundle cap |
| `415 Unsupported Media Type` | `{"error":"invalid_content_type"}` | `Content-Type` is not `application/json` |
| `429 Too Many Requests` | `{"status":"rate_limited"}` | Rate limited (`Retry-After: 1`) |
| `500 Internal Server Error` | `{"error":"seal_failed\|storage_error"}` | Server sealing or persistence failure |
| `503 Service Unavailable` | `{"error":"capacity_full"}` | Intake capacity full |

---

## 10. End-to-End Worked Examples

### Example A: Pair a Source, Upload a Report, and Poll Claim Status

```sh
# 1. Start pairing
PAIR_JSON=$(curl -q -fsS --proto '=https' \
  -X POST https://app.patkp.com/v1/pair \
  -H 'Content-Type: application/json' \
  -H 'User-Agent: custom-collector/1.0' \
  -d '{}')

# Extract pair_id, user_code, poll_secret; have the user open:
#   https://app.patkp.com/pair/<USER_CODE>
# and approve a source.

# 2. Poll until HTTP 200 (repeat every 2s while HTTP 202; pass poll_secret via stdin config, never argv)
cat <<EOF | curl -q -i -sS --proto '=https' --config -
request = "POST"
url = "https://app.patkp.com/v1/pair/poll"
header = "Content-Type: application/json"
header = "User-Agent: custom-collector/1.0"
data-raw = "{\"pair_id\":\"<PAIR_ID>\",\"poll_secret\":\"<POLL_SECRET>\"}"
EOF

# 3. Upload an inventory snapshot (pass Authorization via stdin config, never argv)
# Generate a fresh UUIDv4 per new run. If this request fails before HTTP 204,
# retry with the EXACT original RUN_ID, sequence, collected_at, and JSON body
# (reusing an existing RUN_ID with a new sequence or timestamp returns 409 Conflict).
RUN_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
SEQ=$(date -u +%s)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

cat <<EOF | curl -q -i -sS --proto '=https' --config -
request = "POST"
url = "https://inbound.patkp.com/v1/reports"
header = "Authorization: Bearer <REPORT_TOKEN>"
header = "Content-Type: application/json"
header = "X-PK-Schedule: manual"
data-raw = "{\"run_id\":\"${RUN_ID}\",\"sequence\":${SEQ},\"collected_at\":\"${NOW}\",\"omitted_count\":0,\"components\":[{\"ecosystem\":\"npm\",\"name\":\"express\",\"version\":\"4.21.2\"}]}"
EOF
# Expect: HTTP/2 204

# 4. Poll async evaluation status with the Summary token
cat <<EOF | curl -q -sS --proto '=https' --config -
request = "GET"
url = "https://alert.patkp.com/v1/alerts/sources/<SOURCE_UUID>/claims/${RUN_ID}"
header = "Authorization: Bearer <SUMMARY_TOKEN>"
EOF
```

### Example B: Stateless CI Push via API Key (`POST /v1/ingest`)

```sh
# Generate a fresh UUIDv4 per new run; reuse the exact RUN_ID and payload only
# when retrying the same unconfirmed upload (reusing a RUN_ID with changed headers returns 409).
RUN_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
SEQ=$(( $(date -u +%s) * 1000 ))
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

cat <<EOF | curl -q -i -sS --proto '=https' --config -
request = "POST"
url = "https://inbound.patkp.com/v1/ingest"
header = "Authorization: Bearer ${PATKP_API_KEY}"
header = "Content-Type: application/json"
header = "X-PK-Schedule: ci"
data-raw = "{\"external_key\":\"ci/v1/prod/api\",\"name\":\"prod/api\",\"workload_class\":\"repo\",\"cadence_mode\":\"on_deploy\",\"coverage_scope\":\"app_only\",\"ingest_mode\":\"targeted\",\"change_reported\":true,\"placement\":{\"env\":\"production\",\"covers\":\"requirement\"},\"run_id\":\"${RUN_ID}\",\"sequence\":${SEQ},\"collected_at\":\"${NOW}\",\"omitted_count\":1,\"components\":[{\"ecosystem\":\"npm\",\"name\":\"express\",\"version\":\"4.21.2\"}]}"
EOF
# Expect: HTTP/2 204
```

---

## 11. Custom Client Compliance Checklist

- [ ] Enforces HTTPS (`TLS 1.2+`), supports custom PEM CA files, and disables HTTP redirects.
- [ ] Keeps tokens out of process `argv`, URLs, and logs; writes local credential files with `0600` permissions.
- [ ] Normalizes package names per ecosystem (PEP 503 for PyPI, lowercase for Cargo/NuGet/Composer/Hex/Pub/Homebrew/GitHub Actions) and validates against the exact regex rules before spooling or sending.
- [ ] Excludes private scopes, root application subjects, local/git/private-registry dependencies, and unmonitored package types locally; reports exclusions only as `omitted_count` (+ `omitted_by_type`).
- [ ] Chunks inventories exceeding `4,096` rows or `1 MiB` (max `16` chunks, budgeting JSONB spacing headroom) with identical run headers on every chunk.
- [ ] Spools `POST /v1/reports` runs to disk before transmission and replays identical bytes until `204 No Content`.
- [ ] Respects `Retry-After` on `429` and `retry_after_seconds` when polling `/v1/alerts/sources/{source_id}/claims/{run_id}` or `/v1/alerts/summary`.
- [ ] Suppresses `POST /v1/ingest/prune` whenever fleet discovery or target uploads are incomplete.
