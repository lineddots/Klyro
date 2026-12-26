# API keys

Klyro API keys authenticate server-to-server calls. They are separate from
admin login sessions: an API key never unlocks `/api/v1/admin/*` or the admin
web console.

## Scopes

| Scope | Purpose | Property required |
|---|---|---|
| `detections:read` | Read detections with `GET /api/v1/detections` | No. When bound, reads are limited to that property. When unbound, reads cover all properties. |
| `detections:write` | Submit sensor detections with `POST /api/v1/detect` | No. A bound key stores its property on submitted detections. |
| `domains:read` | List custom domains with `GET /api/v1/domains` | No |
| `domains:write` | Create, verify, and delete custom domains | No |
| `decoy-delivery:write` | Send delivery receipts and checkpoints to `POST /api/v1/decoy-deliveries` | Yes |
| `automation:read` | Read site evidence with `GET /api/automation/v1/connection` and `GET /api/automation/v1/detections` | Yes |

Create keys with the admin API `POST /api/v1/admin/api-keys` or from the admin
console at `/admin/settings/api-keys`.

- `name` is required (1-100 characters).
- `scopes` is optional. When omitted or `null`, the key gets
  `["detections:read", "detections:write"]`. An explicit empty array is
  rejected. Unknown scopes return 400 `Unsupported scope: <name>`. Duplicate
  scopes are removed.
- `property_id` is required when the scopes include `decoy-delivery:write` or
  `automation:read`. For other scopes it is optional; `null` or omitted means
  no property. A missing or unknown property returns 400. The error text names
  both scopes that need a property.
- `expires_in` is optional: a whole number of days from 1 to 3650.

Key format:

- `sk_live_` followed by 32 hex characters (16 random bytes).
- `key_prefix` is the first 16 characters (`sk_live_` plus 8 characters).
- Klyro stores only the SHA-256 hash of the key and its prefix.
- `api_key` appears only in the creation response. It is never listed again.
- `GET /api/v1/admin/api-keys` lists `id`, `name`, `key_prefix`, `scopes`,
  `property_id`, `expires_at`, `revoked_at`, `last_used_at`, and `created_at`.
- `DELETE /api/v1/admin/api-keys/:id` revokes a key by setting `revoked_at`.
  Revoked and expired keys fail with 401 `Invalid API key`.
- `last_used_at` changes on every successful API-key authentication. Klyro
  updates it only after the key, scope, and property checks pass.

## Authentication and errors

Send the key as a Bearer token:

```text
Authorization: Bearer sk_live_...
```

| Condition | Status | Error text |
|---|---|---|
| Missing, malformed, unknown, revoked, or expired key | 401 | `Invalid API key` |
| Key lacks the required scope | 403 | `API key lacks <scope> scope` |
| Property-scoped route used with an unbound key | 403 | `API key is not bound to a property` |
| Key property no longer exists | 403 | `API key property is not available` |
| Unknown property at creation | 400 | property validation error |

Admin routes require an admin session token from `/api/v1/auth/login`; requests
with an API key return 401 there.

## Validate a key

`GET /api/v1/auth/validate-key` (or `POST`) with a Bearer API key returns:

```json
{
  "valid": true,
  "key_id": 4,
  "name": "Detection reader",
  "scopes": ["detections:read", "detections:write"],
  "property_id": 2,
  "property": {"id": 2, "name": "API property"},
  "expires_at": null,
  "last_used_at": "2026-12-26T12:00:00.000Z",
  "created_at": "2026-12-26T11:00:00.000Z"
}
```

`property` is `null` for an unbound key. The validation call updates
`last_used_at` when the key is valid.

## Reading detections (`detections:read`)

`GET /api/v1/detections` returns detections visible to the key:

- A bound key sees only detections with its `property_id`.
- An unbound key sees detections from all properties and unbound sensor reports.

Query parameters:

| Parameter | Meaning |
|---|---|
| `since`, `until` | ISO 8601 timestamps. Defaults: `until` is now, `since` is 24 hours before `until`. `since` must not be after `until`, and the range must be 31 days or less. |
| `limit` | 1-100, default 50. |
| `cursor` | Detection ID from `next_cursor`; returns older records. |
| `min_score` | 0-100. Keeps detections with `unified_score >= min_score`. |
| `source` | `decoy_link`, `endpoint`, `sensor` (any submitted non-built-in source), or a specific submitted source token. |
| `include_tests` | `true` or `1` includes test visits; default excludes `kind: "test"`. |

Response:

```json
{
  "property_id": 2,
  "since": "2026-12-25T12:00:00.000Z",
  "until": "2026-12-26T12:00:00.000Z",
  "detections": [],
  "has_more": false,
  "next_cursor": null
}
```

Records are ordered newest first by ID. When more records exist, `has_more` is
`true` and `next_cursor` is the ID of the last returned detection.

## Submitting detections (`detections:write`)

`POST /api/v1/detect` accepts a JSON object:

| Field | Rules |
|---|---|
| `source` | Required. Lowercase token of 1-32 letters, digits, `-`, `_`, or `.`. `decoy_link` and `endpoint` are reserved and rejected. |
| `request_method` | Optional. `GET` (default), `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, or `OPTIONS`; stored uppercase. |
| `path` | Optional absolute path starting with `/`, no query, fragment, backslashes, control bytes, or `..` segments. Default `/`. |
| `user_agent` | Optional single-line string, up to 512 characters. |
| `score` or `threat_score` | Optional whole number 0-100. Default 0. Stored as `unified_score`. |
| `threat_category` | Optional: `attacker`, `bot`, `scanner`, `crawler`, `scraper`, `legitimate`, or empty. |
| `metadata` | Optional JSON value up to 4096 bytes when serialized. |

The response is 201:

```json
{
  "id": 42,
  "accepted": true,
  "source": "smoke-sensor",
  "unified_score": 75,
  "threat_category": "bot",
  "property_id": 2,
  "created_at": "2026-12-26T12:00:00.000Z"
}
```

Submitted detections are stored with `kind: "sensor"`, `source` set to the
submitted value, the key's `property_id` (or `null`), a keyed hash of the
client address, and `metadata` preserved as JSON. They appear in admin detection
lists and are readable through `GET /api/v1/detections` and the Automation Read
API. They do not belong to a decoy (`decoy_id: null`).

```bash
curl -X POST "$KLYRO_URL/api/v1/detect" \
  -H "Authorization: Bearer $KLYRO_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source":"smoke-sensor","request_method":"POST","path":"/api/login",
       "user_agent":"smoke-sensor/1.0","score":75,"threat_category":"bot",
       "metadata":{"case":"smoke"}}'
```

## Delivery receipts (`decoy-delivery:write`)

`POST /api/v1/decoy-deliveries` requires a property-bound key. The batch format,
limits, deduplication, retention, and activity effects are described in the
[README delivery section](../README.md#decoy-links-and-endpoint-decoys). All
events must reference decoys assigned to the key's property; foreign decoys are
rejected with 403.

## Custom domains (`domains:read`, `domains:write`)

- `GET /api/v1/domains` (`domains:read`): paginated list with `page` and
  `page_size` (maximum 100). Items match the admin `decoy_domains` shape,
  including `dns_records`.
- `POST /api/v1/domains` (`domains:write`): body `{"domain": "decoy.example.com"}`
  with optional `record_type` `CNAME` (default) or `A`. Returns 201 with DNS
  records and `verification_token`.
- `POST /api/v1/domains/:id/verify` (`domains:write`): body
  `{"dns_record": "<verification_token>"}`. A wrong or missing value returns
  400 with the expected TXT record name and token. Klyro checks the submitted
  value; it does not resolve DNS.
- `DELETE /api/v1/domains/:id` (`domains:write`): deletes the domain record.
  Decoys keep their stored custom domain but are no longer served on it.

## Automation Read API (`automation:read`)

Requires a property-bound key.

### Connection

`GET /api/automation/v1/connection` returns:

```json
{
  "property_id": 2,
  "property_name": "API property",
  "app_url": "https://klyro.example/admin/detections",
  "now": "2026-12-26T12:00:00.000Z",
  "api_version": "v1"
}
```

`app_url` points to the Klyro admin detections page. It is a dashboard link, not
an API base.

### Detections

`GET /api/automation/v1/detections` returns detections for the key's property.
Query parameters:

| Parameter | Meaning |
|---|---|
| `since`, `until` | ISO 8601 timestamps. Defaults: `until` is now, `since` is 24 hours before `until`. Range limit: 31 days. |
| `limit` | 1-50, default 20. |
| `cursor` | Detection ID from `next_cursor`; returns older records. |
| `min_score` | 0-100. |
| `source` | `decoy_link`, `endpoint`, `sensor`, or a specific submitted source token. |
| `include_tests` | Default `false`, so test visits are excluded. Use `true` or `1` to include them. |

Response:

```json
{
  "property_id": 2,
  "since": "2026-12-25T12:00:00.000Z",
  "until": "2026-12-26T12:00:00.000Z",
  "detections": [],
  "has_more": false,
  "next_cursor": null,
  "app_url": "https://klyro.example/admin/detections"
}
```

Each detection has the fields documented in
[Endpoint decoys](endpoint-decoys.md#detection-fields-and-filters) plus the link
decoy fields (`arrival`, `delivery_id`, `decoy_id`, `decoy_name`, `host`,
`created_at`). Records are ordered newest first. `next_cursor` is the ID of the
last item when `has_more` is true.

This is Klyro's own JSON contract for n8n-style automations. It does not claim
wire compatibility with another vendor's automation API.
