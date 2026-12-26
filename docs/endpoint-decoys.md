# Endpoint decoys

Endpoint decoys are fake API routes. They record requests, methods, selected
headers, and captured request bodies, scan captured bodies for attack patterns,
and return a configurable fake response. They use the same `decoys` table and
admin API as honeypot link decoys.

## Create and update

Create with `POST /api/v1/admin/decoys`. Endpoint-specific fields:

| Field | Values | Notes |
|---|---|---|
| `decoy_type` | `link` or `endpoint` | Defaults to `link`. Cannot change after creation. `PATCH` with a different type returns 400 `decoy_type cannot be changed`. |
| `allowed_methods` | Array of `GET`, `POST`, `PUT`, `DELETE`, `PATCH` | Empty array (default) allows every method. Names are case-insensitive on input and return in canonical order. Other methods are rejected with 405. |
| `capture_body` | Boolean | Defaults to `true` for endpoint decoys and `false` for link decoys. |
| `expected_content_type` | `null`, `"any"`, `"application/json"`, `"text/xml"`, `"application/x-www-form-urlencoded"`, `"multipart/form-data"` | Defaults to `null` (any). Stored as `null` for any. |

Common fields (`name`, `path`, `trigger_action`, `property_id`,
`custom_domain_id`, `poison_content`, `click_limit`, `expires_at`,
`is_active`, `description`) work as they do for link decoys. `PATCH` accepts the
endpoint fields too, except `decoy_type` cannot change. Read-only keys such as
`activity` and `clicks_count` are rejected.

Example:

```bash
curl -X POST "$KLYRO_URL/api/v1/admin/decoys" \
  -H "Authorization: Bearer $ADMIN_SESSION" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Admin API Honeypot",
    "path": "/api/v1/admin/users",
    "decoy_type": "endpoint",
    "trigger_action": "log",
    "allowed_methods": ["POST", "PUT"],
    "capture_body": true,
    "expected_content_type": "application/json"
  }'
```

Decoy responses include `decoy_type`, `allowed_methods`, `capture_body`, and
`expected_content_type`. `GET /api/v1/admin/decoys?type=endpoint` filters the
list by type; `type=link` and `type=all` are the other values.

## Routing and methods

- Shared host: `https://{short_code}.d.{base}{path}`. An endpoint decoy answers
  only at its exact `path`. Other paths on that shared host return 404 and
  record no detection.
- Custom host: a verified custom domain answers only at the decoy's exact
  `path` on that host. Other paths return 404.
- Delivery-ID prefix: `https://{host}/r/<delivery_id>/<path>` reaches the
  decoy whose path matches `/<path>` on custom hosts, or the endpoint path on
  shared hosts. For a custom endpoint with path `/api/export/report`, use
  `https://{domain}/r/<delivery_id>/api/export/report`. The detection stores the
  raw request path and attributes arrival to the delivery ID.
- Method check: when `allowed_methods` is non-empty and the request method is
  not listed, Klyro returns 405 with `{"error":"method not allowed"}`. Method
  rejection happens before a detection is recorded, so 405 probes do not count
  toward the click limit.
- Paused, expired, and limit-reached endpoint decoys return 404 and record no
  detection, like link decoys.

`expected_content_type` does not reject mismatched requests. It tells the
signature scanner which body rules apply: JSON-only checks run only when the
request `Content-Type` contains `json`, and XML-only checks run only when it
contains `xml`.

## Responses

The `trigger_action` values work as for link decoys:

- `log`: 200 `{"status":"ok"}`
- `block`: 403 `{"error":"access forbidden"}`
- `redirect`: 302 to `redirect_url`, or 200 `{"status":"ok"}` when unset
- `poison`: 200 with `poison_content`, or the endpoint default when unset:

```json
{"status":"success","data":[],"message":"Request processed","timestamp":1798270000}
```

`timestamp` is the current Unix time in seconds.

## Body capture

Capture runs only when all of these are true:

1. The decoy is an endpoint decoy.
2. `capture_body` is `true`.
3. The request method is `POST`, `PUT`, `DELETE`, or `PATCH`.

For other methods (`GET`, `HEAD`, `OPTIONS`) no body is read or stored. Klyro
records `request_body_size: 0`, an empty stored body, no signatures, a unified
score of 20, and `threat_category: "scanner"`.

When capture runs:

- `request_body_size` is the full received body size in bytes.
- The scanner reads at most the first 1 MiB of the body.
- The stored body is the first 10 KB of the received body, converted to valid
  UTF-8. Control bytes become spaces except tab, CR, and LF; invalid UTF-8 bytes
  become `?`.
- No body is stored when capture is off, including for attack probes.

## Attack signatures

| Signature | Points | Patterns (matched against a lowercased body) |
|---|---|---|
| `sql_injection` | 50 | `' or '1'='1`, `' or 1=1`, `union select`, `; drop `, `waitfor delay`, `sleep(5)`, `xp_cmdshell`, `'; drop` |
| `command_injection` | 60 | `; whoami`, `| cat `, `$(uname`, `/bin/bash`, `bash -c`, `cmd.exe`, `powershell `, standalone `id` (whole body or after `;`, `&`, `|`, `$(`, or newline) |
| `xss` | 40 | `<script`, `javascript:`, `onerror=`, `onload=`, or `<iframe` with `srcdoc` |
| `path_traversal` | 50 | `../`, `..\`, `%2e%2e%2f`, `/etc/passwd`, `c:\windows` |
| `mass_assignment` | 45 | JSON body only: `"role":"admin"`, `"isadmin":true`, `"is_admin":true`, or `"permissions":` after whitespace is removed |
| `xxe` | 55 | XML body only: `<!DOCTYPE` with `<!ENTITY`, or `SYSTEM` with `file:` or `http:` |
| `php_serialization` | 60 | `O:` together with `:{` |
| `java_serialization` | 60 | Body starts with `rO0AB` after optional leading whitespace |

These checks are lightweight heuristics for decoys, not a web application
firewall. They can miss obfuscated payloads and can match text in harmless
bodies.

## Scoring and category

For endpoint detections:

- `attack_signature_score` is the highest matched signature weight plus 20 for
  each extra matched signature, capped at 100.
- `unified_score` is `min(100, 20 + attack_signature_score)`.
- `threat_category` is `attacker` when at least one signature matches and
  `scanner` when none match.
- Link decoys keep `attack_signature_score: 0`, `unified_score: 0`, empty
  `threat_category`, and `mitre: null`.

Examples:

| Signatures | Attack score | Unified score |
|---|---|---|
| none | 0 | 20 |
| `xss` | 40 | 60 |
| `sql_injection` | 50 | 70 |
| `sql_injection`, `mass_assignment` | 70 | 90 |
| `command_injection`, `path_traversal`, `php_serialization` | 100 | 100 |

## MITRE ATT&CK hints

Klyro assigns a tactic from the request path:

| Path contains | Tactic | Candidate techniques |
|---|---|---|
| `admin`, `backup`, `phpmyadmin`, `wp-` | Reconnaissance (`TA0043`) | Active Scanning (`T1595`), Gather Victim Host Information (`T1592`), Gather Victim Network Information (`T1590`) |
| `login`, `auth`, `token`, `oauth`, `password`, `signin`, `session` | Credential Access (`TA0006`) | Brute Force (`T1110`), Valid Accounts (`T1078`), Modify Authentication Process (`T1556`) |
| `debug`, `config`, `health`, `status`, `info`, `env`, `metrics`, `internal` | Discovery (`TA0007`) | System Information Discovery (`T1082`), File and Directory Discovery (`T1083`), Network Service Discovery (`T1046`) |
| `export`, `download`, `files`, `sql`, `query`, `users` | Collection (`TA0009`) | Data from Local System (`T1005`), Data from Information Repositories (`T1213`), Data from Cloud Storage (`T1530`) |
| anything else | Reconnaissance (`TA0043`) | same as Reconnaissance |

The `admin` rule is checked first, then Credential Access, Discovery, and
Collection. The `mitre` object in a detection has `tactic` (`id`, `name`),
`confidence` (`high`), and `techniques` (`id`, `name` pairs).

## Detection fields and filters

Endpoint detections appear in decoy detection lists with these fields in
addition to the link detection fields:

- `source`: `endpoint` (link decoys use `decoy_link`; API sensor submissions use
  their submitted source).
- `request_method`: request method.
- `content_type`: request `Content-Type` header, truncated to 256 characters.
- `request_body_size`: full body size when captured, else 0.
- `has_auth_header`: `true` when an Authorization header was present. The header
  value is never stored.
- `attack_signatures`: array of matched signature names.
- `attack_signature_score`, `unified_score`, `threat_category`.
- `mitre`: tactic and techniques, or `null`.
- `metadata`: for endpoint detections, an object with `path`,
  `request_method`, `request_body`, and `attack_signatures`.
- `property_id`: the decoy property at detection time, or `null`.

`GET /api/v1/admin/decoy-detections` and
`GET /api/v1/admin/decoys/:id/detections` accept `source` and `min_score`
(0-100) in addition to `decoy_id`, `kind`, `page`, and `page_size`. `kind`
accepts `access`, `test`, `owner`, and `sensor`. A 405 rejection records no
detection and does not count as an access.

`GET /api/v1/detections` and `GET /api/automation/v1/detections` expose the same
detection objects to scoped API keys; see [API keys](api-keys.md).
