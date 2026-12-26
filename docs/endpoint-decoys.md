# Endpoint decoys

Endpoint decoys are fake API routes. They record requests, methods, selected
headers, and captured request bodies, scan captured bodies for attack patterns,
and return a configurable fake response. They use the same `decoys` table and
admin API as honeypot link decoys.

| Feature | Honeypot link | Endpoint decoy |
|---|---|---|
| HTTP methods | Any | Any, or only GET, POST, PUT, DELETE, PATCH |
| Body capture | No | Optional (POST, PUT, DELETE, PATCH) |
| Attack signatures | None | SQL injection, command injection, XSS, path traversal, mass assignment, XXE, serialized objects |
| Expected Content-Type | Not used | Recorded with the decoy |
| Detection metrics | Access counts | Request volume, unique IPs, attack types, HTTP methods |
| Best for | Crawlers and scanners | API attacks and vulnerability probing |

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

`expected_content_type` does not reject mismatched requests. It is stored with
the decoy and shown in the console. It tells the signature scanner which body
rules apply: the mass-assignment rule runs only when the request `Content-Type`
contains `application/json`, and the XXE rule runs only when it contains `xml`.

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

## Verify a setup check

1. Create an endpoint decoy with `trigger_action: "log"` at a path your app does
   not use, for example `/api/v1/admin/users`.
2. Send a harmless request with an allowed method and a reserved test
   User-Agent. The User-Agent must start with `WebDecoy-Test/` or `Klyro-Test/`.

   ```bash
   curl -A "WebDecoy-Test/1.0 (setup check)" \
     -X POST "https://abc123.d.klyro.example/api/v1/admin/users" \
     -H "Content-Type: application/json" \
     -d '{"ping":"setup-check"}'
   ```

   An admin session can also mark a test request with
   `Authorization: Bearer <admin session>` and `X-Klyro-Decoy-Test: 1`.
3. The request answers with the decoy action and records a detection with
   `kind: "test"`.
4. Open the admin console at `/admin/detections` and set **Kind** to **Test**, or
   keep **All kinds**. The API also takes `kind=test`; pass
   `include_tests=false` to hide test records.
5. Match the method, path, and `created_at` time with the request you sent.

Test detections are excluded from recorded accesses, click limit counts,
endpoint metrics, and automation reads that do not set `include_tests=true`.
The reserved User-Agent is public, so a test request still appears as a Test
record in the detection list.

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
| `sql_injection` | 50 | Quoted OR/AND tautology such as `' or '1'='1`, `' AND '1'='1`, `" or "1"="1"`; `UNION SELECT`, `UNION ALL SELECT`, `SELECT ... FROM`, `DROP TABLE`, `DROP DATABASE`, `INSERT INTO`, `DELETE FROM`; stacked `; DROP`, `; TRUNCATE`, `; DELETE FROM`; time-based `WAITFOR DELAY`, `SLEEP(`, `BENCHMARK(`; trailing comment `'--` or `"--`; inline `/* ... */`; SQL Server procedures `xp_cmdshell`, `sp_executesql` |
| `command_injection` | 60 | Command chaining, pipe, backtick, or subshell (`;`, `|`, `&&`, `$(`, `` ` ``) with `cat`, `ls`, `id`, `whoami`, `pwd`, or `uname`; standalone `id`; `bash -c`, `sh -c`, `/bin/bash`, `/bin/sh`, `cmd.exe`, `powershell `; `; curl `, `| curl `, `; wget `, `| wget `; template expression `${...}`; `eval(` |
| `xss` | 40 | `<script`, `<iframe`, `javascript:`, `data:text/html`; `<img` with `onerror`, `<svg` with `onload`; event handlers `onerror=`, `onload=`, `onclick=`, `onmouseover=`, `onfocus=`; CSS `expression(` |
| `path_traversal` | 50 | `../`, `..\`, `%2e%2e%2f`, `%2e%2e%5c`, double encoding `%252e%252e%252f` and `%252e%252e%255c`, overlong `..%c0%af` and `..%c1%9c`, `/etc/passwd`, `/etc/shadow`, `c:\windows`, `c:\boot.ini` |
| `mass_assignment` | 45 | `application/json` body only, after whitespace is removed: `"role":"admin"`, `"isadmin":true`, `"is_admin":true`, `"admin":true`, `"permissions":`, `"user_type":"administrator"`, `"privilege":`, or `"access_level":` |
| `xxe` | 55 | `xml` body only: `<!DOCTYPE` with `<!ENTITY`, or `SYSTEM` with `file:` or `http:` |
| `php_serialization` | 60 | `O:` together with `:{` |
| `java_serialization` | 60 | Body starts with `rO0AB` after optional leading whitespace |

Query strings, headers, and cookies are not scanned. Each signature type is
reported once per request, however many of its patterns match. These checks are
lightweight heuristics for decoys, not a web application firewall. They can miss
obfuscated payloads and can match text in harmless bodies.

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
`GET /api/v1/admin/decoys/:id/detections` accept `source`, `min_score` (0-100),
and `include_tests` in addition to `decoy_id`, `kind`, `page`, and `page_size`.
`kind` accepts `access`, `test`, `owner`, and `sensor`. Admin lists include test
detections by default; `include_tests=false` hides them unless `kind=test` is
also set. A 405 rejection records no detection and does not count as an access.

`GET /api/v1/detections` and `GET /api/automation/v1/detections` expose the same
detection objects to scoped API keys; see [API keys](api-keys.md).

## Endpoint metrics

`GET /api/v1/admin/endpoint-metrics` returns endpoint detection metrics for an
admin session. Query parameters:

| Parameter | Meaning |
|---|---|
| `decoy_id` | Optional positive decoy ID. Unknown IDs return 404. |
| `property_id` | Optional positive property ID. Unknown IDs return 400. |
| `days` | Whole number from 1 to 90. Default 30. |

The response covers records with `source: "endpoint"` and `kind: "access"` in
the period. Test and owner visits are excluded.

```json
{
  "decoy_id": 3,
  "property_id": null,
  "days": 30,
  "since": "2026-11-26T08:00:00.000Z",
  "until": "2026-12-26T08:00:00.000Z",
  "source": "endpoint",
  "request_volume": 12,
  "unique_ips": 5,
  "attacks_detected": 4,
  "attack_type_distribution": [
    {"attack_type": "sql_injection", "count": 3},
    {"attack_type": "xss", "count": 1}
  ],
  "http_method_usage": [
    {"method": "POST", "count": 8},
    {"method": "GET", "count": 4}
  ],
  "volume_by_day": [
    {"day": "2026-12-26", "count": 12}
  ]
}
```

- `request_volume` is the number of matching detections.
- `unique_ips` counts distinct non-empty keyed `ip_hash` values.
- `attacks_detected` counts detections with at least one matched signature.
- `attack_type_distribution` counts each signature once per detection and is
  sorted by count, then name. `http_method_usage` uses the same order.
- `volume_by_day` is ordered by UTC day.

In the console, open **Decoys → Endpoint metrics** or choose **Endpoint
metrics** from the Actions menu of an endpoint decoy. The dialog shows request
volume, unique IPs, attacks detected, attack type distribution, and HTTP method
usage for 7, 30, or 90 days.

## Actor history

`GET /api/v1/admin/decoy-detections/:id/context` returns the activity for one
detection's keyed client address (`ip_hash`):

```json
{
  "detection_id": 42,
  "ip_hash": "...",
  "actor": {
    "detections": 12,
    "first_seen_at": "2026-12-20T10:00:00.000Z",
    "last_seen_at": "2026-12-26T08:00:00.000Z",
    "decoys": [{"decoy_id": 3, "decoy_name": "Admin API Honeypot", "count": 9}],
    "sources": [{"source": "endpoint", "count": 9}],
    "methods": [{"method": "POST", "count": 7}],
    "attack_type_distribution": [{"attack_type": "sql_injection", "count": 3}],
    "recent": [
      {"id": 42, "created_at": "2026-12-26T08:00:00.000Z", "decoy_id": 3,
       "decoy_name": "Admin API Honeypot", "source": "endpoint", "kind": "access",
       "method": "POST", "path": "/api/v1/admin/users", "unified_score": 70,
       "threat_category": "attacker", "attack_signatures": ["sql_injection"]}
    ]
  }
}
```

`actor` is `null` when the client address has no non-test detections. Test
detections are excluded from every count and from `recent`. `recent` holds at
most 10 detections, newest first. The detection detail dialog in the admin
console loads this history automatically.

## Placement ideas and use cases

Common target paths for endpoint decoys include `/api/auth/login`,
`/api/token`, `/oauth/token`, `/api/admin/*`, `/api/v1/admin/*`,
`/api/users/export`, `/graphql`, `/api/debug/vars`, `/api/config`, `/.env`,
`/api/internal/config`, `/api/upload`, `/api/files`, `/api/query`, and
`/api/orders/bulk-delete`.

- **Mirror real endpoints:** use your API naming style and pick a nearby unused
  path, such as `/api/v1/admin/users` when your app has `/api/v1/users`.
- **Known vulnerability targets:** deploy decoys at paths scanners probe, such
  as `/.env`, `/graphql`, `/api/debug/vars`, and `/api/admin/sql`.
- **Undocumented internal APIs:** use names that look like internal admin or
  audit routes that are absent from your public API documentation.
- **Credential stuffing detection:** place an endpoint decoy at a fake login or
  token route and review the method, timing, and actor history of its probes.
- **Injection capture:** enable body capture on routes such as
  `/api/internal/query` to record which signatures matched.
- **API enumeration detection:** place decoys on admin, data, and export paths
  and use the request details and metrics to investigate reconnaissance.
- **Response realism:** with the `poison` action, serve a realistic fake JSON
  response that keeps a probing client engaged, for example a fake user list or
  an authentication-required error.
