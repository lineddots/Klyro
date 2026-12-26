# Response actions and enforcement

The enforcement feature connects detections to actions. When a trigger fires,
Klyro can block an actor at the WAF, block IP addresses at the WAF, send a
webhook, or email your team. The admin console shows this feature under
**Enforcement** at `/admin/enforcement` and **Actors** at `/admin/actors`.
`/admin/response-actions` forwards to the Actions tab.

## Triggers and actions

| Trigger | Value | Notes |
|---|---|---|
| A confirmed rotating actor | `confirmed_rotating_actor` | An actor seen from 5 or more distinct addresses where at least half of its detections are automated or hostile. |
| A high-risk detection | `high_risk_detection` | A single detection at or above the score threshold. Default 80, range 1–100. |
| Any detection | `any_detection` | Every detection fires the action. |

| Action | Field | Notes |
|---|---|---|
| Block actor at WAF | `block_actor` | Rotating-actor trigger only. Needs a connected WAF. |
| Block IP | `block_ip` | Needs a connected WAF. On the rotating-actor trigger it covers each address of the actor. |
| Webhook | `webhook` | `https://` URL. Klyro signs each request with HMAC-SHA256. |
| Email | `email` | Rotating-actor trigger only. Recorded in the local email outbox. |

Each action has a name, a description, an enabled toggle, one trigger, and one
or more actions. The API validates these rules:

- `block_actor` and `email` are refused on triggers other than
  `confirmed_rotating_actor`.
- `block_actor` and `block_ip` are refused while no WAF integration exists.
- Webhook URLs must use `https://` and a public host. Loopback, private, and
  local hosts are refused. Set `KLYRO_WEBHOOK_ALLOW_PRIVATE=1` to allow `http://`
  and private hosts for local tests.
- At least one action is required.
- On the `free` plan, saving an enabled action returns
  `402 {"error":"upgrade_required",...}`. Disabled rules can be created,
  edited, and deleted.

## Safety defaults

- **Automatic WAF changes stay withheld.** Automatic `block_actor` and
  `block_ip` runs are stored with outcome `withheld` and are never pushed to a
  WAF. Manual IP blocks made on the Setup tab work.
- **Monitor mode pushes nothing.** In Monitor mode, Cloudflare composite
  signatures are stored with status `would_enforce`.
- **Composite signatures deploy only when all conditions hold.** Mode is
  `enforce`, the plan is `trial` or `pro`, a Cloudflare integration has Bot
  Management enabled, and the actor has a dominant network group. Then the rule
  status is `active`. Otherwise the status is `withheld`, with a reason.
- **Emails are recorded, not sent.** No mail transport is configured. Each
  email run has outcome `recorded` and a row in `email_outbox`.

Map modes:

- `monitor` (default): record signals, push nothing.
- `enforce`: activate the clearance gate on token-enforced routes and allow
  eligible composite signatures to deploy.

Plans are `free`, `trial` (default), and `pro`.

## Webhook payloads and headers

Headers on each request:

- `X-Klyro-Event`: `detection` or `rotating_actor_confirmed`.
- `X-Klyro-Delivery`: delivery id that starts with `dlv_`.
- `X-Klyro-Signature`: `sha256=<hex>` where the hex value is the
  HMAC-SHA256 of the raw request body with the action's webhook secret.

Detection payload:

```json
{
  "event": "detection",
  "detection_id": "decoy:12",
  "organization_id": "org_...",
  "ip": "<keyed ip hash>",
  "ja4": "<handshake or empty string>",
  "unified_score": 86
}
```

`detection_id` uses the form `decoy:ID`, `bot:ID`, or `edge:ID`.

Rotating-actor payload:

```json
{
  "event": "rotating_actor_confirmed",
  "actor_id": "9f1c0b7a3d2e4f55",
  "organization_id": "org_...",
  "ja4": "ja4_smoke_rot",
  "distinct_ip_count": 5,
  "aggregate_threat": 90,
  "detection_count": 5
}
```

A webhook secret is generated per action. The API returns `webhook_secret` once
when an action is created or when its webhook URL changes. List and get calls
do not include it.

## WAF integrations

Klyro supports `aws_waf` and `cloudflare` integrations. Klyro stores managed IP
sets, IP blocks, and fingerprint rules in its own enforcement ledger. It does
not call AWS or Cloudflare APIs.

Fields:

- `name`, `target`
- AWS WAF: `region`, `scope` (`REGIONAL` or `CLOUDFRONT`)
- Cloudflare: `zone_id`, `account_id`, `bot_management`
- `action`: `block` or `count` for the IP set rule
- `ip_block_duration_hours`: 1–8760, default 24

Checks and blocks:

- `POST /api/v1/admin/waf-integrations/:id/test` marks the integration as
  tested (`testStatus: passed`).
- `POST /api/v1/admin/waf-integrations/:id/zone-check` (Cloudflare only)
  returns `checks.authenticates`, `checks.ja4Field` (passes only with Bot
  Management), and `checks.plainRule`, plus `supported.blockIp` and
  `supported.blockActor`.
- Manual IP blocks accept a valid IPv4 or IPv6 address and expire after the
  given hours. The managed IP set holds at most 10,000 addresses. Expired
  blocks are removed by the background worker.

## Actors

Actors are derived from `decoy_detections` and `edge_requests`. Test and owner
detections and `Klyro-Test/` or `WebDecoy-Test/` user agents are skipped.

- Non-browser user agents are keyed by the user-agent hash; browser-like user
  agents are keyed by the keyed IP hash.
- Verified agents are never offered for enforcement.
- An actor is **confirmed rotating** with 5 or more distinct IP hashes and at
  least 50% automated detections (score 20 or more, or a hostile threat
  category).
- An actor is **ready** when it is confirmed rotating with aggregate threat 60
  or more. Ready actors can become composite signature candidates.
- Handles look like `amber-otter-417`. The stable actor id is the first 16 hex
  characters of `sha256("klyro-actor:" + key)`.

The worker runs every 500 ms. It starts checkpoints for `decoy_detections`,
`bot_detections`, and `edge_requests` at the current maximum id, so only rows
added after startup are evaluated. Each rotating-actor action fires once per
actor.

## Clearance policy

The Policy tab manages token-enforced routes, tokenless clients, and machine
tokens.

- A token-enforced route has a pattern with `*` wildcards and a minimum trust
  grade: `any_valid_token`, `human_likely`, or `attested_human`.
- Real browsers earn a clearance token automatically. The clearance cookie is
  `klyro_edge_clearance` and the endpoint is `/api/v1/edge/clearance`.
- The **Attested human** grade needs an attester. None is configured, so this
  grade refuses everyone until one is added.
- Verified crawler categories pass the gate without a token. The allowlist
  keeps the same categories as the edge sensor verified crawler exceptions.
- Machine service tokens start with `klyro_svc_`. Send the token in the
  `X-Klyro-Service-Token` header. The token is shown once; only its prefix is
  listed. Revoked tokens are refused immediately.
- The Policy tab lists observed paths that no route or protected path covers.

## History and restore

The History tab reads `enforcement_audit`. Kinds are `mode`, `response_action`,
`waf`, `waf_block`, `route`, `allowlist`, `machine_token`, `plan`, and
`restore`. Periods are `24h`, `7d`, and `30d`.

A history entry is restorable when it stores a policy snapshot. Restore puts
back the mode, the scoped routes with their trust grades, and the verified
crawler allowlist from before that change. Restore does not change signing keys,
machine credentials, WAF connections, or the deny-list. Restore adds its own
`restore` entry, so the restore can be undone.

## Admin API routes

All routes require an admin session token. API keys never unlock these routes.
Requests without a token get `401`; non-admin users get `403`.

| Route | Method | Purpose |
|---|---|---|
| `/api/v1/admin/enforcement` | GET | Overview: mode, plan, counts, readiness, queue, composite rules |
| `/api/v1/admin/enforcement/mode` | GET, PUT, POST, PATCH | Read or set mode (`monitor` or `enforce`) |
| `/api/v1/admin/enforcement/plan` | PUT | Set plan (`free`, `trial`, or `pro`) |
| `/api/v1/admin/enforcement/setup` | GET | Setup data: WAFs, clearance, plan, rules |
| `/api/v1/admin/enforcement/policy` | GET | Routes, grades, allowlist, machine tokens, unscoped paths |
| `/api/v1/admin/enforcement/policy/allowlist` | PUT, POST | Set `agentExceptions` categories |
| `/api/v1/admin/enforcement/routes` | POST | Add a route scope |
| `/api/v1/admin/enforcement/routes/:id` | PUT, PATCH, DELETE | Change or delete a route scope |
| `/api/v1/admin/enforcement/machine-tokens` | POST | Create a machine token (shown once) |
| `/api/v1/admin/enforcement/machine-tokens/:id` | DELETE | Revoke a machine token |
| `/api/v1/admin/enforcement/history` | GET | History with `kind`, `period`, and `limit` |
| `/api/v1/admin/enforcement/history/:id/restore` | POST | Restore the stored policy snapshot |
| `/api/v1/admin/response-actions` | GET, POST | List or create response actions |
| `/api/v1/admin/response-actions/:id` | GET, PUT, PATCH, DELETE | Read, update, or delete one response action |
| `/api/v1/admin/response-actions/runs` | GET | Runs with `outcome`, `trigger`, and `limit` |
| `/api/v1/admin/waf-integrations` | GET, POST | List or create WAF integrations |
| `/api/v1/admin/waf-integrations/:id` | PUT, PATCH, DELETE | Update or remove a WAF integration |
| `/api/v1/admin/waf-integrations/:id/test` | POST | Test an integration |
| `/api/v1/admin/waf-integrations/:id/zone-check` | POST | Cloudflare zone check |
| `/api/v1/admin/waf-integrations/:id/blocks` | GET, POST | List or add manual IP blocks |
| `/api/v1/admin/waf-blocks` | GET | List IP blocks across integrations |
| `/api/v1/admin/waf-blocks/:id` | DELETE | Remove an IP block |
| `/api/v1/admin/actors` | GET | Actors with `slice` (`all`, `returning`, `rotating`, `ready`, `armed`) |
| `/api/v1/admin/actors/:id` | GET | Actor detail with footprints, user agents, and recent detections |

## Admin console

- **Enforcement > Overview**: mode form, tiles, readiness checks, Cloudflare
  status, composite signatures, and the decision queue.
- **Enforcement > Policy**: token-enforced routes, unscoped paths, verified
  crawler allowlist, and machine service tokens.
- **Enforcement > Actions**: Response Actions list and editor. The editor
  disables actions that do not fit the chosen trigger or a missing WAF. When
  opened from a detection or an actor, the trigger and score threshold are
  preselected and remain editable.
- **Enforcement > Setup**: WAF integrations with test, zone check, manual IP
  block dialog, clearance token details, edge validator status, workspace plan,
  and managed fingerprint rules.
- **Enforcement > History**: filters, restore button, and undo.
- **Actors**: list with slices and counts. Actor detail shows the cross-IP
  footprint, user agents, recent detections, and a **Respond to actors like
  this** button.
- **Detection dialog**: a **Respond to detections like this** button and copy
  buttons for the keyed IP hash and user agent.

## Limitations

- Klyro keeps WAF changes in a local ledger. It does not push rules or IP blocks
  to AWS WAF or Cloudflare.
- Klyro stores keyed IP hashes, not raw IP addresses. ASN data is not available.
- No email transport is configured; email is recorded in the outbox only.
- Automatic WAF blocking is withheld by design until the scorer calibration gate
  is removed.
- No attestation provider is configured, so the `attested_human` grade refuses
  everyone.
