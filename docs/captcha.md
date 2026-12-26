# Klyro Captcha and browser accounts

Klyro Captcha is Klyro's own browser check. It runs inside the Klyro backend
and ships with the website. It uses no cookies, no third-party scripts, and no
external network calls. The widget and the C++ scoring code live in this
repository.

The same feature adds account pages to the website:

- `/login` signs in with username and password.
- `/signup` creates an account, signs in, and shows the account view.
- The signed-in view shows username, display name, role, join date, a link to
  `/admin` for admin accounts, and a sign-out button.
- The session is stored in `localStorage` under `klyro_session`.
- The main page navigation shows **Sign in**, or the display name after sign-in.

Browser forms use `POST /api/v1/auth/web/login` and
`POST /api/v1/auth/web/signup`. When captcha is enabled and the matching
protection switch is on, these two routes require a valid token for the
`login` or `signup` action. The desktop client routes `POST /api/v1/auth/login`
and `POST /api/v1/auth/signup` are unchanged.

The admin sign-in card also uses `POST /api/v1/auth/web/login` and shows the
widget when captcha is enabled. The login card links to `/signup`.

## Widget

The server hosts the widget at `/klyro-captcha.js`. The global name is
`KlyroCaptcha`.

```html
<script src="https://your-klyro-host/klyro-captcha.js"></script>
<form>
  <div id="captcha"></div>
  <button type="submit">Sign in</button>
</form>
<script>
  KlyroCaptcha.configure({ serverUrl: "https://your-klyro-host" });
  const widgetId = KlyroCaptcha.render("captcha", {
    siteKey: "klyro-web",
    action: "login",
    callback: (token, result) => console.log(token, result.score),
  });
</script>
```

The widget runs on the same origin by default, so `configure` is optional
when the script is served by the same Klyro backend.

### Auto-render

Elements with `data-klyro-captcha` render a widget when the script loads.
The attribute value is the site key, or use `data-site-key`. Optional
attributes are `data-action`, `data-lang`, and `data-theme`.

```html
<div data-klyro-captcha="klyro-web" data-action="signup"></div>
```

### Hidden field

When the container is inside a `<form>`, the widget adds a hidden input named
`klyro_captcha_token` and fills it after verification. Change the name with
`responseFieldName`, or set `responseField: false` to manage the token
yourself. If the form already has an input with that name, the widget does not
add another one.

### Options

| Option | Meaning |
|---|---|
| `siteKey` | Site key from the admin page or `GET /api/v1/captcha/config`. |
| `action` | Action bound into the token. Use `login` or `signup` for web auth. |
| `cdata` | Optional text (up to 256 characters) signed into the token and returned by verify. |
| `lang` | Language code. Falls back to `data-lang`, `KlyroCaptcha.lang`, `<html lang>`, then the browser language. |
| `theme` | `dark` (default) or `light`. |
| `callback` | Called as `callback(token, result)` after a pass. |
| `onError` | Called with the failed result. |
| `strings` | Override any of `label`, `verifying`, `verified`, `failed`, or `retry`. |
| `responseField` | Boolean. Default `true`. |
| `responseFieldName` | Hidden field name. Default `klyro_captcha_token`. |

### Global API

| Call | Result |
|---|---|
| `KlyroCaptcha.configure(options)` | Sets defaults such as `serverUrl`, `siteKey`, `lang`, and `theme`. |
| `KlyroCaptcha.render(target, options)` | Renders a checkbox widget. `target` is an element or an element ID. Returns the widget ID. |
| `KlyroCaptcha.getResponse(target)` | Returns the current token, or `""`. `target` is a widget ID, container ID, element, or widget ID. |
| `KlyroCaptcha.reset(target)` | Returns a widget to its first state and clears the token. |
| `KlyroCaptcha.destroy(target)` | Removes the widget, its listeners, its timers, and its hidden input. |
| `KlyroCaptcha.execute(siteKey, { action, cdata })` | Runs an invisible check and resolves to the server result. |
| `KlyroCaptcha.invisible({ siteKey, action, callback })` | Returns a session object with `execute({ action, cdata })` and `destroy()`. |
| `KlyroCaptcha.languages()` | Returns the 36 supported language codes. |
| `KlyroCaptcha.version` | Widget version string. |

Checkbox mode shows a Klyro card with an accessible checkbox button. A click
starts the check. Invisible mode shows a short note and runs when your code
calls `execute()` or when the auth page submits the form. `GET
/api/v1/captcha/config` returns `mode` so pages know which flow to use.

### Languages

The widget ships: `ar bg bn ca cs da de el en es fa fi fr he hi hu id it ja ko
ms nb nl pl pt pt-BR ro ru sk sv th tr uk vi zh-CN zh-TW`. Arabic, Hebrew, and
Persian use right-to-left layout. Region codes fall back to their base
language. `pt-BR`, `zh-CN`, and `zh-TW` have their own entries.

### Accessibility

The checkbox is a native button with `role="checkbox"`, `aria-checked`, and
`aria-busy`. It works with Enter and Space. Status text uses `role="alert"`
and visible labels, not color alone. Focus uses a visible outline. The card
is at least 64 pixels high. Reduced-motion mode removes transitions and slows
the spinner. There is no image or audio puzzle to fail.

## How a check works

1. The page fetches `GET /api/v1/captcha/challenge?siteKey=<key>`. The server
   stores a challenge for 5 minutes and returns `challengeId`, `prefix`,
   `difficulty`, `minAgeMs`, `expiresAt`, `nonce`, and `sig`.
2. The widget collects local signals: pointer movement and tremor, click
   timing and trust, typing cadence, paste events, script-written inputs,
   scroll and touch counts, page visibility and focus, user agent, platform,
   languages, plugins, screen size, time zone, touch points, automation
   globals, `navigator.webdriver`, and canvas stability. It sends no raw IP
   address and no form field values.
3. The widget serializes the signals to `signalsJson`, computes
   `SHA-256(signalsJson)`, and searches for a numeric nonce where
   `SHA-256(prefix + ":" + signalsHash + ":" + nonce)` starts with
   `difficulty` zero hex digits.
4. The widget waits until `minAgeMs` has passed since it received the
   challenge, then posts `signals`, `signalsJson`, `powSolution`, and
   `powTiming` to `POST /api/v1/captcha/verify` or `/api/v1/captcha/score`.
5. The server checks the challenge binding and proof of work, scores the
   signals, records a verdict, and issues a token when the checks pass.

The default cost is difficulty `4` (about 65,536 hashes on average) and a
`1200` ms minimum wait. The challenge prefix, difficulty, minimum wait, and
expiry are all signed into the challenge. The nonce in `meta.challengeNonce`
must match the stored challenge. `signalsHash` must match the exact
`signalsJson` string, so signals cannot be swapped after the work is solved.

## Preconditions for a token

A token is issued only when every condition below holds:

- The challenge exists, is unused, and is not expired.
- The site key matches the challenge and the current setting.
- The keyed address hash matches the challenge.
- `signals.meta.challengeNonce` matches the challenge nonce.
- The submitted hash matches the recomputed hash and has the required zero
  prefix.
- At least `minAgeMs` has passed on the server since the challenge was made.
- The signals score is below the block threshold (default `0.5`).

A proof-of-work failure raises the reported score to at least `0.9`, so a
caller that bands on score sees the same result as the gate. A challenge is
marked used after a valid proof-of-work submission, even when the score
blocks. A challenge submitted too early stays unused so the caller can wait
and retry.

## Signals and scoring

Each flag adds its weight to the score. The score is clamped to `0` through
`1`. The verdict passes when there is no proof-of-work failure and the score
is below the threshold.

| Flag | Weight | What it detects |
|---|---|---|
| `automated_user_agent` | 0.50 | Headless or scripted user agents such as HeadlessChrome, Selenium, Puppeteer, Playwright, curl, Python, or Go HTTP clients |
| `webdriver` | 0.50 | `navigator.webdriver` is true |
| `automation_globals` | 0.55 | Known debugger, Playwright, Selenium, Phantom, Nightmare, or `cdc_` globals |
| `cdp_attached` | 0.40 | Signals report an attached debugging protocol |
| `platform_mismatch` | 0.15 | User agent and `navigator.platform` disagree |
| `no_languages` | 0.20 | Browser reports no languages |
| `no_plugins` | 0.08 | Browser reports zero plugins |
| `unstable_canvas` | 0.08 | Two identical canvas draws return different data |
| `unusual_screen` | 0.20 | Screen is smaller than 320 by 240 |
| `synthetic_click` | 0.45 | A click event has `isTrusted: false` |
| `linear_pointer` | 0.20 | Long pointer path with straightness above 0.995 |
| `no_pointer_tremor` | 0.15 | Long pointer path with no direction change |
| `impossible_pointer_speed` | 0.15 | Pointer speed above 15,000 pixels per second |
| `instant_click` | 0.10 | Pointer press released in under 10 ms |
| `impossible_typing` | 0.25 | Two key presses less than 12 ms apart |
| `programmatic_input` | 0.40 | Input or key event with `isTrusted: false` |
| `no_interaction` | 0.15 | No pointer, key, touch, or click activity in under 1.5 seconds |
| `suspicious_reputation` | 0.15 or 0.30 | Three or more (five or more) failed checks from the same keyed address in 10 minutes |
| Proof-of-work reason | 0.90 | Any failed precondition. The score floor is 0.9. |

The response `reasons` array lists each flag with `id`, `category`, `weight`,
and `reason`. Categories are `proof_of_work`, `automation`, `environment`,
`behavior`, `input`, and `reputation`.

`recommendation` is `allow` when the check passes. On failure it is `deny` at
a score of `0.8` or more, otherwise `challenge`.

## Public API

### GET /api/v1/captcha/config

Returns the browser-safe settings:

```json
{
  "enabled": true,
  "mode": "checkbox",
  "siteKey": "klyro-web",
  "loginEnabled": true,
  "signupEnabled": true,
  "scriptUrl": "/klyro-captcha.js",
  "widget": "KlyroCaptcha",
  "responseField": "klyro_captcha_token",
  "header": "X-Klyro-Captcha-Token"
}
```

### GET /api/v1/captcha/challenge

Query: `siteKey` (optional, must match the setting when given).

Response:

```json
{
  "protocolVersion": 1,
  "challengeId": "32 hex characters",
  "prefix": "challengeId:timestampMs:difficulty",
  "difficulty": 4,
  "expiresAt": 1703357100000,
  "nonce": "32 hex characters",
  "minAgeMs": 1200,
  "sig": "64 hex characters"
}
```

Challenges are kept in memory, expire after 5 minutes, and are capped at
20,000. `GET /api/v1/captcha/challenge` allows 60 requests per minute per
address and returns `429` when exceeded.

### POST /api/v1/captcha/verify and POST /api/v1/captcha/score

`/verify` is checkbox mode (`mode: "checkbox"`). `/score` is invisible mode
(`mode: "invisible"`). Both accept:

```json
{
  "siteKey": "klyro-web",
  "action": "login",
  "cdata": "",
  "signals": { "...": "signals object" },
  "signalsJson": "{...}",
  "powSolution": {
    "challengeId": "...",
    "nonce": 68455,
    "hash": "0000...",
    "signalsHash": "..."
  },
  "powTiming": { "duration": 230, "iterations": 41000, "difficulty": 4 }
}
```

`signalsJson` must be the exact string whose SHA-256 value is
`powSolution.signalsHash`. The server scores the parsed `signalsJson`, not the
separate `signals` copy. A request without `signalsJson` is refused with
`signals_required`. `action` is up to 64 characters from letters, numbers,
`_`, `-`, `.`, and `:`. `cdata` is up to 256 characters.

Pass response (`200`):

```json
{
  "success": true,
  "score": 0.0,
  "action": "login",
  "hostname": "example.com",
  "mode": "checkbox",
  "reason": "ok",
  "recommendation": "allow",
  "reasons": [],
  "token": "klyro_ct.<payload>.<signature>",
  "expiresAt": 1703357100000
}
```

Fail response (`200`):

```json
{
  "success": false,
  "score": 0.9,
  "action": "login",
  "hostname": "example.com",
  "mode": "checkbox",
  "reason": "pow_not_satisfied",
  "recommendation": "deny",
  "reasons": [
    { "id": "pow_not_satisfied", "category": "proof_of_work", "weight": 0.9, "reason": "Proof of work was not satisfied" }
  ]
}
```

Failure reasons: `signals_required`, `signals_mismatch`,
`challenge_not_found`, `challenge_expired`, `challenge_already_used`,
`challenge_nonce_mismatch`, `site_key_mismatch`,
`challenge_network_mismatch`, `challenge_too_new`, `pow_not_satisfied`, and
`score_too_high`. Unknown site keys and bad actions return `400`.

### Tokens

Tokens are opaque strings with the form `klyro_ct.<base64url payload>.<base64url
signature>`. The signature is HMAC-SHA256 with the server's signing secret over
the encoded payload. The payload stores a token ID, site key, hostname,
action, score, `cdata`, a keyed address hash, issue time, and expiry time. The
token lasts 5 minutes and works once. A token is bound to the site key, action,
host, and keyed IP hash. Redemption with a different address, host, or action
fails. The signing secret stays in the database and is never returned by an
admin endpoint.

### POST /api/v1/captcha/token/verify

Request:

```json
{
  "token": "klyro_ct....",
  "secret": "the verify secret",
  "remoteip": "203.0.113.10"
}
```

`secret` is required. A missing or wrong secret returns `401` with
`{"valid": false, "reason": "invalid_secret"}`. `remoteip` is optional. When
given, the token must have been issued to that address. The caller's socket
address is never used for this check.

Response:

```json
{
  "valid": true,
  "site_key": "klyro-web",
  "score": 0.0,
  "timestamp": 1703356800,
  "hostname": "example.com",
  "action": "login",
  "cdata": ""
}
```

Invalid tokens return `200` with `{"valid": false, "reason": "..."}`. Reasons
are `invalid_token`, `invalid_signature`, `expired`, `token_already_used`,
`ip_mismatch`, `action_mismatch`, and `hostname_mismatch`.

### POST /api/v1/captcha/siteverify

Accepts JSON or `application/x-www-form-urlencoded` bodies:

| Field | Required | Meaning |
|---|---|---|
| `secret` | yes | The verify secret. |
| `response` | yes | The token from the widget. |
| `remoteip` | no | Visitor address to match against the token binding. |
| `idempotency_key` | no | Retries with the same key return the first result instead of failing the single-use check. |

Success response (`200`):

```json
{
  "success": true,
  "challenge_ts": "2026-08-19T17:12:35.000Z",
  "hostname": "example.com",
  "action": "login",
  "cdata": "",
  "error-codes": [],
  "score": 0.0
}
```

Failure responses use `error-codes`: `missing-input-secret`,
`invalid-input-secret`, `missing-input-response`, `invalid-input-response`,
`bad-request`, and `timeout-or-duplicate`. Check `hostname` and `action` in
your backend when a token can come from more than one page or action.

## Web auth integration

`POST /api/v1/auth/web/signup` accepts `username`, `password`, optional
`displayName`, and a captcha token. `POST /api/v1/auth/web/login` accepts
`username`, `password`, and a captcha token. The token may be sent as
`captchaToken` or `klyro_captcha_token` in the JSON body, or in the
`X-Klyro-Captcha-Token` header.

Success responses match the normal login response and include the user fields
and a session `token`. Web sign-up returns `201`; web login returns `200`.

When protection applies, a missing token returns `403` with
`{"error": "captcha_required"}`. A bad token returns `403` with
`{"error": "captcha_failed", "message": "...", "reason": "..."}`. Reasons
match the token verify reasons, so a login form cannot spend a token minted for
sign-up and a token cannot be replayed.

The web sign-up route shares the existing sign-up rate limit (5 attempts per
address per hour). The web login route shares the existing login limit (10
attempts per minute). Both routes return the same validation errors as the
desktop routes.

## Admin settings

`GET /api/v1/admin/captcha` requires an admin session. It returns the current
settings, setup details including the verify secret, stats, recent action
counts, and the latest 25 verdicts. `GET /api/v1/admin/captcha/verdicts?limit=`
returns up to 200 verdicts.

`PUT`, `POST`, or `PATCH /api/v1/admin/captcha` accepts a partial object:

| Field | Default | Limits |
|---|---|---|
| `enabled` | `true` | Boolean |
| `mode` | `"checkbox"` | `checkbox` or `invisible` |
| `protectSignup` | `true` | Boolean |
| `protectLogin` | `true` | Boolean |
| `difficulty` | `4` | Integer 2 through 6 |
| `minAgeMs` | `1200` | Integer 0 through 15000 |
| `threshold` | `0.5` | Number 0.05 through 0.95 |
| `siteKey` | `"klyro-web"` | 3 to 64 lowercase letters, numbers, `-`, `_`, or `.` |

Unknown fields and out-of-range values return `400`. Settings updates are
audited.

`POST /api/v1/admin/captcha/rotate-secret` generates a new 48-character verify
secret. Existing signed tokens stay valid until they expire. Backends that use
the old verify secret get `401` after a rotation. The admin console shows this
under `/admin/captcha`, with a live preview widget, setup examples, action
counts, and recent verdicts.

## Data and limits

- The signing secret (32 random bytes) and verify secret (24 random bytes) are
  generated when migration `0018_captcha.sql` runs.
- Challenges and idempotent siteverify responses live in server memory.
  A restart drops unsolved challenges and cached idempotent replies.
- `captcha_verdicts` stores action, mode, score, pass/fail, reason, flag list,
  a keyed address hash, and time. It keeps the newest 2,500 rows. Raw IP
  addresses, form values, and signal objects are not stored in this table.
- `captcha_used_tokens` stores token IDs for one hour so a used token cannot
  be replayed, including after a restart.
- The keyed address hash uses HMAC-SHA256 with the signing secret over
  `captcha-ip:<address>`. It matches only on the same server secret.
- The IP binding uses the request socket address, the same source as the rest
  of the backend. Forwarded address headers are not trusted by this feature.
- The widget has no CDN or remote asset. It sends no data to another origin.
- The captcha protects browser password sign-in and sign-up. The desktop client
  routes and API key routes are not gated by it. Rate limits and bot detection
  still apply to those routes.
- The server does not read TLS fingerprints (JA4/JA3) for captcha scoring and
  does not fetch agent directories.
- A single backend process owns the challenge store. Run one backend process
  per database when you rely on unsolved challenges.
