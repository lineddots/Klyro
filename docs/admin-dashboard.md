# Admin web console

The Klyro backend serves the admin console at `/admin`. It is a static
single-page app made of three files in `server/web`:

- `admin.html` - page shell, login form, navigation, and landmarks.
- `admin.css` - dark Klyro styling.
- `admin.js` - sign-in, routing, API calls, tables, dialogs, and escaping.

The backend reads these files at startup. Every GET under `/admin` that is not
an asset returns `admin.html`, so direct links and refreshes work.

| Route | View |
|---|---|
| `/admin` | Overview |
| `/admin/decoys` | Decoys list, filters, create/edit, actions |
| `/admin/detections` | All detections with source, kind, and score filters |
| `/admin/verified-agents` | Trust report overview |
| `/admin/verified-agents/agents` | Agent counts and proof strength |
| `/admin/verified-agents/handshakes` | Non-browser TLS handshake groups |
| `/admin/verified-agents/detections` | Agent detections with agent and verdict filters |
| `/admin/verified-agents/keys` | Trusted agent keys and key import |
| `/admin/edge` | Edge sensor summary, settings, and recent requests |
| `/admin/bot` | Bot detection summary, detections, and heartbeats |
| `/admin/ai-detections` | AI scrapers, browser plugins, agents, vision AI, LLM referrals, traffic compare, and AI detections |
| `/admin/captcha` | Captcha settings, live preview, setup, actions, and recent verdicts |
| `/admin/enforcement` | Enforcement overview |
| `/admin/enforcement/policy` | Token-enforced routes, allowlist, and machine tokens |
| `/admin/enforcement/actions` | Response Actions list and editor |
| `/admin/enforcement/setup` | WAF integrations, clearance setup, edge validator, and plan |
| `/admin/enforcement/history` | Enforcement change history and restore |
| `/admin/response-actions` | Forwards to `/admin/enforcement/actions` |
| `/admin/actors` | Actors list with slices and counts |
| `/admin/actors/:id` | Actor detail and response shortcut |
| `/admin/settings/custom-domains` | Custom domains and DNS records |
| `/admin/settings/api-keys` | API keys and scope selection |
| `/admin/settings/properties` | Properties |

`/admin/assets/admin.css` and `/admin/assets/admin.js` serve the stylesheet and
script with `Cache-Control: no-cache` and `X-Content-Type-Options: nosniff`.
The page uses the same Content Security Policy as the main site.

## Sign-in and sessions

1. Open `/admin`.
2. Enter a username and password for an account with the `admin` role.
3. When Klyro Captcha protection is on, complete the Klyro Captcha widget in
   the login card first. The card links to `/signup` for a new account.
4. The page calls `POST /api/v1/auth/web/login` with the captcha token.
5. An account without the admin role is refused and stays signed out.
6. On success, the session token is kept in `sessionStorage` for that browser
   tab. Closing the tab ends the stored session token.
7. **Sign out** calls `POST /api/v1/auth/logout` and clears the stored token.

Every data request uses `Authorization: Bearer <admin session token>` against
the admin JSON API. API keys that start with `sk_live_` are different: they
never unlock `/api/v1/admin/*` and cannot sign in to the console.

The console does not store API keys in browser storage. A new API key is shown
once in a dialog, with a copy button, and is not shown again after the dialog
closes.

## Overview

The overview page reads the existing admin endpoints and shows:

- Total, live, endpoint, and link decoy counts.
- Recorded trap accesses across decoys.
- Total detections.
- Verified and total custom domain counts.
- Last 24 hours of verified agent counts, including impersonation warnings and
  a link to impersonation detections.
- Edge sensor requests, blocks, would-block decisions, and impersonations.
- Bot detection counts, last heartbeat, and AI platform referral counts.
- Links to bot detection and AI detections pages.
- The top five decoys by recorded accesses.

## Decoys

The Decoys page lists decoys with filters for status (all, active, inactive),
type (all, honeypot links, API endpoints), sort order (created, accesses,
status), and a short-code search. The list uses 20 items per page.

Each row shows type, URL, state, clearance, configured action, link delivery
coverage, recorded accesses with test/owner counts, creation time, and an
Actions menu.

Actions:

- **Copy URL** copies the decoy URL.
- **Pause** / **Resume** sends `PATCH /api/v1/admin/decoys/:id` with
  `is_active`. Resuming an expired or limit-reached decoy asks for confirmation
  first because resuming clears the listed limits.
- **Edit** opens the decoy dialog with current values.
- **Endpoint metrics** (endpoint decoys only) opens the metrics dialog for that
  decoy.
- **Activity details** opens a dialog with the activity fields, including
  delivery coverage, delivery reporter IDs, rejection tallies, producer lower
  bounds, and access breakdowns.
- **View detections** opens `/admin/detections?decoy_id=<id>`.
- **Delete** asks for confirmation and calls `DELETE /api/v1/admin/decoys/:id`.

The page header also has an **Endpoint metrics** button. Its dialog reads
`GET /api/v1/admin/endpoint-metrics` for all endpoint decoys or one selected
endpoint decoy over 7, 30, or 90 days. It shows request volume, unique IPs,
attacks detected, attack type distribution, and HTTP method usage. Test and
owner visits are excluded.

The **Create decoy** dialog has:

- Decoy type radio cards: **Honeypot link** or **API endpoint**. The type cannot
  be changed after creation.
- Name, hosting (shared domain or a verified custom domain), path, and a live
  URL preview.
- Action on detection: log, block, poison, or redirect.
- Property, used for delivery measurement and API key scopes.
- Endpoint options (shown for API endpoints): allowed HTTP methods, expected
  content type, and capture request bodies.
- Redirect URL when the action is redirect.
- Poison content as JSON when the action is poison. An empty value uses the
  default fake response for the decoy type.
- Click limit, expiry date (midnight in the browser's time zone, converted to a
  UTC ISO timestamp), active checkbox, and description.

The dialog validates required fields and JSON poison content before sending the
request. Server errors show inside the dialog.

## Detections

The Detections page lists records from `GET /api/v1/admin/decoy-detections`
with filters for source (link decoy, endpoint decoy, API sensor reports), kind
(access, test, owner, sensor), minimum unified score, and an optional
`decoy_id` link from the Decoys page. Choose Kind: Test, or keep All kinds, to
see setup-check test detections.

The list shows time, source, decoy, kind, method, path with signature chips,
hashed client with truncated user agent, unified score, and threat category.
**Details** opens a dialog with:

- Source, kind, decoy, property, method, path, host, arrival, delivery ID.
- Keyed IP hash and user agent.
- Content type, request body size, and whether an Authorization header was
  present (the header value is never stored).
- Attack signatures, attack signature score, unified score, and threat category.
- MITRE ATT&CK tactic, confidence, and techniques.
- Stored request body (first 10 KB, valid UTF-8, control bytes replaced).
- Detection metadata as formatted JSON.
- **Actor history** loaded from `GET /api/v1/admin/decoy-detections/:id/context`:
  non-test detection count, first and last seen time, decoys, sources, methods,
  attack types, and the latest ten detections for the same keyed IP hash.

## Verified agents

The Verified agents page has tabs for Overview, Agents, Handshakes, Detections,
and Keys. A period control switches between 24 hours, 7 days, and 30 days; the
current period and filters stay in the URL query string.

- **Overview** shows claimed, proven, unproven, and forged counts, range
  status, warnings, a link to impersonation detections when forgeries exist,
  and the agent volume ranking.
- **Agents** shows each agent's category, strongest proof, counts, delegated
  flag, and an impersonation-detection button for agents with forged requests.
- **Handshakes** shows whether handshake telemetry is enabled, non-browser
  handshake groups, fingerprints, request counts, distinct address counts, and
  last seen time.
- **Detections** filters by agent and verdict. **Details** opens full request
  evidence including flags, handshake class, reverse DNS host, IP hash, and user
  agent.
- **Keys** lists imported trusted keys and opens an import dialog for:
  - Web Bot Auth Ed25519 public keys (base64url, 32 bytes).
  - Poppy client keys (client ID, P-256 or RSA public JWK).

## Edge sensor

The Edge sensor page shows summary tiles for requests, blocks, would-block
decisions, impersonations, verified crawlers, scripted clients, and active
clearances across the 24-hour window.

The settings form loads `GET /api/v1/admin/edge/config` and saves with
`PUT /api/v1/admin/edge/config`. It edits:

- Enabled state, mode (monitor or enforce), and sample rate (0-100).
- Protected paths and excluded prefixes, one per line.
- Disabled flags with their weights shown.
- Agent exception categories.

The recent requests table shows the latest 100 edge requests with time, keyed
IP hash, method, path, truncated user agent, agent, verdict badge, proof method,
score, action and mode, and flags.

## Bot detection

The Bot detection page shows detections in the last 24 hours and 7 days, total
detections, heartbeat counts, last heartbeat time, AI platform referral counts,
the latest 100 detections, and the latest 100 heartbeats. The Signals dialog
shows the stored signals object for one detection.

## AI detections

The AI detections page at `/admin/ai-detections` has tabs for Overview, AI
scrapers, Browser plugins, AI agents, Vision AI, LLM referrals, Traffic
compare, and Detections. The current tab and period (`24h`, `7d`, `30d`, or
`90d`) stay in the URL query string.

- **Overview** shows the seven AI detection categories with counts, methods,
  and examples, plus AI crawls, referral counts, likely estimates, and the
  crawl-to-referral ratio.
- **AI scrapers** shows the registry with base score, confidence, User-Agent
  pattern, observed requests, proven/unproven/forged counts, and top crawled
  pages.
- **Browser plugins** shows plugin flags with points and detections, diagnostic
  observations for wrapped fetch and wrapped XHR, legacy aliases, and detection
  methods.
- **AI agents** lists supported named agent marks, detections by agent, no-point
  tools, and recent named-agent detections.
- **Vision AI** shows ghost click, instant click, no pre-movement, and form
  analysis counts, suspicious field reasons, recent detections, and the score
  weights.
- **LLM referrals** shows counted referrals and likely estimates separately,
  platforms, per-day counts, top landing pages, and tracked domains.
- **Traffic compare** shows AI crawls, referral visits, crawl-to-referral
  ratio, and per-operator rows with likely estimates separate from totals.
- **Detections** filters by source, automation, AI scraper name, agent, and
  agent impersonation. **Details** opens `score_components`, `metadata`, and
  `signals`.

See [AI detections](ai-detections.md) for flags, scores, fields, and API
filters.

## Enforcement

The Enforcement page at `/admin/enforcement` has tabs for Overview, Policy,
Actions, Setup, and History. The old query links are forwarded: `?tab=rules`
goes to Policy, `?tab=activity` to Overview, `?tab=integrations` to Setup, and
`?tab=approval` to Actions.

- **Overview** sets Monitor or Enforce mode, shows tiles, readiness checks,
  Cloudflare status, composite signatures, and the decision queue.
- **Policy** adds, changes, and deletes token-enforced routes with a minimum
  trust grade, lists unscoped paths, edits the verified crawler allowlist, and
  creates or revokes machine service tokens. New tokens are shown once.
- **Actions** lists Response Actions, toggles them, deletes them, and opens the
  editor. The editor disables actions that do not fit the chosen trigger or a
  missing WAF. The webhook signing secret is shown once after save.
- **Setup** adds, edits, tests, and removes AWS WAF or Cloudflare integrations,
  runs the Cloudflare zone check, blocks or removes manual IP addresses, shows
  clearance token details and edge validator status, and changes the workspace
  plan.
- **History** filters changes by kind and period and restores a stored policy
  snapshot. Restore can be undone from the new history entry.

The Actors page at `/admin/actors` lists actors with slices for all, returning,
rotating, ready, and armed. The actor detail page shows the cross-IP footprint,
user agents, recent detections, and a **Respond to actors like this** button.
The detection dialog has a **Respond to detections like this** button that
opens the action editor with the trigger and score threshold preselected.

See [Response actions and enforcement](response-actions.md) for rules, limits,
and API routes.

## Captcha

The Captcha page at `/admin/captcha` manages Klyro Captcha. The banner shows
whether captcha is enabled, the mode, and which browser forms are protected.
Tiles show verifications, passed and blocked counts, pass rate, average score,
and redeemed tokens.

- **Settings** saves `enabled`, `mode` (checkbox or invisible), `protectSignup`,
  `protectLogin`, `siteKey`, `difficulty` (2-6), `minAgeMs` (0-15000), and
  `threshold` (0.05-0.95) with `PUT /api/v1/admin/captcha`.
- **Live preview** renders the widget with the current site key and the
  `preview` action, then shows the score or failure reason.
- **Setup** lists the endpoints, shows the verify secret with a Copy button,
  rotates the verify secret, and shows examples for embedding the widget and
  verifying a token.
- **Actions** lists recent actions with pass counts.
- **Recent verdicts** lists the latest checks with time, action, mode, score,
  result, reasons, and truncated keyed address hash.

See [Klyro Captcha](captcha.md) for the widget API, endpoints, scoring, and
limits.

## Custom domains

The Custom domains page lists domains with status, record type, DNS records,
creation and verification times, and actions:

- **Add custom domain** creates a pending domain and then opens a dialog with
  copy buttons for the CNAME/A and `_klyro.<domain>` TXT records.
- **DNS records** shows those records again.
- **Verify** opens a dialog with the TXT record value and an input for the TXT
  value. Klyro checks the entered value against the domain token; it does not
  resolve DNS or issue certificates.
- **Delete** asks for confirmation. Decoys on the deleted domain are no longer
  served there.

## API keys

The API keys page lists keys with name, Expired or Revoked status, prefix,
scope chips, property, last-used time, creation time, expiry time, and a Revoke
action. The full key is never listed.

The **Create API key** dialog has:

- Name and optional property.
- Scope checkboxes for all supported scopes. `detections:read` and
  `detections:write` are checked by default.
- Expiration options: never, 30, 90, 180, or 365 days.

`decoy-delivery:write` and `automation:read` require a property. After creation,
a dialog shows the full `sk_live_...` key once with a **Copy key** button and a
warning that it cannot be shown again. **Revoke** asks for confirmation and
calls `DELETE /api/v1/admin/api-keys/:id`. See [API keys](api-keys.md) for scope
details and endpoints.

## Properties

The Properties page lists properties and creates them with
`POST /api/v1/admin/properties`. Properties group decoys, receipt keys, and
automation keys.

## Safety and escaping

- All dynamic text is rendered through `esc()` or `textContent` before it goes
  into HTML. Names, paths, user agents, headers, bodies, metadata, and API
  errors are treated as untrusted.
- The page does not use `innerHTML` with unescaped API values.
- The Content Security Policy allows scripts only from the same origin. The
  only inline styles allowed are small static layout helpers; no user data is
  placed in style attributes.
- The admin page sends no credentials to third-party origins. It loads no
  external fonts, scripts, or images.

## Accessibility notes

The console is built with these practices:

- A skip link to the main content and landmark elements (`header`, `nav`,
  `main`).
- Visible `:focus-visible` outlines and keyboard-operable buttons, links,
  menus, and dialogs.
- Native `<dialog>` elements with `showModal()`, an accessible title, labelled
  close buttons, Escape to close, and a return to the page after closing.
- Labeled form controls, hints tied to fields, and `role="alert"` error
  messages inside dialogs and forms.
- Table captions for assistive technology and column headers with `scope="col"`.
- Text plus color for states: badges include words such as Live, Paused,
  Expired, Verified, Pending, Revoked, and Impersonation.
- A status toast with `role="status"` and `aria-live="polite"`.
- A layout that collapses to a horizontal navigation strip on narrow screens
  and honors `prefers-reduced-motion`.

The console has not been audited with a full screen-reader or keyboard-only
test pass. Report gaps through the accessibility issue template described in
[ACCESSIBILITY.md](../ACCESSIBILITY.md).
