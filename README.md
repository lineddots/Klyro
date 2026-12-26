# Klyro

A C++26 Roblox-style platform with a REST backend and an OpenGL desktop client.

## Features

- User registration and secure token-based login
- User profiles and admin roles
- Game creation, discovery, visits, and server assignment
- Shared server-backed game rooms with live multiplayer avatar presence
- Asset moderation, inventory, purchasing, and balances
- Friend requests and friendships
- Groups and membership
- Direct/group chat messages
- Moderation reports and admin resolution
- Admin-reviewed anti-cheat event reports with auditable warnings, chat/game restrictions, and bans
- C++20 REST API with a Linux Docker deployment and SQLite persistence
- SQLite persistence
- OpenGL 3D desktop client with first-person controls
- Integrated Studio editor for scene parts, transforms, local/cloud projects, and play-testing
- KlyroScript, a bounded Lua-inspired language for building and changing scene parts
- Roblox-style Klyro homepage with navigation, sidebar, recommended game cards, search, genre filter, Popular/New/Top rated sorting, and click-to-launch games
- Five-point game ratings, favorites, and report buttons on dashboard game rows, plus player and game reports for moderator review
- Interactive desktop pages for messaging, friends, avatar colors, inventory and groups
- Account system with login, signup, logout, profile, inventory, friends, groups, messages, economy, and game discovery API support
- Coin economy: play rewards, a seeded Marketplace catalog with coin prices, and per-game passes that unlock speed and jump perks
- Crash log upload: reports from a crash or error are sent on the next start, and admins can list them
- Klyro-owned browser bot detection: two-phase checks for automation, headless browsers, AI crawlers and extensions, behavior, fingerprints, and honeypot fields, plus a heartbeat and LLM referral counts
- Klyro-owned AI detections: a server-side AI scraper registry with category scores and confidence, named AI browser plugin flags, AI agent name marks, Vision AI click and form analysis, LLM referral attribution with likely referral estimates, AI traffic comparison, and `/admin/ai-detections` reports
- Klyro-owned response actions and enforcement: rotating-actor, high-risk, and any-detection triggers; WAF block, signed webhook, and email actions; withheld automatic blocks; Monitor/Enforce modes; Cloudflare composite signatures; actors, clearance policy, machine tokens, WAF integration ledger, history restore, and `/admin/enforcement` pages
- Klyro-owned edge sensor: a first-party request filter in front of the website routes that reports search and AI crawlers, scripted HTTP clients, and forged crawler identities, with forward-confirmed reverse DNS checks, a 60-second config cache, sample rate and excluded path controls, and optional Monitor/Enforce clearance on protected paths
- Klyro-owned verified agents: Web Bot Auth Ed25519 signatures, Personal Agent Protocol delegated sessions, published IP ranges with reverse DNS, forged-proof scoring, category-based enforcement exceptions, and a trust report API with overview, per-agent counts, handshakes, and filtered detections across 24h, 7d, and 30d windows
- Klyro-owned decoys: hidden honeypot links and API endpoint decoys on a shared decoy domain or verified custom domains, four trigger actions (log, block, poison, redirect), per-method access rules, request-body capture with attack signatures and MITRE ATT&CK hints, click limits and expiry dates, retained decoy detections, activity counts, authenticated delivery receipts with producer checkpoints, and access breakdowns by arrival source
- Klyro-owned admin web console at `/admin`: admin sign-in, overview, decoy create/edit/pause/resume/copy/delete, detections with body, signature, score, and MITRE details, custom domains with DNS records and verification, API keys and properties, the verified agent trust report with key import, edge sensor settings and requests, bot detection views, AI detections reports, captcha settings and preview, and enforcement and actor views
- Klyro-owned browser accounts: `/login` and `/signup` pages with sign-in, account creation, a signed-in account view, sign-out, and navigation links; the desktop sign-in endpoints stay unchanged
- Klyro-owned Klyro Captcha: a C++ proof-of-work and browser-signal challenge server with a 36-language widget, checkbox and invisible modes, HMAC-SHA256 single-use tokens bound to site key, host, action, and keyed address, token verify and siteverify endpoints, and `/admin/captcha` settings, stats, live preview, and secret rotation
- Scoped Klyro API keys with `detections:read`, `detections:write`, `domains:read`, `domains:write`, `decoy-delivery:write`, and `automation:read`: optional or required property binding, one-time key reveal, expiry, revocation, last-used tracking, key validation, and key-authenticated detection reads, sensor submission, custom domain management, and an Automation Read API
- Windows sign-in sessions are encrypted with DPAPI and restored on the next launch
- Calibri-compatible Carlito UI font bundled with the desktop client
- Windows builds launch directly into the GUI without a command prompt window
- Windows artifacts include a portable folder and a native, self-contained `Klyro-Setup.exe` installer
- Installed Windows clients check GitHub Releases at startup and show a branded progress window while downloading updates
- Pull requests build the Windows client; semantic releases reuse that build workflow to produce Windows release assets without a duplicate push-triggered build
- CMake builds for the backend and Windows client

## Build

### Backend

The backend is a C++20 service using SQLite, OpenSSL, cpp-httplib, and nlohmann-json.
The Docker image applies the SQL migrations on startup and stores the database and
uploaded assets under `/data`.

```bash
docker compose -f server/compose.yaml pull
docker compose -f server/compose.yaml up -d
curl http://127.0.0.1:8080/health
```

For a direct CMake build, install CMake, a C++20 compiler, pkg-config, SQLite3,
OpenSSL, cpp-httplib, and nlohmann-json, then run:

```bash
cmake -S server -B build/server -DCMAKE_BUILD_TYPE=Release
cmake --build build/server --parallel
./build/server/klyro-backend --host 0.0.0.0 --port 8080 \
  --database data/klyro.sqlite --migrations server/migrations \
  --asset-directory data/assets --web-directory server/web
```

In production, terminate TLS at a reverse proxy and set `PUBLIC_BASE_URL` to
the public HTTPS origin. Set `DEVICE_ID_HMAC_SECRET` to a private random value
of 32-4096 characters for opt-in device reports. Do not expose the container's
plain HTTP port directly to the public internet.

### Windows client

The client fetches its API origin from [`server-url.txt`](server-url.txt) over
HTTPS from the repository's `main` branch at startup. It currently points to
the Klyro Railway site. For local development, set `KLYRO_API_URL` to override
the GitHub-hosted value:

```powershell
$env:KLYRO_API_URL="http://127.0.0.1:8080"
.\build\client\klyro-client.exe
```

64-bit MSVC builds include the bundled UltimateAntiCheat library. Other
client toolchains omit it. Windows build output includes the UAC source, license,
and bundled detection lists alongside the executable.

While a game launches, the dashboard shows whether it is loading a Studio project,
joining the game server, or starting anti-cheat protection. If a stage takes longer
than 30 seconds, the status warns that launch remains blocked; protected games do
not start until anti-cheat initialization succeeds.

Install CMake, Visual C++, and vcpkg. With vcpkg as an environment-wide toolchain:

```powershell
vcpkg install glfw3:x64-windows-static glm:x64-windows-static cgltf:x64-windows-static stb:x64-windows-static 'cpp-httplib[openssl,brotli]:x64-windows-static' nlohmann-json:x64-windows-static openssl:x64-windows-static
cmake -S client -B build/client `
  -G "NMake Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static `
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded `
  -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build/client --config Release
.\build\client\klyro-client.exe
```

The Windows CMake build also produces `build/client/Klyro-Setup.exe`, a native Klyro installer that embeds the client and its assets. It offers a selectable install location, optional shortcuts, per-user installation, and an uninstall entry without an external installer framework.

The client loads assets from `client/assets`. Create that directory and add the expected `Shaders`, `Models`, and `Textures` folders when running custom assets.

## Conventional Commits and semantic releases

The repository includes a dependency-free custom GitHub Action at
`.github/actions/conventional-release`. It has three modes: `validate-pr`
checks every commit through GitHub's API, `prepare-release` analyses commits
since the latest reachable version tag, and `publish-release` creates the tag
and GitHub Release with notes generated from the trusted checked-out history.
The semantic-release workflow uploads the two expected Windows artifacts using
the GitHub CLI. It does not use
semantic-release, release-please, or another release automation package.

Commit headers use `type(scope)!: description`; the scope and breaking marker
are optional unless configured otherwise. For example:

```text
feat: add user authentication
fix(api): resolve timeout
feat(ui)!: redesign the dashboard API
docs: update installation instructions
```

Default allowed types are `feat`, `fix`, `docs`, `style`, `refactor`, `perf`,
`test`, `build`, `ci`, `chore`, and `revert`. `feat` creates a minor release,
`fix` and `perf` create patch releases, and a `!` marker or `BREAKING CHANGE:`
footer creates a major release. The highest bump in the release range wins.
Documentation, chores, tests, refactors, and CI-only changes do not trigger a
release or appear in release notes by default. The `initial-version` is the
baseline before the first automated release; the first release increments that
baseline according to its commits.

`Validate Conventional Commits` runs for opened, synchronized, reopened, and
ready-for-review pull requests. It checks out the PR's trusted base revision
and reads PR commit metadata through the GitHub API; it does not check out or
execute PR code. Invalid headers fail the check with the commit hash,
offending header, and correction guidance. Merge commits are excluded from
validation; each individual commit must still use an allowed header.
In **Settings > Rules > Rulesets**, target the release branch, enable required
status checks, and select the exact `Validate Conventional Commits` check to
prevent merging invalid PRs. The working workflow examples are
`.github/workflows/commit-validation.yml` and
`.github/workflows/semantic-release.yml`.

The `Publish semantic release` workflow runs on pushes to the configured
release branch and skips other branches. By default that branch is `main`; set
the repository Actions variable `RELEASE_BRANCH` to change it. This push-based
trigger avoids requiring the restricted `pull_request_target` event. The
workflow finds the latest reachable `vX.Y.Z` tag, validates the commits since
that tag, calculates the next version, generates dated notes with commit hashes
and associated PR links, builds the Windows client with the new version
embedded, and publishes `Klyro-Setup.exe` and `Klyro-windows-x64.zip`. Release
runs are serialized to avoid concurrent duplicate versions.

To reuse the action from another workflow in this repository, check out a
trusted revision and invoke the relevant mode:

```yaml
name: Validate Conventional Commits

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]

permissions:
  contents: read
  pull-requests: read

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
      - uses: ./.github/actions/conventional-release
        with:
          mode: validate-pr
          token: ${{ github.token }}
          pull-request-number: ${{ github.event.pull_request.number }}
          release-branch: main
          initial-version: 1.0.0
          tag-prefix: v
          allowed-types: feat,fix,docs,style,refactor,perf,test,build,ci,chore,revert
          scopes-required: "false"
          breaking-changes: "true"
          generate-changelog: "true"
          create-release: "true"
```

`validate-pr` requires `pull-request-number`; `prepare-release` requires a
full `target-sha` and a full-history checkout, then exposes only `next-version`
and `release-needed`. `publish-release` requires the target SHA and prepared
version, and generates its release notes directly from the checked-out commit
history instead of passing notes through workflow outputs. Reusable workflows
should upload their own explicit, trusted artifact paths after publication;
the repository workflow uploads `Klyro-Setup.exe` and
`Klyro-windows-x64.zip` and skips assets already present so failed uploads can
be retried safely.
`create-release: "false"` still creates the version tag but does not publish a
GitHub Release. The publish workflow needs `contents: write`; validation needs
only `contents: read` and `pull-requests: read`. Configure repository Actions
permissions to allow the workflow token to create releases, and protect the
release branch with pull requests and the validation check.

## API

| Area | Methods |
|---|---|
| Health/docs | `GET /health`, `GET /api/v1`, `GET /robots.txt`, `GET /sitemap.xml` |
| Authentication | `POST /api/v1/auth/signup`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/logout-all`, `POST /api/v1/auth/change-password` |
| Browser accounts and captcha | `GET /login`, `GET /signup`, `GET /auth.js`, `GET /klyro-captcha.js`, `POST /api/v1/auth/web/signup`, `POST /api/v1/auth/web/login`, `GET /api/v1/captcha/config`, `GET /api/v1/captcha/challenge`, `POST /api/v1/captcha/verify`, `POST /api/v1/captcha/score`, `POST /api/v1/captcha/token/verify`, `POST /api/v1/captcha/siteverify`, `GET/PUT/POST/PATCH /api/v1/admin/captcha`, `GET /api/v1/admin/captcha/verdicts`, `POST /api/v1/admin/captcha/rotate-secret` |
| Users | `GET /api/v1/users`, `GET/PATCH /api/v1/users/:id`, `GET /api/v1/users/me` |
| Games | `GET/POST /api/v1/games`, `GET/PATCH/DELETE /api/v1/games/:id`, `POST /api/v1/games/:id/visit`, `POST /api/v1/games/:id/join`, `POST /api/v1/games/:id/sync`, `POST /api/v1/games/:id/leave` |
| Studio projects | `GET/PUT /api/v1/games/:id/project` |
| Assets | `GET/POST /api/v1/assets`, `POST /api/v1/assets/:id/upload`, `POST /api/v1/assets/:id/purchase`, `GET /assets/:key` |
| Friends | `GET /api/v1/friends`, `GET /api/v1/friends/requests`, `POST /api/v1/friends/:id`, `POST /api/v1/friends/:id/accept` |
| Groups | `GET/POST /api/v1/groups`, `POST /api/v1/groups/:id/join` |
| Messages | `GET/POST /api/v1/messages` |
| Economy | `GET /api/v1/economy`, `POST /api/v1/economy/earn` |
| Game passes | `GET/POST /api/v1/games/:id/passes`, `POST /api/v1/game-passes/:id/purchase` |
| Crash reports | `POST /api/v1/crash-reports`, `GET /api/v1/admin/crash-reports` |
| Bot detection | `POST /api/v1/bot/heartbeat`, `POST /api/v1/bot/detect`, `GET /api/v1/admin/bot/detections`, `GET /api/v1/admin/bot/heartbeats`, `GET /api/v1/admin/bot/summary` |
| AI detections | `GET /api/v1/admin/ai/summary`, `GET /api/v1/admin/ai/scrapers`, `GET /api/v1/admin/ai/referrals`, `GET /api/v1/admin/ai/traffic`, `GET /api/v1/admin/ai/detections` |
| Enforcement and response actions | `GET /api/v1/admin/enforcement`, `GET/PUT/POST/PATCH /api/v1/admin/enforcement/mode`, `PUT /api/v1/admin/enforcement/plan`, `GET /api/v1/admin/enforcement/setup`, `GET /api/v1/admin/enforcement/policy`, `PUT/POST /api/v1/admin/enforcement/policy/allowlist`, `POST /api/v1/admin/enforcement/routes`, `PUT/PATCH/DELETE /api/v1/admin/enforcement/routes/:id`, `POST /api/v1/admin/enforcement/machine-tokens`, `DELETE /api/v1/admin/enforcement/machine-tokens/:id`, `GET /api/v1/admin/enforcement/history`, `POST /api/v1/admin/enforcement/history/:id/restore`, `GET/POST /api/v1/admin/response-actions`, `GET/PUT/PATCH/DELETE /api/v1/admin/response-actions/:id`, `GET /api/v1/admin/response-actions/runs`, `GET/POST /api/v1/admin/waf-integrations`, `PUT/PATCH/DELETE /api/v1/admin/waf-integrations/:id`, `POST /api/v1/admin/waf-integrations/:id/test`, `POST /api/v1/admin/waf-integrations/:id/zone-check`, `GET/POST /api/v1/admin/waf-integrations/:id/blocks`, `GET /api/v1/admin/waf-blocks`, `DELETE /api/v1/admin/waf-blocks/:id`, `GET /api/v1/admin/actors`, `GET /api/v1/admin/actors/:id` |
| Edge sensor | `POST /api/v1/edge/clearance`, `GET/PUT /api/v1/admin/edge/config`, `GET /api/v1/admin/edge/requests`, `GET /api/v1/admin/edge/summary` |
| Verified agents | `GET /api/v1/admin/verified-agents/overview`, `GET /api/v1/admin/verified-agents/agents`, `GET /api/v1/admin/verified-agents/handshakes`, `GET /api/v1/admin/verified-agents/detections`, `GET/POST /api/v1/admin/verified-agents/keys` |
| Admin console | `GET /admin`, `GET /admin/*` (static admin console; signs in through the session API) |
| Decoys (links and endpoints) | `GET/POST /api/v1/admin/decoys`, `GET/PATCH/DELETE /api/v1/admin/decoys/:id`, `GET /api/v1/admin/decoys/:id/detections`, `GET /api/v1/admin/decoy-detections` |
| Endpoint metrics and actor history | `GET /api/v1/admin/endpoint-metrics`, `GET /api/v1/admin/decoy-detections/:id/context` |
| Decoy hosting and measurement | `GET/POST /api/v1/admin/decoy-domains`, `POST /api/v1/admin/decoy-domains/:id/verify`, `DELETE /api/v1/admin/decoy-domains/:id`, `GET/POST /api/v1/admin/properties`, `GET/POST /api/v1/admin/api-keys`, `DELETE /api/v1/admin/api-keys/:id`, `POST /api/v1/decoy-deliveries` |
| Key: custom domains | `GET/POST /api/v1/domains`, `POST /api/v1/domains/:id/verify`, `DELETE /api/v1/domains/:id` (`domains:read`, `domains:write`) |
| Key: detections | `GET /api/v1/detections` (`detections:read`), `POST /api/v1/detect` (`detections:write`), `GET/POST /api/v1/auth/validate-key` |
| Automation Read API | `GET /api/automation/v1/connection`, `GET /api/automation/v1/detections` (`automation:read`, property key) |
| Moderation | `POST /api/v1/reports`, `GET /api/v1/admin/reports`, `POST /api/v1/admin/reports/resolve` |
| Anti-cheat | `POST /api/v1/anticheat/events`, `POST /api/v1/anticheat/device-id`, `GET /api/v1/admin/anticheat/events`, `GET /api/v1/admin/anticheat/devices`, `POST /api/v1/admin/anticheat/events/:id/review` |
| Sanctions | `GET /api/v1/moderation/me`, `GET/POST /api/v1/admin/moderation/actions`, `POST /api/v1/admin/moderation/actions/:id/revoke` |

Anti-cheat event reports are client-submitted and treated as untrusted evidence; they do not
automatically sanction accounts. Admins can review or dismiss reports, then issue warnings,
chat restrictions, game-visit restrictions, or bans. Sanctions can be permanent or set with
`durationHours` (1-8760). Active bans revoke sessions and prevent login; chat/game restrictions
are enforced by their corresponding API endpoints.

Game listings and shared room membership/player presence are stored on the configured
server. Desktop clients exchange position and avatar updates through the room API; the
client still simulates movement and collision, so this is not an authoritative simulation
and does not provide server-verified movement-cheat detection. The Windows client submits
only generic UAC detection codes;
process names, PIDs, addresses, and evidence strings are not sent. The UAC TCP service,
runtime downloads, kernel driver, and administrator requirement remain disabled.

At protected-game launch, the client asks whether to report an optional device identifier.
UAC's identifier consists of the Windows account name and a system-volume serial number.
Only after explicit opt-in is the value sent to the configured API, and the client requires
HTTPS for this request. The server HMACs it with `DEVICE_ID_HMAC_SECRET` and persists only
the keyed hash; admins can view hashes at `GET /api/v1/admin/anticheat/devices`. Declining
still allows detection reports and does not block the game. The choice is kept only until
the client exits.

UAC's runtime prevention techniques activate on the first protected-game launch and
remain in effect until the client exits because the upstream changes cannot be safely
reversed; detection monitoring also remains active until exit. The upstream TLS
callback's thread-start patch remains disabled because it runs before game launch and
relies on an undocumented Windows stack offset.

The C++ server preserves the existing API contracts, including the shared
`join`, `sync`, and `leave` game-room endpoints used for multiplayer presence.
It runs the ordered SQL migrations in `server/migrations` before accepting
requests. Uploaded files live in the persistent `/data/assets` directory.

UltimateAntiCheat by AlSch092 is included under AGPL-3.0 at the pinned revision documented
in [its integration notes](client/ThirdParty/UltimateAntiCheat/KLYRO_INTEGRATION.md).
The upstream source and license are retained in the client tree and included in Windows
build output. Preserve its attribution and license when redistributing; Klyro-specific
client source is available in this repository.

Anti-cheat event request:

```json
{
  "eventType": "suspicious_movement",
  "details": "Optional client-provided context",
  "gameId": 12
}
```

Admin sanctions use `POST /api/v1/admin/moderation/actions` with `targetUserId`, `action`
(`warning`, `chat_restriction`, `game_restriction`, or `ban`), and a required `reason`.
`durationHours` is optional; omit it or set it to `null` for a permanent action.
Review an event with `POST /api/v1/admin/anticheat/events/:id/review` and
`{"status":"confirmed"}` or `{"status":"dismissed"}`. Revoke a sanction with
`POST /api/v1/admin/moderation/actions/:id/revoke`.

Authenticated endpoints require:

```text
Authorization: Bearer <token>
```

Profile updates accept `avatarColor` values `blue`, `purple`, `green`, or `red`.

## Klyro Studio

Open **STUDIO** from the client sidebar to edit a project. The top-down X/Z scene
view supports adding parts, spawn points, and damage hazards; selecting and
dragging objects; and adjusting position, size, Y rotation, and color in
Properties. Ctrl+Z/Y undo and redo scene edits, while Ctrl+C/V copies and pastes
the selected object. Explorer scrolls through the scene objects. Project files are saved under
`Documents/KlyroStudio` as `.klyro.json` files. **PUBLISH** creates or updates a
server-hosted Studio game; **LOAD CLOUD** reloads its saved scene. Use **CREATE
> MY GAMES > EDIT** to open an owned published Studio project.

**PLAY TEST** runs a local preview until the project is published. For a
published project, it saves the current scene and starts a shared multiplayer
room. All players load the same saved scene and run its deterministic startup
script locally; the room service synchronizes player presence and positions,
not scene edits or authoritative physics.

KlyroScript has a deliberately small, non-Turing-complete command set. Scripts
run locally with statement, part-count, output, and input-size limits; they have
no filesystem, network, or operating-system access:

```text
print("Welcome")
part("Platform", 0, 0, 0, 8, 1, 8)
move("Platform", 2, 0, 0)
resize("Platform", 10, 1, 8)
rotate("Platform", 0, 15, 0)
color("Platform", 0.2, 0.7, 0.4)
```

`print` takes one string. `part` takes a name, position (x/y/z), and size
(x/y/z); `move`, `resize`, `rotate`, and `color` take an object name followed by
three numbers. `set` and `add` assign and update numeric variables, which can be
used in numeric arguments; `printVar` prints a variable. `function`, `end`, and
`call` define and run named groups of statements. `spawn` marks an object as a
spawn point, and `hazard` makes it damage players on contact (damage 1–100):

```text
set("width", 8)
part("Platform", 0, 0, 0, width, 1, 8)
hazard("Platform", 25)
function("welcome")
print("Watch your step")
end()
after(3, "welcome")
onTouch("Platform", "welcome")
```

Lines beginning with `--` are comments. Script execution is transactional:
errors leave the project unchanged. Recursion, variable count, and expanded
statement count are bounded. `after(seconds, "function")` schedules a bounded
one-shot callback, and `onTouch("object", "function")` calls a function when the
player first touches that object during a local play test. Event callbacks can
change the local preview scene and print to chat; they do not synchronize
runtime edits to other players.

The client **Settings** page stores camera sensitivity, field of view,
shift-lock preference, and movement/jump/sprint key bindings in the user's
settings directory. These controls are local to the client.

## Linux Docker deployment

The Docker Compose service runs the published native C++ API image and landing
page, applies migrations at startup, and persists the database and uploaded
assets in a named volume. The Railway deployment serves the site at
<https://klyro-production-10d25636.up.railway.app>; its homepage lists public
games through the same-origin API, and `/compare` describes current Roblox and
Klyro features. The service listens on Railway's injected
`PORT` (and falls back to 8080 locally). Set `PUBLIC_BASE_URL` to the Railway
HTTPS origin. The public `server-url.txt` selects the API trusted by desktop
clients, so protect changes to the default branch.

After a successful push to `main`, the C++ backend workflow publishes the image
to GitHub Container Registry as
`ghcr.io/klyrox101010/klyro-backend:latest` and
`ghcr.io/klyrox101010/klyro-backend:sha-<commit>`. Pull the latest image with:

```bash
docker pull ghcr.io/klyrox101010/klyro-backend:latest
```

The Compose service uses this published image. Make the `klyro-backend` package
public in GitHub Packages so the server and its updater can pull it without
registry credentials.

### Automatic updates on Linux

The provided systemd timer checks GHCR every five minutes and updates only the
API service when a new `latest` image is available. The Docker daemon and Compose
plugin must be installed. Clone the repository to `/opt/klyro`, configure the
Compose environment in `/opt/klyro/server/.env`, then install and enable the
timer:

```bash
sudo git clone https://github.com/klyroX101010/Klyro.git /opt/klyro
sudo install -m 0644 /opt/klyro/server/systemd/klyro-update.service /etc/systemd/system/
sudo install -m 0644 /opt/klyro/server/systemd/klyro-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now klyro-update.timer
sudo systemctl start klyro-update.service
systemctl list-timers klyro-update.timer
```

For example, `/opt/klyro/server/.env` can contain:

```dotenv
PUBLIC_BASE_URL=https://api.example.com
DEVICE_ID_HMAC_SECRET=replace-with-a-private-random-secret
KLYRO_PORT=8080
```

Keep `.env` private (`chmod 600`). The timer pulls the image and runs Compose
with `--no-build`; persistent database and uploaded assets remain in the named
volume. Check update logs with `journalctl -u klyro-update.service`.

For optional device identifier reports, provide `DEVICE_ID_HMAC_SECRET` in the
deployment environment (never commit it). The client only submits those reports
when explicitly opted in and the API URL uses HTTPS.

The website loads `/bot-detection.js`, Klyro's own first-party bot detection
script, on `/` and `/compare`. The script runs immediate checks at page load
and behavioral checks after 5 seconds or when the page is left. It scores
evidence from 0 to 100 and sends records at or above the initial (20) or
behavioral (10) threshold to `POST /api/v1/bot/detect`; both phases update one
record per session and page. Detections with wrapped fetch/XHR or modified
observer observations are also sent below the threshold. The immediate checks
cover named AI browser plugin flags (Claude, ChatGPT, Copilot, Gemini,
Perplexity, Monica, Jasper, Writesonic, Merlin, Sider, MaxAI, generic AI
plugins, and AI context menus), zero-point diagnostic observations for wrapped
fetch and wrapped XHR, named AI agent page marks, and modified
`MutationObserver` checks. Behavioral checks add Vision AI click analysis
(ghost clicks, instant clicks, and clicks without prior mouse movement) and
FormAnalyzer points for suspicious fields and DOM manipulation.

A once-per-session heartbeat goes to `POST /api/v1/bot/heartbeat`. It sends the
external referrer origin and the landing path with only the `utm_source`, `ref`,
and `utm_medium` tags. A referer from another site wins over campaign tags. The
server classifies LLM referral platforms without treating the visit as a
detection or changing a score, and stores referral metadata on client and
server detections. A likely referral estimate is kept separate from counted
referrals and ratios. The script sends a browser fingerprint, mouse, click, and
scroll pattern summaries, a keystroke count with no keys or text, form field
content lengths, and hidden honeypot field values. Bot data stays in the Klyro
database, and admins read it through the `/api/v1/admin/bot/*` and
`/api/v1/admin/ai/*` endpoints and the `/admin/ai-detections` page. See
[AI detections](docs/ai-detections.md) for all flags, scores, and filters. Add
this collection to your privacy notice.

The enforcement loop turns detections into actions. Response Actions use a
confirmed rotating actor, a high-risk detection (default threshold 80), or any
detection as the trigger. An action can block the actor at the WAF, block IP
addresses, send an `https://` webhook signed with HMAC-SHA256, or email your
team. Automatic WAF blocks are recorded as withheld until the scorer is
calibrated. In Monitor mode nothing is pushed. In Enforce mode, Cloudflare
composite signatures deploy only for ready rotating actors on a Cloudflare
integration with Bot Management and a dominant network, on a paid plan or
active trial. Admins manage this in `/admin/enforcement` and `/admin/actors`
and through `/api/v1/admin/enforcement`, `/api/v1/admin/response-actions`,
`/api/v1/admin/waf-integrations`, and `/api/v1/admin/actors`. Klyro stores keyed
IP hashes, not raw IP addresses, and keeps WAF changes in its own ledger. See
[Response actions and enforcement](docs/response-actions.md) for triggers,
payloads, policy, history restore, and all limits.

The website has browser account pages at `/login` and `/signup`. They sign in
and sign up through `POST /api/v1/auth/web/login` and
`POST /api/v1/auth/web/signup`, keep the user session in local storage, show
the signed-in account with a sign-out button, and link to `/admin` for admin
accounts. When Klyro Captcha is enabled, those pages and the admin sign-in card
show a Klyro Captcha check. The check issues a signed proof-of-work challenge,
collects browser signals, scores automation, behavior, input, and environment
evidence, and returns a single-use token bound to the site key, host, action,
and keyed IP hash. Admins configure Klyro Captcha in `/admin/captcha` and
through `GET/PUT /api/v1/admin/captcha`. Tokens are verified with
`POST /api/v1/captcha/token/verify` (verify secret required) and
`POST /api/v1/captcha/siteverify`. The desktop sign-in endpoints are not gated.
The captcha stores keyed IP hashes and verdict summaries, not raw addresses or
form values. See [Klyro Captcha](docs/captcha.md) for the widget API, endpoints,
scoring weights, and limits.

The edge sensor runs inside the backend before normal routing on every website
request, except `/api/*`, `/health`, and the excluded static prefixes. It flags
crawler and AI crawler user agents, `/robots.txt` and sitemap requests, known
scripted HTTP clients, empty user agents, headless user agents, Chrome-family
requests without `Sec-CH-UA`, and browser user agents with a missing or wildcard
`Accept` header. Unknown tokens are dropped and weak flags count only with a
strong flag. Only flagged requests are recorded, plus every decision on a
protected path. Requests that match the AI scraper registry or carry an LLM
referral are also recorded with AI scraper name, operator, category, score,
confidence, referrer, landing path, and referral fields. Claimed crawlers wait in a background worker for verification
(see verified agents below); the result is `verified_crawler`,
`agent_impersonation`, or `unverified_crawler`. The raw IP address stays only in the pending verification
queue and is deleted after the check; request rows store a keyed IP hash, the
method, path, truncated user agent, agent name, flags, score, verdict, and
action. Admins tune `enabled`, `mode`, `sampleRate`, `protectedPaths`,
`excludedPrefixes`, `disabledFlags`, and `agentExceptions` with
`PUT /api/v1/admin/edge/config`.
The config is cached for 60 seconds and an admin update refreshes it at once.
The default mode is Monitor with no protected paths, so monitoring never changes
a response. In Enforce, a protected path needs a valid clearance cookie or a
verified agent whose category is listed in `agentExceptions` (see verified
agents below). The website
script asks `POST /api/v1/edge/clearance` for a 24-hour HttpOnly
`klyro_edge_clearance` cookie when its initial checks stay below the report
threshold; that endpoint refuses bots with a score of 20 or more, non-browser
user agents, and requests without same-origin `Sec-Fetch-Site` and
`Sec-Fetch-Mode` fetch metadata headers. Bot detection and edge sensor data stay in the Klyro
database, and admins read edge data through the `/api/v1/admin/edge/*`
endpoints. Add this collection to your privacy notice.

The verified agents layer checks who claims to be a named crawler. Proof methods
run strongest first: a Web Bot Auth signature, a Personal Agent Protocol (Poppy)
delegated session, published IP ranges with forward-confirmed reverse DNS, or
the user agent claim alone. Each agent request row stores the proof method.
Admin `agentExceptions` accepts category names: `search`, `assistant`,
`ai_training`, `link_preview`, `feed_reader`, `uptime`, `seo`, `security`, and
`other`. A verified agent passes a protected path without a clearance token only
when its category is listed. A verified agent without a listed category is
handled like any other untrusted client. A failed proof never passes. A failed
signature, a failed session, or an IP outside the loaded operator ranges is
recorded as `agent_impersonation`. It adds the `agent_proof_failed` flag and
moves the score to at least 85.

Web Bot Auth requests carry `Signature`, `Signature-Input`, and
`Signature-Agent`. Klyro verifies RFC 9421 Ed25519 signatures when the covered
components include `@authority` and `signature-agent`, and the tag is
`web-bot-auth`. Signing keys come from the registered operator key directory
(Google's `https://agent.bot.goog`), refresh every 12 hours, and old keys are
removed. Poppy requests carry `Poppy-Session` and `Poppy-Version: 1.0`. Klyro
checks the delegation JWT (`ES256` or `PS384`) against a trusted Poppy root key,
checks the delegated key thumbprint and the `ES256` session signature, then
checks `iss`, `aud` (the public base URL), `htm`, `htu`, the 60-second `iat`
window, and `ath` when an `Authorization: Bearer` header is present. A valid
session counts as a signature proof and marks the request `delegated`. Session
tokens, `sid`, and `sub` are never stored. Trusted Ed25519 keys and Poppy root
keys can also be imported with `POST /api/v1/admin/verified-agents/keys`; `GET`
lists them. Published IP range files refresh every 12 hours for Google, Bing,
DuckDuckGo, Apple, OpenAI, Anthropic, and Perplexity crawlers. An agent with
loaded ranges needs an IP inside a range and forward-confirmed reverse DNS.
Other claimed agents use reverse DNS only and record `reverse_dns`. Set
`KLYRO_TRUST_FETCH=0` to turn off outbound key and range downloads.

The trust report is an admin JSON API with a `period` parameter of `24h`
(default), `7d`, or `30d`. `GET /api/v1/admin/verified-agents/overview` returns
request counts for claimed, proven, unproven, and forged identities, a volume
ranking, and a `detectionsPath` callout when forgeries exist.
`GET /api/v1/admin/verified-agents/agents` returns one row per agent with its
category, strongest proof, claimed, proven, unproven, and forged counts, and a
filtered link for forged rows. Its `warning` field separates
`no_verifiable_agent_traffic` from `range_sources_unavailable`.
`GET /api/v1/admin/verified-agents/detections` accepts `agent`, `verdict`, and
`limit` filters. Claimed agent requests, verified agents, and handshake outliers
are always recorded, not sampled.

`GET /api/v1/admin/verified-agents/handshakes` reports browser-claimed requests
whose TLS cipher list is a known non-browser list, grouped by cipher list with
the request count and distinct address count. This needs TLS handshake data from
the reverse proxy. Set `EDGE_TELEMETRY_SECRET` and make the proxy send
`X-Klyro-Edge-Token` with that value and `X-Klyro-TLS-Ciphers` with suite names
separated by `:`, `,`, or spaces. The backend trusts these headers only when the
token matches. Unknown suite names stay unclassified. Handshake classes never
change the score or the response. Without the secret and headers, handshakes
stay unclassified. Add verified agent and handshake data to your privacy notice.

### Decoy links and endpoint decoys

Klyro decoys are honeypot links and API endpoint decoys outside the normal
visitor journey. A request to a decoy records a decoy detection, then returns
the response set for that decoy. Decoys live on the shared decoy domain or on a
verified custom domain. The shared decoy URL is
`https://{short_code}.d.{site hostname}{path}`. Set `KLYRO_DECOY_SHARED_DOMAIN`
(for example `d.klyro.example`) to use your own shared base domain, and point a
wildcard DNS record at Klyro. The full URL is in the `url` field.

- A shared-domain **link** decoy answers on every path under its subdomain and
  stores that single decoy.
- A shared-domain **endpoint** decoy answers only at its exact `path`; other
  paths on that shared host return 404.
- A **custom-domain** decoy answers only on its verified domain at its exact
  `path`. Requests to other paths on a decoy host return 404 and never show the
  main site.

Klyro does not change DNS records or issue TLS certificates; terminate TLS for
decoy hosts at your reverse proxy.

The delivery-ID path prefix `/r/<delivery_id>/` works on shared and custom
decoys. Klyro removes `/r/<delivery_id>` before it matches the decoy. A shared
link decoy still answers any remaining path, so
`https://{short_code}.d.{base}/r/<delivery_id>/` works on shared decoys. For a
custom decoy with path `/vault/backup.zip`, the prefixed URL is
`https://{domain}/r/<delivery_id>/vault/backup.zip`; `/r/<delivery_id>/`
resolves to a decoy whose path is `/`. Endpoint decoys use the prefix before
their exact path, for example
`https://{domain}/r/<delivery_id>/api/export/report`. The detection stores the
raw request path; a retained receipt for that decoy marks the arrival
`delivered_link` (or `late_delivered_link`), and an unknown delivery ID marks it
`unmatched_delivery_id` and still reaches the decoy.

Admins create decoys with `POST /api/v1/admin/decoys` or from the admin console.
Common fields are `name`, `path`, `trigger_action` (`log`, `block`, `poison`, or
`redirect`), optional `description`, `redirect_url`, `poison_content`,
`click_limit` (1 to 1,000,000), `expires_at` (UTC ISO 8601, or a date that means
00:00 UTC, must be in the future), `is_active`, `property_id`, and
`custom_domain_id`. `decoy_type` is `link` (default) or `endpoint` and cannot
change after creation. Endpoint fields are `allowed_methods` (array of `GET`,
`POST`, `PUT`, `DELETE`, `PATCH`; empty allows all), `capture_body` (boolean;
default true for endpoint decoys), and `expected_content_type` (`null`/`any`,
`application/json`, `text/xml`, `application/x-www-form-urlencoded`, or
`multipart/form-data`). Create responses give counts as unavailable.
`GET /api/v1/admin/decoys` and `GET /api/v1/admin/decoys/:id` add the activity
counts. The list takes `status` (`all`, `active`, `inactive`), `type` (`all`,
`link`, `endpoint`), `sort` (`created`, `accesses`, `status`), `search` (short
code), `page`, and `page_size`. `PATCH` updates fields: `is_active: false`
pauses and `is_active: true` resumes. Read-only keys such as `activity` or
`clicks_count` in `POST` or `PATCH` are rejected.

Decoys are live as soon as they are created. A live decoy answers with its
configured action: `log` returns 200 `{"status":"ok"}`, `block` returns 403
`{"error":"access forbidden"}`, `poison` returns 200 with `poison_content` (or
the decoy-type default when it is unset: `{"status":"success","data":[]}` for
link decoys and `{"status":"success","data":[],"message":"Request processed",
"timestamp":<unix seconds>}` for endpoint decoys), and `redirect` returns 302
with the `Location` header (or 200 `{"status":"ok"}` when `redirect_url` is
unset). An endpoint decoy whose `allowed_methods` list does not include the
request method returns 405 `{"error":"method not allowed"}` and records no
detection. Each decoy object reports `state` (`live`,
`paused`, `expired`, or `click_limit_reached`), `resume_clears`, `clearance`
(`detection_only`), and `clicks_count`. Hosted decoys are detection only:
clearance cookies are host-only to the protected site, so a decoy hit never
revokes an edge clearance. A paused, expired, or limit-reached decoy returns 404
and records no detection. Pausing leaves both limits alone. Resuming clears the
limits named in `resume_clears`: `expires_at` for an expired decoy and
`click_limit` for a limit-reached decoy. `click_limit` counts every non-test
record, including owner visits. Its live decision uses a count cache that
refreshes about every 10 seconds, so a busy decoy can record a few extra hits
before it stops. Deleting a decoy keeps its detections in history with
`decoy_id: null`.

Decoy detections store the kind (`access`, `test`, `owner`, or `sensor` for
API-submitted reports), source (`decoy_link` or `endpoint`; sensor reports keep
their submitted source), arrival source, claimed delivery ID, keyed IP hash,
truncated user agent, method, path, host, property ID, and time. Raw IP
addresses and query strings are not stored. A request with an admin Bearer token
is an owner visit. A request with an admin Bearer token and
`X-Klyro-Decoy-Test: 1` is a test trigger. Tests and owner visits are excluded
from recorded accesses; tests are also excluded from the click limit. Use
`GET /api/v1/admin/decoys/:id/detections` or `GET /api/v1/admin/decoy-detections`
(filters `decoy_id`, `kind`, `source`, `min_score`, `page`, `page_size`) to read
them.

### Endpoint decoys

Endpoint decoys record `request_method`, `content_type`, `has_auth_header`
(the header value is never stored), `request_body_size`, `attack_signatures`,
`attack_signature_score`, `unified_score`, `threat_category`, `mitre`, and a
`metadata` object with `path`, `request_method`, `request_body`, and
`attack_signatures`. Link decoys keep `source: "decoy_link"` with zero scores
and `mitre: null`.

When `capture_body` is true, Klyro captures bodies only for `POST`, `PUT`,
`DELETE`, and `PATCH`. The scanner reads up to the first 1 MiB; the stored body
is the first 10 KB converted to valid UTF-8, with control bytes replaced by
spaces except tab, CR, and LF and invalid bytes replaced by `?`. `GET` and
`HEAD` requests never capture bodies, even when capture is on. The
`request_body_size` field is the full received body size when captured and 0
otherwise.

| Signature | Points | Rule |
|---|---|---|
| `sql_injection` | 50 | Tautologies such as `' or '1'='1` and `' AND '1'='1`, `UNION SELECT`, `UNION ALL SELECT`, `SELECT ... FROM`, `DROP TABLE`, `DROP DATABASE`, `INSERT INTO`, `DELETE FROM`, stacked `; DROP`, `; TRUNCATE`, time-based `WAITFOR DELAY`, `SLEEP(`, `BENCHMARK(`, trailing `'--`, inline `/* ... */`, `xp_cmdshell`, `sp_executesql` |
| `command_injection` | 60 | Command chaining, pipe, backtick, or subshell (`;`, `|`, `&&`, `$(`, backticks) with `cat`, `ls`, `id`, `whoami`, `pwd`, or `uname`; standalone `id`; `bash -c`, `sh -c`, `/bin/bash`, `/bin/sh`, `cmd.exe`, `powershell `; `; curl `, `| curl `, `; wget `, `| wget `; `${...}`; `eval(` |
| `xss` | 40 | `<script`, `<iframe`, `javascript:`, `data:text/html`, `<img` with `onerror`, `<svg` with `onload`, `onerror=`, `onload=`, `onclick=`, `onmouseover=`, `onfocus=`, `expression(` |
| `path_traversal` | 50 | `../`, `..\`, `%2e%2e%2f`, `%2e%2e%5c`, double encoding `%252e%252e%252f` and `%252e%252e%255c`, overlong `..%c0%af` and `..%c1%9c`, `/etc/passwd`, `/etc/shadow`, `c:\windows`, `c:\boot.ini` |
| `mass_assignment` | 45 | `application/json` bodies only, with whitespace removed: `"role":"admin"`, `"isadmin":true`, `"is_admin":true`, `"admin":true`, `"permissions":`, `"user_type":"administrator"`, `"privilege":`, `"access_level":` |
| `xxe` | 55 | `xml` bodies only: `<!DOCTYPE` with `<!ENTITY`, or `SYSTEM` with `file:` or `http:` |
| `php_serialization` | 60 | `O:` together with `:{` |
| `java_serialization` | 60 | Body starts with `rO0AB` after optional whitespace |

Query strings, headers, and cookies are not scanned. Each signature type is
reported once per request. `expected_content_type` does not reject mismatched
requests. The mass-assignment rule runs only when the request Content-Type
contains `application/json`; the XXE rule runs only when it contains `xml`.

`attack_signature_score` is the highest matched weight plus 20 for each extra
matched signature, capped at 100. `unified_score` is
`min(100, 20 + attack_signature_score)`. `threat_category` is `attacker` when
any signature matches and `scanner` otherwise. Klyro assigns a MITRE ATT&CK
tactic from the path with candidate techniques and confidence `high`: paths with
`admin`, `backup`, `phpmyadmin`, or `wp-` map to Reconnaissance (`TA0043`);
`login`, `auth`, `token`, `oauth`, `password`, `signin`, or `session` map to
Credential Access (`TA0006`); `debug`, `config`, `health`, `status`, `info`,
`env`, `metrics`, or `internal` map to Discovery (`TA0007`); `export`,
`download`, `files`, `sql`, `query`, or `users` map to Collection (`TA0009`);
other paths default to Reconnaissance. The admin rule wins when several tokens
appear. See [Endpoint decoys](docs/endpoint-decoys.md) for the full signature
list, technique IDs, placement ideas, and detection examples. Signature checks
are lightweight decoy heuristics, not a web application firewall.

To verify an endpoint decoy, send an allowed method to its URL with a reserved
test User-Agent that starts with `WebDecoy-Test/` or `Klyro-Test/`. Klyro
records the request with `kind: "test"` and excludes it from recorded accesses,
the click limit, endpoint metrics, and default automation reads. Admin requests
can also use an admin session Bearer token with `X-Klyro-Decoy-Test: 1`. Open
`/admin/detections` and choose Kind: Test (or All kinds) to see the test record;
the admin detection list accepts `include_tests=false` to hide test records.

Admin-only endpoint metrics are at `GET /api/v1/admin/endpoint-metrics` with
optional `decoy_id`, `property_id`, and `days` (1-90, default 30). It returns
`request_volume`, `unique_ips`, `attacks_detected`, `attack_type_distribution`,
`http_method_usage`, and `volume_by_day` over endpoint access detections;
tests and owner visits are excluded. `GET /api/v1/admin/decoy-detections/:id/context`
returns the actor history for a detection's keyed IP hash: counts, first and
last seen time, decoys, sources, methods, attack types, and up to ten recent
detections. The admin console shows endpoint metrics from the Decoys page and
actor history in each detection dialog.

Custom domains are managed with `GET/POST /api/v1/admin/decoy-domains`. A new
domain starts `pending` with `dns_records`: the A/CNAME record to the target
(`KLYRO_DECOY_CUSTOM_DOMAIN_TARGET`, default the site hostname) and a TXT record
named `_klyro.<domain>` with the domain `verification_token`.
`POST /api/v1/admin/decoy-domains/:id/verify` with body
`{"dns_record":"<token>"}` marks the domain verified; a missing or wrong value
returns 400 and names the TXT record and token. This confirms the DNS ownership
record; Klyro does not resolve DNS or issue certificates. Only verified domains
can host decoys. Deleting a domain keeps its decoys, but they are no longer
served until they are moved to another domain or shared hosting. API keys with
`domains:read` and `domains:write` use the same rules through `/api/v1/domains`;
see [API keys](docs/api-keys.md).

Each decoy response has an `activity` object. Record counts use
`count_basis: "retained_detection_records"`: `recorded_trap_accesses` (ordinary
accesses only), `recorded_test_accesses`, and `recorded_owner_accesses`.
Read-only fields (`exposure_status`, `trap_containing_responses`,
`enforcement_status`, `confirmed_enforcement_outcomes`, `access_rate`) cannot be
written. To measure delivery, create a property with
`POST /api/v1/admin/properties`, assign the decoy to it with `property_id`, and
create a server-side API key with `POST /api/v1/admin/api-keys` (`name`,
`scopes`, optional `property_id`, optional `expires_in` days). Supported scopes
are `detections:read`, `detections:write`, `domains:read`, `domains:write`,
`decoy-delivery:write`, and `automation:read`. When `scopes` is omitted, the key
gets `detections:read` and `detections:write`. `property_id` is required for
`decoy-delivery:write` and `automation:read` and optional for the other scopes;
an unbound key with `detections:read` can read detections from all properties,
while a bound key sees only its property. Keys are `sk_live_` plus 32 hex
characters; the full `api_key` is returned once and Klyro stores only its hash
and 16-character prefix. List keys without secrets at
`GET /api/v1/admin/api-keys` (including `last_used_at`) and revoke one with
`DELETE /api/v1/admin/api-keys/:id`. `GET /api/v1/auth/validate-key` returns the
key's scopes and property and updates `last_used_at`. API keys never unlock
`/api/v1/admin/*`; those routes need an admin session.

Each scope opens its own routes:

- `decoy-delivery:write` (property required): `POST /api/v1/decoy-deliveries`.
- `detections:read`: `GET /api/v1/detections` with `since`, `until` (default
  last 24 hours, maximum 31 days), `limit` (1-100, default 50), `cursor`,
  `min_score`, `source`, and `include_tests` (default false).
- `detections:write`: `POST /api/v1/detect` accepts `source` (required token,
  not `decoy_link` or `endpoint`), `request_method`, `path`, `user_agent`,
  `score` or `threat_score` (0-100), `threat_category` (`attacker`, `bot`,
  `scanner`, `crawler`, `scraper`, `legitimate`), and `metadata` (up to 4096
  bytes). Reports are stored as `kind: "sensor"` detections with the key's
  property, or `property_id: null` for an unbound key.
- `domains:read` / `domains:write`: `GET/POST /api/v1/domains`,
  `POST /api/v1/domains/:id/verify`, and `DELETE /api/v1/domains/:id`.
- `automation:read` (property required): `GET /api/automation/v1/connection`
  and `GET /api/automation/v1/detections`. These return only the key's
  property, exclude test visits by default (`include_tests=true` includes
  them), take `since`, `until` (default 24 hours, maximum 31 days), `limit`
  (1-50, default 20), `cursor`, `min_score`, and `source`, and return
  `detections`, `has_more`, `next_cursor`, `property_id`, `since`, `until`, and
  `app_url`.

See [API keys](docs/api-keys.md) for request and response examples.

Send receipts to `POST /api/v1/decoy-deliveries` with
`Authorization: Bearer sk_live_...`. A batch holds at most 100 events and
checkpoints and 32 KiB:

```json
{"reporter_id":"origin-writer","coverage":["origin_responses_only","cache_serving_point"],
 "events":[{"id":"<uuid>","decoy_id":1,"delivery_id":"<uuid>","occurred_at":"2026-12-26T07:00:00Z"}],
 "checkpoints":[{"id":"<uuid>","offered":3,"dropped_overflow":0,"dropped_stale":0,"failed_flushes":0}]}
```

`delivery_id` defaults to the event `id`; place it in the trap link as
`https://{short_code}.d.{base}/r/<delivery_id>/` on shared decoys, or
`https://{custom_domain}/r/<delivery_id><path>` on custom decoys (for example
`/r/<delivery_id>/vault/backup.zip` for the decoy path `/vault/backup.zip`).
Retried event and checkpoint IDs add nothing for seven days. Decoys must be assigned to the key's property.
Events must be in the 30 UTC event-day window (a next-day bucket is allowed);
stale, foreign, and malformed batches are rejected as a whole. New receipt
pairs are limited to 60 per property per minute and 10,000 per UTC day;
checkpoints have a separate budget with the same limits. A quota rejection
returns 429 and increments the property tally shown in activity. Receipts and
checkpoints stay for 30 days; reads exclude older buckets.

When at least one receipt exists for a decoy, `activity.exposure_status` is
`measured_lower_bound` and `trap_containing_responses` is the retained receipt
count, with `delivery_coverage`, `delivery_window_start`, `delivery_window_end`,
`delivery_last_acknowledged_at`, `delivery_reporter_ids`, the today rejection
tallies, and the property-level producer lower bounds (`delivery_producer_*`).
Without receipts, exposure stays `unknown` with null counts. For measured
decoys, `activity` also splits recent accesses over the last six days into
`delivered_link_accesses` (with `late_delivered_link_accesses` as those more
than an hour after the receipt), `unmatched_delivery_id_accesses` (unknown or
replayed delivery ID), `host_probe_accesses` (`/robots.txt` or `/sitemap.xml` on
the decoy host), and `unlinked_accesses`. Add decoy detection and delivery data
to your privacy notice.

## Admin web console

The backend serves the Klyro admin console at `/admin` from static files in
`server/web` (`admin.html`, `admin.css`, `admin.js`). Deep links such as
`/admin/decoys`, `/admin/detections`, `/admin/verified-agents/detections`,
`/admin/edge`, `/admin/bot`, `/admin/settings/custom-domains`,
`/admin/settings/api-keys`, and `/admin/settings/properties` all serve the
console.

Sign in with a Klyro account that has the `admin` role. The console calls the
same session login API, stores the session token in `sessionStorage` for the tab,
and sends it as a Bearer token to the admin JSON API. Non-admin accounts are
refused. The console never accepts API keys for admin routes and stores no API
key after its one-time reveal dialog.

Pages cover:

- **Overview**: decoy, access, detection, domain, verified agent, edge sensor,
  and bot detection totals with warning callouts.
- **Decoys**: filter by status, type, sort, and short code; create or edit
  links and endpoints; copy URLs; pause, resume, and delete; view activity
  details.
- **Detections**: filter by source, kind, minimum score, and decoy; open a
  detail dialog with body, signatures, scores, MITRE tactic, and metadata.
- **Verified agents**: Overview, Agents, Handshakes, Detections, and Keys tabs
  with a 24h/7d/30d period selector and trusted key import.
- **Edge sensor**: summary tiles, settings form for every config field, and
  recent requests.
- **Bot detection**: detection and heartbeat summaries, AI platform counts,
  tables, and a signals dialog.
- **Custom domains**: add domains, view and copy DNS records, verify with the
  TXT value, and delete.
- **API keys**: create scoped keys with property and expiry, show the full key
  once with a copy button, and revoke keys.
- **Properties**: list and create properties.

Dynamic values are escaped before insertion into HTML. The console keeps the
site Content Security Policy, uses native dialogs with labelled titles, includes
a skip link and landmarks, and reports status through live regions. See
[Admin web console docs](docs/admin-dashboard.md) for page details and
accessibility notes.

## Contributing and Community

- [Documentation index](docs/README.md)
- [Admin web console](docs/admin-dashboard.md)
- [Endpoint decoys](docs/endpoint-decoys.md)
- [AI detections](docs/ai-detections.md)
- [Response actions and enforcement](docs/response-actions.md)
- [API keys](docs/api-keys.md)
- [Contributing guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security policy](SECURITY.md)
- [Accessibility statement](ACCESSIBILITY.md)
- [License](LICENSE)
