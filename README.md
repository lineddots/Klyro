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
- Klyro-owned edge sensor: a first-party request filter in front of the website routes that reports search and AI crawlers, scripted HTTP clients, and forged crawler identities, with forward-confirmed reverse DNS checks, a 60-second config cache, sample rate and excluded path controls, and optional Monitor/Enforce clearance on protected paths
- Klyro-owned verified agents: Web Bot Auth Ed25519 signatures, Personal Agent Protocol delegated sessions, published IP ranges with reverse DNS, forged-proof scoring, category-based enforcement exceptions, and a trust report API with overview, per-agent counts, handshakes, and filtered detections across 24h, 7d, and 30d windows
- Klyro-owned decoy links: hidden honeypot URLs on a shared decoy domain or verified custom domains, four trigger actions (log, block, poison, redirect), click limits and expiry dates, retained decoy detections, activity counts, authenticated delivery receipts with producer checkpoints, and access breakdowns by arrival source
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
| Edge sensor | `POST /api/v1/edge/clearance`, `GET/PUT /api/v1/admin/edge/config`, `GET /api/v1/admin/edge/requests`, `GET /api/v1/admin/edge/summary` |
| Verified agents | `GET /api/v1/admin/verified-agents/overview`, `GET /api/v1/admin/verified-agents/agents`, `GET /api/v1/admin/verified-agents/handshakes`, `GET /api/v1/admin/verified-agents/detections`, `GET/POST /api/v1/admin/verified-agents/keys` |
| Decoy links | `GET/POST /api/v1/admin/decoys`, `GET/PATCH/DELETE /api/v1/admin/decoys/:id`, `GET /api/v1/admin/decoys/:id/detections`, `GET /api/v1/admin/decoy-detections` |
| Decoy hosting and measurement | `GET/POST /api/v1/admin/decoy-domains`, `POST /api/v1/admin/decoy-domains/:id/verify`, `DELETE /api/v1/admin/decoy-domains/:id`, `GET/POST /api/v1/admin/properties`, `GET/POST /api/v1/admin/api-keys`, `DELETE /api/v1/admin/api-keys/:id`, `POST /api/v1/decoy-deliveries` |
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
evidence from 0 to 100 and sends only records at or above the initial (20) or
behavioral (10) threshold to `POST /api/v1/bot/detect`; both phases update one
record per session and page. A once-per-session heartbeat goes to
`POST /api/v1/bot/heartbeat`, which classifies AI platform referrals from the
referrer origin and the `utm_source`, `ref`, and `utm_medium` tags. The script
sends a browser fingerprint, mouse, click, and scroll pattern summaries, a
keystroke count with no keys or text, and hidden honeypot field values. Bot
data stays in the Klyro database, and admins read it through the
`/api/v1/admin/bot/*` endpoints. Add this collection to your privacy notice.

The edge sensor runs inside the backend before normal routing on every website
request, except `/api/*`, `/health`, and the excluded static prefixes. It flags
crawler and AI crawler user agents, `/robots.txt` and sitemap requests, known
scripted HTTP clients, empty user agents, headless user agents, Chrome-family
requests without `Sec-CH-UA`, and browser user agents with a missing or wildcard
`Accept` header. Unknown tokens are dropped and weak flags count only with a
strong flag. Only flagged requests are recorded, plus every decision on a
protected path. Claimed crawlers wait in a background worker for verification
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

Decoy links are honeypot URLs outside the normal visitor journey. A request to
a decoy URL records a decoy detection, then returns the response set for that
decoy. Decoys live on the shared decoy domain or on a verified custom domain.
The shared decoy URL is `https://{short_code}.d.{site hostname}{path}`. Set
`KLYRO_DECOY_SHARED_DOMAIN` (for example `d.klyro.example`) to use your own
shared base domain, and point a wildcard DNS record at Klyro. A shared-domain
decoy answers on every path under its subdomain and stores that single decoy.
The full URL is in the `url` field. Custom-domain decoys answer only on their
verified domain at their exact `path`. Requests to other paths on a decoy host
return 404 and never show the main site. Klyro does not change DNS records or
issue TLS certificates; terminate TLS for decoy hosts at your reverse proxy.

Admins create decoys with `POST /api/v1/admin/decoys`. Fields are `name`,
`path`, `trigger_action` (`log`, `block`, `poison`, or `redirect`), optional
`description`, `redirect_url`, `poison_content`, `click_limit` (1 to 1,000,000),
`expires_at` (UTC ISO 8601, or a date that means 00:00 UTC, must be in the
future), `is_active`, `property_id`, `custom_domain_id`, and `decoy_type`
(only `link`). Create responses give counts as unavailable.
`GET /api/v1/admin/decoys` and `GET /api/v1/admin/decoys/:id` add the activity
counts. The list takes `status` (`all`, `active`, `inactive`), `sort` (`created`,
`accesses`, `status`), `search` (short code), `page`, and `page_size`. `PATCH`
updates fields: `is_active: false` pauses and `is_active: true` resumes.
Read-only keys such as `activity` or `clicks_count` in `POST` or `PATCH` are
rejected.

Decoys are live as soon as they are created. A live decoy answers with its
configured action: `log` returns 200 `{"status":"ok"}`, `block` returns 403
`{"error":"access forbidden"}`, `poison` returns 200 with `poison_content` (or
a generic `{"status":"success","data":[]}` object when it is unset), and
`redirect` returns 302 with the `Location` header (or 200 `{"status":"ok"}`
when `redirect_url` is unset). Each decoy object reports `state` (`live`,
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

Decoy detections store the kind (`access`, `test`, or `owner`), arrival source,
claimed delivery ID, keyed IP hash, truncated user agent, method, path, host,
and time. Raw IP addresses and query strings are not stored. A request with an
admin Bearer token is an owner visit. A request with an admin Bearer token and
`X-Klyro-Decoy-Test: 1` is a test trigger. Tests and owner visits are excluded
from recorded accesses; tests are also excluded from the click limit. Use
`GET /api/v1/admin/decoys/:id/detections` or `GET /api/v1/admin/decoy-detections`
(filters `decoy_id`, `kind`, `page`, `page_size`) to read them.

Custom domains are managed with `GET/POST /api/v1/admin/decoy-domains`. A new
domain starts `pending` with `dns_records`: the A/CNAME record to the target
(`KLYRO_DECOY_CUSTOM_DOMAIN_TARGET`, default the site hostname) and a TXT record
named `_klyro.<domain>` with the domain `verification_token`.
`POST /api/v1/admin/decoy-domains/:id/verify` with body
`{"dns_record":"<token>"}` marks the domain verified; a missing or wrong value
returns 400 and names the TXT record and token. This confirms the DNS ownership
record; Klyro does not resolve DNS or issue certificates. Only verified domains
can host decoys. Deleting a domain keeps its decoys, but they are no longer
served until they are moved to another domain or shared hosting.

Each decoy response has an `activity` object. Record counts use
`count_basis: "retained_detection_records"`: `recorded_trap_accesses` (ordinary
accesses only), `recorded_test_accesses`, and `recorded_owner_accesses`.
Read-only fields (`exposure_status`, `trap_containing_responses`,
`enforcement_status`, `confirmed_enforcement_outcomes`, `access_rate`) cannot be
written. To measure delivery, create a property with
`POST /api/v1/admin/properties`, assign the decoy to it with `property_id`, and
create a server-side API key with `POST /api/v1/admin/api-keys` (`name`,
`scopes: ["decoy-delivery:write"]`, `property_id`, optional `expires_in` days).
The full `api_key` (`sk_live_...`) is returned once; Klyro stores only its hash
and prefix. List keys without secrets at `GET /api/v1/admin/api-keys` and
revoke one with `DELETE /api/v1/admin/api-keys/:id`.

Send receipts to `POST /api/v1/decoy-deliveries` with
`Authorization: Bearer sk_live_...`. A batch holds at most 100 events and
checkpoints and 32 KiB:

```json
{"reporter_id":"origin-writer","coverage":["origin_responses_only","cache_serving_point"],
 "events":[{"id":"<uuid>","decoy_id":1,"delivery_id":"<uuid>","occurred_at":"2026-12-26T07:00:00Z"}],
 "checkpoints":[{"id":"<uuid>","offered":3,"dropped_overflow":0,"dropped_stale":0,"failed_flushes":0}]}
```

`delivery_id` defaults to the event `id`; place it in the trap link as
`https://{short_code}.d.{base}/r/<delivery_id>/`. Retried event and checkpoint
IDs add nothing for seven days. Decoys must be assigned to the key's property.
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

## Contributing and Community

- [Contributing guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security policy](SECURITY.md)
- [Accessibility statement](ACCESSIBILITY.md)
- [License](LICENSE)
