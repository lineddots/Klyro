# AI detections

Klyro detects AI traffic in seven categories. Server-side scraper analysis uses
the edge sensor. Browser checks use the first-party script at
`/bot-detection.js`. LLM referral attribution uses the session heartbeat.

| Category | Method | Needs server sensor |
|---|---|---|
| AI Scrapers | User-Agent analysis on the server. | Yes |
| AI Browser Plugins | DOM inspection and JavaScript global checks in the browser. | No |
| AI Agents by Name | Page marks left by named agent tools. | No |
| Vision AI Bots | Form behavior and click analysis. | No |
| LLM Referrals | Referrer and campaign tag analysis. The visit is not a detection. | No |
| AI Tools | Behavioral signals from automated form filling and content extraction. | No |
| Suspicious Signals | API monitoring for wrapped fetch, wrapped XHR, and modified observers. | No |

Admins read these reports in the **AI detections** page at
`/admin/ai-detections`. The JSON routes are:

| Route | Purpose |
|---|---|
| `GET /api/v1/admin/ai/summary?period=30d` | Category counts, totals, plugin counts, agent counts, and recent vision detections. |
| `GET /api/v1/admin/ai/scrapers?period=30d` | Registry, observed scraper requests, proof counts, and crawled pages. |
| `GET /api/v1/admin/ai/referrals?period=30d` | Platforms, daily counts, top landing pages, and likely estimates. |
| `GET /api/v1/admin/ai/traffic?period=30d` | AI crawls, referral visits, crawl-to-referral ratio, and per-operator comparison. |
| `GET /api/v1/admin/ai/detections` | Client and server AI detections with filters. |

Allowed periods are `24h`, `7d`, `30d`, and `90d`. All reports need an admin
session. There are no API key scopes for these report routes.

## AI scrapers

The edge sensor classifies each request User-Agent with the AI scraper
registry. A matched request stores `ai_scraper_name`, `ai_scraper_operator`,
`ai_scraper_category`, `ai_scraper_score`, and `ai_scraper_confidence` on the
edge request. AI scraper requests are recorded even when the request has no
other edge flag, and they do not change the existing edge score or edge flags.

The AI scraper score starts from the registry base score. Klyro adds +5 when
the request has no `Referer` header, then caps the score at 100. Confidence is
stored from 0.95 for training crawlers down to 0.80 for fetchers.

| Crawler | Operator | Category | Base score | Confidence | User-Agent pattern |
|---|---|---|---:|---:|---|
| GPTBot | OpenAI | `training_crawler` | 85 | 0.95 | `GPTBot` |
| ChatGPT-User | OpenAI | `ai_assistant` | 85 | 0.90 | `ChatGPT-User` |
| OAI-SearchBot | OpenAI | `ai_search_crawler` | 80 | 0.90 | `OAI-SearchBot` |
| ClaudeBot | Anthropic | `training_crawler` | 85 | 0.95 | `ClaudeBot` |
| Claude-User | Anthropic | `ai_assistant` | 85 | 0.90 | `Claude-User` |
| Claude-SearchBot | Anthropic | `ai_search_crawler` | 80 | 0.90 | `Claude-SearchBot` |
| Anthropic | Anthropic | `training_crawler` | 85 | 0.95 | `anthropic-ai` |
| CCBot | Common Crawl | `training_crawler` | 80 | 0.95 | `CCBot` |
| Google-Extended | Google | `training_crawler` | 80 | 0.95 | `Google-Extended` |
| Cohere | Cohere | `training_crawler` | 80 | 0.95 | `cohere-ai` |
| Bytespider | ByteDance | `training_crawler` | 75 | 0.95 | `Bytespider` |
| Meta-ExternalAgent | Meta | `training_crawler` | 75 | 0.95 | `Meta-ExternalAgent` |
| Applebot-Extended | Apple | `training_crawler` | 75 | 0.95 | `Applebot-Extended` |
| YouBot | You.com | `training_crawler` | 75 | 0.95 | `YouBot` |
| Amazonbot | Amazon | `training_crawler` | 70 | 0.95 | `Amazonbot` |
| FacebookBot | Meta | `training_crawler` | 70 | 0.95 | `FacebookBot` |
| PerplexityBot | Perplexity | `ai_search_crawler` | 80 | 0.90 | `PerplexityBot` |
| Perplexity-User | Perplexity | `ai_assistant` | 85 | 0.90 | `Perplexity-User` |
| Gemini-User | Google | `ai_assistant` | 85 | 0.90 | `Gemini-User` |
| Meta-ExternalFetcher | Meta | `ai_assistant` | 80 | 0.90 | `Meta-ExternalFetcher` |
| Diffbot | Diffbot | `commercial_scraper` | 70 | 0.90 | `Diffbot` |
| Googlebot | Google | `search_crawler` | 30 | 0.90 | `Googlebot` |
| Bingbot | Microsoft | `search_crawler` | 30 | 0.90 | `bingbot` |
| DuckDuckBot | DuckDuckGo | `search_crawler` | 30 | 0.90 | `DuckDuckBot` |
| Applebot | Apple | `search_crawler` | 30 | 0.90 | `Applebot` |
| YandexBot | Yandex | `search_crawler` | 35 | 0.90 | `YandexBot` |
| Baiduspider | Baidu | `search_crawler` | 40 | 0.90 | `Baiduspider` |
| SemrushBot | Semrush | `seo_crawler` | 50 | 0.88 | `SemrushBot` |
| AhrefsBot | Ahrefs | `seo_crawler` | 50 | 0.88 | `AhrefsBot` |
| MJ12bot | Majestic | `seo_crawler` | 50 | 0.88 | `MJ12bot` |
| DotBot | Moz | `seo_crawler` | 50 | 0.88 | `DotBot` |
| Scrapy | Scrapy | `generic_scraper` | 65 | 0.85 | `Scrapy` |
| Python Requests | Python | `generic_scraper` | 55 | 0.85 | `python-requests` |
| Go HTTP Client | Go | `generic_scraper` | 55 | 0.85 | `Go-http-client` |
| Java HTTP Client | Apache | `generic_scraper` | 55 | 0.85 | `Apache-HttpClient` |
| cURL | cURL | `fetcher` | 45 | 0.80 | `curl/` |
| Wget | GNU | `fetcher` | 45 | 0.80 | `Wget/` |

Registry categories are `training_crawler`, `ai_search_crawler`,
`ai_assistant`, `commercial_scraper`, `search_crawler`, `seo_crawler`, and
`generic_scraper`; `fetcher` is also used. The code also supports
`ai_agent`, `security_scanner`, `headless_browser`, `archiver`, `feed_reader`,
`monitoring`, and `none` as category names.

Threat levels use the unified score: `MINIMAL` 0-20, `LOW` 21-40, `MEDIUM`
41-60, `HIGH` 61-80, `CRITICAL` 81-100. The AI scraper score is stored in
`score_components.ai_scraper_score` and is separate from the edge unified
score.

The **AI scrapers** report shows every registry entry, observed requests,
distinct pages, proven requests (`verified_crawler`), unproven requests, and
forged requests (`agent_impersonation`). The **Crawled pages** table lists top
paths with crawls and crawler names.

## AI browser plugins

The phase 1 browser check looks for extension markers with DOM scanning,
JavaScript global checks, shadow DOM inspection, and extension custom element
or tag checks. Example globals are `window.claude`, `window.chatgpt`,
`window.copilot`, `window.gemini`, `window.perplexity`, `window.monica`,
`window.sider`, `window.merlin`, `window.maxai`, `window.jasper`, and
`window.writesonic`. Example selectors are `[data-claude-extension]`,
`[class*="chatgpt-extension"]`, and `[data-ai-context-menu]`.

| Flag | Plugin | Points |
|---|---|---:|
| `claude_extension` | Claude | +15 |
| `chatgpt_extension` | ChatGPT | +15 |
| `copilot_extension` | Copilot | +15 |
| `gemini_extension` | Gemini | +15 |
| `perplexity_extension` | Perplexity | +15 |
| `monica_extension` | Monica | +10 |
| `jasper_extension` | Jasper | +10 |
| `writesonic_extension` | Writesonic | +10 |
| `merlin_extension` | Merlin | +10 |
| `sider_extension` | Sider | +10 |
| `maxai_extension` | MaxAI | +10 |
| `generic_ai_extension` | Generic AI extension | +8 |
| `ai_context_menu` | AI context menu | +8 |
| `modified_mutation_observer` | Modified MutationObserver | +5 |
| `wrapped_fetch` | Wrapped fetch | 0 |
| `wrapped_xhr` | Wrapped XHR | 0 |

Legacy flags `ai_extension_assistant` (+15), `ai_writing_extension` (+10),
`ai_other_signal` (+8), and `mutation_observer_modified` (+5) are still
accepted for earlier detections.

`wrapped_fetch` and `wrapped_xhr` carry no points. They remain flags in the
detection and `metadata.triggers`, and they are recorded as diagnostic
observations in `signals.aiBrowserPlugins.observations`. Detected plugin ids
are stored in `signals.aiBrowserPlugins.plugins`. The script reports a
diagnostic detection even when the score is below the normal threshold.

## Vision AI bots

### Click analysis

A ghost click is a click with no mouse movement within 100px in the 2 seconds
before the click. The script counts ghost clicks, instant clicks, and clicks
with no prior mouse movement within 100px. After 2 ghost clicks the script
reports immediately. Mobile clicks are skipped.

| Flag | Weight |
|---|---:|
| `ghost_clicks` | +45 |
| `instant_clicks` | +30 |
| `clicks_no_pre_movement` | +25 |

Legacy flags `click_ghost` (+45), `click_instant` (+30), and
`click_no_pre_move` (+20) are still accepted by the server.

Click summary fields are stored in `signals.behavior.clickAnalysis` and copied
to `metadata.behavior.clickAnalysis`:

```json
{
  "ghostClicks": 2,
  "ghostClickRatio": 1.0,
  "instantClicks": 0,
  "noPreMovement": 2
}
```

### FormAnalyzer

FormAnalyzer tracks editable fields, keyboard events, input events, and DOM
mutations that affect forms. Suspicious fields are stored in
`signals.behavior.formAnalysis.suspiciousFields` with `id`, `reason`,
`contentLength`, and `confidence`.

| Reason or rule | Points |
|---|---:|
| `content_without_keyboard` | +40 per field |
| `high_dom_manipulation_ratio` | +25 |
| `abnormal_keydown_keyup_ratio` | +15 |
| `totalDomManipulations` of 3 or more | +20 once |

Form points are added to the flag score and capped at 100. The server returns
`form_analysis_score` and `score` from `POST /api/v1/bot/detect`, and stores
both `flags_score` and `form_score` on the detection.

## AI agents by name

The browser script checks page marks and globals for named agent tools. On a
match it records the tool name in `signals.automationAgent`, sets
`metadata.automation.agent`, adds the `automation_framework` flag (+35), and
classifies automation as `automated`.

Named marks: browser-use, ChatGPT Codex, Kimi, Manus, Nanobrowser, Perplexity
Comet's agent, Skyvern, Stagehand, Thunderbit, and older Claude in Chrome.
Perplexity Comet's browser itself is not automation. Google Antigravity and
Cursor's built-in browser leave no agent-name marks; they are recorded as
no-point tool observations. A Thunderbit installed extension is detected as a
generic AI browser plugin.

## LLM referrals

On the first page load of a session, the script sends one heartbeat to
`POST /api/v1/bot/heartbeat`. It adds the referrer origin only when the
referrer is another site. It adds the landing path with only the `utm_source`,
`ref`, and `utm_medium` tags. Other query parameters are dropped.

A referer from another site wins over campaign tags. A self-referrer or no
referer lets the server check the campaign tags in order: `utm_source`, `ref`,
then `utm_medium`. A matching referer or tag stores `llm_platform`,
`llm_category`, and `llm_referral_signal` (`referer`, `utm_source`, `ref`, or
`utm_medium`).

| Platform | Category | Tracked domains |
|---|---|---|
| ChatGPT | `ai_assistant` | `chat.openai.com`, `chatgpt.com`, `www.chatgpt.com` |
| Perplexity | `ai_search` | `perplexity.ai`, `www.perplexity.ai` |
| Gemini | `ai_assistant` | `gemini.google.com` |
| Claude | `ai_assistant` | `claude.ai`, `www.claude.ai` |
| DeepSeek | `ai_assistant` | `deepseek.com`, `www.deepseek.com`, `chat.deepseek.com` |
| Copilot | `ai_assistant` | `copilot.microsoft.com` |
| You.com | `ai_search` | `you.com`, `www.you.com` |
| Phind | `ai_search` | `phind.com`, `www.phind.com` |
| Kagi | `ai_search` | `kagi.com`, `www.kagi.com` |
| Meta AI | `ai_assistant` | `meta.ai`, `www.meta.ai` |
| Grok | `ai_assistant` | `grok.com`, `www.grok.com`, `x.ai` |

Campaign tags match platform names and domains, for example
`utm_source=chatgpt.com` or `ref=gemini`. A referral is not a detection and
does not change any detection score.

When a stored client detection carries referral context, its metadata contains
string fields:

```json
{
  "is_llm_referral": "true",
  "llm_platform": "ChatGPT",
  "llm_category": "ai_assistant",
  "llm_referral_signal": "referer"
}
```

Edge requests also store referral origin, landing path, and any matched
`llm_platform`, `llm_category`, and `llm_referral_signal`.

### Likely referrals

A likely referral is an estimate. It is shown separately as `+N likely` beside
a platform and is never added to referral totals or crawl-to-referral ratios.

Klyro estimates a likely referral when all of these are true:

- A user-triggered assistant fetch (`ChatGPT-User`, `Perplexity-User`,
  `Claude-User`, `Gemini-User`, or `Meta-ExternalFetcher`) hits the same page
  path within the previous 15 minutes.
- The heartbeat has no matched referrer or campaign tag.
- Exactly one assistant platform fetched that path in the window.
- The session is not later reported as a bot detection.

### Crawls compared with referrals

The **Traffic compare** report counts AI crawls from `training_crawler`,
`ai_search_crawler`, and `commercial_scraper` requests. Search crawlers, SEO
crawlers, generic clients, fetchers, and user-triggered assistant fetches are
not counted as AI crawls. Counted referral visits come from heartbeats with a
matched platform. The ratio is AI crawls per referral visit, shown as `N:1` or
`1:N`. Likely referrals are shown separately. The per-operator table maps
platforms to operators and lists crawls, referral visits, likely estimates,
and the ratio.

## Detection fields and filters

Client detections use `source: "bot_scanner"`. Edge scraper rows use
`source: "edge_worker"`. A detection object includes:

- `score`, `unified_score`, `threat_level`, and `threat_category`.
- `flags` and `triggers`, plus `metadata.triggers`.
- `metadata.behavior` (including `clickAnalysis` and `formAnalysis`).
- `metadata.aiBrowserPlugins` with `plugins` and `observations`.
- `metadata.automation` with `value`, `reason`, and `agent`; the top-level
  `automation` object has the same fields.
- `score_components.ai_scraper_score`, `ai_scraper_confidence`,
  `ai_scraper_category`, and `ai_scraper_name`.
- `score_components.form_analysis_score` and `bot_flags_score`.
- `sessionId`, `page` or `path`, `createdAt`, and `updatedAt`.

`GET /api/v1/admin/ai/detections` accepts:

| Query | Values |
|---|---|
| `source` | `bot_scanner`, `edge_worker`, or `all` |
| `automation` | Comma-separated `automated`, `likely_automated`, `unknown` |
| `ai_scraper_name` | Registry name, for example `GPTBot` |
| `agent_impersonation` | `true`, `false`, `1`, or `0` |
| `agent` | Named automation agent, for example `browser-use` |
| `limit` | 1-200, default 50 |

Invalid values return 400. `POST /api/v1/bot/detect` accepts the new plugin,
vision, and form flags, plus optional top-level `referrerOrigin` and
`landingPath` fields. Unknown flags still return 400.

## Privacy

AI detection data stays in the Klyro database. The edge sensor stores a keyed
IP hash, not the raw IP address. The browser script sends summary counts and
field content lengths, not typed text or keys. Heartbeats send only the filtered
landing tags listed above and the external referrer origin. Add this collection
to your privacy notice.

## Admin page

`/admin/ai-detections` has tabs for Overview, AI scrapers, Browser plugins, AI
agents, Vision AI, LLM referrals, Traffic compare, and Detections. The period
buttons switch between 24 hours, 7 days, 30 days, and 90 days. The Detections
tab filters by source, automation, AI scraper name, agent, and agent
impersonation, and opens a details dialog with `score_components`, `metadata`,
and `signals`.
