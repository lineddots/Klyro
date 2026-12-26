# Klyro documentation

These pages describe the Klyro-owned web protection features. They match the
Klyro backend and admin console; they do not describe WebDecoy code or services.

- [Admin web console](admin-dashboard.md): pages, actions, dialogs, and
  accessibility notes for `/admin`.
- [Endpoint decoys](endpoint-decoys.md): endpoint fields, method rules, body
  capture, attack signatures, scoring, MITRE hints, and detection fields.
- [AI detections](ai-detections.md): AI scraper registry and scoring, browser
  plugin flags, vision and form analysis, named agents, LLM referrals, likely
  referral estimates, traffic comparison, and AI report APIs.
- [Response actions and enforcement](response-actions.md): triggers, actions,
  safety defaults, webhook payloads and signatures, WAF integrations, actors,
  clearance policy, history restore, and API routes.
- [Klyro Captcha and browser accounts](captcha.md): `/login` and `/signup`
  pages, the `KlyroCaptcha` widget, proof of work, signal scoring, single-use
  tokens, verify endpoints, admin settings, and limits.
- [API keys](api-keys.md): scopes, property binding, key lifecycle, and every
  key-authenticated API route.
- [README: decoy hosting, delivery receipts, and privacy](../README.md#decoy-links-and-endpoint-decoys):
  shared and custom domains, delivery measurement, limits, and activity data.

The main API index is available at `GET /api/v1` on a running backend.
