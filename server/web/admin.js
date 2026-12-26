(() => {
  "use strict";

  const TOKEN_KEY = "klyro_admin_token";
  const PAGE_SIZE_DECOYS = 20;
  const PAGE_SIZE_DETECTIONS = 25;

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    user: null,
    renderSeq: 0,
    toastTimer: 0,
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const STATE_LABELS = {
    live: ["Live", "badge-ok"],
    paused: ["Paused", "badge-warn"],
    expired: ["Expired", "badge"],
    click_limit_reached: ["Limit reached", "badge-danger"],
  };
  const ACTION_LABELS = {
    log: "Log only (200 OK)",
    block: "Block (403)",
    poison: "Poison response",
    redirect: "Redirect (302)",
  };
  const ARRIVAL_LABELS = {
    delivered_link: "Delivered link",
    late_delivered_link: "Late delivered link",
    unmatched_delivery_id: "Unmatched delivery ID",
    host_probe: "Host probe",
    unlinked: "Unlinked",
  };
  const KIND_LABELS = {
    access: "Access",
    test: "Test",
    owner: "Owner",
    sensor: "Sensor",
  };
  const VERDICT_LABELS = {
    verified_crawler: ["Verified crawler", "badge-ok"],
    unverified_crawler: ["Unverified crawler", "badge-warn"],
    agent_impersonation: ["Impersonation", "badge-danger"],
    pending: ["Pending", "badge"],
  };
  const SCOPE_OPTIONS = [
    ["detections:read", "Read detections", "List detections for this key's property or all properties when no property is bound."],
    ["detections:write", "Submit detections", "POST /api/v1/detect accepts signed-in sensor reports."],
    ["domains:read", "Read custom domains", "List custom domains and their DNS records."],
    ["domains:write", "Manage custom domains", "Create, verify, and delete custom domains."],
    ["decoy-delivery:write", "Send decoy deliveries", "POST /api/v1/decoy-deliveries receipts and producer checkpoints. Requires a property."],
    ["automation:read", "Read site evidence", "Automation Read API (connection and detections). Requires a property."],
  ];

  // ---------- Helpers ----------

  function esc(value) {
    return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[ch]));
  }

  function fmtNumber(value) {
    const number = Number(value === null || value === undefined || value === "" ? 0 : value);
    return Number.isFinite(number) ? number.toLocaleString("en-US") : "0";
  }

  function fmtDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return esc(String(value));
    return esc(date.toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" }));
  }

  function shortHash(value, length = 12) {
    const text = String(value || "");
    if (!text) return "—";
    return esc(text.length > length ? text.slice(0, length) + "…" : text);
  }

  function badgeHtml(label, tone = "") {
    return `<span class="badge ${tone}">${esc(label)}</span>`;
  }

  function chipsHtml(values, max = Infinity) {
    const list = Array.isArray(values) ? values : [];
    if (list.length === 0) return "—";
    const shown = list.slice(0, max).map((value) => `<span class="chip">${esc(value)}</span>`).join("");
    const extra = list.length > max ? `<span class="chip">+${list.length - max}</span>` : "";
    return `<div class="chips">${shown}${extra}</div>`;
  }

  function options(pairs, selected) {
    return pairs.map(([value, label]) =>
      `<option value="${esc(value)}" ${String(value) === String(selected) ? "selected" : ""}>${esc(label)}</option>`
    ).join("");
  }

  function emptyHtml(message) {
    return `<div class="empty">${esc(message)}</div>`;
  }

  function bannerHtml(message, tone = "info") {
    return `<div class="banner banner-${tone}">${message}</div>`;
  }

  function pageHead(title, description, actions = "") {
    return `<div class="page-head">
      <div>
        <p class="eyebrow">Admin console</p>
        <h1>${esc(title)}</h1>
        <p class="muted">${esc(description)}</p>
      </div>
      ${actions ? `<div class="page-actions">${actions}</div>` : ""}
    </div>`;
  }

  function tile(label, value, hint = "", tone = "") {
    return `<article class="tile ${tone}">
      <p class="tile-label">${esc(label)}</p>
      <p class="tile-value">${esc(String(value))}</p>
      ${hint ? `<p class="tile-hint">${esc(hint)}</p>` : ""}
    </article>`;
  }

  function tableHtml(columns, rows, caption, emptyText) {
    if (!rows.length) return emptyHtml(emptyText || "No records found.");
    const head = columns.map((column) =>
      `<th scope="col" class="${column.num ? "num" : ""}">${esc(column.label)}</th>`
    ).join("");
    const body = rows.map((row) =>
      `<tr>${columns.map((column) => `<td class="${column.num ? "num" : ""}">${row[column.key] === undefined || row[column.key] === null ? "—" : row[column.key]}</td>`).join("")}</tr>`
    ).join("");
    return `<div class="table-wrap"><table>
      <caption class="sr-only">${esc(caption || "Records")}</caption>
      <thead><tr>${head}</tr></thead>
      <tbody>${body}</tbody>
    </table></div>`;
  }

  function pagerHtml(total, page, pageSize, hasMore) {
    const start = total === 0 ? 0 : (page - 1) * pageSize + 1;
    const end = Math.min(total, page * pageSize);
    return `<div class="pager">
      <span>Showing ${start}–${end} of ${fmtNumber(total)}</span>
      <div class="pager-actions">
        <button type="button" class="btn btn-sm" data-pager="prev" ${page <= 1 ? "disabled" : ""}>Previous</button>
        <button type="button" class="btn btn-sm" data-pager="next" ${!hasMore ? "disabled" : ""}>Next</button>
      </div>
    </div>`;
  }

  function notify(message, kind = "ok") {
    const toast = $("#toast");
    if (!toast) return;
    toast.textContent = message;
    toast.className = "toast" + (kind === "error" ? " toast-error" : "");
    toast.hidden = false;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => { toast.hidden = true; }, 4200);
  }

  async function copyText(value) {
    const text = String(value || "");
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        notify("Copied to clipboard.");
        return;
      }
    } catch (error) { /* use fallback */ }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (error) { ok = false; }
    area.remove();
    if (ok) notify("Copied to clipboard.");
    else window.prompt("Copy this value:", text);
  }

  function closeMenus() {
    $$("details.menu[open]").forEach((menu) => { menu.open = false; });
  }

  function closeAllDialogs() {
    $$("dialog").forEach((dialog) => { if (dialog.open) dialog.close(); });
  }

  // ---------- API and session ----------

  async function api(path, requestOptions = {}) {
    const headers = Object.assign({ Accept: "application/json" }, requestOptions.headers || {});
    if (requestOptions.body !== undefined) headers["Content-Type"] = "application/json";
    if (state.token && !requestOptions.anonymous) headers.Authorization = "Bearer " + state.token;
    let response;
    try {
      response = await fetch(path, {
        method: requestOptions.method || "GET",
        headers,
        body: requestOptions.body !== undefined ? JSON.stringify(requestOptions.body) : undefined,
      });
    } catch (error) {
      throw new Error("Could not reach the Klyro server.");
    }
    let payload = null;
    const raw = await response.text();
    if (raw) {
      try { payload = JSON.parse(raw); } catch (error) { payload = null; }
    }
    if (response.status === 401 && !requestOptions.anonymous) {
      endSession("Your session ended. Sign in again.");
      const error = new Error("Your session ended. Sign in again.");
      error.status = 401;
      throw error;
    }
    if (!response.ok) {
      const message = payload && typeof payload.error === "string"
        ? payload.error
        : "Request failed with status " + response.status;
      const error = new Error(message);
      error.status = response.status;
      error.payload = payload;
      throw error;
    }
    return payload;
  }

  function endSession(message) {
    state.token = "";
    state.user = null;
    sessionStorage.removeItem(TOKEN_KEY);
    closeAllDialogs();
    $("#app-view").hidden = true;
    $("#login-view").hidden = false;
    const errorBox = $("#login-error");
    if (message) {
      errorBox.textContent = message;
      errorBox.hidden = false;
    } else {
      errorBox.hidden = true;
    }
    const username = $("#login-username");
    if (username) username.focus();
    setupLoginCaptcha();
  }

  function startSession(token, user) {
    state.token = token;
    state.user = user;
    sessionStorage.setItem(TOKEN_KEY, token);
    $("#login-error").hidden = true;
    $("#login-view").hidden = true;
    $("#app-view").hidden = false;
    $("#admin-user").textContent = (user.displayName || user.username || "Admin") + " · " + (user.role || "admin");
    handleRoute();
  }

  const loginCaptcha = { config: null, widgetId: "", mode: "checkbox", required: false };

  function loadCaptchaScript() {
    if (window.KlyroCaptcha) return Promise.resolve(true);
    return new Promise((resolve) => {
      const existing = document.querySelector("script[data-klyro-captcha-script]");
      if (existing) {
        existing.addEventListener("load", () => resolve(Boolean(window.KlyroCaptcha)));
        existing.addEventListener("error", () => resolve(false));
        return;
      }
      const script = document.createElement("script");
      script.src = "/klyro-captcha.js";
      script.async = true;
      script.dataset.klyroCaptchaScript = "1";
      script.addEventListener("load", () => resolve(Boolean(window.KlyroCaptcha)));
      script.addEventListener("error", () => resolve(false));
      document.head.appendChild(script);
    });
  }

  async function setupLoginCaptcha() {
    const slot = $("#login-captcha");
    if (!slot) return;
    slot.hidden = true;
    let config = { enabled: false };
    try {
      const response = await fetch("/api/v1/captcha/config", { headers: { Accept: "application/json" } });
      if (response.ok) config = await response.json();
    } catch (error) {
      config = { enabled: false };
    }
    loginCaptcha.config = config;
    loginCaptcha.required = Boolean(config.enabled && config.loginEnabled);
    loginCaptcha.mode = config.mode === "invisible" ? "invisible" : "checkbox";
    if (loginCaptcha.widgetId && window.KlyroCaptcha) {
      try { window.KlyroCaptcha.destroy(loginCaptcha.widgetId); } catch (error) { /* ignore */ }
      loginCaptcha.widgetId = "";
    }
    slot.innerHTML = "";
    if (!loginCaptcha.required) return;
    slot.hidden = false;
    if (loginCaptcha.mode === "invisible") {
      const note = document.createElement("p");
      note.className = "muted small";
      note.style.margin = "0";
      note.textContent = "Protected by Klyro Captcha. Verification runs when you sign in.";
      slot.appendChild(note);
      return;
    }
    const loaded = await loadCaptchaScript();
    if (!loaded || !window.KlyroCaptcha) {
      const note = document.createElement("p");
      note.className = "form-error";
      note.style.margin = "0";
      note.textContent = "The security check could not load. Reload the page.";
      slot.appendChild(note);
      return;
    }
    try {
      loginCaptcha.widgetId = window.KlyroCaptcha.render(slot, {
        siteKey: config.siteKey,
        action: "login",
        theme: "dark",
      });
    } catch (error) {
      loginCaptcha.widgetId = "";
    }
  }

  function resetLoginCaptcha() {
    if (loginCaptcha.widgetId && window.KlyroCaptcha) window.KlyroCaptcha.reset(loginCaptcha.widgetId);
  }

  async function resolveLoginCaptcha() {
    if (!loginCaptcha.required) return "";
    if (loginCaptcha.mode === "invisible") {
      if (!window.KlyroCaptcha) throw new Error("The security check is unavailable. Reload the page.");
      let result;
      try {
        result = await window.KlyroCaptcha.execute(loginCaptcha.config.siteKey, { action: "login" });
      } catch (error) {
        throw new Error(error && error.message ? error.message : "The security check could not start.");
      }
      if (!result || !result.success || !result.token) {
        throw new Error((result && result.message) || "The security check was not accepted. Try again.");
      }
      return result.token;
    }
    const token = loginCaptcha.widgetId && window.KlyroCaptcha
      ? window.KlyroCaptcha.getResponse(loginCaptcha.widgetId) : "";
    if (!token) throw new Error("Complete the security check first.");
    return token;
  }

  async function onLogin(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const errorBox = $("#login-error");
    const submit = $("#login-submit");
    const username = form.username.value.trim();
    const password = form.password.value;
    errorBox.hidden = true;
    if (!username || !password) {
      errorBox.textContent = "Enter your username and password.";
      errorBox.hidden = false;
      return;
    }
    submit.disabled = true;
    try {
      const captchaToken = await resolveLoginCaptcha();
      const result = await api("/api/v1/auth/web/login", {
        method: "POST",
        anonymous: true,
        body: { username, password, captchaToken },
      });
      if (!result || result.role !== "admin") {
        errorBox.textContent = "This account does not have the admin role.";
        errorBox.hidden = false;
        resetLoginCaptcha();
        return;
      }
      form.reset();
      resetLoginCaptcha();
      startSession(result.token, result);
    } catch (error) {
      errorBox.textContent = error.message || "Sign in failed.";
      errorBox.hidden = false;
      resetLoginCaptcha();
    } finally {
      submit.disabled = false;
    }
  }

  async function onLogout() {
    try { await api("/api/v1/auth/logout", { method: "POST" }); } catch (error) { /* ignore */ }
    history.replaceState({}, "", "/admin");
    endSession("");
  }

  // ---------- Dialogs ----------

  function openDialog(config) {
    const dialog = document.createElement("dialog");
    dialog.className = "dialog" + (config.wide ? " dialog-wide" : "");
    if (config.id) dialog.id = config.id;
    const titleId = "dialog-title-" + Date.now() + "-" + Math.floor(Math.random() * 1000);
    dialog.setAttribute("aria-labelledby", titleId);
    dialog.innerHTML = `<form class="dialog-form" novalidate>
      <div class="dialog-head">
        <h2 id="${titleId}">${esc(config.title)}</h2>
        <button type="button" class="icon-btn" data-close aria-label="Close dialog">×</button>
      </div>
      <div class="dialog-body">${config.body}</div>
      <p class="form-error" data-error role="alert" hidden></p>
      <div class="dialog-actions">
        <button type="button" class="btn btn-ghost" data-close>${esc(config.cancelLabel || "Close")}</button>
        ${config.onSubmit ? `<button type="submit" class="btn ${config.danger ? "btn-danger" : "btn-primary"}">${esc(config.submitLabel || "Save")}</button>` : ""}
      </div>
    </form>`;
    document.body.appendChild(dialog);
    const form = $("form", dialog);
    const errorBox = $("[data-error]", dialog);
    const close = () => { if (dialog.open) dialog.close(); };
    $$("[data-close]", dialog).forEach((button) => button.addEventListener("click", close));
    dialog.addEventListener("click", (event) => { if (event.target === dialog) close(); });
    dialog.addEventListener("close", () => dialog.remove());
    if (config.onSubmit) {
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        errorBox.hidden = true;
        const submitButton = $('button[type="submit"]', form);
        if (submitButton) submitButton.disabled = true;
        try {
          const result = await config.onSubmit(form, dialog, errorBox);
          if (result !== true) close();
        } catch (error) {
          errorBox.textContent = error.message || "Something went wrong.";
          errorBox.hidden = false;
        } finally {
          if (submitButton && submitButton.isConnected) submitButton.disabled = false;
        }
      });
    }
    dialog.showModal();
    if (config.onOpen) config.onOpen(dialog, form, errorBox);
    const focusTarget = $("input:not([type=hidden]):not([disabled]), select, textarea, button[type=submit], button", dialog);
    if (focusTarget) focusTarget.focus();
    return dialog;
  }

  function confirmDialog(config) {
    return new Promise((resolve) => {
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const dialog = openDialog({
        title: config.title,
        body: `<p class="muted" style="font-size:13px;line-height:1.6;margin:0 0 8px">${config.bodyHtml || esc(config.message || "")}</p>`,
        submitLabel: config.confirmLabel || "Confirm",
        cancelLabel: config.cancelLabel || "Cancel",
        danger: Boolean(config.danger),
        onSubmit: async () => { finish(true); return false; },
        onOpen: (dlg) => {
          $$("[data-close]", dlg).forEach((button) => button.addEventListener("click", () => finish(false)));
          dlg.addEventListener("click", (event) => { if (event.target === dlg) finish(false); });
          dlg.addEventListener("close", () => finish(false));
        },
      });
      if (!dialog) finish(false);
    });
  }

  // ---------- Routing ----------

  function parseRoute(pathname) {
    const path = pathname.replace(/\/+$/, "") || "/";
    if (path === "/admin") return { key: "overview" };
    if (path === "/admin/decoys") return { key: "decoys" };
    if (path === "/admin/detections") return { key: "detections" };
    if (path === "/admin/edge") return { key: "edge" };
    if (path === "/admin/bot") return { key: "bot" };
    if (path === "/admin/ai-detections") return { key: "ai" };
    if (path === "/admin/captcha") return { key: "captcha" };
    if (path === "/admin/enforcement" || path === "/admin/enforcement/overview") return { key: "enforcement", tab: "overview" };
    const enforcement = path.match(/^\/admin\/enforcement\/(policy|actions|setup|history)$/);
    if (enforcement) return { key: "enforcement", tab: enforcement[1] };
    if (path === "/admin/response-actions") return { key: "enforcement", tab: "actions", legacy: "/admin/enforcement/actions" };
    if (path === "/admin/actors") return { key: "actors" };
    const actor = path.match(/^\/admin\/actors\/([^/]+)$/);
    if (actor) return { key: "actor", id: decodeURIComponent(actor[1]) };
    if (path === "/admin/verified-agents") return { key: "verified", tab: "overview" };
    const verified = path.match(/^\/admin\/verified-agents\/(overview|agents|handshakes|detections|keys)$/);
    if (verified) return { key: "verified", tab: verified[1] };
    if (path === "/admin/settings/custom-domains" || path === "/admin/domains") return { key: "domains" };
    if (path === "/admin/settings/api-keys" || path === "/admin/api-keys") return { key: "api-keys" };
    if (path === "/admin/settings/properties" || path === "/admin/properties") return { key: "properties" };
    return { key: "not-found" };
  }

  const ROUTE_TITLES = {
    overview: "Overview",
    decoys: "Decoys",
    detections: "Detections",
    verified: "Verified agents",
    edge: "Edge sensor",
    bot: "Bot detection",
    ai: "AI detections",
    captcha: "Captcha",
    enforcement: "Enforcement",
    actors: "Actors",
    actor: "Actor",
    domains: "Custom domains",
    "api-keys": "API keys",
    properties: "Properties",
    "not-found": "Not found",
  };

  const RENDERERS = {
    overview: renderOverview,
    decoys: renderDecoys,
    detections: renderDetections,
    verified: renderVerified,
    edge: renderEdge,
    bot: renderBot,
    ai: renderAiDetections,
    captcha: renderCaptcha,
    enforcement: renderEnforcement,
    actors: renderActors,
    actor: renderActor,
    domains: renderDomains,
    "api-keys": renderApiKeys,
    properties: renderProperties,
    "not-found": renderNotFound,
  };

  function navigate(path, options = {}) {
    if (options.replace) history.replaceState({}, "", path);
    else history.pushState({}, "", path);
    handleRoute();
  }

  async function handleRoute() {
    if (!state.user) return;
    const route = parseRoute(location.pathname);
    if (route.legacy) {
      history.replaceState({}, "", route.legacy + location.search);
      return handleRoute();
    }
    if (route.key === "enforcement") {
      const params = new URLSearchParams(location.search);
      const legacyTab = params.get("tab");
      if (legacyTab) {
        const mapped = ENFORCEMENT_LEGACY_TABS[legacyTab] || "overview";
        params.delete("tab");
        const query = params.toString();
        history.replaceState({}, "", "/admin/enforcement/" + mapped + (query ? "?" + query : ""));
        return handleRoute();
      }
    }
    const title = ROUTE_TITLES[route.key] || "Admin";
    document.title = "Klyro | " + title;
    const activeRoute = route.key === "actor" ? "actors" : route.key;
    $$(".sidebar a[data-route]").forEach((link) => {
      if (link.dataset.route === activeRoute) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
    const seq = ++state.renderSeq;
    const view = $("#view");
    view.setAttribute("aria-busy", "true");
    try {
      await RENDERERS[route.key](view, route, seq);
    } catch (error) {
      if (seq === state.renderSeq) {
        view.innerHTML = pageHead(title, "") +
          `<div class="banner banner-danger" role="alert">${esc(error.message || "Could not load this page.")}</div>`;
      }
    } finally {
      if (seq === state.renderSeq) view.removeAttribute("aria-busy");
    }
  }

  function isCurrent(seq) {
    return seq === state.renderSeq;
  }

  function onDocumentClick(event) {
    for (const menu of $$("details.menu[open]")) {
      if (!menu.contains(event.target)) menu.open = false;
    }
    const link = event.target.closest("a[data-link]");
    if (!link) return;
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(link.getAttribute("href"));
  }

  // ---------- Overview ----------

  async function renderOverview(view, route, seq) {
    view.innerHTML = pageHead("Overview", "Live protection status across decoys, detections, verified agents, the edge sensor, and bot detection.") +
      `<p class="muted">Loading overview…</p>`;
    const [decoys, detections, verified, edge, bot, domains] = await Promise.all([
      api("/api/v1/admin/decoys?page_size=100"),
      api("/api/v1/admin/decoy-detections?page_size=1"),
      api("/api/v1/admin/verified-agents/overview?period=24h"),
      api("/api/v1/admin/edge/summary"),
      api("/api/v1/admin/bot/summary"),
      api("/api/v1/admin/decoy-domains?page_size=100"),
    ]);
    if (!isCurrent(seq)) return;
    const items = Array.isArray(decoys.items) ? decoys.items : [];
    const live = items.filter((item) => item.state === "live").length;
    const endpointCount = items.filter((item) => item.decoy_type === "endpoint").length;
    const linkCount = items.length - endpointCount;
    const accesses = items.reduce((sum, item) => sum + Number((item.activity && item.activity.recorded_trap_accesses) || 0), 0);
    const domainItems = Array.isArray(domains.items) ? domains.items : [];
    const verifiedDomains = domainItems.filter((item) => item.verified).length;
    const forged = Number(verified.forged || 0);
    const topDecoys = items.slice().sort((a, b) =>
      Number((b.activity && b.activity.recorded_trap_accesses) || 0) - Number((a.activity && a.activity.recorded_trap_accesses) || 0)
    ).slice(0, 5);
    const platforms = Array.isArray(bot.aiPlatforms) ? bot.aiPlatforms : [];
    const edgeAgents = Array.isArray(edge.agents) ? edge.agents : [];

    view.innerHTML = pageHead("Overview", "Live protection status across decoys, detections, verified agents, the edge sensor, and bot detection.",
      `<a class="btn btn-ghost" href="/admin/decoys" data-link>Manage decoys</a><a class="btn btn-ghost" href="/admin/settings/custom-domains" data-link>Custom domains</a>`) + `
      <div class="tiles">
        ${tile("Decoys", fmtNumber(decoys.total), live + " live · " + endpointCount + " endpoint · " + linkCount + " link")}
        ${tile("Recorded trap accesses", fmtNumber(accesses), "Access visits across listed decoys")}
        ${tile("Detections", fmtNumber(detections.total), "Decoy, test, owner, and sensor records")}
        ${tile("Custom domains", verifiedDomains + "/" + domainItems.length, "Verified custom domains")}
      </div>
      <div class="grid-2">
        <section class="card" aria-labelledby="ov-verified">
          <div class="subhead">
            <h2 id="ov-verified">Verified agents · last 24 hours</h2>
            <a class="btn btn-sm btn-ghost" href="/admin/verified-agents" data-link>Open report</a>
          </div>
          <div class="tiles">
            ${tile("Claimed", fmtNumber(verified.claimed), "Agent claims seen")}
            ${tile("Proven", fmtNumber(verified.proven), "Verified crawler requests")}
            ${tile("Forged", fmtNumber(forged), "Impersonation attempts", forged > 0 ? "tile-danger" : "")}
          </div>
          ${verified.warning ? bannerHtml(esc(verified.warning === "no_verifiable_agent_traffic" ? "Agent traffic was claimed, but no proof was seen." : "Trust range sources are unavailable."), "warn") : ""}
          ${forged > 0 ? bannerHtml(`<strong>${fmtNumber(forged)} impersonation ${forged === 1 ? "attempt" : "attempts"}</strong> in the last 24 hours. <a href="/admin/verified-agents/detections?period=24h&verdict=agent_impersonation" data-link>Review detections</a>`, "danger") : ""}
          <p class="card-sub" style="margin-bottom:0">Range status: ${esc(verified.rangeStatus || "unknown")} · Unproven claims: ${fmtNumber(verified.unproven)}</p>
        </section>
        <section class="card" aria-labelledby="ov-edge">
          <div class="subhead">
            <h2 id="ov-edge">Edge sensor · last 24 hours</h2>
            <a class="btn btn-sm btn-ghost" href="/admin/edge" data-link>Open sensor</a>
          </div>
          <div class="tiles">
            ${tile("Requests", fmtNumber(edge.requests24h), fmtNumber(edge.requestsTotal) + " all time")}
            ${tile("Blocked", fmtNumber(edge.blocked24h), fmtNumber(edge.wouldBlock24h) + " would block")}
            ${tile("Impersonations", fmtNumber(edge.impersonations24h), "Forged agent claims", Number(edge.impersonations24h || 0) > 0 ? "tile-danger" : "")}
          </div>
          <p class="card-sub">Mode: <strong>${esc(edge.mode || "monitor")}</strong> · Enabled: ${edge.enabled ? "yes" : "no"} · Verified crawlers 24h: ${fmtNumber(edge.verifiedCrawlers24h)} · Scripted clients 24h: ${fmtNumber(edge.scriptedClients24h)}</p>
          ${edgeAgents.length ? `<p class="card-sub" style="margin-bottom:0">Top agents this week: ${edgeAgents.slice(0, 5).map((item) => esc(item.agent) + " (" + fmtNumber(item.requests) + ")").join(", ")}</p>` : ""}
        </section>
      </div>
      <div class="grid-2">
        <section class="card" aria-labelledby="ov-bot">
          <div class="subhead">
            <h2 id="ov-bot">Bot detection</h2>
            <a class="btn btn-sm btn-ghost" href="/admin/bot" data-link>Open bot detection</a>
          </div>
          <div class="tiles">
            ${tile("Detections 24h", fmtNumber(bot.detections24h), fmtNumber(bot.detections7d) + " in 7 days")}
            ${tile("Heartbeats 24h", fmtNumber(bot.heartbeats24h), "Last: " + (bot.lastHeartbeatAt ? String(bot.lastHeartbeatAt).slice(0, 16).replace("T", " ") + " UTC" : "none yet"))}
          </div>
          <p class="card-sub" style="margin-bottom:0">AI platforms: ${platforms.length ? platforms.map((item) => esc(item.platform) + " (" + fmtNumber(item.sessions) + ")").join(", ") : "no referred AI sessions yet"}</p>
        </section>
        <section class="card" aria-labelledby="ov-decoys">
          <div class="subhead">
            <h2 id="ov-decoys">Top decoys by recorded accesses</h2>
            <a class="btn btn-sm btn-ghost" href="/admin/decoys" data-link>All decoys</a>
          </div>
          ${topDecoys.length ? topDecoys.map((item) => {
            const st = STATE_LABELS[item.state] || [item.state, "badge"];
            const count = Number((item.activity && item.activity.recorded_trap_accesses) || 0);
            return `<div class="record"><strong>${esc(item.name)} ${badgeHtml(st[0], st[1])}</strong>
              <span class="muted">${esc(item.decoy_type === "endpoint" ? "API endpoint" : "Honeypot link")} · ${esc(item.path)} · ${fmtNumber(count)} recorded ${count === 1 ? "access" : "accesses"}</span></div>`;
          }).join("") : emptyHtml("No decoys yet. Create a decoy to start recording access attempts.")}
        </section>
      </div>`;
  }

  // ---------- Decoys ----------

  function isoDateInput(value) {
    if (!value) return "";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    const pad = (number) => String(number).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  }

  async function renderDecoys(view, route, seq) {
    const params = new URLSearchParams(location.search);
    const filters = {
      page: Math.max(1, parseInt(params.get("page") || "1", 10) || 1),
      status: ["all", "active", "inactive"].includes(params.get("status")) ? params.get("status") : "all",
      type: ["all", "link", "endpoint"].includes(params.get("type")) ? params.get("type") : "all",
      sort: ["created", "accesses", "status"].includes(params.get("sort")) ? params.get("sort") : "created",
      search: (params.get("search") || "").slice(0, 64),
    };
    view.innerHTML = pageHead("Decoys", "Design links and API endpoints that catch scanners, bots, and attackers. Shared decoys use Klyro subdomains; custom domains answer only on verified hosts.",
      `<button type="button" class="btn btn-primary" id="new-decoy">Create decoy</button><button type="button" class="btn btn-ghost" id="open-endpoint-metrics">Endpoint metrics</button><button type="button" class="btn btn-ghost" id="refresh-decoys">Refresh</button>`) + `
      <form class="toolbar" id="decoy-filters" role="search" aria-label="Filter decoys">
        <div class="field"><label for="df-search">Search short code</label><input id="df-search" name="search" type="search" maxlength="64" placeholder="e.g. 55f14d" value="${esc(filters.search)}"></div>
        <div class="field narrow"><label for="df-status">Status</label><select id="df-status" name="status">${options([["all", "All statuses"], ["active", "Active"], ["inactive", "Inactive"]], filters.status)}</select></div>
        <div class="field narrow"><label for="df-type">Type</label><select id="df-type" name="type">${options([["all", "All types"], ["link", "Honeypot links"], ["endpoint", "API endpoints"]], filters.type)}</select></div>
        <div class="field narrow"><label for="df-sort">Sort by</label><select id="df-sort" name="sort">${options([["created", "Created (newest)"], ["accesses", "Recorded accesses"], ["status", "Active status"]], filters.sort)}</select></div>
        <div class="toolbar-actions"><button type="submit" class="btn btn-sm">Apply filters</button></div>
      </form>
      <div id="decoys-list"><div class="empty">Loading decoys…</div></div>`;

    let domainsCache = null;
    let propertiesCache = null;

    function syncUrl() {
      const qs = new URLSearchParams();
      if (filters.page > 1) qs.set("page", String(filters.page));
      if (filters.status !== "all") qs.set("status", filters.status);
      if (filters.type !== "all") qs.set("type", filters.type);
      if (filters.sort !== "created") qs.set("sort", filters.sort);
      if (filters.search) qs.set("search", filters.search);
      const query = qs.toString();
      history.replaceState({}, "", "/admin/decoys" + (query ? "?" + query : ""));
    }

    async function loadCatalog() {
      if (!domainsCache) {
        try { domainsCache = await api("/api/v1/admin/decoy-domains?page_size=100"); }
        catch (error) { domainsCache = { items: [] }; }
      }
      if (!propertiesCache) {
        try { propertiesCache = await api("/api/v1/admin/properties?page_size=100"); }
        catch (error) { propertiesCache = { items: [] }; }
      }
      return {
        domains: Array.isArray(domainsCache.items) ? domainsCache.items : [],
        properties: Array.isArray(propertiesCache.items) ? propertiesCache.items : [],
      };
    }

    async function load() {
      const list = $("#decoys-list", view);
      if (!list) return;
      const qs = new URLSearchParams();
      qs.set("page", String(filters.page));
      qs.set("page_size", String(PAGE_SIZE_DECOYS));
      if (filters.status !== "all") qs.set("status", filters.status);
      if (filters.type !== "all") qs.set("type", filters.type);
      if (filters.sort !== "created") qs.set("sort", filters.sort);
      if (filters.search) qs.set("search", filters.search);
      list.innerHTML = `<div class="empty">Loading decoys…</div>`;
      try {
        const data = await api("/api/v1/admin/decoys?" + qs.toString());
        if (!isCurrent(seq) || !$("#decoys-list", view)) return;
        renderList(data);
      } catch (error) {
        if (isCurrent(seq) && $("#decoys-list", view)) {
          list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
        }
      }
    }

    function renderList(data) {
      const list = $("#decoys-list", view);
      const items = Array.isArray(data.items) ? data.items : [];
      const byId = new Map(items.map((item) => [Number(item.id), item]));
      const columns = [
        { key: "name", label: "Name" },
        { key: "status", label: "Status" },
        { key: "clearance", label: "Clearance" },
        { key: "action", label: "Configured action" },
        { key: "delivery", label: "Link delivery" },
        { key: "accesses", label: "Recorded accesses", num: true },
        { key: "created", label: "Created" },
        { key: "actions", label: "Actions" },
      ];
      const rows = items.map((item) => {
        const statusInfo = STATE_LABELS[item.state] || [item.state, "badge"];
        const isEndpoint = item.decoy_type === "endpoint";
        const activity = item.activity || {};
        const accesses = Number(activity.recorded_trap_accesses || 0);
        const tests = Number(activity.recorded_test_accesses || 0);
        const owners = Number(activity.recorded_owner_accesses || 0);
        const measured = activity.exposure_status === "measured_lower_bound";
        const delivery = measured
          ? `<span class="cell-main">At least ${fmtNumber(activity.delivered_link_accesses || 0)}</span><span class="sub">Delivered link accesses</span>`
          : `<span class="cell-main">Unknown</span><span class="sub">No delivery receipts reported</span>`;
        return {
          name: `<span class="cell-main">${esc(item.name)}</span> ${badgeHtml(isEndpoint ? "API endpoint" : "Honeypot link", isEndpoint ? "badge-info" : "")}
            <span class="sub wrap-anywhere">${item.url ? esc(item.url) : "No URL (no shared domain configured)"}</span>`,
          status: badgeHtml(statusInfo[0], statusInfo[1]),
          clearance: `Detection only`,
          action: esc(ACTION_LABELS[item.trigger_action] || item.trigger_action),
          delivery,
          accesses: `<span class="cell-main">${fmtNumber(accesses)}</span>${(tests || owners) ? `<span class="sub">${fmtNumber(tests)} test · ${fmtNumber(owners)} owner</span>` : ""}${item.click_limit ? `<span class="sub">Limit ${fmtNumber(item.click_limit)}</span>` : ""}`,
          created: fmtDate(item.created_at),
          actions: `<details class="menu"><summary aria-label="Actions for ${esc(item.name)}">Actions</summary><div class="menu-panel">
            <button type="button" data-decoy-action="copy" data-id="${item.id}">Copy URL</button>
            <button type="button" data-decoy-action="toggle" data-id="${item.id}">${item.state === "live" ? "Pause" : "Resume"}</button>
            <button type="button" data-decoy-action="edit" data-id="${item.id}">Edit</button>
            ${isEndpoint ? `<button type="button" data-decoy-action="metrics" data-id="${item.id}">Endpoint metrics</button>` : ""}
            <button type="button" data-decoy-action="details" data-id="${item.id}">Activity details</button>
            <button type="button" data-decoy-action="detections" data-id="${item.id}">View detections</button>
            <button type="button" class="danger" data-decoy-action="delete" data-id="${item.id}">Delete</button>
          </div></details>`,
        };
      });
      list.innerHTML = tableHtml(columns, rows,
        "Decoys",
        filters.search ? "No decoys matched that short code." : "No decoys yet. Choose Create decoy to add one.") +
        (Number(data.total || 0) > 0 ? pagerHtml(Number(data.total || 0), Number(data.page || 1), Number(data.page_size || PAGE_SIZE_DECOYS), Boolean(data.has_more)) : "");

      $$("[data-pager]", list).forEach((button) => button.addEventListener("click", () => {
        filters.page = button.dataset.pager === "next" ? filters.page + 1 : Math.max(1, filters.page - 1);
        syncUrl();
        load();
      }));

      $$("[data-decoy-action]", list).forEach((button) => button.addEventListener("click", async () => {
        closeMenus();
        const item = byId.get(Number(button.dataset.id));
        if (!item) return;
        const action = button.dataset.decoyAction;
        try {
          if (action === "copy") {
            if (!item.url) { notify("This decoy has no URL because no shared domain is configured.", "error"); return; }
            await copyText(item.url);
          } else if (action === "detections") {
            navigate("/admin/detections?decoy_id=" + item.id);
          } else if (action === "details") {
            openDecoyDetailsDialog(item);
          } else if (action === "metrics") {
            await openEndpointMetricsDialog(item);
          } else if (action === "edit") {
            const catalog = await loadCatalog();
            openDecoyDialog({
              decoy: item,
              domains: catalog.domains.filter((domain) => domain.verified),
              properties: catalog.properties,
              onSaved: async () => { notify("Decoy updated."); await load(); },
            });
          } else if (action === "delete") {
            const ok = await confirmDialog({
              title: "Delete decoy?",
              message: `Delete "${item.name}"? Recorded detections stay, but their link to this decoy is removed.`,
              confirmLabel: "Delete decoy",
              danger: true,
            });
            if (!ok) return;
            await api("/api/v1/admin/decoys/" + item.id, { method: "DELETE" });
            notify("Decoy deleted.");
            await load();
          } else if (action === "toggle") {
            const resuming = item.state !== "live";
            if (resuming && Array.isArray(item.resume_clears) && item.resume_clears.length > 0) {
              const clears = item.resume_clears.map((key) => key === "expires_at" ? "expiry date" : key === "click_limit" ? "click limit" : key).join(" and ");
              const ok = await confirmDialog({
                title: "Resume decoy?",
                message: `Resuming clears the ${clears} that stopped this decoy.`,
                confirmLabel: "Resume decoy",
              });
              if (!ok) return;
            }
            await api("/api/v1/admin/decoys/" + item.id, { method: "PATCH", body: { is_active: !item.is_active } });
            notify(resuming ? "Decoy resumed." : "Decoy paused.");
            await load();
          }
        } catch (error) {
          notify(error.message || "Action failed.", "error");
        }
      }));
    }

    async function openEndpointMetricsDialog(preselected) {
      let decoys = [];
      try {
        const data = await api("/api/v1/admin/decoys?type=endpoint&page_size=100");
        decoys = Array.isArray(data.items) ? data.items : [];
      } catch (error) {
        decoys = [];
      }
      const selectedId = preselected ? String(preselected.id) : "";
      const body = `
        <div class="field-row">
          <div class="field"><label for="em-decoy">Endpoint decoy</label><select id="em-decoy"><option value="">All endpoint decoys</option>${decoys.map((item) => `<option value="${esc(item.id)}" ${String(item.id) === selectedId ? "selected" : ""}>${esc(item.name)} (#${esc(item.id)})</option>`).join("")}</select></div>
          <div class="field narrow"><label for="em-days">Period</label><select id="em-days">${options([["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]], "30")}</select></div>
        </div>
        <div id="em-results" aria-live="polite"><div class="empty">Loading endpoint metrics…</div></div>`;
      openDialog({
        title: "Endpoint metrics",
        wide: true,
        body,
        onOpen(dialog) {
          const decoySelect = $("#em-decoy", dialog);
          const daysSelect = $("#em-days", dialog);
          const results = $("#em-results", dialog);
          async function loadMetrics() {
            results.innerHTML = `<div class="empty">Loading endpoint metrics…</div>`;
            const qs = new URLSearchParams();
            qs.set("days", daysSelect.value);
            if (decoySelect.value) qs.set("decoy_id", decoySelect.value);
            try {
              const data = await api("/api/v1/admin/endpoint-metrics?" + qs.toString());
              if (!results.isConnected) return;
              const attackRows = (Array.isArray(data.attack_type_distribution) ? data.attack_type_distribution : []).map((item) => ({
                type: `<span class="chip">${esc(item.attack_type)}</span>`,
                count: fmtNumber(item.count),
              }));
              const methodRows = (Array.isArray(data.http_method_usage) ? data.http_method_usage : []).map((item) => ({
                method: `<code>${esc(item.method)}</code>`,
                count: fmtNumber(item.count),
              }));
              results.innerHTML = `
                <div class="tiles">
                  ${tile("Request volume", fmtNumber(data.request_volume), "Recorded access requests")}
                  ${tile("Unique IPs", fmtNumber(data.unique_ips), "Keyed client addresses")}
                  ${tile("Attacks detected", fmtNumber(data.attacks_detected), "Requests with matched signatures")}
                </div>
                <div class="grid-2">
                  <section class="card" aria-labelledby="em-attacks-title">
                    <h2 id="em-attacks-title">Attack type distribution</h2>
                    ${tableHtml([{ key: "type", label: "Attack type" }, { key: "count", label: "Detections", num: true }], attackRows, "Attack type distribution", "No attack signatures matched in this period.")}
                  </section>
                  <section class="card" aria-labelledby="em-methods-title">
                    <h2 id="em-methods-title">HTTP method usage</h2>
                    ${tableHtml([{ key: "method", label: "Method" }, { key: "count", label: "Requests", num: true }], methodRows, "HTTP method usage", "No endpoint requests in this period.")}
                  </section>
                </div>
                <p class="muted small" style="margin:0">Period: ${esc(String(data.days))} days · ${esc(data.since)} to ${esc(data.until)}. Tests and owner visits are excluded.</p>`;
            } catch (error) {
              if (results.isConnected) {
                results.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message || "Could not load endpoint metrics.")}</div>`;
              }
            }
          }
          decoySelect.addEventListener("change", loadMetrics);
          daysSelect.addEventListener("change", loadMetrics);
          loadMetrics();
        },
      });
    }

    function openDecoyDetailsDialog(decoy) {
      const activity = decoy.activity || {};
      const rows = [
        ["Name", esc(decoy.name) + " (" + esc(decoy.short_code) + ")"],
        ["Type", decoy.decoy_type === "endpoint" ? "API endpoint" : "Honeypot link"],
        ["URL", decoy.url ? `<code class="wrap-anywhere">${esc(decoy.url)}</code>` : "—"],
        ["State", badgeHtml((STATE_LABELS[decoy.state] || [decoy.state])[0], (STATE_LABELS[decoy.state] || ["", "badge"])[1])],
        ["Configured action", esc(ACTION_LABELS[decoy.trigger_action] || decoy.trigger_action)],
        ["Property", decoy.property_id === null || decoy.property_id === undefined ? "None" : "#" + esc(decoy.property_id)],
        ["Recorded trap accesses", fmtNumber(activity.recorded_trap_accesses)],
        ["Recorded test accesses", fmtNumber(activity.recorded_test_accesses)],
        ["Recorded owner accesses", fmtNumber(activity.recorded_owner_accesses)],
        ["Access counts status", esc(activity.access_counts_status || "unknown")],
        ["Exposure status", esc(activity.exposure_status || "unknown")],
        ["Trap-containing responses", activity.trap_containing_responses === null || activity.trap_containing_responses === undefined ? "—" : fmtNumber(activity.trap_containing_responses)],
        ["Delivery coverage", activity.delivery_coverage ? chipsHtml(activity.delivery_coverage) : "—"],
        ["Delivered link accesses (7 days)", fmtNumber(activity.delivered_link_accesses)],
        ["Late delivered link accesses (7 days)", fmtNumber(activity.late_delivered_link_accesses)],
        ["Unmatched delivery ID accesses (7 days)", fmtNumber(activity.unmatched_delivery_id_accesses)],
        ["Host probe accesses (7 days)", fmtNumber(activity.host_probe_accesses)],
        ["Unlinked accesses (7 days)", fmtNumber(activity.unlinked_accesses)],
        ["Delivery reporters", chipsHtml(activity.delivery_reporter_ids || [])],
        ["Last delivery acknowledgement", fmtDate(activity.delivery_last_acknowledged_at)],
        ["Rejected receipt attempts today", fmtNumber(activity.delivery_property_rejected_attempts_utc_day)],
        ["Rejected checkpoint attempts today", fmtNumber(activity.delivery_producer_rejected_attempts_utc_day)],
        ["Producer offered (lower bound)", fmtNumber(activity.delivery_producer_offered_lower_bound)],
        ["Producer dropped overflow (lower bound)", fmtNumber(activity.delivery_producer_dropped_overflow_lower_bound)],
        ["Producer dropped stale (lower bound)", fmtNumber(activity.delivery_producer_dropped_stale_lower_bound)],
        ["Producer failed flushes (lower bound)", fmtNumber(activity.delivery_producer_failed_flushes_lower_bound)],
        ["Count basis", esc(activity.count_basis || "—")],
      ];
      if (decoy.decoy_type === "endpoint") {
        rows.splice(4, 0,
          ["Allowed methods", decoy.allowed_methods && decoy.allowed_methods.length ? chipsHtml(decoy.allowed_methods) : "All methods"],
          ["Capture request bodies", decoy.capture_body ? "Yes" : "No"],
          ["Expected content type", decoy.expected_content_type ? `<code>${esc(decoy.expected_content_type)}</code>` : "Any"]);
      }
      openDialog({
        title: "Activity details",
        body: `<dl class="dl">${rows.map(([label, value]) => `<dt>${esc(label)}</dt><dd>${value}</dd>`).join("")}</dl>`,
      });
    }

    function openDecoyDialog(config) {
      const { decoy, domains, properties, onSaved } = config;
      const isEdit = Boolean(decoy);
      const type = decoy ? decoy.decoy_type : "link";
      const action = decoy ? decoy.trigger_action : "log";
      const methods = decoy && Array.isArray(decoy.allowed_methods) ? decoy.allowed_methods : [];
      const currentHosting = decoy && decoy.hosting === "custom" && decoy.custom_domain_id !== null && decoy.custom_domain_id !== undefined
        ? String(decoy.custom_domain_id) : "shared";
      const propertyValue = decoy && decoy.property_id !== null && decoy.property_id !== undefined ? String(decoy.property_id) : "";
      const poisonText = decoy && decoy.poison_content !== null && decoy.poison_content !== undefined
        ? (typeof decoy.poison_content === "string" ? decoy.poison_content : JSON.stringify(decoy.poison_content)) : "";
      const hostingOptions = [["shared", "Shared domain (Klyro subdomain)"]];
      for (const domain of domains) hostingOptions.push([String(domain.id), domain.domain]);
      const body = `
        <fieldset class="fieldset">
          <legend>Decoy type</legend>
          <div class="radio-cards">
            <label class="radio-card"><input type="radio" name="decoy_type" value="link" ${type === "link" ? "checked" : ""} ${isEdit ? "disabled" : ""}>
              <span><strong>Honeypot link</strong><span>A fake page that records every visitor.</span></span></label>
            <label class="radio-card"><input type="radio" name="decoy_type" value="endpoint" ${type === "endpoint" ? "checked" : ""} ${isEdit ? "disabled" : ""}>
              <span><strong>API endpoint</strong><span>A fake API route that records methods, headers, and attack payloads.</span></span></label>
          </div>
          ${isEdit ? `<span class="hint">The decoy type cannot be changed after creation.</span>` : ""}
        </fieldset>
        <div class="field"><label for="dc-name">Name</label><input id="dc-name" name="name" type="text" maxlength="100" required value="${esc(decoy ? decoy.name : "")}" placeholder="e.g. Admin backup API"></div>
        <div class="field-row">
          <div class="field"><label for="dc-hosting">Hosting</label><select id="dc-hosting" name="hosting">${options(hostingOptions, currentHosting)}</select>${domains.length === 0 ? `<span class="hint">No verified custom domains yet. Add and verify one under Custom domains.</span>` : ""}</div>
          <div class="field"><label for="dc-path">Path</label><input id="dc-path" name="path" type="text" maxlength="512" required value="${esc(decoy ? decoy.path : "/")}" placeholder="/admin/backup.zip"><span class="hint" id="dc-path-hint"></span></div>
        </div>
        <div class="field"><span class="field-label">URL preview</span><output id="dc-url-preview" class="form-note mono wrap-anywhere" style="display:block;margin:0">—</output></div>
        <div class="field-row">
          <div class="field"><label for="dc-action">Action on detection</label><select id="dc-action" name="trigger_action">${options([["log", "Log only (200 OK)"], ["block", "Block (403)"], ["poison", "Poison response (fake JSON)"], ["redirect", "Redirect (302)"]], action)}</select></div>
          <div class="field"><label for="dc-property">Property</label><select id="dc-property" name="property_id"><option value="">No property</option>${properties.map((property) => `<option value="${property.id}" ${String(property.id) === propertyValue ? "selected" : ""}>${esc(property.name)}</option>`).join("")}</select><span class="hint">Assign a property to measure link delivery.</span></div>
        </div>
        <div class="conditional" id="dc-endpoint-fields" ${type === "endpoint" ? "" : "hidden"}>
          <fieldset class="fieldset">
            <legend>Endpoint behavior</legend>
            <div class="field"><span class="field-label">Allowed HTTP methods</span>
              <div class="check-list">${["GET", "POST", "PUT", "DELETE", "PATCH"].map((method) => `<label class="check"><input type="checkbox" name="allowed_methods" value="${method}" ${methods.includes(method) ? "checked" : ""}><span>${method}</span></label>`).join("")}</div>
              <span class="hint">Leave all unchecked to allow every method. Other methods get 405 with no detection.</span>
            </div>
            <div class="field"><label for="dc-content-type">Expected content type</label><select id="dc-content-type" name="expected_content_type">${options([["any", "Any"], ["application/json", "application/json"], ["text/xml", "text/xml"], ["application/x-www-form-urlencoded", "application/x-www-form-urlencoded"], ["multipart/form-data", "multipart/form-data"]], decoy && decoy.expected_content_type ? decoy.expected_content_type : "any")}</select><span class="hint">Mass assignment runs only on JSON bodies. XXE runs only on XML bodies.</span></div>
            <label class="check"><input type="checkbox" name="capture_body" ${!decoy || decoy.capture_body ? "checked" : ""}><span>Capture request bodies (POST, PUT, DELETE, PATCH; scans the first 1 MB and stores the first 10 KB)</span></label>
          </fieldset>
        </div>
        <div class="conditional" id="dc-redirect-fields" ${action === "redirect" ? "" : "hidden"}>
          <div class="field"><label for="dc-redirect">Redirect URL</label><input id="dc-redirect" name="redirect_url" type="text" maxlength="2048" value="${esc(decoy && decoy.redirect_url ? decoy.redirect_url : "")}" placeholder="https://example.com/page"></div>
        </div>
        <div class="conditional" id="dc-poison-fields" ${action === "poison" ? "" : "hidden"}>
          <div class="field"><label for="dc-poison">Poison content (JSON)</label><textarea id="dc-poison" name="poison_content" maxlength="16384" placeholder='{"status":"success"}'>${esc(poisonText)}</textarea><span class="hint">Leave empty to return the default fake response for this decoy type.</span></div>
        </div>
        <div class="field-row-3">
          <div class="field"><label for="dc-limit">Click limit</label><input id="dc-limit" name="click_limit" type="number" min="1" max="1000000" step="1" value="${decoy && decoy.click_limit !== null && decoy.click_limit !== undefined ? esc(decoy.click_limit) : ""}" placeholder="Unlimited"></div>
          <div class="field"><label for="dc-expiry">Expiry date</label><input id="dc-expiry" name="expires_date" type="date" value="${esc(decoy ? isoDateInput(decoy.expires_at) : "")}"><span class="hint">Starts at 00:00 in this browser's time zone.</span></div>
          <div class="field"><span class="field-label">State</span><label class="check"><input type="checkbox" name="is_active" ${!decoy || decoy.is_active ? "checked" : ""}><span>Active (serves requests)</span></label></div>
        </div>
        <div class="field"><label for="dc-description">Description</label><textarea id="dc-description" name="description" maxlength="1000">${esc(decoy ? decoy.description : "")}</textarea></div>`;

      openDialog({
        title: isEdit ? "Edit decoy" : "Create decoy",
        body,
        wide: true,
        submitLabel: isEdit ? "Save changes" : "Create decoy",
        onOpen(dialog) {
          const hostingSelect = $("#dc-hosting", dialog);
          const pathInput = $("#dc-path", dialog);
          const actionSelect = $("#dc-action", dialog);
          const endpointFields = $("#dc-endpoint-fields", dialog);
          const redirectFields = $("#dc-redirect-fields", dialog);
          const poisonFields = $("#dc-poison-fields", dialog);
          const preview = $("#dc-url-preview", dialog);
          const pathHint = $("#dc-path-hint", dialog);
          let selectedType = type;
          const updateVisibility = () => {
            const endpoint = selectedType === "endpoint";
            endpointFields.hidden = !endpoint;
            redirectFields.hidden = actionSelect.value !== "redirect";
            poisonFields.hidden = actionSelect.value !== "poison";
            pathHint.textContent = endpoint ? "Exact path for this API endpoint." : "Any path on a shared decoy opens the trap; custom domains use the exact path.";
          };
          const updatePreview = () => {
            const path = pathInput.value.trim() || "/";
            if (hostingSelect.value === "shared") {
              let base = "d." + location.hostname;
              if (decoy && decoy.hosting === "shared" && decoy.url) {
                try {
                  const host = new URL(decoy.url).hostname;
                  base = host.split(".").slice(1).join(".");
                } catch (error) { /* keep default */ }
              }
              preview.textContent = "https://" + (decoy && decoy.hosting === "shared" ? decoy.short_code : "<short-code>") + "." + base + path;
            } else {
              const selected = hostingSelect.selectedOptions[0];
              preview.textContent = "https://" + (selected ? selected.textContent : "<custom-domain>") + path;
            }
          };
          $$('input[name="decoy_type"]', dialog).forEach((radio) => radio.addEventListener("change", () => {
            if (radio.checked) { selectedType = radio.value; updateVisibility(); }
          }));
          actionSelect.addEventListener("change", updateVisibility);
          hostingSelect.addEventListener("change", updatePreview);
          pathInput.addEventListener("input", updatePreview);
          updateVisibility();
          updatePreview();
        },
        onSubmit: async (form, dialog) => {
          const fd = new FormData(form);
          const chosenType = isEdit ? type : (dialog.querySelector('input[name="decoy_type"]:checked')?.value || "link");
          const payload = {};
          if (!isEdit) payload.decoy_type = chosenType;
          payload.name = String(fd.get("name") || "").trim();
          if (!payload.name) throw new Error("Name is required.");
          const path = String(fd.get("path") || "").trim();
          if (!path || path[0] !== "/") throw new Error("Path must start with /.");
          payload.path = path;
          const hosting = String(fd.get("hosting") || "shared");
          payload.custom_domain_id = hosting === "shared" ? null : Number(hosting);
          payload.trigger_action = String(fd.get("trigger_action") || "log");
          const propertyRaw = String(fd.get("property_id") || "");
          payload.property_id = propertyRaw ? Number(propertyRaw) : null;
          payload.description = String(fd.get("description") || "");
          if (payload.trigger_action === "redirect") {
            const redirect = String(fd.get("redirect_url") || "").trim();
            if (!redirect) throw new Error("Redirect URL is required for the redirect action.");
            payload.redirect_url = redirect;
          } else {
            payload.redirect_url = null;
          }
          if (payload.trigger_action === "poison") {
            const rawPoison = String(fd.get("poison_content") || "").trim();
            if (rawPoison) {
              try { payload.poison_content = JSON.parse(rawPoison); }
              catch (error) { throw new Error("Poison content must be valid JSON."); }
            } else {
              payload.poison_content = null;
            }
          } else {
            payload.poison_content = null;
          }
          const limitRaw = String(fd.get("click_limit") || "").trim();
          if (limitRaw) {
            const limit = Number(limitRaw);
            if (!Number.isInteger(limit) || limit < 1 || limit > 1000000) throw new Error("Click limit must be between 1 and 1,000,000.");
            payload.click_limit = limit;
          } else {
            payload.click_limit = null;
          }
          const dateRaw = String(fd.get("expires_date") || "");
          if (dateRaw) {
            const parts = dateRaw.split("-").map(Number);
            const local = new Date(parts[0], parts[1] - 1, parts[2], 0, 0, 0, 0);
            if (Number.isNaN(local.getTime())) throw new Error("Expiry date is invalid.");
            if (!isEdit && local.getTime() <= Date.now()) throw new Error("Expiry date must be in the future.");
            payload.expires_at = local.toISOString();
          } else {
            payload.expires_at = null;
          }
          payload.is_active = fd.get("is_active") === "on";
          if (chosenType === "endpoint") {
            payload.allowed_methods = fd.getAll("allowed_methods").map(String);
            payload.capture_body = fd.get("capture_body") === "on";
            const contentType = String(fd.get("expected_content_type") || "any");
            payload.expected_content_type = contentType === "any" ? null : contentType;
          } else {
            payload.allowed_methods = [];
            payload.capture_body = false;
            payload.expected_content_type = null;
          }
          const saved = isEdit
            ? await api("/api/v1/admin/decoys/" + decoy.id, { method: "PATCH", body: payload })
            : await api("/api/v1/admin/decoys", { method: "POST", body: payload });
          await onSaved(saved);
          return false;
        },
      });
    }

    $("#decoy-filters", view)?.addEventListener("submit", (event) => {
      event.preventDefault();
      const fd = new FormData(event.currentTarget);
      filters.search = String(fd.get("search") || "").trim().slice(0, 64);
      filters.status = String(fd.get("status") || "all");
      filters.type = String(fd.get("type") || "all");
      filters.sort = String(fd.get("sort") || "created");
      filters.page = 1;
      syncUrl();
      load();
    });
    $("#refresh-decoys", view)?.addEventListener("click", () => load());
    $("#open-endpoint-metrics", view)?.addEventListener("click", () => { openEndpointMetricsDialog(null); });
    $("#new-decoy", view)?.addEventListener("click", async () => {
      try {
        const catalog = await loadCatalog();
        openDecoyDialog({
          decoy: null,
          domains: catalog.domains.filter((domain) => domain.verified),
          properties: catalog.properties,
          onSaved: async () => {
            notify("Decoy created.");
            filters.page = 1;
            syncUrl();
            await load();
          },
        });
      } catch (error) {
        notify(error.message || "Could not load domains and properties.", "error");
      }
    });

    await load();
  }

  // ---------- Detections ----------

  function bandedThreshold(value) {
    const score = Number(value);
    if (!Number.isFinite(score) || score <= 0) return 80;
    const clamped = Math.max(1, Math.min(100, Math.floor(score)));
    if (clamped >= 10) return Math.max(10, Math.floor(clamped / 10) * 10);
    return clamped;
  }

  function openDetectionDialog(detection) {
    const signatures = Array.isArray(detection.attack_signatures) ? detection.attack_signatures : [];
    const mitre = detection.mitre;
    const mitreHtml = mitre
      ? `${esc(mitre.tactic?.name || "")} (${esc(mitre.tactic?.id || "")}) · confidence ${esc(mitre.confidence || "")}<span class="sub">${(mitre.techniques || []).map((technique) => esc(technique.id + " " + technique.name)).join(", ")}</span>`
      : "—";
    const metadata = detection.metadata === null || detection.metadata === undefined
      ? "—" : `<pre class="code">${esc(JSON.stringify(detection.metadata, null, 2))}</pre>`;
    const requestBody = detection.metadata && typeof detection.metadata === "object" && typeof detection.metadata.request_body === "string"
      ? detection.metadata.request_body : "";
    const rows = [
      ["Detection ID", esc(detection.id)],
      ["Created", fmtDate(detection.created_at)],
      ["Source", esc(detection.source || "decoy_link")],
      ["Kind", badgeHtml((KIND_LABELS[detection.kind] || [detection.kind || "—"])[0], detection.kind === "sensor" ? "badge-info" : detection.kind === "test" ? "badge-warn" : "")],
      ["Decoy", detection.decoy_name ? esc(detection.decoy_name) + (detection.decoy_id ? " (#" + esc(detection.decoy_id) + ")" : "") : "—"],
      ["Property", detection.property_id === null || detection.property_id === undefined ? "—" : "#" + esc(detection.property_id)],
      ["Method", `<code>${esc(detection.request_method || detection.method || "—")}</code>`],
      ["Path", `<code class="wrap-anywhere">${esc(detection.path || "—")}</code>`],
      ["Host", esc(detection.host || "—")],
      ["Arrival", detection.arrival ? esc(ARRIVAL_LABELS[detection.arrival] || detection.arrival) : "—"],
      ["Delivery ID", detection.delivery_id ? `<code>${esc(detection.delivery_id)}</code>` : "—"],
      ["IP hash", detection.ip_hash ? `<code>${esc(detection.ip_hash)}</code>` : "—"],
      ["User agent", detection.user_agent ? `<span class="wrap-anywhere">${esc(detection.user_agent)}</span>` : "—"],
      ["Content type", detection.content_type ? `<code>${esc(detection.content_type)}</code>` : "—"],
      ["Request body size", fmtNumber(detection.request_body_size) + " bytes"],
      ["Authorization header", detection.has_auth_header ? "Present" : "Absent"],
      ["Attack signatures", chipsHtml(signatures)],
      ["Attack signature score", fmtNumber(detection.attack_signature_score)],
      ["Unified score", fmtNumber(detection.unified_score)],
      ["Threat category", detection.threat_category ? badgeHtml(detection.threat_category, detection.threat_category === "attacker" ? "badge-danger" : "badge-warn") : "—"],
      ["MITRE ATT&CK", mitreHtml],
    ];
    const evidence = [];
    if (detection.ip_hash) evidence.push(["IP hash (keyed)", detection.ip_hash]);
    if (detection.user_agent) evidence.push(["User agent", detection.user_agent]);
    const respondThreshold = bandedThreshold(detection.unified_score);
    const dialog = openDialog({
      title: `Detection #${detection.id}`,
      wide: true,
      body: `<div class="page-actions" style="margin-bottom:14px">
          <button type="button" class="btn btn-sm btn-primary" id="det-respond">Respond to detections like this</button>
        </div>
        ${evidence.length ? `<div class="field" style="margin-bottom:12px"><span class="field-label">Values enforcement keys on</span><div class="chips">${evidence.map(([label, value]) => `<button type="button" class="btn btn-sm" data-copy-value="${esc(value)}">Copy ${esc(label.toLowerCase())}</button>`).join("")}</div></div>` : ""}
        <dl class="dl">${rows.map(([label, value]) => `<dt>${esc(label)}</dt><dd>${value}</dd>`).join("")}</dl>
        <div class="field" style="margin-top:14px"><span class="field-label">Stored request body</span>
          ${requestBody ? `<pre class="code">${esc(requestBody)}</pre>` : `<p class="muted small" style="margin:0">${detection.source === "endpoint" ? "No request body was captured." : "Request bodies are captured only for endpoint decoys."}</p>`}
        </div>
        <div class="field"><span class="field-label">Detection metadata</span>${metadata === "—" ? `<p class="muted small" style="margin:0">—</p>` : metadata}</div>
        <section class="card" style="margin-top:14px" aria-labelledby="det-actor-title">
          <h2 id="det-actor-title">Actor history</h2>
          <div id="det-actor-history"><p class="muted small" style="margin:0">Loading actor history…</p></div>
        </section>`,
      onOpen(dialog) {
        $$("[data-copy-value]", dialog).forEach((button) => button.addEventListener("click", () => copyText(button.dataset.copyValue)));
        $("#det-respond", dialog)?.addEventListener("click", () => {
          if (dialog.open) dialog.close();
          navigate(enforcementPageUrl("actions", {
            new: "1", from: "detection", threshold: String(respondThreshold),
            detection_id: String(detection.id),
          }));
        });
      },
    });
    if (!dialog) return;
    const historyBox = $("#det-actor-history", dialog);
    if (!historyBox) return;
    if (!detection.ip_hash) {
      historyBox.innerHTML = `<p class="muted small" style="margin:0">This detection has no keyed client address.</p>`;
      return;
    }
    api("/api/v1/admin/decoy-detections/" + Number(detection.id) + "/context")
      .then((data) => {
        if (!historyBox.isConnected) return;
        const actor = data && data.actor;
        if (!actor) {
          historyBox.innerHTML = `<p class="muted small" style="margin:0">No related activity for this client.</p>`;
          return;
        }
        const actorRows = [
          ["Actor detections", fmtNumber(actor.detections)],
          ["First seen", fmtDate(actor.first_seen_at)],
          ["Last seen", fmtDate(actor.last_seen_at)],
          ["Decoys", actor.decoys && actor.decoys.length ? actor.decoys.map((item) => `${esc(item.decoy_name || "Decoy")} (#${esc(item.decoy_id)}) × ${fmtNumber(item.count)}`).join(", ") : "—"],
          ["Methods", actor.methods && actor.methods.length ? actor.methods.map((item) => `<code>${esc(item.method)}</code> × ${fmtNumber(item.count)}`).join(", ") : "—"],
          ["Sources", actor.sources && actor.sources.length ? actor.sources.map((item) => `${esc(item.source)} × ${fmtNumber(item.count)}`).join(", ") : "—"],
          ["Attack types", actor.attack_type_distribution && actor.attack_type_distribution.length ? actor.attack_type_distribution.map((item) => `<span class="chip">${esc(item.attack_type)}</span> × ${fmtNumber(item.count)}`).join(" ") : "—"],
        ];
        const recentItems = Array.isArray(actor.recent) ? actor.recent : [];
        const recentRows = recentItems.map((item) => ({
          time: fmtDate(item.created_at),
          decoy: item.decoy_name ? `${esc(item.decoy_name)}${item.decoy_id ? `<span class="sub">#${esc(item.decoy_id)}</span>` : ""}` : "—",
          method: `<code>${esc(item.method || "—")}</code>`,
          path: `<span class="wrap-anywhere">${esc(item.path || "—")}</span>`,
          signatures: chipsHtml(item.attack_signatures || []),
          score: fmtNumber(item.unified_score),
        }));
        historyBox.innerHTML = `<dl class="dl">${actorRows.map(([label, value]) => `<dt>${esc(label)}</dt><dd>${value}</dd>`).join("")}</dl>
          <div style="margin-top:12px">${tableHtml([
            { key: "time", label: "Time" },
            { key: "decoy", label: "Decoy" },
            { key: "method", label: "Method" },
            { key: "path", label: "Path" },
            { key: "signatures", label: "Signatures" },
            { key: "score", label: "Score", num: true },
          ], recentRows, "Recent detections for this actor", "No recent detections for this actor.")}</div>`;
      })
      .catch((error) => {
        if (historyBox.isConnected) {
          historyBox.innerHTML = `<p class="muted small" style="margin:0">${esc(error.message || "Could not load actor history.")}</p>`;
        }
      });
  }

  async function renderDetections(view, route, seq) {
    const params = new URLSearchParams(location.search);
    const filters = {
      page: Math.max(1, parseInt(params.get("page") || "1", 10) || 1),
      source: params.get("source") || "all",
      kind: params.get("kind") || "all",
      min_score: params.get("min_score") || "",
      decoy_id: params.get("decoy_id") || "",
    };
    view.innerHTML = pageHead("Detections", "Every recorded trap visit, test, owner visit, endpoint probe, and sensor report. Open a row for body, signature, score, and MITRE details.",
      `<button type="button" class="btn btn-ghost" id="refresh-detections">Refresh</button>`) + `
      <form class="toolbar" id="detection-filters" role="search" aria-label="Filter detections">
        <div class="field narrow"><label for="det-source">Source</label><select id="det-source" name="source">${options([["all", "All sources"], ["decoy_link", "Link decoys"], ["endpoint", "Endpoint decoys"], ["sensor", "API sensor reports"]], filters.source)}</select></div>
        <div class="field narrow"><label for="det-kind">Kind</label><select id="det-kind" name="kind">${options([["all", "All kinds"], ["access", "Access"], ["test", "Test"], ["owner", "Owner"], ["sensor", "Sensor"]], filters.kind)}</select></div>
        <div class="field narrow"><label for="det-min-score">Min threat score</label><input id="det-min-score" name="min_score" type="number" min="0" max="100" step="1" value="${esc(filters.min_score)}" placeholder="0–100"></div>
        <div class="toolbar-actions">
          ${filters.decoy_id ? `<span class="badge badge-info">Decoy #${esc(filters.decoy_id)} only</span><button type="button" class="btn btn-sm" id="clear-decoy-filter">Clear decoy filter</button>` : ""}
          <button type="submit" class="btn btn-sm">Apply filters</button>
        </div>
      </form>
      <div id="detections-list"><div class="empty">Loading detections…</div></div>`;

    function syncUrl() {
      const qs = new URLSearchParams();
      if (filters.page > 1) qs.set("page", String(filters.page));
      if (filters.source !== "all") qs.set("source", filters.source);
      if (filters.kind !== "all") qs.set("kind", filters.kind);
      if (filters.min_score !== "") qs.set("min_score", filters.min_score);
      if (filters.decoy_id) qs.set("decoy_id", filters.decoy_id);
      const query = qs.toString();
      history.replaceState({}, "", "/admin/detections" + (query ? "?" + query : ""));
    }

    async function load() {
      const list = $("#detections-list", view);
      if (!list) return;
      const qs = new URLSearchParams();
      qs.set("page", String(filters.page));
      qs.set("page_size", String(PAGE_SIZE_DETECTIONS));
      if (filters.source !== "all") qs.set("source", filters.source);
      if (filters.kind !== "all") qs.set("kind", filters.kind);
      if (filters.min_score !== "") qs.set("min_score", filters.min_score);
      if (filters.decoy_id) qs.set("decoy_id", filters.decoy_id);
      list.innerHTML = `<div class="empty">Loading detections…</div>`;
      try {
        const data = await api("/api/v1/admin/decoy-detections?" + qs.toString());
        if (!isCurrent(seq) || !$("#detections-list", view)) return;
        const items = Array.isArray(data.items) ? data.items : [];
        const byId = new Map(items.map((item) => [Number(item.id), item]));
        const columns = [
          { key: "time", label: "Time" },
          { key: "source", label: "Source" },
          { key: "decoy", label: "Decoy" },
          { key: "kind", label: "Kind" },
          { key: "method", label: "Method" },
          { key: "path", label: "Path" },
          { key: "client", label: "Client" },
          { key: "score", label: "Score", num: true },
          { key: "category", label: "Category" },
          { key: "details", label: "Details" },
        ];
        const rows = items.map((detection) => {
          const sourceLabel = detection.source === "decoy_link" ? "Link decoy" : detection.source === "endpoint" ? "Endpoint decoy" : (detection.source || "sensor");
          const sourceTone = detection.source === "endpoint" ? "badge-info" : detection.source === "decoy_link" ? "" : "badge-warn";
          const signals = Array.isArray(detection.attack_signatures) ? detection.attack_signatures : [];
          const score = Number(detection.unified_score || 0);
          const userAgent = detection.user_agent || "";
          return {
            time: fmtDate(detection.created_at),
            source: badgeHtml(sourceLabel, sourceTone),
            decoy: detection.decoy_name ? `${esc(detection.decoy_name)}${detection.decoy_id ? `<span class="sub">#${esc(detection.decoy_id)}</span>` : ""}` : "—",
            kind: badgeHtml((KIND_LABELS[detection.kind] || [detection.kind || "—"])[0], detection.kind === "sensor" ? "badge-info" : detection.kind === "test" ? "badge-warn" : ""),
            method: `<code>${esc(detection.request_method || detection.method || "—")}</code>`,
            path: `<span class="wrap-anywhere">${esc(detection.path || "—")}</span>${signals.length ? `<span class="sub">${signals.map((signal) => `<span class="chip">${esc(signal)}</span>`).join(" ")}</span>` : ""}`,
            client: detection.ip_hash ? `<span class="mono">${shortHash(detection.ip_hash, 10)}</span><span class="sub wrap-anywhere">${esc(userAgent.slice(0, 48))}${userAgent.length > 48 ? "…" : ""}</span>` : esc(userAgent.slice(0, 48)) || "—",
            score: score > 0 ? badgeHtml(String(score), score >= 60 ? "badge-danger" : score >= 20 ? "badge-warn" : "") : "—",
            category: detection.threat_category ? esc(detection.threat_category) : "—",
            details: `<button type="button" class="btn btn-sm" data-detection-id="${detection.id}">Details</button>`,
          };
        });
        list.innerHTML = tableHtml(columns, rows, "Detections",
          filters.source !== "all" || filters.kind !== "all" || filters.min_score !== "" || filters.decoy_id
            ? "No detections matched these filters."
            : "No detections recorded yet.") +
          (Number(data.total || 0) > 0 ? pagerHtml(Number(data.total || 0), Number(data.page || 1), Number(data.page_size || PAGE_SIZE_DETECTIONS), Boolean(data.has_more)) : "");
        $$("[data-pager]", list).forEach((button) => button.addEventListener("click", () => {
          filters.page = button.dataset.pager === "next" ? filters.page + 1 : Math.max(1, filters.page - 1);
          syncUrl();
          load();
        }));
        $$("[data-detection-id]", list).forEach((button) => button.addEventListener("click", () => {
          const detection = byId.get(Number(button.dataset.detectionId));
          if (detection) openDetectionDialog(detection);
        }));
      } catch (error) {
        if (isCurrent(seq) && $("#detections-list", view)) {
          list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
        }
      }
    }

    $("#detection-filters", view)?.addEventListener("submit", (event) => {
      event.preventDefault();
      const fd = new FormData(event.currentTarget);
      filters.source = String(fd.get("source") || "all");
      filters.kind = String(fd.get("kind") || "all");
      filters.min_score = String(fd.get("min_score") || "").trim();
      if (filters.min_score !== "") {
        const score = Number(filters.min_score);
        if (!Number.isInteger(score) || score < 0 || score > 100) {
          notify("Min threat score must be a whole number from 0 to 100.", "error");
          return;
        }
      }
      filters.page = 1;
      syncUrl();
      load();
    });
    $("#refresh-detections", view)?.addEventListener("click", () => load());
    $("#clear-decoy-filter", view)?.addEventListener("click", () => {
      filters.decoy_id = "";
      filters.page = 1;
      navigate("/admin/detections", { replace: true });
    });
    await load();
  }

  // ---------- Verified agents ----------

  function adminVerifiedPath(apiPath) {
    if (!apiPath) return "/admin/verified-agents/detections";
    return String(apiPath).replace("/api/v1/admin/verified-agents", "/admin/verified-agents");
  }

  async function renderVerified(view, route, seq) {
    const tab = route.tab || "overview";
    const params = new URLSearchParams(location.search);
    const period = ["24h", "7d", "30d"].includes(params.get("period")) ? params.get("period") : "24h";
    const tabLinks = [
      ["overview", "Overview"], ["agents", "Agents"], ["handshakes", "Handshakes"],
      ["detections", "Detections"], ["keys", "Keys"],
    ];
    const baseQuery = period === "24h" ? "" : "?period=" + period;
    const tabsHtml = `<nav class="tabs" aria-label="Verified agent report sections">${tabLinks.map(([key, label]) => {
      const href = key === "overview" ? "/admin/verified-agents" + baseQuery : "/admin/verified-agents/" + key + baseQuery;
      return `<a href="${href}" data-link ${key === tab ? 'aria-current="page"' : ""}>${esc(label)}</a>`;
    }).join("")}</nav>`;

    const periodButtons = `<div class="segmented" role="group" aria-label="Report period">${[["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]].map(([value, label]) =>
      `<button type="button" data-period="${value}" aria-pressed="${value === period}">${label}</button>`).join("")}</div>`;

    view.innerHTML = pageHead("Verified agents", "Trust report for claimed AI agents and crawlers: who proved their identity, who only claimed it, and who forged it.") + tabsHtml +
      `<div id="verified-body"><div class="empty">Loading report…</div></div>`;

    const body = $("#verified-body", view);
    body.addEventListener("click", (event) => {
      const button = event.target.closest("[data-period]");
      if (!button) return;
      const nextPeriod = button.dataset.period;
      const path = tab === "overview" ? "/admin/verified-agents" : "/admin/verified-agents/" + tab;
      const nextParams = new URLSearchParams();
      if (nextPeriod !== "24h") nextParams.set("period", nextPeriod);
      if (tab === "detections") {
        if (params.get("agent")) nextParams.set("agent", params.get("agent"));
        if (params.get("verdict")) nextParams.set("verdict", params.get("verdict"));
      }
      const query = nextParams.toString();
      navigate(path + (query ? "?" + query : ""), { replace: true });
    });

    if (tab === "overview") {
      const report = await api("/api/v1/admin/verified-agents/overview?period=" + encodeURIComponent(period));
      if (!isCurrent(seq)) return;
      const forged = Number(report.forged || 0);
      const ranking = Array.isArray(report.ranking) ? report.ranking : [];
      body.innerHTML = `
        <div class="toolbar" style="justify-content:space-between"><span class="muted small">Period: ${esc(period)} · Since ${fmtDate(report.since)}</span>${periodButtons}</div>
        <div class="tiles">
          ${tile("Claimed", fmtNumber(report.claimed), "Requests that claim an agent name")}
          ${tile("Proven", fmtNumber(report.proven), "Verified crawler requests")}
          ${tile("Unproven", fmtNumber(report.unproven), "Claims without a valid proof")}
          ${tile("Forged", fmtNumber(forged), "Impersonation attempts", forged > 0 ? "tile-danger" : "")}
        </div>
        ${report.warning ? bannerHtml(esc(report.warning === "no_verifiable_agent_traffic" ? "Agent traffic was claimed, but no proof was seen in this period." : "Trust range sources are unavailable (" + (report.rangeStatus || "unknown") + ")."), "warn") : ""}
        ${forged > 0 ? bannerHtml(`<strong>${fmtNumber(forged)} impersonation ${forged === 1 ? "attempt" : "attempts"}</strong> in this period. <a href="${esc(adminVerifiedPath(report.detectionsPath || "/admin/verified-agents/detections?verdict=agent_impersonation&period=" + period))}" data-link>Open impersonation detections</a>`, "danger") : ""}
        <div class="banner">Trust range status: <strong>${esc(report.rangeStatus || "unknown")}</strong>. Counts use the ${esc(report.period || period)} window since ${fmtDate(report.since)}.</div>
        <section class="card" aria-labelledby="va-ranking">
          <div class="subhead"><h2 id="va-ranking">Agent volume</h2></div>
          ${tableHtml([
            { key: "agent", label: "Agent" }, { key: "category", label: "Category" },
            { key: "claimed", label: "Claimed", num: true }, { key: "proven", label: "Proven", num: true },
            { key: "unproven", label: "Unproven", num: true }, { key: "forged", label: "Forged", num: true },
          ], ranking.map((row) => ({
            agent: `<span class="cell-main">${esc(row.agent)}</span>`,
            category: esc(row.category || "—"),
            claimed: fmtNumber(row.claimed), proven: fmtNumber(row.proven),
            unproven: fmtNumber(row.unproven),
            forged: Number(row.forged || 0) > 0 ? badgeHtml(fmtNumber(row.forged), "badge-danger") : "0",
          })), "Agent volume ranking", "No agent claims were recorded in this period.")}
        </section>`;
      return;
    }

    if (tab === "agents") {
      const report = await api("/api/v1/admin/verified-agents/agents?period=" + encodeURIComponent(period));
      if (!isCurrent(seq)) return;
      const agents = Array.isArray(report.agents) ? report.agents : [];
      body.innerHTML = `
        <div class="toolbar" style="justify-content:space-between"><span class="muted small">Period: ${esc(period)} · Since ${fmtDate(report.since)} · Range ${esc(report.rangeStatus || "unknown")}</span>${periodButtons}</div>
        ${report.warning ? bannerHtml(esc(report.warning === "no_verifiable_agent_traffic" ? "Agent traffic was claimed, but no proof was seen." : "Trust range sources are unavailable."), "warn") : ""}
        <div id="agents-table">
          ${tableHtml([
            { key: "agent", label: "Agent" }, { key: "category", label: "Category" },
            { key: "proof", label: "Strongest proof" },
            { key: "claimed", label: "Claimed", num: true }, { key: "proven", label: "Proven", num: true },
            { key: "unproven", label: "Unproven", num: true }, { key: "forged", label: "Forged", num: true },
            { key: "delegated", label: "Delegated" }, { key: "actions", label: "Actions" },
          ], agents.map((agent) => ({
            agent: `<span class="cell-main">${esc(agent.agent)}</span>`,
            category: esc(agent.category || "—"),
            proof: esc(agent.strongestProof || "none"),
            claimed: fmtNumber(agent.claimed), proven: fmtNumber(agent.proven),
            unproven: fmtNumber(agent.unproven),
            forged: Number(agent.forged || 0) > 0 ? badgeHtml(fmtNumber(agent.forged), "badge-danger") : "0",
            delegated: agent.delegated ? "Yes" : "No",
            actions: agent.detectionsPath
              ? `<button type="button" class="btn btn-sm" data-open-path="${esc(adminVerifiedPath(agent.detectionsPath))}">Impersonation detections</button>`
              : `<span class="muted">—</span>`,
          })), "Verified agents", "No claimed agents were seen in this period.")}
        </div>`;
      $$("[data-open-path]", body).forEach((button) => button.addEventListener("click", () => navigate(button.dataset.openPath)));
      return;
    }

    if (tab === "handshakes") {
      const report = await api("/api/v1/admin/verified-agents/handshakes?period=" + encodeURIComponent(period));
      if (!isCurrent(seq)) return;
      const handshakes = Array.isArray(report.handshakes) ? report.handshakes : [];
      body.innerHTML = `
        <div class="toolbar" style="justify-content:space-between"><span class="muted small">Period: ${esc(period)} · Since ${fmtDate(report.since)}</span>${periodButtons}</div>
        ${report.telemetryEnabled ? "" : bannerHtml("Handshake telemetry is not active on this server. Non-browser handshake evidence requires the telemetry secret.", "info")}
        <div class="tiles">
          ${tile("Non-browser handshakes", fmtNumber((handshakes || []).length), "Distinct fingerprints in this period")}
          ${tile("Requests from non-browser clients", fmtNumber(report.browserClaimedNonBrowser), "Claimed browser, non-browser handshake")}
        </div>
        ${tableHtml([
          { key: "fingerprint", label: "Fingerprint" },
          { key: "handshake", label: "Handshake" },
          { key: "requests", label: "Requests", num: true },
          { key: "addresses", label: "Distinct addresses", num: true },
          { key: "lastSeen", label: "Last seen" },
        ], handshakes.map((row) => ({
          fingerprint: `<code>${esc(row.fingerprint || "—")}</code>`,
          handshake: `<span class="mono wrap-anywhere">${esc(row.handshake || "—")}</span>`,
          requests: fmtNumber(row.requests),
          addresses: fmtNumber(row.distinctAddresses),
          lastSeen: fmtDate(row.lastSeenAt),
        })), "Non-browser handshakes", "No non-browser handshakes were recorded in this period.")}`;
      return;
    }

    if (tab === "detections") {
      const agent = (params.get("agent") || "").trim().slice(0, 64);
      const verdict = params.get("verdict") || "";
      const qs = new URLSearchParams({ period, limit: "100" });
      if (agent) qs.set("agent", agent);
      if (verdict) qs.set("verdict", verdict);
      const report = await api("/api/v1/admin/verified-agents/detections?" + qs.toString());
      if (!isCurrent(seq)) return;
      const detections = Array.isArray(report.detections) ? report.detections : [];
      body.innerHTML = `
        <form class="toolbar" id="va-detection-filters" role="search" aria-label="Filter agent detections">
          <div class="field"><label for="va-agent">Agent</label><input id="va-agent" name="agent" type="text" maxlength="64" value="${esc(agent)}" placeholder="e.g. OpenAI"></div>
          <div class="field narrow"><label for="va-verdict">Verdict</label><select id="va-verdict" name="verdict">${options([["", "All verdicts"], ["agent_impersonation", "Impersonation"], ["verified_crawler", "Verified crawler"], ["unverified_crawler", "Unverified crawler"], ["pending", "Pending"]], verdict)}</select></div>
          <div class="toolbar-actions"><button type="submit" class="btn btn-sm">Apply filters</button></div>
        </form>
        <div class="toolbar" style="justify-content:space-between"><span class="muted small">Period: ${esc(period)} · ${fmtNumber(detections.length)} shown (limit 100)</span>${periodButtons}</div>
        <div id="va-detections-table">
          ${tableHtml([
            { key: "time", label: "Time" }, { key: "agent", label: "Agent" }, { key: "verdict", label: "Verdict" },
            { key: "proof", label: "Proof" }, { key: "score", label: "Score", num: true },
            { key: "path", label: "Path" }, { key: "flags", label: "Flags" }, { key: "action", label: "Action" },
            { key: "details", label: "Details" },
          ], detections.map((detection) => {
            const verdictInfo = VERDICT_LABELS[detection.verdict] || [detection.verdict || "—", "badge"];
            return {
              time: fmtDate(detection.createdAt),
              agent: `<span class="cell-main">${esc(detection.agent)}</span><span class="sub">${esc(detection.category || "")}</span>`,
              verdict: badgeHtml(verdictInfo[0], verdictInfo[1]),
              proof: esc(detection.proofMethod || "—") + (detection.delegated ? `<span class="sub">delegated</span>` : ""),
              score: fmtNumber(detection.score),
              path: `<code class="wrap-anywhere">${esc(detection.path || "—")}</code>`,
              flags: chipsHtml(detection.flags || [], 4),
              action: `${esc(detection.action || "—")}<span class="sub">${esc(detection.mode || "")}</span>`,
              details: `<button type="button" class="btn btn-sm" data-va-detection="${esc(detection.id)}">Details</button>`,
            };
          }), "Verified agent detections", "No agent detections matched these filters.")}
        </div>`;
      $("#va-detection-filters", body)?.addEventListener("submit", (event) => {
        event.preventDefault();
        const fd = new FormData(event.currentTarget);
        const next = new URLSearchParams();
        if (period !== "24h") next.set("period", period);
        const nextAgent = String(fd.get("agent") || "").trim();
        const nextVerdict = String(fd.get("verdict") || "");
        if (nextAgent) next.set("agent", nextAgent);
        if (nextVerdict) next.set("verdict", nextVerdict);
        const query = next.toString();
        navigate("/admin/verified-agents/detections" + (query ? "?" + query : ""), { replace: true });
      });
      const byId = new Map(detections.map((item) => [String(item.id), item]));
      $$("[data-va-detection]", body).forEach((button) => button.addEventListener("click", () => {
        const detection = byId.get(button.dataset.vaDetection);
        if (!detection) return;
        const verdictInfo = VERDICT_LABELS[detection.verdict] || [detection.verdict || "—", "badge"];
        const rows = [
          ["Time", fmtDate(detection.createdAt)], ["Updated", fmtDate(detection.updatedAt)],
          ["Agent", esc(detection.agent) + " · " + esc(detection.category || "")],
          ["Verdict", badgeHtml(verdictInfo[0], verdictInfo[1])],
          ["Proof method", esc(detection.proofMethod || "—") + (detection.delegated ? " (delegated)" : "")],
          ["Score", fmtNumber(detection.score)], ["Method", `<code>${esc(detection.method || "—")}</code>`],
          ["Path", `<code class="wrap-anywhere">${esc(detection.path || "—")}</code>`],
          ["Action", esc(detection.action || "—") + " · " + esc(detection.mode || "—")],
          ["Flags", chipsHtml(detection.flags || [])],
          ["Handshake class", esc(detection.handshakeClass || "—")],
          ["Reverse DNS host", esc(detection.rdnsHost || "—")],
          ["IP hash", detection.ipHash ? `<code>${esc(detection.ipHash)}</code>` : "—"],
          ["User agent", detection.userAgent ? `<span class="wrap-anywhere">${esc(detection.userAgent)}</span>` : "—"],
        ];
        openDialog({ title: "Agent detection", wide: true, body: `<dl class="dl">${rows.map(([label, value]) => `<dt>${esc(label)}</dt><dd>${value}</dd>`).join("")}</dl>` });
      }));
      return;
    }

    // Keys tab
    const report = await api("/api/v1/admin/verified-agents/keys");
    if (!isCurrent(seq)) return;
    const keys = Array.isArray(report.keys) ? report.keys : [];
    body.innerHTML = `
      <div class="subhead"><p class="muted small" style="margin:0">Trusted public keys map agent claims to proof. Import an Ed25519 key (Web Bot Auth) or a Poppy client key. Private key fields are never accepted.</p><button type="button" class="btn btn-primary" id="import-key">Import trusted key</button></div>
      ${tableHtml([
        { key: "provider", label: "Provider" }, { key: "agent", label: "Agent" },
        { key: "keyId", label: "Key ID" }, { key: "algorithm", label: "Algorithm" },
        { key: "clientId", label: "Client ID" }, { key: "source", label: "Source" },
        { key: "createdAt", label: "Created" },
      ], keys.map((key) => ({
        provider: badgeHtml(key.provider === "poppy" ? "Poppy" : "Web Bot Auth", key.provider === "poppy" ? "badge-info" : ""),
        agent: `<span class="cell-main">${esc(key.agent)}</span>`,
        keyId: `<code class="wrap-anywhere">${esc(key.keyId)}</code>`,
        algorithm: esc(key.algorithm || "—"),
        clientId: key.clientId ? `<span class="wrap-anywhere">${esc(key.clientId)}</span>` : "—",
        source: esc(key.source || "—"),
        createdAt: fmtDate(key.createdAt),
      })), "Trusted agent keys", "No trusted keys imported yet.")}`;
    $("#import-key", body)?.addEventListener("click", () => openImportKeyDialog());
    return;
  }

  function openImportKeyDialog() {
    const body = `
      <div class="field"><label for="ik-provider">Provider</label><select id="ik-provider" name="provider">${options([["webbotauth", "Web Bot Auth (Ed25519 public key)"], ["poppy", "Poppy (client key JWK)"]], "webbotauth")}</select></div>
      <div class="field-row">
        <div class="field"><label for="ik-agent">Agent registry name</label><input id="ik-agent" name="agent" type="text" maxlength="64" required placeholder="e.g. OpenAI"></div>
        <div class="field"><label for="ik-keyid">Key ID</label><input id="ik-keyid" name="keyId" type="text" maxlength="128" required placeholder="Key identifier"></div>
      </div>
      <div class="conditional" id="ik-webbotauth-fields">
        <div class="field"><label for="ik-publickey">Ed25519 public key (base64url, 32 bytes)</label><textarea id="ik-publickey" name="publicKey" rows="3" placeholder="Base64url-encoded public key"></textarea></div>
      </div>
      <div class="conditional" id="ik-poppy-fields" hidden>
        <div class="field"><label for="ik-clientid">Client ID</label><input id="ik-clientid" name="clientId" type="text" maxlength="512" placeholder="https://client.example/.well-known/…"></div>
        <div class="field"><label for="ik-jwk">Public JWK (P-256 EC or RSA, 2048–8192 bits)</label><textarea id="ik-jwk" name="jwk" rows="4" placeholder='{"kty":"EC","crv":"P-256","x":"…","y":"…"}'></textarea></div>
      </div>`;
    openDialog({
      title: "Import trusted key",
      body,
      wide: true,
      submitLabel: "Import key",
      onOpen(dialog) {
        const provider = $("#ik-provider", dialog);
        const update = () => {
          const poppy = provider.value === "poppy";
          $("#ik-webbotauth-fields", dialog).hidden = poppy;
          $("#ik-poppy-fields", dialog).hidden = !poppy;
        };
        provider.addEventListener("change", update);
        update();
      },
      onSubmit: async (form, dialog) => {
        const fd = new FormData(form);
        const provider = String(fd.get("provider") || "webbotauth");
        const payload = {
          provider,
          agent: String(fd.get("agent") || "").trim(),
          keyId: String(fd.get("keyId") || "").trim(),
        };
        if (!payload.agent) throw new Error("Agent registry name is required.");
        if (!payload.keyId) throw new Error("Key ID is required.");
        if (provider === "webbotauth") {
          const publicKey = String(fd.get("publicKey") || "").trim();
          if (!publicKey) throw new Error("Ed25519 public key is required.");
          payload.publicKey = publicKey;
        } else {
          const clientId = String(fd.get("clientId") || "").trim();
          const jwkRaw = String(fd.get("jwk") || "").trim();
          if (!clientId) throw new Error("Client ID is required for Poppy keys.");
          if (!jwkRaw) throw new Error("Public JWK is required for Poppy keys.");
          let jwk;
          try { jwk = JSON.parse(jwkRaw); } catch (error) { throw new Error("Public JWK must be valid JSON."); }
          if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) throw new Error("Public JWK must be a JSON object.");
          payload.clientId = clientId;
          payload.publicKey = jwk;
        }
        await api("/api/v1/admin/verified-agents/keys", { method: "POST", body: payload });
        notify("Trusted key imported.");
        setTimeout(() => handleRoute(), 0);
        return false;
      },
    });
  }

  // ---------- Edge sensor ----------

  async function renderEdge(view, route, seq) {
    view.innerHTML = pageHead("Edge sensor", "Observe requests at the edge, score scripted clients, and enforce blocks on protected paths.") +
      `<p class="muted">Loading edge sensor…</p>`;
    const [config, summary, requestsData] = await Promise.all([
      api("/api/v1/admin/edge/config"),
      api("/api/v1/admin/edge/summary"),
      api("/api/v1/admin/edge/requests?limit=100"),
    ]);
    if (!isCurrent(seq)) return;
    const requests = Array.isArray(requestsData.requests) ? requestsData.requests : [];
    const flagWeights = config.flagWeights && typeof config.flagWeights === "object" ? config.flagWeights : {};
    const flagNames = Object.keys(flagWeights).sort();
    const disabled = new Set(Array.isArray(config.disabledFlags) ? config.disabledFlags : []);
    const categories = Array.isArray(config.agentExceptionCategories) ? config.agentExceptionCategories : [];
    const exceptions = new Set(Array.isArray(config.agentExceptions) ? config.agentExceptions : []);
    const formatList = (list) => (Array.isArray(list) ? list.join("\n") : "");
    view.innerHTML = pageHead("Edge sensor", "Observe requests at the edge, score scripted clients, and enforce blocks on protected paths.",
      `<button type="button" class="btn btn-ghost" id="refresh-edge">Refresh</button>`) + `
      <div class="tiles">
        ${tile("Requests 24h", fmtNumber(summary.requests24h), fmtNumber(summary.requestsTotal) + " all time · last " + (summary.lastRequestAt ? esc(String(summary.lastRequestAt).slice(0, 16).replace("T", " ") + " UTC") : "none"))}
        ${tile("Blocked 24h", fmtNumber(summary.blocked24h), fmtNumber(summary.wouldBlock24h) + " would block in monitor mode")}
        ${tile("Impersonations 24h", fmtNumber(summary.impersonations24h), "Forged agent claims", Number(summary.impersonations24h || 0) > 0 ? "tile-danger" : "")}
        ${tile("Verified crawlers 24h", fmtNumber(summary.verifiedCrawlers24h), "Requests with valid proof")}
        ${tile("Scripted clients 24h", fmtNumber(summary.scriptedClients24h), "Scripted HTTP client flags")}
        ${tile("Active clearances", fmtNumber(summary.activeClearances), "Verified browser passes")}
      </div>
      ${bannerHtml(`Current mode: <strong>${esc(summary.enabled ? summary.mode : "disabled")}</strong>. Monitor mode records actions as <code>would_block</code>; enforce mode returns blocks.`, "info")}
      <section class="card" aria-labelledby="edge-config-title">
        <h2 id="edge-config-title">Sensor settings</h2>
        <p class="card-sub">Changes take effect after the short config cache window${config.updatedAt ? " (last saved " + fmtDate(config.updatedAt) + ")" : ""}.</p>
        <form id="edge-config-form" novalidate>
          <div class="field-row">
            <div class="field"><label for="ec-enabled">Sensor enabled</label><label class="check"><input id="ec-enabled" type="checkbox" name="enabled" ${config.enabled ? "checked" : ""}><span>Observe requests and apply configured mode</span></label></div>
            <div class="field"><label for="ec-mode">Mode</label><select id="ec-mode" name="mode">${options([["monitor", "Monitor (record would_block)"], ["enforce", "Enforce (block high-risk requests)"]], config.mode)}</select></div>
            <div class="field"><label for="ec-sample">Sample rate (%)</label><input id="ec-sample" name="sampleRate" type="number" min="0" max="100" step="1" value="${esc(config.sampleRate)}"><span class="hint">0–100. 100 observes every request.</span></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="ec-protected">Protected paths (one per line)</label><textarea id="ec-protected" name="protectedPaths" rows="5">${esc(formatList(config.protectedPaths))}</textarea><span class="hint">Paths where enforcement applies, e.g. /admin or /api/private.</span></div>
            <div class="field"><label for="ec-excluded">Excluded prefixes (one per line)</label><textarea id="ec-excluded" name="excludedPrefixes" rows="5">${esc(formatList(config.excludedPrefixes))}</textarea><span class="hint">Requests with these prefixes skip edge inspection.</span></div>
          </div>
          <div class="field"><span class="field-label">Disabled flags</span>
            <div class="check-list" style="max-height:210px;overflow:auto">${flagNames.map((flag) => `<label class="check"><input type="checkbox" name="disabledFlags" value="${esc(flag)}" ${disabled.has(flag) ? "checked" : ""}><span>${esc(flag)} <span class="muted">(${fmtNumber(flagWeights[flag])})</span></span></label>`).join("") || `<span class="muted small">No flags available.</span>`}</div>
            <span class="hint">Checked flags do not add score. Weights are shown in parentheses.</span>
          </div>
          <div class="field"><span class="field-label">Agent exceptions (categories exempt from scoring)</span>
            <div class="check-list">${categories.map((category) => `<label class="check"><input type="checkbox" name="agentExceptions" value="${esc(category)}" ${exceptions.has(category) ? "checked" : ""}><span>${esc(category)}</span></label>`).join("") || `<span class="muted small">No categories available.</span>`}</div>
          </div>
          <p class="form-error" id="edge-config-error" role="alert" hidden></p>
          <button type="submit" class="btn btn-primary" id="edge-save">Save sensor settings</button>
        </form>
      </section>
      <section class="card" aria-labelledby="edge-requests-title">
        <div class="subhead"><h2 id="edge-requests-title">Recent edge requests</h2><span class="muted small">Latest ${fmtNumber(requests.length)} requests</span></div>
        ${tableHtml([
          { key: "time", label: "Time" }, { key: "method", label: "Method" }, { key: "path", label: "Path" },
          { key: "agent", label: "Agent" }, { key: "verdict", label: "Verdict" }, { key: "proof", label: "Proof" },
          { key: "score", label: "Score", num: true }, { key: "action", label: "Action / mode" }, { key: "flags", label: "Flags" },
        ], requests.map((item) => {
          const verdictInfo = VERDICT_LABELS[item.verdict] || [item.verdict || "—", "badge"];
          return {
            time: `${fmtDate(item.createdAt)}<span class="sub mono">${shortHash(item.ipHash, 10)}</span>`,
            method: `<code>${esc(item.method || "—")}</code>`,
            path: `<code class="wrap-anywhere">${esc(item.path || "—")}</code>${item.userAgent ? `<span class="sub wrap-anywhere">${esc(item.userAgent.slice(0, 56))}${item.userAgent.length > 56 ? "…" : ""}</span>` : ""}`,
            agent: item.agent ? `<span class="cell-main">${esc(item.agent)}</span>` : "—",
            verdict: badgeHtml(verdictInfo[0], verdictInfo[1]),
            proof: esc(item.proofMethod || "—") + (item.delegated ? `<span class="sub">delegated</span>` : ""),
            score: fmtNumber(item.score),
            action: `${esc(item.action || "—")}<span class="sub">${esc(item.mode || "—")}</span>`,
            flags: chipsHtml(item.flags || [], 4),
          };
        }), "Recent edge requests", "No edge requests recorded yet.")}
      </section>`;

    $("#refresh-edge", view)?.addEventListener("click", () => handleRoute());
    $("#edge-config-form", view)?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const errorBox = $("#edge-config-error", view);
      const saveButton = $("#edge-save", view);
      errorBox.hidden = true;
      const fd = new FormData(form);
      const sampleRaw = String(fd.get("sampleRate") || "").trim();
      const sampleRate = Number(sampleRaw);
      if (!Number.isInteger(sampleRate) || sampleRate < 0 || sampleRate > 100) {
        errorBox.textContent = "Sample rate must be a whole number from 0 to 100.";
        errorBox.hidden = false;
        return;
      }
      const splitLines = (value) => String(value || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
      const payload = {
        enabled: fd.get("enabled") === "on",
        mode: String(fd.get("mode") || "monitor"),
        sampleRate,
        protectedPaths: splitLines(fd.get("protectedPaths")),
        excludedPrefixes: splitLines(fd.get("excludedPrefixes")),
        disabledFlags: fd.getAll("disabledFlags").map(String),
        agentExceptions: fd.getAll("agentExceptions").map(String),
      };
      saveButton.disabled = true;
      try {
        await api("/api/v1/admin/edge/config", { method: "PUT", body: payload });
        notify("Edge sensor settings saved.");
        setTimeout(() => handleRoute(), 0);
      } catch (error) {
        errorBox.textContent = error.message || "Could not save settings.";
        errorBox.hidden = false;
      } finally {
        if (saveButton.isConnected) saveButton.disabled = false;
      }
    });
  }

  // ---------- Bot detection ----------

  async function renderBot(view, route, seq) {
    view.innerHTML = pageHead("Bot detection", "Browser-side automation and AI-agent signals. The sensor script runs at /bot-detection.js on the main site.") +
      `<p class="muted">Loading bot detection…</p>`;
    const [summary, detectionsData, heartbeatsData] = await Promise.all([
      api("/api/v1/admin/bot/summary"),
      api("/api/v1/admin/bot/detections?limit=100"),
      api("/api/v1/admin/bot/heartbeats?limit=100"),
    ]);
    if (!isCurrent(seq)) return;
    const detections = Array.isArray(detectionsData.detections) ? detectionsData.detections : [];
    const heartbeats = Array.isArray(heartbeatsData.heartbeats) ? heartbeatsData.heartbeats : [];
    const platforms = Array.isArray(summary.aiPlatforms) ? summary.aiPlatforms : [];
    const detectionById = new Map(detections.map((item) => [Number(item.id), item]));
    view.innerHTML = pageHead("Bot detection", "Browser-side automation and AI-agent signals. The sensor script runs at /bot-detection.js on the main site.",
      `<a class="btn btn-ghost" href="/admin/ai-detections" data-link>AI detections</a><button type="button" class="btn btn-ghost" id="refresh-bot">Refresh</button>`) + `
      <div class="tiles">
        ${tile("Detections 24h", fmtNumber(summary.detections24h), fmtNumber(summary.detections7d) + " in 7 days")}
        ${tile("Detections total", fmtNumber(summary.detectionsTotal), "All recorded bot detections")}
        ${tile("Heartbeats 24h", fmtNumber(summary.heartbeats24h), fmtNumber(summary.heartbeats7d) + " in 7 days")}
        ${tile("Last heartbeat", summary.lastHeartbeatAt ? String(summary.lastHeartbeatAt).slice(0, 16).replace("T", " ") + " UTC" : "None", "Most recent script heartbeat")}
      </div>
      <div class="grid-2">
        <section class="card" aria-labelledby="bot-platforms">
          <div class="subhead"><h2 id="bot-platforms">AI platform referrals</h2></div>
          ${platforms.length ? `<div class="chips">${platforms.map((item) => `<span class="chip">${esc(item.platform)} · ${fmtNumber(item.sessions)} sessions</span>`).join("")}</div>` : `<p class="muted small" style="margin:0">No AI platform referrals recorded yet.</p>`}
        </section>
        <section class="card" aria-labelledby="bot-note">
          <div class="subhead"><h2 id="bot-note">How it works</h2></div>
          <p class="card-sub" style="margin-bottom:0">The page script collects automation, input-biometrics, rendering, extension, and honeypot signals, then sends them to <code>/api/v1/bot/detect</code>. Heartbeats carry referral and landing context. This page lists the latest 100 detections and heartbeats.</p>
        </section>
      </div>
      <section class="card" aria-labelledby="bot-detections-title">
        <div class="subhead"><h2 id="bot-detections-title">Recent detections</h2><span class="muted small">${fmtNumber(detections.length)} shown</span></div>
        ${tableHtml([
          { key: "updated", label: "Updated" }, { key: "session", label: "Session" }, { key: "page", label: "Page" },
          { key: "phase", label: "Phase" }, { key: "score", label: "Score", num: true },
          { key: "flags", label: "Flags" }, { key: "signals", label: "Signals" },
        ], detections.map((item) => ({
          updated: `${fmtDate(item.updatedAt)}<span class="sub">created ${fmtDate(item.createdAt)}</span>`,
          session: `<code class="wrap-anywhere">${esc(item.sessionId || "—")}</code>`,
          page: `<code class="wrap-anywhere">${esc(item.page || "—")}</code>`,
          phase: esc(item.phase || "—"),
          score: Number(item.score || 0) >= 60 ? badgeHtml(fmtNumber(item.score), "badge-danger") : fmtNumber(item.score),
          flags: chipsHtml(item.flags || [], 5),
          signals: `<button type="button" class="btn btn-sm" data-bot-detection="${item.id}">Signals</button>`,
        })), "Bot detections", "No bot detections recorded yet.")}
      </section>
      <section class="card" aria-labelledby="bot-heartbeats-title">
        <div class="subhead"><h2 id="bot-heartbeats-title">Recent heartbeats</h2><span class="muted small">${fmtNumber(heartbeats.length)} shown</span></div>
        ${tableHtml([
          { key: "time", label: "Time" }, { key: "session", label: "Session" }, { key: "page", label: "Page" },
          { key: "referrer", label: "Referrer origin" }, { key: "landing", label: "Landing path" }, { key: "platform", label: "AI platform" }, { key: "category", label: "Category" },
        ], heartbeats.map((item) => ({
          time: fmtDate(item.createdAt),
          session: `<code class="wrap-anywhere">${esc(item.sessionId || "—")}</code>`,
          page: `<code class="wrap-anywhere">${esc(item.page || "—")}</code>`,
          referrer: item.referrerOrigin ? `<span class="wrap-anywhere">${esc(item.referrerOrigin)}</span>` : "—",
          landing: item.landingPath ? `<code class="wrap-anywhere">${esc(item.landingPath)}</code>` : "—",
          platform: item.aiPlatform ? badgeHtml(item.aiPlatform, "badge-info") : (item.likelyPlatform ? `Likely ${esc(item.likelyPlatform)}` : "—"),
          category: item.aiCategory ? esc(item.aiCategory) : "—",
        })), "Bot heartbeats", "No bot heartbeats recorded yet.")}
      </section>`;
    $("#refresh-bot", view)?.addEventListener("click", () => handleRoute());
    $$("[data-bot-detection]", view).forEach((button) => button.addEventListener("click", () => {
      const detection = detectionById.get(Number(button.dataset.botDetection));
      if (!detection) return;
      openDialog({
        title: "Bot detection signals",
        wide: true,
        body: `<dl class="dl">
          <dt>Session</dt><dd><code>${esc(detection.sessionId || "—")}</code></dd>
          <dt>Score</dt><dd>${fmtNumber(detection.score)}</dd>
          <dt>Flags</dt><dd>${chipsHtml(detection.flags || [])}</dd>
        </dl>
        <div class="field" style="margin-top:12px"><span class="field-label">Signals</span><pre class="code">${esc(JSON.stringify(detection.signals || {}, null, 2))}</pre></div>`,
      });
    }));
  }

  // ---------- AI detections ----------

  const AI_TABS = [
    ["overview", "Overview"],
    ["scrapers", "AI scrapers"],
    ["plugins", "Browser plugins"],
    ["agents", "AI agents"],
    ["vision", "Vision AI"],
    ["referrals", "LLM referrals"],
    ["traffic", "Traffic compare"],
    ["detections", "Detections"],
  ];

  const AI_PERIODS = [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"], ["90d", "90 days"]];

  function aiPageUrl(tab, period, extra) {
    const params = new URLSearchParams();
    params.set("tab", tab);
    params.set("period", period);
    if (extra) {
      for (const key of Object.keys(extra)) {
        if (extra[key]) params.set(key, extra[key]);
      }
    }
    return "/admin/ai-detections?" + params.toString();
  }

  function aiTabsHtml(tab, period) {
    return `<nav class="tabs" aria-label="AI detection sections">${AI_TABS.map(([key, label]) =>
      `<a href="${esc(aiPageUrl(key, period))}" data-link ${key === tab ? 'aria-current="page"' : ""}>${esc(label)}</a>`).join("")}</nav>`;
  }

  function aiPeriodHtml(tab, period) {
    return `<div class="page-actions" role="group" aria-label="Report period" style="margin-bottom:14px">${AI_PERIODS.map(([key, label]) =>
      `<a class="btn btn-sm ${key === period ? "btn-primary" : "btn-ghost"}" href="${esc(aiPageUrl(tab, key))}" data-link>${esc(label)}</a>`).join("")}</div>`;
  }

  function aiOverviewHtml(summary, period) {
    const totals = summary.totals || {};
    const categories = Array.isArray(summary.categories) ? summary.categories : [];
    return aiPeriodHtml("overview", period) + `
      <div class="tiles">
        ${tile("AI scraper requests", fmtNumber(totals.aiScrapers), "Server-side User-Agent hits")}
        ${tile("AI crawls", fmtNumber(totals.aiCrawls), "Training, AI search, commercial")}
        ${tile("LLM referrals", fmtNumber(totals.aiReferrals), "Counted referral visits")}
        ${tile("Likely referrals", fmtNumber(totals.likelyReferrals), "Estimates not added to totals")}
        ${tile("Crawl-to-referral", esc(totals.crawlToReferralLabel || "—"), "AI crawls per referral")}
      </div>
      ${bannerHtml("An LLM referral is not a detection and does not change the detection score. Likely referrals appear as <strong>+N likely</strong> beside a platform and are never added to totals or ratios.", "info")}
      <div class="grid-2">${categories.map((cat) => `<section class="card" aria-labelledby="ai-cat-${esc(cat.key)}">
        <div class="subhead"><h2 id="ai-cat-${esc(cat.key)}">${esc(cat.label)}</h2><span class="badge ${cat.needsServerSensor ? "badge-info" : "badge-ok"}">${cat.needsServerSensor ? "Server sensor" : "Browser"}</span></div>
        <p class="tile-value">${fmtNumber(cat.count)}</p>
        <p class="card-sub" style="margin-top:8px">${esc(cat.method)}</p>
        <p class="card-sub" style="margin-bottom:0">Examples: ${esc(cat.examples || "")}</p>
      </section>`).join("")}</div>
      <div class="grid-2">
        <section class="card"><div class="subhead"><h2>Browser plugins and API signals</h2><a class="btn btn-sm btn-ghost" href="${esc(aiPageUrl("plugins", period))}" data-link>Open plugins</a></div>
          <p class="card-sub" style="margin-bottom:0">${fmtNumber(summary.browserPlugins && summary.browserPlugins.count || 0)} detections with plugin flags · ${fmtNumber(summary.vision && summary.vision.count || 0)} vision detections · ${fmtNumber(summary.agents && summary.agents.count || 0)} named-agent detections.</p></section>
        <section class="card"><div class="subhead"><h2>LLM referrals and traffic</h2><a class="btn btn-sm btn-ghost" href="${esc(aiPageUrl("referrals", period))}" data-link>Open referrals</a></div>
          <p class="card-sub" style="margin-bottom:0">Compare AI crawls and referral visits on the <a href="${esc(aiPageUrl("traffic", period))}" data-link>Traffic compare</a> tab.</p></section>
      </div>`;
  }

  function aiScrapersHtml(data, period) {
    const registry = Array.isArray(data.registry) ? data.registry : [];
    const pages = Array.isArray(data.crawledPages) ? data.crawledPages : [];
    const observedNames = registry.filter((item) => Number(item.observedRequests || 0) > 0).length;
    return aiPeriodHtml("scrapers", period) + `
      <div class="tiles">
        ${tile("Observed scraper requests", fmtNumber(data.totalRequests), "Requests with a matched AI scraper User-Agent")}
        ${tile("Observed scrapers", fmtNumber(observedNames), registry.length + " in the registry")}
        ${tile("Forged agent claims", fmtNumber(data.totalForged), "Requests with agent impersonation", Number(data.totalForged || 0) > 0 ? "tile-danger" : "")}
      </div>
      ${bannerHtml("The AI scraper score is stored in <code>score_components.ai_scraper_score</code>. It starts from the registry base score, adds +5 when the request has no Referer, and is capped at 100. Confidence ranges from 0.95 for training crawlers down to 0.80 for fetchers.", "info")}
      <section class="card" aria-labelledby="ai-scraper-registry">
        <div class="subhead"><h2 id="ai-scraper-registry">AI scraper registry</h2><span class="muted small">${fmtNumber(registry.length)} entries</span></div>
        ${tableHtml([
          { key: "name", label: "Crawler" }, { key: "operator", label: "Operator" }, { key: "category", label: "Category" },
          { key: "score", label: "Base score", num: true }, { key: "confidence", label: "Confidence", num: true },
          { key: "pattern", label: "User-Agent pattern" }, { key: "observed", label: "Observed", num: true },
          { key: "proven", label: "Proven / unproven / forged" }, { key: "purpose", label: "Purpose" },
        ], registry.map((item) => ({
          name: `<span class="cell-main">${esc(item.name)}</span>`,
          operator: esc(item.operator || "—"),
          category: esc(item.category || "—"),
          score: fmtNumber(item.baseScore),
          confidence: Number(item.confidence || 0).toFixed(2),
          pattern: `<code>${esc(item.userAgentPattern || "—")}</code>`,
          observed: fmtNumber(item.observedRequests),
          proven: `${fmtNumber(item.proven)} / ${fmtNumber(item.unproven)} / ${fmtNumber(item.forged)}`,
          purpose: esc(item.purpose || "—"),
        })), "AI scraper registry", "No scraper registry data.")}
      </section>
      <section class="card" aria-labelledby="ai-crawled-pages">
        <div class="subhead"><h2 id="ai-crawled-pages">Crawled pages</h2><span class="muted small">${fmtNumber(pages.length)} paths</span></div>
        ${tableHtml([
          { key: "path", label: "Path" }, { key: "crawls", label: "Crawls", num: true }, { key: "crawlers", label: "Crawlers" },
        ], pages.map((item) => ({
          path: `<code class="wrap-anywhere">${esc(item.path || "/")}</code>`,
          crawls: fmtNumber(item.crawls),
          crawlers: chipsHtml(item.crawlers || [], 8),
        })), "Crawled pages", "No AI scraper requests in this period.")}
      </section>`;
  }

  function aiPluginsHtml(summary, period) {
    const plugins = summary.browserPlugins || {};
    const pluginRows = Array.isArray(plugins.plugins) ? plugins.plugins : [];
    const legacyRows = Array.isArray(plugins.legacy) ? plugins.legacy : [];
    const observationRows = Array.isArray(plugins.observations) ? plugins.observations : [];
    return aiPeriodHtml("plugins", period) + `
      <div class="tiles">
        ${tile("Plugin detections", fmtNumber(plugins.count), "Detections with any plugin or API observation flag")}
        ${tile("Modified MutationObserver", fmtNumber(plugins.modifiedObserverDetections), "Observer source is not native")}
        ${tile("AI context menu", fmtNumber(plugins.contextMenuDetections), "Injected AI context menu markers")}
      </div>
      ${bannerHtml("Browser plugin flags are collected in phase 1 by DOM scanning, global variable checks, shadow DOM inspection, and extension element checks. <code>wrapped_fetch</code> and <code>wrapped_xhr</code> carry 0 points, are recorded as flags in metadata.triggers, and appear as diagnostic observations in <code>signals.aiBrowserPlugins.observations</code>.", "info")}
      <div class="grid-2">
        <section class="card"><h2>Detection methods</h2><div class="chips" style="margin-top:10px">${["DOM scanning", "Global variable checks", "Shadow DOM inspection", "Custom element / extension tags", "MutationObserver source check", "fetch / XHR source check"].map((item) => `<span class="chip">${esc(item)}</span>`).join("")}</div>
          <p class="card-sub" style="margin-top:12px">Example globals: <code>window.claude</code>, <code>window.chatgpt</code>, <code>window.copilot</code>, <code>window.gemini</code>, <code>window.perplexity</code>, <code>window.monica</code>, <code>window.sider</code>, <code>window.merlin</code>, <code>window.maxai</code>.</p>
          <p class="card-sub" style="margin-bottom:0">Example markers: <code>[data-claude-extension]</code>, <code>[class*="chatgpt-extension"]</code>, <code>[data-ai-context-menu]</code>, extension custom elements.</p></section>
        <section class="card"><h2>Diagnostic observations</h2>
          ${tableHtml([{ key: "flag", label: "Observation" }, { key: "detections", label: "Detections", num: true }],
            observationRows.map((item) => ({ flag: `<code>${esc(item.flag || "")}</code> · ${esc(item.label || "")}`, detections: fmtNumber(item.detections) })), "Diagnostic observations", "No diagnostic observations.")}
          <p class="card-sub" style="margin-bottom:0">Wrapped fetch and wrapped XHR are observations only. They do not add points to the score.</p></section>
      </div>
      <section class="card" aria-labelledby="ai-plugin-table">
        <div class="subhead"><h2 id="ai-plugin-table">AI browser plugin flags</h2></div>
        ${tableHtml([
          { key: "flag", label: "Flag" }, { key: "label", label: "Plugin" }, { key: "group", label: "Group" },
          { key: "points", label: "Points", num: true }, { key: "detections", label: "Detections", num: true },
        ], pluginRows.map((item) => ({
          flag: `<code>${esc(item.flag)}</code>`, label: esc(item.label), group: esc(item.group),
          points: "+" + fmtNumber(item.points), detections: fmtNumber(item.detections),
        })), "Browser plugin flags", "No browser plugin definitions.")}
      </section>
      <section class="card">
        <div class="subhead"><h2>Legacy plugin aliases</h2></div>
        ${tableHtml([{ key: "flag", label: "Flag" }, { key: "label", label: "Label" }, { key: "points", label: "Points", num: true }, { key: "detections", label: "Detections", num: true }],
          legacyRows.map((item) => ({ flag: `<code>${esc(item.flag)}</code>`, label: esc(item.label), points: "+" + fmtNumber(item.points), detections: fmtNumber(item.detections) })), "Legacy plugin aliases", "No legacy flags recorded.")}
      </section>`;
  }

  function aiAgentsHtml(summary, period) {
    const agents = summary.agents || {};
    const counts = Array.isArray(agents.counts) ? agents.counts : [];
    const supported = Array.isArray(agents.supported) ? agents.supported : [];
    const noPoint = Array.isArray(agents.noPointTools) ? agents.noPointTools : [];
    const recent = Array.isArray(agents.recent) ? agents.recent : [];
    return aiPeriodHtml("agents", period) + `
      <div class="tiles">
        ${tile("Named-agent detections", fmtNumber(agents.count), "Detections with an automation agent name")}
        ${tile("Agents seen", fmtNumber(counts.length), supported.length + " supported marks")}
        ${tile("No-point AI tools", fmtNumber(noPoint.length), "Tools without agent-name marks")}
      </div>
      ${bannerHtml("Named agent tools leave page marks. The script checks page marks and globals, records the tool name in <code>metadata.automation.agent</code> (top-level <code>automation.agent</code>), and adds the automation framework flag.", "info")}
      <div class="grid-2">
        <section class="card"><h2>Supported agent marks</h2>
          ${tableHtml([{ key: "name", label: "Agent" }, { key: "note", label: "Detection layer" }],
            supported.map((item) => ({ name: `<span class="cell-main">${esc(item.name)}</span>`, note: esc(item.note || "") })), "Supported agent marks", "No agent marks listed.")}
          <p class="card-sub" style="margin-bottom:0">No-point AI tools: ${noPoint.map((item) => esc(item.name) + " (" + esc(item.note || "no agent-name marks") + ")").join("; ") || "none"}. Perplexity Comet's browser itself is not automation; only its agent mode marks are detected.</p>
        </section>
        <section class="card"><h2>Detections by agent</h2>
          ${tableHtml([{ key: "agent", label: "Agent" }, { key: "detections", label: "Detections", num: true }],
            counts.map((item) => ({ agent: esc(item.agent), detections: fmtNumber(item.detections) })), "Detections by agent", "No named agents detected in this period.")}
        </section>
      </div>
      <section class="card">
        <div class="subhead"><h2>Recent named-agent detections</h2><span class="muted small">${fmtNumber(recent.length)} shown</span></div>
        ${tableHtml([
          { key: "time", label: "Updated" }, { key: "session", label: "Session" }, { key: "page", label: "Page" },
          { key: "agent", label: "Agent" }, { key: "score", label: "Score", num: true }, { key: "flags", label: "Flags" },
        ], recent.map((item) => ({
          time: fmtDate(item.updatedAt),
          session: `<code class="wrap-anywhere">${esc(item.sessionId || "—")}</code>`,
          page: `<code class="wrap-anywhere">${esc(item.page || "—")}</code>`,
          agent: badgeHtml(item.agent || "—", "badge-info"),
          score: fmtNumber(item.score),
          flags: chipsHtml(item.flags || [], 4),
        })), "Recent named-agent detections", "No named-agent detections in this period.")}
      </section>`;
  }

  function aiVisionHtml(summary, period) {
    const vision = summary.vision || {};
    const recent = Array.isArray(vision.recent) ? vision.recent : [];
    const reasonCounts = vision.reasonCounts && typeof vision.reasonCounts === "object" ? Object.entries(vision.reasonCounts) : [];
    return aiPeriodHtml("vision", period) + `
      <div class="tiles">
        ${tile("Vision detections", fmtNumber(vision.count), "Ghost click, instant click, or no pre-movement evidence")}
        ${tile("Ghost clicks", fmtNumber(vision.ghostClicks), "No mouse within 100px in the 2s before a click (+45)")}
        ${tile("Instant clicks", fmtNumber(vision.instantClicks), "Click follows a mouse move with almost no delay (+30)")}
        ${tile("No pre-movement", fmtNumber(vision.noPreMovement), "No prior mouse movement within 100px (+25)")}
        ${tile("Form analysis", fmtNumber(vision.formAnalysisDetections), "Detections with suspicious form fields")}
      </div>
      ${bannerHtml("Ghost clicks are clicks with no mouse movement within 100px in the 2 seconds before the click. After 2 ghost clicks the script reports immediately. FormAnalyzer adds +40 per field for <code>content_without_keyboard</code>, +25 for <code>high_dom_manipulation_ratio</code>, +15 for <code>abnormal_keydown_keyup_ratio</code>, and +20 when total DOM manipulations reach 3.", "info")}
      <div class="grid-2">
        <section class="card"><h2>Form analysis reasons</h2>
          ${tableHtml([{ key: "reason", label: "Reason" }, { key: "count", label: "Fields / signals", num: true }],
            reasonCounts.map(([reason, count]) => ({ reason: `<code>${esc(reason)}</code>`, count: fmtNumber(count) })), "Form analysis reasons", "No suspicious form fields in this period.")}
        </section>
        <section class="card"><h2>Score impact</h2>
          <div class="chips">${["ghost_clicks +45", "instant_clicks +30", "clicks_no_pre_movement +25", "content_without_keyboard +40", "high_dom_manipulation_ratio +25", "abnormal_keydown_keyup_ratio +15", "3+ DOM manipulations +20"].map((item) => `<span class="chip">${esc(item)}</span>`).join("")}</div>
          <p class="card-sub" style="margin-top:12px;margin-bottom:0">Click analysis is stored in <code>signals.behavior.clickAnalysis</code> and form analysis in <code>signals.behavior.formAnalysis</code> (also copied to <code>metadata.behavior</code>).</p>
        </section>
      </div>
      <section class="card">
        <div class="subhead"><h2>Recent vision and form detections</h2><span class="muted small">${fmtNumber(recent.length)} shown</span></div>
        ${tableHtml([
          { key: "time", label: "Updated" }, { key: "session", label: "Session" }, { key: "page", label: "Page" },
          { key: "score", label: "Score", num: true }, { key: "form", label: "Form score", num: true },
          { key: "flags", label: "Flags" }, { key: "formFields", label: "Suspicious form fields" },
        ], recent.map((item) => {
          const fields = item.formAnalysis && Array.isArray(item.formAnalysis.suspiciousFields) ? item.formAnalysis.suspiciousFields : [];
          const formLabels = fields.slice(0, 4).map((field) => `${esc(field.id || "field")}:${esc(field.reason || "")}`);
          return {
            time: fmtDate(item.updatedAt),
            session: `<code class="wrap-anywhere">${esc(item.sessionId || "—")}</code>`,
            page: `<code class="wrap-anywhere">${esc(item.page || "—")}</code>`,
            score: fmtNumber(item.score),
            form: fmtNumber(item.formScore),
            flags: chipsHtml(item.flags || [], 4),
            formFields: formLabels.length ? chipsHtml(formLabels, 4) : "—",
          };
        }), "Recent vision and form detections", "No vision or form detections in this period.")}
      </section>`;
  }

  function aiReferralsHtml(data, period) {
    const platforms = Array.isArray(data.platforms) ? data.platforms : [];
    const daily = Array.isArray(data.daily) ? data.daily : [];
    const landing = Array.isArray(data.topLandingPages) ? data.topLandingPages : [];
    const supported = Array.isArray(data.supportedPlatforms) ? data.supportedPlatforms : [];
    return aiPeriodHtml("referrals", period) + `
      <div class="tiles">
        ${tile("LLM referral visits", fmtNumber(data.totalReferrals), "Counted from referrer or campaign tag")}
        ${tile("Likely referrals", fmtNumber(data.likelyTotal), "Estimates shown separately, never added to totals", "tile-warn")}
        ${tile("Platforms seen", fmtNumber(platforms.length), supported.length + " supported platforms")}
        ${tile("Top landing page", landing.length ? fmtNumber(landing[0].referrals) : "0", landing.length ? String(landing[0].path || "/") : "No referral landings yet")}
      </div>
      ${bannerHtml("The page script sends the referrer origin only when it is another site and the landing path with only <code>utm_source</code>, <code>ref</code>, and <code>utm_medium</code>. A referer from another site wins over campaign tags. Likely referrals appear as <strong>+N likely</strong> beside the platform and are never added to totals or ratios.", "info")}
      <div class="grid-2">
        <section class="card"><h2>Platforms</h2>
          ${tableHtml([
            { key: "platform", label: "Platform" }, { key: "category", label: "Category" },
            { key: "referrals", label: "Referrals", num: true }, { key: "likely", label: "Likely (estimate)", num: true },
          ], platforms.map((item) => ({
            platform: `<span class="cell-main">${esc(item.platform)}</span><span class="sub">${esc(item.operator || "")}</span>`,
            category: esc(item.category || "—"),
            referrals: fmtNumber(item.referrals),
            likely: item.likely ? `+${fmtNumber(item.likely)} likely` : "—",
          })), "Referral platforms", "No LLM referrals in this period.")}
        </section>
        <section class="card"><h2>Top landing pages</h2>
          ${tableHtml([
            { key: "path", label: "Landing page" }, { key: "referrals", label: "Referrals", num: true }, { key: "likely", label: "Likely", num: true },
          ], landing.map((item) => ({
            path: `<code class="wrap-anywhere">${esc(item.path || "/")}</code>`,
            referrals: fmtNumber(item.referrals),
            likely: item.likely ? `+${fmtNumber(item.likely)} likely` : "—",
          })), "Top landing pages", "No referral landing pages in this period.")}
        </section>
      </div>
      <section class="card"><h2>Referrals per day</h2>
        ${tableHtml([{ key: "day", label: "Day" }, { key: "referrals", label: "Referrals", num: true }, { key: "likely", label: "Likely", num: true }],
          daily.map((item) => ({ day: esc(item.day), referrals: fmtNumber(item.referrals), likely: item.likely ? `+${fmtNumber(item.likely)} likely` : "—" })), "Referrals per day", "No daily referral data in this period.")}
      </section>
      <section class="card"><div class="subhead"><h2>Supported LLM platforms</h2></div>
        ${tableHtml([{ key: "platform", label: "Platform" }, { key: "operator", label: "Operator" }, { key: "category", label: "Category" }, { key: "domains", label: "Tracked domains" }],
          supported.map((item) => ({ platform: esc(item.platform), operator: esc(item.operator), category: esc(item.category), domains: (item.domains || []).map((domain) => `<code>${esc(domain)}</code>`).join(" ") })), "Supported platforms", "No platforms configured.")}
      </section>`;
  }

  function aiTrafficHtml(data, period) {
    const operators = Array.isArray(data.operators) ? data.operators : [];
    return aiPeriodHtml("traffic", period) + `
      <div class="tiles">
        ${tile("AI crawls", fmtNumber(data.aiCrawls), "Training, AI search, and commercial crawlers")}
        ${tile("Referral visits", fmtNumber(data.aiReferrals), "Counted LLM referrals")}
        ${tile("Crawl-to-referral", esc(data.crawlToReferralLabel || "—"), "AI crawls per referral visit")}
        ${tile("Likely referrals", fmtNumber(data.likelyReferrals), "Shown separately, not in the ratio", "tile-warn")}
      </div>
      ${bannerHtml("Pages crawled counts AI crawlers only. Crawls from operators that serve both search and AI are counted separately and are not included. Search, SEO, generic, and fetcher agents are excluded from AI crawls. Likely referrals are never added to the ratio.", "info")}
      <section class="card"><div class="subhead"><h2>AI crawls compared with LLM referrals by operator</h2></div>
        ${tableHtml([
          { key: "operator", label: "Operator" }, { key: "crawls", label: "AI crawls", num: true },
          { key: "referrals", label: "Referral visits", num: true }, { key: "likely", label: "Likely (estimate)", num: true },
          { key: "ratio", label: "Crawl-to-referral", num: true },
        ], operators.map((item) => ({
          operator: `<span class="cell-main">${esc(item.operator)}</span>`,
          crawls: fmtNumber(item.crawls),
          referrals: fmtNumber(item.referrals),
          likely: item.likely ? `+${fmtNumber(item.likely)} likely` : "—",
          ratio: esc(item.crawlToReferralLabel || "—"),
        })), "Operator comparison", "No AI crawls or LLM referrals in this period.")}
      </section>`;
  }

  function aiDetectionsHtml(data, period, filters) {
    const detections = Array.isArray(data.detections) ? data.detections : [];
    const sourceOptions = [["", "All sources"], ["bot_scanner", "bot_scanner (client)"], ["edge_worker", "edge_worker (server)"]];
    const automationOptions = [["", "All automation"], ["automated", "automated"], ["likely_automated", "likely_automated"], ["unknown", "unknown"]];
    const optionHtml = (options, selected) => options.map(([value, label]) => `<option value="${esc(value)}" ${value === selected ? "selected" : ""}>${esc(label)}</option>`).join("");
    const rows = detections.map((item) => {
      const uid = String(item.uid || ((item.source || "row") + ":" + item.id));
      const automation = item.automation && typeof item.automation === "object" ? item.automation : {};
      const automationValue = item.automation_value || automation.value || "unknown";
      const agent = item.ai_scraper_name || item.agent || item.agent_name || "—";
      const level = item.threat_level || "MINIMAL";
      const levelClass = level === "CRITICAL" || level === "HIGH" ? "badge-danger" : (level === "MEDIUM" ? "badge-warn" : "badge-info");
      return {
        time: fmtDate(item.updatedAt || item.createdAt),
        source: badgeHtml(item.source || "—", item.source === "edge_worker" ? "badge-info" : "badge-ok"),
        agent: `<span class="cell-main">${esc(agent)}</span>${item.ai_scraper_operator || item.ai_scraper_category ? `<span class="sub">${esc([item.ai_scraper_operator, item.ai_scraper_category].filter(Boolean).join(" · "))}</span>` : ""}`,
        automation: `${esc(automationValue)}${automation.agent ? `<span class="sub">agent ${esc(automation.agent)}</span>` : ""}`,
        score: `${fmtNumber(item.unified_score ?? item.score ?? 0)} <span class="sub">${badgeHtml(level, levelClass)}</span>`,
        path: `<code class="wrap-anywhere">${esc(item.path || item.page || "—")}</code>`,
        flags: (item.flags && item.flags.length) ? chipsHtml(item.flags, 4) : "—",
        details: `<button type="button" class="btn btn-sm" data-ai-detail="${esc(uid)}">Details</button>`,
      };
    });
    return aiPeriodHtml("detections", period) + `
      ${bannerHtml("Filter AI detections by source, automation, AI scraper name, named agent, or agent impersonation. The API uses the same filters: <code>source</code>, <code>automation</code>, <code>ai_scraper_name</code>, <code>agent_impersonation</code>, and <code>agent</code>.", "info")}
      <form id="ai-detection-filters" class="toolbar">
        <div class="field"><label for="ai-source">Source</label><select id="ai-source" name="source">${optionHtml(sourceOptions, filters.source)}</select></div>
        <div class="field"><label for="ai-automation">Automation</label><select id="ai-automation" name="automation">${optionHtml(automationOptions, filters.automation)}</select></div>
        <div class="field"><label for="ai-scraper-name">AI scraper name</label><input id="ai-scraper-name" name="ai_scraper_name" type="text" value="${esc(filters.scraperName)}" placeholder="GPTBot"></div>
        <div class="field"><label for="ai-agent-name">Agent</label><input id="ai-agent-name" name="agent" type="text" value="${esc(filters.agentName)}" placeholder="browser-use"></div>
        <label class="check" style="align-self:center"><input type="checkbox" name="agent_impersonation" value="true" ${filters.impersonation ? "checked" : ""}><span>Agent impersonation only</span></label>
        <div class="toolbar-actions"><button type="submit" class="btn btn-sm btn-primary">Apply filters</button><a class="btn btn-sm btn-ghost" href="${esc(aiPageUrl("detections", period))}" data-link>Clear</a></div>
      </form>
      <section class="card" aria-labelledby="ai-detections-title">
        <div class="subhead"><h2 id="ai-detections-title">AI detections</h2><span class="muted small">${fmtNumber(detections.length)} shown</span></div>
        ${tableHtml([
          { key: "time", label: "Time" }, { key: "source", label: "Source" }, { key: "agent", label: "Scraper / agent" },
          { key: "automation", label: "Automation" }, { key: "score", label: "Score / level" }, { key: "path", label: "Path" },
          { key: "flags", label: "Flags / triggers" }, { key: "details", label: "" },
        ], rows, "AI detections", "No AI detections match these filters.")}
      </section>`;
  }

  function openAiDetectionDialog(item) {
    const automation = item.automation && typeof item.automation === "object" ? item.automation : {};
    const automationValue = item.automation_value || automation.value || "unknown";
    const automationReason = item.automation_reason || automation.reason || "";
    const automationAgent = automation.agent || item.agent || "";
    const level = item.threat_level || "MINIMAL";
    const levelClass = level === "CRITICAL" || level === "HIGH" ? "badge-danger" : (level === "MEDIUM" ? "badge-warn" : "badge-info");
    const scraperText = item.ai_scraper_name
      ? `${esc(item.ai_scraper_name)}${item.ai_scraper_category ? " · " + esc(item.ai_scraper_category) : ""}${item.ai_scraper_score ? " · score " + fmtNumber(item.ai_scraper_score) : ""}${item.ai_scraper_confidence ? " · confidence " + Number(item.ai_scraper_confidence).toFixed(2) : ""}`
      : "—";
    openDialog({
      title: "AI detection details",
      wide: true,
      body: `<dl class="dl">
        <dt>Source</dt><dd><code>${esc(item.source || "—")}</code></dd>
        <dt>Path</dt><dd><code>${esc(item.path || item.page || item.requested_path || "—")}</code></dd>
        <dt>Session / ID</dt><dd><code>${esc(item.sessionId || item.uid || String(item.id || ""))}</code></dd>
        <dt>Score</dt><dd>${fmtNumber(item.unified_score ?? item.score ?? 0)} ${badgeHtml(level, levelClass)}${item.threat_category ? " · " + esc(item.threat_category) : ""}</dd>
        <dt>Automation</dt><dd>${esc(automationValue)}${automationReason ? " · " + esc(automationReason) : ""}${automationAgent ? " · agent " + esc(automationAgent) : ""}</dd>
        <dt>AI scraper</dt><dd>${scraperText}</dd>
        ${item.is_llm_referral ? `<dt>LLM referral</dt><dd>${esc(item.llm_platform || "—")} · ${esc(item.llm_category || "—")} · ${esc(item.llm_referral_signal || "—")}</dd>` : ""}
        ${item.verdict ? `<dt>Verdict</dt><dd>${esc(item.verdict)}${item.action ? " · " + esc(item.action) : ""}${item.agent_impersonation ? " · impersonation" : ""}</dd>` : ""}
        <dt>Flags / triggers</dt><dd>${(item.flags && item.flags.length) ? chipsHtml(item.flags, 20) : "—"}</dd>
      </dl>
      <div class="field" style="margin-top:12px"><span class="field-label">score_components</span><pre class="code">${esc(JSON.stringify(item.score_components || {}, null, 2))}</pre></div>
      <div class="field" style="margin-top:12px"><span class="field-label">metadata</span><pre class="code">${esc(JSON.stringify(item.metadata || {}, null, 2))}</pre></div>
      ${item.signals ? `<div class="field" style="margin-top:12px"><span class="field-label">signals</span><pre class="code">${esc(JSON.stringify(item.signals, null, 2))}</pre></div>` : ""}`,
    });
  }

  async function renderAiDetections(view, route, seq) {
    const search = new URLSearchParams(location.search);
    let tab = search.get("tab") || "overview";
    if (!AI_TABS.some(([key]) => key === tab)) tab = "overview";
    let period = search.get("period") || "30d";
    if (!AI_PERIODS.some(([key]) => key === period)) period = "30d";
    const title = "AI detections";
    const subtitle = "Detect AI scrapers, browser plugins, named agents, vision bots, LLM referrals, AI tools, and suspicious API signals.";
    view.innerHTML = pageHead(title, subtitle, `<button type="button" class="btn btn-ghost" id="refresh-ai">Refresh</button>`) +
      aiTabsHtml(tab, period) + `<div id="ai-body"><p class="muted" style="padding:20px 0">Loading AI detections…</p></div>`;
    $("#refresh-ai", view)?.addEventListener("click", () => handleRoute());
    const body = $("#ai-body", view);
    let html = "";
    let bind = null;
    if (tab === "overview") {
      const summary = await api(`/api/v1/admin/ai/summary?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiOverviewHtml(summary, period);
    } else if (tab === "scrapers") {
      const data = await api(`/api/v1/admin/ai/scrapers?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiScrapersHtml(data, period);
    } else if (tab === "plugins") {
      const summary = await api(`/api/v1/admin/ai/summary?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiPluginsHtml(summary, period);
    } else if (tab === "agents") {
      const summary = await api(`/api/v1/admin/ai/summary?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiAgentsHtml(summary, period);
    } else if (tab === "vision") {
      const summary = await api(`/api/v1/admin/ai/summary?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiVisionHtml(summary, period);
    } else if (tab === "referrals") {
      const data = await api(`/api/v1/admin/ai/referrals?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiReferralsHtml(data, period);
    } else if (tab === "traffic") {
      const data = await api(`/api/v1/admin/ai/traffic?period=${encodeURIComponent(period)}`);
      if (!isCurrent(seq)) return;
      html = aiTrafficHtml(data, period);
    } else if (tab === "detections") {
      const filters = {
        source: search.get("source") || "",
        automation: search.get("automation") || "",
        scraperName: search.get("ai_scraper_name") || "",
        agentName: search.get("agent") || "",
        impersonation: search.get("agent_impersonation") === "true",
      };
      const query = new URLSearchParams();
      query.set("limit", "100");
      if (filters.source) query.set("source", filters.source);
      if (filters.automation) query.set("automation", filters.automation);
      if (filters.scraperName) query.set("ai_scraper_name", filters.scraperName);
      if (filters.agentName) query.set("agent", filters.agentName);
      if (filters.impersonation) query.set("agent_impersonation", "true");
      const data = await api("/api/v1/admin/ai/detections?" + query.toString());
      if (!isCurrent(seq)) return;
      html = aiDetectionsHtml(data, period, filters);
      bind = (container) => {
        const detections = Array.isArray(data.detections) ? data.detections : [];
        const byUid = new Map(detections.map((item) => [String(item.uid || ((item.source || "row") + ":" + item.id)), item]));
        $$("[data-ai-detail]", container).forEach((button) => button.addEventListener("click", () => {
          const item = byUid.get(button.dataset.aiDetail);
          if (item) openAiDetectionDialog(item);
        }));
        const form = $("#ai-detection-filters", container);
        if (form) {
          form.addEventListener("submit", (event) => {
            event.preventDefault();
            const fd = new FormData(form);
            navigate(aiPageUrl("detections", period, {
              source: String(fd.get("source") || ""),
              automation: String(fd.get("automation") || ""),
              ai_scraper_name: String(fd.get("ai_scraper_name") || "").trim(),
              agent: String(fd.get("agent") || "").trim(),
              agent_impersonation: fd.get("agent_impersonation") ? "true" : "",
            }));
          });
        }
      };
    }
    if (!isCurrent(seq)) return;
    body.innerHTML = html;
    if (bind) bind(body);
  }

  // ---------- Enforcement and actors ----------

  const ENFORCEMENT_TABS = [
    ["overview", "Overview"],
    ["policy", "Policy"],
    ["actions", "Actions"],
    ["setup", "Setup"],
    ["history", "History"],
  ];
  const ENFORCEMENT_LEGACY_TABS = {
    overview: "overview", policy: "policy", actions: "actions", setup: "setup",
    history: "history", rules: "policy", activity: "overview", integrations: "setup",
    approval: "actions",
  };
  const ENFORCEMENT_PERIODS = [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]];
  const ENFORCEMENT_PLAN_LABELS = { free: "Free", trial: "Trial", pro: "Pro" };
  const OUTCOME_LABELS = {
    delivered: ["Delivered", "badge-ok"],
    failed: ["Failed", "badge-danger"],
    withheld: ["Withheld", "badge-warn"],
    recorded: ["Recorded", "badge-info"],
    pending: ["Pending", "badge"],
  };
  const HISTORY_KIND_LABELS = {
    all: "All changes", mode: "Mode", response_action: "Response actions", waf: "WAF integrations",
    waf_block: "IP blocks", route: "Routes", allowlist: "Allowlist", machine_token: "Machine tokens",
    plan: "Plan", restore: "Restore",
  };
  const HISTORY_KINDS = ["mode", "response_action", "waf", "waf_block", "route", "allowlist", "machine_token", "plan", "restore"];

  function enforcementPageUrl(tab, extra) {
    const params = new URLSearchParams();
    if (extra) {
      for (const key of Object.keys(extra)) {
        if (extra[key] !== undefined && extra[key] !== null && extra[key] !== "") params.set(key, extra[key]);
      }
    }
    const query = params.toString();
    return "/admin/enforcement/" + tab + (query ? "?" + query : "");
  }

  function triggerText(trigger, threshold) {
    if (trigger === "confirmed_rotating_actor") return "A confirmed rotating actor";
    if (trigger === "high_risk_detection") return "High-risk detection (score ≥ " + fmtNumber(threshold || 80) + ")";
    if (trigger === "any_detection") return "Any detection";
    return trigger || "—";
  }

  function outcomeBadge(outcome) {
    const [label, tone] = OUTCOME_LABELS[outcome] || [outcome || "—", ""];
    return badgeHtml(label, tone);
  }

  function enforcementTabsHtml(tab) {
    return `<nav class="tabs" aria-label="Enforcement sections">${ENFORCEMENT_TABS.map(([key, label]) =>
      `<a href="${esc(enforcementPageUrl(key))}" data-link ${key === tab ? 'aria-current="page"' : ""}>${esc(label)}</a>`).join("")}</nav>`;
  }

  function enforcementOverviewHtml(data) {
    const counts = data.counts || {};
    const loop = data.loop || {};
    const readiness = Array.isArray(data.readiness) ? data.readiness : [];
    const queue = Array.isArray(data.queue) ? data.queue : [];
    const rules = Array.isArray(data.rules) ? data.rules : [];
    const mode = data.mode === "enforce" ? "enforce" : "monitor";
    const plan = data.plan || "trial";
    return `
      ${plan === "free" ? bannerHtml("The workspace is on the <strong>Free</strong> plan. Enabled response actions with actions cannot be saved. Disabled rules can still be drafted, edited, and deleted. Change the plan on <a href=\"/admin/enforcement/setup\" data-link>Setup</a>.", "warn") : bannerHtml("The workspace is on the <strong>" + esc(ENFORCEMENT_PLAN_LABELS[plan] || plan) + "</strong> plan. Enabled response actions with actions can be saved.", "info")}
      <section class="card" aria-labelledby="enf-mode-title">
        <div class="subhead"><h2 id="enf-mode-title">Enforcement mode</h2>${badgeHtml(mode === "enforce" ? "Enforce" : "Monitor", mode === "enforce" ? "badge-ok" : "badge-warn")}</div>
        <p class="card-sub">Monitor records the signals enforcement would apply and pushes nothing. Enforce makes the clearance gate active on scoped routes and lets composite signatures deploy to Cloudflare.</p>
        <form id="enf-mode-form" class="search-row">
          <div class="radio-cards" style="flex:1 1 420px">
            <label class="radio-card"><input type="radio" name="mode" value="monitor" ${mode === "monitor" ? "checked" : ""}><span><strong>Monitor</strong><span>Record would-enforce signals. Push and block nothing.</span></span></label>
            <label class="radio-card"><input type="radio" name="mode" value="enforce" ${mode === "enforce" ? "checked" : ""}><span><strong>Enforce</strong><span>Live enforcement on scoped routes and eligible composite signatures.</span></span></label>
          </div>
          <button type="submit" class="btn btn-primary">Save mode</button>
        </form>
      </section>
      <div class="tiles">
        ${tile("Enabled actions", fmtNumber(counts.enabledActions), fmtNumber(counts.actions) + " response actions")}
        ${tile("Rotating actors", fmtNumber(counts.rotatingActors), fmtNumber(counts.readyActors) + " ready to arm")}
        ${tile("Armed actors", fmtNumber(counts.armedActors), "Composite rules active on Cloudflare")}
        ${tile("Webhooks delivered", fmtNumber(loop.webhooksDelivered), fmtNumber(loop.webhooksFailed) + " failed")}
        ${tile("Withheld blocks", fmtNumber(loop.withheld), "Automatic WAF changes held by calibration", Number(loop.withheld || 0) > 0 ? "tile-warn" : "")}
        ${tile("Emails recorded", fmtNumber(loop.emailsRecorded), "Outbox messages for rotating actors")}
      </div>
      ${bannerHtml("Block IP and Block actor at WAF are <strong>recorded as withheld</strong> until the deployed scorer is calibrated. Webhook and Email actions are delivered automatically when their trigger fires. In Monitor mode, Cloudflare composite signatures are recorded as would-enforce and pushed nowhere.", "info")}
      <div class="grid-2">
        <section class="card" aria-labelledby="enf-readiness-title">
          <h2 id="enf-readiness-title">Readiness checks</h2>
          <div class="records" style="margin-top:12px">${readiness.map((check) => `<div class="record"><strong>${esc(check.label)} ${badgeHtml(check.ok ? "Pass" : "Needs setup", check.ok ? "badge-ok" : "badge-warn")}</strong><span class="muted small">${esc(check.detail || "")}</span><div style="margin-top:6px"><a class="btn-link" href="${esc(check.href || "/admin/enforcement/setup")}" data-link>Open</a></div></div>`).join("") || emptyHtml("No readiness checks.")}</div>
        </section>
        <section class="card" aria-labelledby="enf-cloudflare-title">
          <h2 id="enf-cloudflare-title">Cloudflare status</h2>
          <p class="card-sub">${esc((data.cloudflareStatus && data.cloudflareStatus.note) || "No Cloudflare status.")}</p>
          <dl class="dl"><dt>Rule pushes</dt><dd><code>${esc((data.cloudflareStatus && data.cloudflareStatus.rulePushes) || "local-ledger")}</code></dd><dt>Organization ID</dt><dd><code>${esc(data.organizationId || "—")}</code></dd></dl>
        </section>
      </div>
      <section class="card" aria-labelledby="enf-composite-title">
        <div class="subhead"><h2 id="enf-composite-title">Composite signatures</h2><span class="muted small">${fmtNumber(rules.length)} shown</span></div>
        ${tableHtml([
          { key: "integration", label: "WAF" }, { key: "actor", label: "Actor" }, { key: "signature", label: "Composite signature" },
          { key: "status", label: "Status" }, { key: "reason", label: "Reason" },
        ], rules.map((rule) => ({
          integration: `${esc(rule.integrationName || "WAF")}<span class="sub">${esc(rule.provider || "")}</span>`,
          actor: esc(rule.actorHandle || rule.actorId || "—"),
          signature: `<code class="wrap-anywhere">${esc(rule.signature || rule.ja4 || "—")}</code>`,
          status: badgeHtml(rule.status === "active" ? "Active" : rule.status === "withheld" ? "Withheld" : "Would enforce", rule.status === "active" ? "badge-ok" : rule.status === "withheld" ? "badge-warn" : "badge-info"),
          reason: esc(rule.reason || "—"),
        })), "Composite signatures", "No composite signatures yet. They appear when a confirmed rotating actor is ready to arm.")}
      </section>
      <section class="card" aria-labelledby="enf-queue-title">
        <div class="subhead"><h2 id="enf-queue-title">Decision queue</h2><span class="muted small">Latest ${fmtNumber(queue.length)} action results</span></div>
        ${tableHtml([
          { key: "time", label: "Time" }, { key: "action", label: "Action" }, { key: "trigger", label: "Trigger" },
          { key: "target", label: "Target" }, { key: "type", label: "Action type" }, { key: "outcome", label: "Outcome" }, { key: "detail", label: "Detail" },
        ], queue.map((run) => ({
          time: fmtDate(run.createdAt),
          action: `<span class="cell-main">${esc(run.actionName || "—")}</span>`,
          trigger: esc(triggerText(run.trigger)),
          target: run.actorHandle ? `${esc(run.actorHandle)}<span class="sub">${esc(run.targetId || "")}</span>` : `<code class="wrap-anywhere">${esc(run.targetId || "—")}</code>`,
          type: `<code>${esc(run.actionType || "—")}</code>`,
          outcome: outcomeBadge(run.outcome),
          detail: esc(run.detail || "—"),
        })), "Decision queue", "No response action results yet. Create an action and let it match a detection or a confirmed rotating actor.")}
      </section>`;
  }

  function enforcementPolicyHtml(data) {
    const routes = Array.isArray(data.routes) ? data.routes : [];
    const grades = Array.isArray(data.grades) ? data.grades : [];
    const gradeLabels = {};
    for (const grade of grades) gradeLabels[grade.value] = grade.label;
    const unscoped = Array.isArray(data.unscopedPaths) ? data.unscopedPaths : [];
    const tokenless = data.tokenless || {};
    const categories = Array.isArray(tokenless.agentCategories) ? tokenless.agentCategories : [];
    const tokens = Array.isArray(tokenless.machineTokens) ? tokenless.machineTokens : [];
    return `
      ${bannerHtml("Token-enforced routes require a valid clearance token. Real browsers earn one automatically. Verified crawler categories and machine service tokens pass before the token requirement.", "info")}
      <section class="card" aria-labelledby="enf-routes-title">
        <div class="subhead"><h2 id="enf-routes-title">Token-enforced routes</h2><button type="button" class="btn btn-sm btn-primary" id="new-enf-route">Scope a route</button></div>
        ${tableHtml([
          { key: "pattern", label: "Route pattern" }, { key: "grade", label: "Minimum trust" },
          { key: "updated", label: "Updated" }, { key: "actions", label: "Actions" },
        ], routes.map((route) => ({
          pattern: `<code class="wrap-anywhere">${esc(route.pattern)}</code>`,
          grade: badgeHtml(gradeLabels[route.minTrust] || route.minTrust, route.minTrust === "attested_human" ? "badge-warn" : "badge-info"),
          updated: fmtDate(route.updatedAt),
          actions: `<div class="cell-actions"><button type="button" class="btn btn-sm" data-route-action="edit" data-id="${route.id}">Change grade</button><button type="button" class="btn btn-sm btn-danger" data-route-action="delete" data-id="${route.id}">Delete</button></div>`,
        })), "Token-enforced routes", "No token-enforced routes. The clearance gate stays off until a route is scoped.")}
        ${Array.isArray(data.protectedPaths) && data.protectedPaths.length ? `<p class="card-sub" style="margin-top:12px">Edge sensor protected paths (legacy): ${chipsHtml(data.protectedPaths)} <a class="btn-link" href="/admin/edge" data-link>Manage on Edge sensor</a></p>` : ""}
      </section>
      ${bannerHtml("The <strong>Attested human</strong> grade needs a Turnstile or Private Access Token attester. No attester is configured, so that grade refuses everyone. See <a href=\"/admin/enforcement/setup\" data-link>Setup</a>.", "warn")}
      <section class="card" aria-labelledby="enf-unscoped-title">
        <div class="subhead"><h2 id="enf-unscoped-title">Paths nothing is scoping</h2><span class="muted small">Top paths in the last 30 days</span></div>
        ${tableHtml([
          { key: "path", label: "Path" }, { key: "requests", label: "Requests", num: true }, { key: "actions", label: "Actions" },
        ], unscoped.map((item) => ({
          path: `<code class="wrap-anywhere">${esc(item.path || "/")}</code>`,
          requests: fmtNumber(item.requests),
          actions: `<button type="button" class="btn btn-sm" data-scope-path="${esc(item.path || "/")}">Scope this route</button>`,
        })), "Unscoped paths", "Every observed path matches a scoped route or protected path.")}
      </section>
      <div class="grid-2">
        <section class="card" aria-labelledby="enf-allowlist-title">
          <h2 id="enf-allowlist-title">Tokenless clients: verified crawlers</h2>
          <p class="card-sub">Verified crawler categories pass the clearance gate without a token. They are checked against operator-published ranges and forward-confirmed reverse DNS.</p>
          <form id="enf-allowlist-form">
            <div class="check-list" style="flex-direction:column;gap:8px;background:transparent;border:0;padding:0">
              ${categories.map((category) => `<label class="check"><input type="checkbox" name="agent_categories" value="${esc(category.value)}" ${category.enabled ? "checked" : ""}><span>${esc(category.label)} <code>${esc(category.value)}</code></span></label>`).join("")}
            </div>
            <button type="submit" class="btn btn-primary btn-sm" style="margin-top:12px">Save allowlist</button>
          </form>
        </section>
        <section class="card" aria-labelledby="enf-tokens-title">
          <div class="subhead"><h2 id="enf-tokens-title">Machine service tokens</h2><button type="button" class="btn btn-sm btn-primary" id="new-machine-token">Create token</button></div>
          <p class="card-sub">Per-client credentials for partners, monitors, and jobs. Send the token in the <code>X-Klyro-Service-Token</code> request header. A token is shown once at creation.</p>
          ${tableHtml([
            { key: "name", label: "Name" }, { key: "prefix", label: "Prefix" }, { key: "lastUsed", label: "Last used" },
            { key: "created", label: "Created" }, { key: "actions", label: "Actions" },
          ], tokens.map((token) => ({
            name: `<span class="cell-main">${esc(token.name)}</span>${token.revokedAt ? ` ${badgeHtml("Revoked", "badge-danger")}` : ""}`,
            prefix: `<code>${esc(token.prefix || "")}…</code>`,
            lastUsed: token.lastUsedAt ? fmtDate(token.lastUsedAt) : "Never",
            created: fmtDate(token.createdAt),
            actions: token.revokedAt ? `<span class="muted small">Revoked ${fmtDate(token.revokedAt)}</span>` : `<button type="button" class="btn btn-sm btn-danger" data-token-revoke="${token.id}">Revoke</button>`,
          })), "Machine service tokens", "No machine service tokens yet.")}
        </section>
      </div>`;
  }

  function enforcementActionsHtml(data, context, plan) {
    const actions = Array.isArray(data.actions) ? data.actions : [];
    const rows = actions.map((action) => {
      const labels = [];
      const state = action.actions || {};
      if (state.block_actor) labels.push("Block actor at WAF");
      if (state.block_ip) labels.push("Block IP");
      if (state.webhook) labels.push("Webhook");
      if (state.email) labels.push("Email");
      return {
        name: `<span class="cell-main">${esc(action.name)}</span>${action.description ? `<span class="sub">${esc(action.description)}</span>` : ""}`,
        trigger: esc(triggerText(action.trigger, action.score_threshold)),
        actions: labels.length ? chipsHtml(labels) : "—",
        state: badgeHtml(action.enabled ? "Enabled" : "Disabled", action.enabled ? "badge-ok" : "badge"),
        updated: fmtDate(action.updated_at),
        buttons: `<div class="cell-actions"><button type="button" class="btn btn-sm" data-action-op="edit" data-id="${action.id}">Edit</button><button type="button" class="btn btn-sm" data-action-op="toggle" data-id="${action.id}">${action.enabled ? "Disable" : "Enable"}</button><button type="button" class="btn btn-sm btn-danger" data-action-op="delete" data-id="${action.id}">Delete</button></div>`,
      };
    });
    return `
      ${context && context.label ? bannerHtml(esc(context.label), "info") : ""}
      ${plan === "free" ? bannerHtml("The workspace is on the <strong>Free</strong> plan. You can save a new rule only while it is disabled. Existing enabled rules still run.", "warn") : ""}
      ${data.wafConnected ? "" : bannerHtml("No WAF is connected. Block actions need a connected AWS WAF or Cloudflare integration. <a href=\"/admin/enforcement/setup\" data-link>Connect a WAF</a>", "warn")}
      ${bannerHtml("Each Response Action has a name, an enabled toggle, one trigger, and one or more actions. Block actor at WAF and Email are offered only on the confirmed rotating actor trigger. Automatic blocks are recorded as withheld until the scorer is calibrated.", "info")}
      <div class="page-actions" style="margin-bottom:14px"><button type="button" class="btn btn-primary" id="new-response-action">New action</button></div>
      <section class="card" aria-labelledby="enf-actions-title">
        <div class="subhead"><h2 id="enf-actions-title">Response Actions</h2><span class="muted small">${fmtNumber(actions.length)} configured</span></div>
        ${tableHtml([
          { key: "name", label: "Name" }, { key: "trigger", label: "Trigger" }, { key: "actions", label: "Actions" },
          { key: "state", label: "State" }, { key: "updated", label: "Updated" }, { key: "buttons", label: "Actions" },
        ], rows, "Response Actions", "No response actions yet. Create one to automate a WAF block, webhook, or email.")}
      </section>`;
  }

  function openWebhookSecretDialog(secret) {
    openDialog({
      title: "Webhook signing secret",
      body: `<div class="banner banner-warn"><strong>Copy this secret now.</strong> Use it to verify the <code>X-Klyro-Signature</code> header (HMAC-SHA256 of the raw body, prefixed with <code>sha256=</code>).</div>
        <div class="field"><span class="field-label">Signing secret</span><div class="copy-field"><code id="webhook-secret-value">${esc(secret)}</code><button type="button" class="btn btn-sm btn-primary" id="copy-webhook-secret">Copy</button></div></div>`,
      onOpen(dialog) {
        $("#copy-webhook-secret", dialog)?.addEventListener("click", () => copyText(secret));
      },
    });
  }

  function openResponseActionDialog(options) {
    const action = options.action || null;
    const context = options.context || {};
    const wafConnected = Boolean(options.wafConnected);
    const plan = options.plan || "trial";
    const editing = Boolean(action);
    const triggerDefault = (action && action.trigger) || context.trigger || "high_risk_detection";
    const thresholdDefault = (action && action.score_threshold) || context.threshold || 80;
    const state = (action && action.actions) || { block_actor: false, block_ip: false, webhook: "", email: "" };
    const body = `
      ${context.label ? bannerHtml(esc(context.label), "info") : ""}
      <div class="field"><label for="ra-name">Name</label><input id="ra-name" name="name" type="text" maxlength="100" required placeholder="e.g. Block rotating scrapers" value="${esc(action ? action.name : "")}"></div>
      <div class="field"><label for="ra-description">Description</label><input id="ra-description" name="description" type="text" maxlength="500" value="${esc(action ? action.description || "" : "")}"></div>
      <fieldset class="fieldset"><legend>Trigger</legend>
        <div class="radio-cards" style="flex-direction:column">
          <label class="radio-card"><input type="radio" name="trigger" value="confirmed_rotating_actor" ${triggerDefault === "confirmed_rotating_actor" ? "checked" : ""}><span><strong>A confirmed rotating actor</strong><span>An actor confirmed rotating across multiple addresses with high aggregate threat.</span></span></label>
          <label class="radio-card"><input type="radio" name="trigger" value="high_risk_detection" ${triggerDefault === "high_risk_detection" ? "checked" : ""}><span><strong>A high-risk detection</strong><span>A single detection meets your score threshold.</span></span></label>
          <label class="radio-card"><input type="radio" name="trigger" value="any_detection" ${triggerDefault === "any_detection" ? "checked" : ""}><span><strong>Any detection</strong><span>Every detection fires the action.</span></span></label>
        </div>
      </fieldset>
      <div class="field" id="ra-threshold-field"><label for="ra-threshold">Score threshold</label><input id="ra-threshold" name="score_threshold" type="number" min="1" max="100" step="1" value="${esc(String(thresholdDefault))}"><span class="hint">Default 80. A detection at or above this score fires the action.</span></div>
      <fieldset class="fieldset"><legend>Actions</legend>
        <div class="check-list" style="flex-direction:column;gap:10px;background:transparent;border:0;padding:0">
          <label class="check"><input type="checkbox" id="ra-block-actor" name="block_actor" ${state.block_actor ? "checked" : ""}><span><strong>Block actor at WAF</strong><span class="hint" style="display:block">Pushes a JA4 fingerprint rule to the connected WAF, blocking the actor across every IP. Requires the rotating-actor trigger and a connected WAF.</span></span></label>
          <label class="check"><input type="checkbox" id="ra-block-ip" name="block_ip" ${state.block_ip ? "checked" : ""}><span><strong>Block IP</strong><span class="hint" style="display:block">Adds IP addresses to the WAF block list with automatic expiry. On the rotating-actor trigger it covers every address the actor used.</span></span></label>
          <label class="check"><input type="checkbox" id="ra-webhook-toggle" name="webhook_toggle" ${state.webhook ? "checked" : ""}><span><strong>Webhook</strong><span class="hint" style="display:block">POSTs a JSON event to an https:// URL you provide.</span></span></label>
          <label class="check"><input type="checkbox" id="ra-email-toggle" name="email_toggle" ${state.email ? "checked" : ""}><span><strong>Email</strong><span class="hint" style="display:block">Emails a recipient when an actor is confirmed rotating. Requires the rotating-actor trigger.</span></span></label>
        </div>
        <div class="field" id="ra-webhook-field" style="margin-top:12px"><label for="ra-webhook">Webhook URL</label><input id="ra-webhook" name="webhook_url" type="url" maxlength="512" placeholder="https://example.com/hooks/klyro" value="${esc(state.webhook || "")}"></div>
        <div class="field" id="ra-email-field" style="margin-top:12px"><label for="ra-email">Email recipient</label><input id="ra-email" name="email_recipient" type="email" maxlength="254" placeholder="security@example.com" value="${esc(state.email || "")}"></div>
      </fieldset>
      ${!wafConnected ? `<p class="form-note">No WAF is connected. Connect one on <a href="/admin/enforcement/setup" data-link>Setup</a> before you add block actions.</p>` : ""}
      <p class="form-note">${plan === "free" ? "The workspace is on Free. Save this rule disabled, or change the plan on Setup." : "Enabled rules with actions are saved on the active plan."} Automatic WAF blocking is recorded as withheld until the scorer is calibrated.</p>
      <label class="check"><input type="checkbox" name="enabled" ${!action || action.enabled ? "checked" : ""}><span><strong>Enabled</strong><span class="hint" style="display:block">Disabled rules are drafted and never evaluated.</span></span></label>`;
    openDialog({
      title: editing ? "Edit response action" : "New response action",
      wide: true,
      submitLabel: editing ? "Save changes" : "Create action",
      body,
      onOpen(dialog) {
        const form = $("form", dialog);
        const thresholdField = $("#ra-threshold-field", dialog);
        const blockActor = $("#ra-block-actor", dialog);
        const blockIp = $("#ra-block-ip", dialog);
        const webhookToggle = $("#ra-webhook-toggle", dialog);
        const webhookField = $("#ra-webhook-field", dialog);
        const emailToggle = $("#ra-email-toggle", dialog);
        const emailField = $("#ra-email-field", dialog);
        function sync() {
          const trigger = (form.querySelector('input[name="trigger"]:checked') || {}).value || "high_risk_detection";
          const rotating = trigger === "confirmed_rotating_actor";
          thresholdField.hidden = trigger !== "high_risk_detection";
          blockActor.disabled = !rotating || !wafConnected;
          if (!rotating) blockActor.checked = false;
          blockIp.disabled = !wafConnected;
          if (!wafConnected) blockIp.checked = false;
          emailToggle.disabled = !rotating;
          if (!rotating) emailToggle.checked = false;
          webhookField.hidden = !webhookToggle.checked;
          emailField.hidden = !emailToggle.checked || !rotating;
        }
        $$('input[name="trigger"]', dialog).forEach((input) => input.addEventListener("change", sync));
        [webhookToggle, emailToggle].forEach((input) => input.addEventListener("change", sync));
        sync();
      },
      onSubmit: async (form) => {
        const fd = new FormData(form);
        const name = String(fd.get("name") || "").trim();
        if (!name) throw new Error("Name is required.");
        const trigger = String(fd.get("trigger") || "");
        if (!trigger) throw new Error("Choose a trigger.");
        const rotating = trigger === "confirmed_rotating_actor";
        const actions = {
          block_actor: rotating && Boolean(fd.get("block_actor")),
          block_ip: Boolean(fd.get("block_ip")),
          webhook: fd.get("webhook_toggle") ? String(fd.get("webhook_url") || "").trim() : "",
          email: rotating && fd.get("email_toggle") ? String(fd.get("email_recipient") || "").trim() : "",
        };
        if (fd.get("webhook_toggle") && !actions.webhook) throw new Error("Enter the webhook URL or clear the Webhook action.");
        if (actions.webhook && !/^https:\/\//i.test(actions.webhook)) throw new Error("Webhook URL must start with https://");
        if (fd.get("email_toggle") && rotating && !actions.email) throw new Error("Enter the email recipient or clear the Email action.");
        if (!actions.block_actor && !actions.block_ip && !actions.webhook && !actions.email) throw new Error("Choose at least one action.");
        const payload = { name, description: String(fd.get("description") || "").trim(), enabled: Boolean(fd.get("enabled")), trigger, actions };
        if (trigger === "high_risk_detection") {
          const threshold = Number(fd.get("score_threshold"));
          if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100) throw new Error("Score threshold must be a whole number from 1 to 100.");
          payload.score_threshold = threshold;
        }
        const result = editing
          ? await api("/api/v1/admin/response-actions/" + action.id, { method: "PUT", body: payload })
          : await api("/api/v1/admin/response-actions", { method: "POST", body: payload });
        notify(editing ? "Response action saved." : "Response action created.");
        await handleRoute();
        if (result && result.webhook_secret) setTimeout(() => openWebhookSecretDialog(result.webhook_secret), 0);
      },
    });
  }

  function enforcementSetupHtml(data) {
    const integrations = (data.waf && Array.isArray(data.waf.integrations)) ? data.waf.integrations : [];
    const rules = Array.isArray(data.rules) ? data.rules : [];
    const plans = Array.isArray(data.plans) ? data.plans : [];
    const clearance = data.clearance || {};
    const edgeValidator = data.edgeValidator || {};
    const attester = clearance.attester || {};
    const cloudflare = data.cloudflareStatus || {};
    return `
      <section class="card" aria-labelledby="enf-waf-title">
        <div class="subhead"><h2 id="enf-waf-title">WAF connections</h2><button type="button" class="btn btn-sm btn-primary" id="new-waf-integration">Add WAF integration</button></div>
        <p class="card-sub">Block actions push to a connected WAF. Klyro records managed IP sets and fingerprint rules in its own enforcement ledger.</p>
        ${tableHtml([
          { key: "name", label: "Name" }, { key: "target", label: "Target" }, { key: "action", label: "IP set action" },
          { key: "duration", label: "IP block duration" }, { key: "status", label: "Status" },
          { key: "usage", label: "Managed rules" }, { key: "buttons", label: "Actions" },
        ], integrations.map((item) => ({
          name: `<span class="cell-main">${esc(item.name)}</span><span class="sub">${esc(item.providerLabel || item.provider)}${item.region ? " · " + esc(item.region) : ""}${item.scope ? " · " + esc(item.scope) : ""}</span>`,
          target: `<span class="wrap-anywhere">${esc(item.target || "—")}</span>${item.provider === "cloudflare" ? `<span class="sub">Bot Management: ${item.botManagement ? "available" : "not available"}</span>` : ""}`,
          action: badgeHtml(item.action === "count" ? "Count" : "Block", item.action === "count" ? "badge-warn" : "badge-ok"),
          duration: fmtNumber(item.ipBlockDurationHours) + " h",
          status: item.testStatus === "passed" ? badgeHtml("Test passed", "badge-ok") : badgeHtml("Untested", "badge"),
          usage: `${fmtNumber(item.activeRules)} active · ${fmtNumber(item.wouldEnforceRules)} would enforce · ${fmtNumber(item.withheldRules)} withheld<span class="sub">${fmtNumber(item.activeBlockCount)} active IP blocks</span>`,
          buttons: `<div class="cell-actions"><button type="button" class="btn btn-sm" data-waf-op="test" data-id="${item.id}">Test</button>${item.provider === "cloudflare" ? `<button type="button" class="btn btn-sm" data-waf-op="zone-check" data-id="${item.id}">Zone check</button>` : ""}<button type="button" class="btn btn-sm" data-waf-op="manage" data-id="${item.id}">Block an address</button><button type="button" class="btn btn-sm" data-waf-op="edit" data-id="${item.id}">Edit</button><button type="button" class="btn btn-sm btn-danger" data-waf-op="delete" data-id="${item.id}">Remove</button></div>`,
        })), "WAF connections", "No WAF is connected yet. Add AWS WAF or Cloudflare to enable block actions.")}
      </section>
      <div class="grid-2">
        <section class="card" aria-labelledby="enf-clearance-title">
          <h2 id="enf-clearance-title">Clearance token setup</h2>
          <p class="card-sub">The site key is publishable and used by the browser script to mint clearance tokens in the background.</p>
          <div class="field"><span class="field-label">Site key (organization ID)</span><div class="copy-field"><code>${esc(data.siteKey || "—")}</code><button type="button" class="btn btn-sm" data-copy-value="${esc(data.siteKey || "")}">Copy</button></div></div>
          <dl class="dl">
            <dt>Cookie</dt><dd><code>${esc(clearance.cookieName || "klyro_edge_clearance")}</code></dd>
            <dt>Clearance endpoint</dt><dd><code>${esc(clearance.clearanceEndpoint || "/api/v1/edge/clearance")}</code></dd>
            <dt>Active tokens</dt><dd>${fmtNumber(clearance.activeTokens)}</dd>
            <dt>Machine tokens</dt><dd>${fmtNumber(clearance.machineTokens)}</dd>
          </dl>
          <p class="card-sub" style="margin-top:12px">${badgeHtml(attester.configured ? "Attester configured" : "Attester not configured", attester.configured ? "badge-ok" : "badge-warn")} ${esc(attester.detail || "")}</p>
        </section>
        <section class="card" aria-labelledby="enf-validator-title">
          <h2 id="enf-validator-title">Edge validator</h2>
          <p class="card-sub">The edge sensor checks scoped routes and serves the clearance endpoint. <a class="btn-link" href="/admin/edge" data-link>Open Edge sensor</a></p>
          <dl class="dl">
            <dt>Status</dt><dd>${badgeHtml(edgeValidator.deployed ? "Deployed" : "Not deployed", edgeValidator.deployed ? "badge-ok" : "badge-warn")}</dd>
            <dt>Edge mode</dt><dd>${esc(edgeValidator.mode || "monitor")}</dd>
            <dt>Endpoint</dt><dd><code>${esc(edgeValidator.endpoint || "/api/v1/edge/clearance")}</code></dd>
            <dt>Browser script</dt><dd><code>${esc(edgeValidator.script || "/bot-detection.js")}</code></dd>
          </dl>
          <p class="card-sub" style="margin-top:12px">${esc(edgeValidator.detail || "")}</p>
        </section>
      </div>
      <section class="card" aria-labelledby="enf-plan-title">
        <h2 id="enf-plan-title">Workspace plan</h2>
        <p class="card-sub">Saving an enabled Response Action that has actions requires a paid plan or an active trial. On Free the API answers <code>402 upgrade_required</code>. Disabled rules can still be drafted, edited, and deleted.</p>
        <form id="enf-plan-form" class="search-row">
          <div class="field" style="margin:0;min-width:200px"><label for="enf-plan-select">Plan</label><select id="enf-plan-select" name="plan">${options(plans.map((item) => [item.value, item.label]), data.plan || "trial")}</select></div>
          <button type="submit" class="btn btn-primary btn-sm">Save plan</button>
        </form>
        <p class="card-sub" style="margin-top:10px;margin-bottom:0">${esc((plans.find((item) => item.value === data.plan) || {}).note || "")}</p>
      </section>
      <section class="card" aria-labelledby="enf-rules-title">
        <div class="subhead"><h2 id="enf-rules-title">Managed fingerprint rules</h2><span class="muted small">${fmtNumber(rules.length)} shown</span></div>
        ${tableHtml([
          { key: "integration", label: "WAF" }, { key: "actor", label: "Actor" }, { key: "signature", label: "Composite signature" },
          { key: "status", label: "Status" }, { key: "reason", label: "Reason" },
        ], rules.map((rule) => ({
          integration: esc(rule.integrationName || "—"),
          actor: esc(rule.actorHandle || rule.actorId || "—"),
          signature: `<code class="wrap-anywhere">${esc(rule.signature || "—")}</code>`,
          status: badgeHtml(rule.status === "active" ? "Active" : rule.status === "withheld" ? "Withheld" : "Would enforce", rule.status === "active" ? "badge-ok" : rule.status === "withheld" ? "badge-warn" : "badge-info"),
          reason: esc(rule.reason || "—"),
        })), "Managed fingerprint rules", "No composite signatures yet.")}
      </section>
      ${bannerHtml("Cloudflare status: " + esc(cloudflare.note || ""), "info")}`;
  }

  function openWafDialog(integration) {
    const editing = Boolean(integration);
    const provider = (integration && integration.provider) || "aws_waf";
    const body = `
      <div class="field"><label for="waf-provider">Provider</label><select id="waf-provider" name="provider">${options([["aws_waf", "AWS WAF"], ["cloudflare", "Cloudflare"]], provider)}</select></div>
      <div class="field"><label for="waf-name">Name</label><input id="waf-name" name="name" type="text" maxlength="100" required placeholder="e.g. Production WAF" value="${esc(integration ? integration.name : "")}"></div>
      <div class="field"><label for="waf-target" id="waf-target-label">Web ACL ARN or name</label><input id="waf-target" name="target" type="text" maxlength="512" required value="${esc(integration ? integration.target : "")}"></div>
      <div id="waf-aws-fields">
        <div class="field-row">
          <div class="field"><label for="waf-region">AWS region</label><input id="waf-region" name="region" type="text" maxlength="64" placeholder="us-east-1" value="${esc(integration ? integration.region || "" : "us-east-1")}"></div>
          <div class="field"><label for="waf-scope">Scope</label><select id="waf-scope" name="scope">${options([["REGIONAL", "Regional (ALB, API Gateway, etc.)"], ["CLOUDFRONT", "CloudFront (Global)"]], integration ? integration.scope : "REGIONAL")}</select></div>
        </div>
      </div>
      <div id="waf-cloudflare-fields">
        <div class="field-row">
          <div class="field"><label for="waf-zone-id">Zone ID</label><input id="waf-zone-id" name="zone_id" type="text" maxlength="128" value="${esc(integration ? integration.zoneId || "" : "")}"></div>
          <div class="field"><label for="waf-account-id">Account ID</label><input id="waf-account-id" name="account_id" type="text" maxlength="128" value="${esc(integration ? integration.accountId || "" : "")}"></div>
        </div>
        <label class="check" style="margin-bottom:13px"><input type="checkbox" id="waf-bot-management" name="bot_management" ${integration && integration.botManagement ? "checked" : ""}><span><strong>Bot Management available</strong><span class="hint" style="display:block">Fingerprint (JA4) rules need Cloudflare Bot Management. Block IP and session clearance do not.</span></span></label>
      </div>
      <div class="field-row">
        <div class="field"><label for="waf-action">IP set rule action</label><select id="waf-action" name="action">${options([["block", "Block"], ["count", "Count (Monitor only)"]], integration ? integration.action : "block")}</select><span class="hint">The managed fingerprint rule is always created with the Block action.</span></div>
        <div class="field"><label for="waf-duration">IP block duration (hours)</label><input id="waf-duration" name="ip_block_duration_hours" type="number" min="1" max="8760" step="1" value="${integration ? integration.ipBlockDurationHours : 24}"><span class="hint">1–8760. Default 24. IP blocks expire automatically.</span></div>
      </div>`;
    openDialog({
      title: editing ? "Edit WAF integration" : "Add WAF integration",
      wide: true,
      submitLabel: editing ? "Save integration" : "Create integration",
      body,
      onOpen(dialog) {
        const providerSelect = $("#waf-provider", dialog);
        function sync() {
          const value = providerSelect.value;
          $("#waf-aws-fields", dialog).hidden = value !== "aws_waf";
          $("#waf-cloudflare-fields", dialog).hidden = value !== "cloudflare";
          $("#waf-target-label", dialog).textContent = value === "cloudflare" ? "Zone name (domain)" : "Web ACL ARN or name";
          $("#waf-target", dialog).placeholder = value === "cloudflare" ? "example.com" : "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/abc";
        }
        providerSelect.addEventListener("change", sync);
        sync();
      },
      onSubmit: async (form) => {
        const fd = new FormData(form);
        const picked = String(fd.get("provider") || "aws_waf");
        const payload = {
          provider: picked,
          name: String(fd.get("name") || "").trim(),
          target: String(fd.get("target") || "").trim(),
          action: String(fd.get("action") || "block"),
          ip_block_duration_hours: Number(fd.get("ip_block_duration_hours") || 24),
        };
        if (!payload.name) throw new Error("Name is required.");
        if (!payload.target) throw new Error(picked === "cloudflare" ? "Zone name is required." : "Web ACL ARN or name is required.");
        if (picked === "aws_waf") {
          payload.region = String(fd.get("region") || "").trim();
          payload.scope = String(fd.get("scope") || "REGIONAL");
        } else {
          payload.zone_id = String(fd.get("zone_id") || "").trim();
          payload.account_id = String(fd.get("account_id") || "").trim();
          payload.bot_management = Boolean(fd.get("bot_management"));
        }
        if (!Number.isInteger(payload.ip_block_duration_hours) || payload.ip_block_duration_hours < 1 || payload.ip_block_duration_hours > 8760) throw new Error("IP block duration must be a whole number from 1 to 8760 hours.");
        if (editing) await api("/api/v1/admin/waf-integrations/" + integration.id, { method: "PUT", body: payload });
        else await api("/api/v1/admin/waf-integrations", { method: "POST", body: payload });
        notify(editing ? "WAF integration saved." : "WAF integration connected.");
        await handleRoute();
      },
    });
  }

  function showZoneCheckDialog(result) {
    const checks = result.checks || {};
    const labels = [["authenticates", "Authentication"], ["ja4Field", "JA4 field (Bot Management)"], ["plainRule", "Plain rule round-trip"]];
    openDialog({
      title: "Cloudflare zone check",
      wide: true,
      body: `<p class="card-sub">Zone: <code>${esc(result.zone || "—")}</code>. Checked ${fmtDate(result.checkedAt)}. The check creates a harmless canary rule, deletes it, and reports each result separately.</p>
        <div class="records">${labels.map(([key, label]) => { const check = checks[key] || {}; return `<div class="record"><strong>${esc(label)} ${badgeHtml(check.ok ? "Pass" : "Fail", check.ok ? "badge-ok" : "badge-danger")}</strong><span class="muted small">${esc(check.detail || "")}</span></div>`; }).join("")}</div>`,
    });
  }

  function openWafBlocksDialog(integration) {
    openDialog({
      title: "Block an address on " + integration.name,
      wide: true,
      body: `<p class="card-sub">IP blocks in the managed set expire automatically. The default duration is ${fmtNumber(integration.ipBlockDurationHours)} hours and the IP set rule action is <strong>${esc(integration.action === "count" ? "Count" : "Block")}</strong>.</p>
        <div class="search-row" style="align-items:flex-end">
          <div class="field" style="flex:1 1 220px;margin:0"><label for="waf-block-address">IP address</label><input id="waf-block-address" type="text" maxlength="45" placeholder="203.0.113.7"></div>
          <div class="field" style="flex:0 1 130px;margin:0"><label for="waf-block-duration">Hours</label><input id="waf-block-duration" type="number" min="1" max="8760" step="1" value="${integration.ipBlockDurationHours}"></div>
        </div>
        <div class="field" style="margin-top:10px"><label for="waf-block-reason">Reason</label><input id="waf-block-reason" type="text" maxlength="200" placeholder="Optional note"></div>
        <button type="button" class="btn btn-primary btn-sm" id="waf-block-submit">Block address</button>
        <div id="waf-blocks-list" style="margin-top:14px"><p class="muted small">Loading IP blocks…</p></div>`,
      onOpen(dialog) {
        const list = $("#waf-blocks-list", dialog);
        async function load() {
          try {
            const data = await api("/api/v1/admin/waf-integrations/" + integration.id + "/blocks");
            if (!list.isConnected) return;
            const blocks = Array.isArray(data.blocks) ? data.blocks : [];
            list.innerHTML = tableHtml([
              { key: "address", label: "Address" }, { key: "reason", label: "Reason" }, { key: "expires", label: "Expires" },
              { key: "status", label: "Status" }, { key: "buttons", label: "" },
            ], blocks.map((block) => ({
              address: `<code>${esc(block.address)}</code>`,
              reason: esc(block.reason || "—"),
              expires: fmtDate(block.expiresAt),
              status: badgeHtml(block.active ? "Active" : "Expired", block.active ? "badge-ok" : "badge"),
              buttons: block.active ? `<button type="button" class="btn btn-sm btn-danger" data-waf-block-remove="${block.id}">Remove</button>` : "",
            })), "IP blocks", "No IP addresses are blocked on this integration.");
            $$("[data-waf-block-remove]", list).forEach((button) => button.addEventListener("click", async () => {
              try {
                await api("/api/v1/admin/waf-blocks/" + Number(button.dataset.wafBlockRemove), { method: "DELETE" });
                notify("IP block removed.");
                await load();
              } catch (error) { notify(error.message || "Could not remove IP block.", "error"); }
            }));
          } catch (error) {
            if (list.isConnected) list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
          }
        }
        $("#waf-block-submit", dialog)?.addEventListener("click", async () => {
          const address = String($("#waf-block-address", dialog).value || "").trim();
          const hours = Number($("#waf-block-duration", dialog).value);
          const reason = String($("#waf-block-reason", dialog).value || "").trim();
          if (!address) { notify("Enter an IP address.", "error"); return; }
          if (!Number.isInteger(hours) || hours < 1 || hours > 8760) { notify("Duration must be a whole number from 1 to 8760 hours.", "error"); return; }
          try {
            await api("/api/v1/admin/waf-integrations/" + integration.id + "/blocks", { method: "POST", body: { address, duration_hours: hours, reason } });
            notify("Address blocked.");
            $("#waf-block-address", dialog).value = "";
            $("#waf-block-reason", dialog).value = "";
            await load();
            await handleRoute();
          } catch (error) { notify(error.message || "Could not block address.", "error"); }
        });
        load();
      },
    });
  }

  function enforcementHistoryHtml(data, filters) {
    const items = Array.isArray(data.items) ? data.items : [];
    const kindOptions = [["all", "All changes"]].concat(HISTORY_KINDS.map((kind) => [kind, HISTORY_KIND_LABELS[kind] || kind]));
    return `
      <form class="toolbar" id="enf-history-filters" role="search" aria-label="Filter enforcement history">
        <div class="field narrow"><label for="enf-history-kind">Kind of change</label><select id="enf-history-kind" name="kind">${options(kindOptions, filters.kind)}</select></div>
        <div class="field narrow"><label for="enf-history-period">Period</label><select id="enf-history-period" name="period">${options(ENFORCEMENT_PERIODS, filters.period)}</select></div>
        <div class="toolbar-actions"><button type="submit" class="btn btn-sm">Apply filters</button></div>
      </form>
      ${Number(data.totalAll || 0) === 0
        ? emptyHtml("No enforcement changes recorded yet. Mode flips, response actions, WAF changes, routes, allowlist toggles, and credentials appear here.")
        : tableHtml([
            { key: "time", label: "Time" }, { key: "kind", label: "Kind" }, { key: "summary", label: "Change" },
            { key: "admin", label: "By" }, { key: "restore", label: "Restore" },
          ], items.map((item) => ({
            time: fmtDate(item.createdAt),
            kind: badgeHtml(HISTORY_KIND_LABELS[item.kind] || item.kind, item.kind === "restore" ? "badge-info" : ""),
            summary: `<span class="cell-main">${esc(item.summary)}</span>`,
            admin: item.adminUsername ? esc(item.adminUsername) : "System",
            restore: item.restorable ? `<button type="button" class="btn btn-sm" data-restore-audit="${item.id}">Restore this configuration</button>` : `<span class="muted small">—</span>`,
          })), "Enforcement history", "No enforcement changes matched these filters.")}`;
  }

  async function renderEnforcement(view, route, seq) {
    const tab = route.tab || "overview";
    view.innerHTML = pageHead("Enforcement", "When a trigger condition is met, Klyro runs the actions you configured: block actions at your WAF, send a webhook, or email your team.", `<button type="button" class="btn btn-ghost" id="refresh-enforcement">Refresh</button>`) +
      enforcementTabsHtml(tab) + `<div id="enf-body"><p class="muted" style="padding:20px 0">Loading enforcement…</p></div>`;
    $("#refresh-enforcement", view)?.addEventListener("click", () => handleRoute());
    const body = $("#enf-body", view);
    if (tab === "overview") {
      const data = await api("/api/v1/admin/enforcement");
      if (!isCurrent(seq)) return;
      body.innerHTML = enforcementOverviewHtml(data);
      $("#enf-mode-form", body)?.addEventListener("submit", async (event) => {
        event.preventDefault();
        const mode = String(new FormData(event.currentTarget).get("mode") || "");
        try {
          await api("/api/v1/admin/enforcement/mode", { method: "PUT", body: { mode } });
          notify("Enforcement mode saved: " + mode + ".");
          await handleRoute();
        } catch (error) { notify(error.message || "Could not save enforcement mode.", "error"); }
      });
    } else if (tab === "policy") {
      const data = await api("/api/v1/admin/enforcement/policy");
      if (!isCurrent(seq)) return;
      body.innerHTML = enforcementPolicyHtml(data);
      bindEnforcementPolicy(body, data);
    } else if (tab === "actions") {
      await renderEnforcementActions(body);
    } else if (tab === "setup") {
      const data = await api("/api/v1/admin/enforcement/setup");
      if (!isCurrent(seq)) return;
      body.innerHTML = enforcementSetupHtml(data);
      bindEnforcementSetup(body, data);
    } else if (tab === "history") {
      await renderEnforcementHistory(body);
    }
  }

  function bindEnforcementPolicy(body, data) {
    const routes = Array.isArray(data.routes) ? data.routes : [];
    const byId = new Map(routes.map((item) => [Number(item.id), item]));
    function openRouteDialog(existing, presetPattern) {
      const editing = Boolean(existing);
      const grades = Array.isArray(data.grades) ? data.grades : [];
      const selected = existing ? existing.minTrust : "any_valid_token";
      openDialog({
        title: editing ? "Change minimum trust" : "Scope a route",
        submitLabel: editing ? "Save grade" : "Scope route",
        body: `${editing ? `<p class="card-sub">Route: <code>${esc(existing.pattern)}</code></p>` : `<div class="field"><label for="route-pattern">Route pattern</label><input id="route-pattern" name="pattern" type="text" maxlength="512" required placeholder="/checkout/*" value="${esc(presetPattern || "")}"><span class="hint">Supports * wildcards, e.g. /checkout/* or /api/private/*.</span></div>`}<div class="field"><label for="route-grade">Minimum trust</label><select id="route-grade" name="min_trust">${options(grades.map((grade) => [grade.value, grade.label]), selected)}</select><span class="hint">${esc((grades.find((grade) => grade.value === selected) || {}).description || "")}</span></div>`,
        onSubmit: async (form) => {
          const fd = new FormData(form);
          const grade = String(fd.get("min_trust") || "any_valid_token");
          if (editing) await api("/api/v1/admin/enforcement/routes/" + existing.id, { method: "PATCH", body: { min_trust: grade } });
          else {
            const pattern = String(fd.get("pattern") || "").trim();
            if (!pattern.startsWith("/")) throw new Error("Route pattern must start with /.");
            await api("/api/v1/admin/enforcement/routes", { method: "POST", body: { pattern, min_trust: grade } });
          }
          notify(editing ? "Route grade saved." : "Route scoped.");
          await handleRoute();
        },
      });
    }
    $("#new-enf-route", body)?.addEventListener("click", () => openRouteDialog(null, ""));
    $$("[data-scope-path]", body).forEach((button) => button.addEventListener("click", () => openRouteDialog(null, button.dataset.scopePath)));
    $$("[data-route-action]", body).forEach((button) => button.addEventListener("click", async () => {
      const routeItem = byId.get(Number(button.dataset.id));
      if (!routeItem) return;
      if (button.dataset.routeAction === "edit") { openRouteDialog(routeItem, ""); return; }
      const ok = await confirmDialog({ title: "Delete route scope?", message: `Remove ${routeItem.pattern}? Enforced requests there no longer require a clearance token.`, confirmLabel: "Delete route", danger: true });
      if (!ok) return;
      try { await api("/api/v1/admin/enforcement/routes/" + routeItem.id, { method: "DELETE" }); notify("Route removed."); await handleRoute(); }
      catch (error) { notify(error.message || "Could not remove route.", "error"); }
    }));
    $("#enf-allowlist-form", body)?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const fd = new FormData(event.currentTarget);
      const agentExceptions = fd.getAll("agent_categories").map(String);
      try { await api("/api/v1/admin/enforcement/policy/allowlist", { method: "PUT", body: { agentExceptions } }); notify("Allowlist saved."); await handleRoute(); }
      catch (error) { notify(error.message || "Could not save allowlist.", "error"); }
    });
    $("#new-machine-token", body)?.addEventListener("click", () => {
      openDialog({
        title: "Create machine service token",
        submitLabel: "Create token",
        body: `<div class="field"><label for="mt-name">Name</label><input id="mt-name" name="name" type="text" maxlength="80" required placeholder="e.g. Partner monitor"><span class="hint">The token is shown once. Store it in a secret manager.</span></div>`,
        onSubmit: async (form) => {
          const name = String(new FormData(form).get("name") || "").trim();
          if (!name) throw new Error("Name is required.");
          const created = await api("/api/v1/admin/enforcement/machine-tokens", { method: "POST", body: { name } });
          notify("Machine service token created.");
          await handleRoute();
          setTimeout(() => openDialog({
            title: "Machine service token created",
            body: `<div class="banner banner-warn"><strong>Copy this token now.</strong> It is shown once and cannot be recovered. Send it in the <code>X-Klyro-Service-Token</code> header.</div><div class="field"><span class="field-label">${esc(created.name)}</span><div class="copy-field"><code>${esc(created.token)}</code><button type="button" class="btn btn-sm btn-primary" id="copy-machine-token">Copy token</button></div></div>`,
            onOpen(dialog) { $("#copy-machine-token", dialog)?.addEventListener("click", () => copyText(created.token)); },
          }), 0);
        },
      });
    });
    $$("[data-token-revoke]", body).forEach((button) => button.addEventListener("click", async () => {
      const ok = await confirmDialog({ title: "Revoke machine token?", message: "Revoke this token? The client is refused immediately. This cannot be undone.", confirmLabel: "Revoke token", danger: true });
      if (!ok) return;
      try { await api("/api/v1/admin/enforcement/machine-tokens/" + Number(button.dataset.tokenRevoke), { method: "DELETE" }); notify("Machine token revoked."); await handleRoute(); }
      catch (error) { notify(error.message || "Could not revoke token.", "error"); }
    }));
  }

  async function renderEnforcementActions(body) {
    const params = new URLSearchParams(location.search);
    const [data, waf] = await Promise.all([
      api("/api/v1/admin/response-actions"),
      api("/api/v1/admin/waf-integrations"),
    ]);
    if (!body.isConnected) return;
    const context = { trigger: "", threshold: 80, label: "" };
    if (params.get("from") === "detection") {
      const parsed = parseInt(params.get("threshold") || "80", 10);
      context.trigger = "high_risk_detection";
      context.threshold = Math.max(1, Math.min(100, Number.isFinite(parsed) ? parsed : 80));
      context.label = `Opened from detection #${params.get("detection_id") || "?"}. The trigger preselects High-risk detection with score threshold ${context.threshold}. Everything is editable before you save.`;
    } else if (params.get("from") === "actor") {
      context.trigger = "confirmed_rotating_actor";
      context.label = `Opened from actor ${params.get("handle") || params.get("actor") || ""}. The trigger preselects A confirmed rotating actor, which is the one trigger safe for fingerprint blocking. Everything is editable before you save.`;
    }
    body.innerHTML = enforcementActionsHtml(data, context, data.plan);
    const actions = Array.isArray(data.actions) ? data.actions : [];
    const byId = new Map(actions.map((item) => [Number(item.id), item]));
    const editorOptions = { context, wafConnected: Boolean(data.wafConnected), plan: data.plan };
    $("#new-response-action", body)?.addEventListener("click", () => openResponseActionDialog(editorOptions));
    $$("[data-action-op]", body).forEach((button) => button.addEventListener("click", async () => {
      const action = byId.get(Number(button.dataset.id));
      if (!action) return;
      const op = button.dataset.actionOp;
      if (op === "edit") { openResponseActionDialog(Object.assign({}, editorOptions, { action })); return; }
      if (op === "toggle") {
        try {
          await api("/api/v1/admin/response-actions/" + action.id, { method: "PUT", body: { enabled: !action.enabled } });
          notify(action.enabled ? "Response action disabled." : "Response action enabled.");
          await handleRoute();
        } catch (error) { notify(error.message || "Could not update response action.", "error"); }
        return;
      }
      const ok = await confirmDialog({ title: "Delete response action?", message: `Delete "${action.name}"? The rule stops evaluating immediately.`, confirmLabel: "Delete action", danger: true });
      if (!ok) return;
      try { await api("/api/v1/admin/response-actions/" + action.id, { method: "DELETE" }); notify("Response action deleted."); await handleRoute(); }
      catch (error) { notify(error.message || "Could not delete response action.", "error"); }
    }));
    if (params.get("new") === "1") {
      const clean = new URLSearchParams(location.search);
      clean.delete("new");
      history.replaceState({}, "", location.pathname + (clean.toString() ? "?" + clean.toString() : ""));
      setTimeout(() => { if (body.isConnected) openResponseActionDialog(editorOptions); }, 0);
    }
  }

  function bindEnforcementSetup(body, data) {
    const integrations = (data.waf && Array.isArray(data.waf.integrations)) ? data.waf.integrations : [];
    const byId = new Map(integrations.map((item) => [Number(item.id), item]));
    $$("[data-copy-value]", body).forEach((button) => button.addEventListener("click", () => copyText(button.dataset.copyValue)));
    $("#new-waf-integration", body)?.addEventListener("click", () => openWafDialog(null));
    $("#enf-plan-form", body)?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const plan = String(new FormData(event.currentTarget).get("plan") || "trial");
      try { await api("/api/v1/admin/enforcement/plan", { method: "PUT", body: { plan } }); notify("Workspace plan saved."); await handleRoute(); }
      catch (error) { notify(error.message || "Could not save plan.", "error"); }
    });
    $$("[data-waf-op]", body).forEach((button) => button.addEventListener("click", async () => {
      const integration = byId.get(Number(button.dataset.id));
      if (!integration) return;
      const op = button.dataset.wafOp;
      if (op === "edit") { openWafDialog(integration); return; }
      if (op === "manage") { openWafBlocksDialog(integration); return; }
      if (op === "test") {
        try {
          const result = await api("/api/v1/admin/waf-integrations/" + integration.id + "/test", { method: "POST", body: {} });
          notify((result.test && result.test.detail) || "Test passed.");
          await handleRoute();
        } catch (error) { notify(error.message || "WAF test failed.", "error"); }
        return;
      }
      if (op === "zone-check") {
        try {
          const result = await api("/api/v1/admin/waf-integrations/" + integration.id + "/zone-check", { method: "POST", body: {} });
          showZoneCheckDialog(result);
        } catch (error) { notify(error.message || "Zone check failed.", "error"); }
        return;
      }
      const ok = await confirmDialog({ title: "Remove WAF integration?", message: `Remove "${integration.name}"? Its managed IP blocks and fingerprint rules are removed. Block actions need another connected WAF.`, confirmLabel: "Remove integration", danger: true });
      if (!ok) return;
      try { await api("/api/v1/admin/waf-integrations/" + integration.id, { method: "DELETE" }); notify("WAF integration removed."); await handleRoute(); }
      catch (error) { notify(error.message || "Could not remove integration.", "error"); }
    }));
  }

  async function renderEnforcementHistory(body) {
    const params = new URLSearchParams(location.search);
    const kindParam = params.get("kind") || "all";
    const filters = {
      kind: kindParam === "all" || HISTORY_KINDS.includes(kindParam) ? kindParam : "all",
      period: ["24h", "7d", "30d"].includes(params.get("period")) ? params.get("period") : "30d",
    };
    const data = await api(`/api/v1/admin/enforcement/history?kind=${encodeURIComponent(filters.kind)}&period=${encodeURIComponent(filters.period)}&limit=100`);
    if (!body.isConnected) return;
    body.innerHTML = enforcementHistoryHtml(data, filters);
    $("#enf-history-filters", body)?.addEventListener("submit", (event) => {
      event.preventDefault();
      const fd = new FormData(event.currentTarget);
      const kind = String(fd.get("kind") || "all");
      const period = String(fd.get("period") || "30d");
      const query = new URLSearchParams();
      if (kind !== "all") query.set("kind", kind);
      if (period !== "30d") query.set("period", period);
      const suffix = query.toString();
      navigate("/admin/enforcement/history" + (suffix ? "?" + suffix : ""));
    });
    $$("[data-restore-audit]", body).forEach((button) => button.addEventListener("click", async () => {
      const ok = await confirmDialog({
        title: "Restore this configuration?",
        message: "Restore the mode, scoped routes with their trust grades, and the verified crawler allowlist from before this change? Signing keys, machine credentials, WAF connections, and the deny-list are not restored. Restoring is itself undoable.",
        confirmLabel: "Restore configuration",
      });
      if (!ok) return;
      try {
        await api("/api/v1/admin/enforcement/history/" + Number(button.dataset.restoreAudit) + "/restore", { method: "POST", body: {} });
        notify("Configuration restored.");
        await handleRoute();
      } catch (error) { notify(error.message || "Could not restore configuration.", "error"); }
    }));
  }

  function actorBadge(actor) {
    if (actor.kind === "verified_agent") return badgeHtml("Verified agent", "badge-info");
    if (actor.armed) return badgeHtml("Armed", "badge-danger");
    if (actor.ready) return badgeHtml("Ready to arm", "badge-warn");
    if (actor.confirmedRotating) return badgeHtml("Rotating", "badge-warn");
    return badgeHtml("Observed", "");
  }

  async function renderActors(view, route, seq) {
    const params = new URLSearchParams(location.search);
    const slices = [["all", "All"], ["returning", "Returning"], ["rotating", "Rotating"], ["ready", "Ready"], ["armed", "Armed"]];
    const slice = slices.some(([key]) => key === params.get("slice")) ? params.get("slice") : "all";
    view.innerHTML = pageHead("Actors", "Persistent identities for automated clients, correlated across detections and IP addresses. Actors confirmed rotating are the trigger for actor-level enforcement.", `<button type="button" class="btn btn-ghost" id="refresh-actors">Refresh</button>`) +
      `<div id="actors-list"><div class="empty">Loading actors…</div></div>`;
    $("#refresh-actors", view)?.addEventListener("click", () => handleRoute());
    const list = $("#actors-list", view);
    try {
      const data = await api("/api/v1/admin/actors?slice=" + encodeURIComponent(slice) + "&limit=100");
      if (!isCurrent(seq) || !$("#actors-list", view)) return;
      const counts = data.counts || {};
      const actors = Array.isArray(data.actors) ? data.actors : [];
      list.innerHTML = `
        ${bannerHtml("An actor is a <strong>confirmed rotating actor</strong> when it is seen from 5 or more distinct addresses and at least half of its requests were judged automated or hostile. Verified agents are never offered for enforcement.", "info")}
        <div class="tiles">
          ${tile("All actors", fmtNumber(counts.all), fmtNumber(data.totalActors) + " tracked")}
          ${tile("Returning", fmtNumber(counts.returning), "Seen more than once")}
          ${tile("Rotating", fmtNumber(counts.rotating), "Confirmed rotating")}
          ${tile("Ready", fmtNumber(counts.ready), "Aggregate threat 60 or higher")}
          ${tile("Armed", fmtNumber(counts.armed), "Composite rule active")}
        </div>
        <form class="toolbar" id="actor-slice-form" role="search" aria-label="Filter actors">
          <div class="field narrow"><label for="actor-slice">Show</label><select id="actor-slice" name="slice">${options(slices, slice)}</select></div>
          <div class="toolbar-actions"><button type="submit" class="btn btn-sm">Apply</button></div>
        </form>
        <section class="card" aria-labelledby="actors-table-title">
          <div class="subhead"><h2 id="actors-table-title">Actors</h2><span class="muted small">${fmtNumber(actors.length)} shown</span></div>
          ${tableHtml([
            { key: "actor", label: "Actor" }, { key: "status", label: "Status" }, { key: "threat", label: "Aggregate threat" },
            { key: "addresses", label: "Addresses" }, { key: "detections", label: "Detections" },
            { key: "lastSeen", label: "Last seen" }, { key: "open", label: "Open" },
          ], actors.map((actor) => ({
            actor: `<span class="cell-main">${esc(actor.handle)}</span><span class="sub"><code>${esc(String(actor.id || "").slice(0, 12))}</code> · ${esc(actor.kind === "verified_agent" ? "Verified agent" : "Fingerprint")}</span>`,
            status: actorBadge(actor),
            threat: fmtNumber(actor.aggregateThreat),
            addresses: fmtNumber(actor.distinctIpCount),
            detections: fmtNumber(actor.detectionCount),
            lastSeen: fmtDate(actor.lastSeenAt),
            open: `<a class="btn btn-sm" href="/admin/actors/${encodeURIComponent(actor.id)}" data-link>Open</a>`,
          })), "Actors", slice === "all" ? "No actors recorded yet." : "No actors matched this slice.")}
        </section>`;
      $("#actor-slice-form", list)?.addEventListener("submit", (event) => {
        event.preventDefault();
        const next = String(new FormData(event.currentTarget).get("slice") || "all");
        navigate("/admin/actors" + (next === "all" ? "" : "?slice=" + encodeURIComponent(next)));
      });
    } catch (error) {
      if (isCurrent(seq) && $("#actors-list", view)) list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
    }
  }

  async function renderActor(view, route, seq) {
    let actor;
    try {
      actor = await api("/api/v1/admin/actors/" + encodeURIComponent(route.id));
    } catch (error) {
      if (!isCurrent(seq)) return;
      view.innerHTML = pageHead("Actor", "That actor could not be loaded.") + `<div class="banner banner-danger" role="alert">${esc(error.message || "Actor not found.")}</div><a class="btn btn-primary" href="/admin/actors" data-link>Back to actors</a>`;
      return;
    }
    if (!isCurrent(seq)) return;
    const respondUrl = enforcementPageUrl("actions", { new: "1", from: "actor", actor: actor.id, handle: actor.handle });
    const footprint = Array.isArray(actor.ipFootprint) ? actor.ipFootprint : [];
    const agents = Array.isArray(actor.userAgents) ? actor.userAgents : [];
    const recent = Array.isArray(actor.recentDetections) ? actor.recentDetections : [];
    view.innerHTML = pageHead("Actor " + actor.handle, "One adversary with one history across detections and IP addresses.",
      `<a class="btn btn-ghost" href="/admin/actors" data-link>Back to actors</a><a class="btn btn-primary" href="${esc(respondUrl)}" data-link>Respond to actors like this</a>`) +
      `${actor.kind === "verified_agent" ? bannerHtml("This is a verified agent. Verified agents are never offered for enforcement, and their many addresses are infrastructure, not rotation.", "info") : ""}
       ${bannerHtml(`<strong>Fingerprint ${esc(actor.ja4 || actor.fingerprint || "—")}</strong> · ${esc(actor.confirmedRotating ? "Confirmed rotating actor" : "Not confirmed rotating")} · Enforcement state: <strong>${esc((actor.enforcement && actor.enforcement.state) || "observed")}</strong>`, actor.ready ? "warn" : "info")}
       <div class="tiles">
         ${tile("Aggregate threat", fmtNumber(actor.aggregateThreat), "Peak " + fmtNumber(actor.peakThreat))}
         ${tile("Detections", fmtNumber(actor.detectionCount), fmtNumber(actor.automatedCount) + " automated")}
         ${tile("Distinct addresses", fmtNumber(actor.distinctIpCount), "Across all detections")}
         ${tile("Automated share", Math.round(Number(actor.automatedRatio || 0) * 100) + "%", "At least half must be automated to rotate")}
       </div>
       <div class="grid-2">
         <section class="card" aria-labelledby="actor-detail-title">
           <h2 id="actor-detail-title">Actor detail</h2>
           <dl class="dl">
             <dt>Handle</dt><dd>${esc(actor.handle)}</dd>
             <dt>Actor ID</dt><dd><code>${esc(actor.id)}</code></dd>
             <dt>Kind</dt><dd>${esc(actor.kind === "verified_agent" ? "Verified agent" : "Fingerprint")}</dd>
             <dt>State</dt><dd>${actorBadge(actor)}</dd>
             <dt>Fingerprint (JA4)</dt><dd><code class="wrap-anywhere">${esc(actor.ja4 || actor.fingerprint || "—")}</code></dd>
             <dt>Dominant network</dt><dd>${actor.network ? `<code>${esc(actor.network)}</code>` : "—"}</dd>
             <dt>First seen</dt><dd>${fmtDate(actor.firstSeenAt)}</dd>
             <dt>Last seen</dt><dd>${fmtDate(actor.lastSeenAt)}</dd>
             <dt>Enforcement</dt><dd>${esc((actor.enforcement && actor.enforcement.state) || "observed")}${actor.enforcement && actor.enforcement.armed ? " (blocking rule active)" : ""}</dd>
           </dl>
         </section>
         <section class="card" aria-labelledby="actor-agents-title">
           <h2 id="actor-agents-title">User agents</h2>
           ${tableHtml([{ key: "agent", label: "User agent" }, { key: "requests", label: "Requests" }], agents.map((item) => ({ agent: `<span class="wrap-anywhere">${esc(item.userAgent || "—")}</span>`, requests: fmtNumber(item.requests) })), "User agents", "No user agents recorded.")}
         </section>
       </div>
       <section class="card" aria-labelledby="actor-footprint-title">
         <h2 id="actor-footprint-title">Cross-IP footprint</h2>
         ${tableHtml([{ key: "ip", label: "Keyed IP hash" }, { key: "requests", label: "Requests" }], footprint.map((item) => ({ ip: `<code class="wrap-anywhere">${esc(item.ipHash || "—")}</code>`, requests: fmtNumber(item.requests) })), "Cross-IP footprint", "No keyed addresses recorded.")}
       </section>
       <section class="card" aria-labelledby="actor-recent-title">
         <h2 id="actor-recent-title">Recent detections</h2>
         ${tableHtml([{ key: "time", label: "Time" }, { key: "source", label: "Source" }, { key: "method", label: "Method" }, { key: "path", label: "Path" }, { key: "score", label: "Score" }, { key: "client", label: "Client" }], recent.map((item) => ({
           time: fmtDate(item.createdAt),
           source: esc(item.source || "—"),
           method: `<code>${esc(item.method || "—")}</code>`,
           path: `<code class="wrap-anywhere">${esc(item.path || "—")}</code>`,
           score: fmtNumber(item.score),
           client: `${item.ipHash ? `<span class="mono">${esc(String(item.ipHash).slice(0, 12))}</span>` : ""}<span class="sub wrap-anywhere">${esc(item.userAgent || "")}</span>`,
         })), "Recent detections", "No recent detections.")}
       </section>`;
  }


  // ---------- Custom domains ----------

  function openDomainRecordsDialog(domain) {
    const records = Array.isArray(domain.dns_records) ? domain.dns_records : [];
    openDialog({
      title: "DNS records for " + domain.domain,
      wide: true,
      body: `<p class="card-sub">Publish these records at your DNS provider. Then choose Verify on the domain and paste the TXT record value.</p>
        <div class="records">${records.map((record) => `<div class="record">
          <strong>${esc(record.type)} record</strong>
          <div class="copy-row"><code>${esc(record.name)}</code><button type="button" class="btn btn-sm" data-copy-value="${esc(record.name)}">Copy name</button></div>
          <div class="copy-row" style="margin-top:6px"><code>${esc(record.value)}</code><button type="button" class="btn btn-sm" data-copy-value="${esc(record.value)}">Copy value</button></div>
        </div>`).join("")}</div>`,
      onOpen(dialog) {
        $$("[data-copy-value]", dialog).forEach((button) => button.addEventListener("click", () => copyText(button.dataset.copyValue)));
      },
    });
  }

  function openDomainVerifyDialog(domain, onVerified) {
    const token = domain.verification_token || "";
    const txtName = "_klyro." + domain.domain;
    openDialog({
      title: "Verify " + domain.domain,
      body: `<p class="card-sub">Publish the TXT record <code>${esc(txtName)}</code> with this value:</p>
        <div class="copy-field"><code>${esc(token)}</code><button type="button" class="btn btn-sm" id="copy-domain-token">Copy</button></div>
        <div class="field" style="margin-top:14px"><label for="dv-token">TXT record value</label><input id="dv-token" name="dns_record" type="text" autocomplete="off" spellcheck="false" placeholder="Paste the TXT record value"><span class="hint">Klyro checks the value you enter against the domain token.</span></div>`,
      submitLabel: "Verify domain",
      onOpen(dialog) {
        $("#copy-domain-token", dialog)?.addEventListener("click", () => copyText(token));
      },
      onSubmit: async (form, dialog) => {
        const value = String(new FormData(form).get("dns_record") || "").trim();
        if (!value) throw new Error("Enter the TXT record value.");
        await api("/api/v1/admin/decoy-domains/" + domain.id + "/verify", {
          method: "POST",
          body: { dns_record: value },
        });
        notify("Domain verified.");
        await onVerified();
        return false;
      },
    });
  }

  async function renderDomains(view, route, seq) {
    view.innerHTML = pageHead("Custom domains", "Host decoys on your own domains. A custom domain serves decoys only after DNS verification, and only at each decoy's exact path.",
      `<button type="button" class="btn btn-primary" id="new-domain">Add custom domain</button><button type="button" class="btn btn-ghost" id="refresh-domains">Refresh</button>`) + `
      ${bannerHtml("For each custom domain, publish the <strong>CNAME</strong> or <strong>A</strong> record and the <strong>TXT</strong> record <code>_klyro.&lt;domain&gt;</code>. Then use Verify and paste the TXT value.", "info")}
      <div id="domains-list"><div class="empty">Loading custom domains…</div></div>`;

    async function load() {
      const list = $("#domains-list", view);
      if (!list) return;
      list.innerHTML = `<div class="empty">Loading custom domains…</div>`;
      try {
        const data = await api("/api/v1/admin/decoy-domains?page_size=100");
        if (!isCurrent(seq) || !$("#domains-list", view)) return;
        const items = Array.isArray(data.items) ? data.items : [];
        const byId = new Map(items.map((item) => [Number(item.id), item]));
        const columns = [
          { key: "domain", label: "Domain" }, { key: "status", label: "Status" }, { key: "record", label: "Record type" },
          { key: "records", label: "DNS records" }, { key: "created", label: "Created" },
          { key: "verified", label: "Verified" }, { key: "actions", label: "Actions" },
        ];
        const rows = items.map((domain) => ({
          domain: `<span class="cell-main">${esc(domain.domain)}</span><span class="sub">${fmtNumber(domain.id)}</span>`,
          status: badgeHtml(domain.verified ? "Verified" : "Pending", domain.verified ? "badge-ok" : "badge-warn"),
          record: esc(domain.record_type || "CNAME"),
          records: (domain.dns_records || []).map((record) => `<span class="sub" style="margin-top:0">${esc(record.type)} · ${esc(record.name)} → ${esc(record.value)}</span>`).join("") || "—",
          created: fmtDate(domain.created_at),
          verified: domain.verified_at ? fmtDate(domain.verified_at) : "—",
          actions: `<div class="cell-actions">
            <button type="button" class="btn btn-sm" data-domain-action="records" data-id="${domain.id}">DNS records</button>
            ${domain.verified ? "" : `<button type="button" class="btn btn-sm btn-primary" data-domain-action="verify" data-id="${domain.id}">Verify</button>`}
            <button type="button" class="btn btn-sm btn-danger" data-domain-action="delete" data-id="${domain.id}">Delete</button>
          </div>`,
        }));
        list.innerHTML = tableHtml(columns, rows, "Custom domains", "No custom domains yet. Add one to host decoys on your own domain.") +
          (Number(data.total || 0) > 0 ? `<p class="muted small" style="margin-top:10px">${fmtNumber(data.total)} custom ${Number(data.total) === 1 ? "domain" : "domains"}.</p>` : "");
        $$("[data-domain-action]", list).forEach((button) => button.addEventListener("click", async () => {
          const domain = byId.get(Number(button.dataset.id));
          if (!domain) return;
          const action = button.dataset.domainAction;
          if (action === "records") {
            openDomainRecordsDialog(domain);
          } else if (action === "verify") {
            openDomainVerifyDialog(domain, load);
          } else if (action === "delete") {
            const ok = await confirmDialog({
              title: "Delete custom domain?",
              message: `Delete "${domain.domain}"? Decoys on this domain stop answering on it after deletion.`,
              confirmLabel: "Delete domain",
              danger: true,
            });
            if (!ok) return;
            try {
              await api("/api/v1/admin/decoy-domains/" + domain.id, { method: "DELETE" });
              notify("Custom domain deleted.");
              await load();
            } catch (error) {
              notify(error.message || "Could not delete domain.", "error");
            }
          }
        }));
      } catch (error) {
        if (isCurrent(seq) && $("#domains-list", view)) {
          list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
        }
      }
    }

    $("#refresh-domains", view)?.addEventListener("click", () => load());
    $("#new-domain", view)?.addEventListener("click", () => {
      openDialog({
        title: "Add custom domain",
        submitLabel: "Create domain",
        body: `<div class="field"><label for="nd-domain">Domain</label><input id="nd-domain" name="domain" type="text" maxlength="253" autocomplete="off" spellcheck="false" placeholder="decoy.example.com" required><span class="hint">Use a subdomain that you control. Do not enter the Klyro site address.</span></div>
          <div class="field"><label for="nd-record">DNS record type</label><select id="nd-record" name="record_type">${options([["CNAME", "CNAME (recommended)"], ["A", "A record"]], "CNAME")}</select></div>`,
        onSubmit: async (form) => {
          const fd = new FormData(form);
          const domain = String(fd.get("domain") || "").trim().toLowerCase();
          if (!domain) throw new Error("Domain is required.");
          const recordType = String(fd.get("record_type") || "CNAME");
          const created = await api("/api/v1/admin/decoy-domains", { method: "POST", body: { domain, record_type: recordType } });
          notify("Custom domain added. Publish the DNS records, then verify.");
          await load();
          setTimeout(() => openDomainRecordsDialog(created), 0);
          return false;
        },
      });
    });
    await load();
  }

  // ---------- API keys ----------

  function openKeyRevealDialog(created) {
    openDialog({
      title: "API key created",
      body: `<div class="banner banner-warn"><strong>Copy this key now.</strong> It is shown once and cannot be recovered. Store it in a secret manager.</div>
        <div class="field"><span class="field-label">${esc(created.name)}</span>
          <div class="copy-field"><code id="new-api-key-value">${esc(created.api_key)}</code><button type="button" class="btn btn-sm btn-primary" id="copy-new-key">Copy key</button></div>
        </div>
        <dl class="dl">
          <dt>Key prefix</dt><dd><code>${esc(created.key_prefix)}</code></dd>
          <dt>Scopes</dt><dd>${chipsHtml(created.scopes || [])}</dd>
          <dt>Property</dt><dd>${created.property_id === null || created.property_id === undefined ? "Not bound" : "#" + esc(created.property_id)}</dd>
          <dt>Expires</dt><dd>${created.expires_at ? fmtDate(created.expires_at) : "Never"}</dd>
        </dl>`,
      onOpen(dialog) {
        $("#copy-new-key", dialog)?.addEventListener("click", () => copyText(created.api_key));
      },
    });
  }

  async function renderApiKeys(view, route, seq) {
    view.innerHTML = pageHead("API keys", "Create scoped keys for delivery receipts, detections, custom domains, and automations. Admin pages still require an admin session; API keys never unlock the admin API.",
      `<button type="button" class="btn btn-primary" id="new-api-key">Create API key</button><button type="button" class="btn btn-ghost" id="refresh-keys">Refresh</button>`) + `
      ${bannerHtml("Keys start with <code>sk_live_</code> and are stored only as a hash. The full key is shown once at creation. Default scopes are <code>detections:read</code> and <code>detections:write</code>.", "info")}
      <div id="keys-list"><div class="empty">Loading API keys…</div></div>`;

    let propertiesCache = null;

    async function loadProperties() {
      if (!propertiesCache) {
        try { propertiesCache = await api("/api/v1/admin/properties?page_size=100"); }
        catch (error) { propertiesCache = { items: [] }; }
      }
      return Array.isArray(propertiesCache.items) ? propertiesCache.items : [];
    }

    async function load() {
      const list = $("#keys-list", view);
      if (!list) return;
      list.innerHTML = `<div class="empty">Loading API keys…</div>`;
      try {
        const [data, properties] = await Promise.all([api("/api/v1/admin/api-keys?page_size=100"), loadProperties()]);
        if (!isCurrent(seq) || !$("#keys-list", view)) return;
        const propertyNames = new Map(properties.map((property) => [Number(property.id), property.name]));
        const items = Array.isArray(data.items) ? data.items : [];
        const byId = new Map(items.map((item) => [Number(item.id), item]));
        const now = Date.now();
        const columns = [
          { key: "name", label: "Name" }, { key: "prefix", label: "Key prefix" }, { key: "scopes", label: "Scopes" },
          { key: "property", label: "Property" }, { key: "lastUsed", label: "Last used" },
          { key: "created", label: "Created" }, { key: "expires", label: "Expires" }, { key: "actions", label: "Actions" },
        ];
        const rows = items.map((key) => {
          const revoked = Boolean(key.revoked_at);
          const expired = Boolean(key.expires_at) && new Date(key.expires_at).getTime() <= now;
          const status = revoked ? badgeHtml("Revoked", "badge-danger") : expired ? badgeHtml("Expired", "badge-warn") : "";
          return {
            name: `<span class="cell-main">${esc(key.name)}</span> ${status}<span class="sub">#${esc(key.id)}</span>`,
            prefix: `<code>${esc(key.key_prefix)}…</code>`,
            scopes: chipsHtml(key.scopes || []),
            property: key.property_id === null || key.property_id === undefined ? `<span class="muted">Not bound</span>` : esc(propertyNames.get(Number(key.property_id)) || "#" + key.property_id),
            lastUsed: key.last_used_at ? fmtDate(key.last_used_at) : "Never",
            created: fmtDate(key.created_at),
            expires: key.expires_at ? fmtDate(key.expires_at) : "Never",
            actions: revoked
              ? `<span class="muted small">Revoked ${fmtDate(key.revoked_at)}</span>`
              : `<button type="button" class="btn btn-sm btn-danger" data-revoke-key="${key.id}">Revoke</button>`,
          };
        });
        list.innerHTML = tableHtml(columns, rows, "API keys", "No API keys yet. Create one to call Klyro APIs from your server or automation.") +
          (Number(data.total || 0) > 0 ? `<p class="muted small" style="margin-top:10px">${fmtNumber(data.total)} ${Number(data.total) === 1 ? "key" : "keys"}.</p>` : "");
        $$("[data-revoke-key]", list).forEach((button) => button.addEventListener("click", async () => {
          const key = byId.get(Number(button.dataset.revokeKey));
          if (!key) return;
          const ok = await confirmDialog({
            title: "Revoke API key?",
            message: `Revoke "${key.name}"? Requests with this key fail with 401 immediately. This cannot be undone.`,
            confirmLabel: "Revoke key",
            danger: true,
          });
          if (!ok) return;
          try {
            await api("/api/v1/admin/api-keys/" + key.id, { method: "DELETE" });
            notify("API key revoked.");
            await load();
          } catch (error) {
            notify(error.message || "Could not revoke key.", "error");
          }
        }));
      } catch (error) {
        if (isCurrent(seq) && $("#keys-list", view)) {
          list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
        }
      }
    }

    function openCreateDialog(properties) {
      const body = `
        <div class="field"><label for="ak-name">Name</label><input id="ak-name" name="name" type="text" maxlength="100" required placeholder="e.g. n8n automation or receipt reporter"></div>
        <div class="field"><label for="ak-property">Property</label><select id="ak-property" name="property_id"><option value="">No property</option>${properties.map((property) => `<option value="${property.id}">${esc(property.name)} (#${property.id})</option>`).join("")}</select><span class="hint">Required for decoy-delivery:write and automation:read. Optional for other scopes; when bound, detections reads are limited to that property.</span></div>
        <fieldset class="fieldset">
          <legend>Scopes</legend>
          <div class="check-list" style="flex-direction:column;gap:8px;background:transparent;border:0;padding:0">
            ${SCOPE_OPTIONS.map(([scope, label, hint]) => `<label class="check"><input type="checkbox" name="scopes" value="${scope}" ${scope === "detections:read" || scope === "detections:write" ? "checked" : ""}><span><strong>${esc(label)}</strong> <code>${esc(scope)}</code><span class="hint" style="display:block">${esc(hint)}</span></span></label>`).join("")}
          </div>
        </fieldset>
        <div class="field"><label for="ak-expiry">Expiration</label><select id="ak-expiry" name="expires_in">${options([["", "Never"], ["30", "30 days"], ["90", "90 days"], ["180", "180 days"], ["365", "365 days"]], "")}</select></div>`;
      openDialog({
        title: "Create API key",
        wide: true,
        submitLabel: "Create key",
        body,
        onSubmit: async (form) => {
          const fd = new FormData(form);
          const name = String(fd.get("name") || "").trim();
          if (!name) throw new Error("Name is required.");
          const scopes = fd.getAll("scopes").map(String);
          if (scopes.length === 0) throw new Error("Select at least one scope.");
          const propertyRaw = String(fd.get("property_id") || "");
          const propertyId = propertyRaw ? Number(propertyRaw) : null;
          if ((scopes.includes("decoy-delivery:write") || scopes.includes("automation:read")) && propertyId === null) {
            throw new Error("decoy-delivery:write and automation:read require a property. Select one above.");
          }
          const payload = { name, scopes, property_id: propertyId };
          const expiry = String(fd.get("expires_in") || "");
          if (expiry) payload.expires_in = Number(expiry);
          const created = await api("/api/v1/admin/api-keys", { method: "POST", body: payload });
          notify("API key created.");
          await load();
          setTimeout(() => openKeyRevealDialog(created), 0);
          return false;
        },
      });
    }

    $("#refresh-keys", view)?.addEventListener("click", () => load());
    $("#new-api-key", view)?.addEventListener("click", async () => {
      try {
        const properties = await loadProperties();
        openCreateDialog(properties);
      } catch (error) {
        notify(error.message || "Could not load properties.", "error");
      }
    });
    await load();
  }

  // ---------- Properties ----------

  async function renderProperties(view, route, seq) {
    view.innerHTML = pageHead("Properties", "Properties group decoys, delivery receipts, and API key bindings. Assign a decoy to a property to measure link delivery and scope automation reads.") + `
      <section class="card" aria-labelledby="prop-create-title">
        <h2 id="prop-create-title">Create property</h2>
        <p class="card-sub">Use a short name that identifies the site or app that owns the decoys.</p>
        <form id="property-form" class="search-row" novalidate>
          <div class="field" style="flex:1 1 260px;margin:0"><label for="prop-name">Property name</label><input id="prop-name" name="name" type="text" maxlength="100" required placeholder="e.g. Marketing site"></div>
          <button type="submit" class="btn btn-primary" id="prop-submit">Create property</button>
        </form>
        <p class="form-error" id="property-error" role="alert" hidden></p>
      </section>
      <div id="properties-list"><div class="empty">Loading properties…</div></div>`;

    async function load() {
      const list = $("#properties-list", view);
      if (!list) return;
      list.innerHTML = `<div class="empty">Loading properties…</div>`;
      try {
        const data = await api("/api/v1/admin/properties?page_size=100");
        if (!isCurrent(seq) || !$("#properties-list", view)) return;
        const items = Array.isArray(data.items) ? data.items : [];
        list.innerHTML = tableHtml([
          { key: "id", label: "ID", num: true }, { key: "name", label: "Name" }, { key: "created", label: "Created" },
        ], items.map((property) => ({
          id: esc(property.id),
          name: `<span class="cell-main">${esc(property.name)}</span>`,
          created: fmtDate(property.created_at),
        })), "Properties", "No properties yet. Create one above to scope decoys, receipts, and API keys.");
      } catch (error) {
        if (isCurrent(seq) && $("#properties-list", view)) {
          list.innerHTML = `<div class="banner banner-danger" role="alert">${esc(error.message)}</div>`;
        }
      }
    }

    $("#property-form", view)?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const errorBox = $("#property-error", view);
      const submit = $("#prop-submit", view);
      errorBox.hidden = true;
      const name = String(new FormData(form).get("name") || "").trim();
      if (!name) {
        errorBox.textContent = "Property name is required.";
        errorBox.hidden = false;
        return;
      }
      submit.disabled = true;
      try {
        await api("/api/v1/admin/properties", { method: "POST", body: { name } });
        form.reset();
        notify("Property created.");
        await load();
      } catch (error) {
        errorBox.textContent = error.message || "Could not create property.";
        errorBox.hidden = false;
      } finally {
        if (submit.isConnected) submit.disabled = false;
      }
    });
    await load();
  }

  // ---------- Captcha ----------

  let captchaPreviewWidget = "";

  function captchaVerdictsTable(items) {
    return tableHtml([
      { key: "time", label: "Time" }, { key: "action", label: "Action" }, { key: "mode", label: "Mode" },
      { key: "score", label: "Score", num: true }, { key: "result", label: "Result" },
      { key: "reasons", label: "Reasons" }, { key: "ip", label: "Address hash" },
    ], (Array.isArray(items) ? items : []).map((item) => {
      const reasons = Array.isArray(item.reasons) ? item.reasons : [];
      const text = reasons.map((entry) =>
        entry && typeof entry === "object" ? (entry.reason || entry.id || "") : String(entry)
      ).filter(Boolean).slice(0, 3).join("; ");
      return {
        time: fmtDate(item.createdAt),
        action: esc(item.action || "(none)"),
        mode: esc(item.mode || "checkbox"),
        score: Number(item.score || 0).toFixed(2),
        result: item.passed ? badgeHtml("Passed", "badge-ok") : badgeHtml("Blocked", "badge-danger"),
        reasons: text ? esc(text) : "—",
        ip: `<code>${esc(item.ipHash || "—")}</code>`,
      };
    }), "Captcha verdicts", "No captcha verifications yet. Use the live preview or open the sign in page.");
  }

  async function renderCaptcha(view, route, seq) {
    if (captchaPreviewWidget && window.KlyroCaptcha) {
      try { window.KlyroCaptcha.destroy(captchaPreviewWidget); } catch (error) { /* ignore */ }
      captchaPreviewWidget = "";
    }
    view.innerHTML = pageHead("Captcha", "Protect sign in and sign up with proof of work, browser signals, and single-use tokens.") +
      `<p class="muted">Loading captcha settings…</p>`;
    let data;
    try {
      data = await api("/api/v1/admin/captcha");
    } catch (error) {
      if (isCurrent(seq)) {
        view.innerHTML = pageHead("Captcha", "") +
          `<div class="banner banner-danger" role="alert">${esc(error.message || "Could not load captcha settings.")}</div>`;
      }
      return;
    }
    if (!isCurrent(seq)) return;
    const stats = data.stats || {};
    const setup = data.setup || {};
    const actions = Array.isArray(data.actions) ? data.actions : [];
    const verdicts = Array.isArray(data.verdicts) ? data.verdicts : [];
    const modeOptions = [["checkbox", "Checkbox"], ["invisible", "Invisible"]];
    const origin = window.location.origin;
    const embedCode = '<script src="' + origin + '/klyro-captcha.js"><\/script>\n' +
      '<div data-klyro-captcha="' + esc(data.siteKey) + '" data-action="login"><\/div>';
    const verifyCode = 'KlyroCaptcha.configure({ serverUrl: "' + origin + '" });\n' +
      'const result = await KlyroCaptcha.execute("' + esc(data.siteKey) + '", { action: "login" });\n' +
      'await fetch("/api/v1/captcha/token/verify", {\n' +
      '  method: "POST",\n' +
      '  headers: { "Content-Type": "application/json" },\n' +
      '  body: JSON.stringify({ token: result.token, secret: "<verify-secret>" })\n' +
      '});';

    view.innerHTML = pageHead("Captcha", "Protect sign in and sign up with proof of work, browser signals, and single-use tokens.",
      `<button type="button" class="btn btn-ghost" id="captcha-refresh">Refresh</button>`) + `
      ${bannerHtml(`<strong>${data.enabled ? "Captcha is enabled" : "Captcha is disabled"}</strong> · Mode: <strong>${esc(data.mode)}</strong> · Sign up protected: <strong>${data.protectSignup ? "yes" : "no"}</strong> · Sign in protected: <strong>${data.protectLogin ? "yes" : "no"}</strong>`, data.enabled ? "info" : "warn")}
      <div class="tiles">
        ${tile("Verifications", fmtNumber(stats.total), fmtNumber((stats.last24h && stats.last24h.total) || 0) + " in the last 24h")}
        ${tile("Passed", fmtNumber(stats.passed), "Issued a single-use token")}
        ${tile("Blocked", fmtNumber(stats.failed), "No token issued", Number(stats.failed || 0) > 0 ? "tile-warn" : "")}
        ${tile("Pass rate", stats.total ? Math.round(Number(stats.passRate || 0) * 100) + "%" : "—", "Average score " + Number(stats.avgScore || 0).toFixed(2))}
        ${tile("Tokens redeemed", fmtNumber(stats.redeemed), "Verified by a backend")}
      </div>
      <div class="two-col">
        <section class="card" aria-labelledby="captcha-settings-title">
          <h2 id="captcha-settings-title">Settings</h2>
          <p class="card-sub">The browser sign in and sign up pages use these settings. Desktop app sign in and API keys are not changed.</p>
          <form id="captcha-settings-form" novalidate>
            <div class="check-list" style="margin-bottom:12px">
              <label class="check"><input type="checkbox" name="enabled" ${data.enabled ? "checked" : ""}> <span>Enable captcha for browser sign in and sign up</span></label>
              <label class="check"><input type="checkbox" name="protectSignup" ${data.protectSignup ? "checked" : ""}> <span>Protect sign up</span></label>
              <label class="check"><input type="checkbox" name="protectLogin" ${data.protectLogin ? "checked" : ""}> <span>Protect sign in</span></label>
            </div>
            <div class="field-row">
              <div class="field"><label for="captcha-mode">Mode</label><select id="captcha-mode" name="mode">${options(modeOptions, data.mode)}</select><span class="hint">Invisible runs the check when the form submits.</span></div>
              <div class="field"><label for="captcha-site-key">Site key</label><input id="captcha-site-key" name="siteKey" type="text" maxlength="64" value="${esc(data.siteKey)}" required></div>
            </div>
            <div class="field-row-3">
              <div class="field"><label for="captcha-difficulty">PoW difficulty</label><input id="captcha-difficulty" name="difficulty" type="number" min="2" max="6" step="1" value="${esc(data.difficulty)}"><span class="hint">Leading hex zeros (2-6).</span></div>
              <div class="field"><label for="captcha-min-age">Minimum wait (ms)</label><input id="captcha-min-age" name="minAgeMs" type="number" min="0" max="15000" step="100" value="${esc(data.minAgeMs)}"><span class="hint">Hold time before submit.</span></div>
              <div class="field"><label for="captcha-threshold">Block threshold</label><input id="captcha-threshold" name="threshold" type="number" min="0.05" max="0.95" step="0.05" value="${esc(data.threshold)}"><span class="hint">At or above this score fails.</span></div>
            </div>
            <p class="form-error" id="captcha-settings-error" role="alert" hidden></p>
            <div class="page-actions">
              <button type="submit" class="btn btn-primary" id="captcha-save">Save settings</button>
              <span class="muted small">Updated ${fmtDate(data.updatedAt)}</span>
            </div>
          </form>
        </section>
        <section class="card" aria-labelledby="captcha-preview-title">
          <h2 id="captcha-preview-title">Live preview</h2>
          <p class="card-sub">Render the widget with your current site key. Preview checks use the action <code>preview</code>.</p>
          <div id="captcha-preview"></div>
          <p class="muted small" id="captcha-preview-result" role="status" aria-live="polite" style="margin:10px 0 0"></p>
        </section>
      </div>
      <section class="card" aria-labelledby="captcha-setup-title">
        <h2 id="captcha-setup-title">Setup</h2>
        <p class="card-sub">Use the verify secret on your own backend to redeem tokens. Tokens are signed, expire after ${fmtNumber(setup.tokenTtlSeconds || 300)} seconds, and work once.</p>
        <div class="copy-row" style="margin-bottom:12px">
          <input id="captcha-verify-secret" type="text" readonly value="${esc(setup.verifySecret || "")}" aria-label="Verify secret">
          <button type="button" class="btn btn-sm" data-copy-value="${esc(setup.verifySecret || "")}">Copy secret</button>
          <button type="button" class="btn btn-sm btn-danger" id="captcha-rotate-secret">Rotate secret</button>
        </div>
        <div class="grid-2">
          <div>
            <p class="field-label" style="margin-bottom:6px">Endpoints</p>
            <dl class="dl">
              <dt>Widget</dt><dd><code>${esc(setup.scriptUrl || "/klyro-captcha.js")}</code></dd>
              <dt>Challenge</dt><dd><code>GET ${esc(setup.challengeUrl || "")}</code></dd>
              <dt>Verify</dt><dd><code>POST ${esc(setup.verifyUrl || "")}</code></dd>
              <dt>Invisible score</dt><dd><code>POST ${esc(setup.scoreUrl || "")}</code></dd>
              <dt>Token verify</dt><dd><code>POST ${esc(setup.tokenVerifyUrl || "")}</code></dd>
              <dt>Site verify</dt><dd><code>POST ${esc(setup.siteverifyUrl || "")}</code></dd>
            </dl>
          </div>
          <div>
            <div class="subhead" style="margin-bottom:6px"><p class="field-label" style="margin:0">Embed the widget</p><button type="button" class="btn btn-sm" data-copy-value="${esc(embedCode)}">Copy snippet</button></div>
            <pre class="code">${esc(embedCode)}</pre>
          </div>
        </div>
        <p class="field-label" style="margin:14px 0 6px">Verify a token on your server</p>
        <pre class="code">${esc(verifyCode)}</pre>
        <p class="form-note" style="margin-top:12px">Browser sign in and sign up call <code>POST /api/v1/auth/web/login</code> and <code>POST /api/v1/auth/web/signup</code>. They require a token for the matching action when protection is on.</p>
      </section>
      <section class="card" aria-labelledby="captcha-actions-title">
        <h2 id="captcha-actions-title">Actions</h2>
        ${actions.length ? `<div class="chips">${actions.map((item) => `<span class="chip">${esc(item.action || "(none)")} · ${fmtNumber(item.passed)}/${fmtNumber(item.total)} passed</span>`).join("")}</div>` : `<p class="card-sub" style="margin:0">No verifications recorded yet.</p>`}
      </section>
      <section class="card" aria-labelledby="captcha-verdicts-title">
        <div class="subhead"><h2 id="captcha-verdicts-title">Recent verdicts</h2></div>
        ${captchaVerdictsTable(verdicts)}
      </section>`;

    $$("[data-copy-value]", view).forEach((button) => {
      button.addEventListener("click", () => copyText(button.dataset.copyValue));
    });

    $("#captcha-refresh", view)?.addEventListener("click", () => renderCaptcha(view, route, seq));

    $("#captcha-settings-form", view)?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const errorBox = $("#captcha-settings-error", view);
      const submit = $("#captcha-save", view);
      errorBox.hidden = true;
      const payload = {
        enabled: Boolean(form.enabled.checked),
        protectSignup: Boolean(form.protectSignup.checked),
        protectLogin: Boolean(form.protectLogin.checked),
        mode: form.mode.value,
        siteKey: form.siteKey.value.trim(),
        difficulty: Number(form.difficulty.value),
        minAgeMs: Number(form.minAgeMs.value),
        threshold: Number(form.threshold.value),
      };
      submit.disabled = true;
      try {
        await api("/api/v1/admin/captcha", { method: "PUT", body: payload });
        notify("Captcha settings saved.");
        await renderCaptcha(view, route, seq);
      } catch (error) {
        errorBox.textContent = error.message || "Could not save captcha settings.";
        errorBox.hidden = false;
        if (submit.isConnected) submit.disabled = false;
      }
    });

    $("#captcha-rotate-secret", view)?.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: "Rotate verify secret?",
        message: "Backends that use the old secret will get 401 until you update them. Tokens that are not redeemed stay valid until they expire.",
        confirmLabel: "Rotate secret",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api("/api/v1/admin/captcha/rotate-secret", { method: "POST", body: {} });
        notify("Verify secret rotated.");
        await renderCaptcha(view, route, seq);
      } catch (error) {
        notify(error.message || "Could not rotate the secret.", "error");
      }
    });

    const previewSlot = $("#captcha-preview", view);
    if (previewSlot) {
      loadCaptchaScript().then((loaded) => {
        if (!loaded || !window.KlyroCaptcha || !isCurrent(seq)) return;
        const currentSlot = $("#captcha-preview", view);
        if (!currentSlot) return;
        try {
          if (captchaPreviewWidget && window.KlyroCaptcha) window.KlyroCaptcha.destroy(captchaPreviewWidget);
        } catch (error) { /* ignore */ }
        try {
          captchaPreviewWidget = window.KlyroCaptcha.render(currentSlot, {
            siteKey: data.siteKey,
            action: "preview",
            theme: "dark",
            callback: (token, result) => {
              const status = $("#captcha-preview-result", view);
              if (status) status.textContent = "Preview passed with score " + Number((result && result.score) || 0).toFixed(2) + ".";
            },
            onError: (result) => {
              const status = $("#captcha-preview-result", view);
              if (status) {
                status.textContent = "Preview blocked: " + ((result && (result.message || result.reason)) || "verification failed") +
                  ". Score " + Number((result && result.score) || 0).toFixed(2) + ".";
              }
            },
          });
        } catch (error) {
          captchaPreviewWidget = "";
        }
      });
    }
  }

  async function renderNotFound(view, route, seq) {
    if (!isCurrent(seq)) return;
    view.innerHTML = pageHead("Page not found", "That admin page does not exist.") +
      `<a class="btn btn-primary" href="/admin" data-link>Back to overview</a>`;
  }

  // ---------- Start ----------

  async function init() {
    $("#login-form")?.addEventListener("submit", onLogin);
    $("#logout-button")?.addEventListener("click", onLogout);
    window.addEventListener("popstate", handleRoute);
    document.addEventListener("click", onDocumentClick);
    if (!state.token) {
      endSession("");
      return;
    }
    try {
      const user = await api("/api/v1/users/me");
      if (!user || user.role !== "admin") {
        endSession("This account does not have the admin role.");
        return;
      }
      startSession(state.token, user);
    } catch (error) {
      if (state.token) endSession(error.message || "Could not check your session.");
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
