(() => {
  "use strict";

  const SESSION_KEY = "klyro_session";
  const state = {
    mode: "login",
    config: null,
    captchaRequired: false,
    widgetMode: "checkbox",
    widgetId: "",
    token: "",
    session: null,
  };

  const $ = (selector, root = document) => root.querySelector(selector);

  function readSession() {
    try {
      const raw = localStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed.token === "string" && parsed.token ? parsed : null;
    } catch (error) {
      return null;
    }
  }

  function saveSession(session) {
    try { localStorage.setItem(SESSION_KEY, JSON.stringify(session)); } catch (error) { /* ignore */ }
  }

  function clearStoredSession() {
    try { localStorage.removeItem(SESSION_KEY); } catch (error) { /* ignore */ }
  }

  function fmtDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" });
  }

  async function api(path, options = {}) {
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    if (options.token) headers.Authorization = "Bearer " + options.token;
    let response;
    try {
      response = await fetch(path, {
        method: options.method || "GET",
        headers,
        credentials: "same-origin",
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch (error) {
      throw new Error("Could not reach the Klyro server.");
    }
    let payload = null;
    const text = await response.text();
    if (text) {
      try { payload = JSON.parse(text); } catch (error) { payload = null; }
    }
    if (!response.ok) {
      let message = payload && typeof payload.error === "string"
        ? payload.error : "Request failed with status " + response.status;
      if (payload && payload.error === "captcha_required") message = "Complete the security check and try again.";
      else if (payload && payload.error === "captcha_failed") message = "The security check was not accepted. Try again.";
      else if (payload && typeof payload.message === "string" && payload.message) message = payload.message;
      const error = new Error(message);
      error.status = response.status;
      error.payload = payload;
      throw error;
    }
    return payload;
  }

  function showError(id, message) {
    const box = $(id);
    if (!box) return;
    box.textContent = message || "";
    box.hidden = !message;
  }

  function configureView(mode) {
    state.mode = mode;
    const isSignup = mode === "signup";
    const title = $("#auth-title");
    const eyebrow = $("#auth-eyebrow");
    const subtitle = $("#auth-subtitle");
    const tabLogin = $("#tab-login");
    const tabSignup = $("#tab-signup");
    const loginForm = $("#login-form");
    const signupForm = $("#signup-form");
    if (loginForm) loginForm.hidden = isSignup;
    if (signupForm) signupForm.hidden = !isSignup;
    if (title) title.textContent = isSignup ? "Create your Klyro account" : "Sign in to Klyro";
    if (eyebrow) eyebrow.textContent = isSignup ? "Join Klyro" : "Account";
    if (subtitle) {
      subtitle.textContent = isSignup
        ? "Make an account to play worlds, publish your own, and meet friends."
        : "Welcome back. Sign in to play, build, and connect with friends.";
    }
    document.title = "Klyro | " + (isSignup ? "Create account" : "Sign in");
    if (tabLogin) {
      if (isSignup) tabLogin.removeAttribute("aria-current");
      else tabLogin.setAttribute("aria-current", "page");
    }
    if (tabSignup) {
      if (isSignup) tabSignup.setAttribute("aria-current", "page");
      else tabSignup.removeAttribute("aria-current");
    }
  }

  function showAuthView() {
    const authView = $("#auth-view");
    const sessionView = $("#session-view");
    if (sessionView) sessionView.hidden = true;
    if (authView) authView.hidden = false;
    const focusTarget = $(state.mode === "signup" ? "#signup-username" : "#login-username");
    if (focusTarget) focusTarget.focus();
  }

  function showSession(session) {
    state.session = session;
    const user = session.user || {};
    const authView = $("#auth-view");
    const sessionView = $("#session-view");
    if (authView) authView.hidden = true;
    if (sessionView) sessionView.hidden = false;
    const displayName = user.displayName || user.username || "player";
    const title = $("#session-title");
    const summary = $("#session-summary");
    if (title) title.textContent = "Welcome, " + displayName;
    if (summary) summary.textContent = "You are signed in as @" + (user.username || "");
    const username = $("#account-username");
    const display = $("#account-display-name");
    const role = $("#account-role");
    const joined = $("#account-joined");
    if (username) username.textContent = user.username || "—";
    if (display) display.textContent = user.displayName || "—";
    if (role) role.textContent = user.role || "user";
    if (joined) joined.textContent = fmtDate(user.createdAt);
    const admin = $("#session-admin");
    if (admin) admin.hidden = user.role !== "admin";
    document.title = "Klyro | " + displayName;
  }

  async function loadSession() {
    const stored = readSession();
    if (!stored) return false;
    try {
      const user = await api("/api/v1/users/me", { token: stored.token });
      showSession({ token: stored.token, user });
      return true;
    } catch (error) {
      clearStoredSession();
      return false;
    }
  }

  async function setupCaptcha() {
    try {
      state.config = await api("/api/v1/captcha/config");
    } catch (error) {
      state.config = { enabled: false, mode: "checkbox", siteKey: "", loginEnabled: false, signupEnabled: false };
    }
    const config = state.config || {};
    state.captchaRequired = Boolean(config.enabled && (state.mode === "signup" ? config.signupEnabled : config.loginEnabled));
    state.widgetMode = config.mode === "invisible" ? "invisible" : "checkbox";
    const activeSlot = $(state.mode === "signup" ? "#signup-captcha" : "#login-captcha");
    const idleSlot = $(state.mode === "signup" ? "#login-captcha" : "#signup-captcha");
    if (idleSlot) idleSlot.hidden = true;
    if (!state.captchaRequired) {
      if (activeSlot) activeSlot.hidden = true;
      return;
    }
    if (!activeSlot) return;
    activeSlot.hidden = false;
    if (state.widgetMode === "invisible") {
      activeSlot.innerHTML = "";
      const note = document.createElement("p");
      note.className = "auth-note";
      note.textContent = "Protected by Klyro Captcha. Verification runs when you continue.";
      activeSlot.appendChild(note);
      return;
    }
    try {
      if (!window.KlyroCaptcha) throw new Error("The captcha script did not load.");
      state.widgetId = window.KlyroCaptcha.render(activeSlot, {
        siteKey: config.siteKey,
        action: state.mode === "signup" ? "signup" : "login",
        theme: "dark",
        callback: (token) => { state.token = token || ""; },
      });
    } catch (error) {
      state.widgetId = "";
      activeSlot.innerHTML = "";
      const note = document.createElement("p");
      note.className = "form-error";
      note.textContent = "The security check could not load. Reload the page.";
      activeSlot.appendChild(note);
    }
  }

  function resetCaptcha() {
    state.token = "";
    if (state.widgetMode === "checkbox" && state.widgetId && window.KlyroCaptcha) {
      window.KlyroCaptcha.reset(state.widgetId);
    }
  }

  async function resolveCaptchaToken(action) {
    if (!state.captchaRequired) return "";
    if (state.widgetMode === "invisible") {
      if (!window.KlyroCaptcha) throw new Error("The security check is unavailable. Reload the page.");
      let result;
      try {
        result = await window.KlyroCaptcha.execute(state.config.siteKey, { action });
      } catch (error) {
        throw new Error(error && error.message ? error.message : "The security check could not start.");
      }
      if (!result || !result.success || !result.token) {
        const message = result && result.message ? result.message : "The security check was not accepted. Try again.";
        const error = new Error(message);
        error.captcha = true;
        throw error;
      }
      return result.token;
    }
    const token = state.token ||
      (state.widgetId && window.KlyroCaptcha ? window.KlyroCaptcha.getResponse(state.widgetId) : "");
    if (!token) {
      const error = new Error("Complete the security check first.");
      error.captcha = true;
      throw error;
    }
    return token;
  }

  async function onLogin(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = $("#login-submit");
    showError("#login-error", "");
    const username = String(form.username.value || "").trim();
    const password = String(form.password.value || "");
    if (!username || !password) {
      showError("#login-error", "Enter your username and password.");
      return;
    }
    submit.disabled = true;
    try {
      const captchaToken = await resolveCaptchaToken("login");
      const result = await api("/api/v1/auth/web/login", {
        method: "POST",
        body: { username, password, captchaToken },
      });
      const session = { token: result.token, user: result };
      saveSession(session);
      form.reset();
      showSession(session);
    } catch (error) {
      showError("#login-error", error.message || "Sign in failed.");
      resetCaptcha();
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
  }

  async function onSignup(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = $("#signup-submit");
    showError("#signup-error", "");
    const username = String(form.username.value || "").trim();
    const displayName = String(form.displayName.value || "").trim();
    const password = String(form.password.value || "");
    const confirm = String(form.confirm.value || "");
    if (!username || !password) {
      showError("#signup-error", "Choose a username and password.");
      return;
    }
    if (password.length < 8) {
      showError("#signup-error", "Password must be at least 8 characters.");
      return;
    }
    if (password !== confirm) {
      showError("#signup-error", "Passwords do not match.");
      return;
    }
    submit.disabled = true;
    try {
      const captchaToken = await resolveCaptchaToken("signup");
      const body = { username, password, captchaToken };
      if (displayName) body.displayName = displayName;
      const result = await api("/api/v1/auth/web/signup", { method: "POST", body });
      const session = { token: result.token, user: result };
      saveSession(session);
      form.reset();
      showSession(session);
    } catch (error) {
      showError("#signup-error", error.message || "Could not create your account.");
      resetCaptcha();
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
  }

  async function onLogout() {
    const token = state.session && state.session.token;
    const button = $("#logout-button");
    if (button) button.disabled = true;
    try {
      if (token) await api("/api/v1/auth/logout", { method: "POST", token });
    } catch (error) { /* session can still be cleared locally */ }
    clearStoredSession();
    state.session = null;
    state.token = "";
    if (button) button.disabled = false;
    window.location.href = "/login";
  }

  async function init() {
    const path = location.pathname.replace(/\/+$/, "") || "/";
    const mode = path === "/signup" ? "signup" : "login";
    configureView(mode);
    $("#login-form")?.addEventListener("submit", onLogin);
    $("#signup-form")?.addEventListener("submit", onSignup);
    $("#logout-button")?.addEventListener("click", onLogout);
    const signedIn = await loadSession();
    if (signedIn) return;
    showAuthView();
    await setupCaptcha();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
