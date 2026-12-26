/*
 * Klyro Bot Detection
 * First-party browser checks for the Klyro website. No third-party code or data.
 *
 * Phase 1 runs basic checks when the page is ready and reports a record when
 * the score reaches 20. Phase 2 runs behavioral and fingerprint checks after
 * 5 seconds or when the page is left and reports when the score reaches 10.
 * Both phases update one record per session and page on the Klyro server.
 * A small install heartbeat is sent once per browser session. When the initial
 * checks stay below the threshold, the script asks the site for a short-lived
 * first-party edge clearance cookie.
 */
(function () {
  'use strict';

  var DETECT_ENDPOINT = '/api/v1/bot/detect';
  var HEARTBEAT_ENDPOINT = '/api/v1/bot/heartbeat';
  var CLEARANCE_ENDPOINT = '/api/v1/edge/clearance';
  var SESSION_KEY = 'klyro_bot_session';
  var HEARTBEAT_KEY = 'klyro_bot_heartbeat';
  var INITIAL_THRESHOLD = 20;
  var BEHAVIORAL_THRESHOLD = 10;
  var BEHAVIOR_DELAY_MS = 5000;
  var MAX_SAMPLES = 400;

  // Keep this table in sync with BotFlagWeight in server/src/ApiServer.cpp.
  var WEIGHTS = {
    webdriver: 40,
    automation_framework: 35,
    headless: 25,
    ai_crawler: 50,
    mouse_low_count: 25,
    mouse_linear_path: 20,
    mouse_constant_velocity: 15,
    mouse_instant_movements: 15,
    mouse_grid_aligned: 10,
    click_instant: 30,
    click_no_pre_move: 20,
    click_ghost: 45,
    scroll_constant_speed: 15,
    synthetic_mouse_move: 40,
    synthetic_click: 35,
    webgl_software: 30,
    webgl_no_unmasked: 25,
    webgl_unavailable: 20,
    webgl_low_extensions: 15,
    audio_zero: 20,
    audio_mocked: 25,
    audio_unavailable: 15,
    audio_timeout: 10,
    canvas_unavailable: 20,
    canvas_blocked: 15,
    cdp_artifact: 40,
    messagechannel_failure: 10,
    chrome_missing_object: 10,
    chrome_missing_app: 10,
    chrome_missing_loadtimes: 10,
    permission_inconsistency: 20,
    iframe_webdriver_true: 40,
    iframe_no_chrome: 25,
    iframe_other_mismatch: 10,
    ai_extension_assistant: 15,
    ai_writing_extension: 10,
    ai_other_signal: 8,
    mutation_observer_modified: 5,
    claude_extension: 15,
    chatgpt_extension: 15,
    copilot_extension: 15,
    gemini_extension: 15,
    perplexity_extension: 15,
    monica_extension: 10,
    jasper_extension: 10,
    writesonic_extension: 10,
    merlin_extension: 10,
    sider_extension: 10,
    maxai_extension: 10,
    generic_ai_extension: 8,
    ai_context_menu: 8,
    modified_mutation_observer: 5,
    wrapped_fetch: 0,
    wrapped_xhr: 0,
    ghost_clicks: 45,
    instant_clicks: 30,
    clicks_no_pre_movement: 25,
    extension_click: 40,
    extension_click_ratio: 25,
    honeypot: 60
  };

  // Weak signals count only when at least one strong signal is present.
  var WEAK_FLAGS = {
    mouse_low_count: true,
    webgl_unavailable: true,
    webgl_low_extensions: true,
    audio_unavailable: true,
    audio_timeout: true,
    messagechannel_failure: true,
    iframe_other_mismatch: true
  };

  var AI_CRAWLER_PATTERN =
    /GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-User|Claude-SearchBot|anthropic-ai|PerplexityBot|Perplexity-User|CCBot|Google-Extended|Applebot-Extended|Bytespider|Amazonbot|Meta-ExternalAgent|Meta-ExternalFetcher|FacebookBot|cohere-ai|YouBot|Diffbot|Googlebot|Bingbot/i;

  var AI_PLUGIN_DEFINITIONS = [
    { id: 'claude', flag: 'claude_extension', globals: ['claude', '__claude', '__claudeExtension'], tokens: ['claude-extension', 'claude_extension', 'claude-ai'] },
    { id: 'chatgpt', flag: 'chatgpt_extension', globals: ['chatgpt', '__chatgpt', '__chatgptExtension'], tokens: ['chatgpt-extension', 'chatgpt_extension', 'chatgpt-sidebar', 'openai-extension'] },
    { id: 'copilot', flag: 'copilot_extension', globals: ['copilot', '__copilot', '__copilotExtension'], tokens: ['copilot-extension', 'copilot_extension', 'bing-copilot'] },
    { id: 'gemini', flag: 'gemini_extension', globals: ['gemini', '__gemini', '__geminiExtension'], tokens: ['gemini-extension', 'gemini_extension'] },
    { id: 'perplexity', flag: 'perplexity_extension', globals: ['perplexity', '__perplexity', '__perplexityExtension'], tokens: ['perplexity-extension', 'perplexity_extension'] },
    { id: 'monica', flag: 'monica_extension', globals: ['monica', '__monica', '__monicaExtension'], tokens: ['monica-extension', 'monica_extension', 'monica-ai'] },
    { id: 'jasper', flag: 'jasper_extension', globals: ['jasper', '__jasper', '__jasperExtension'], tokens: ['jasper-extension', 'jasper_extension'] },
    { id: 'writesonic', flag: 'writesonic_extension', globals: ['writesonic', '__writesonic', '__writesonicExtension'], tokens: ['writesonic-extension', 'writesonic_extension'] },
    { id: 'merlin', flag: 'merlin_extension', globals: ['merlin', '__merlin', '__merlinExtension'], tokens: ['merlin-extension', 'merlin_extension', 'merlin-ai'] },
    { id: 'sider', flag: 'sider_extension', globals: ['sider', '__sider', '__siderExtension'], tokens: ['sider-extension', 'sider_extension', 'sider-ai'] },
    { id: 'maxai', flag: 'maxai_extension', globals: ['maxai', '__maxai', '__maxaiExtension'], tokens: ['maxai-extension', 'maxai_extension', 'max-ai-extension'] }
  ];

  var AI_AGENT_DEFINITIONS = [
    { name: 'browser-use', globals: ['__browser_use', 'browserUse', '__browserUse'], attributes: ['data-browser-use', 'data-browser-use-agent'], tokens: ['browser-use', 'browser_use', 'browseruse'] },
    { name: 'ChatGPT Codex', globals: ['__codex', '__chatgpt_codex', '__chatgptCodex'], attributes: ['data-chatgpt-codex', 'data-codex-agent', 'data-codex'], tokens: ['chatgpt-codex', 'codex-agent'] },
    { name: 'Kimi', globals: ['__kimi_agent', '__kimiAgent', 'kimiAgent'], attributes: ['data-kimi-agent', 'data-kimi-automation'], tokens: ['kimi-agent', 'kimi_agent'] },
    { name: 'Manus', globals: ['__manus', 'manusAgent', '__manus_agent'], attributes: ['data-manus', 'data-manus-agent'], tokens: ['manus-agent', 'manus_agent'] },
    { name: 'Nanobrowser', globals: ['__nanobrowser', '__nano_browser'], attributes: ['data-nanobrowser', 'data-nano-browser'], tokens: ['nanobrowser', 'nano-browser'] },
    { name: "Perplexity Comet's agent", globals: ['__cometAgent', '__perplexity_comet_agent', '__comet_agent'], attributes: ['data-comet-agent', 'data-perplexity-comet-agent'], tokens: ['comet-agent', 'comet_agent'] },
    { name: 'Skyvern', globals: ['__skyvern', '__skyvernAgent'], attributes: ['data-skyvern', 'data-skyvern-agent'], tokens: ['skyvern'] },
    { name: 'Stagehand', globals: ['__stagehand', '__stagehandAgent'], attributes: ['data-stagehand', 'data-stagehand-agent'], tokens: ['stagehand'] },
    { name: 'Thunderbit', globals: ['__thunderbit', '__thunderbitAgent'], attributes: ['data-thunderbit-agent', 'data-thunderbit-automation'], tokens: ['thunderbit-agent', 'thunderbit_agent'] },
    { name: 'older Claude in Chrome', globals: ['__claudeChrome', '__claude_in_chrome', '__claudeChromeAgent'], attributes: ['data-claude-chrome', 'data-claude-in-chrome'], tokens: ['claude-in-chrome', 'claude-chrome-agent'] }
  ];

  var NO_POINT_AI_TOOLS = [
    { name: 'Google Antigravity', globals: ['__antigravity', 'antigravity'], attributes: ['data-antigravity'] },
    { name: 'Cursor built-in browser', globals: ['__cursorBrowser', '__cursor_browser'], attributes: ['data-cursor-browser'] }
  ];

  var immediateFlags = {};
  var behaviorFlags = {};
  var phase1Sent = false;
  var phase2Sent = false;
  var clearanceRequested = false;
  var behavioralRunning = false;
  var signals = {
    userAgent: '',
    browserType: 'unavailable',
    automation: [],
    headless: [],
    fingerprints: {},
    behavior: {},
    aiBrowserPlugins: { plugins: [], observations: {} },
    observations: {}
  };
  var ua = '';
  try { ua = navigator.userAgent || ''; } catch (e) {}
  signals.userAgent = ua.slice(0, 300);

  function addFlag(map, flag) {
    if (Object.prototype.hasOwnProperty.call(WEIGHTS, flag)) map[flag] = true;
  }

  function flagList(map) {
    var list = [];
    for (var key in map) {
      if (Object.prototype.hasOwnProperty.call(map, key) && map[key]) list.push(key);
    }
    return list;
  }

  function mergedFlagList() {
    var merged = {};
    var list = flagList(immediateFlags).concat(flagList(behaviorFlags));
    for (var i = 0; i < list.length; i++) merged[list[i]] = true;
    return flagList(merged);
  }

  function scoreFlags(flags) {
    var strong = 0;
    var weak = 0;
    for (var i = 0; i < flags.length; i++) {
      var weight = WEIGHTS[flags[i]] || 0;
      if (WEAK_FLAGS[flags[i]]) weak += weight;
      else strong += weight;
    }
    return Math.min(100, strong + (strong > 0 ? weak : 0));
  }

  function now() {
    try { return performance.now(); } catch (e) { return Date.now(); }
  }

  function pagePath() {
    try { return window.location.pathname || '/'; } catch (e) { return '/'; }
  }

  function isMobile() {
    try {
      if (navigator.userAgentData && navigator.userAgentData.mobile === true) return true;
    } catch (e) {}
    return /Mobile|Android|iPhone|iPad|iPod/i.test(ua);
  }

  function hashString(text) {
    var hash = 0x811c9dc5;
    for (var i = 0; i < text.length; i++) {
      hash ^= text.charCodeAt(i);
      hash = (hash + ((hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) +
        (hash << 24))) >>> 0;
    }
    return ('00000000' + hash.toString(16)).slice(-8);
  }

  // ---- Session and transport -------------------------------------------------

  function createSessionId() {
    var bytes = [];
    var i;
    try {
      var buffer = new Uint8Array(16);
      if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(buffer);
      else for (i = 0; i < 16; i++) buffer[i] = Math.floor(Math.random() * 256);
      for (i = 0; i < 16; i++) bytes.push(buffer[i]);
    } catch (e) {
      for (i = 0; i < 16; i++) bytes.push(Math.floor(Math.random() * 256));
    }
    var out = 'k';
    for (i = 0; i < bytes.length; i++) out += ('0' + bytes[i].toString(16)).slice(-2);
    return out;
  }

  var sessionId = createSessionId();
  var heartbeatSent = false;
  try {
    var storedSession = window.sessionStorage.getItem(SESSION_KEY);
    if (storedSession) sessionId = storedSession;
    else window.sessionStorage.setItem(SESSION_KEY, sessionId);
    heartbeatSent = window.sessionStorage.getItem(HEARTBEAT_KEY) === '1';
  } catch (e) {}

  function postJson(url, payload) {
    try {
      var body = JSON.stringify(payload);
      if (typeof window.fetch === 'function') {
        window.fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: body,
          credentials: 'omit',
          keepalive: true
        })['catch'](function () {});
      } else if (typeof navigator.sendBeacon === 'function') {
        navigator.sendBeacon(url, new Blob([body], { type: 'application/json' }));
      }
    } catch (e) {}
  }

  function referralPayload() {
    var out = {};
    try {
      if (document.referrer) {
        var ref = new URL(document.referrer);
        if (ref.hostname && ref.hostname !== window.location.hostname) {
          out.referrerOrigin = ref.origin.slice(0, 256);
        }
      }
    } catch (e) {}
    try {
      var params = new URLSearchParams(window.location.search || '');
      var tags = [];
      var keys = ['utm_source', 'ref', 'utm_medium'];
      for (var k = 0; k < keys.length; k++) {
        var values = params.getAll(keys[k]);
        for (var v = 0; v < values.length; v++) {
          tags.push(encodeURIComponent(keys[k]) + '=' + encodeURIComponent(values[v]));
        }
      }
      var landing = window.location.pathname || '/';
      if (tags.length) landing += '?' + tags.join('&');
      out.landingPath = landing.slice(0, 512);
    } catch (e) {
      out.landingPath = pagePath();
    }
    return out;
  }

  function sendHeartbeat() {
    if (heartbeatSent) return;
    heartbeatSent = true;
    try { window.sessionStorage.setItem(HEARTBEAT_KEY, '1'); } catch (e) {}
    var payload = { sessionId: sessionId, page: pagePath() };
    var referral = referralPayload();
    if (referral.referrerOrigin) payload.referrerOrigin = referral.referrerOrigin;
    if (referral.landingPath) payload.landingPath = referral.landingPath;
    postJson(HEARTBEAT_ENDPOINT, payload);
  }

  function sendDetection(phase, flags) {
    var payload = {
      sessionId: sessionId,
      phase: phase,
      page: pagePath(),
      flags: flags,
      signals: signals
    };
    var referral = referralPayload();
    if (referral.referrerOrigin) payload.referrerOrigin = referral.referrerOrigin;
    if (referral.landingPath) payload.landingPath = referral.landingPath;
    postJson(DETECT_ENDPOINT, payload);
  }

  function requestClearance(flags) {
    if (clearanceRequested) return;
    clearanceRequested = true;
    try {
      if (typeof window.fetch !== 'function') return;
      window.fetch(CLEARANCE_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: sessionId, flags: flags }),
        credentials: 'same-origin',
        keepalive: true
      })['catch'](function () {});
    } catch (e) {}
  }

  // ---- Immediate checks (phase 1) -------------------------------------------

  function isDesktopChromeUa() {
    return /Chrome\/\d/.test(ua) && !/Edg\//.test(ua) && !/OPR\//.test(ua) &&
      !/Mobile|Android|iPhone|iPad|iPod/i.test(ua);
  }

  function collectAutomation() {
    var found = [];
    var framework = false;
    try {
      if (navigator.webdriver === true) {
        addFlag(immediateFlags, 'webdriver');
        found.push('navigator.webdriver');
      }
    } catch (e) {}
    try {
      if (window.__puppeteer || window.__pw_manual || window.__playwright || window.Playwright ||
          window.__webdriver_evaluate || window.__selenium_evaluate ||
          window.__fxdriver_evaluate || window.__driver_unwrapped ||
          window.__cypress || window.Cypress || window.__testcafe || window.__nightmare ||
          typeof window.callPhantom === 'function' || typeof window._phantom === 'function') {
        framework = true;
        found.push('automation global');
      }
    } catch (e) {}
    try {
      for (var key in window) {
        if (key.indexOf('pptr_') === 0) {
          framework = true;
          found.push('pptr global');
          break;
        }
      }
    } catch (e) {}
    try {
      if (/Playwright/i.test(ua)) {
        framework = true;
        found.push('Playwright user agent');
      }
    } catch (e) {}
    if (framework) addFlag(immediateFlags, 'automation_framework');
    if (found.length) signals.automation = found.slice(0, 8);
  }

  function collectHeadless() {
    var found = [];
    if (/HeadlessChrome/i.test(ua)) found.push('HeadlessChrome user agent');
    if (/PhantomJS/i.test(ua)) found.push('PhantomJS user agent');
    try {
      if (/Firefox\//.test(ua) && typeof window.mozInnerScreenX === 'undefined' &&
          typeof window.mozInnerScreenY === 'undefined') {
        found.push('Firefox without mozInnerScreenX/Y');
      }
    } catch (e) {}
    var vendor = '';
    try { vendor = navigator.vendor || ''; } catch (e) {}
    if (/Headless/i.test(ua) && vendor === '') found.push('Headless user agent with empty vendor');
    if (found.length) {
      addFlag(immediateFlags, 'headless');
      signals.headless = found.slice(0, 8);
    }
  }

  function collectCdp() {
    var found = false;
    try {
      var targets = [window, document];
      for (var t = 0; t < targets.length && !found; t++) {
        var keys = [];
        try { keys = Object.getOwnPropertyNames(targets[t]); } catch (e) {}
        for (var i = 0; i < keys.length; i++) {
          var key = keys[i];
          if (key.indexOf('cdc_') === 0 || key.indexOf('$cdc_') === 0 ||
              key === '__cdp_binding__' || key === '__chromium_protocol__') {
            found = true;
            break;
          }
        }
      }
    } catch (e) {}
    if (found) addFlag(immediateFlags, 'cdp_artifact');
  }

  function checkChromeObject() {
    if (!isDesktopChromeUa()) return;
    try {
      var chromeObject = window.chrome;
      if (!chromeObject || typeof chromeObject !== 'object') {
        addFlag(immediateFlags, 'chrome_missing_object');
      }
      if (!chromeObject || !chromeObject.app) addFlag(immediateFlags, 'chrome_missing_app');
      if (!chromeObject || !(chromeObject.loadTimes || chromeObject.csi)) {
        addFlag(immediateFlags, 'chrome_missing_loadtimes');
      }
    } catch (e) {}
  }

  function checkPermissions(done) {
    var finished = false;
    function finish() {
      if (finished) return;
      finished = true;
      done();
    }
    try {
      if (!navigator.permissions || typeof navigator.permissions.query !== 'function') {
        finish();
        return;
      }
      var notificationState = null;
      try {
        if (typeof Notification !== 'undefined' && Notification.permission) {
          notificationState = Notification.permission;
        }
      } catch (e) {}
      var timer = setTimeout(finish, 1000);
      navigator.permissions.query({ name: 'notifications' }).then(function (status) {
        try {
          if (status && status.state) {
            signals.observations.notificationsPermission = status.state;
            if (notificationState && notificationState !== status.state) {
              addFlag(immediateFlags, 'permission_inconsistency');
            }
          }
        } catch (e) {}
        clearTimeout(timer);
        finish();
      })['catch'](function () {
        clearTimeout(timer);
        finish();
      });
    } catch (e) {
      finish();
    }
  }

  function collectIframe() {
    var frame = null;
    try {
      frame = document.createElement('iframe');
      frame.style.display = 'none';
      (document.body || document.documentElement).appendChild(frame);
      var win = frame.contentWindow;
      if (!win) return;
      try {
        var topDriver = false;
        try { topDriver = navigator.webdriver === true; } catch (e) {}
        var frameDriver = false;
        try { frameDriver = win.navigator && win.navigator.webdriver === true; } catch (e) {}
        if (frameDriver && !topDriver) addFlag(immediateFlags, 'iframe_webdriver_true');
        if (isDesktopChromeUa()) {
          if (!win.chrome) addFlag(immediateFlags, 'iframe_no_chrome');
        }
        var mismatch = false;
        if (frameDriver !== topDriver && !(frameDriver && !topDriver)) mismatch = true;
        try {
          if (!isMobile() && navigator.plugins && win.navigator && win.navigator.plugins &&
              navigator.plugins.length !== win.navigator.plugins.length) {
            mismatch = true;
          }
        } catch (e) {}
        if (mismatch) addFlag(immediateFlags, 'iframe_other_mismatch');
      } catch (e) {}
    } catch (e) {
    } finally {
      try {
        if (frame && frame.parentNode) frame.parentNode.removeChild(frame);
      } catch (e) {}
    }
  }

  function collectExtensions() {
    var found = {};
    var scannedNodes = 0;
    var shadowRoots = 0;
    var globalHits = [];
    var labels = [];
    function nodeLabel(node) {
      var label = '';
      try {
        label = ((node.id || '') + ' ' +
          (typeof node.className === 'string' ? node.className : '') + ' ' +
          (node.tagName || '') + ' ' +
          (node.getAttribute('data-testid') || '') + ' ' +
          (node.getAttribute('data-extension') || '') + ' ' +
          (node.getAttribute('data-ai-context') || '') + ' ' +
          (node.getAttribute('data-ai-extension') || '')).toLowerCase();
      } catch (e) {}
      return label;
    }
    function scanNode(node, depth) {
      if (!node || scannedNodes >= 800) return;
      scannedNodes++;
      var label = nodeLabel(node);
      if (label) labels.push(label);
      try {
        if (node.shadowRoot && depth < 3) {
          shadowRoots++;
          var shadowNodes = node.shadowRoot.querySelectorAll ?
            node.shadowRoot.querySelectorAll('*') : [];
          var shadowLimit = Math.min(shadowNodes.length, 200);
          for (var s = 0; s < shadowLimit; s++) scanNode(shadowNodes[s], depth + 1);
        }
      } catch (e) {}
      try {
        if (node.children) {
          var childLimit = Math.min(node.children.length, 80);
          for (var c = 0; c < childLimit && scannedNodes < 800; c++) {
            scanNode(node.children[c], depth + 1);
          }
        }
      } catch (e) {}
    }
    try {
      var nodes = document.querySelectorAll(
        '[id], [class], [data-testid], [data-extension], [data-ai-context], [data-ai-extension], [data-ai-context-menu]');
      var limit = Math.min(nodes.length, 400);
      for (var i = 0; i < limit && scannedNodes < 800; i++) scanNode(nodes[i], 0);
      if (document.documentElement) scanNode(document.documentElement, 0);
    } catch (e) {}
    for (var p = 0; p < AI_PLUGIN_DEFINITIONS.length; p++) {
      var def = AI_PLUGIN_DEFINITIONS[p];
      var hit = false;
      for (var g = 0; g < def.globals.length && !hit; g++) {
        try {
          if (typeof window[def.globals[g]] !== 'undefined') {
            hit = true;
            globalHits.push(def.globals[g]);
          }
        } catch (e) {}
      }
      if (!hit) {
        for (var l = 0; l < labels.length && !hit; l++) {
          for (var t = 0; t < def.tokens.length; t++) {
            if (labels[l].indexOf(def.tokens[t]) !== -1) { hit = true; break; }
          }
        }
      }
      try {
        var rootAttrs = document.documentElement && document.documentElement.attributes;
        if (!hit && rootAttrs) {
          for (var a = 0; a < rootAttrs.length; a++) {
            var attrName = (rootAttrs[a].name || '').toLowerCase();
            if (attrName.indexOf(def.id) !== -1 && attrName.indexOf('data-') === 0) hit = true;
          }
        }
      } catch (e) {}
      if (hit) {
        found[def.id] = true;
        addFlag(immediateFlags, def.flag);
      }
    }
    var contextMenu = false;
    try {
      if (window.__aiContextMenu || document.querySelector(
          '[data-ai-context-menu], [class*="ai-context-menu"], [id*="ai-context-menu"]')) {
        contextMenu = true;
        addFlag(immediateFlags, 'ai_context_menu');
      }
    } catch (e) {}
    var thunderbit = false;
    try {
      if (typeof window.thunderbit !== 'undefined' || typeof window.__thunderbit !== 'undefined') {
        thunderbit = true;
      } else {
        for (var l2 = 0; l2 < labels.length && !thunderbit; l2++) {
          if (labels[l2].indexOf('thunderbit') !== -1) thunderbit = true;
        }
      }
    } catch (e) {}
    if (thunderbit) addFlag(immediateFlags, 'generic_ai_extension');
    if (contextMenu) addFlag(immediateFlags, 'generic_ai_extension');
    var modifiedObserver = false;
    try {
      if (typeof window.MutationObserver === 'function') {
        var source = Function.prototype.toString.call(window.MutationObserver);
        if (source.indexOf('[native code]') === -1) {
          modifiedObserver = true;
          addFlag(immediateFlags, 'modified_mutation_observer');
        }
      }
    } catch (e) {}
    var pluginIds = [];
    for (var key in found) {
      if (Object.prototype.hasOwnProperty.call(found, key) && found[key]) pluginIds.push(key);
    }
    signals.aiBrowserPlugins = {
      plugins: pluginIds,
      observations: {
        wrapped_fetch: false,
        wrapped_xhr: false,
        modified_mutation_observer: modifiedObserver,
        ai_context_menu: contextMenu,
        scannedNodes: scannedNodes,
        shadowRoots: shadowRoots,
        globals: globalHits.slice(0, 12)
      }
    };
    signals.observations.pluginGlobals = globalHits.slice(0, 12);
  }

  function observeWrappedApis() {
    var wrappedFetch = false;
    var wrappedXhr = false;
    try {
      if (typeof window.fetch === 'function') {
        wrappedFetch = Function.prototype.toString.call(window.fetch)
          .indexOf('[native code]') === -1;
      }
    } catch (e) {}
    try {
      if (window.XMLHttpRequest && XMLHttpRequest.prototype &&
          XMLHttpRequest.prototype.open) {
        wrappedXhr = Function.prototype.toString
          .call(XMLHttpRequest.prototype.open).indexOf('[native code]') === -1;
      }
    } catch (e) {}
    signals.observations.fetchWrapped = wrappedFetch;
    signals.observations.xhrWrapped = wrappedXhr;
    if (!signals.aiBrowserPlugins || !signals.aiBrowserPlugins.observations) {
      signals.aiBrowserPlugins = { plugins: [], observations: {} };
    }
    signals.aiBrowserPlugins.observations.wrapped_fetch = wrappedFetch;
    signals.aiBrowserPlugins.observations.wrapped_xhr = wrappedXhr;
    if (wrappedFetch) addFlag(immediateFlags, 'wrapped_fetch');
    if (wrappedXhr) addFlag(immediateFlags, 'wrapped_xhr');
  }

  function collectAgentMarks() {
    var markerText = [];
    try {
      var root = document.documentElement;
      if (root) {
        var rootAttrs = root.attributes || [];
        for (var a = 0; a < rootAttrs.length; a++) {
          var attrName = (rootAttrs[a].name || '').toLowerCase();
          if (attrName.indexOf('data-') === 0) {
            markerText.push(attrName + '=' + (rootAttrs[a].value || '').toLowerCase());
          }
        }
      }
      var selectorParts = [];
      for (var d = 0; d < AI_AGENT_DEFINITIONS.length; d++) {
        for (var at = 0; at < AI_AGENT_DEFINITIONS[d].attributes.length; at++) {
          selectorParts.push('[' + AI_AGENT_DEFINITIONS[d].attributes[at] + ']');
        }
      }
      for (var nd = 0; nd < NO_POINT_AI_TOOLS.length; nd++) {
        for (var na = 0; na < NO_POINT_AI_TOOLS[nd].attributes.length; na++) {
          selectorParts.push('[' + NO_POINT_AI_TOOLS[nd].attributes[na] + ']');
        }
      }
      selectorParts.push('[data-ai-agent]', '[data-automation-agent]', '[data-agent-name]');
      var marked = document.querySelectorAll(selectorParts.join(','));
      var limit = Math.min(marked.length, 100);
      for (var m = 0; m < limit; m++) {
        var node = marked[m];
        var attrs = node.attributes || [];
        for (var x = 0; x < attrs.length; x++) {
          markerText.push((attrs[x].name || '').toLowerCase() + '=' +
            (attrs[x].value || '').toLowerCase());
        }
      }
    } catch (e) {}
    var joined = markerText.join(' ');
    var foundAgents = [];
    for (var i = 0; i < AI_AGENT_DEFINITIONS.length; i++) {
      var def = AI_AGENT_DEFINITIONS[i];
      var hit = false;
      for (var g = 0; g < def.globals.length && !hit; g++) {
        try {
          if (typeof window[def.globals[g]] !== 'undefined') hit = true;
        } catch (e) {}
      }
      try {
        for (var a2 = 0; a2 < def.attributes.length && !hit; a2++) {
          if (document.querySelector('[' + def.attributes[a2] + ']')) hit = true;
        }
      } catch (e) {}
      if (!hit) {
        for (var t = 0; t < def.tokens.length && !hit; t++) {
          if (joined.indexOf(def.tokens[t]) !== -1) hit = true;
        }
      }
      if (hit) foundAgents.push(def.name);
    }
    if (foundAgents.length) {
      signals.automationAgent = foundAgents[0];
      signals.observations.agentMarks = foundAgents.slice(0, 8);
      addFlag(immediateFlags, 'automation_framework');
    }
    var noPoint = [];
    for (var n = 0; n < NO_POINT_AI_TOOLS.length; n++) {
      var tool = NO_POINT_AI_TOOLS[n];
      var present = false;
      for (var ng = 0; ng < tool.globals.length && !present; ng++) {
        try {
          if (typeof window[tool.globals[ng]] !== 'undefined') present = true;
        } catch (e) {}
      }
      try {
        for (var nattr = 0; nattr < tool.attributes.length && !present; nattr++) {
          if (document.querySelector('[' + tool.attributes[nattr] + ']')) present = true;
        }
      } catch (e) {}
      if (present) noPoint.push(tool.name);
    }
    if (noPoint.length) signals.observations.noPointTools = noPoint.slice(0, 8);
  }

  function observeBrowserType() {
    try {
      var type = 'unavailable';
      if (/Edg\//.test(ua)) type = window.chrome ? 'consistent' : 'mismatch';
      else if (/OPR\//.test(ua)) type = window.opr ? 'consistent' : 'mismatch';
      else if (/Firefox\//.test(ua)) {
        type = (typeof window.mozInnerScreenX !== 'undefined' ||
          typeof window.InstallTrigger !== 'undefined') ? 'consistent' : 'mismatch';
      } else if (/Chrome\//.test(ua) && !/CriOS/.test(ua)) {
        type = window.chrome ? 'consistent' : 'mismatch';
      } else if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) {
        type = (navigator.vendor && navigator.vendor.indexOf('Apple') !== -1)
          ? 'consistent' : 'mismatch';
      }
      signals.browserType = type;
    } catch (e) {
      signals.browserType = 'unavailable';
    }
  }

  function checkHoneypots(target) {
    try {
      var inputs = document.querySelectorAll('input');
      for (var i = 0; i < inputs.length; i++) {
        var input = inputs[i];
        var hidden = false;
        try {
          var style = (input.getAttribute('style') || '').toLowerCase();
          hidden = /display\s*:\s*none/.test(style) || /visibility\s*:\s*hidden/.test(style) ||
            (typeof input.className === 'string' && /honeypot/i.test(input.className));
        } catch (e) {}
        if (!hidden) continue;
        var value = '';
        try { value = input.value || ''; } catch (e) {}
        if (value) {
          addFlag(target, 'honeypot');
          signals.honeypotValue = String(value).slice(0, 200);
        }
      }
    } catch (e) {}
  }

  // ---- Behavioral collectors (phase 2) --------------------------------------

  var behavior = {
    mouseMoves: [],
    clicks: [],
    scrolls: [],
    keyCount: 0,
    lastMoveTime: null,
    lastActivationKeyTime: null,
    syntheticMouse: false,
    syntheticClicks: 0,
    extensionClicks: 0,
    totalClicks: 0,
    trustedClicks: 0,
    ghostClicks: 0,
    instantClicks: 0,
    noPreMovementClicks: 0,
    ghostReported: false
  };

  var formState = {
    fields: {},
    order: [],
    domManipulations: 0,
    keydowns: 0,
    keyups: 0,
    inputEvents: 0,
    fieldCounter: 0
  };

  function onMouseMove(event) {
    try {
      if (event.isTrusted === false) behavior.syntheticMouse = true;
      if (behavior.mouseMoves.length < MAX_SAMPLES) {
        behavior.mouseMoves.push({ x: event.clientX, y: event.clientY, t: now() });
      }
      behavior.lastMoveTime = now();
    } catch (e) {}
  }

  function onKeyDown(event) {
    try {
      behavior.keyCount++;
      if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
        behavior.lastActivationKeyTime = now();
      }
    } catch (e) {}
  }

  function clickAnalysisSummary() {
    var total = behavior.trustedClicks || 0;
    var ghost = behavior.ghostClicks || 0;
    return {
      ghostClicks: ghost,
      ghostClickRatio: total > 0 ? Math.round((ghost / total) * 100) / 100 : 0,
      instantClicks: behavior.instantClicks || 0,
      noPreMovement: behavior.noPreMovementClicks || 0
    };
  }

  function onClick(event) {
    try {
      behavior.totalClicks++;
      var stack = '';
      try { stack = (new Error()).stack || ''; } catch (e) {}
      if (/chrome-extension:\/\/|moz-extension:\/\/|safari-web-extension:\/\//.test(stack)) {
        behavior.extensionClicks++;
      }
      if (event.isTrusted === false) {
        var recentKey = behavior.lastActivationKeyTime !== null &&
          (now() - behavior.lastActivationKeyTime) < 100;
        if (!recentKey) behavior.syntheticClicks++;
        return;
      }
      if (event.detail === 0 || isMobile()) return;
      var clickTime = now();
      var moves = behavior.mouseMoves;
      var nearInWindow = false;
      var nearEver = false;
      for (var m = moves.length - 1; m >= 0; m--) {
        var mv = moves[m];
        if (mv.t > clickTime) continue;
        var dx = mv.x - event.clientX;
        var dy = mv.y - event.clientY;
        if (dx * dx + dy * dy > 10000) continue;
        nearEver = true;
        if (clickTime - mv.t <= 2000) nearInWindow = true;
      }
      var click = {
        x: event.clientX,
        y: event.clientY,
        t: clickTime,
        lastMove: behavior.lastMoveTime,
        movesBefore: moves.length,
        ghost: !nearInWindow,
        instant: behavior.lastMoveTime !== null &&
          (clickTime - behavior.lastMoveTime) < 5,
        noPreMovement: !nearEver
      };
      behavior.trustedClicks++;
      if (click.ghost) behavior.ghostClicks++;
      if (click.instant) behavior.instantClicks++;
      if (click.noPreMovement) behavior.noPreMovementClicks++;
      if (behavior.clicks.length < MAX_SAMPLES) behavior.clicks.push(click);
      if (click.ghost) {
        addFlag(behaviorFlags, 'ghost_clicks');
        if (behavior.ghostClicks >= 2 && !behavior.ghostReported) {
          behavior.ghostReported = true;
          if (behavior.noPreMovementClicks > 0) {
            addFlag(behaviorFlags, 'clicks_no_pre_movement');
          }
          if (behavior.instantClicks > 0) addFlag(behaviorFlags, 'instant_clicks');
          signals.behavior.clickAnalysis = clickAnalysisSummary();
          sendDetection('behavioral', mergedFlagList());
        }
      }
      if (click.instant) addFlag(behaviorFlags, 'instant_clicks');
      if (click.noPreMovement) addFlag(behaviorFlags, 'clicks_no_pre_movement');
    } catch (e) {}
  }

  function onScroll() {
    try {
      var offset = window.pageYOffset ||
        (document.documentElement && document.documentElement.scrollTop) || 0;
      if (behavior.scrolls.length < MAX_SAMPLES) {
        behavior.scrolls.push({ y: offset, t: now() });
      }
    } catch (e) {}
  }

  function analyzeMouse(mobile) {
    var moves = behavior.mouseMoves;
    if (mobile) return;
    if (moves.length < 5) {
      addFlag(behaviorFlags, 'mouse_low_count');
      return;
    }
    var collinear = 0;
    var directionPairs = 0;
    var prevAngle = null;
    var instant = 0;
    var intervals = 0;
    var gridAligned = 0;
    var gridSamples = 0;
    var speeds = [];
    for (var i = 1; i < moves.length; i++) {
      var dx = moves[i].x - moves[i - 1].x;
      var dy = moves[i].y - moves[i - 1].y;
      var dt = moves[i].t - moves[i - 1].t;
      if (dx === 0 && dy === 0) continue;
      gridSamples++;
      if (Math.floor(moves[i].x) === moves[i].x && Math.floor(moves[i].y) === moves[i].y &&
          moves[i].x % 10 === 0 && moves[i].y % 10 === 0) {
        gridAligned++;
      }
      if (dt >= 0) {
        intervals++;
        if (dt < 1) instant++;
        if (dt > 0) speeds.push(Math.sqrt(dx * dx + dy * dy) / dt);
      }
      var angle = Math.atan2(dy, dx);
      if (prevAngle !== null) {
        directionPairs++;
        var diff = Math.abs(angle - prevAngle);
        if (diff > Math.PI) diff = 2 * Math.PI - diff;
        if (diff < 0.035) collinear++;
      }
      prevAngle = angle;
    }
    if (gridSamples >= 5 && gridAligned / gridSamples >= 0.8) {
      addFlag(behaviorFlags, 'mouse_grid_aligned');
    }
    if (intervals >= 4 && instant / intervals > 0.3) {
      addFlag(behaviorFlags, 'mouse_instant_movements');
    }
    if (directionPairs >= 4 && collinear / directionPairs >= 0.85) {
      addFlag(behaviorFlags, 'mouse_linear_path');
    }
    if (speeds.length >= 4) {
      var mean = 0;
      for (var s = 0; s < speeds.length; s++) mean += speeds[s];
      mean /= speeds.length;
      if (mean > 0) {
        var variance = 0;
        for (var v = 0; v < speeds.length; v++) {
          variance += (speeds[v] - mean) * (speeds[v] - mean);
        }
        variance /= speeds.length;
        if (Math.sqrt(variance) / mean < 0.05) {
          addFlag(behaviorFlags, 'mouse_constant_velocity');
        }
      }
    }
  }

  function analyzeClicks(mobile) {
    if (!mobile) {
      if (behavior.ghostClicks > 0) addFlag(behaviorFlags, 'ghost_clicks');
      if (behavior.instantClicks > 0) addFlag(behaviorFlags, 'instant_clicks');
      if (behavior.noPreMovementClicks > 0) {
        addFlag(behaviorFlags, 'clicks_no_pre_movement');
      }
    }
    signals.behavior.clickAnalysis = clickAnalysisSummary();
    if (behavior.syntheticMouse) addFlag(behaviorFlags, 'synthetic_mouse_move');
    if (behavior.syntheticClicks > 0) addFlag(behaviorFlags, 'synthetic_click');
  }

  // ---- Form analyzer --------------------------------------------------------

  function editableField(target) {
    if (!target || !target.tagName) return null;
    var tag = target.tagName.toLowerCase();
    if (tag === 'input') {
      var type = (target.type || 'text').toLowerCase();
      if (type === 'hidden' || type === 'password' || type === 'checkbox' ||
          type === 'radio' || type === 'submit' || type === 'button' ||
          type === 'file' || type === 'image' || type === 'reset') return null;
      return target;
    }
    if (tag === 'textarea' || tag === 'select') return target;
    try {
      if (target.isContentEditable || target.getAttribute('contenteditable') === 'true' ||
          target.getAttribute('contenteditable') === '') return target;
    } catch (e) {}
    return null;
  }

  function fieldIdentifier(element) {
    var id = '';
    try {
      id = element.id || element.getAttribute('name') ||
        element.getAttribute('aria-label') || element.getAttribute('placeholder') || '';
    } catch (e) {}
    if (!id) {
      if (!element.__klyroFormIndex) {
        element.__klyroFormIndex = 'field-' + (++formState.fieldCounter);
      }
      id = element.__klyroFormIndex;
    }
    return String(id).slice(0, 80);
  }

  function ensureField(element) {
    if (!element) return null;
    var key = fieldIdentifier(element);
    if (!formState.fields[key]) {
      formState.fields[key] = {
        id: key,
        element: element,
        keydowns: 0,
        keyups: 0,
        inputs: 0
      };
      formState.order.push(key);
    }
    return formState.fields[key];
  }

  function fieldContentLength(element) {
    if (!element) return 0;
    try {
      if (element.isContentEditable || element.getAttribute('contenteditable') === 'true' ||
          element.getAttribute('contenteditable') === '') {
        return (element.textContent || '').length;
      }
      return String(element.value || '').length;
    } catch (e) {
      return 0;
    }
  }

  function scanFormFields() {
    try {
      var nodes = document.querySelectorAll(
        'input, textarea, select, [contenteditable=""], [contenteditable="true"]');
      var limit = Math.min(nodes.length, 80);
      for (var i = 0; i < limit; i++) {
        if (editableField(nodes[i])) ensureField(nodes[i]);
      }
    } catch (e) {}
  }

  function onFormKeyDown(event) {
    try {
      formState.keydowns++;
      var field = editableField(event.target);
      if (field) ensureField(field).keydowns++;
    } catch (e) {}
  }

  function onFormKeyUp(event) {
    try {
      formState.keyups++;
      var field = editableField(event.target);
      if (field) ensureField(field).keyups++;
    } catch (e) {}
  }

  function onFormInput(event) {
    try {
      formState.inputEvents++;
      var field = editableField(event.target);
      if (field) ensureField(field).inputs++;
    } catch (e) {}
  }

  function startFormAnalyzer() {
    try {
      scanFormFields();
      document.addEventListener('keydown', onFormKeyDown, true);
      document.addEventListener('keyup', onFormKeyUp, true);
      document.addEventListener('input', onFormInput, true);
      if (typeof window.MutationObserver === 'function') {
        var observer = new window.MutationObserver(function (mutations) {
          for (var i = 0; i < mutations.length; i++) {
            var relevant = false;
            try {
              var target = mutations[i].target;
              var el = target && target.nodeType === 1 ? target :
                (target && target.parentElement);
              if (el) {
                var tag = (el.tagName || '').toLowerCase();
                if (tag === 'form' || tag === 'input' || tag === 'textarea' ||
                    tag === 'select' || tag === 'label' || tag === 'fieldset') {
                  relevant = true;
                } else if (el.closest && el.closest('form')) {
                  relevant = true;
                }
              }
            } catch (e) {}
            if (relevant) formState.domManipulations++;
          }
        });
        var root = document.documentElement || document.body;
        if (root) {
          observer.observe(root, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ['value', 'disabled', 'readonly', 'type']
          });
        }
      }
    } catch (e) {}
  }

  function analyzeForm() {
    scanFormFields();
    var filled = 0;
    var suspicious = [];
    var domRatio = formState.keydowns > 0 ?
      formState.domManipulations / formState.keydowns :
      (formState.domManipulations > 0 ? 999 : 0);
    var highDom = formState.domManipulations >= 10 && domRatio >= 5;
    var keyRatio = formState.keyups > 0 ?
      formState.keydowns / formState.keyups : (formState.keydowns > 0 ? formState.keydowns : 0);
    var abnormalKeys = formState.keydowns > 0 &&
      (formState.keyups === 0 || keyRatio > 1.5 || keyRatio < 0.67);
    for (var i = 0; i < formState.order.length && suspicious.length < 60; i++) {
      var field = formState.fields[formState.order[i]];
      if (!field) continue;
      var length = fieldContentLength(field.element);
      if (length <= 0) continue;
      filled++;
      if (field.keydowns === 0) {
        suspicious.push({
          id: field.id, reason: 'content_without_keyboard',
          contentLength: length, confidence: 0.9
        });
      }
      if (highDom) {
        suspicious.push({
          id: field.id, reason: 'high_dom_manipulation_ratio',
          contentLength: length, confidence: 0.75
        });
      }
      if (abnormalKeys) {
        suspicious.push({
          id: field.id, reason: 'abnormal_keydown_keyup_ratio',
          contentLength: length, confidence: 0.8
        });
      }
    }
    var formAnalysis = {
      suspiciousFields: suspicious.slice(0, 20),
      totalFields: formState.order.length,
      filledFields: filled,
      totalDomManipulations: formState.domManipulations,
      keydowns: formState.keydowns,
      keyups: formState.keyups,
      domManipulationRatio: Math.round(domRatio * 100) / 100,
      keydownKeyupRatio: Math.round(keyRatio * 100) / 100
    };
    signals.behavior.formAnalysis = formAnalysis;
    return formAnalysis;
  }

  function formAnalysisScore(formAnalysis) {
    if (!formAnalysis) return 0;
    var score = 0;
    var fields = formAnalysis.suspiciousFields || [];
    for (var i = 0; i < fields.length && i < 64; i++) {
      var reason = fields[i] && fields[i].reason;
      if (reason === 'content_without_keyboard') score += 40;
      else if (reason === 'high_dom_manipulation_ratio') score += 25;
      else if (reason === 'abnormal_keydown_keyup_ratio') score += 15;
    }
    if (Number(formAnalysis.totalDomManipulations) >= 3) score += 20;
    return Math.min(100, score);
  }

  function hasDiagnosticFlag(flags) {
    for (var i = 0; i < flags.length; i++) {
      if (flags[i] === 'wrapped_fetch' || flags[i] === 'wrapped_xhr' ||
          flags[i] === 'modified_mutation_observer' || flags[i] === 'ai_context_menu' ||
          flags[i] === 'mutation_observer_modified') return true;
    }
    return false;
  }

  function analyzeScroll(mobile) {
    if (mobile || behavior.scrolls.length < 4) return;
    var speeds = [];
    for (var i = 1; i < behavior.scrolls.length; i++) {
      var dt = behavior.scrolls[i].t - behavior.scrolls[i - 1].t;
      var dy = Math.abs(behavior.scrolls[i].y - behavior.scrolls[i - 1].y);
      if (dt > 0 && dy > 0) speeds.push(dy / dt);
    }
    if (speeds.length < 3) return;
    var mean = 0;
    for (var a = 0; a < speeds.length; a++) mean += speeds[a];
    mean /= speeds.length;
    if (mean <= 0) return;
    var variance = 0;
    for (var b = 0; b < speeds.length; b++) {
      variance += (speeds[b] - mean) * (speeds[b] - mean);
    }
    variance /= speeds.length;
    if (Math.sqrt(variance) / mean < 0.05) addFlag(behaviorFlags, 'scroll_constant_speed');
  }

  function analyzeExtensionClicks() {
    if (behavior.extensionClicks > 0) addFlag(behaviorFlags, 'extension_click');
    if (behavior.totalClicks > 0 &&
        behavior.extensionClicks / behavior.totalClicks > 0.3) {
      addFlag(behaviorFlags, 'extension_click_ratio');
    }
  }

  // ---- Fingerprints (phase 2) -----------------------------------------------

  function canvasFingerprint() {
    try {
      var canvas = document.createElement('canvas');
      canvas.width = 280;
      canvas.height = 60;
      var context = canvas.getContext('2d');
      if (!context) {
        addFlag(behaviorFlags, 'canvas_unavailable');
        return '';
      }
      context.textBaseline = 'top';
      context.font = '16px Arial';
      context.fillStyle = '#f60';
      context.fillRect(125, 1, 62, 20);
      context.fillStyle = '#069';
      context.fillText('Klyro bot check 1.0', 2, 15);
      context.fillStyle = 'rgba(102, 204, 0, 0.7)';
      context.fillText('Klyro bot check 1.0', 4, 17);
      var data = canvas.toDataURL();
      if (!data || data === 'data:,' || data.length < 100) {
        addFlag(behaviorFlags, 'canvas_blocked');
        return '';
      }
      return hashString(data);
    } catch (e) {
      return '';
    }
  }

  function webglFingerprint() {
    try {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (!gl) {
        addFlag(behaviorFlags, 'webgl_unavailable');
        return '';
      }
      var info = gl.getExtension('WEBGL_debug_renderer_info');
      var vendor = info ? String(gl.getParameter(info.UNMASKED_VENDOR_WEBGL) || '') : '';
      var renderer = info ? String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL) || '') : '';
      if (!vendor || !renderer) addFlag(behaviorFlags, 'webgl_no_unmasked');
      if (/swiftshader|llvmpipe|softpipe|software/i.test(renderer)) {
        addFlag(behaviorFlags, 'webgl_software');
      }
      var extensions = [];
      try { extensions = gl.getSupportedExtensions() || []; } catch (e) {}
      if (extensions.length < 10) addFlag(behaviorFlags, 'webgl_low_extensions');
      var parts = [vendor, renderer];
      try {
        parts.push(gl.getParameter(gl.MAX_TEXTURE_SIZE));
        parts.push(gl.getParameter(gl.MAX_RENDERBUFFER_SIZE));
        parts.push(Array.prototype.join.call(gl.getParameter(gl.MAX_VIEWPORT_DIMS), 'x'));
        parts.push(Array.prototype.join.call(gl.getParameter(gl.ALIASED_LINE_WIDTH_RANGE), 'x'));
        parts.push(gl.getParameter(gl.VERSION));
        parts.push(gl.getParameter(gl.SHADING_LANGUAGE_VERSION));
        parts.push(extensions.slice().sort().join(','));
      } catch (e) {}
      var hash = hashString(parts.join('|'));
      try {
        var lose = gl.getExtension('WEBGL_lose_context');
        if (lose) lose.loseContext();
      } catch (e) {}
      return hash;
    } catch (e) {
      return '';
    }
  }

  function audioFingerprint() {
    return new Promise(function (resolve) {
      var Offline = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      var AudioControl = window.AudioContext || window.webkitAudioContext;
      if (!Offline && !AudioControl) {
        addFlag(behaviorFlags, 'audio_unavailable');
        resolve('');
        return;
      }
      var settled = false;
      function finish(value) {
        if (settled) return;
        settled = true;
        resolve(value);
      }
      try {
        if (Offline) {
          var context = new Offline(1, 4096, 44100);
          var oscillator = context.createOscillator();
          oscillator.type = 'triangle';
          oscillator.frequency.value = 10000;
          var compressor = context.createDynamicsCompressor();
          compressor.threshold.value = -50;
          compressor.knee.value = 40;
          compressor.ratio.value = 12;
          compressor.attack.value = 0;
          compressor.release.value = 0.25;
          oscillator.connect(compressor);
          compressor.connect(context.destination);
          oscillator.start(0);
          var timer = setTimeout(function () {
            if (!isMobile()) addFlag(behaviorFlags, 'audio_timeout');
            finish('');
          }, 1500);
          context.oncomplete = function (event) {
            clearTimeout(timer);
            try {
              var data = event.renderedBuffer.getChannelData(0);
              var sum = 0;
              for (var i = 0; i < data.length; i++) sum += Math.abs(data[i]);
              if (!(sum > 0)) {
                addFlag(behaviorFlags, 'audio_zero');
                addFlag(behaviorFlags, 'audio_mocked');
                finish('');
                return;
              }
              var parts = [];
              for (var j = 0; j < data.length; j += 64) parts.push(data[j].toFixed(6));
              finish(hashString(parts.join(',')));
            } catch (e) {
              finish('');
            }
          };
          context.startRendering();
        } else {
          var audio = new AudioControl();
          var rate = audio.sampleRate;
          try { audio.close(); } catch (e) {}
          finish(hashString(String(rate)));
        }
      } catch (e) {
        addFlag(behaviorFlags, 'audio_unavailable');
        finish('');
      }
    });
  }

  function checkMessageChannel() {
    return new Promise(function (resolve) {
      var done = false;
      function finish(failed) {
        if (done) return;
        done = true;
        if (failed) addFlag(behaviorFlags, 'messagechannel_failure');
        resolve();
      }
      try {
        if (typeof MessageChannel !== 'function') {
          finish(true);
          return;
        }
        var channel = new MessageChannel();
        var timer = setTimeout(function () {
          try { channel.port1.close(); channel.port2.close(); } catch (e) {}
          finish(true);
        }, 100);
        channel.port1.onmessage = function () {
          clearTimeout(timer);
          try { channel.port1.close(); channel.port2.close(); } catch (e) {}
          finish(false);
        };
        channel.port2.postMessage('klyro');
      } catch (e) {
        finish(true);
      }
    });
  }

  function environmentFingerprint() {
    var parts = [];
    try { parts.push('platform=' + (navigator.platform || '')); } catch (e) {}
    try { parts.push('cores=' + (navigator.hardwareConcurrency || '')); } catch (e) {}
    try { parts.push('memory=' + (navigator.deviceMemory || '')); } catch (e) {}
    try { parts.push('plugins=' + (navigator.plugins ? navigator.plugins.length : '')); } catch (e) {}
    try {
      parts.push('languages=' + ((navigator.languages || [navigator.language || '']).join(',')));
    } catch (e) {}
    try {
      parts.push('timezone=' + (Intl.DateTimeFormat().resolvedOptions().timeZone || ''));
    } catch (e) {}
    try { parts.push('screen=' + [screen.width, screen.height, screen.colorDepth || 0].join('x')); }
    catch (e) {}
    var storage = '0';
    try { if (window.localStorage) storage = '1'; } catch (e) {}
    try { if (window.sessionStorage) storage += '1'; } catch (e) {}
    parts.push('storage=' + storage);
    return parts.join(';');
  }

  // ---- Phase runner ----------------------------------------------------------

  function finishBehavioral(mobile) {
    analyzeMouse(mobile);
    analyzeClicks(mobile);
    analyzeScroll(mobile);
    analyzeExtensionClicks();
    checkHoneypots(behaviorFlags);
    var formAnalysis = analyzeForm();
    var formScore = formAnalysisScore(formAnalysis);
    var clickAnalysis = clickAnalysisSummary();
    signals.behavior = {
      mouseMoves: behavior.mouseMoves.length,
      clicks: behavior.clicks.length,
      scrolls: behavior.scrolls.length,
      keyEvents: behavior.keyCount,
      extensionClicks: behavior.extensionClicks,
      clickAnalysis: clickAnalysis,
      formAnalysis: formAnalysis
    };
    signals.fingerprint = hashString([
      signals.fingerprints.canvas || '',
      signals.fingerprints.webgl || '',
      signals.fingerprints.audio || '',
      environmentFingerprint()
    ].join('|'));
    var flags = mergedFlagList();
    var totalScore = Math.min(100, scoreFlags(flags) + formScore);
    if (!phase2Sent && (totalScore >= BEHAVIORAL_THRESHOLD || hasDiagnosticFlag(flags))) {
      phase2Sent = true;
      sendDetection('behavioral', flags);
    }
  }

  function runBehavioral(unloading) {
    if (behavioralRunning || phase2Sent) return;
    behavioralRunning = true;
    var mobile = isMobile();
    signals.fingerprints = {
      canvas: canvasFingerprint(),
      webgl: webglFingerprint(),
      audio: ''
    };
    if (unloading) {
      finishBehavioral(mobile);
      return;
    }
    Promise.all([
      audioFingerprint().then(function (hash) { signals.fingerprints.audio = hash; }),
      checkMessageChannel()
    ]).then(function () {
      finishBehavioral(mobile);
    })['catch'](function () {
      finishBehavioral(mobile);
    });
  }

  function runInitialChecks() {
    try {
      collectAutomation();
      collectHeadless();
      if (AI_CRAWLER_PATTERN.test(ua)) addFlag(immediateFlags, 'ai_crawler');
      collectCdp();
      checkChromeObject();
      collectIframe();
      collectAgentMarks();
      collectExtensions();
      observeWrappedApis();
      observeBrowserType();
      checkHoneypots(immediateFlags);
    } catch (e) {}
    checkPermissions(function () {
      try {
        var flags = flagList(immediateFlags);
        var score = scoreFlags(flags);
        if (!phase1Sent && (score >= INITIAL_THRESHOLD || hasDiagnosticFlag(flags))) {
          phase1Sent = true;
          sendDetection('initial', flags);
        } else if (score < INITIAL_THRESHOLD) {
          requestClearance(flags);
        }
      } catch (e) {}
    });
  }

  function start() {
    try {
      sendHeartbeat();
      document.addEventListener('mousemove', onMouseMove, true);
      document.addEventListener('click', onClick, true);
      document.addEventListener('keydown', onKeyDown, true);
      window.addEventListener('scroll', onScroll, { passive: true });
      startFormAnalyzer();
      runInitialChecks();
      window.setTimeout(function () { runBehavioral(false); }, BEHAVIOR_DELAY_MS);
      window.addEventListener('pagehide', function () { runBehavioral(true); });
    } catch (e) {}
  }

  try {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', start);
    } else {
      start();
    }
  } catch (e) {}
})();
