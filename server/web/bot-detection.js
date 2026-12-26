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
    /GPTBot|ClaudeBot|PerplexityBot|CCBot|OAI-SearchBot|anthropic-ai|Googlebot|Bingbot/i;

  var AI_EXTENSION_GROUPS = {
    assistant: ['claude', 'chatgpt', 'openai', 'copilot', 'gemini', 'perplexity'],
    writing: ['jasper', 'writesonic', 'copy.ai', 'rytr', 'grammarly', 'quillbot'],
    other: ['monica', 'sider', 'merlin', 'maxai', 'harpa']
  };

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
    observations: {}
  };
  var ua = '';
  try { ua = navigator.userAgent || ''; } catch (e) {}
  signals.userAgent = ua.slice(0, 300);

  function addFlag(map, flag) {
    if (WEIGHTS[flag]) map[flag] = true;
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
      if (tags.length) {
        out.landingPath = ((window.location.pathname || '/') + '?' + tags.join('&')).slice(0, 512);
      }
    } catch (e) {}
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
    postJson(DETECT_ENDPOINT, {
      sessionId: sessionId,
      phase: phase,
      page: pagePath(),
      flags: flags,
      signals: signals
    });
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
    try {
      var nodes = document.querySelectorAll(
        '[id], [class], [data-testid], [data-extension], [data-ai-context]');
      var limit = Math.min(nodes.length, 800);
      for (var i = 0; i < limit; i++) {
        var node = nodes[i];
        var label = (((node.id || '') + ' ' +
          (typeof node.className === 'string' ? node.className : '') + ' ' +
          (node.getAttribute('data-testid') || '') + ' ' +
          (node.getAttribute('data-extension') || '') + ' ' +
          (node.getAttribute('data-ai-context') || '')).toLowerCase());
        if (!label) continue;
        for (var group in AI_EXTENSION_GROUPS) {
          if (!Object.prototype.hasOwnProperty.call(AI_EXTENSION_GROUPS, group)) continue;
          var names = AI_EXTENSION_GROUPS[group];
          for (var n = 0; n < names.length; n++) {
            if (label.indexOf(names[n]) !== -1) found[group] = true;
          }
        }
      }
    } catch (e) {}
    if (found.assistant) addFlag(immediateFlags, 'ai_extension_assistant');
    if (found.writing) addFlag(immediateFlags, 'ai_writing_extension');
    if (found.other) addFlag(immediateFlags, 'ai_other_signal');
    try {
      if (typeof window.MutationObserver === 'function') {
        var source = Function.prototype.toString.call(window.MutationObserver);
        if (source.indexOf('[native code]') === -1) {
          addFlag(immediateFlags, 'mutation_observer_modified');
        }
      }
    } catch (e) {}
  }

  function observeWrappedApis() {
    try {
      if (typeof window.fetch === 'function') {
        signals.observations.fetchWrapped =
          Function.prototype.toString.call(window.fetch).indexOf('[native code]') === -1;
      }
    } catch (e) {}
    try {
      if (window.XMLHttpRequest && XMLHttpRequest.prototype &&
          XMLHttpRequest.prototype.open) {
        signals.observations.xhrWrapped = Function.prototype.toString
          .call(XMLHttpRequest.prototype.open).indexOf('[native code]') === -1;
      }
    } catch (e) {}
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
    totalClicks: 0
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
      if (event.detail === 0) return;
      if (behavior.clicks.length < MAX_SAMPLES) {
        behavior.clicks.push({
          x: event.clientX,
          y: event.clientY,
          t: now(),
          lastMove: behavior.lastMoveTime,
          movesBefore: behavior.mouseMoves.length
        });
      }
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
      var moves = behavior.mouseMoves;
      var instantClick = false;
      var ghostClick = false;
      var noPreMove = false;
      for (var i = 0; i < behavior.clicks.length; i++) {
        var click = behavior.clicks[i];
        if (click.lastMove !== null && (click.t - click.lastMove) < 5) instantClick = true;
        if (click.movesBefore === 0) noPreMove = true;
        var near = false;
        for (var m = 0; m < moves.length; m++) {
          var dx = moves[m].x - click.x;
          var dy = moves[m].y - click.y;
          if (dx * dx + dy * dy <= 1600) { near = true; break; }
        }
        if (!near) ghostClick = true;
      }
      if (instantClick) addFlag(behaviorFlags, 'click_instant');
      if (noPreMove) addFlag(behaviorFlags, 'click_no_pre_move');
      if (ghostClick) addFlag(behaviorFlags, 'click_ghost');
    }
    if (behavior.syntheticMouse) addFlag(behaviorFlags, 'synthetic_mouse_move');
    if (behavior.syntheticClicks > 0) addFlag(behaviorFlags, 'synthetic_click');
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
    signals.behavior = {
      mouseMoves: behavior.mouseMoves.length,
      clicks: behavior.clicks.length,
      scrolls: behavior.scrolls.length,
      keyEvents: behavior.keyCount,
      extensionClicks: behavior.extensionClicks
    };
    signals.fingerprint = hashString([
      signals.fingerprints.canvas || '',
      signals.fingerprints.webgl || '',
      signals.fingerprints.audio || '',
      environmentFingerprint()
    ].join('|'));
    var flags = mergedFlagList();
    if (!phase2Sent && scoreFlags(flags) >= BEHAVIORAL_THRESHOLD) {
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
      collectExtensions();
      observeWrappedApis();
      observeBrowserType();
      checkHoneypots(immediateFlags);
    } catch (e) {}
    checkPermissions(function () {
      try {
        var flags = flagList(immediateFlags);
        var score = scoreFlags(flags);
        if (!phase1Sent && score >= INITIAL_THRESHOLD) {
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
