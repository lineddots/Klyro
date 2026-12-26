/*
 * Klyro Captcha widget.
 *
 * Drop-in browser verification for Klyro sites. Collects local browser
 * signals, solves a SHA-256 proof of work and asks the Klyro server for a
 * single-use token. No cookies and no third-party requests.
 */
(function (global) {
  "use strict";

  const VERSION = "1.0.0";
  const TOKEN_FIELD = "klyro_captcha_token";
  const RTL_LANGUAGES = { ar: true, he: true, fa: true };
  const REFRESH_REASONS = {
    challenge_expired: true,
    challenge_not_found: true,
    challenge_too_new: true,
    challenge_already_used: true,
  };

  const STRINGS = {
    en: { label: "I'm not a robot", verifying: "Verifying…", verified: "Verified", failed: "Verification failed", retry: "Try again" },
    ar: { label: "أنا لست روبوتًا", verifying: "جارٍ التحقق…", verified: "تم التحقق", failed: "فشل التحقق", retry: "حاول مرة أخرى" },
    bg: { label: "Не съм робот", verifying: "Проверка…", verified: "Потвърдено", failed: "Проверката е неуспешна", retry: "Опитайте отново" },
    bn: { label: "আমি রোবট নই", verifying: "যাচাই করা হচ্ছে…", verified: "যাচাই হয়েছে", failed: "যাচাই ব্যর্থ হয়েছে", retry: "আবার চেষ্টা করুন" },
    ca: { label: "No soc un robot", verifying: "Verificant…", verified: "Verificat", failed: "La verificació ha fallat", retry: "Torna-ho a provar" },
    cs: { label: "Nejsem robot", verifying: "Ověřování…", verified: "Ověřeno", failed: "Ověření se nezdařilo", retry: "Zkusit znovu" },
    da: { label: "Jeg er ikke en robot", verifying: "Verificerer…", verified: "Verificeret", failed: "Verifikationen mislykkedes", retry: "Prøv igen" },
    de: { label: "Ich bin kein Roboter", verifying: "Wird überprüft…", verified: "Bestätigt", failed: "Überprüfung fehlgeschlagen", retry: "Erneut versuchen" },
    el: { label: "Δεν είμαι ρομπότ", verifying: "Επαλήθευση…", verified: "Επαληθεύτηκε", failed: "Η επαλήθευση απέτυχε", retry: "Δοκιμάστε ξανά" },
    es: { label: "No soy un robot", verifying: "Verificando…", verified: "Verificado", failed: "La verificación falló", retry: "Inténtalo de nuevo" },
    fa: { label: "من ربات نیستم", verifying: "در حال بررسی…", verified: "تأیید شد", failed: "بررسی ناموفق بود", retry: "دوباره تلاش کنید" },
    fi: { label: "En ole robotti", verifying: "Vahvistetaan…", verified: "Vahvistettu", failed: "Vahvistus epäonnistui", retry: "Yritä uudelleen" },
    fr: { label: "Je ne suis pas un robot", verifying: "Vérification…", verified: "Vérifié", failed: "La vérification a échoué", retry: "Réessayer" },
    he: { label: "אני לא רובוט", verifying: "מאמת…", verified: "אומת", failed: "האימות נכשל", retry: "נסה שוב" },
    hi: { label: "मैं रोबोट नहीं हूँ", verifying: "सत्यापन हो रहा है…", verified: "सत्यापित", failed: "सत्यापन विफल रहा", retry: "फिर से प्रयास करें" },
    hu: { label: "Nem vagyok robot", verifying: "Ellenőrzés…", verified: "Ellenőrizve", failed: "Az ellenőrzés nem sikerült", retry: "Próbálja újra" },
    id: { label: "Saya bukan robot", verifying: "Memverifikasi…", verified: "Terverifikasi", failed: "Verifikasi gagal", retry: "Coba lagi" },
    it: { label: "Non sono un robot", verifying: "Verifica in corso…", verified: "Verificato", failed: "Verifica non riuscita", retry: "Riprova" },
    ja: { label: "ロボットではありません", verifying: "確認中…", verified: "確認済み", failed: "確認に失敗しました", retry: "もう一度試す" },
    ko: { label: "로봇이 아닙니다", verifying: "확인 중…", verified: "확인됨", failed: "확인 실패", retry: "다시 시도" },
    ms: { label: "Saya bukan robot", verifying: "Mengesahkan…", verified: "Disahkan", failed: "Pengesahan gagal", retry: "Cuba lagi" },
    nb: { label: "Jeg er ikke en robot", verifying: "Verifiserer…", verified: "Verifisert", failed: "Verifiseringen mislyktes", retry: "Prøv igjen" },
    nl: { label: "Ik ben geen robot", verifying: "Controleren…", verified: "Geverifieerd", failed: "Verificatie mislukt", retry: "Opnieuw proberen" },
    pl: { label: "Nie jestem robotem", verifying: "Sprawdzanie…", verified: "Zweryfikowano", failed: "Weryfikacja nie powiodła się", retry: "Spróbuj ponownie" },
    pt: { label: "Não sou um robô", verifying: "A verificar…", verified: "Verificado", failed: "A verificação falhou", retry: "Tentar novamente" },
    "pt-BR": { label: "Não sou um robô", verifying: "Verificando…", verified: "Verificado", failed: "Falha na verificação", retry: "Tentar novamente" },
    ro: { label: "Nu sunt un robot", verifying: "Se verifică…", verified: "Verificat", failed: "Verificarea a eșuat", retry: "Încearcă din nou" },
    ru: { label: "Я не робот", verifying: "Проверка…", verified: "Подтверждено", failed: "Проверка не пройдена", retry: "Попробовать снова" },
    sk: { label: "Nie som robot", verifying: "Overuje sa…", verified: "Overené", failed: "Overenie zlyhalo", retry: "Skúsiť znova" },
    sv: { label: "Jag är inte en robot", verifying: "Verifierar…", verified: "Verifierad", failed: "Verifieringen misslyckades", retry: "Försök igen" },
    th: { label: "ฉันไม่ใช่หุ่นยนต์", verifying: "กำลังตรวจสอบ…", verified: "ยืนยันแล้ว", failed: "การยืนยันล้มเหลว", retry: "ลองอีกครั้ง" },
    tr: { label: "Ben bir robot değilim", verifying: "Doğrulanıyor…", verified: "Doğrulandı", failed: "Doğrulama başarısız", retry: "Tekrar dene" },
    uk: { label: "Я не робот", verifying: "Перевірка…", verified: "Підтверджено", failed: "Перевірка не вдалася", retry: "Спробувати ще раз" },
    vi: { label: "Tôi không phải là rô bốt", verifying: "Đang xác minh…", verified: "Đã xác minh", failed: "Xác minh thất bại", retry: "Thử lại" },
    "zh-CN": { label: "我不是机器人", verifying: "正在验证…", verified: "已验证", failed: "验证失败", retry: "重试" },
    "zh-TW": { label: "我不是機器人", verifying: "正在驗證…", verified: "已驗證", failed: "驗證失敗", retry: "重試" },
  };

  // ---------- SHA-256 ----------

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function rightRotate(value, bits) {
    return ((value >>> bits) | (value << (32 - bits))) >>> 0;
  }

  function utf8Bytes(text) {
    if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(text);
    const encoded = unescape(encodeURIComponent(text));
    const bytes = new Uint8Array(encoded.length);
    for (let i = 0; i < encoded.length; i++) bytes[i] = encoded.charCodeAt(i);
    return bytes;
  }

  function sha256Hex(input) {
    const bytes = typeof input === "string" ? utf8Bytes(input) : input;
    const length = bytes.length;
    const paddedLength = (((length + 9) + 63) >> 6) << 6;
    const data = new Uint8Array(paddedLength);
    data.set(bytes);
    data[length] = 0x80;
    const bitLength = length * 8;
    const high = Math.floor(bitLength / 0x100000000);
    const low = bitLength >>> 0;
    data[paddedLength - 8] = (high >>> 24) & 0xff;
    data[paddedLength - 7] = (high >>> 16) & 0xff;
    data[paddedLength - 6] = (high >>> 8) & 0xff;
    data[paddedLength - 5] = high & 0xff;
    data[paddedLength - 4] = (low >>> 24) & 0xff;
    data[paddedLength - 3] = (low >>> 16) & 0xff;
    data[paddedLength - 2] = (low >>> 8) & 0xff;
    data[paddedLength - 1] = low & 0xff;

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    for (let offset = 0; offset < paddedLength; offset += 64) {
      for (let i = 0; i < 16; i++) {
        const p = offset + i * 4;
        w[i] = ((data[p] << 24) | (data[p + 1] << 16) | (data[p + 2] << 8) | data[p + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const s0 = (rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
        const s1 = (rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const s1 = (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const s0 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const temp2 = (s0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((value) => value.toString(16).padStart(8, "0")).join("");
  }

  // ---------- Time and helpers ----------

  function now() {
    return typeof performance !== "undefined" && performance.now ? performance.now() : Date.now();
  }

  function delay(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function round(value, digits) {
    const factor = Math.pow(10, digits);
    return Math.round(value * factor) / factor;
  }

  function resolveLanguage(raw) {
    let value = String(raw || "").trim().replace(/_/g, "-").toLowerCase();
    if (!value) return "en";
    const codes = Object.keys(STRINGS);
    for (const code of codes) {
      if (code.toLowerCase() === value) return code;
    }
    if (value === "pt-br") return "pt-BR";
    if (value === "zh-tw" || value === "zh-hk" || value === "zh-hant") return "zh-TW";
    if (value.indexOf("zh") === 0) return "zh-CN";
    if (value === "nb-no" || value === "nn" || value === "nn-no") return "nb";
    const base = value.split("-")[0];
    for (const code of codes) {
      if (code.toLowerCase() === base) return code;
    }
    return "en";
  }

  // ---------- Local signal collection ----------

  const sensors = (function createSensors() {
    const started = now();
    const state = {
      pointerMoves: 0,
      pointerDistance: 0,
      directionChanges: 0,
      maxSpeed: 0,
      firstPointerAt: 0,
      lastPointerAt: 0,
      firstX: null,
      firstY: null,
      lastX: null,
      lastY: null,
      pathSegments: 0,
      lastDx: 0,
      lastDy: 0,
      clickCount: 0,
      clickTrusted: true,
      pointerDownAt: 0,
      lastClickDuration: 0,
      keydowns: 0,
      lastKeyAt: 0,
      minKeyInterval: 0,
      pasteEvents: 0,
      programmaticInputs: 0,
      scrollEvents: 0,
      touchEvents: 0,
      visibilityChanges: 0,
      focusChanges: 0,
      hiddenMs: 0,
      hiddenAt: 0,
    };
    let canvasResult = null;

    function add(target, type, handler, options) {
      if (!target || !target.addEventListener) return;
      try {
        target.addEventListener(type, handler, options || { passive: true, capture: true });
      } catch (error) {
        target.addEventListener(type, handler, true);
      }
    }

    function onPointerMove(event) {
      const t = now();
      if (typeof event.clientX !== "number" || typeof event.clientY !== "number") return;
      if (state.firstX === null) {
        state.firstX = event.clientX;
        state.firstY = event.clientY;
        state.lastX = event.clientX;
        state.lastY = event.clientY;
        state.firstPointerAt = t;
        state.lastPointerAt = t;
        return;
      }
      const dx = event.clientX - state.lastX;
      const dy = event.clientY - state.lastY;
      const distance = Math.sqrt(dx * dx + dy * dy);
      if (distance > 0) {
        state.pointerMoves += 1;
        state.pointerDistance += distance;
        const elapsed = Math.max(1, t - state.lastPointerAt);
        state.maxSpeed = Math.max(state.maxSpeed, (distance / elapsed) * 1000);
        if (state.pathSegments > 0) {
          const flipX = (dx >= 0) !== (state.lastDx >= 0) && Math.abs(dx) > 0.5;
          const flipY = (dy >= 0) !== (state.lastDy >= 0) && Math.abs(dy) > 0.5;
          if (flipX || flipY) state.directionChanges += 1;
        }
        state.lastDx = dx;
        state.lastDy = dy;
        state.pathSegments += 1;
        state.lastPointerAt = t;
      }
      state.lastX = event.clientX;
      state.lastY = event.clientY;
    }

    function onPointerDown(event) {
      state.pointerDownAt = now();
      if (event && event.isTrusted === false) state.clickTrusted = false;
    }

    function onClick(event) {
      const t = now();
      state.clickCount += 1;
      if (event && event.isTrusted === false) state.clickTrusted = false;
      if (state.pointerDownAt > 0) {
        state.lastClickDuration = Math.max(0, t - state.pointerDownAt);
        state.pointerDownAt = 0;
      }
    }

    function onKeyDown(event) {
      const t = now();
      state.keydowns += 1;
      if (state.lastKeyAt > 0) {
        const interval = t - state.lastKeyAt;
        if (interval > 0 && interval < 2000) {
          if (state.minKeyInterval === 0 || interval < state.minKeyInterval) {
            state.minKeyInterval = interval;
          }
        }
      }
      state.lastKeyAt = t;
      if (event && event.isTrusted === false) state.programmaticInputs += 1;
    }

    function onInput(event) {
      if (event && event.isTrusted === false) state.programmaticInputs += 1;
    }

    function onPaste() {
      state.pasteEvents += 1;
    }

    function onScroll() {
      state.scrollEvents += 1;
    }

    function onTouch() {
      state.touchEvents += 1;
    }

    function onVisibility() {
      state.visibilityChanges += 1;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        state.hiddenAt = now();
      } else if (state.hiddenAt > 0) {
        state.hiddenMs += now() - state.hiddenAt;
        state.hiddenAt = 0;
      }
    }

    function onFocus() {
      state.focusChanges += 1;
    }

    function canvasStable() {
      if (canvasResult !== null) return canvasResult;
      try {
        if (typeof document === "undefined") return true;
        const canvas = document.createElement("canvas");
        canvas.width = 120;
        canvas.height = 40;
        const context = canvas.getContext("2d");
        if (!context) return true;
        const draw = function () {
          context.clearRect(0, 0, 120, 40);
          context.fillStyle = "#f3f2ea";
          context.fillRect(0, 0, 120, 40);
          context.fillStyle = "#10120f";
          context.font = "16px sans-serif";
          context.fillText("Klyro", 8, 26);
          return canvas.toDataURL();
        };
        const first = draw();
        const second = draw();
        canvasResult = first === second && first.length > 100;
      } catch (error) {
        canvasResult = true;
      }
      return canvasResult;
    }

    function automationGlobals() {
      const found = [];
      const names = [
        "__webdriver_evaluate", "__selenium_evaluate", "__fxdriver_evaluate",
        "__driver_evaluate", "__webdriver_unwrapped", "__driver_unwrapped",
        "__selenium_unwrapped", "__fxdriver_unwrapped", "__playwright__binding__",
        "__pw_manual", "__puppeteer_evaluation_script__", "callPhantom", "_phantom",
        "__nightmare", "domAutomation", "domAutomationController",
      ];
      for (const name of names) {
        try {
          if (typeof global[name] !== "undefined") found.push(name);
        } catch (error) { /* ignore */ }
      }
      try {
        for (const key of Object.keys(global)) {
          if (key.indexOf("cdc_") === 0 || key.indexOf("$cdc_") === 0 ||
              key.indexOf("__playwright") === 0) {
            found.push(key.slice(0, 32));
          }
        }
      } catch (error) { /* ignore */ }
      try {
        if (typeof document !== "undefined" && document.documentElement &&
            document.documentElement.getAttribute("webdriver")) {
          found.push("webdriver_attribute");
        }
      } catch (error) { /* ignore */ }
      return found;
    }

    if (typeof document !== "undefined") {
      add(document, "pointermove", onPointerMove);
      add(document, "pointerdown", onPointerDown);
      add(document, "click", onClick);
      add(document, "keydown", onKeyDown);
      add(document, "input", onInput);
      add(document, "paste", onPaste);
      add(document, "scroll", onScroll);
      add(document, "touchstart", onTouch);
      add(document, "touchmove", onTouch);
      add(document, "visibilitychange", onVisibility, true);
      if (typeof global.addEventListener === "function") {
        add(global, "focus", onFocus);
        add(global, "blur", onFocus);
      }
    }

    function snapshot(options) {
      const t = now();
      const nav = (typeof navigator !== "undefined" && navigator) || {};
      const ua = nav.userAgent || "";
      let languages = [];
      try {
        if (Array.isArray(nav.languages)) languages = Array.from(nav.languages);
        else if (nav.language) languages = [nav.language];
      } catch (error) { languages = []; }
      let timezone = "";
      try {
        timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
      } catch (error) { timezone = ""; }
      const screenWidth = (typeof screen !== "undefined" && screen.width) || 0;
      const screenHeight = (typeof screen !== "undefined" && screen.height) || 0;
      const viewportWidth = typeof innerWidth === "number" ? innerWidth : 0;
      const viewportHeight = typeof innerHeight === "number" ? innerHeight : 0;
      const netDistance = state.firstX === null
        ? 0 : Math.sqrt(Math.pow(state.lastX - state.firstX, 2) + Math.pow(state.lastY - state.firstY, 2));
      const straightness = state.pointerDistance > 0
        ? Math.min(1, netDistance / state.pointerDistance) : 0;
      const pointerDuration = state.firstPointerAt > 0
        ? Math.max(0, state.lastPointerAt - state.firstPointerAt) : 0;
      const hiddenMs = state.hiddenMs + (state.hiddenAt > 0 ? t - state.hiddenAt : 0);
      return {
        client: "web",
        invisible: Boolean(options && options.invisible),
        meta: {
          siteKey: (options && options.siteKey) || "",
          action: (options && options.action) || "",
          challengeNonce: (options && options.challengeNonce) || "",
          timestamp: Date.now(),
          userAgent: ua,
          languages: languages,
          screen: screenWidth + "x" + screenHeight,
          viewport: viewportWidth + "x" + viewportHeight,
          timezone: timezone,
        },
        environment: {
          webdriver: Boolean(nav.webdriver),
          automationGlobals: automationGlobals(),
          platform: nav.platform || "",
          plugins: nav.plugins ? nav.plugins.length : 0,
          hardwareConcurrency: Number(nav.hardwareConcurrency) || 0,
          deviceMemory: Number(nav.deviceMemory) || 0,
          touchPoints: Number(nav.maxTouchPoints) || 0,
          languageCount: languages.length,
          canvasStable: canvasStable(),
          dpr: Number(global.devicePixelRatio) || 1,
        },
        behavioral: {
          pointerMoves: state.pointerMoves,
          pointerDistance: round(state.pointerDistance, 1),
          pointerDuration: Math.round(pointerDuration),
          straightness: round(straightness, 3),
          directionChanges: state.directionChanges,
          maxSpeed: Math.round(state.maxSpeed),
          clickCount: state.clickCount,
          clickTrusted: state.clickTrusted,
          clickDuration: Math.round(state.lastClickDuration),
          keydowns: state.keydowns,
          minKeyInterval: Math.round(state.minKeyInterval),
          pasteEvents: state.pasteEvents,
          programmaticInputs: state.programmaticInputs,
          scrollEvents: state.scrollEvents,
          touchEvents: state.touchEvents,
        },
        temporal: {
          elapsedMs: Math.round(t - started),
          visibilityChanges: state.visibilityChanges,
          focusChanges: state.focusChanges,
          hiddenMs: Math.round(hiddenMs),
        },
      };
    }

    return { snapshot };
  })();

  // ---------- Network and proof of work ----------

  async function fetchChallenge(serverUrl, siteKey) {
    const url = serverUrl + "/api/v1/captcha/challenge?siteKey=" + encodeURIComponent(siteKey || "");
    let response;
    try {
      response = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store", credentials: "same-origin" });
    } catch (error) {
      throw new Error("Could not reach the Klyro server.");
    }
    if (!response.ok) {
      throw new Error("Could not start the security check (HTTP " + response.status + ").");
    }
    let challenge;
    try { challenge = await response.json(); } catch (error) { challenge = null; }
    if (!challenge || typeof challenge.challengeId !== "string" ||
        typeof challenge.prefix !== "string" || typeof challenge.difficulty !== "number" ||
        !challenge.nonce) {
      throw new Error("The security challenge was invalid.");
    }
    return challenge;
  }

  async function solveProofOfWork(challenge, signalsHash) {
    const difficulty = Math.max(1, Math.min(8, Math.floor(challenge.difficulty)));
    const target = "0".repeat(difficulty);
    const prefix = challenge.prefix + ":" + signalsHash + ":";
    const started = now();
    let nonce = 0;
    let iterations = 0;
    let hash = "";
    while (!hash) {
      for (let i = 0; i < 2048; i++) {
        const candidate = sha256Hex(prefix + nonce);
        iterations += 1;
        if (candidate.slice(0, difficulty) === target) {
          hash = candidate;
          break;
        }
        nonce += 1;
      }
      if (hash) break;
      if (now() - started > 60000) {
        throw new Error("The security check timed out. Try again.");
      }
      await delay(0);
    }
    return { nonce: nonce, hash: hash, iterations: iterations, difficulty: difficulty, duration: Math.round(now() - started) };
  }

  async function verifyWithServer(config) {
    const serverUrl = String(config.serverUrl || "").replace(/\/+$/, "");
    if (!config.siteKey) throw new Error("The captcha site key is missing.");
    for (let attempt = 0; attempt < 2; attempt++) {
      const challenge = await fetchChallenge(serverUrl, config.siteKey);
      const receivedAt = now();
      const signals = sensors.snapshot({
        siteKey: config.siteKey,
        action: config.action || "",
        challengeNonce: challenge.nonce,
        invisible: Boolean(config.invisible),
      });
      const signalsJson = JSON.stringify(signals);
      const signalsHash = sha256Hex(signalsJson);
      const proof = await solveProofOfWork(challenge, signalsHash);
      const waitMs = Math.max(0, Math.round((Number(challenge.minAgeMs) || 0) - (now() - receivedAt)));
      if (waitMs > 0) await delay(waitMs);
      const endpoint = config.mode === "score" ? "/api/v1/captcha/score" : "/api/v1/captcha/verify";
      let response;
      try {
        response = await fetch(serverUrl + endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({
            siteKey: config.siteKey,
            action: config.action || "",
            cdata: config.cdata || "",
            signals: signals,
            signalsJson: signalsJson,
            powSolution: {
              challengeId: challenge.challengeId,
              nonce: proof.nonce,
              hash: proof.hash,
              signalsHash: signalsHash,
            },
            powTiming: {
              duration: proof.duration,
              iterations: proof.iterations,
              difficulty: proof.difficulty,
            },
          }),
        });
      } catch (error) {
        throw new Error("Could not reach the Klyro server.");
      }
      if (!response.ok) {
        let payload = null;
        try { payload = await response.json(); } catch (error) { payload = null; }
        if (response.status === 429) {
          return { success: false, reason: "rate_limited", score: 1, message: (payload && (payload.error || payload.message)) || "Too many attempts. Wait and try again." };
        }
        if (response.status === 400 && attempt === 0) continue;
        throw new Error((payload && payload.error) || ("Verification is unavailable (HTTP " + response.status + ")."));
      }
      let result;
      try { result = await response.json(); } catch (error) { result = null; }
      if (!result || typeof result !== "object") throw new Error("The verification response was invalid.");
      if (result.success && (typeof result.token !== "string" || !result.token)) {
        throw new Error("The verification response did not include a token.");
      }
      if (attempt === 0 && REFRESH_REASONS[result.reason]) continue;
      return result;
    }
    throw new Error("The security check could not start. Try again.");
  }

  // ---------- Widget styling and DOM ----------

  const STYLE_ID = "klyro-captcha-styles";
  const SHIELD_SVG = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 19 6v5c0 4.4-2.9 8.2-7 9.6C7.9 19.2 5 15.4 5 11V6l7-3Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="m9 12 2.2 2.2L15.2 10" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  const CHECK_SVG = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function ensureStyles() {
    if (typeof document === "undefined" || document.getElementById(STYLE_ID)) return;
    const style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = [
      ".klyro-captcha{--kly-bg:#171a16;--kly-bg-2:#13160f;--kly-text:#f3f2ea;--kly-muted:#9a9d92;--kly-line:rgba(235,239,218,.14);--kly-line-strong:rgba(235,239,218,.3);--kly-lime:#d3f36b;--kly-danger:#ffb0a1;display:flex;flex-direction:column;gap:6px;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif;max-width:420px}",
      ".klyro-captcha[data-theme=\"light\"]{--kly-bg:#f7f8f1;--kly-bg-2:#eef0e5;--kly-text:#161a12;--kly-muted:#5d6357;--kly-line:rgba(16,18,15,.14);--kly-line-strong:rgba(16,18,15,.3);--kly-lime:#4d6b05;--kly-danger:#a43423}",
      ".klyro-captcha-card{display:flex;align-items:center;gap:12px;width:100%;min-height:64px;padding:12px 14px;border:1px solid var(--kly-line);border-radius:12px;background:linear-gradient(150deg,var(--kly-bg),var(--kly-bg-2));color:var(--kly-text);box-shadow:0 10px 28px rgba(0,0,0,.2);text-align:left;font:inherit;appearance:none;-webkit-appearance:none}",
      "button.klyro-captcha-check{cursor:pointer;transition:border-color .15s,transform .15s}",
      "button.klyro-captcha-check:hover{border-color:var(--kly-line-strong)}",
      "button.klyro-captcha-check:active{transform:translateY(1px)}",
      "button.klyro-captcha-check:disabled{cursor:default}",
      "button.klyro-captcha-check:focus-visible,.klyro-captcha-retry:focus-visible{outline:2px solid var(--kly-lime);outline-offset:2px}",
      ".klyro-captcha-box{width:26px;height:26px;flex:0 0 auto;display:grid;place-items:center;border:2px solid var(--kly-line-strong);border-radius:7px;background:transparent;color:#151910;transition:border-color .15s,background .15s}",
      "button.klyro-captcha-check:hover .klyro-captcha-box{border-color:var(--kly-lime)}",
      "button.klyro-captcha-check[aria-checked=\"true\"] .klyro-captcha-box{background:var(--kly-lime);border-color:var(--kly-lime)}",
      ".klyro-captcha-box svg{width:18px;height:18px}",
      ".klyro-captcha-spinner{width:14px;height:14px;border:2px solid rgba(211,243,107,.3);border-top-color:var(--kly-lime);border-radius:50%;animation:klyro-captcha-spin .7s linear infinite}",
      "@keyframes klyro-captcha-spin{to{transform:rotate(360deg)}}",
      ".klyro-captcha-label{flex:1 1 auto;font-size:13.5px;font-weight:650;line-height:1.35}",
      ".klyro-captcha-brand{display:inline-flex;align-items:center;gap:5px;flex:0 0 auto;color:var(--kly-muted);font-size:10.5px;font-weight:700;letter-spacing:.03em;white-space:nowrap}",
      ".klyro-captcha-brand svg{width:13px;height:13px}",
      ".klyro-captcha-error{margin:0;color:var(--kly-danger);font-size:12px;line-height:1.45}",
      ".klyro-captcha-retry{align-self:flex-start;min-height:32px;padding:0 11px;border:1px solid var(--kly-line);border-radius:8px;background:transparent;color:var(--kly-text);font:inherit;font-size:12px;font-weight:650;cursor:pointer}",
      ".klyro-captcha-retry:hover{border-color:var(--kly-lime)}",
      ".klyro-captcha-badge{display:inline-flex;align-items:center;gap:6px;color:var(--kly-muted);font-size:11px;font-weight:650}",
      ".klyro-captcha-badge svg{width:13px;height:13px}",
      "@media (prefers-reduced-motion:reduce){.klyro-captcha-card,.klyro-captcha-box{transition:none}button.klyro-captcha-check:active{transform:none}.klyro-captcha-spinner{animation-duration:2.4s}}",
    ].join("\n");
    (document.head || document.documentElement).appendChild(style);
  }

  // ---------- Public API ----------

  const widgets = new Map();
  let widgetCounter = 0;

  const KlyroCaptcha = {
    version: VERSION,
    siteKey: "",
    serverUrl: "",
    lang: "",
    theme: "dark",
    widgets: widgets,
    sha256: sha256Hex,
  };

  function resolveElement(target) {
    if (typeof target === "string") {
      if (widgets.has(target)) return null;
      return document.getElementById(target);
    }
    return target || null;
  }

  function widgetFor(target) {
    if (typeof target === "string" && widgets.has(target)) return widgets.get(target);
    const element = resolveElement(target);
    if (!element) return null;
    if (element.dataset && element.dataset.klyroWidgetId) {
      return widgets.get(element.dataset.klyroWidgetId) || null;
    }
    const root = element.querySelector ? element.querySelector(".klyro-captcha[data-klyro-widget-id]") : null;
    if (root && root.dataset.klyroWidgetId) return widgets.get(root.dataset.klyroWidgetId) || null;
    return null;
  }

  function Widget(target, options) {
    const element = resolveElement(target);
    if (!element) throw new Error("KlyroCaptcha could not find the container element.");
    this.container = element;
    this.id = "klyro-captcha-" + (++widgetCounter);
    this.options = Object.assign({
      siteKey: "",
      action: "",
      cdata: "",
      lang: "",
      theme: "",
      responseField: true,
      responseFieldName: TOKEN_FIELD,
      strings: null,
      callback: null,
    }, options || {});
    if (!this.options.siteKey) {
      const attribute = element.getAttribute ? element.getAttribute("data-klyro-captcha") : "";
      this.options.siteKey = attribute && attribute !== "true" && attribute !== "invisible"
        ? attribute : (KlyroCaptcha.siteKey || "");
    }
    const languageSource = this.options.lang ||
      (element.getAttribute && element.getAttribute("data-lang")) ||
      KlyroCaptcha.lang ||
      (typeof document !== "undefined" && document.documentElement.lang) ||
      (typeof navigator !== "undefined" && navigator.language) || "en";
    this.lang = resolveLanguage(languageSource);
    this.strings = Object.assign({}, STRINGS[this.lang] || STRINGS.en, this.options.strings || {});
    this.theme = this.options.theme || (element.getAttribute && element.getAttribute("data-theme")) || KlyroCaptcha.theme || "dark";
    this.state = "idle";
    this.token = "";
    this.destroyed = false;
    this.expiryTimer = 0;
    this.hiddenInput = null;
    this.build();
  }

  Widget.prototype.build = function () {
    ensureStyles();
    const root = document.createElement("div");
    root.className = "klyro-captcha";
    root.setAttribute("data-klyro-widget-id", this.id);
    root.setAttribute("data-theme", this.theme === "light" ? "light" : "dark");
    if (RTL_LANGUAGES[String(this.lang).split("-")[0]]) root.setAttribute("dir", "rtl");

    const button = document.createElement("button");
    button.type = "button";
    button.className = "klyro-captcha-card klyro-captcha-check";
    button.setAttribute("role", "checkbox");
    button.setAttribute("aria-checked", "false");
    button.setAttribute("aria-busy", "false");

    const box = document.createElement("span");
    box.className = "klyro-captcha-box";
    box.setAttribute("aria-hidden", "true");

    const label = document.createElement("span");
    label.className = "klyro-captcha-label";
    label.textContent = this.strings.label;

    const brand = document.createElement("span");
    brand.className = "klyro-captcha-brand";
    brand.innerHTML = SHIELD_SVG + "<span>Klyro Captcha</span>";

    button.appendChild(box);
    button.appendChild(label);
    button.appendChild(brand);

    const error = document.createElement("p");
    error.className = "klyro-captcha-error";
    error.setAttribute("role", "alert");
    error.hidden = true;

    const retry = document.createElement("button");
    retry.type = "button";
    retry.className = "klyro-captcha-retry";
    retry.textContent = this.strings.retry;
    retry.hidden = true;

    root.appendChild(button);
    root.appendChild(error);
    root.appendChild(retry);
    if (this.container) this.container.innerHTML = "";
    if (this.container) this.container.appendChild(root);

    this.root = root;
    this.button = button;
    this.box = box;
    this.label = label;
    this.error = error;
    this.retry = retry;

    const self = this;
    button.addEventListener("click", function () { self.verify(); });
    retry.addEventListener("click", function () { self.reset(); self.verify(); });

    if (this.options.responseField) {
      const form = this.container && this.container.closest ? this.container.closest("form") : null;
      const name = this.options.responseFieldName || TOKEN_FIELD;
      if (form && !form.querySelector('input[name="' + name.replace(/"/g, '\\"') + '"]')) {
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = "";
        form.appendChild(input);
        this.hiddenInput = input;
      }
    }

    this.container.dataset.klyroWidgetId = this.id;
    widgets.set(this.id, this);
  };

  Widget.prototype.renderState = function () {
    if (!this.button) return;
    const loading = this.state === "loading";
    const verified = this.state === "verified";
    const failed = this.state === "failed";
    this.root.setAttribute("data-state", this.state);
    this.button.disabled = loading || verified;
    this.button.setAttribute("aria-checked", verified ? "true" : "false");
    this.button.setAttribute("aria-busy", loading ? "true" : "false");
    this.box.innerHTML = "";
    if (loading) {
      const spinner = document.createElement("span");
      spinner.className = "klyro-captcha-spinner";
      this.box.appendChild(spinner);
      this.label.textContent = this.strings.verifying;
    } else if (verified) {
      this.box.innerHTML = CHECK_SVG;
      this.label.textContent = this.strings.verified;
    } else {
      this.label.textContent = failed ? this.strings.failed : this.strings.label;
    }
    this.error.hidden = !failed;
    this.retry.hidden = !failed;
    this.retry.textContent = this.strings.retry;
  };

  Widget.prototype.verify = function () {
    const self = this;
    if (this.destroyed || this.state === "loading" || this.state === "verified") return Promise.resolve(null);
    this.state = "loading";
    this.error.hidden = true;
    this.retry.hidden = true;
    this.renderState();
    return verifyWithServer({
      serverUrl: this.options.serverUrl || KlyroCaptcha.serverUrl || "",
      siteKey: this.options.siteKey,
      action: this.options.action || "",
      cdata: this.options.cdata || "",
      invisible: false,
      mode: "verify",
    }).then(function (result) {
      if (self.destroyed) return null;
      if (result && result.success) {
        self.succeed(result);
        return result;
      }
      self.fail(result || {});
      return result;
    }).catch(function (error) {
      if (!self.destroyed) self.fail({ reason: "error", message: error && error.message ? error.message : "" });
      return null;
    });
  };

  Widget.prototype.succeed = function (result) {
    this.state = "verified";
    this.token = result.token || "";
    if (this.hiddenInput) this.hiddenInput.value = this.token;
    if (this.container) this.container.dataset.token = this.token;
    this.renderState();
    if (typeof this.options.callback === "function") {
      try { this.options.callback(this.token, result); } catch (error) { /* ignore host errors */ }
    }
    try {
      this.container.dispatchEvent(new CustomEvent("klyro-captcha:verified", { bubbles: true, detail: result }));
    } catch (error) { /* ignore */ }
    const expiresAt = Number(result.expiresAt) || (Date.now() + 300000);
    const wait = Math.max(1000, expiresAt - Date.now() - 2000);
    clearTimeout(this.expiryTimer);
    const self = this;
    this.expiryTimer = setTimeout(function () {
      if (!self.destroyed && self.state === "verified") self.reset();
    }, wait);
  };

  Widget.prototype.fail = function (result) {
    this.state = "failed";
    this.token = "";
    if (this.hiddenInput) this.hiddenInput.value = "";
    if (this.container) delete this.container.dataset.token;
    let message = result && typeof result.message === "string" ? result.message : "";
    if (!message) {
      if (result && result.reason === "rate_limited") message = "Too many attempts. Wait and try again.";
      else if (result && result.reason === "score_too_high") message = "Your browser could not be verified. Try again.";
      else message = this.strings.failed + ".";
    }
    this.renderState();
    this.error.textContent = message;
    this.error.hidden = false;
    if (typeof this.options.onError === "function") {
      try { this.options.onError(result); } catch (error) { /* ignore */ }
    }
    try {
      this.container.dispatchEvent(new CustomEvent("klyro-captcha:failed", { bubbles: true, detail: result }));
    } catch (error) { /* ignore */ }
  };

  Widget.prototype.reset = function () {
    clearTimeout(this.expiryTimer);
    this.expiryTimer = 0;
    this.state = "idle";
    this.token = "";
    if (this.hiddenInput) this.hiddenInput.value = "";
    if (this.container) delete this.container.dataset.token;
    if (this.error) this.error.hidden = true;
    if (this.retry) this.retry.hidden = true;
    if (this.label) this.label.textContent = this.strings.label;
    if (this.box) this.box.innerHTML = "";
    if (this.button) {
      this.button.disabled = false;
      this.button.setAttribute("aria-checked", "false");
      this.button.setAttribute("aria-busy", "false");
    }
    if (this.root) this.root.setAttribute("data-state", "idle");
  };

  Widget.prototype.destroy = function () {
    clearTimeout(this.expiryTimer);
    this.destroyed = true;
    if (this.root && this.root.parentNode) this.root.parentNode.removeChild(this.root);
    if (this.hiddenInput && this.hiddenInput.parentNode) this.hiddenInput.parentNode.removeChild(this.hiddenInput);
    if (this.container) {
      delete this.container.dataset.klyroWidgetId;
      delete this.container.dataset.token;
    }
    widgets.delete(this.id);
  };

  KlyroCaptcha.configure = function (options) {
    Object.assign(KlyroCaptcha, options || {});
    return KlyroCaptcha;
  };

  KlyroCaptcha.render = function (target, options) {
    const widget = new Widget(target, options);
    return widget.id;
  };

  KlyroCaptcha.getResponse = function (target) {
    const widget = widgetFor(target);
    return widget ? widget.token : "";
  };

  KlyroCaptcha.reset = function (target) {
    const widget = widgetFor(target);
    if (widget) widget.reset();
  };

  KlyroCaptcha.destroy = function (target) {
    const widget = widgetFor(target);
    if (widget) widget.destroy();
  };

  KlyroCaptcha.languages = function () {
    return Object.keys(STRINGS);
  };

  KlyroCaptcha.execute = async function (siteKey, options) {
    const settings = options || {};
    return verifyWithServer({
      serverUrl: settings.serverUrl !== undefined ? settings.serverUrl : (KlyroCaptcha.serverUrl || ""),
      siteKey: siteKey || KlyroCaptcha.siteKey || "",
      action: settings.action || "",
      cdata: settings.cdata || "",
      invisible: true,
      mode: "score",
    });
  };

  KlyroCaptcha.invisible = function (options) {
    const settings = options || {};
    const siteKey = settings.siteKey || KlyroCaptcha.siteKey || "";
    let destroyed = false;
    return {
      siteKey: siteKey,
      execute: async function (execOptions) {
        if (destroyed) throw new Error("This captcha session was destroyed.");
        const run = execOptions || {};
        const result = await verifyWithServer({
          serverUrl: settings.serverUrl !== undefined ? settings.serverUrl : (KlyroCaptcha.serverUrl || ""),
          siteKey: siteKey,
          action: run.action || settings.action || "",
          cdata: run.cdata || settings.cdata || "",
          invisible: true,
          mode: "score",
        });
        if (result && result.success && typeof settings.callback === "function") {
          try { settings.callback(result.token, result); } catch (error) { /* ignore */ }
        }
        return result;
      },
      destroy: function () { destroyed = true; },
    };
  };

  KlyroCaptcha.autoInit = function () {
    if (typeof document === "undefined") return;
    const containers = document.querySelectorAll("[data-klyro-captcha]");
    for (const container of containers) {
      if (container.dataset.klyroCaptchaReady === "1") continue;
      const marker = container.getAttribute("data-klyro-captcha");
      if (marker === "invisible") continue;
      const attributeKey = container.getAttribute("data-site-key");
      const siteKey = attributeKey || (marker && marker !== "true" ? marker : KlyroCaptcha.siteKey);
      try {
        KlyroCaptcha.render(container, {
          siteKey: siteKey,
          action: container.getAttribute("data-action") || "",
          lang: container.getAttribute("data-lang") || "",
          theme: container.getAttribute("data-theme") || "",
        });
        container.dataset.klyroCaptchaReady = "1";
      } catch (error) { /* leave the container alone */ }
    }
  };

  KlyroCaptcha.Widget = Widget;

  if (typeof window !== "undefined") global.KlyroCaptcha = KlyroCaptcha;
  if (typeof globalThis !== "undefined") globalThis.KlyroCaptcha = KlyroCaptcha;

  if (typeof document !== "undefined") {
    ensureStyles();
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", function () { KlyroCaptcha.autoInit(); });
    } else {
      KlyroCaptcha.autoInit();
    }
  }
})(typeof window !== "undefined" ? window : globalThis);
