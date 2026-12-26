import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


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


with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
base = "http://127.0.0.1:" + str(port)

with tempfile.TemporaryDirectory(prefix="klyro-backend-test-") as data_dir:
    environment = os.environ.copy()
    environment.pop("KLYRO_PORT", None)
    environment["PORT"] = str(port)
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
        status, payload = request(base, "/api/v1/bot/detect", "POST", {
            "sessionId": bot_session,
            "phase": "initial",
            "page": "/",
            "flags": ["webgl_unavailable", "iframe_other_mismatch"],
        })
        assert status == 200 and payload.get("score") == 0, (status, payload)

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
