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
