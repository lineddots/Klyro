import json
import os
import socket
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
    webdecoy_property_id = "11111111-2222-3333-4444-555555555555"
    webdecoy_scanner_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    environment["WEBDECOY_PROPERTY_ID"] = webdecoy_property_id
    environment["WEBDECOY_SCANNER_ID"] = webdecoy_scanner_id
    webdecoy_tag = (
        '<script async src="https://cdn.webdecoy.com/bot-detection/v1/bot-detection.min.js" '
        f'data-aid="{webdecoy_property_id}" data-sid="{webdecoy_scanner_id}"></script>'
    )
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

        with urllib.request.urlopen(base + "/", timeout=3) as response:
            page = response.read().decode()
            assert response.headers.get_content_type() == "text/html", response.headers
            assert "<title>Klyro | Play and create worlds</title>" in page
            assert page.count(webdecoy_tag) == 1 and page.index(webdecoy_tag) < page.index("</head>")
            csp = response.headers.get("Content-Security-Policy", "")
            assert "script-src 'self' 'unsafe-inline' https://cdn.webdecoy.com" in csp, csp
            assert "connect-src 'self' https://ingest.webdecoy.com https://api.webdecoy.com" in csp, csp
            assert "worker-src 'self' blob: chrome:" in csp, csp

        with urllib.request.urlopen(base + "/compare", timeout=3) as response:
            page = response.read().decode()
            assert response.headers.get_content_type() == "text/html", response.headers
            assert "<title>Roblox vs Klyro | Feature comparison</title>" in page
            assert "Klyro today" in page
            assert page.count(webdecoy_tag) == 1 and page.index(webdecoy_tag) < page.index("</head>")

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
