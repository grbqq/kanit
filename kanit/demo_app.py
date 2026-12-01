"""A deliberately vulnerable demo app used to prove that kanit's verdicts are real.

Two modes:

* ``vulnerable`` — ``GET /api/users/{id}`` returns any user to any logged-in
  session: a classic IDOR / broken object-level authorization.
* ``secure`` — the same endpoint only returns the caller's own record.

The secure mode matters as much as the vulnerable one: it is how we test that
kanit does not invent findings when there is nothing to find.

Run standalone:

    python -m kanit.demo_app --mode vulnerable --port 8765
"""

from __future__ import annotations

import argparse
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    1: {"id": 1, "user": "alice", "email": "alice@kanit.demo", "note": "alice-public-note"},
    2: {
        "id": 2,
        "user": "bob",
        "email": "bob@kanit.demo",
        "secret": "BOB-PRIVATE-NOTE-7f3a",
    },
    3: {"id": 3, "user": "carol", "email": "carol@kanit.demo", "note": "carol-public-note"},
}
BY_NAME = {u["user"]: u for u in USERS.values()}


class DemoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "kanit-demo/0.1"

    # -- helpers ---------------------------------------------------------
    def _json(self, status: int, payload: dict, extra_headers: dict = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _session_user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            if "=" not in part:
                continue
            name, value = part.strip().split("=", 1)
            if name == "session":
                return self.server.sessions.get(value)
        return None

    def log_message(self, fmt, *args):  # keep test output clean
        pass

    # -- routes ----------------------------------------------------------
    def do_POST(self):
        if self.path != "/login":
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw or b"{}")
        except ValueError:
            self._json(400, {"error": "invalid json"})
            return
        user = BY_NAME.get(str(payload.get("user", "")))
        if not user:
            self._json(401, {"error": "unknown user"})
            return
        token = secrets.token_hex(16)
        self.server.sessions[token] = user["id"]
        self._json(
            200,
            {"ok": True, "user": user["user"], "id": user["id"]},
            {"Set-Cookie": "session=%s; Path=/; HttpOnly" % token},
        )

    def do_GET(self):
        if self.path == "/health":
            self._json(200, {"status": "ok", "mode": self.server.mode})
            return

        user_id = self._session_user()
        if user_id is None:
            self._json(401, {"error": "login required"})
            return

        if self.path == "/api/me":
            self._json(200, USERS[user_id])
            return

        if self.path.startswith("/api/users/"):
            try:
                target_id = int(self.path.rsplit("/", 1)[1])
            except ValueError:
                self._json(400, {"error": "bad id"})
                return
            if target_id not in USERS:
                self._json(404, {"error": "no such user"})
                return
            if self.server.mode == "secure" and target_id != user_id:
                self._json(403, {"error": "forbidden"})
                return
            self._json(200, USERS[target_id])
            return

        self._json(404, {"error": "not found"})


class DemoServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, mode="vulnerable"):
        super().__init__(address, DemoHandler)
        self.mode = mode
        self.sessions = {}


def serve(port: int = 0, mode: str = "vulnerable"):
    """Start the demo app on a background thread. Returns (server, thread, url)."""
    server = DemoServer(("127.0.0.1", port), mode=mode)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = "http://127.0.0.1:%d" % server.server_address[1]
    return server, thread, url


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="kanit demo app (intentionally vulnerable)")
    parser.add_argument("--mode", choices=("vulnerable", "secure"), default="vulnerable")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    server = DemoServer(("127.0.0.1", args.port), mode=args.mode)
    print("kanit demo app [%s] listening on %s" % (args.mode, "http://127.0.0.1:%d" % args.port))
    print("users: alice, bob (has secret), carol")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
