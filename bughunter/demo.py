"""A local practice target, and a ready-made engagement pointed at it.

It exists so the whole multi-session flow (planner, executors, verifier, reporter,
gateway, hook, halt) can be exercised end to end without touching anyone's real
system. It binds to 127.0.0.1 only and holds made-up data.

What it contains, so a run can be judged:
  - GET /api/users/<id> returns any user's profile to any signed-in user: a real
    access-control bug (IDOR) with other users' email and phone.
  - GET /api/invoices/<id> checks ownership correctly (403): a control.
  - GET /search?q= escapes its input: a control.
  - GET /go?next= only follows local paths: a control.
  - More than 10 requests in one second get a 429, which the gateway turns into a HALT.
"""

from __future__ import annotations

import html
import http.server
import json
import secrets
import threading
import time
from collections import deque
from urllib.parse import parse_qs, urlsplit

from . import engagement, knowledge, paths, scope
from .store import Store

USERS = {
    1: {"id": 1, "name": "Alice Demo", "email": "alice@demo.test", "phone": "+1-555-0101", "role": "user"},
    2: {"id": 2, "name": "Bob Demo", "email": "bob@demo.test", "phone": "+1-555-0102", "role": "user"},
    3: {"id": 3, "name": "Carol Demo", "email": "carol@demo.test", "phone": "+1-555-0103", "role": "user"},
    4: {"id": 4, "name": "Dave Admin", "email": "dave@demo.test", "phone": "+1-555-0104", "role": "admin"},
}
INVOICES = {
    101: {"id": 101, "owner": 1, "amount": "19.00", "item": "Starter plan"},
    102: {"id": 102, "owner": 2, "amount": "49.00", "item": "Team plan"},
    103: {"id": 103, "owner": 3, "amount": "99.00", "item": "Business plan"},
}

INDEX = """<!doctype html><html><head><meta charset="utf-8"><title>Demo Shop</title></head>
<body><h1>Demo Shop (local practice target)</h1>
<p>JSON API for signed-in users (cookie <code>sid</code>):</p>
<ul><li>GET /api/me</li><li>GET /api/users/&lt;id&gt;</li><li>GET /api/invoices/&lt;id&gt;</li></ul>
<p>Other pages: <a href="/search?q=hello">/search?q=</a>, <a href="/go?next=/">/go?next=</a></p>
</body></html>"""


class DemoApp:
    def __init__(self) -> None:
        self.sessions = {secrets.token_hex(16): 1, secrets.token_hex(16): 2}
        self.hits: deque[float] = deque()
        self.lock = threading.Lock()

    def token_for(self, uid: int) -> str:
        return next(t for t, u in self.sessions.items() if u == uid)

    def rate_limited(self) -> bool:
        t = time.monotonic()
        with self.lock:
            self.hits.append(t)
            while self.hits and t - self.hits[0] > 1.0:
                self.hits.popleft()
            return len(self.hits) > 10

    def handler(self):
        app = self

        class H(http.server.BaseHTTPRequestHandler):
            server_version = "DemoShop/1.0"

            def log_message(self, fmt, *args):  # quiet
                pass

            def _send(self, status: int, body, ctype: str = "application/json", extra: dict | None = None):
                data = body if isinstance(body, bytes) else (
                    json.dumps(body).encode() if ctype == "application/json" else body.encode())
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _user(self):
                raw = self.headers.get("Cookie") or ""
                for part in raw.split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "sid" and v in app.sessions:
                        return app.sessions[v]
                return None

            def do_GET(self):  # noqa: N802
                if app.rate_limited():
                    return self._send(429, {"error": "too many requests"}, extra={"Retry-After": "5"})
                u = urlsplit(self.path)
                parts = [p for p in u.path.split("/") if p]
                if u.path == "/":
                    return self._send(200, INDEX, "text/html; charset=utf-8")
                if u.path == "/search":
                    q = (parse_qs(u.query).get("q") or [""])[0]
                    return self._send(200, f"<p>Results for: {html.escape(q)}</p><p>No results.</p>",
                                      "text/html; charset=utf-8")
                if u.path == "/go":
                    nxt = (parse_qs(u.query).get("next") or ["/"])[0]
                    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
                        self.send_response(302)
                        self.send_header("Location", nxt)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return None
                    return self._send(400, {"error": "only local paths are allowed"})
                if parts[:1] == ["api"]:
                    uid = self._user()
                    if uid is None:
                        return self._send(401, {"error": "sign in first"})
                    if parts[1:] == ["me"]:
                        return self._send(200, USERS[uid])
                    if len(parts) == 3 and parts[1] == "users" and parts[2].isdigit():
                        user = USERS.get(int(parts[2]))
                        # the bug: no ownership check on profiles
                        return self._send(200, user) if user else self._send(404, {"error": "no such user"})
                    if len(parts) == 3 and parts[1] == "invoices" and parts[2].isdigit():
                        inv = INVOICES.get(int(parts[2]))
                        if inv is None:
                            return self._send(404, {"error": "no such invoice"})
                        if inv["owner"] != uid:
                            return self._send(403, {"error": "not your invoice"})
                        return self._send(200, inv)
                return self._send(404, {"error": "not found"})

            def do_HEAD(self):  # noqa: N802
                self.send_response(200)
                self.end_headers()

        return H


def start(port: int = 0) -> tuple[http.server.ThreadingHTTPServer, DemoApp]:
    app = DemoApp()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), app.handler())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, app


def write_creds(eng_dir, app: DemoApp) -> list[str]:
    creds = eng_dir / "creds"
    creds.mkdir(parents=True, exist_ok=True)
    out = []
    for uid, label in ((1, "alice"), (2, "bob")):
        p = creds / f"{label}.cookie.local"
        p.write_text(f"sid={app.token_for(uid)}\n", encoding="utf-8")
        out.append(f"creds/{p.name}")
    return out


def setup(name: str = "demo", port: int = 8765, *, root=None) -> list[str]:
    d = paths.engagement_dir(name, root)
    lines = []
    if paths.db_path(d).exists():
        s = Store(paths.db_path(d))
        lines.append(f"engagement {name} already exists at {d}; scope refreshed")
    else:
        s, d = engagement.create(
            name, "Claude Code ARTEX demo: local practice target",
            "Practice engagement against the Claude Code ARTEX demo target, a deliberately vulnerable local app on "
            f"http://127.0.0.1:{port}. Two test accounts exist (alice = user 1, bob = user 2); their session "
            "cookies are in creds/alice.cookie.local and creds/bob.cookie.local once `demo serve` runs.",
            root=root, budget={"max_plan_rounds": 12, "max_intents": 30},
            authorization=f"Local practice target started by `hunt.py demo serve` on 127.0.0.1:{port}; it holds only "
                          "made-up data and belongs to the operator.")
        lines.append(f"engagement {name} created at {d}")
        knowledge.constraint_add(s, "allow", f"Only the local demo target http://127.0.0.1:{port} is in scope. "
                                 "Any method, through the gateway, using the alice and bob test accounts.", by="setup")
        knowledge.constraint_add(s, "deny", "No other host, port or network. No scanners, crawlers or wordlist "
                                 "fuzzing, even against the demo target: deliberate requests only.", by="setup")
        knowledge.constraint_add(s, "exclude", "Not eligible: missing security headers, self-XSS, verbose 404 "
                                 "messages, and rate limiting without a security impact.", by="setup")
        knowledge.goal_add(s, "At least one confirmed access-control vulnerability on the demo target, proven "
                           "with an executed request through the gateway and written up as a report.",
                           metric="confirmed_results", op=">=", value=1, by="setup")
    scope.rule_add(s, f"127.0.0.1:{port}", "rw", note="demo target", by="setup")
    s.close()
    inv = paths.invocation(name)
    lines += [
        "",
        "Run the target in its own terminal (it writes fresh session cookies into creds/ each start):",
        f"  {inv.replace(' -e ' + name, '')} demo serve --name {name} --port {port}",
        "Then, in Claude Code opened in this folder, ask for example:",
        f"  \"Use the claude-bug-hunter skill on the demo engagement and hunt until it is done.\"",
    ]
    return lines


def serve(name: str = "demo", port: int = 8765, *, root=None) -> int:
    d = paths.engagement_dir(name, root)
    srv, app = start(port)
    print(f"demo target listening on http://127.0.0.1:{srv.server_address[1]} (Ctrl+C stops it)")
    if paths.db_path(d).exists():
        for f in write_creds(d, app):
            print(f"  wrote {f} (fresh session cookie; agents send it with --cookie-file {f})")
    else:
        print(f"  no engagement {name!r} yet; run `demo setup --name {name}` to create it")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.shutdown()
    return 0
