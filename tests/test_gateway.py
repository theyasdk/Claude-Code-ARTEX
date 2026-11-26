"""The egress gateway against a local HTTP server."""

from __future__ import annotations

import gzip
import http.server
import json
import threading
import time
import unittest

from helpers import EngagementCase
from bughunter import gateway, scope, work
from bughunter.gates import Backoff, Halted, Refused
from bughunter.store import loads


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        p = self.path.split("?")[0]
        if p == "/ok":
            return self._send(200, b"hello")
        if p == "/cookie":
            return self._send(200, b"set", {"Set-Cookie": "sid=abcdefghijklmnop123456; Path=/; HttpOnly"})
        if p == "/echo":
            return self._send(200, json.dumps(dict(self.headers.items())).encode(), {"Content-Type": "application/json"})
        if p == "/redirect":
            return self._send(302, b"", {"Location": "http://elsewhere.test/landing"})
        if p == "/404":
            return self._send(404, b"nope")
        if p == "/429":
            return self._send(429, b"slow down", {"Retry-After": "60"})
        if p == "/503":
            return self._send(503, b"unavailable")
        if p == "/slow":
            time.sleep(1.3)
            return self._send(200, b"late")
        if p == "/blocked":
            return self._send(403, b"<h1>Access blocked</h1> requests that look like automated scanning")
        if p == "/token":
            return self._send(200, b'{"csrf": "tok_abcdef123456"}', {"Content-Type": "application/json"})
        if p == "/gzip":
            return self._send(200, gzip.compress(b"compressed hello"), {"Content-Encoding": "gzip"})
        return self._send(404, b"?")

    do_POST = do_GET


class Gateway(EngagementCase):
    seed = False

    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        super().setUp()
        self.base = f"http://127.0.0.1:{self.port}"
        self.hostkey = f"127.0.0.1:{self.port}"
        scope.rule_add(self.store, self.hostkey, "rw")
        scope.rule_add(self.store, "*.denied.test", "deny")
        from bughunter import knowledge

        knowledge.constraint_add(self.store, "allow", f"Only {self.hostkey} is in scope.")
        knowledge.goal_add(self.store, "At least one confirmed vulnerability on the local server")
        with self.store.tx():
            self.store.set_meta("config", {"min_interval_s": 0.05, "passive_interval_s": 0.05, "max_wait_s": 5,
                                           "slow_threshold_s": 1.0, "max_4xx_per_min": 3})
        self.gw = gateway.Gateway(self.store, self.dir)

    def get(self, path, **kw):
        return self.gw.request("GET", self.base + path, **kw)

    def test_scope_refusals(self):
        with self.assertRaises(Refused):
            self.gw.request("GET", "http://elsewhere.test/")
        with self.assertRaises(Refused):
            self.gw.request("GET", "https://shop.denied.test/")
        with self.assertRaises(Refused):
            self.gw.request("GET", f"http://127.0.0.1:{self.port + 1}/ok")
        scope.rule_add(self.store, self.hostkey, "ro")
        with self.assertRaises(Refused):
            self.gw.request("POST", self.base + "/ok", data="x=1")
        self.assertEqual(self.get("/ok").status, 200)
        scope.rule_add(self.store, self.hostkey, "rw", https_only=True)
        with self.assertRaises(Refused):
            self.get("/ok")

    def test_logging_saving_and_no_redirects(self):
        r = self.get("/redirect", note="why")
        self.assertEqual(r.status, 302)
        self.assertIn(["Location", "http://elsewhere.test/landing"], r.headers)
        row = self.store.one("SELECT * FROM http_log WHERE seq=?", (r.seq,))
        self.assertEqual((row["status"], row["note"], row["host"]), (302, "why", self.hostkey))
        r2 = self.get("/gzip")
        self.assertEqual(r2.body, b"compressed hello")
        self.assertTrue((self.dir / r2.body_path).exists())
        self.assertEqual((self.dir / r2.body_path).read_bytes(), b"compressed hello")

    def test_secrets_masked_but_sent(self):
        creds = self.dir / "creds"
        (creds / "a.local").write_text("sid=SECRETVALUE1234567890\n", encoding="utf-8")
        r = self.get("/echo", cookie_file="creds/a.local", headers=["Authorization: Bearer abcdefghijklmnopqrstuvwxyz"])
        echoed = json.loads(r.body)
        self.assertEqual(echoed["Cookie"], "sid=SECRETVALUE1234567890")  # the server got the real value
        row = self.store.one("SELECT req_headers FROM http_log WHERE seq=?", (r.seq,))
        self.assertNotIn("SECRETVALUE", row["req_headers"])
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", row["req_headers"])
        r = self.get("/cookie", jar="a")
        sc = [v for k, v in r.headers if k.lower() == "set-cookie"][0]
        self.assertTrue(sc.startswith("sid=<redacted") and "HttpOnly" in sc)
        row = self.store.one("SELECT resp_headers FROM http_log WHERE seq=?", (r.seq,))
        self.assertNotIn("abcdefghijklmnop123456", row["resp_headers"])
        self.assertEqual(self.gw.load_jar("a"), {"sid": "abcdefghijklmnop123456"})
        echoed = json.loads(self.get("/echo", jar="a").body)
        self.assertEqual(echoed["Cookie"], "sid=abcdefghijklmnop123456")
        with self.assertRaises(Refused):
            self.get("/echo", cookie_file="../outside.local")

    def test_session_import_file_sent_and_masked(self):
        info = self.gw.save_session("a", self.hostkey, "iSession=SESSIONCOOKIE12345",
                                    {"X-MSTR-AuthToken": "AUTHTOKENSECRET98765"}, source="burp")
        self.assertEqual(info["cookie_len"], len("iSession=SESSIONCOOKIE12345"))
        # the gateway sends both the cookie and the auth header to the server
        echoed = json.loads(self.get("/echo", session_name="a").body)
        lc = {k.lower(): v for k, v in echoed.items()}
        self.assertEqual(lc["cookie"], "iSession=SESSIONCOOKIE12345")
        self.assertEqual(lc["x-mstr-authtoken"], "AUTHTOKENSECRET98765")
        # neither value appears in the request log
        r = self.get("/echo", session_name="a")
        row = self.store.one("SELECT req_headers FROM http_log WHERE seq=?", (r.seq,))
        self.assertNotIn("SESSIONCOOKIE", row["req_headers"])
        self.assertNotIn("AUTHTOKENSECRET", row["req_headers"])
        # the legacy files are written too, so --cookie-file and {{var:a_token}} keep working
        self.assertEqual((self.dir / "creds" / "a.local").read_text(encoding="utf-8"),
                         "iSession=SESSIONCOOKIE12345")
        self.assertEqual(self.gw.load_vars()["a_token"], "AUTHTOKENSECRET98765")
        from bughunter.gates import NotFound
        with self.assertRaises(NotFound):
            self.get("/echo", session_name="nope")

    def test_extract_and_substitute(self):
        r = self.get("/token", extracts=['csrf="csrf": "([^"]+)"'])
        self.assertEqual(r.extracted, [("csrf", len("tok_abcdef123456"))])
        echoed = json.loads(self.get("/echo", headers=["X-CSRF: {{var:csrf}}"]).body)
        self.assertEqual(echoed["X-CSRF"], "tok_abcdef123456")

    def test_halts(self):
        r = self.get("/429")
        self.assertIsNotNone(r.halt)
        with self.assertRaises(Halted):
            self.get("/ok")
        work.halt_clear(self.store, "checked by the operator", by="main")
        self.assertIsNone(self.get("/503", expect_error=True).halt)
        self.assertIsNotNone(self.get("/503").halt)
        work.halt_clear(self.store, "checked by the operator", by="main")
        self.assertIsNotNone(self.get("/blocked").halt)
        work.halt_clear(self.store, "checked by the operator", by="main")
        self.assertIsNotNone(self.get("/slow").halt)

    def test_fourxx_budget(self):
        with self.store.tx():
            self.store.set_meta("config", {"min_interval_s": 0.05, "max_wait_s": 0.5, "max_4xx_per_min": 2})
        self.get("/404")
        self.get("/404")
        with self.assertRaises(Backoff):
            self.get("/ok")
        row = self.store.one("SELECT error FROM http_log ORDER BY seq DESC LIMIT 1")
        self.assertIn("4xx", row["error"])

    def test_pacing(self):
        with self.store.tx():
            self.store.set_meta("config", {"min_interval_s": 0.4, "max_wait_s": 5})
        t0 = time.monotonic()
        for _ in range(3):
            self.get("/ok")
        self.assertGreaterEqual(time.monotonic() - t0, 0.75)

    def test_size_limits(self):
        with self.assertRaises(Refused):
            self.get("/ok", headers=["X-Big: " + "a" * 9000])

    def test_intent_cancel_and_steer(self):
        self.session("x", "executor")
        iid, _ = work.intent_add(self.store, f"Check the echo endpoint on {self.base}/echo for header reflection",
                                 hosts=[self.hostkey])
        work.next_work(self.store, "x")
        work.steer_add(self.store, iid, "only check the X-Forwarded-Host header", by="main")
        r = self.get("/echo", intent=iid)
        self.assertEqual([s["text"] for s in r.steers], ["only check the X-Forwarded-Host header"])
        work.intent_cancel(self.store, iid, "operator stop", by="main")
        with self.assertRaises(Refused):
            self.get("/echo", intent=iid)

    def test_assets_registered(self):
        self.get("/ok")
        self.get("/ok")
        keys = {r["key"] for r in self.store.q("SELECT key FROM assets")}
        self.assertIn(self.hostkey, keys)
        self.assertIn(self.hostkey + "/ok", keys)
        ep = self.store.one("SELECT attrs FROM assets WHERE key=?", (self.hostkey + "/ok",))
        self.assertEqual(loads(ep["attrs"])["methods"], ["GET"])


if __name__ == "__main__":
    unittest.main()
