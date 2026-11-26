"""The Burp proxy-history session extractor (bughunter/burp.py).

These exercise the pure parser with synthetic raw-HTTP text, so no real Burp and no
real secrets are involved. The MCP transport is not exercised here (it needs a live
Burp); the parser is where the logic worth testing lives.
"""

from __future__ import annotations

import unittest

from bughunter import burp

H1 = (
    "GET /MicroStrategyLibrary/api/sessions/userInfo HTTP/2\r\n"
    "Host: bugbounty.cloud.microstrategy.com\r\n"
    "Cookie: iSession=COOKIEV1; JSESSIONID=JS1\r\n"
    "X-MSTR-AuthToken: TOKENV1\r\n"
    "Accept: application/json\r\n"
    "\r\n"
    "HTTP/2 200 OK\r\n"
    "Set-Cookie: iSession=SHOULD_NOT_BE_PICKED; Path=/\r\n"
    "Content-Type: application/json\r\n"
    "\r\n"
    '{"id":"u1"}\r\n'
)

H2 = (
    ":method: GET\n"
    ":path: /MicroStrategyLibrary/api/library\n"
    ":authority: bugbounty.cloud.microstrategy.com\n"
    ":scheme: https\n"
    "cookie: iSession=COOKIEV2\n"
    "x-mstr-authtoken: TOKENV2\n"
    "\n"
)

OTHER_HOST = (
    "GET / HTTP/1.1\r\n"
    "Host: www.strategy.com\r\n"
    "Cookie: other=NOPE\r\n"
    "\r\n"
)

NO_COOKIE = (
    "GET /public HTTP/1.1\r\n"
    "Host: bugbounty.cloud.microstrategy.com\r\n"
    "Accept: */*\r\n"
    "\r\n"
)


class BurpParser(unittest.TestCase):
    HOST = "bugbounty.cloud.microstrategy.com"

    def test_request_blocks_ignore_response_headers(self):
        blocks = list(burp.iter_request_blocks(H1))
        self.assertEqual(len(blocks), 1)  # the response is not a second request
        b = blocks[0]
        self.assertEqual(b["host"], self.HOST)
        self.assertEqual(b["cookie"], "iSession=COOKIEV1; JSESSIONID=JS1")
        self.assertNotIn("set-cookie", b)  # the response's Set-Cookie never leaks in

    def test_extract_picks_cookie_and_token(self):
        sess = burp.extract_session([H1], self.HOST)
        self.assertEqual(sess["cookie"], "iSession=COOKIEV1; JSESSIONID=JS1")
        self.assertEqual(sess["headers"], {"X-MSTR-AuthToken": "TOKENV1"})

    def test_http2_pseudo_headers(self):
        sess = burp.extract_session([H2], self.HOST)
        self.assertEqual(sess["cookie"], "iSession=COOKIEV2")
        self.assertEqual(sess["headers"]["X-MSTR-AuthToken"], "TOKENV2")

    def test_newest_matching_wins_and_other_hosts_ignored(self):
        # Burp returns oldest-first; the last matching block is the newest session.
        sess = burp.extract_session([H1, OTHER_HOST, H2], self.HOST)
        self.assertEqual(sess["cookie"], "iSession=COOKIEV2")

    def test_no_authenticated_request_returns_none(self):
        self.assertIsNone(burp.extract_session([OTHER_HOST, NO_COOKIE], self.HOST))

    def test_host_port_is_stripped(self):
        self.assertEqual(burp._host_only("Example.COM:443"), "example.com")
        sess = burp.extract_session([H1], "bugbounty.cloud.microstrategy.com:443")
        self.assertIsNotNone(sess)

    def test_single_concatenated_blob(self):
        # Several exchanges in one text item (one content block) still split correctly.
        sess = burp.extract_session([H1 + H2], self.HOST)
        self.assertEqual(sess["cookie"], "iSession=COOKIEV2")

    def test_extra_auth_header_opt_in(self):
        req = ("GET /x HTTP/1.1\r\nHost: %s\r\nCookie: s=V\r\nX-Weird-Auth: WV\r\n\r\n" % self.HOST)
        base = burp.extract_session([req], self.HOST)
        self.assertEqual(base["headers"], {})  # not captured by default
        opt = burp.extract_session([req], self.HOST, auth_headers=burp.DEFAULT_AUTH_HEADERS + ("x-weird-auth",))
        self.assertEqual(opt["headers"], {"x-weird-auth": "WV"})


if __name__ == "__main__":
    unittest.main()
