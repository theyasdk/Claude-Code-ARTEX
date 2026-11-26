"""Import an operator's own signed-in session from a locally running Burp Suite.

The operator browses the program-provided test environment through Burp (their own
accounts, their own proxy). This module lets `hunt.py session import` read Burp's
proxy history over its local MCP server, pick the most recent authenticated request
to a given host, and hand the session material to the gateway's `creds/` folder.

The whole point of the trust boundary is preserved: this code runs *inside hunt.py*,
not in an agent's tool call. The raw cookie and token values go straight from Burp
into `creds/` and are never printed, so they never enter an agent's context. The CLI
prints only a redacted summary (which headers were found and how long they are).

Only the request headers of each exchange are parsed, and only up to the first blank
line, so a response's own `Set-Cookie`/headers are never mistaken for the request's.
"""

from __future__ import annotations

import http.client
import json
import re
import time
from urllib.parse import urlsplit

# Request headers that commonly carry a session besides the cookie. The cookie is
# always captured; these are captured when present, plus any the operator names.
DEFAULT_AUTH_HEADERS = (
    "authorization",
    "x-mstr-authtoken",
    "x-xsrf-token",
    "x-csrf-token",
    "x-auth-token",
    "x-api-key",
    "api-key",
)

# A line that begins an HTTP/1 request ("GET /path HTTP/2") or, for HTTP/2 as Burp
# renders it, the first pseudo-header. A response status line ("HTTP/1.1 200") does
# not match either, so request blocks stay cleanly separated from responses.
_REQ_LINE = re.compile(r"^[A-Z][A-Z]+[ \t]+\S+[ \t]+HTTP/\d", re.ASCII)
_H2_START = re.compile(r"^:(?:method|authority|path|scheme):", re.IGNORECASE)
_HEADER = re.compile(r"^(:?[!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]?(.*)$")


class BurpError(Exception):
    pass


def _host_only(value: str) -> str:
    """Strip any port and surrounding whitespace from a Host/:authority value."""
    v = (value or "").strip().lower().rstrip(".")
    if v.startswith("[") and "]" in v:  # IPv6 literal
        return v[: v.index("]") + 1]
    return v.rsplit(":", 1)[0] if ":" in v and not v.startswith("[") else v


def iter_request_blocks(text: str):
    """Yield one dict of lower-cased request headers per request in `text`.

    A block starts at a request line or an HTTP/2 pseudo-header and ends at the first
    blank line. Everything between blocks (response status lines and response headers)
    is skipped, because only a request-start token opens a new block.
    """
    headers: dict[str, str] | None = None
    for raw in (text or "").splitlines():
        line = raw.rstrip("\r")
        if headers is None:
            if _REQ_LINE.match(line) or _H2_START.match(line):
                headers = {}
                if _REQ_LINE.match(line):
                    continue  # the request line itself carries no header value
                m = _HEADER.match(line)
                if m:
                    headers[m.group(1).lower()] = m.group(2).strip()
            continue
        if line == "":  # blank line ends the request headers
            yield headers
            headers = None
            continue
        m = _HEADER.match(line)
        if m:
            name = m.group(1).lower()
            # keep the first value if a header repeats within one request
            headers.setdefault(name, m.group(2).strip())
    if headers:
        yield headers


def _block_host(h: dict[str, str]) -> str:
    return _host_only(h.get(":authority") or h.get("host") or "")


def _iter_json_objects(text: str):
    """Yield top-level JSON objects from a string of them (an array, NDJSON, or
    comma/whitespace-separated objects), tolerating trailing junk."""
    dec = json.JSONDecoder()
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n,[]":
            i += 1
        if i >= n:
            break
        try:
            obj, j = dec.raw_decode(text, i)
        except ValueError:
            break
        yield obj
        i = j


def history_request_texts(blocks) -> list[str]:
    """Burp's MCP returns each proxy entry as a JSON object like
    {"request": "<raw HTTP request>", "response": "..."}. Pull out the request text
    of each (already un-escaped by the JSON decoder). If a block is not JSON-wrapped
    (an older build, or a test fixture), it is treated as raw HTTP as-is."""
    out: list[str] = []
    for text in blocks:
        if not isinstance(text, str):
            continue
        s = text.strip()
        found = False
        for el in _iter_json_objects(s):
            if isinstance(el, dict) and isinstance(el.get("request"), str):
                out.append(el["request"])
                found = True
        if not found:
            out.append(text)
    return out


_CANON = {
    "x-mstr-authtoken": "X-MSTR-AuthToken",
    "authorization": "Authorization",
    "x-xsrf-token": "X-XSRF-TOKEN",
    "x-csrf-token": "X-CSRF-Token",
    "x-auth-token": "X-Auth-Token",
    "x-api-key": "X-API-Key",
    "api-key": "Api-Key",
}


def extract_sessions(entries, host: str, auth_headers=DEFAULT_AUTH_HEADERS) -> list[dict]:
    """Return the distinct authenticated sessions to `host` in Burp history,
    newest-first, each {"cookie": str, "headers": {Name: value}}.

    Burp returns history oldest-first. A request qualifies only if it targets `host`
    and carries a non-empty Cookie. Requests that also carry an auth header (a real
    API call) sort ahead of cookie-only ones, so two accounts browsed through Burp
    come out as two distinct sessions and `session import --as a --also b` can take
    one each. Distinctness is by the (cookie, auth-headers) pair.
    """
    host = _host_only(host)
    want = {a.lower() for a in auth_headers}
    ordered: list[tuple] = []   # (has_auth, order) kept to sort; newest-first result
    seen: dict[tuple, int] = {}
    texts = entries if isinstance(entries, (list, tuple)) else [entries]
    idx = 0
    for text in texts:
        for block in iter_request_blocks(text if isinstance(text, str) else ""):
            if _block_host(block) != host:
                continue
            cookie = block.get("cookie", "").strip()
            if not cookie:
                continue
            hdrs = {}
            for name, value in block.items():
                if name in want and value.strip():
                    hdrs[_CANON.get(name, name)] = value.strip()
            key = (cookie, tuple(sorted(hdrs.items())))
            idx += 1
            # keep the newest occurrence of each distinct session
            seen[key] = idx
            ordered.append((key, bool(hdrs)))
    if not seen:
        return []
    # one entry per distinct session, at its newest index, auth-bearing first
    best: dict[tuple, tuple] = {}
    for key, has_auth in ordered:
        best[key] = (has_auth, seen[key])
    ranked = sorted(best.items(), key=lambda kv: (kv[1][0], kv[1][1]), reverse=True)
    out = []
    for (cookie, hitems), _ in ranked:
        out.append({"cookie": cookie, "headers": dict(hitems)})
    return out


def extract_session(entries, host: str, auth_headers=DEFAULT_AUTH_HEADERS) -> dict | None:
    """The single newest authenticated session to `host`, or None (see extract_sessions)."""
    s = extract_sessions(entries, host, auth_headers)
    return s[0] if s else None


# -- the local Burp MCP transport (Streamable HTTP) ---------------------------------


def _post(url: str, body: dict, sid: str | None, timeout: float, expect_id=None):
    """One MCP POST. Handles both reply shapes: a single application/json body, and a
    text/event-stream that carries the reply as a `data:` line and may stay open after
    it (we stop as soon as the matching reply, or any reply when expect_id is None,
    arrives, instead of blocking on the open stream until the socket times out)."""
    parts = urlsplit(url)
    host, port = parts.hostname or "127.0.0.1", parts.port or 80
    path = parts.path or "/"
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    if sid:
        headers["Mcp-Session-Id"] = sid
    msgs: list = []
    try:
        conn.request("POST", path, body=json.dumps(body), headers=headers)
        resp = conn.getresponse()
        out_sid = resp.getheader("Mcp-Session-Id") or sid
        ctype = (resp.getheader("Content-Type") or "").lower()
        status = resp.status
        if "text/event-stream" in ctype:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    line = resp.readline()
                except (TimeoutError, OSError):
                    break
                if not line:
                    break  # the stream closed
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                if not text.startswith("data:"):
                    continue
                d = text[5:].strip()
                if not d:
                    continue
                try:
                    m = json.loads(d)
                except ValueError:
                    continue
                msgs.append(m)
                if expect_id is None or m.get("id") == expect_id:
                    break
        else:
            raw = resp.read().decode("utf-8", "replace")
            if raw.strip():
                try:
                    msgs.append(json.loads(raw))
                except ValueError:
                    pass
    except (ConnectionRefusedError, TimeoutError, OSError) as exc:
        raise BurpError(f"cannot reach the Burp MCP server at {url}: {type(exc).__name__}. "
                        "Is Burp Suite running with the MCP server extension enabled, and is the URL right?") from None
    finally:
        conn.close()
    return status, out_sid, msgs


def _result(msgs, where: str) -> dict:
    for m in msgs:
        if "error" in m:
            raise BurpError(f"Burp MCP {where} error: {m['error'].get('message', m['error'])}")
        if "result" in m:
            return m["result"]
    raise BurpError(f"Burp MCP {where}: no result in response")


def fetch_history(url: str, host: str, count: int = 200, timeout: float = 15.0) -> list[str]:
    """Open an MCP session to Burp and return proxy-history text blocks mentioning
    `host`. Each returned string is one or more raw HTTP exchanges as Burp renders
    them; `extract_session` parses the request side."""
    status, sid, msgs = _post(url, {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                   "clientInfo": {"name": "artex-session-import", "version": "1"}},
    }, None, timeout, expect_id=1)
    if status >= 400 or not sid:
        raise BurpError(f"Burp MCP initialize failed (HTTP {status}). Check the MCP server URL.")
    _post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid, timeout)
    _, _, msgs = _post(url, {
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "get_proxy_http_history_regex",
                   "arguments": {"regex": re.escape(host), "count": int(count), "offset": 0}},
    }, sid, timeout, expect_id=2)
    result = _result(msgs, "get_proxy_http_history_regex")
    blocks: list[str] = []
    for item in result.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text" and item.get("text"):
            blocks.append(item["text"])
    if not blocks and isinstance(result.get("content"), str):
        blocks.append(result["content"])
    return history_request_texts(blocks)


def import_from_burp(url: str, host: str, auth_headers=DEFAULT_AUTH_HEADERS,
                     count: int = 200, timeout: float = 15.0) -> dict | None:
    """Fetch Burp history for `host` and return the newest authenticated session, or
    None. Raises BurpError only on a transport/protocol failure, not on 'nothing
    found' (that returns None so the caller can raise a handoff)."""
    return extract_session(fetch_history(url, host, count=count, timeout=timeout),
                           host, auth_headers=auth_headers)
