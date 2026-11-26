"""The egress gateway: the only way agents send traffic to target hosts.

Every request is checked against the recorded scope, paced on one engagement-wide
schedule (every session shares one IP), held back while the rolling count of 4xx
answers is at its limit, logged with secrets masked, and saved as evidence. A
429, a WAF block page, a 502/503/504, a slow answer or a broken connection raises
a HALT that stops all target traffic until the operator clears it.

Why a 4xx budget and not just a rate: edge firewalls score bursts of client
errors, not only request rates. Several parallel workers that each stay polite
can still produce a burst of 404s and 403s together, and that burst is what gets
an IP blocked. Every session shares one IP, so the budget is shared too.
"""

from __future__ import annotations

import gzip
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import const, knowledge, redact, scope, work
from .gates import Backoff, Halted, LocalError, NotFound, Refused, Usage
from .paths import inside
from .store import Store, dumps, loads, now

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
PASSIVE_METHODS = frozenset({"GET", "HEAD"})
VAR_RE = re.compile(r"\{\{var:([A-Za-z0-9_.-]+)\}\}")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")
LOCAL_EXC = (http.client.InvalidURL, ValueError, UnicodeError, TypeError, ssl.SSLCertVerificationError,
             socket.gaierror)


@dataclass
class Response:
    seq: int
    method: str
    url: str
    mode: str
    status: int
    reason: str
    elapsed_ms: int
    headers: list = field(default_factory=list)  # redacted
    body: bytes = b""
    body_path: str | None = None
    truncated: bool = False
    halt: str | None = None
    steers: list = field(default_factory=list)
    extracted: list = field(default_factory=list)

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def decode_body(raw: bytes, encoding: str | None) -> bytes:
    enc = (encoding or "").lower().strip()
    try:
        if enc == "gzip":
            return gzip.decompress(raw)
        if enc == "deflate":
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:
        return raw
    return raw


def undo_msys(path: str) -> str:
    """Git Bash rewrites an argument that looks like a POSIX path into a Windows path."""
    m = re.match(r"^[A-Za-z]:/(?:[^/]+/)*?Git(/.*)$", path)
    return m.group(1) if m else path


class Gateway:
    def __init__(self, store: Store, eng_dir: Path) -> None:
        self.store = store
        self.eng_dir = Path(eng_dir)
        self.creds = self.eng_dir / "creds"
        self.bodies = self.eng_dir / "evidence" / "bodies"

    # -- local session material -------------------------------------------

    def _creds_file(self, name: str) -> Path:
        p = Path(name)
        p = p if p.is_absolute() else self.eng_dir / p
        if not inside(p, self.creds):
            raise Refused("session material is read only from the engagement's creds/ folder")
        if not p.exists():
            raise NotFound(f"{name}: no such file (the operator puts session material in creds/)")
        return p

    def _vars_path(self) -> Path:
        return self.creds / "vars.local.json"

    def load_vars(self) -> dict:
        p = self._vars_path()
        return loads(p.read_text(encoding="utf-8"), {}) if p.exists() else {}

    def _save_vars(self, data: dict) -> None:
        self.creds.mkdir(parents=True, exist_ok=True)
        self._vars_path().write_text(json.dumps(data, indent=1), encoding="utf-8")

    def _subst(self, text: str, data: dict) -> str:
        def rep(m: re.Match) -> str:
            if m.group(1) not in data:
                raise Usage(f"unknown var {m.group(1)!r}: capture it first with --extract {m.group(1)}=<regex>")
            return str(data[m.group(1)])

        return VAR_RE.sub(rep, text)

    def _jar_path(self, name: str) -> Path:
        if not NAME_RE.match(name):
            raise Usage("jar names are letters, digits, '.', '_' or '-'")
        return self.creds / f"{name}.jar.json"

    def load_jar(self, name: str) -> dict:
        p = self._jar_path(name)
        return (loads(p.read_text(encoding="utf-8"), {}) or {}).get("cookies", {}) if p.exists() else {}

    def _session_path(self, name: str) -> Path:
        if not NAME_RE.match(name):
            raise Usage("session names are letters, digits, '.', '_' or '-'")
        return self.creds / f"{name}.session.json"

    def load_session(self, name: str) -> dict:
        """An imported session: {"cookie": str, "headers": {Name: value}, ...}.

        Written by `session import` from the operator's own Burp history; the gateway
        only reads it. Returns {} when there is no such file."""
        p = self._session_path(name)
        if not p.exists():
            raise NotFound(f"no session {name!r}: the operator imports one with "
                           f"`session import --as {name} --host <host>`")
        data = loads(p.read_text(encoding="utf-8"), {}) or {}
        if not isinstance(data, dict):
            raise Usage(f"session {name!r} is malformed")
        return data

    def save_session(self, name: str, host: str, cookie: str, headers: dict, source: str = "burp") -> dict:
        """Write an imported session into creds/ in every shape the hunt uses, and
        return only redacted lengths (never the values). Writes three artifacts:
        creds/<name>.local (the cookie, for --cookie-file), creds/<name>.session.json
        (cookie + headers, for --session), and vars.local.json keys <name>_token and
        <name>_<header> (for {{var:...}} substitution in a --header)."""
        self._session_path(name)  # validates the name
        self.creds.mkdir(parents=True, exist_ok=True)
        cookie = (cookie or "").strip()
        headers = {k: str(v) for k, v in (headers or {}).items() if v is not None and k.lower() != "cookie"}
        if cookie:
            (self.creds / f"{name}.local").write_text(cookie, encoding="utf-8")
        self._session_path(name).write_text(json.dumps(
            {"host": host, "cookie": cookie, "headers": headers, "source": source, "updated_at": now()},
            indent=1), encoding="utf-8")
        data = self.load_vars()
        for hk, hv in headers.items():
            slug = re.sub(r"[^a-z0-9]+", "_", hk.lower()).strip("_")
            if slug:
                data[f"{name}_{slug}"] = hv
        tok = next((headers[p] for p in ("X-MSTR-AuthToken", "Authorization") if p in headers),
                   next(iter(headers.values()), None))
        if tok is not None:
            data[f"{name}_token"] = tok
        self._save_vars(data)
        return {"cookie_len": len(cookie), "headers": {k: len(v) for k, v in headers.items()}}

    def _update_jar(self, name: str, raw_headers: list) -> int:
        jar = self.load_jar(name)
        changed = 0
        for k, v in raw_headers:
            if k.lower() != "set-cookie":
                continue
            first, _, attrs = v.partition(";")
            cname, eq, cval = first.partition("=")
            cname, cval = cname.strip(), cval.strip()
            if not eq or not cname:
                continue
            a = attrs.lower().replace(" ", "")
            if not cval or "max-age=0" in a or "expires=thu,01jan1970" in a:
                changed += int(jar.pop(cname, None) is not None)
            else:
                jar[cname] = cval
                changed += 1
        if changed:
            self.creds.mkdir(parents=True, exist_ok=True)
            self._jar_path(name).write_text(json.dumps({"cookies": jar, "updated_at": now()}), encoding="utf-8")
        return changed

    # -- pacing ------------------------------------------------------------

    def _reserve(self, bucket: str, interval: float, max_wait: float, fields: dict) -> tuple[int, float]:
        with self.store.tx():
            r = self.store.one("SELECT next_slot FROM pacing WHERE bucket=?", (bucket,))
            t = now()
            slot = max(t, float(r["next_slot"]) if r else 0.0)
            if slot - t > max_wait:
                raise Backoff(f"the {bucket} pacing queue is {slot - t:.0f}s deep (limit {max_wait:.0f}s). "
                              "Other work is ahead of you; do something else, then retry.")
            self.store.x("INSERT INTO pacing(bucket, next_slot) VALUES (?, ?) "
                         "ON CONFLICT(bucket) DO UPDATE SET next_slot=excluded.next_slot", (bucket, slot + interval))
            cur = self.store.x(
                "INSERT INTO http_log(ts, session, intent, method, url, host, mode, note, expect_error, req_headers, req_body) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (t, fields["session"], fields["intent"], fields["method"], fields["url"], fields["host"],
                 fields["mode"], fields["note"], int(fields["expect_error"]), fields["req_headers"], fields["req_body"]),
            )
            return int(cur.lastrowid), slot

    def _fourxx_gate(self, seq: int, limit: int, budget_s: float) -> None:
        if limit <= 0:
            return
        waited = 0.0
        while True:
            rows = self.store.q(
                "SELECT done_ts FROM http_log WHERE mode IN ('rw','ro') AND status BETWEEN 400 AND 499 "
                "AND done_ts > ? ORDER BY done_ts", (now() - 60.0,))
            if len(rows) < limit:
                return
            need = float(rows[len(rows) - limit]["done_ts"]) + 60.0 - now() + 0.05
            if waited + need > budget_s:
                with self.store.tx():
                    self.store.x("UPDATE http_log SET error=?, done_ts=? WHERE seq=?",
                                 ("backoff: 4xx budget full", now(), seq))
                raise Backoff(f"{len(rows)} 4xx answers in the last 60 s (limit {limit} per minute across every "
                              f"session); the window frees in {need:.0f}s. Nothing was sent. Do non-traffic work, "
                              "then retry.")
            time.sleep(need)
            waited += need

    # -- connection ----------------------------------------------------------

    def _ssl_context(self, cfg: dict) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ca = cfg.get("proxy_ca")
        if ca:
            p = Path(ca)
            p = p if p.is_absolute() else self.eng_dir / p
            data = p.read_bytes()
            if data.lstrip().startswith(b"-----BEGIN"):
                ctx.load_verify_locations(cafile=str(p))
            else:
                ctx.load_verify_locations(cadata=data)
        return ctx

    def _connect(self, scheme, host, port, path, url, timeout, use_proxy, cfg):
        proxy = cfg.get("upstream_proxy") if use_proxy else ""
        eff = port or (443 if scheme == "https" else 80)
        if proxy:
            phost, _, pport = proxy.rpartition(":")
            if scheme == "https":
                conn = http.client.HTTPSConnection(phost, int(pport), timeout=timeout, context=self._ssl_context(cfg))
                conn.set_tunnel(host, eff)
                return conn, path, True
            return http.client.HTTPConnection(phost, int(pport), timeout=timeout), url, True
        if scheme == "https":
            return http.client.HTTPSConnection(host, eff, timeout=timeout, context=self._ssl_context(cfg)), path, False
        return http.client.HTTPConnection(host, eff, timeout=timeout), path, False

    # -- the request ---------------------------------------------------------

    def request(self, method: str, url: str, *, headers: list[str] | None = None, data: str | bytes | None = None,
                cookie_file: str | None = None, jar: str | None = None, session_name: str | None = None,
                extracts: list[str] | None = None,
                intent: str | None = None, session: str | None = None, note: str = "", expect_error: bool = False,
                timeout: float | None = None, request_target: str | None = None, save: bool = True) -> Response:
        store = self.store
        cfg = store.config()
        method = (method or "").upper()
        if not re.fullmatch(r"[A-Z]{3,12}", method):
            raise Usage(f"bad method {method!r}")
        var_data = self.load_vars()
        url = self._subst(url, var_data)
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise Refused(f"scheme {scheme!r} is not HTTP(S)")
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            raise Usage("the URL has no host")
        try:
            port = parts.port
        except ValueError:
            raise Usage("bad port in URL") from None
        mode, rule, why = scope.classify(scope.rules(store), host, port, scheme)
        hostkey = host if port in (None, 80, 443) else f"{host}:{port}"
        if mode is None or mode == "deny":
            raise Refused(f"{hostkey} is not in scope: {why if mode is None else 'it is marked deny'}. "
                          "Off-scope and deny hosts get no request at all.")
        if mode == "dns":
            raise Refused(f"{hostkey} is DNS-only in scope: no HTTP requests (use `dns`)")
        if rule is not None and rule["https_only"] and scheme != "https":
            raise Refused(f"only HTTPS is in scope for {hostkey}")
        if mode == "ro" and method not in SAFE_METHODS:
            raise Refused(f"{hostkey} is read-only in scope: {method} is refused")
        if mode == "passive" and method not in PASSIVE_METHODS:
            raise Refused(f"{hostkey} is a passive third-party source: GET/HEAD only")
        target = mode in const.TARGET_MODES
        if target:
            h = work.active_halt(store)
            if h is not None:
                raise Halted(f"target traffic is halted ({h['id']}): {h['reason']}. Nobody sends anything until "
                             "the operator has reviewed it and cleared it through main. Do not route around it.")
        steers = []
        if intent:
            it = store.one("SELECT state FROM intents WHERE id=?", (intent,))
            if it is None:
                raise NotFound(f"no intent {intent!r}")
            if it["state"] == "cancelled":
                raise Refused(f"intent {intent} was cancelled: stop sending, record what you have, and end")
            if it["state"] != "running":
                raise Refused(f"intent {intent} is {it['state']}, not running")
            work.renew_ref(store, "intent", intent)
            steers = work.steers_deliver(store, intent)
        b = store.budget()
        if b.get("max_requests"):
            n = int(store.val("SELECT COUNT(*) FROM http_log WHERE imported=0", default=0))
            if n >= int(b["max_requests"]):
                raise Refused(f"the request budget is spent ({n}/{b['max_requests']})")

        hdrs: list[tuple[str, str]] = [("User-Agent", cfg["user_agent"]), ("Accept", "*/*"),
                                       ("Accept-Encoding", "gzip, deflate")]
        if target:
            hdrs += [(k, str(v)) for k, v in (cfg.get("extra_headers") or {}).items()]
        user: list[tuple[str, str]] = []
        for hline in headers or []:
            if ":" not in hline:
                raise Usage(f"bad header {hline!r}: use 'Name: value'")
            k, v = hline.split(":", 1)
            user.append((k.strip(), self._subst(v.strip(), var_data)))
        names = {k.lower() for k, _ in user}
        hdrs = [(k, v) for k, v in hdrs if k.lower() not in names] + user
        cookie_parts = []
        secret_hdr_names: set[str] = set()
        if cookie_file or jar or session_name:
            if not target:
                raise Refused("session material is only ever sent to target hosts")
            if cookie_file:
                cookie_parts.append(self._creds_file(cookie_file).read_text(encoding="utf-8").strip())
            if jar:
                j = self.load_jar(jar)
                if j:
                    cookie_parts.append("; ".join(f"{k}={v}" for k, v in j.items()))
            if session_name:
                sess = self.load_session(session_name)
                ck = str(sess.get("cookie") or "").strip()
                if ck:
                    cookie_parts.append(ck)
                for hk, hv in (sess.get("headers") or {}).items():
                    if hv is None or hk.lower() == "cookie":
                        continue
                    # a session header overrides any the caller set by the same name
                    hdrs = [(k, v) for k, v in hdrs if k.lower() != hk.lower()]
                    hdrs.append((hk, str(hv)))
                    secret_hdr_names.add(hk.lower())
        if cookie_parts:
            existing = [v for k, v in hdrs if k.lower() == "cookie"]
            hdrs = [(k, v) for k, v in hdrs if k.lower() != "cookie"] + [("Cookie", "; ".join(existing + cookie_parts))]
        body: bytes | None = None
        if data is not None:
            body = self._subst(data, var_data).encode("utf-8") if isinstance(data, str) else data
        total = sum(len(k) + len(v) + 4 for k, v in hdrs) + len(url)
        if total > int(cfg["max_header_bytes"]):
            raise Refused(f"headers total {total} bytes (limit {cfg['max_header_bytes']}): oversized requests get "
                          "reset by the edge and look like attacks. Keep requests normal-sized.")
        for k, v in hdrs:
            if len(v) > int(cfg["max_single_header_bytes"]):
                raise Refused(f"header {k} is {len(v)} bytes (limit {cfg['max_single_header_bytes']})")
        if body is not None and len(body) > int(cfg["max_body_bytes"]):
            raise Refused(f"body is {len(body)} bytes (limit {cfg['max_body_bytes']})")

        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if request_target:
            path = undo_msys(request_target)

        bucket = "target" if target else "passive"
        interval = float(cfg["min_interval_s"] if target else cfg["passive_interval_s"])
        req_body = None
        if body:
            req_body = redact.mask_secrets(body[:2000].decode("utf-8", "replace"))
        seq, slot = self._reserve(bucket, interval, float(cfg["max_wait_s"]), {
            "session": session, "intent": intent, "method": method, "url": url, "host": hostkey, "mode": mode,
            "note": note or "", "expect_error": expect_error,
            "req_headers": dumps(redact.redact_headers(hdrs, frozenset(secret_hdr_names))), "req_body": req_body,
        })
        waited = max(0.0, slot - now())
        if waited:
            time.sleep(waited)
        if target:
            self._fourxx_gate(seq, int(cfg["max_4xx_per_min"]), max(0.0, float(cfg["max_wait_s"]) - waited))

        timeout = float(timeout or cfg["request_timeout_s"])
        t0 = time.monotonic()
        conn = None
        proxied = False
        try:
            conn, req_target, proxied = self._connect(scheme, host, port, path, url, timeout, target, cfg)
            skip_host = any(k.lower() == "host" for k, _ in hdrs)
            conn.putrequest(method, req_target, skip_host=skip_host, skip_accept_encoding=True)
            for k, v in hdrs:
                conn.putheader(k, v)
            if body is not None and not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in hdrs):
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            limit = int(cfg["max_response_bytes"])
            raw = resp.read(limit + 1)
            elapsed = time.monotonic() - t0
        except LOCAL_EXC as exc:
            self._fail(seq, f"local: {type(exc).__name__}: {exc}", time.monotonic() - t0)
            raise LocalError(f"[seq {seq}] nothing reached the target: {type(exc).__name__}: {exc}") from None
        except (ConnectionRefusedError, ConnectionResetError, OSError, http.client.HTTPException) as exc:
            elapsed = time.monotonic() - t0
            msg = f"{type(exc).__name__}: {exc}"
            if proxied and isinstance(exc, ConnectionRefusedError):
                self._fail(seq, f"local proxy unreachable: {msg}", elapsed)
                raise LocalError(f"[seq {seq}] the local upstream proxy {cfg['upstream_proxy']} is not reachable; "
                                 "nothing was sent to the target") from None
            if isinstance(exc, ConnectionRefusedError) and _is_loopback(host):
                self._fail(seq, f"local target down: {msg}", elapsed)
                raise LocalError(f"[seq {seq}] {hostkey} refused the connection (a local target that is not "
                                 "running); nothing to halt") from None
            self._fail(seq, msg, elapsed, halted=target)
            if target:
                work.halt_raise(store, f"seq {seq} {method} {url}: {msg}", seq=seq, by=session)
                raise Halted(f"[seq {seq}] {msg}. A broken connection or timeout from a target is an unexpected "
                             "error: target traffic is now HALTED for everyone until the operator reviews it.") from None
            raise LocalError(f"[seq {seq}] {msg}") from None
        finally:
            if conn is not None:
                conn.close()

        truncated = len(raw) > int(cfg["max_response_bytes"])
        raw = raw[: int(cfg["max_response_bytes"])]
        content = decode_body(raw, resp.getheader("Content-Encoding"))
        digest = hashlib.sha256(content).hexdigest()
        raw_headers = resp.getheaders()
        red = redact.redact_headers(raw_headers)
        body_rel = None
        if save and method != "HEAD":
            self.bodies.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^A-Za-z0-9.-]", "_", hostkey)
            bp = self.bodies / f"{seq:05d}-{safe}.bin"
            bp.write_bytes(content)
            body_rel = bp.relative_to(self.eng_dir).as_posix()

        halt_reason = None
        if target:
            head = content[:65536].decode("utf-8", "replace").lower()
            sig = None
            if resp.status >= 400:
                sig = next((s for s in cfg["block_signatures"] if s and s.lower() in head), None)
            if resp.status == 429:
                halt_reason = f"HTTP 429 (Retry-After {resp.getheader('Retry-After') or '-'})"
            elif sig:
                halt_reason = f"HTTP {resp.status} block page ({sig!r}): the edge thinks this is an attack"
            elif resp.status in (502, 503, 504) and not expect_error:
                halt_reason = f"HTTP {resp.status}: unexpected server error"
            elif elapsed > float(cfg["slow_threshold_s"]):
                halt_reason = f"slow answer ({elapsed:.1f}s > {cfg['slow_threshold_s']}s)"

        with store.tx():
            store.x("UPDATE http_log SET done_ts=?, status=?, reason=?, elapsed_ms=?, resp_headers=?, body_len=?, "
                    "body_sha256=?, body_path=?, halted=? WHERE seq=?",
                    (now(), resp.status, resp.reason, int(elapsed * 1000), dumps(red), len(content), digest,
                     body_rel, int(bool(halt_reason)), seq))
        if halt_reason:
            work.halt_raise(store, f"seq {seq} {method} {url}: {halt_reason}", seq=seq, by=session)

        if jar and target:
            self._update_jar(jar, raw_headers)
        extracted = []
        if extracts:
            text = content.decode("utf-8", "replace")
            for spec in extracts:
                name, sep, rx = spec.partition("=")
                if not sep or not NAME_RE.match(name):
                    raise Usage(f"--extract takes NAME=REGEX, got {spec!r}")
                m = re.search(rx, text)
                if m:
                    var_data[name] = m.group(1) if m.groups() else m.group(0)
                    extracted.append((name, len(var_data[name])))
            if extracted:
                self._save_vars(var_data)
        if target:
            try:
                hid, _ = knowledge.asset_add(store, "host", hostkey, in_scope=True, by=session)
                knowledge.asset_add(store, "endpoint", knowledge.endpoint_key(hostkey, path), parent=hid,
                                    in_scope=True, attrs={"methods": [method], "last_status": resp.status},
                                    by=session)
            except Exception:
                pass
        return Response(seq=seq, method=method, url=url, mode=mode, status=resp.status, reason=resp.reason,
                        elapsed_ms=int(elapsed * 1000), headers=red, body=content, body_path=body_rel,
                        truncated=truncated, halt=halt_reason, steers=[dict(s) for s in steers], extracted=extracted)

    def _fail(self, seq: int, error: str, elapsed: float, halted: bool = False) -> None:
        with self.store.tx():
            self.store.x("UPDATE http_log SET done_ts=?, error=?, elapsed_ms=?, halted=? WHERE seq=?",
                         (now(), error[:500], int(elapsed * 1000), int(halted), seq))

    # -- DNS -------------------------------------------------------------------

    def dns(self, name: str, rtype: str = "A", *, session: str | None = None, intent: str | None = None) -> dict:
        """One DNS-over-HTTPS lookup, logged and paced with the passive bucket.

        Lookups are allowed for any name (dangling-record checks need names that
        get no HTTP at all); they go to the resolver, never to the target.
        """
        cfg = self.store.config()
        name = (name or "").strip().rstrip(".").lower()
        if not re.fullmatch(r"[a-z0-9_.-]{1,253}", name):
            raise Usage("bad DNS name")
        rtype = rtype.upper()
        if rtype not in ("A", "AAAA", "CNAME", "TXT", "MX", "NS", "SOA", "CAA", "SRV", "PTR"):
            raise Usage("unsupported record type")
        url = f"{cfg['dns_resolver']}?name={quote(name)}&type={rtype}"
        parts = urlsplit(url)
        seq, slot = self._reserve("passive", float(cfg["passive_interval_s"]), float(cfg["max_wait_s"]), {
            "session": session, "intent": intent, "method": "GET", "url": url, "host": parts.hostname or "",
            "mode": "dns", "note": f"dns {rtype} {name}", "expect_error": False, "req_headers": "[]", "req_body": None,
        })
        if slot > now():
            time.sleep(slot - now())
        t0 = time.monotonic()
        try:
            conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=15,
                                               context=ssl.create_default_context())
            conn.request("GET", parts.path + "?" + parts.query, headers={"Accept": "application/dns-json"})
            resp = conn.getresponse()
            raw = resp.read(1 << 20)
            conn.close()
        except Exception as exc:  # resolver trouble is never the target's
            self._fail(seq, f"dns: {type(exc).__name__}: {exc}", time.monotonic() - t0)
            raise LocalError(f"[seq {seq}] DNS lookup failed: {type(exc).__name__}: {exc}") from None
        with self.store.tx():
            self.store.x("UPDATE http_log SET done_ts=?, status=?, reason=?, elapsed_ms=?, body_len=? WHERE seq=?",
                         (now(), resp.status, resp.reason, int((time.monotonic() - t0) * 1000), len(raw), seq))
        data = loads(raw.decode("utf-8", "replace"), {}) or {}
        data["_seq"] = seq
        return data
