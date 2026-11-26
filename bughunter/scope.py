"""Scope rules: which hosts are targets, which are off limits, which are sources.

A rule is an exact host (`app.example.com`), a host with a port
(`127.0.0.1:8765`), or a wildcard for subdomains (`*.example.com`, which does not
cover the apex). The most specific rule wins: exact host:port, then exact host,
then the longest wildcard. A rule without a port covers ports 80 and 443 only.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from . import const
from .gates import Usage
from .store import now

_HOST = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
DEFAULT_PORTS = (80, 443)


def split_hostport(text: str) -> tuple[str, int | None]:
    text = text.strip().lower().rstrip(".")
    if text.count(":") == 1:
        host, port = text.split(":")
        if not port.isdigit():
            raise Usage(f"bad port in {text!r}")
        return host.rstrip("."), int(port)
    return text, None


def normalize_pattern(pattern: str) -> str:
    p = (pattern or "").strip().lower()
    if "://" in p:
        p = urlsplit(p).netloc
    p = p.split("/")[0].split("?")[0]
    host, port = split_hostport(p)
    if not host or not _HOST.match(host):
        raise Usage(
            f"bad scope pattern {pattern!r}: use a host (app.example.com), host:port "
            "(127.0.0.1:8765) or a subdomain wildcard (*.example.com)"
        )
    if port is not None and not (0 < port < 65536):
        raise Usage(f"bad port in {pattern!r}")
    return f"{host}:{port}" if port is not None else host


def rules(store) -> list:
    return store.q("SELECT * FROM scope_rules ORDER BY pattern")


def rule_add(store, pattern: str, mode: str, *, https_only: bool = False, note: str = "", by: str | None = None) -> str:
    if mode not in const.SCOPE_MODES:
        raise Usage(f"--mode must be one of {', '.join(const.SCOPE_MODES)}")
    pat = normalize_pattern(pattern)
    with store.tx():
        existed = store.one("SELECT mode FROM scope_rules WHERE pattern=?", (pat,))
        store.x(
            "INSERT INTO scope_rules(pattern, mode, https_only, note, created_at, by) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(pattern) DO UPDATE SET mode=excluded.mode, https_only=excluded.https_only, "
            "note=excluded.note",
            (pat, mode, int(https_only), note or "", now(), by),
        )
        change = f"{pat}: {existed['mode']} -> {mode}" if existed else f"{pat}: {mode}"
        store.emit("scope.changed", actor=by, ref=pat, summary=change)
    return pat


def rule_remove(store, pattern: str, by: str | None = None) -> bool:
    pat = normalize_pattern(pattern)
    with store.tx():
        cur = store.x("DELETE FROM scope_rules WHERE pattern=?", (pat,))
        if cur.rowcount:
            store.emit("scope.changed", actor=by, ref=pat, summary=f"{pat}: removed")
            return True
    return False


def _rule_parts(rule) -> tuple[str, int | None, bool]:
    host, port = split_hostport(rule["pattern"])
    wildcard = host.startswith("*.")
    return (host[2:] if wildcard else host), port, wildcard


def classify(rule_rows, host: str, port: int | None, scheme: str = "https"):
    """Return (mode, rule, why). mode is None when nothing covers the host."""
    host = (host or "").lower().rstrip(".")
    eff = port if port is not None else (443 if scheme == "https" else 80)
    exact_port = exact_host = None
    wild: list = []
    for r in rule_rows:
        base, rport, wildcard = _rule_parts(r)
        if wildcard:
            if host.endswith("." + base):
                wild.append((len(base), r, rport))
        elif base == host:
            if rport is not None:
                if rport == eff:
                    exact_port = r
            else:
                exact_host = r
    if exact_port is not None:
        return exact_port["mode"], exact_port, f"rule {exact_port['pattern']}"
    if exact_host is not None:
        if eff in DEFAULT_PORTS:
            return exact_host["mode"], exact_host, f"rule {exact_host['pattern']}"
        return None, exact_host, (
            f"port {eff} is not in scope (rule {exact_host['pattern']} covers ports 80/443 only; "
            f"a rule for {host}:{eff} would be needed)"
        )
    if wild:
        wild.sort(key=lambda t: t[0], reverse=True)
        for _len, r, rport in wild:
            if (rport is None and eff in DEFAULT_PORTS) or rport == eff:
                return r["mode"], r, f"rule {r['pattern']}"
        r = wild[0][1]
        return None, r, f"port {eff} is not in scope (rule {r['pattern']})"
    return None, None, "no scope rule covers this host"


def mentioned_by(rule_rows, host: str) -> list:
    """Rules whose host part matches a hostname seen in text (port ignored)."""
    host = host.lower().rstrip(".")
    out = []
    for r in rule_rows:
        base, _port, wildcard = _rule_parts(r)
        if (wildcard and host.endswith("." + base)) or (not wildcard and base == host):
            out.append(r)
    return out


def describe(rule_rows) -> list[str]:
    lines = []
    for r in rule_rows:
        extra = " https-only" if r["https_only"] else ""
        note = f"  - {r['note']}" if r["note"] else ""
        lines.append(f"{r['pattern']:<40} {r['mode']}{extra}{note}")
    return lines
