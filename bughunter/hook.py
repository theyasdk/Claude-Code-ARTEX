"""PreToolUse hook: keep direct traffic to protected hosts out of agent tool calls.

Claude Code runs this before every Bash, WebFetch and browser tool call. It reads
the scope rules of every engagement and refuses (exit 2) a call that would
reach a protected host without going through the gateway, or that touches an
engagement's creds/ folder. Everything else passes untouched.

It also records that it ran for each hunt.py command it saw, so `join` and `brief`
can refuse to start an agent whose tool calls are not being checked.

This is a guard against the common ways of bypassing the gateway, not a sandbox:
a script that builds the hostname at run time, or a binary it does not know, gets
through. The gateway, the pacing and the HALT are the real protections; this hook
makes it hard to skip them by accident.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sqlite3
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from . import paths, scope

NET_TOOLS = frozenset(
    """curl wget http https httpie xh nc ncat netcat socat telnet nmap masscan zmap rustscan naabu httpx
    katana hakrawler gospider ffuf gobuster dirsearch feroxbuster wfuzz dirb nikto nuclei sqlmap ghauri
    dalfox xsstrike commix arjun x8 openssl ssh scp sftp ftp lftp rsync smbclient ldapsearch mysql psql
    redis-cli mongo mongosh wscat websocat grpcurl bbot amass aria2c invoke-webrequest iwr
    invoke-restmethod irm test-netconnection tnc chromium chrome msedge firefox playwright puppeteer
    jaeles zap zap-cli wpscan joomscan whatweb wafw00f testssl testssl.sh sslscan sslyze""".split()
)
RUNNERS = frozenset("python python3 py pypy node deno bun ruby perl php pwsh powershell bash sh zsh dash".split())
SHELLS = frozenset("bash sh zsh dash".split())
INLINE_FLAGS = frozenset({"-c", "-e", "--eval", "-command", "-r", "-p"})
NET_CODE = re.compile(
    r"urllib|http\.client|\brequests\.|import\s+requests|\bhttpx\b|aiohttp|socket\.|websocket|"
    r"\bfetch\s*\(|axios|XMLHttpRequest|Net::HTTP|open-uri|curl_exec|file_get_contents\s*\(\s*['\"]https?|"
    r"Invoke-WebRequest|Invoke-RestMethod|WebClient|HttpClient|urlopen|\bcurl\b|\bwget\b|\bncat?\b",
    re.I,
)
HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}|"
    r"\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::(\d{1,5}))?(?![A-Za-z0-9-])"
)
FILE_EXT = frozenset(".py .js .mjs .ts .rb .pl .php .ps1 .sh .md .txt .json .yaml .yml .html .htm .css .csv .log".split())
MARKER_DIR = paths.RUNTIME_DIR / "hook"
MARKER_KEEP_S = 600


class Protected:
    def __init__(self, name: str, eng_dir: Path, rules: list, browser_allowed: bool, halted: bool) -> None:
        self.name = name
        self.eng_dir = eng_dir
        self.rules = rules
        self.browser_allowed = browser_allowed
        self.halted = halted


def load_protection(root: Path | None = None) -> list[Protected]:
    root = root or paths.engagements_root()
    out: list[Protected] = []
    if not root.exists():
        return out
    for db in sorted(root.glob("*/state.db")):
        try:
            conn = sqlite3.connect(str(db), timeout=2.0)
            conn.row_factory = sqlite3.Row
            rules = [dict(r) for r in conn.execute("SELECT pattern, mode FROM scope_rules WHERE mode != 'passive'")]
            row = conn.execute("SELECT value FROM meta WHERE key='config'").fetchone()
            cfg = json.loads(row[0]) if row else {}
            halted = conn.execute("SELECT 1 FROM halts WHERE cleared_at IS NULL LIMIT 1").fetchone() is not None
            conn.close()
        except Exception:
            continue
        if cfg.get("hook_enforce", True) is False:
            continue
        out.append(Protected(db.parent.name, db.parent, rules, bool(cfg.get("browser_allowed", False)), halted))
    return out


def hosts_in(text: str) -> set[str]:
    found = set()
    for m in HOST_RE.finditer(text or ""):
        h = m.group(1).lower().rstrip(".")
        if h.count(".") == 1 and "." + h.rsplit(".", 1)[-1] in FILE_EXT:
            # report.md, run.py, notes.txt: file names, not hosts
            continue
        found.add(h)
    return found


def hits(text: str, engs: list[Protected]) -> list[tuple[Protected, str]]:
    out = []
    for h in hosts_in(text):
        for e in engs:
            if scope.mentioned_by(e.rules, h):
                out.append((e, h))
    return out


def _basename(tok: str) -> str:
    b = re.split(r"[\\/]", tok)[-1].lower()
    return b[:-4] if b.endswith(".exe") else b


def segments(cmd: str) -> list[list[str]]:
    out: list[list[str]] = []
    for line in (cmd or "").splitlines() or [""]:
        # Windows paths: shlex would read every backslash as an escape and mangle them.
        line = line.replace("\\", "/")
        try:
            lex = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
            lex.whitespace_split = True
            lex.commenters = ""
            toks = list(lex)
        except ValueError:
            toks = line.split()
        cur: list[str] = []
        for t in toks:
            if t and set(t) <= set(";&|()"):
                if cur:
                    out.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            out.append(cur)
    return out


def cli_tail(seg: list[str]) -> list[str] | None:
    """If the segment runs hunt.py, return the arguments after it."""
    for i, t in enumerate(seg[:6]):
        if _basename(t).endswith("hunt.py"):
            prog = [_basename(x) for x in seg[:i]]
            if any(p in RUNNERS for p in prog):
                return seg[i + 1:]
    return None


def _creds_mentioned(text: str, engs: list[Protected]) -> Protected | None:
    norm = (text or "").replace("\\", "/").lower()
    for e in engs:
        if f"{e.name.lower()}/creds" in norm:
            return e
    return None


def _script_text(seg: list[str], cwd: str | None) -> str | None:
    if not seg:
        return None
    prog = _basename(seg[0])
    cand = None
    if prog in RUNNERS:
        for t in seg[1:]:
            if t.startswith("-"):
                continue
            cand = t
            break
    elif seg[0].endswith((".sh", ".py", ".js", ".rb", ".pl", ".ps1")):
        cand = seg[0]
    if not cand:
        return None
    p = Path(cand)
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    try:
        if p.is_file() and p.stat().st_size < 1_000_000:
            return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return None


def _deny_msg(e: Protected, host: str, how: str) -> str:
    inv = paths.invocation(e.name)
    halt = " Target traffic is HALTED right now; nothing may be sent until the operator clears it." if e.halted else ""
    return (f"Claude Code ARTEX: {how} would reach {host}, a protected host of engagement '{e.name}', without the gateway "
            f"(scope check, pacing, 4xx budget, logging, HALT).{halt} Send it through the gateway instead: "
            f"{inv} http <METHOD> <URL> --intent <id>. If a script needs several requests, have it call the "
            "gateway (`from bughunter.gateway import Gateway`) rather than a raw HTTP library.")


def check_bash(cmd: str, engs: list[Protected], cwd: str | None = None, depth: int = 0) -> str | None:
    if not engs or not cmd:
        return None
    segs = segments(cmd)
    non_cli = []
    for seg in segs:
        if cli_tail(seg) is not None:
            continue
        non_cli.append(seg)
        text = " ".join(seg)
        e = _creds_mentioned(text, engs)
        if e is not None:
            return (f"Claude Code ARTEX: this command touches engagement '{e.name}' creds/. Session material there is read only "
                    "by the gateway (--cookie-file / --jar) and never printed, copied or edited by an agent.")
        progs = [_basename(t) for t in seg if t and not any(c.isspace() for c in t)]
        h = hits(text, engs)
        if h and any(p in NET_TOOLS for p in progs):
            return _deny_msg(h[0][0], h[0][1], f"`{seg[0]}`")
        if progs and progs[0] in RUNNERS and h and NET_CODE.search(text):
            return _deny_msg(h[0][0], h[0][1], f"inline {progs[0]} code")
        if depth < 2 and progs and progs[0] in SHELLS:
            for i, t in enumerate(seg[1:], 1):
                if t in ("-c", "-lc") and i + 1 < len(seg):
                    r = check_bash(seg[i + 1], engs, cwd, depth + 1)
                    if r:
                        return r
        script = _script_text(seg, cwd)
        if script and "bughunter" not in script:
            if progs and (progs[0] in SHELLS or seg[0].endswith(".sh")) and depth < 2:
                r = check_bash(script, engs, cwd, depth + 1)
                if r:
                    return r
            sh = hits(script, engs)
            if sh and NET_CODE.search(script):
                return _deny_msg(sh[0][0], sh[0][1], f"script {Path(seg[1] if len(seg) > 1 else seg[0]).name}")
    if non_cli and "<<" in cmd:
        h = hits(cmd, engs)
        if h and NET_CODE.search(cmd) and any(_basename(s[0]) in RUNNERS for s in non_cli if s):
            return _deny_msg(h[0][0], h[0][1], "a heredoc script")
    return None


def check_url(url: str, engs: list[Protected], via: str, browser: bool = False) -> str | None:
    if not url or not engs:
        return None
    try:
        host = (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return None
    for e in engs:
        if host and scope.mentioned_by(e.rules, host):
            if browser and e.browser_allowed and not e.halted:
                return None
            return _deny_msg(e, host, via)
    return None


def check_browser(tool: str, ti: dict, engs: list[Protected]) -> str | None:
    urls = [ti.get("url")]
    for a in ti.get("actions") or []:
        if isinstance(a, dict):
            urls.append((a.get("input") or {}).get("url"))
    for u in urls:
        if isinstance(u, str):
            r = check_url(u, engs, "the browser", browser=True)
            if r:
                return r
    text = ti.get("text")
    if isinstance(text, str) and NET_CODE.search(text):
        h = hits(text, engs)
        if h and not any(e.browser_allowed for e, _ in h):
            return _deny_msg(h[0][0], h[0][1], "page JavaScript")
    return None


def decide(event: dict, engs: list[Protected]) -> str | None:
    tool = event.get("tool_name") or ""
    ti = event.get("tool_input") or {}
    if tool == "Bash":
        return check_bash(ti.get("command") or "", engs, event.get("cwd"))
    if tool == "WebFetch":
        return check_url(ti.get("url") or "", engs, "WebFetch")
    if tool.startswith("mcp__") and "rowser" in tool:
        return check_browser(tool, ti, engs)
    return None


# -- markers: proof that the hook ran for a given hunt.py command -------------------


def record_markers(event: dict) -> None:
    if event.get("tool_name") != "Bash":
        return
    cmd = (event.get("tool_input") or {}).get("command") or ""
    if "hunt.py" not in cmd:
        return
    tails = [t for t in (cli_tail(s) for s in segments(cmd)) if t is not None]
    if not tails:
        return
    MARKER_DIR.mkdir(parents=True, exist_ok=True)
    t = time.time()
    for tail in tails:
        p = MARKER_DIR / f"{int(t * 1000)}-{uuid.uuid4().hex[:6]}.json"
        p.write_text(json.dumps({"ts": t, "session": event.get("session_id"), "tail": tail}), encoding="utf-8")
    try:
        for old in MARKER_DIR.glob("*.json"):
            if t - old.stat().st_mtime > MARKER_KEEP_S:
                old.unlink()
    except OSError:
        pass


def hook_seen(required: list[str], within: float = 90.0) -> bool:
    if not MARKER_DIR.exists():
        return False
    t = time.time()
    need = [r for r in required if r]
    for p in MARKER_DIR.glob("*.json"):
        try:
            if t - p.stat().st_mtime > within:
                continue
            tail = json.loads(p.read_text(encoding="utf-8")).get("tail") or []
        except (OSError, ValueError):
            continue
        if all(any(r == x or r in x for x in tail) for r in need):
            return True
    return False


def marker_session(required: list[str], within: float = 20.0) -> str | None:
    """The Claude Code session id behind the latest hunt.py command whose arguments
    contain every token in `required` (exact matches). None when the hook did not run."""
    if not MARKER_DIR.exists():
        return None
    t = time.time()
    need = [r for r in required if r]
    best: tuple[float, str | None] | None = None
    for p in MARKER_DIR.glob("*.json"):
        try:
            if t - p.stat().st_mtime > within:
                continue
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        tail = data.get("tail") or []
        if all(r in tail for r in need) and (best is None or float(data.get("ts") or 0) > best[0]):
            best = (float(data.get("ts") or 0), data.get("session"))
    return best[1] if best else None


def hook_required() -> bool:
    return os.environ.get("CBH_SKIP_HOOK_CHECK", "") not in ("1", "true", "yes")


def main(stdin_text: str | None = None) -> int:
    raw = stdin_text if stdin_text is not None else sys.stdin.buffer.read().decode("utf-8", "replace")
    try:
        event = json.loads(raw) if raw.strip() else {}
    except ValueError:
        return 0
    engs: list[Protected] = []
    try:
        try:
            record_markers(event)
        except Exception:
            pass
        engs = load_protection()
        reason = decide(event, engs)
    except Exception as exc:  # fail closed only when the call mentions a protected host
        try:
            h = hits(raw, engs)
        except Exception:
            h = []
        if h:
            print(f"Claude Code ARTEX hook error ({type(exc).__name__}: {exc}); refusing because the call mentions "
                  f"protected host {h[0][1]}", file=sys.stderr)
            return 2
        return 0
    if reason:
        print(reason, file=sys.stderr)
        return 2
    return 0
