"""Creating an engagement folder: one per program, outside version control.

Every engagement starts from an authorization basis: the official program page it
was read from, or the operator's own written statement of scope. A domain name on
its own is never authorization, so `create` refuses without one.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from . import const, paths
from .gates import Refused, Usage
from .store import Store, now

GITIGNORE = "*\n"

README = """# {title}

{brief}

Claude Code ARTEX engagement `{name}`. Authorization basis: {basis}

State lives in `state.db` and is changed only through the CLI (`hunt.py`).

| Path | What |
| --- | --- |
| `PROGRAM.md` | the program as read at intake: scope, rules, exclusions, sources |
| `evidence/bodies/` | response bodies the gateway saved (untrusted data) |
| `evidence/files/` | evidence the operator adds (proxy exports, screenshots) |
| `reports/` | one report per confirmed result |
| `creds/` | session material the operator provides; agents never read it |
| `scripts/` | anything specific to this program |
"""


def create(name: str, title: str, brief: str = "", *, root=None, budget: dict | None = None,
           program_url: str | None = None, authorization: str | None = None) -> tuple[Store, Path]:
    if not paths.valid_name(name):
        raise Usage("engagement names are lowercase letters, digits, '.', '_' or '-'")
    if not (title or "").strip():
        raise Usage("--title is required")
    program_url = (program_url or "").strip() or None
    authorization = (authorization or "").strip() or None
    if not program_url and not authorization:
        raise Refused("an engagement needs its authorization basis: --program <official program URL>, or "
                      "--authorization \"<the operator's written scope statement>\". A domain name alone is "
                      "never authorization.")
    if program_url:
        u = urlsplit(program_url)
        if u.scheme not in ("http", "https") or not u.netloc:
            raise Usage("--program must be the full URL of the official program page")
    if authorization and len(authorization) < 20:
        raise Usage("--authorization must state the scope the operator authorized, in their words")
    d = paths.engagement_dir(name, root)
    if paths.inside(d, paths.PACKAGE_DIR):
        raise Refused("an engagement never lives inside the framework package; pick another --root")
    if paths.db_path(d).exists():
        raise Refused(f"{d} already holds an engagement; it is never overwritten")
    for sub in ("evidence/bodies", "evidence/files", "reports", "creds", "scripts"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    s = Store(paths.db_path(d), create=True)
    b = dict(const.DEFAULT_BUDGET)
    b.update(budget or {})
    auth = {"program_url": program_url, "statement": authorization, "recorded_at": now()}
    with s.tx():
        s.set_meta("name", name)
        s.set_meta("title", title.strip())
        s.set_meta("brief", brief or "")
        s.set_meta("created_at", now())
        s.set_meta("budget", b)
        s.set_meta("authorization", auth)
        s.emit("run.started", summary=f"engagement {name} created: {title.strip()}")
    if not (d / ".gitignore").exists():
        (d / ".gitignore").write_text(GITIGNORE, encoding="utf-8")
    if not (d / "README.md").exists():
        basis = program_url or f"operator statement: {authorization}"
        (d / "README.md").write_text(README.format(title=title.strip(), brief=brief or "", name=name, basis=basis),
                                     encoding="utf-8")
    return s, d


def authorization_line(store: Store) -> str:
    a = store.meta("authorization") or {}
    if a.get("program_url"):
        return f"program {a['program_url']}"
    if a.get("statement"):
        return f"operator statement: {a['statement']}"
    return "NONE RECORDED"
