"""The bus: sessions, events, inbox and wait.

Events are wake-up notifications, fanned out by audience. They never decide who
does a piece of work; leases do. So delivering an event twice is harmless, and a
session that crashed before reading its inbox simply gets woken again.

A Claude Code session waits by running `wait` in the background. The command
blocks until an event for that session exists, the heartbeat timeout passes, or
the run ends; its exit is what wakes the idle session. While it runs it also keeps
the session's leases alive, so a closed session's work returns to the queue on
its own once the lease runs out.
"""

from __future__ import annotations

import os
import time

from . import const
from .gates import NotFound, Refused, Usage
from .paths import valid_name
from .store import Store, dumps, loads, now

WAIT_BEAT_S = 10.0
WAIT_FRESH_S = 30.0
POLL_S = 1.5


def parse_roles(text: str) -> list[str]:
    roles = [r.strip().lower() for r in (text or "").replace(" ", ",").split(",") if r.strip()]
    if not roles:
        raise Usage("--roles needs at least one of: " + ", ".join(const.ROLES))
    bad = [r for r in roles if r not in const.ROLES]
    if bad:
        raise Usage(f"unknown role(s) {', '.join(bad)}; roles are: {', '.join(const.ROLES)}")
    return list(dict.fromkeys(roles))


FORK_HINT = ("If this conversation is a fork of that session, you are a new session: join under your own name "
             "(for example `join --as {name}-2 --roles ...`) and never use a token from the conversation history.")


def is_live(store: Store, row) -> bool:
    if row["state"] != "active":
        return False
    if row["wait_beat"] and now() - row["wait_beat"] < WAIT_FRESH_S:
        return True
    return now() - row["last_seen"] < float(store.config()["session_ttl_s"])


def join(store: Store, name: str, roles: list[str], note: str | None = None, *,
         claude_id: str | None = None, takeover: bool = False) -> dict:
    """Join or re-join. The name is bound to the Claude Code session that joins with it,
    so a fork of a live session cannot carry on as that session by accident."""
    if not valid_name(name) or name in ("all", "operator"):
        raise Usage("session names are lowercase letters, digits, '.', '_' or '-' (and not 'all'/'operator')")
    t = now()
    took_over = False
    with store.tx():
        row = store.one("SELECT * FROM sessions WHERE name=?", (name,))
        if row:
            bound = row["claude_id"]
            if bound and claude_id and bound != claude_id:
                if is_live(store, row) and not takeover:
                    raise Refused(f"session name {name!r} belongs to another Claude Code session that is still "
                                  f"live. {FORK_HINT.format(name=name)} If the original session is gone for good, "
                                  "wait until `status` shows it stale, or join with --takeover.")
                took_over = True
            store.x(
                "UPDATE sessions SET roles=?, state='active', last_seen=?, note=COALESCE(?, note), "
                "claude_id=COALESCE(?, claude_id) WHERE name=?",
                (dumps(roles), t, note, claude_id, name),
            )
            rejoined = True
        else:
            store.x(
                "INSERT INTO sessions(name, roles, state, cursor, joined_at, last_seen, note, claude_id) "
                "VALUES (?, ?, 'active', ?, ?, ?, ?, ?)",
                (name, dumps(roles), store.max_event(), t, t, note, claude_id),
            )
            rejoined = False
        store.emit("session.joined", actor=name, ref=name,
                   summary=f"{name} joined as {','.join(roles)}" + (" (took over from another session)" if took_over else ""))
    return {"name": name, "roles": roles, "rejoined": rejoined, "took_over": took_over}


def check_identity(store: Store, name: str, claude_id: str | None) -> None:
    """Refuse session-level commands from a different Claude Code session than the one
    the name is bound to. Unknown ids (no hook, a plain terminal) are not checked."""
    if not claude_id:
        return
    row = session(store, name)
    bound = row["claude_id"]
    if bound and bound != claude_id:
        raise Refused(f"session {name!r} is bound to another Claude Code session, so this one is probably a fork "
                      f"of it. {FORK_HINT.format(name=name)}")
    if not bound:
        store.x("UPDATE sessions SET claude_id=? WHERE name=? AND claude_id IS NULL", (claude_id, name))


def session(store: Store, name: str):
    row = store.one("SELECT * FROM sessions WHERE name=?", (name,))
    if row is None:
        raise NotFound(f"no session {name!r}; run `join --as {name} --roles ...` first")
    return row


def roles_of(row) -> set[str]:
    return set(loads(row["roles"], []))


def touch(store: Store, name: str) -> None:
    store.x("UPDATE sessions SET last_seen=?, state='active' WHERE name=?", (now(), name))


def audience_match(audience: str, name: str, roles: set[str]) -> bool:
    for tok in (audience or "").split():
        if tok == "all" or tok in roles or (tok.startswith("@") and tok[1:] == name):
            return True
    return False


def pending(store: Store, name: str, row=None) -> list:
    s = row if row is not None else session(store, name)
    roles = roles_of(s)
    out = []
    for ev in store.q("SELECT * FROM events WHERE id > ? ORDER BY id", (s["cursor"],)):
        if ev["actor"] == name:
            continue
        if audience_match(ev["audience"], name, roles):
            out.append(ev)
    return out


def inbox(store: Store, name: str, *, peek: bool = False) -> tuple[list, int]:
    s = session(store, name)
    evs = pending(store, name, s)
    top = store.max_event()
    if not peek:
        store.x("UPDATE sessions SET cursor=?, last_seen=?, state='active' WHERE name=?", (top, now(), name))
    return evs, top


def wait_state(store: Store, name: str) -> tuple[bool, str]:
    s = session(store, name)
    if s["wait_pid"] and s["wait_beat"] and now() - s["wait_beat"] < WAIT_FRESH_S:
        return True, f"armed (pid {s['wait_pid']}, beat {int(now() - s['wait_beat'])}s ago)"
    return False, "NOT ARMED"


def summarize(evs: list, limit: int = 6) -> str:
    counts: dict[str, int] = {}
    for e in evs:
        counts[e["kind"]] = counts.get(e["kind"], 0) + 1
    parts = [f"{k} x{v}" if v > 1 else k for k, v in list(counts.items())[:limit]]
    if len(counts) > limit:
        parts.append("...")
    return ", ".join(parts)


def wait(store: Store, name: str, *, timeout: float | None = None, debounce: float | None = None, out=print) -> int:
    """Block until something for this session happens. Always exits 0."""
    from . import work  # local import: work imports bus

    cfg = store.config()
    timeout = float(cfg["wait_timeout_s"] if timeout is None else timeout)
    debounce = float(cfg["wait_debounce_s"] if debounce is None else debounce)
    s = session(store, name)
    pid = os.getpid()
    if s["wait_pid"] and s["wait_pid"] != pid and s["wait_beat"] and now() - s["wait_beat"] < WAIT_FRESH_S:
        out(f"ALREADY ARMED: {name} already has a wait running (pid {s['wait_pid']}). Nothing to do; end your turn.")
        return 0
    store.x(
        "UPDATE sessions SET wait_pid=?, wait_beat=?, last_seen=?, state='active' WHERE name=?",
        (pid, now(), now(), name),
    )
    start = time.monotonic()
    last_beat = last_renew = last_sweep = 0.0
    inv = None
    try:
        while True:
            mono = time.monotonic()
            if mono - last_beat >= WAIT_BEAT_S:
                cur = store.one("SELECT wait_pid FROM sessions WHERE name=?", (name,))
                if cur is None or (cur["wait_pid"] not in (None, pid)):
                    out(f"SUPERSEDED: another wait took over for {name}. End your turn.")
                    return 0
                store.x("UPDATE sessions SET wait_pid=?, wait_beat=?, last_seen=?, state='active' WHERE name=?",
                        (pid, now(), now(), name))
                last_beat = mono
            if mono - last_renew >= 30.0:
                work.renew_holder(store, name)
                last_renew = mono
            if mono - last_sweep >= 30.0:
                work.sweep(store)
                last_sweep = mono
            evs = pending(store, name)
            if evs:
                if debounce > 0:
                    time.sleep(debounce)
                    evs = pending(store, name)
                inv = inv or _inv(store)
                terminal = [e for e in evs if e["kind"] == "run.terminal"]
                head = "TERMINAL" if terminal else "WAKE"
                out(f"{head} {name}: {len(evs)} event(s): {summarize(evs)}")
                out(f"Next: {inv} inbox --as {name}")
                return 0
            latched = work.latched(store)
            if latched:
                seen = store.val(
                    "SELECT MAX(id) FROM events WHERE kind='run.terminal' AND id <= ?", (session(store, name)["cursor"],),
                    default=0,
                )
                if seen:
                    out(f"TERMINAL (already seen): the run ended {latched['state'].upper()}. Do not re-arm the wait.")
                    return 0
            if mono - start >= timeout:
                inv = inv or _inv(store)
                out(f"HEARTBEAT {name}: no events for {int(timeout)}s. Run `{inv} inbox --as {name}`, "
                    f"then `next`, then re-arm the wait.")
                return 0
            time.sleep(POLL_S)
    except KeyboardInterrupt:
        out(f"INTERRUPTED: the wait for {name} was stopped.")
        return 0
    finally:
        try:
            store.x("UPDATE sessions SET wait_pid=NULL, wait_beat=NULL WHERE name=? AND wait_pid=?", (name, pid))
        except Exception:
            pass


def _inv(store: Store) -> str:
    from .paths import invocation

    eng = store.meta("name", "") or ""
    return invocation(eng or None)


def note(store: Store, text: str, *, by: str | None, to: str = "") -> int:
    audience = " ".join(
        (t if t in const.ROLES or t == "all" else f"@{t.lstrip('@')}") for t in (to or "").replace(",", " ").split()
    )
    with store.tx():
        return store.emit("note", actor=by, audience=audience, summary=text)
