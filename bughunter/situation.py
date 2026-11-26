"""Compact text snapshots of an engagement, for handing to an agent as context.

Summary-only by design: ids plus one line each. An agent that needs a record's
full detail asks for it with `show`. Goals, constraints, exclusions and scope are
never truncated, because an agent that reads only the first dozen rules is not
reading a summary of the scope, it is reading a different, looser one.
"""

from __future__ import annotations

from . import bus, engagement, knowledge, scope, work
from .store import Store, ago, loads, now


def _clip(text: str, n: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "..."


def header(store: Store) -> list[str]:
    state, why = work.evaluate(store)
    b = store.budget()
    rounds = int(store.val("SELECT COUNT(*) FROM plans WHERE state IN ('done','abandoned')", default=0))
    nint = int(store.val("SELECT COUNT(*) FROM intents", default=0))
    nreq = int(store.val("SELECT COUNT(*) FROM http_log WHERE imported=0", default=0))
    dl = b.get("deadline")
    lines = [
        f"ENGAGEMENT {store.meta('name', '?')} - {store.title()}",
        f"AUTHORIZATION {engagement.authorization_line(store)}",
        f"OUTCOME {state.upper()}: {why}",
        f"BUDGET rounds {rounds}/{b.get('max_plan_rounds') or 'inf'} | intents {nint}/{b.get('max_intents') or 'inf'} | "
        f"requests {nreq}/{b.get('max_requests') or 'inf'} | deadline "
        + (f"in {int((dl - now()) // 60)} min" if dl else "none")
        + f" | barren streak {work.barren_streak(store)}",
    ]
    return lines


def rules_block(store: Store) -> list[str]:
    out = ["GOALS (all):"]
    m = knowledge.metrics(store)
    for g in store.q("SELECT * FROM goals ORDER BY created_at"):
        bar = ""
        if g["metric"]:
            bar = f"  (bar: {g['metric']} {g['op']} {g['value']:g}; now {m.get(g['metric'], 'unmeasured')})"
        out.append(f"  [{g['id']}] {g['state'].upper()} {g['statement']}{bar}")
        if g["state"] == "met":
            out.append(f"        met by {g['evidence_id']}: {_clip(g['reason'], 200)}")
    if len(out) == 1:
        out.append("  (none)")
    out.append("CONSTRAINTS (all; they outrank every intent and hint):")
    cons = store.q("SELECT * FROM constraints WHERE kind IN ('allow','deny') ORDER BY created_at")
    out += [f"  [{c['id']}] {c['kind']}: {c['text']}" for c in cons] or ["  (none)"]
    ex = knowledge.exclusions(store)
    if ex:
        out.append("EXCLUSIONS (not eligible / known issues; a verifier must clear every one):")
        out += [f"  [{c['id']}] {c['text']}" for c in ex]
    out.append("SCOPE RULES (most specific wins; no port = 80/443):")
    out += ["  " + ln for ln in scope.describe(scope.rules(store))] or ["  (none)"]
    return out


def halt_block(store: Store) -> list[str]:
    h = work.active_halt(store)
    if h is None:
        return ["HALT: none"]
    return [f"HALT {h['id']} ACTIVE since {ago(h['raised_at'])}: {h['reason']}",
            "  nothing is sent to target hosts until the operator clears it"]


def intents_block(store: Store, recent: int = 12) -> list[str]:
    out = ["INTENTS IN FLIGHT:"]
    rows = store.q("SELECT * FROM intents WHERE state IN ('open','running') ORDER BY priority DESC, created_at")
    for i in rows:
        tags = []
        if i["state"] == "running":
            tags.append(f"{i['holder']} {ago(i['started_at'])}")
        if i["needs_approval"] and not i["approved_at"]:
            tags.append("NEEDS APPROVAL")
        deps = loads(i["after_ids"], [])
        if deps:
            tags.append("after " + ",".join(deps))
        hosts = loads(i["hosts"], [])
        if hosts:
            tags.append("hosts " + ",".join(hosts))
        out.append(f"  [{i['id']}] {i['state']} p{i['priority']} {_clip(i['summary'], 200)}"
                   + (f"  ({'; '.join(tags)})" if tags else ""))
    if not rows:
        out.append("  (none)")
    out.append(f"INTENTS FINISHED (latest {recent}; read the trace before re-dispatching):")
    done = store.q("SELECT * FROM intents WHERE state IN ('done','exhausted','blocked','cancelled') "
                   "ORDER BY COALESCE(finished_at, created_at) DESC LIMIT ?", (recent,))
    for i in done:
        out.append(f"  [{i['id']}] {i['state']} {_clip(i['summary'], 160)}")
        tr = i["trace"] or i["cancel_reason"] or ""
        if tr:
            out.append(f"        trace: {_clip(tr, 320)}")
    if not done:
        out.append("  (none)")
    for key, n, ids in work.stagnation(store):
        out.append(f"STAGNATION: one direction finished {n}x ({', '.join(ids[-4:])}; \"{_clip(key, 80)}\"). "
                   "Change the mechanism or drop it.")
    return out


def facts_block(store: Store, since_ts: float | None = None, limit: int = 15) -> list[str]:
    out = []
    leads = store.q("SELECT * FROM facts WHERE lead=1 ORDER BY created_at DESC LIMIT 12")
    if leads:
        out.append("LEADS (clues workers handed back for the planner):")
        out += [f"  [{f['id']}] {_clip(f['summary'], 220)}  <- {f['from_intent'] or '-'}" for f in leads]
    out.append(f"FACTS (latest {limit}):")
    rows = store.q("SELECT * FROM facts ORDER BY created_at DESC LIMIT ?", (limit,))
    for f in rows:
        new = " NEW" if since_ts and f["created_at"] > since_ts else ""
        out.append(f"  [{f['id']}]{new} ({f['source']}/{f['confidence']}) {_clip(f['summary'], 200)}"
                   f"  <- {f['from_intent'] or '-'}")
    if not rows:
        out.append("  (none)")
    total = int(store.val("SELECT COUNT(*) FROM facts", default=0))
    if total > limit:
        out.append(f"  ... {total - limit} older; `search <words>` finds them")
    return out


def results_block(store: Store) -> list[str]:
    out = ["RESULTS:"]
    rows = store.q("SELECT * FROM results ORDER BY created_at")
    for r in rows:
        extra = []
        if r["severity"]:
            extra.append(r["severity"])
        if r["root_cause_key"]:
            extra.append(f"root cause {r['root_cause_key']}")
        if r["status"] == "confirmed":
            extra.append("reported" if r["report_path"] else "report pending")
        if r["duplicate_of"]:
            extra.append(f"duplicate of {r['duplicate_of']}")
        out.append(f"  [{r['id']}] {r['status']} {_clip(r['title'], 140)}" + (f"  ({'; '.join(extra)})" if extra else ""))
        if r["status"] in ("rejected", "duplicate") and r["verdict_reason"]:
            out.append(f"        why: {_clip(r['verdict_reason'], 220)}")
    if not rows:
        out.append("  (none)")
    m = knowledge.metrics(store)
    out.append("METRICS: " + " | ".join(f"{k}={v:g}" for k, v in sorted(m.items())))
    return out


def asks_block(store: Store) -> list[str]:
    out = []
    hands = store.q("SELECT * FROM handoffs ORDER BY created_at DESC LIMIT 6")
    if hands:
        out.append("HANDOFFS:")
        for h in hands:
            out.append(f"  [{h['id']}] {h['state']} {_clip(h['reason'], 140)}"
                       + (f" => {_clip(h['answer'], 160)}" if h["answer"] else f" - run: {_clip(h['command'], 160)}"))
    hints = store.q("SELECT * FROM hints WHERE active=1 ORDER BY created_at DESC LIMIT 8")
    if hints:
        out.append("HINTS from the operator (steering; constraints still outrank them):")
        out += [f"  [{n['id']}] {_clip(n['text'], 240)}" for n in hints]
    return out


def sessions_block(store: Store) -> list[str]:
    out = ["SESSIONS:"]
    rows = store.q("SELECT * FROM sessions ORDER BY joined_at")
    for s in rows:
        armed, _ = bus.wait_state(store, s["name"])
        out.append(f"  {s['name']:<14} {','.join(loads(s['roles'], [])):<34} {s['state']:<6} seen {ago(s['last_seen'])}"
                   + (" | waiting" if armed else ""))
    if not rows:
        out.append("  (none joined)")
    live_roles = set()
    for s in rows:
        if s["state"] == "active":
            live_roles |= set(loads(s["roles"], []))
    missing = [r for r in ("main", "planner", "executor", "verifier", "reporter") if r not in live_roles]
    if rows and missing:
        out.append(f"  NO LIVE SESSION for: {', '.join(missing)}")
    return out


def situation(store: Store, *, since_event: int = 0) -> str:
    since_ts = None
    if since_event:
        since_ts = store.val("SELECT ts FROM events WHERE id=?", (since_event,))
    floor, fmsg = work.floor_applies(store)
    lines = header(store)
    lines.append(f"FLOOR: {'APPLIES - ' if floor else 'not active - '}{fmsg}")
    lines += halt_block(store)
    lines += rules_block(store)
    lines += intents_block(store)
    lines += facts_block(store, since_ts)
    lines += results_block(store)
    lines += asks_block(store)
    if since_event:
        evs = store.q("SELECT kind FROM events WHERE id > ?", (since_event,))
        if evs:
            lines.append(f"CHANGED SINCE THE LAST ROUND: {bus.summarize(evs, 10)}")
    tested, total, pct = knowledge.coverage(store)
    nassets = int(store.val("SELECT COUNT(*) FROM assets", default=0))
    lines.append(f"ASSETS: {nassets} known | in-scope hosts tested {tested}/{total} ({pct:g}%)")
    return "\n".join(lines)


def status(store: Store) -> str:
    floor, fmsg = work.floor_applies(store)
    due, dmsg = work.plan_due(store)
    lines = header(store)
    lines.append(f"FLOOR: {'APPLIES - ' if floor else 'not active - '}{fmsg}")
    lines.append(f"PLAN: {'due - ' if due else 'not due - '}{dmsg}")
    lines += halt_block(store)
    lines += sessions_block(store)
    counts = {r["state"]: r["n"] for r in store.q("SELECT state, COUNT(*) AS n FROM intents GROUP BY state")}
    lines.append("INTENTS: " + (" | ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "none"))
    rc = {r["status"]: r["n"] for r in store.q("SELECT status, COUNT(*) AS n FROM results GROUP BY status")}
    lines.append("RESULTS: " + (" | ".join(f"{k} {v}" for k, v in sorted(rc.items())) or "none"))
    goals = store.q("SELECT id, state, statement FROM goals ORDER BY created_at")
    for g in goals:
        lines.append(f"  [{g['id']}] {g['state'].upper()} {_clip(g['statement'], 160)}")
    lines += asks_block(store)
    return "\n".join(lines)
