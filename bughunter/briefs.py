"""Role cards for sessions and briefs for subagents.

The text lives in prompts/*.md, versioned with the code, so every session and every
subagent reads the same instructions and the CLI can fill in the live context:
the record being worked on, the rules, and the exact commands with ids and tokens.
"""

from __future__ import annotations

from pathlib import Path

from . import bus, knowledge, situation, work
from .paths import PROMPTS_DIR, invocation
from .store import Store, ago, iso, loads, now

ROLE_ORDER = ("main", "planner", "executor", "verifier", "reporter")
AGENT_FOR = {"plan": "hunter-planner", "intent": "hunter-worker", "verify": "hunter-verifier",
             "report": "hunter-reporter", "retest": "hunter-retester"}
BRIEF_KIND = {"planner": "plan", "worker": "intent", "verifier": "verify", "reporter": "report",
              "retester": "retest"}


def render(name: str, values: dict[str, str]) -> str:
    text = (PROMPTS_DIR / name).read_text(encoding="utf-8")
    for k, v in values.items():
        text = text.replace("{{" + k + "}}", str(v))
    return text


def _sessions_lines(store: Store, me: str) -> str:
    rows = store.q("SELECT * FROM sessions ORDER BY joined_at")
    lines = []
    for s in rows:
        if s["name"] == me:
            continue
        lines.append(f"- {s['name']} ({','.join(loads(s['roles'], []))}) {s['state']}, seen {ago(s['last_seen'])}")
    return "\n".join(lines) or "- none yet"


def session_card(store: Store, eng: str, name: str) -> str:
    s = bus.session(store, name)
    roles = [r for r in ROLE_ORDER if r in bus.roles_of(s)]
    vals = {"H": invocation(eng), "H0": invocation(), "ENG": eng, "NAME": name, "ROLES": ", ".join(roles),
            "SESSIONS": _sessions_lines(store, name)}
    parts = [render("session.md", vals)]
    for r in roles:
        parts.append(render(f"role-{r}.md", vals))
    state, why = work.evaluate(store)
    parts.append(f"## Right now\n\nOutcome {state.upper()}: {why}\n\nStart your loop: `{vals['H']} inbox --as {name}`.")
    return "\n\n".join(p.strip() for p in parts) + "\n"


def spawn_text(item: dict, eng: str, holder: str, store: Store) -> str:
    h = invocation(eng)
    kind, rid, token = item["kind"], item["id"], item["token"]
    if kind == "plan":
        head = f"CLAIMED planning round {rid} (round {item['n']}) - {item['why']}"
        cmd = f"{h} brief planner --round {rid} --token {token}"
        role = "planner"
    elif kind == "intent":
        hosts = ", ".join(item.get("hosts") or []) or "no host declared"
        head = f"CLAIMED intent {rid} p{item['priority']} ({hosts})\n  {item['summary'][:300]}"
        cmd = f"{h} brief worker --intent {rid} --token {token}"
        role = "worker"
    elif kind == "verify":
        head = f"CLAIMED verification of {rid}: {item['row']['title'][:200]}"
        cmd = f"{h} brief verifier --result {rid} --token {token}"
        role = "verifier"
    elif kind == "report":
        head = f"CLAIMED report for {rid}: {item['row']['title'][:200]}"
        cmd = f"{h} brief reporter --result {rid} --token {token}"
        role = "reporter"
    else:
        head = f"CLAIMED retest of {rid}: {item['row']['title'][:200]}"
        cmd = f"{h} brief retester --result {rid} --token {token}"
        role = "retester"
    agent = AGENT_FOR[kind]
    return (
        f"{head}\n"
        f"  holder {holder} | token {token} (renewed while your wait runs)\n"
        f"SPAWN NOW with the Agent tool:\n"
        f"  subagent_type: {agent}   (if that type is not listed: general-purpose)\n"
        f"  description:   hunter {role} {rid}\n"
        f"  prompt: |\n"
        f"    You are the Claude Code ARTEX {role} subagent. Run exactly this command and follow\n"
        f"    the brief it prints, to the end:\n"
        f"      {cmd}\n"
        f"    Do only what the brief says. Your final message is one short paragraph.\n"
        f"Then run `{h} next --as {holder}` again."
    )


# ---------------------------------------------------------------- job context blocks


def _rules_context(store: Store) -> str:
    return "\n".join(situation.halt_block(store) + situation.rules_block(store))


def _clip(text: str, n: int) -> str:
    return situation._clip(text, n)


def _http_lines(store: Store, where: str, args: tuple, limit: int = 12) -> list[str]:
    rows = store.q(f"SELECT * FROM http_log WHERE {where} ORDER BY seq DESC LIMIT ?", args + (limit,))
    out = []
    for r in reversed(rows):
        st = r["status"] if r["status"] is not None else (r["error"] or "pending")
        out.append(f"  seq {r['seq']}: {r['method']} {_clip(r['url'], 140)} -> {st}"
                   + (f"  ({r['note']})" if r["note"] else ""))
    return out


def intent_block(store: Store, it) -> str:
    lines = [f"[{it['id']}] p{it['priority']} - {it['summary']}"]
    hosts = loads(it["hosts"], [])
    lines.append(f"hosts: {', '.join(hosts) if hosts else '(none declared)'}")
    for pid in loads(it["parent_ids"], []):
        rec = store.one("SELECT summary FROM facts WHERE id=?", (pid,)) or store.one(
            "SELECT summary FROM intents WHERE id=?", (pid,)) or store.one("SELECT title AS summary FROM results WHERE id=?", (pid,))
        lines.append(f"derived from {pid}: {_clip(rec['summary'], 240) if rec else '(missing)'}")
    for d in loads(it["after_ids"], []):
        dep = store.one("SELECT state, trace FROM intents WHERE id=?", (d,))
        if dep:
            lines.append(f"after {d} ({dep['state']}): {_clip(dep['trace'], 300)}")
    if it["redo_of"]:
        prev = store.one("SELECT state, trace FROM intents WHERE id=?", (it["redo_of"],))
        lines.append(f"re-dispatch of {it['redo_of']} ({prev['state'] if prev else '?'}); what is different: "
                     f"{it['why_different'] or '(continue from where it stopped)'}")
        if prev and prev["trace"]:
            lines.append(f"previous trace: {_clip(prev['trace'], 500)}")
    if it["attempts"]:
        lines.append(f"attempt {it['attempts'] + 1}: earlier claims expired without a finish")
    return "\n".join(lines)


def worker_context(store: Store, it) -> str:
    out = [_rules_context(store), ""]
    hosts = loads(it["hosts"], [])
    related: list = []
    ids = set(loads(it["parent_ids"], []))
    if it["redo_of"]:
        related += store.q("SELECT * FROM facts WHERE from_intent=? ORDER BY created_at", (it["redo_of"],))
    for pid in ids:
        related += store.q("SELECT * FROM facts WHERE from_intent=? ORDER BY created_at", (pid,))
    if hosts:
        marks = " OR ".join("i.hosts LIKE ?" for _ in hosts)
        related += store.q(
            f"SELECT f.* FROM facts f JOIN intents i ON f.from_intent=i.id WHERE ({marks}) "
            "ORDER BY f.created_at DESC LIMIT 12", tuple(f'%"{h}"%' for h in hosts))
    seen, lines = set(), []
    for f in related:
        if f["id"] in seen:
            continue
        seen.add(f["id"])
        lines.append(f"  [{f['id']}] ({f['source']}/{f['confidence']}) {_clip(f['summary'], 220)}  <- {f['from_intent']}")
    out.append("WHAT OTHER WORKERS ALREADY LEARNED ABOUT THIS (shared memory; `show <F>` for detail):")
    out += lines[:20] or ["  (nothing yet)"]
    own = store.q("SELECT * FROM facts WHERE from_intent=? ORDER BY created_at", (it["id"],))
    if own:
        out.append("FACTS ALREADY RECORDED FOR THIS INTENT (do not repeat them):")
        out += [f"  [{f['id']}] {_clip(f['summary'], 220)}" for f in own]
    if hosts:
        marks = " OR ".join("host=?" for _ in hosts)
        recent = _http_lines(store, f"({marks})", tuple(hosts), 10)
        if recent:
            out.append("RECENT TRAFFIC TO THESE HOSTS (check before re-requesting the same URL):")
            out += recent
    cfg = store.config()
    out.append(f"PACING: one request per {cfg['min_interval_s']}s across every session; at most "
               f"{cfg['max_4xx_per_min']} 4xx answers per rolling minute; HALT on 429, block pages, 5xx, "
               f"> {cfg['slow_threshold_s']}s answers.")
    lease = work.lease_of(store, "intent", it["id"])
    if lease is not None:
        end = float(lease["claimed_at"]) + work.claim_cap(cfg, "intent")
        out.append(f"TIME LIMIT: this claim ends at {iso(end)} (about {max(0, int((end - now()) // 60))} min from "
                   "now), however busy you are. Write back as you go and finish before then; after it the intent "
                   "returns to the queue and your finish is refused.")
    return "\n".join(out)


def result_block(store: Store, r, *, full: bool = True) -> str:
    lines = [f"[{r['id']}] {r['status']} - {r['title']}",
             f"summary: {r['summary']}",
             f"proof basis: {r['proof_basis']}",
             f"measured impact: {r['measured_impact'] or '(none recorded)'}",
             f"root cause key: {r['root_cause_key'] or '(none)'}",
             f"cited seqs: {', '.join(str(s) for s in loads(r['evidence_seqs'], [])) or '(none)'}",
             f"evidence files: {', '.join(loads(r['evidence_files'], [])) or '(none)'}",
             f"evidence notes: {r['evidence'] or '(none)'}",
             f"counterevidence: {r['counterevidence'] or '(none)'}",
             f"confidence rationale: {r['confidence_rationale'] or '(none)'}"]
    if r["from_intent"]:
        it = store.one("SELECT summary, trace, state FROM intents WHERE id=?", (r["from_intent"],))
        if it:
            lines.append(f"from intent {r['from_intent']} ({it['state']}): {_clip(it['summary'], 240)}")
            if it["trace"]:
                lines.append(f"intent trace: {_clip(it['trace'], 500)}")
    if full and r["status"] != "candidate":
        lines.append(f"verdict: {r['status']} by {r['verified_by'] or '-'} at {iso(r['verified_at'])}: {r['verdict_reason']}")
        if r["severity"]:
            lines.append(f"severity: {r['severity']}" + (f" ({r['cvss']})" if r["cvss"] else ""))
        axes = loads(r["verify_axes"], {}) or {}
        for k, v in axes.items():
            lines.append(f"  {k.replace('_', ' ')}: {v}")
    return "\n".join(lines)


def traffic_detail(store: Store, seqs: list[int]) -> list[str]:
    out = []
    for s in seqs:
        row = store.one("SELECT * FROM http_log WHERE seq=?", (s,))
        if row is None:
            continue
        out.append(f"seq {s}: {row['method']} {row['url']} -> {row['status']} {row['reason'] or ''} "
                   f"({row['elapsed_ms']} ms, {row['body_len']} bytes, body {row['body_path'] or 'not saved'})")
        hdrs = loads(row["req_headers"], []) or []
        out += [f"    > {k}: {_clip(v, 160)}" for k, v in hdrs if k.lower() not in ("user-agent", "accept-encoding")]
        if row["req_body"]:
            out.append(f"    > body: {_clip(row['req_body'], 400)}")
        rh = loads(row["resp_headers"], []) or []
        out += [f"    < {k}: {_clip(v, 160)}" for k, v in rh
                if k.lower() in ("content-type", "location", "set-cookie", "www-authenticate", "access-control-allow-origin",
                                 "access-control-allow-credentials", "cache-control", "x-cache", "age")]
    return out


def job_brief(store: Store, eng: str, eng_dir: Path, kind: str, ref: str, token: str) -> str:
    h = invocation(eng)
    base = {"H": h, "ENG": eng, "ENG_DIR": eng_dir.as_posix(), "ID": ref, "TOKEN": token}
    lease = work.lease_of(store, BRIEF_KIND[kind], ref)
    holder = lease["holder"] if lease else "?"
    base["HOLDER"] = holder
    if kind == "planner":
        p = store.one("SELECT * FROM plans WHERE id=?", (ref,))
        floor, fmsg = work.floor_applies(store)
        last = store.one("SELECT seen_event FROM plans WHERE state='done' ORDER BY n DESC LIMIT 1")
        base.update({"N": p["n"], "WHY": (store.val("SELECT summary FROM events WHERE kind='plan.started' AND ref=?",
                                                    (ref,), "") or ""),
                     "FLOOR": ("It APPLIES this round: " if (floor or p["floor_applied"]) else "It does not apply now: ")
                     + fmsg.rstrip(".") + ".",
                     "SITUATION": situation.situation(store, since_event=int(last["seen_event"]) if last else 0)})
        return render("job-planner.md", base)
    if kind == "worker":
        it = work.intent_get(store, ref)
        base.update({"INTENT": intent_block(store, it), "CONTEXT": worker_context(store, it)})
        return render("job-worker.md", base)
    if kind == "verifier":
        r = knowledge.result_get(store, ref)
        ex = [c["id"] for c in knowledge.exclusions(store)]
        ctx = ["CITED TRAFFIC:"] + (traffic_detail(store, loads(r["evidence_seqs"], [])) or ["  (none)"])
        ctx += ["", _rules_context(store)]
        base.update({"RESULT": result_block(store, r, full=False), "EXCLUSION_IDS": ",".join(ex) or "none",
                     "CONTEXT": "\n".join(ctx)})
        return render("job-verifier.md", base)
    if kind == "reporter":
        r = knowledge.result_get(store, ref)
        ctx = ["CITED TRAFFIC (redacted):"] + (traffic_detail(store, loads(r["evidence_seqs"], [])) or ["  (none)"])
        if r["from_intent"]:
            facts = store.q("SELECT * FROM facts WHERE from_intent=? ORDER BY created_at", (r["from_intent"],))
            if facts:
                ctx.append("FACTS FROM THE INTENT:")
                ctx += [f"  [{f['id']}] {_clip(f['summary'], 220)} - {_clip(f['evidence'], 220)}" for f in facts]
        ctx += ["", _rules_context(store)]
        base.update({"RESULT": result_block(store, r, full=True), "CONTEXT": "\n".join(ctx)})
        return render("job-reporter.md", base)
    if kind == "retester":
        r = knowledge.result_get(store, ref)
        ctx = [f"WHY NOW: {r['retest_reason'] or '(no reason recorded)'} (requested by {r['retest_by'] or '-'})", "",
               "ORIGINAL CITED TRAFFIC:"] + (traffic_detail(store, loads(r["evidence_seqs"], [])) or ["  (none)"])
        for prev in loads(r["retests"], []) or []:
            ctx.append(f"EARLIER RETEST {iso(prev['at'])}: {prev['verdict']} - {_clip(prev['summary'], 200)}")
        ctx += ["", _rules_context(store)]
        base.update({"RESULT": result_block(store, r, full=True), "CONTEXT": "\n".join(ctx)})
        return render("job-retester.md", base)
    raise ValueError(kind)


def goals_brief(name: str, request: str, program_url: str | None = None, root=None) -> str:
    """The program-intake brief (ARTEX's goal decomposer). Runs before the engagement exists."""
    from . import const, paths

    eng_dir = paths.engagement_dir(name, root)
    exists = paths.db_path(eng_dir).exists()
    cfg = const.DEFAULT_CONFIG
    return render("job-goals.md", {
        "H0": invocation(),
        "H": invocation(name),
        "NAME": name,
        "ENG_DIR": eng_dir.as_posix(),
        "REQUEST": " ".join((request or "").split()) or "(no request text given)",
        "PROGRAM": program_url or "not given: find the official program page",
        "EXISTS": ("An engagement with this name ALREADY EXISTS: do not run `init` again. Read its recorded "
                   f"scope with `{invocation(name)} situation`, re-read the program, and record only what "
                   "changed (new assets, removed assets as deny, new rules)." if exists else
                   "No engagement with this name exists yet: you create it with `init` in step 3."),
        "MIN_INTERVAL": cfg["min_interval_s"],
        "MAX_4XX": cfg["max_4xx_per_min"],
    })
