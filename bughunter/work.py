"""Work items, leases, planning rounds and termination.

Every unit of work is claimed under a lease: a token, a holder and an expiry.
Only the token holder can close the item, so a worker whose lease expired and was
re-claimed cannot overwrite the new claimer. Leases are renewed while the holding
session's background wait runs; when a session disappears its leases run out and
the work returns to the queue by itself.

Work kinds:
  plan     a planning round (one at a time)          role planner
  verify   a candidate result to challenge           role verifier
  report   a confirmed result without a report       role reporter
  retest   a confirmed result to re-check           role verifier
  intent   one direction of testing                  role executor
"""

from __future__ import annotations

from collections import Counter

from . import bus, const, scope
from .gates import (
    SIMILAR,
    NotFound,
    Refused,
    Usage,
    direction_key,
    jaccard,
    no_secrets,
    norm_text,
    scope_ready,
)
from .store import Store, dumps, loads, new_id, new_token, now

KIND_ROLE = {"plan": "planner", "verify": "verifier", "report": "reporter", "intent": "executor",
             "retest": "verifier"}


# ---------------------------------------------------------------- halts


def active_halt(store: Store):
    return store.one("SELECT * FROM halts WHERE cleared_at IS NULL ORDER BY raised_at DESC LIMIT 1")


def halt_raise(store: Store, reason: str, *, seq: int | None = None, by: str | None = None) -> str | None:
    with store.tx():
        if active_halt(store):
            return None
        hid = new_id("X")
        store.x(
            "INSERT INTO halts(id, reason, seq, raised_at, raised_by) VALUES (?,?,?,?,?)",
            (hid, reason, seq, now(), by),
        )
        store.emit("halt.raised", actor=by, ref=hid, summary=reason)
    return hid


def halt_clear(store: Store, reason: str, *, by: str | None) -> str:
    if not (reason or "").strip():
        raise Usage("--reason is required: say what the operator checked before clearing")
    with store.tx():
        h = active_halt(store)
        if h is None:
            raise NotFound("no active halt")
        store.x(
            "UPDATE halts SET cleared_at=?, cleared_by=?, clear_reason=? WHERE id=?",
            (now(), by, reason, h["id"]),
        )
        store.emit("halt.cleared", actor=by, ref=h["id"], summary=reason)
    return h["id"]


# ---------------------------------------------------------------- leases


def _ttl(store: Store) -> float:
    return float(store.config()["lease_ttl_s"])


LEASE_KINDS = ("intent", "plan", "verify", "report", "retest")


def claim_cap(cfg: dict, kind: str) -> float:
    """The hard lifetime of one claim, counted from when it was claimed.

    Leases are renewed by the holding session's background wait, not by the subagent
    doing the work. Without a cap, a subagent that died silently would keep its item
    "running" for as long as the session lives. With it, renewal can never push a
    claim past this point, and the item goes back to the queue.
    """
    caps = dict(const.DEFAULT_CONFIG["lease_max_s"])
    caps.update(cfg.get("lease_max_s") or {})
    return float(caps.get(kind) or caps["intent"])


def _renewed(cfg: dict, kind: str, claimed_at: float) -> float:
    return min(now() + float(cfg["lease_ttl_s"]), float(claimed_at) + claim_cap(cfg, kind))


def _lease_claim(store: Store, kind: str, ref: str, holder: str) -> str | None:
    row = store.one("SELECT * FROM leases WHERE kind=? AND ref_id=?", (kind, ref))
    if row is not None:
        if row["expires_at"] > now():
            return None
        store.x("DELETE FROM leases WHERE kind=? AND ref_id=?", (kind, ref))
    token = new_token()
    t = now()
    store.x(
        "INSERT INTO leases(kind, ref_id, holder, token, claimed_at, expires_at) VALUES (?,?,?,?,?,?)",
        (kind, ref, holder, token, t, _renewed(store.config(), kind, t)),
    )
    return token


def lease_by_token(store: Store, token: str):
    return store.one("SELECT * FROM leases WHERE token=?", (token,))


def lease_of(store: Store, kind: str, ref: str):
    return store.one("SELECT * FROM leases WHERE kind=? AND ref_id=?", (kind, ref))


def check_lease(store: Store, kind: str, ref: str, token: str | None) -> None:
    row = lease_of(store, kind, ref)
    if row is None or not token or row["token"] != token:
        raise Refused(
            f"you do not hold the {kind} lease on {ref} (wrong token, or the lease expired and "
            "the item went back to the queue). Your records are kept; the item itself is someone "
            "else's now."
        )


def renew(store: Store, token: str) -> dict:
    cfg = store.config()
    with store.tx():
        row = lease_by_token(store, token)
        if row is None:
            raise Refused("unknown or expired token")
        exp = _renewed(cfg, row["kind"], row["claimed_at"])
        store.x("UPDATE leases SET expires_at=? WHERE token=?", (exp, token))
    capped = exp >= float(row["claimed_at"]) + claim_cap(cfg, row["kind"]) - 1
    return {"kind": row["kind"], "ref_id": row["ref_id"], "expires_at": exp, "capped": capped}


def renew_holder(store: Store, holder: str) -> int:
    cfg = store.config()
    ttl_end = now() + float(cfg["lease_ttl_s"])
    n = 0
    with store.tx():
        for kind in LEASE_KINDS:
            cur = store.x("UPDATE leases SET expires_at=MIN(?, claimed_at + ?) WHERE holder=? AND kind=?",
                          (ttl_end, claim_cap(cfg, kind), holder, kind))
            n += cur.rowcount
    return n


def renew_ref(store: Store, kind: str, ref: str) -> None:
    cfg = store.config()
    with store.tx():
        store.x("UPDATE leases SET expires_at=MIN(?, claimed_at + ?) WHERE kind=? AND ref_id=?",
                (now() + float(cfg["lease_ttl_s"]), claim_cap(cfg, kind), kind, ref))


def _role_for(store: Store, kind: str, ref: str) -> str:
    return KIND_ROLE.get(kind, "")


def release(store: Store, token: str, *, by: str | None = None) -> str:
    with store.tx():
        row = lease_by_token(store, token)
        if row is None:
            raise NotFound("no lease with that token")
        kind, ref = row["kind"], row["ref_id"]
        store.x("DELETE FROM leases WHERE token=?", (token,))
        if kind == "intent":
            store.x(
                "UPDATE intents SET state='open', holder=NULL, started_at=NULL WHERE id=? AND state='running'",
                (ref,),
            )
        elif kind == "plan":
            store.x("UPDATE plans SET state='abandoned', ended_at=? WHERE id=? AND state='running'", (now(), ref))
        store.emit("work.released", actor=by, audience=_role_for(store, kind, ref), ref=ref,
                   summary=f"{kind} {ref} released by {row['holder']}")
    return f"{kind} {ref}"


def sweep(store: Store) -> int:
    """Expire leases and mark silent sessions stale. Cheap when nothing is due."""
    cfg = store.config()
    t = now()
    if not store.one("SELECT 1 FROM leases WHERE expires_at <= ? LIMIT 1", (t,)) and not store.one(
        "SELECT 1 FROM sessions WHERE state='active' AND last_seen < ? LIMIT 1", (t - cfg["session_ttl_s"],)
    ):
        return 0
    n = 0
    with store.tx():
        for l in store.q("SELECT * FROM leases WHERE expires_at <= ?", (now(),)):
            n += 1
            kind, ref = l["kind"], l["ref_id"]
            store.x("DELETE FROM leases WHERE kind=? AND ref_id=?", (kind, ref))
            cap = claim_cap(cfg, kind)
            if float(l["expires_at"]) >= float(l["claimed_at"]) + cap - 1:
                why = f"reached the {int(cap // 60)}-minute limit for one claim"
            else:
                why = "stopped being renewed"
            if kind == "intent":
                it = store.one("SELECT * FROM intents WHERE id=?", (ref,))
                if it is None or it["state"] != "running":
                    continue
                attempts = int(it["attempts"]) + 1
                if attempts > int(cfg["max_attempts"]):
                    trace = (it["trace"] + f" [parked: the lease expired {attempts} times without a finish]").strip()
                    store.x(
                        "UPDATE intents SET state='blocked', attempts=?, holder=NULL, finished_at=?, trace=? WHERE id=?",
                        (attempts, now(), trace, ref),
                    )
                    store.emit("intent.parked", ref=ref,
                               summary=f"{ref} parked as blocked after {attempts} claims ended without a finish "
                                       f"(the last one {why})")
                    _cascade(store, ref, "blocked")
                else:
                    store.x(
                        "UPDATE intents SET state='open', attempts=?, holder=NULL, started_at=NULL WHERE id=?",
                        (attempts, ref),
                    )
                    store.emit("intent.expired", ref=ref,
                               summary=f"the claim by {l['holder']} {why}; {ref} is back in the queue")
            elif kind == "plan":
                store.x("UPDATE plans SET state='abandoned', ended_at=? WHERE id=? AND state='running'", (now(), ref))
                store.emit("plan.abandoned", ref=ref, summary=f"round {ref}: the claim by {l['holder']} {why}")
            else:
                store.emit("work.released", audience=_role_for(store, kind, ref), ref=ref,
                           summary=f"{kind} on {ref}: the claim by {l['holder']} {why}")
        for s in store.q("SELECT name FROM sessions WHERE state='active' AND last_seen < ?",
                         (now() - cfg["session_ttl_s"],)):
            n += 1
            store.x("UPDATE sessions SET state='stale' WHERE name=?", (s["name"],))
            store.emit("session.stale", ref=s["name"],
                       summary=f"session {s['name']} has not been seen for {int(cfg['session_ttl_s'] // 60)} min")
    return n


# ---------------------------------------------------------------- counts and outcome


def n_goals(store: Store) -> int:
    return int(store.val("SELECT COUNT(*) FROM goals", default=0))


def n_unmet(store: Store) -> int:
    return int(store.val("SELECT COUNT(*) FROM goals WHERE state='unmet'", default=0))


def in_flight(store: Store) -> int:
    """Work that can still move a goal: queued or running intents, unverified
    candidates, and handoffs waiting on the operator. While a handoff is open the run
    is blocked, not exhausted, so it counts here too."""
    a = store.val("SELECT COUNT(*) FROM intents WHERE state IN ('open','running')", default=0)
    b = store.val("SELECT COUNT(*) FROM results WHERE status='candidate'", default=0)
    c = store.val("SELECT COUNT(*) FROM handoffs WHERE state='open'", default=0)
    return int(a) + int(b) + int(c)


def barren_streak(store: Store) -> int:
    return int(store.meta("barren_streak", 0) or 0)


def latched(store: Store) -> dict | None:
    return store.meta("outcome")


def latch(store: Store, state: str, why: str, *, actor: str | None = None) -> None:
    """Record a terminal outcome once. A later `done` may replace exhausted/budget."""
    with store.tx():
        cur = latched(store)
        if cur and not (state == "done" and cur["state"] != "done"):
            return
        store.set_meta("outcome", {"state": state, "why": why, "at": now()})
        store.emit("run.terminal", actor=actor, summary=f"{state.upper()}: {why}", data={"state": state})


def resume(store: Store, *, by: str | None, reason: str) -> str:
    with store.tx():
        cur = latched(store)
        if not cur:
            raise Refused("the run is not terminal; nothing to resume")
        store.set_meta("outcome", None)
        store.set_meta("barren_streak", 0)
        store.emit("run.resumed", actor=by, summary=f"resumed from {cur['state']}: {reason}")
    return cur["state"]


def budget_exceeded(store: Store) -> str | None:
    b = store.budget()
    if b.get("deadline") and now() >= float(b["deadline"]):
        return "the deadline passed"
    rounds = int(store.val("SELECT COUNT(*) FROM plans WHERE state IN ('done','abandoned')", default=0))
    if b.get("max_plan_rounds") and rounds >= int(b["max_plan_rounds"]):
        return f"planning rounds spent ({rounds}/{b['max_plan_rounds']})"
    if b.get("max_requests"):
        reqs = int(store.val("SELECT COUNT(*) FROM http_log WHERE imported=0", default=0))
        if reqs >= int(b["max_requests"]):
            return f"request budget spent ({reqs}/{b['max_requests']})"
    return None


def floor_applies(store: Store) -> tuple[bool, str]:
    if latched(store):
        return False, "the run is terminal"
    if n_goals(store) == 0:
        return False, "no goals recorded"
    if n_unmet(store) == 0:
        return False, "every goal is met"
    inf = in_flight(store)
    if inf:
        return False, f"work is in flight or waiting on the operator ({inf} item(s))"
    if barren_streak(store) >= 1:
        return False, ("the floor already forced one retry and the planner came back empty-handed; "
                       "another barren round ends the run EXHAUSTED")
    return True, "a goal is unmet and nothing is in flight: this round MUST queue at least one intent"


_WAITABLE = frozenset({"intent.finished", "fact.lead", "intent.expired"})


def _planner_events_since(store: Store, since: int) -> list:
    out = []
    for e in store.q("SELECT id, kind, audience FROM events WHERE id > ? ORDER BY id", (since,)):
        toks = (e["audience"] or "").split()
        if "planner" in toks or e["kind"] in const.EXTRA_PLANNER_TRIGGERS:
            out.append(e)
    return out


def plan_due(store: Store) -> tuple[bool, str]:
    if latched(store):
        return False, "the run is terminal"
    if n_goals(store) == 0:
        return False, "no goals recorded"
    if store.one("SELECT 1 FROM plans WHERE state='running'"):
        return False, "a round is already running"
    last = store.one("SELECT * FROM plans WHERE state='done' ORDER BY n DESC LIMIT 1")
    if last is None:
        return True, "first round"
    evs = _planner_events_since(store, int(last["seen_event"]))
    if evs:
        # Wait briefly for a verdict that is being worked on, but never indefinitely: a
        # verifier that died would otherwise stop planning for as long as its claim lives.
        limit = float(store.config()["plan_defer_max_s"])
        verifying = store.q("SELECT ref_id FROM leases WHERE kind='verify' AND expires_at > ? AND claimed_at > ?",
                            (now(), now() - limit))
        if verifying and {e["kind"] for e in evs} <= _WAITABLE:
            ids = ", ".join(r["ref_id"] for r in verifying)
            return False, (f"waiting for the verdict on {ids} before planning (a verifier is on it; "
                           f"planning goes ahead anyway after {int(limit // 60)} min)")
        return True, f"{len(evs)} planner event(s) since round {last['n']}: {bus.summarize(evs)}"
    if n_unmet(store) and in_flight(store) == 0 and barren_streak(store) < 2:
        return True, "a goal is unmet and nothing is in flight"
    return False, f"nothing new for the planner since round {last['n']}"


def claimable_intents(store: Store) -> list:
    cfg = store.config()
    running = store.q("SELECT hosts FROM intents WHERE state='running'")
    if len(running) >= int(cfg["max_running_intents"]):
        return []
    load = Counter(h for r in running for h in loads(r["hosts"], []))
    deadline = store.budget().get("deadline")
    out = []
    for it in store.q("SELECT * FROM intents WHERE state='open' ORDER BY priority DESC, created_at ASC"):
        if it["needs_approval"] and not it["approved_at"]:
            continue
        deps = loads(it["after_ids"], [])
        if deps:
            states = [store.val("SELECT state FROM intents WHERE id=?", (d,)) for d in deps]
            if any(s != "done" for s in states):
                continue
        if any(load[h] >= int(cfg["max_intents_per_host"]) for h in loads(it["hosts"], [])):
            continue
        if deadline and it["est_minutes"] and now() + float(it["est_minutes"]) * 60 > float(deadline):
            continue
        out.append(it)
    return out


def evaluate(store: Store, *, actor: str | None = None) -> tuple[str, str]:
    """Compute the outcome, latching done/budget the first time they hold."""
    cur = latched(store)
    if cur:
        if cur["state"] != "done" and n_goals(store) and n_unmet(store) == 0:
            latch(store, "done", "every goal met on evidence that passed the gates", actor=actor)
            return "done", "every goal met on evidence that passed the gates"
        return cur["state"], cur["why"]
    if n_goals(store) and n_unmet(store) == 0:
        latch(store, "done", "every goal met on evidence that passed the gates", actor=actor)
        return "done", "every goal met on evidence that passed the gates"
    why = budget_exceeded(store)
    if why:
        latch(store, "budget", why, actor=actor)
        return "budget", why
    return live_outcome(store)


def live_outcome(store: Store) -> tuple[str, str]:
    h = active_halt(store)
    if h is not None:
        return "blocked", f"HALT {h['id']}: {h['reason']} - only the operator clears it (main: `halt clear`)"
    if n_goals(store) == 0:
        return "continue", "no goals recorded yet"
    running = int(store.val("SELECT COUNT(*) FROM intents WHERE state='running'", default=0))
    claimable = len(claimable_intents(store))
    cands = int(store.val("SELECT COUNT(*) FROM results WHERE status='candidate'", default=0))
    planning = store.one("SELECT 1 FROM plans WHERE state='running'") is not None
    due, _ = plan_due(store)
    if not (running or claimable or cands or planning or due):
        hand = store.one("SELECT * FROM handoffs WHERE state='open' ORDER BY created_at LIMIT 1")
        if hand is not None:
            return "blocked", f"handoff {hand['id']}: {hand['reason']} - operator runs `{hand['command']}`, then {hand['paste_back']}"
        appr = store.one("SELECT id, summary FROM intents WHERE state='open' AND needs_approval=1 AND approved_at IS NULL LIMIT 1")
        if appr is not None:
            return "blocked", f"intent {appr['id']} waits for the operator's approval (main: `intent approve`)"
    return "continue", (f"{n_unmet(store)} goal(s) unmet | running {running} | claimable {claimable} | "
                        f"candidates {cands}" + (" | planning" if planning else ""))


def _require_live(store: Store) -> None:
    cur = latched(store)
    if cur:
        raise Refused(f"the run is terminal ({cur['state'].upper()}: {cur['why']}); no new work is accepted. "
                      "Only the operator can resume it (main: `run resume`).")


# ---------------------------------------------------------------- intents


def _exists(store: Store, rid: str) -> bool:
    tables = {"G": "goals", "C": "constraints", "A": "assets", "I": "intents", "F": "facts", "R": "results",
              "H": "handoffs", "N": "hints"}
    t = tables.get(rid[:1])
    return bool(t and store.one(f"SELECT 1 FROM {t} WHERE id=?", (rid,)))


def intent_get(store: Store, iid: str):
    row = store.one("SELECT * FROM intents WHERE id=?", (iid,))
    if row is None:
        raise NotFound(f"no intent {iid!r}")
    return row


def intent_add(
    store: Store,
    summary: str,
    *,
    priority: int = 5,
    hosts: list[str] | None = None,
    asset_ids: list[str] | None = None,
    parent_ids: list[str] | None = None,
    after_ids: list[str] | None = None,
    needs_approval: bool = False,
    forced: bool = False,
    round_id: str | None = None,
    redo_of: str | None = None,
    why_different: str | None = None,
    est_minutes: float | None = None,
    by: str | None = None,
) -> tuple[str, list[str]]:
    summary = " ".join((summary or "").split())
    if len(summary) < 16:
        raise Usage("an intent is one concrete sentence: the target, what to do, and why")
    no_secrets(summary, why_different or "", field="intent")
    priority = max(1, min(10, int(priority)))
    hosts, asset_ids = list(hosts or []), list(asset_ids or [])
    parent_ids, after_ids = list(parent_ids or []), list(after_ids or [])
    notes: list[str] = []
    cfg = store.config()
    with store.tx():
        scope_ready(store)
        _require_live(store)
        b = store.budget()
        total = int(store.val("SELECT COUNT(*) FROM intents", default=0))
        if b.get("max_intents") and total >= int(b["max_intents"]):
            raise Refused(f"the intent budget is spent ({total}/{b['max_intents']})")
        rules = scope.rules(store)
        clean_hosts = []
        for h in hosts:
            pat = scope.normalize_pattern(h)
            host, port = scope.split_hostport(pat)
            if host.startswith("*."):
                raise Usage("--host takes a concrete host, not a wildcard")
            mode, _rule, why = scope.classify(rules, host, port)
            if mode not in ("rw", "ro", "passive"):
                raise Refused(f"host {pat} is not testable in scope ({why if mode is None else 'mode ' + mode}). "
                              "Intents only target hosts the recorded scope allows.")
            clean_hosts.append(pat)
        for rid in parent_ids:
            if not _exists(store, rid):
                raise NotFound(f"--parent {rid}: no such record")
        for rid in after_ids:
            if rid[:1] != "I" or not _exists(store, rid):
                raise NotFound(f"--after {rid}: no such intent")
        for rid in asset_ids:
            if rid[:1] != "A" or not _exists(store, rid):
                raise NotFound(f"--asset {rid}: no such asset")
        if redo_of and (redo_of[:1] != "I" or not _exists(store, redo_of)):
            raise NotFound(f"--redo-of {redo_of}: no such intent")
        if round_id:
            plan = store.one("SELECT * FROM plans WHERE id=?", (round_id,))
            if plan is None or plan["state"] != "running":
                raise Refused(f"round {round_id} is not running; intents from a round are added while it is open")
            if forced:
                if not plan["idle_at_begin"]:
                    raise Refused("--forced is only for a round that began with nothing in flight (the floor)")
                if barren_streak(store) >= 1:
                    raise Refused("the floor already forced one retry; queue a volunteered intent with a "
                                  "genuinely new mechanism, or end the round with none")
            else:
                vol = int(store.val("SELECT COUNT(*) FROM intents WHERE round_id=? AND forced=0", (round_id,), 0))
                if vol >= int(cfg["max_intents_per_round"]):
                    raise Refused(f"a round queues at most {cfg['max_intents_per_round']} intents; "
                                  "keep the highest-value ones")
        elif forced:
            raise Usage("--forced needs --round")
        norm = norm_text(summary)
        for o in store.q("SELECT id, summary, norm, state FROM intents"):
            sim = jaccard(norm, o["norm"])
            if sim <= SIMILAR:
                continue
            if o["state"] in ("open", "running"):
                raise Refused(f"{o['id']} ({o['state']}) already covers this direction (overlap {sim:.2f}): "
                              f"\"{o['summary'][:160]}\". Re-queueing it in new words is the failure this guard exists for.")
            if redo_of != o["id"]:
                extra = " --why-different \"<the material new mechanism>\"" if o["state"] == "done" else ""
                raise Refused(f"this repeats {o['id']} ({o['state']}): \"{o['summary'][:160]}\". "
                              f"Pass --redo-of {o['id']}{extra} if it is a deliberate re-dispatch.")
            if o["state"] == "done" and len((why_different or "").strip()) < 16:
                raise Refused(f"{o['id']} already ran to completion. A re-dispatch needs --why-different naming the "
                              "new fact, asset, parameter or mechanism; 'one more try' does not count.")
        iid = new_id("I")
        store.x(
            "INSERT INTO intents(id, summary, norm, state, priority, hosts, asset_ids, parent_ids, after_ids, "
            "needs_approval, forced, round_id, redo_of, why_different, est_minutes, created_at, by) "
            "VALUES (?,?,?, 'open', ?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (iid, summary, norm, priority, dumps(clean_hosts), dumps(asset_ids), dumps(parent_ids),
             dumps(after_ids), int(needs_approval), int(forced), round_id, redo_of, why_different,
             est_minutes, now(), by),
        )
        store.emit("intent.added", actor=by, ref=iid, summary=f"p{priority} {summary[:220]}")
        if needs_approval:
            store.emit("intent.approval", actor=by, ref=iid, summary=f"{iid} needs the operator's approval: {summary[:200]}")
            notes.append("flagged: waits for the operator's approval before anyone can claim it")
        if not clean_hosts:
            notes.append("no --host given: the per-host concurrency cap cannot protect this intent's targets")
        if after_ids:
            notes.append(f"claimable only after {', '.join(after_ids)} finish as done")
    return iid, notes


def _cascade(store: Store, iid: str, state: str) -> None:
    """Cancel open intents that can no longer run because a prerequisite did not finish done."""
    for dep in store.q("SELECT id, after_ids FROM intents WHERE state='open'"):
        if iid in loads(dep["after_ids"], []):
            store.x(
                "UPDATE intents SET state='cancelled', cancel_reason=?, finished_at=? WHERE id=?",
                (f"prerequisite {iid} ended {state}", now(), dep["id"]),
            )
            store.emit("intent.cancelled", ref=dep["id"], summary=f"{dep['id']} cancelled: prerequisite {iid} ended {state}")
            _cascade(store, dep["id"], "cancelled")


def intent_finish(store: Store, iid: str, token: str, state: str, trace: str, *, by: str | None = None) -> None:
    if state not in const.INTENT_END_STATES:
        raise Usage(f"--state must be one of {', '.join(const.INTENT_END_STATES)}")
    trace = " ".join((trace or "").split())
    if len(trace) < 20:
        raise Usage("--trace must say honestly how far it got: what was tried, what came back, where it stopped")
    no_secrets(trace, field="trace")
    with store.tx():
        it = intent_get(store, iid)
        if it["state"] != "running":
            raise Refused(f"{iid} is {it['state']}, not running" +
                          (f" ({it['cancel_reason']})" if it["cancel_reason"] else "") +
                          ". Facts you recorded are kept.")
        check_lease(store, "intent", iid, token)
        store.x("UPDATE intents SET state=?, trace=?, finished_at=?, holder=NULL WHERE id=?",
                (state, trace, now(), iid))
        store.x("DELETE FROM leases WHERE kind='intent' AND ref_id=?", (iid,))
        store.emit("intent.finished", actor=by, ref=iid, summary=f"{state}: {trace[:240]}")
        if state != "done":
            _cascade(store, iid, state)
        evaluate(store, actor=by)


def intent_approve(store: Store, iid: str, *, by: str | None) -> None:
    with store.tx():
        it = intent_get(store, iid)
        if not it["needs_approval"]:
            raise Refused(f"{iid} does not need approval")
        if it["approved_at"]:
            raise Refused(f"{iid} is already approved")
        store.x("UPDATE intents SET approved_by=?, approved_at=? WHERE id=?", (by, now(), iid))
        store.emit("intent.approved", actor=by, ref=iid, summary=f"{iid} approved by {by}")


def intent_cancel(store: Store, iid: str, reason: str, *, by: str | None) -> None:
    if not (reason or "").strip():
        raise Usage("--reason is required")
    with store.tx():
        it = intent_get(store, iid)
        if it["state"] not in ("open", "running"):
            raise Refused(f"{iid} is already {it['state']}")
        holder = it["holder"]
        store.x("DELETE FROM leases WHERE kind='intent' AND ref_id=?", (iid,))
        store.x("UPDATE intents SET state='cancelled', cancel_reason=?, finished_at=?, holder=NULL WHERE id=?",
                (reason, now(), iid))
        aud = "planner" + (f" @{holder}" if holder else "")
        store.emit("intent.cancelled", actor=by, audience=aud, ref=iid, summary=f"{iid} cancelled: {reason}")
        _cascade(store, iid, "cancelled")


def steer_add(store: Store, iid: str, text: str, *, by: str | None) -> str:
    no_secrets(text, field="steer")
    with store.tx():
        it = intent_get(store, iid)
        if it["state"] not in ("open", "running"):
            raise Refused(f"{iid} is {it['state']}; there is nothing to steer")
        sid = new_id("S")
        store.x("INSERT INTO steers(id, intent_id, text, by, created_at) VALUES (?,?,?,?,?)", (sid, iid, text, by, now()))
        aud = f"@{it['holder']}" if it["holder"] else ""
        store.emit("steer.added", actor=by, audience=aud, ref=iid, summary=text[:200])
    return sid


def steers_deliver(store: Store, iid: str) -> list:
    with store.tx():
        rows = store.q("SELECT * FROM steers WHERE intent_id=? AND delivered_at IS NULL ORDER BY created_at", (iid,))
        if rows:
            store.x("UPDATE steers SET delivered_at=? WHERE intent_id=? AND delivered_at IS NULL", (now(), iid))
    return rows


def stagnation(store: Store, threshold: int = 3) -> list[tuple[str, int, list[str]]]:
    groups: dict[str, list[str]] = {}
    for it in store.q("SELECT id, summary FROM intents WHERE state IN ('done','exhausted','blocked')"):
        groups.setdefault(direction_key(it["summary"]), []).append(it["id"])
    return [(k, len(v), v) for k, v in groups.items() if k and len(v) >= threshold]


# ---------------------------------------------------------------- plans


def plan_begin(store: Store, holder: str, *, force: bool = False) -> dict | None:
    with store.tx():
        if latched(store):
            if force:
                _require_live(store)
            return None
        if store.one("SELECT 1 FROM plans WHERE state='running'"):
            if force:
                raise Refused("a planning round is already running")
            return None
        due, why = plan_due(store)
        if not due and not force:
            return None
        if n_goals(store) == 0:
            raise Refused("no goals recorded")
        b = store.budget()
        spent = int(store.val("SELECT COUNT(*) FROM plans WHERE state IN ('done','abandoned')", default=0))
        if b.get("max_plan_rounds") and spent >= int(b["max_plan_rounds"]):
            latch(store, "budget", f"planning rounds spent ({spent}/{b['max_plan_rounds']})", actor=holder)
            return None
        pid = new_id("P")
        token = _lease_claim(store, "plan", pid, holder)
        idle = n_unmet(store) > 0 and in_flight(store) == 0
        floor, _ = floor_applies(store)
        n = int(store.val("SELECT COUNT(*) FROM plans", default=0)) + 1
        store.x(
            "INSERT INTO plans(id, n, state, holder, floor_applied, idle_at_begin, seen_event, started_at) "
            "VALUES (?,?, 'running', ?,?,?,?,?)",
            (pid, n, holder, int(floor), int(idle), store.max_event(), now()),
        )
        store.emit("plan.started", actor=holder, ref=pid, summary=f"round {n} ({why if due else 'forced'})")
    return {"kind": "plan", "id": pid, "token": token, "n": n, "why": why if due else "forced by the caller",
            "floor": floor}


def plan_end(store: Store, pid: str, token: str, *, note: str = "", by: str | None = None) -> dict:
    no_secrets(note, field="note")
    with store.tx():
        p = store.one("SELECT * FROM plans WHERE id=?", (pid,))
        if p is None:
            raise NotFound(f"no round {pid!r}")
        if p["state"] != "running":
            raise Refused(f"round {pid} is {p['state']}")
        check_lease(store, "plan", pid, token)
        vol = int(store.val("SELECT COUNT(*) FROM intents WHERE round_id=? AND forced=0", (pid,), 0))
        frc = int(store.val("SELECT COUNT(*) FROM intents WHERE round_id=? AND forced=1", (pid,), 0))
        streak = barren_streak(store)
        goals_left = n_unmet(store)
        if goals_left == 0:
            pass  # this round closed the last goal; nothing was owed
        elif p["idle_at_begin"]:
            streak = streak + 1 if vol == 0 else 0
        elif vol > 0:
            streak = 0
        store.set_meta("barren_streak", streak)
        store.x("UPDATE plans SET state='done', ended_at=?, volunteered=?, forced=?, note=? WHERE id=?",
                (now(), vol, frc, note or "", pid))
        store.x("DELETE FROM leases WHERE kind='plan' AND ref_id=?", (pid,))
        store.emit("plan.done", actor=by, ref=pid,
                   summary=f"round {p['n']}: {vol} volunteered, {frc} forced, barren streak {streak}"
                           + (f" - {note[:200]}" if note else ""))
        warning = ""
        if p["floor_applied"] and vol + frc == 0 and goals_left:
            warning = "the floor applied and this round queued nothing"
        if streak >= 2 and in_flight(store) == 0 and n_unmet(store) > 0:
            latch(store, "exhausted",
                  f"two planning rounds in a row found no uncovered direction; {n_unmet(store)} goal(s) unmet",
                  actor=by)
        state, why = evaluate(store, actor=by)
    return {"volunteered": vol, "forced": frc, "streak": streak, "outcome": state, "why": why, "warning": warning}


# ---------------------------------------------------------------- handoffs and hints


def handoff_add(store: Store, reason: str, command: str, paste_back: str, *,
                from_intent: str | None = None, from_session: str | None = None) -> str:
    command = (command or "").strip()
    if not command or "\n" in command or any(sep in f" {command} " for sep in (" && ", " || ", " ; ")):
        raise Refused("a handoff carries exactly ONE copy-pasteable command; never batch several")
    if not (reason or "").strip() or not (paste_back or "").strip():
        raise Usage("--reason and --paste-back are both required")
    no_secrets(reason, command, paste_back, field="handoff")
    with store.tx():
        if from_intent:
            intent_get(store, from_intent)
        hid = new_id("H")
        store.x(
            "INSERT INTO handoffs(id, reason, command, paste_back, from_intent, from_session, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (hid, reason.strip(), command, paste_back.strip(), from_intent, from_session, now()),
        )
        store.emit("handoff.added", actor=from_session, ref=hid, summary=f"{reason.strip()[:160]} - run: {command[:200]}")
    return hid


def handoff_answer(store: Store, hid: str, text: str, *, by: str | None) -> None:
    no_secrets(text, field="handoff answer")
    with store.tx():
        h = store.one("SELECT * FROM handoffs WHERE id=?", (hid,))
        if h is None:
            raise NotFound(f"no handoff {hid!r}")
        if h["state"] != "open":
            raise Refused(f"{hid} is already {h['state']}")
        store.x("UPDATE handoffs SET state='answered', answer=?, answered_at=?, answered_by=? WHERE id=?",
                (text, now(), by, hid))
        aud = "planner executor" + (f" @{h['from_session']}" if h["from_session"] else "")
        store.emit("handoff.answered", actor=by, audience=aud, ref=hid, summary=(text or "")[:240])


def hint_add(store: Store, text: str, *, by: str | None) -> str:
    text = (text or "").strip()
    if len(text) < 8:
        raise Usage("a hint is one concrete steering sentence")
    no_secrets(text, field="hint")
    with store.tx():
        nid = new_id("N")
        store.x("INSERT INTO hints(id, text, by, created_at) VALUES (?,?,?,?)", (nid, text, by, now()))
        store.emit("hint.added", actor=by, ref=nid, summary=text[:240])
    return nid


# ---------------------------------------------------------------- claiming


def _claim_intent(store: Store, holder: str) -> dict | None:
    with store.tx():
        if latched(store) or active_halt(store):
            return None
        cands = claimable_intents(store)
        if not cands:
            return None
        it = cands[0]
        token = _lease_claim(store, "intent", it["id"], holder)
        if token is None:
            return None
        store.x("UPDATE intents SET state='running', holder=?, started_at=? WHERE id=?", (holder, now(), it["id"]))
        store.emit("intent.claimed", actor=holder, ref=it["id"], summary=f"{holder} claimed {it['id']}")
    return {"kind": "intent", "id": it["id"], "token": token, "summary": it["summary"],
            "priority": it["priority"], "hosts": loads(it["hosts"], [])}


def _claim_free(store: Store, holder: str, kind: str, sql: str, args: tuple = ()) -> dict | None:
    with store.tx():
        for row in store.q(sql, args):
            token = _lease_claim(store, kind, row["id"], holder)
            if token:
                return {"kind": kind, "id": row["id"], "token": token, "row": dict(row)}
    return None


def next_work(store: Store, holder: str, kinds: set[str] | None = None) -> dict | None:
    s = bus.session(store, holder)
    roles = bus.roles_of(s)
    sweep(store)
    bus.touch(store, holder)

    def want(k: str) -> bool:
        return not kinds or k in kinds

    # Verification first: a verdict is what the next planning round most needs to see.
    if "verifier" in roles and want("verify"):
        r = _claim_free(store, holder, "verify",
                        "SELECT r.id, r.title FROM results r WHERE r.status='candidate' AND NOT EXISTS "
                        "(SELECT 1 FROM leases l WHERE l.kind='verify' AND l.ref_id=r.id AND l.expires_at > ?) "
                        "ORDER BY r.created_at", (now(),))
        if r:
            return r
    if "planner" in roles and want("plan"):
        r = plan_begin(store, holder)
        if r:
            return r
    if "reporter" in roles and want("report"):
        r = _claim_free(store, holder, "report",
                        "SELECT r.id, r.title FROM results r WHERE r.status='confirmed' AND r.report_path IS NULL "
                        "AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.kind='report' AND l.ref_id=r.id "
                        "AND l.expires_at > ?) ORDER BY r.created_at", (now(),))
        if r:
            return r
    if "verifier" in roles and want("retest"):
        r = _claim_free(store, holder, "retest",
                        "SELECT r.id, r.title FROM results r WHERE r.status='confirmed' AND r.retest_requested_at "
                        "IS NOT NULL AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.kind='retest' AND l.ref_id=r.id "
                        "AND l.expires_at > ?) ORDER BY r.retest_requested_at", (now(),))
        if r:
            return r
    if "executor" in roles and want("intent"):
        r = _claim_intent(store, holder)
        if r:
            return r
    return None
