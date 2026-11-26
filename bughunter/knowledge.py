"""Goals, constraints, assets, facts, results and the gates on each.

The gates are the reason the framework exists:
  - a fact the target said about itself, or the agent's own inference, cannot
    close a goal;
  - a goal with a measurable bar closes only when the measured value clears it;
  - an executed-live result must cite real gateway traffic (http_log seq numbers)
    or an evidence file that exists;
  - a confirm needs a measured impact, an executed proof, all five adversarial
    axes answered, every exclusion checked, and a severity;
  - a report attaches only to a confirmed result, and never with a secret in it.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import const, work
from .gates import DEICTIC, NotFound, Refused, Usage, no_secrets, scope_ready
from .paths import inside
from .store import Store, dumps, loads, new_id, now

OPS = {
    ">=": lambda a, b: a >= b,
    ">": lambda a, b: a > b,
    "==": lambda a, b: a == b,
    "<=": lambda a, b: a <= b,
    "<": lambda a, b: a < b,
}
AXES = ("reachability", "preconditions", "downstream", "scope", "simpler_cause")
_NUM_SEG = re.compile(r"/\d+(?=/|$)")
_UUID_SEG = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", re.I)
_HEX_SEG = re.compile(r"/[0-9a-f]{16,}(?=/|$)", re.I)


# ---------------------------------------------------------------- constraints and goals


def constraint_add(store: Store, kind: str, text: str, *, by: str | None = None) -> tuple[str, list[str]]:
    if kind not in const.CONSTRAINT_KINDS:
        raise Usage(f"--kind must be one of {', '.join(const.CONSTRAINT_KINDS)}")
    text = (text or "").strip()
    if len(text) < 8:
        raise Usage("a constraint is a self-contained rule with the concrete subject written in")
    warnings = []
    if any(w in text.lower() for w in DEICTIC):
        warnings.append("this looks deictic ('current target', 'this site'): constraints are read with none of "
                        "the surrounding context, so write the concrete host in")
    with store.tx():
        cid = new_id("C")
        store.x("INSERT INTO constraints(id, kind, text, created_at, by) VALUES (?,?,?,?,?)", (cid, kind, text, now(), by))
        store.emit("constraint.added", actor=by, ref=cid, summary=f"{kind}: {text[:220]}")
    return cid, warnings


def exclusions(store: Store) -> list:
    return store.q("SELECT * FROM constraints WHERE kind='exclude' ORDER BY created_at")


def goal_add(store: Store, statement: str, *, metric: str | None = None, op: str = ">=",
             value: float | None = None, by: str | None = None) -> tuple[str, list[str]]:
    statement = (statement or "").strip()
    if len(statement) < 12:
        raise Usage("a goal is a final, verifiable deliverable, not a step")
    if metric:
        if value is None:
            raise Usage("--metric needs --value")
        if op not in OPS:
            raise Usage(f"--op must be one of {', '.join(OPS)}")
    notes = []
    with store.tx():
        gid = new_id("G")
        store.x("INSERT INTO goals(id, statement, metric, op, value, created_at, by) VALUES (?,?,?,?,?,?,?)",
                (gid, statement, metric, op if metric else None, value if metric else None, now(), by))
        store.emit("goal.added", actor=by, ref=gid, summary=statement[:240])
        cur = work.latched(store)
        if cur and cur["state"] == "done":
            store.set_meta("outcome", None)
            store.emit("run.resumed", actor=by, summary=f"new goal {gid} reopened a finished run")
            notes.append("the run was DONE; this goal reopened it")
    if not metric:
        notes.append("no measurable bar: closing it will rest on the evidence alone. Consider --metric "
                     f"(built-in: {', '.join(const.BUILTIN_METRICS)})")
    return gid, notes


def metrics(store: Store) -> dict[str, float]:
    m = {r["name"]: float(r["value"]) for r in store.q("SELECT name, value FROM metrics")}
    m["confirmed_results"] = float(store.val("SELECT COUNT(*) FROM results WHERE status='confirmed'", default=0))
    m["confirmed_root_causes"] = float(store.val(
        "SELECT COUNT(DISTINCT COALESCE(NULLIF(root_cause_key,''), id)) FROM results WHERE status='confirmed'",
        default=0))
    m["http_requests"] = float(store.val("SELECT COUNT(*) FROM http_log WHERE imported=0", default=0))
    m["coverage_pct"] = coverage(store)[2]
    return m


def coverage(store: Store) -> tuple[int, int, float]:
    rows = store.q("SELECT id, key FROM assets WHERE in_scope=1 AND kind IN ('host','subdomain','ip','app')")
    if not rows:
        return 0, 0, 0.0
    hosts = {r["host"] for r in store.q("SELECT DISTINCT host FROM http_log WHERE intent IS NOT NULL")}
    anchored: set[str] = set()
    for it in store.q("SELECT asset_ids FROM intents WHERE state IN ('done','exhausted')"):
        anchored.update(loads(it["asset_ids"], []))
    tested = sum(1 for r in rows if r["key"] in hosts or r["id"] in anchored)
    return tested, len(rows), round(100.0 * tested / len(rows), 1)


def measure(store: Store, name: str, value: float, *, evidence: str | None = None, by: str | None = None) -> None:
    if name in const.BUILTIN_METRICS:
        raise Refused(f"{name} is computed by the broker from the records and cannot be set by hand")
    if not re.fullmatch(r"[a-z][a-z0-9_]{1,47}", name or ""):
        raise Usage("metric names are lowercase words joined by underscores")
    with store.tx():
        if evidence and not work._exists(store, evidence):
            raise NotFound(f"--evidence {evidence}: no such record")
        store.x("INSERT INTO metrics(name, value, evidence_id, updated_at, by) VALUES (?,?,?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET value=excluded.value, evidence_id=excluded.evidence_id, "
                "updated_at=excluded.updated_at, by=excluded.by", (name, float(value), evidence, now(), by))


def evidence_can_close(store: Store, eid: str) -> tuple[bool, str]:
    f = store.one("SELECT * FROM facts WHERE id=?", (eid,))
    if f is not None:
        if f["source"] in const.NON_CLOSING_SOURCES:
            return False, f"fact {eid} has source={f['source']}, which cannot close a goal on its own"
        if f["confidence"] != "observed":
            return False, f"fact {eid} is inferred, not observed"
        return True, f"fact {eid} is an observed {f['source']}"
    r = store.one("SELECT * FROM results WHERE id=?", (eid,))
    if r is not None:
        if r["status"] != "confirmed":
            return False, f"result {eid} is {r['status']}, not confirmed"
        if r["proof_basis"] not in const.EXECUTED_BASES:
            return False, f"result {eid} was never executed ({r['proof_basis']})"
        return True, f"result {eid} is confirmed ({r['proof_basis']})"
    return False, f"no fact or result {eid!r}"


def goal_close(store: Store, gid: str, evidence: str, reason: str, *, by: str | None = None) -> str:
    reason = (reason or "").strip()
    if len(reason) < 8:
        raise Usage("--reason must say why the evidence meets the goal")
    with store.tx():
        g = store.one("SELECT * FROM goals WHERE id=?", (gid,))
        if g is None:
            raise NotFound(f"no goal {gid!r}")
        if g["state"] == "met":
            raise Refused(f"goal {gid} is already met")
        ok, why = evidence_can_close(store, evidence)
        if not ok:
            raise Refused(why + ". This is a gate: cite a record that clears the bar, or keep working.")
        detail = ""
        if g["metric"]:
            m = metrics(store)
            if g["metric"] not in m:
                raise Refused(f"acceptance bar not cleared: metric {g['metric']!r} has never been measured")
            actual = m[g["metric"]]
            if not OPS[g["op"]](actual, g["value"]):
                raise Refused(f"acceptance bar not cleared: {g['metric']}={actual:g} (needs {g['op']} {g['value']:g})")
            detail = f" [{g['metric']}={actual:g}, needs {g['op']} {g['value']:g}]"
        store.x("UPDATE goals SET state='met', evidence_id=?, reason=?, met_at=? WHERE id=?",
                (evidence, reason + detail, now(), gid))
        store.emit("goal.met", actor=by, ref=gid, summary=f"{gid} met by {evidence}: {reason[:200]}")
        state, _ = work.evaluate(store, actor=by)
    return f"{gid} MET - {why}{detail}" + ("\nevery goal is met: the run is DONE" if state == "done" else "")


# ---------------------------------------------------------------- assets


def endpoint_key(hostkey: str, path: str) -> str:
    p = (path or "/").split("?", 1)[0].split("#", 1)[0] or "/"
    p = _UUID_SEG.sub("/{uuid}", p)
    p = _HEX_SEG.sub("/{hex}", p)
    p = _NUM_SEG.sub("/{n}", p)
    return hostkey + p


def asset_add(store: Store, kind: str, key: str, *, parent: str | None = None, in_scope: bool = False,
              attrs: dict | None = None, by: str | None = None) -> tuple[str, bool]:
    kind = (kind or "").strip().lower()
    key = (key or "").strip()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,23}", kind):
        raise Usage("--kind is a short word: host, subdomain, ip, service, app, endpoint, parameter, account, ...")
    if not key:
        raise Usage("--key is the asset's identity (hostname, URL path, account name)")
    no_secrets(key, dumps(attrs or {}), field="asset")
    with store.tx():
        if parent and not store.one("SELECT 1 FROM assets WHERE id=?", (parent,)):
            raise NotFound(f"--parent {parent}: no such asset")
        row = store.one("SELECT * FROM assets WHERE kind=? AND key=?", (kind, key))
        if row:
            merged = loads(row["attrs"], {}) or {}
            for k, v in (attrs or {}).items():
                if isinstance(v, list):
                    merged[k] = list(dict.fromkeys((merged.get(k) or []) + v))[-20:]
                else:
                    merged[k] = v
            store.x("UPDATE assets SET attrs=?, in_scope=MAX(in_scope, ?), parent_id=COALESCE(parent_id, ?) WHERE id=?",
                    (dumps(merged), int(in_scope), parent, row["id"]))
            return row["id"], True
        aid = new_id("A")
        store.x("INSERT INTO assets(id, kind, key, parent_id, in_scope, attrs, created_at, by) VALUES (?,?,?,?,?,?,?,?)",
                (aid, kind, key, parent, int(in_scope), dumps(attrs or {}), now(), by))
        return aid, False


# ---------------------------------------------------------------- facts


def fact_add(store: Store, summary: str, *, source: str, confidence: str, intent: str | None = None,
             detail: str = "", evidence: str = "", asset_ids: list[str] | None = None, lead: bool = False,
             by: str | None = None) -> tuple[str, list[str]]:
    summary = " ".join((summary or "").split())
    if len(summary) < 12:
        raise Usage("--summary is one sentence that stands on its own")
    if source not in const.SOURCES:
        raise Usage(f"--source must be one of {', '.join(const.SOURCES)}")
    if confidence not in const.CONFIDENCES:
        raise Usage(f"--confidence must be one of {', '.join(const.CONFIDENCES)}")
    no_secrets(summary, detail, evidence, field="fact")
    notes = []
    with store.tx():
        scope_ready(store)
        if intent:
            work.intent_get(store, intent)
        for a in asset_ids or []:
            if not store.one("SELECT 1 FROM assets WHERE id=?", (a,)):
                raise NotFound(f"--asset {a}: no such asset")
        fid = new_id("F")
        store.x("INSERT INTO facts(id, summary, detail, evidence, source, confidence, from_intent, asset_ids, lead, "
                "created_at, by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (fid, summary, detail or "", evidence or "", source, confidence, intent, dumps(asset_ids or []),
                 int(lead), now(), by))
        if lead:
            store.emit("fact.lead", actor=by, ref=fid, summary=summary[:240])
        if source == "operator_input":
            store.emit("fact.operator", actor=by, ref=fid, summary=summary[:240])
    if source in const.NON_CLOSING_SOURCES:
        notes.append(f"source={source} cannot close a goal on its own")
    elif confidence != "observed":
        notes.append("inferred: it will be refused as goal evidence")
    return fid, notes


# ---------------------------------------------------------------- results


def result_get(store: Store, rid: str):
    r = store.one("SELECT * FROM results WHERE id=?", (rid,))
    if r is None:
        raise NotFound(f"no result {rid!r}")
    return r


def _check_evidence(store: Store, eng_dir: Path, seqs: list[int], files: list[str]) -> tuple[list[int], list[str]]:
    good_seqs = []
    for s in seqs:
        row = store.one("SELECT seq, status FROM http_log WHERE seq=?", (int(s),))
        if row is None:
            raise NotFound(f"--seq {s}: no such request in the http log")
        if row["status"] is None:
            raise Refused(f"--seq {s} never got a response; it proves nothing")
        good_seqs.append(int(s))
    good_files = []
    for f in files:
        p = Path(f)
        p = p if p.is_absolute() else eng_dir / p
        if not p.exists() or not inside(p, eng_dir):
            raise Refused(f"--evidence-file {f}: not an existing file inside the engagement folder")
        good_files.append(p.resolve().relative_to(eng_dir.resolve()).as_posix())
    return good_seqs, good_files


def result_add(store: Store, eng_dir: Path, *, title: str, summary: str, proof_basis: str, intent: str | None,
               measured_impact: str = "", evidence: str = "", seqs: list[int] | None = None,
               files: list[str] | None = None, counterevidence: str = "", rationale: str = "",
               root_cause_key: str | None = None, asset_ids: list[str] | None = None,
               by: str | None = None) -> tuple[str, bool, list[str]]:
    title, summary = (title or "").strip(), (summary or "").strip()
    if len(title) < 8 or len(summary) < 20:
        raise Usage("--title and --summary are required and must stand on their own")
    if proof_basis not in const.PROOF_BASES:
        raise Usage(f"--proof-basis must be one of {', '.join(const.PROOF_BASES)}")
    no_secrets(title, summary, measured_impact, evidence, counterevidence, rationale, field="result")
    key = (root_cause_key or "").strip().lower() or None
    notes = []
    with store.tx():
        scope_ready(store)
        if intent:
            work.intent_get(store, intent)
        good_seqs, good_files = _check_evidence(store, eng_dir, list(seqs or []), list(files or []))
        if proof_basis == "executed-live" and not (good_seqs or good_files):
            raise Refused("an executed-live result must cite the traffic that proves it: --seq <http log seq> "
                          "(repeatable) or --evidence-file <file inside the engagement>. Without it, it is a claim.")
        if key:
            dup = store.one("SELECT * FROM results WHERE root_cause_key=? AND status IN ('candidate','confirmed') "
                            "ORDER BY created_at LIMIT 1", (key,))
            if dup is not None:
                ev = (dup["evidence"] + ("\n--\n" + evidence if evidence else "")).strip()
                s2 = sorted(set(loads(dup["evidence_seqs"], []) + good_seqs))
                f2 = sorted(set(loads(dup["evidence_files"], []) + good_files))
                store.x("UPDATE results SET evidence=?, evidence_seqs=?, evidence_files=? WHERE id=?",
                        (ev, dumps(s2), dumps(f2), dup["id"]))
                store.emit("result.folded", actor=by, ref=dup["id"], summary=f"evidence folded in (root cause {key})")
                return dup["id"], True, [f"same root cause {key!r}: the evidence was folded into {dup['id']}"]
        rid = new_id("R")
        store.x("INSERT INTO results(id, title, summary, status, proof_basis, measured_impact, evidence, evidence_seqs, "
                "evidence_files, counterevidence, confidence_rationale, root_cause_key, from_intent, asset_ids, created_at, by) "
                "VALUES (?,?,?, 'candidate', ?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, title, summary, proof_basis, measured_impact or "", evidence or "", dumps(good_seqs),
                 dumps(good_files), counterevidence or "", rationale or "", key, intent, dumps(asset_ids or []),
                 now(), by))
        store.emit("result.candidate", actor=by, ref=rid, summary=title[:240])
    if not measured_impact.strip():
        notes.append("no --measured-impact: it will be forced to REJECTED at verification")
    if proof_basis == "static-unexecuted":
        notes.append("never executed: it will be forced to REJECTED at verification")
    if not key:
        notes.append("no --root-cause-key: a second report of the same defect cannot be folded into this one")
    return rid, False, notes


def result_verify(store: Store, rid: str, token: str, *, verdict: str, reason: str, severity: str | None = None,
                  axes: dict[str, str] | None = None, exclusions_checked: list[str] | None = None,
                  duplicate_of: str | None = None, counterevidence: str = "", cvss: str | None = None,
                  by: str | None = None) -> tuple[str, str]:
    if verdict not in ("confirmed", "rejected", "duplicate"):
        raise Usage("--verdict must be confirmed, rejected or duplicate")
    reason = (reason or "").strip()
    if len(reason) < 12:
        raise Usage("--reason must cite the evidence behind the verdict")
    axes = {k: (v or "").strip() for k, v in (axes or {}).items()}
    no_secrets(reason, counterevidence, *axes.values(), field="verdict")
    forced_reject = ""
    with store.tx():
        r = result_get(store, rid)
        if r["status"] != "candidate":
            raise Refused(f"{rid} is already {r['status']}")
        check_lease(store, rid, token)
        if verdict == "duplicate":
            if not duplicate_of:
                raise Usage("--verdict duplicate needs --of <result id>")
            d = result_get(store, duplicate_of)
            if d["id"] == rid:
                raise Usage("a result cannot duplicate itself")
        if verdict == "confirmed":
            if not r["measured_impact"].strip():
                forced_reject = "no measured impact was recorded"
            elif r["proof_basis"] not in const.EXECUTED_BASES:
                forced_reject = "it was never executed"
            if not forced_reject:
                missing = [a for a in AXES if len(axes.get(a, "")) < 12]
                if missing:
                    raise Refused("a confirm answers all five adversarial axes with evidence; missing or too thin: "
                                  + ", ".join("--" + a.replace("_", "-") for a in missing))
                excl = [c["id"] for c in exclusions(store)]
                got = set(exclusions_checked or [])
                left = [c for c in excl if c not in got]
                if left:
                    raise Refused("every exclusion must be checked before a confirm (program not-paid list, known "
                                  "issues). Not listed in --exclusions-checked: " + ", ".join(left))
                if severity not in const.SEVERITIES:
                    raise Refused(f"a confirm needs --severity ({', '.join(const.SEVERITIES)}), judged on the "
                                  "impact actually demonstrated")
        status = "rejected" if forced_reject else verdict
        why = f"forced REJECTED: {forced_reject} (you said: {reason})" if forced_reject else reason
        counter = (r["counterevidence"] + ("\n" + counterevidence if counterevidence else "")).strip()
        store.x("UPDATE results SET status=?, verdict_reason=?, verify_axes=?, severity=?, cvss=?, duplicate_of=?, "
                "counterevidence=?, verified_by=?, verified_at=? WHERE id=?",
                (status, why, dumps(axes), severity if status == "confirmed" else r["severity"], cvss,
                 duplicate_of if status == "duplicate" else None, counter, by, now(), rid))
        store.x("DELETE FROM leases WHERE kind='verify' AND ref_id=?", (rid,))
        store.emit(f"result.{status}", actor=by, ref=rid, summary=f"{r['title'][:160]} - {why[:200]}")
        work.evaluate(store, actor=by)
    if forced_reject:
        raise Refused(f"{rid} was forced to REJECTED: {forced_reject}. A claim without a measurement, or a "
                      "conclusion drawn without running anything, is a hypothesis: record it as an inferred fact.")
    return status, why


def check_lease(store: Store, rid: str, token: str | None) -> None:
    work.check_lease(store, "verify", rid, token)


def result_report(store: Store, eng_dir: Path, rid: str, token: str, file: str, *, by: str | None = None) -> str:
    p = Path(file)
    p = p if p.is_absolute() else eng_dir / p
    if not p.exists() or not inside(p, eng_dir):
        raise Refused(f"{file}: the report must be an existing file inside the engagement folder")
    text = p.read_text(encoding="utf-8", errors="replace")
    if len(text.strip()) < 200:
        raise Refused("the report is too short to be reproducible")
    no_secrets(text, field="report")
    with store.tx():
        r = result_get(store, rid)
        if r["status"] != "confirmed":
            raise Refused(f"{rid} is {r['status']}; only a confirmed result is written up")
        work.check_lease(store, "report", rid, token)
        rel = p.resolve().relative_to(eng_dir.resolve()).as_posix()
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        store.x("UPDATE results SET report_path=?, report_sha256=?, reported_at=? WHERE id=?", (rel, digest, now(), rid))
        store.x("DELETE FROM leases WHERE kind='report' AND ref_id=?", (rid,))
        store.emit("result.reported", actor=by, ref=rid, summary=f"report for {rid} at {rel}")
    return rel


def result_retest_request(store: Store, rid: str, reason: str, *, by: str | None = None) -> None:
    """Queue a re-check of one confirmed result (a vendor says it is fixed, or before resubmitting)."""
    reason = (reason or "").strip()
    if len(reason) < 8:
        raise Usage("--reason says why it is re-checked now (vendor fix claim, resubmission, scheduled check)")
    no_secrets(reason, field="retest request")
    with store.tx():
        r = result_get(store, rid)
        if r["status"] != "confirmed":
            raise Refused(f"{rid} is {r['status']}; only a confirmed result is retested")
        if r["retest_requested_at"]:
            raise Refused(f"a retest of {rid} is already queued")
        store.x("UPDATE results SET retest_requested_at=?, retest_reason=?, retest_by=? WHERE id=?",
                (now(), reason, by, rid))
        store.emit("result.retest_requested", actor=by, ref=rid, summary=f"retest {rid}: {reason[:200]}")


def result_retest(store: Store, rid: str, *, verdict: str, summary: str, evidence: str = "",
                  seqs: list[int] | None = None, token: str | None = None, by: str | None = None) -> None:
    if verdict not in const.RETEST_VERDICTS:
        raise Usage(f"--verdict must be one of {', '.join(const.RETEST_VERDICTS)}")
    if verdict == "fixed" and not (evidence.strip() or seqs):
        raise Refused("a 'fixed' verdict needs evidence: the comparable preconditions, the original trigger no longer "
                      "working, and a control that still does. One failed request does not prove a fix; without that "
                      "the verdict is 'inconclusive'.")
    no_secrets(summary, evidence, field="retest")
    with store.tx():
        r = result_get(store, rid)
        if r["status"] != "confirmed":
            raise Refused(f"{rid} is {r['status']}; only a confirmed result is retested")
        if r["retest_requested_at"]:
            work.check_lease(store, "retest", rid, token)
        for s in seqs or []:
            if not store.one("SELECT 1 FROM http_log WHERE seq=? AND status IS NOT NULL", (int(s),)):
                raise NotFound(f"--seq {s}: no answered request with that seq")
        tests = loads(r["retests"], []) or []
        tests.append({"at": now(), "verdict": verdict, "summary": summary, "evidence": evidence,
                      "seqs": [int(s) for s in seqs or []], "by": by, "reason": r["retest_reason"]})
        store.x("UPDATE results SET retests=?, retest_requested_at=NULL WHERE id=?", (dumps(tests), rid))
        store.x("DELETE FROM leases WHERE kind='retest' AND ref_id=?", (rid,))
        store.emit("result.retested", actor=by, ref=rid, summary=f"{verdict}: {summary[:200]}")
