"""A self-contained HTML snapshot of an engagement, for reading at a glance."""

from __future__ import annotations

import html
from pathlib import Path

from . import bus, knowledge, work
from .store import Store, ago, iso, loads

CSS = """
:root{--bg:#fbfbfa;--fg:#1d1d1b;--muted:#6b6b66;--line:#e4e3de;--card:#ffffff;--accent:#5b3fd1;
--ok:#1f7a4d;--warn:#a05a00;--bad:#b3261e}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#161615;--fg:#ecebe6;--muted:#a3a29b;
--line:#2f2e2b;--card:#1f1e1c;--accent:#a996ff;--ok:#5fcf98;--warn:#f0b35a;--bad:#ff8a80}}
:root[data-theme="dark"]{--bg:#161615;--fg:#ecebe6;--muted:#a3a29b;--line:#2f2e2b;--card:#1f1e1c;--accent:#a996ff;
--ok:#5fcf98;--warn:#f0b35a;--bad:#ff8a80}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px;color:var(--muted);text-transform:uppercase;
letter-spacing:.04em}
.sub{color:var(--muted)}.pill{display:inline-block;padding:1px 8px;border-radius:999px;border:1px solid var(--line);
font-size:12px}.done,.confirmed,.met{color:var(--ok)}.blocked,.rejected,.halt{color:var(--bad)}
.continue,.running,.candidate{color:var(--accent)}.exhausted,.budget,.unmet{color:var(--warn)}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card)}
table{border-collapse:collapse;width:100%}th,td{padding:6px 10px;border-bottom:1px solid var(--line);
text-align:left;vertical-align:top}th{font-weight:600;color:var(--muted);font-size:12px}tr:last-child td{border-bottom:0}
code{font:12px/1.4 ui-monospace,Consolas,monospace}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin-top:14px}
.kpi{border:1px solid var(--line);border-radius:8px;padding:10px 12px;background:var(--card)}
.kpi b{display:block;font-size:20px}
"""


def _e(text) -> str:
    return html.escape("" if text is None else str(text))


def _table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return '<p class="sub">none</p>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def write(store: Store, eng: str, out: Path) -> None:
    state, why = work.evaluate(store)
    m = knowledge.metrics(store)
    halt = work.active_halt(store)
    from . import engagement

    parts = [f"<h1>{_e(store.title())}</h1>",
             f'<div class="sub">engagement <code>{_e(eng)}</code> · {_e(engagement.authorization_line(store))} · '
             f'snapshot {_e(iso(__import__("time").time()))}</div>',
             f'<p><span class="pill {state}">{_e(state.upper())}</span> {_e(why)}</p>']
    if halt is not None:
        parts.append(f'<p class="halt"><b>HALT {_e(halt["id"])}</b> since {_e(ago(halt["raised_at"]))}: {_e(halt["reason"])}</p>')
    counts = {r["state"]: r["n"] for r in store.q("SELECT state, COUNT(*) n FROM intents GROUP BY state")}
    kpis = [("confirmed results", int(m["confirmed_results"])), ("distinct root causes", int(m["confirmed_root_causes"])),
            ("intents running", counts.get("running", 0)), ("intents open", counts.get("open", 0)),
            ("requests sent", int(m["http_requests"])), ("coverage", f"{m['coverage_pct']:g}%")]
    parts.append('<div class="kpis">' + "".join(f'<div class="kpi"><b>{_e(v)}</b>{_e(k)}</div>' for k, v in kpis) + "</div>")
    parts.append("<h2>Goals</h2>" + _table(["id", "state", "goal", "evidence"], [
        [f"<code>{_e(g['id'])}</code>", f'<span class="{g["state"]}">{_e(g["state"])}</span>', _e(g["statement"]),
         _e(g["evidence_id"] or "")] for g in store.q("SELECT * FROM goals ORDER BY created_at")]))
    parts.append("<h2>Sessions</h2>" + _table(["session", "roles", "state", "last seen", "wait"], [
        [_e(s["name"]), _e(", ".join(loads(s["roles"], []))), _e(s["state"]), _e(ago(s["last_seen"])),
         _e("armed" if bus.wait_state(store, s["name"])[0] else "-")] for s in store.q("SELECT * FROM sessions")]))
    parts.append("<h2>Results</h2>" + _table(["id", "status", "severity", "title", "report"], [
        [f"<code>{_e(r['id'])}</code>", f'<span class="{r["status"]}">{_e(r["status"])}</span>', _e(r["severity"] or ""),
         _e(r["title"]), _e(r["report_path"] or "")] for r in store.q("SELECT * FROM results ORDER BY created_at")]))
    parts.append("<h2>Intents</h2>" + _table(["id", "state", "p", "holder", "summary", "trace"], [
        [f"<code>{_e(i['id'])}</code>", f'<span class="{i["state"]}">{_e(i["state"])}</span>', _e(i["priority"]),
         _e(i["holder"] or ""), _e(i["summary"]), _e((i["trace"] or i["cancel_reason"] or "")[:400])]
        for i in store.q("SELECT * FROM intents ORDER BY created_at DESC LIMIT 120")]))
    parts.append("<h2>Latest facts</h2>" + _table(["id", "source", "summary", "from"], [
        [f"<code>{_e(f['id'])}</code>", _e(f"{f['source']}/{f['confidence']}" + (" · lead" if f["lead"] else "")),
         _e(f["summary"]), _e(f["from_intent"] or "")]
        for f in store.q("SELECT * FROM facts ORDER BY created_at DESC LIMIT 60")]))
    parts.append("<h2>Traffic by host</h2>" + _table(["host", "requests", "2xx", "3xx", "4xx", "5xx", "errors"], [
        [_e(r["host"]), _e(r["n"]), _e(r["s2"]), _e(r["s3"]), _e(r["s4"]), _e(r["s5"]), _e(r["err"])]
        for r in store.q("SELECT host, COUNT(*) n, SUM(status BETWEEN 200 AND 299) s2, SUM(status BETWEEN 300 AND 399) s3, "
                         "SUM(status BETWEEN 400 AND 499) s4, SUM(status >= 500) s5, SUM(error IS NOT NULL) err "
                         "FROM http_log GROUP BY host ORDER BY n DESC")]))
    parts.append("<h2>Event log (latest 80)</h2>" + _table(["#", "time", "kind", "by", "summary"], [
        [_e(e["id"]), _e(iso(e["ts"])), _e(e["kind"]), _e(e["actor"] or ""), _e(e["summary"])]
        for e in store.q("SELECT * FROM events ORDER BY id DESC LIMIT 80")]))
    doc = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
           f"<title>Claude Code ARTEX {_e(eng)}</title><style>{CSS}</style></head><body><main>"
           + "".join(parts) + "</main></body></html>")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
