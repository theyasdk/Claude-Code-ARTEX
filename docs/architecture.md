# Architecture

How Claude Code ARTEX maps ARTEX's way of working onto Claude Code, and why each piece
is shaped the way it is.

## 1. What ARTEX does

ARTEX is a self-hosted platform: one Go engine with PostgreSQL and its own model calls.

- A **goal decomposer** turns the operator's brief into final, verifiable goals, the
  operation constraints (allow/deny) and the asset scope.
- A **planner** wakes on every graph change (debounced) and on a heartbeat. It reads the
  situation, judges goals, and dispatches new intents only where a genuinely uncovered
  direction exists. A hard floor forces at least one intent while a goal is unmet and
  nothing is in flight.
- **Workers** claim one intent each under a lease with a heartbeat, execute it with real
  tools, and write assets, facts and findings back. A planner can steer a running worker
  without killing it.
- Two graphs, linked by **anchors**: the asset graph (what exists) and the exploration
  graph (goals, intents, facts, findings, and their lineage).
- An **adversarial gate** and quality rules decide what counts as a finding; a
  **reporter** writes each one up; a **retester** re-checks one later.
- Brakes: scope and target gates, a noise governor, budgets, human approval, and an
  untrusted-output boundary around tool results.

## 2. The mapping

| Need | ARTEX | Claude Code ARTEX |
| --- | --- | --- |
| reasoning | model calls inside the engine | Claude Code sessions and subagents |
| state and gates | PostgreSQL + Go | `bughunter/` + one SQLite file per engagement (WAL, `BEGIN IMMEDIATE`) |
| entry point | create a task in the UI | one ordinary prompt; the `claude-bug-hunter` skill |
| goal decomposition | DecomposeGoals | `hunter-goals` subagent with `brief goals` |
| wake-ups | debounced graph-change notify + heartbeat | events with an audience; a background `wait` per session exits on one, and the exit wakes the session |
| claims | lease + heartbeat + sweep | `leases` table; renewed while the session's `wait` runs; swept back to the queue on expiry; writes fenced on the token; a hard lifetime per claim that no renewal can extend |
| concurrent workers | N goroutines | parallel background subagents, capped in total and per host |
| steer / kill | steer box drained before the next tool call | `steer` delivered on the worker's next gateway request; `intent cancel` refuses its next request |
| traffic evidence | recording MITM proxy | the gateway's `http_log`; results cite `seq` numbers |
| noise governor | per-host rate, backoff | shared pacing, rolling 4xx budget, HALT on 429/block page/5xx/slow/broken |
| target gate | refuse unapproved destinations | scope rules in the gateway, plus a PreToolUse hook on Bash, WebFetch and the browser |
| untrusted boundary | nonce-tagged markers | nonce-tagged UNTRUSTED TARGET DATA markers around printed bodies |

## 3. The engine session's loop

```
inbox --as NAME      events since the last turn, the outcome, whether the wait is armed
next  --as NAME      claim one item for this session's roles; prints the subagent to spawn
                     (repeat until NOTHING)
wait  --as NAME      run in the background; exits on an event, a heartbeat or the end of
                     the run, which wakes the session for its next turn
```

`next` claims in this order: a verification, a planning round, a report, a retest, an
intent. Verification comes first because a verdict is what the next planning round most
needs to see; a planning round is also deferred while a verifier is on a candidate and
nothing else changed, for at most `plan_defer_max_s` (20 minutes by default).

Leases are renewed by the holding session's background `wait`, not by the subagent doing
the work, so a subagent that dies silently would otherwise keep its item "running" for as
long as the session lives. Every claim therefore has a hard lifetime counted from the
moment it was claimed (`lease_max_s`: 2 hours for an intent, 30 minutes for a planning
round, a verification, a report or a retest). No renewal can extend it; when it passes,
the item returns to the queue, the late finish is refused, and the worker brief states
the deadline up front.

## 4. Termination

The broker computes one of four outcomes, and the first three latch:

- `done` — every goal met on evidence that passed the gates;
- `exhausted` — two planning rounds in a row that began with nothing in flight queued no
  volunteered intent. The floor allows exactly one forced re-examination before that.
  Open handoffs count as in flight, so a run waiting on the operator is never declared
  exhausted;
- `budget` — rounds, intents, requests or the deadline ran out;
- `blocked` (not latched) — a HALT, or nothing can move without the operator: an open
  handoff or an intent waiting for approval.

## 5. Why one session by default

A single Claude Code session can run several subagents at once, which already gives
ARTEX's planner-plus-N-workers shape. Extra sessions only split the context load. The
broker is built for both: every work item is claimed under a lease, so any number of
sessions can join with any mix of roles and nothing is done twice. `topology` prints
ready-made layouts.

## 6. Forks

Claude Code can fork a conversation into a new session (from the app, or with
`start_session` and a fork context), and the Agent tool has a fork subagent that inherits
the parent's context. Both carry the whole history, which is the opposite of what work
items need:

- **Work items** go only to fresh `hunter-*` subagents. ARTEX's isolation principle holds:
  a worker that has seen other intents conflates them, and a long inherited history also
  costs tokens on every call.
- **A fork of an engine session** would otherwise believe it *is* that session: same
  name, same tokens in its history. Two sessions acting as one would split the inbox
  cursor between them and race on the same claims. So `join` binds each session name to
  the Claude Code session id the hook reports for that command, and `inbox`, `next`,
  `wait`, `leave` and `plan begin` refuse a different id. The fork is told to join under
  its own name; it then works as one more session, which the broker supports with any
  mix of roles. `join --takeover` rebinds a name whose original session is gone; a name
  whose session has gone stale is rebound without it. Where no id is known (a plain
  terminal, the test suite), nothing is checked.

## 7. The hook

Claude Code runs `.claude/hooks/pretooluse.sh` before every Bash, WebFetch and browser
call. The wrapper picks a working Python and runs `hunt.py hook pretooluse`, which reads
every engagement's scope rules and refuses a call that would reach a recorded target
without the gateway, or that touches an engagement's `creds/`. Exit code 2 (refused) can
only come from the guard itself; a broken install fails soft. That cannot silently weaken
the protection, because the guard also leaves a marker for each `hunt.py` command it sees,
and `join` plus every subagent brief refuse to start when their own marker is missing.
