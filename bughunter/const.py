"""Names, enums, defaults and exit codes shared by every module."""

from __future__ import annotations

# Exit codes. 3 is the one that matters: a gate said no, and rewording will not
# change it.
EXIT_OK = 0
EXIT_USAGE = 1
EXIT_REFUSED = 3
EXIT_NOT_FOUND = 4
EXIT_HALTED = 5
EXIT_BACKOFF = 6

ROLES = ("main", "planner", "executor", "verifier", "reporter")

# Fact provenance. target_response is content the target produced about itself;
# inference is the agent's own reasoning. Neither can close a goal.
SOURCES = ("target_response", "tool_output", "third_party_intel", "operator_input", "inference")
NON_CLOSING_SOURCES = frozenset({"target_response", "inference"})
CONFIDENCES = ("observed", "inferred")

PROOF_BASES = ("executed-live", "executed-lab", "static-unexecuted")
EXECUTED_BASES = frozenset({"executed-live", "executed-lab"})
SEVERITIES = ("low", "medium", "high", "critical")

CONSTRAINT_KINDS = ("allow", "deny", "exclude")

# Scope rule modes:
#   rw       target host, every method, through the gateway
#   ro       target host, GET/HEAD/OPTIONS only
#   dns      target name, DNS lookups only, no HTTP
#   passive  third-party source (crt.sh, archives): GET/HEAD, never halts the run
#   deny     belongs to the target but is off limits: no request at all
SCOPE_MODES = ("rw", "ro", "dns", "passive", "deny")
TARGET_MODES = frozenset({"rw", "ro"})

INTENT_STATES = ("open", "running", "done", "exhausted", "blocked", "cancelled")
INTENT_END_STATES = ("done", "exhausted", "blocked")
RETEST_VERDICTS = ("reproducible", "fixed", "inconclusive")

# Outcomes: continue, blocked, and these three, which latch: once reached, the run
# stays there unless the operator resumes it. blocked is a pause, recomputed each time.
LATCHING = ("done", "exhausted", "budget")

# Who is woken by which event. Roles are plain words; a single session is
# addressed as "@name"; "all" reaches every session.
AUDIENCE = {
    "run.started": "all",
    "run.terminal": "all",
    "run.resumed": "all",
    "goal.added": "planner main",
    "goal.met": "main",
    "constraint.added": "planner",
    "scope.changed": "planner",
    "config.changed": "main",
    "hint.added": "planner",
    "plan.started": "",
    "plan.done": "main",
    "plan.abandoned": "planner",
    "intent.added": "executor",
    "intent.approval": "main",
    "intent.approved": "executor",
    "intent.claimed": "",
    "intent.finished": "planner",
    "intent.expired": "executor planner",
    "intent.parked": "planner main",
    "intent.cancelled": "planner",
    "work.released": "",
    "steer.added": "",
    "fact.lead": "planner",
    "fact.operator": "planner",
    "result.candidate": "verifier",
    "result.folded": "",
    "result.confirmed": "reporter planner main",
    "result.rejected": "planner",
    "result.duplicate": "planner",
    "result.reported": "main",
    "result.retested": "main",
    "result.retest_requested": "verifier",
    "handoff.added": "main",
    "handoff.answered": "planner executor",
    "halt.raised": "all",
    "halt.cleared": "all",
    "session.joined": "",
    "session.stale": "main",
    "note": "",
}

# A planning round is due after any event addressed to the planner, plus these.
# Everything a round itself produces (intents, goal closes, asks) is addressed
# elsewhere, so a round cannot keep re-triggering itself.
EXTRA_PLANNER_TRIGGERS = frozenset({"halt.cleared", "run.resumed"})

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

DEFAULT_CONFIG: dict = {
    # egress pacing, per engagement (one IP for every session and subagent)
    "min_interval_s": 1.0,
    "passive_interval_s": 1.0,
    "max_4xx_per_min": 3,
    "slow_threshold_s": 15.0,
    "max_wait_s": 75.0,
    "request_timeout_s": 20.0,
    "block_signatures": [
        "access blocked",
        "attention required! | cloudflare",
        "sorry, you have been blocked",
        "you have been blocked",
        "request blocked",
        "cf-chl-",
        "the requested url was rejected",
    ],
    "user_agent": UA,
    "extra_headers": {},
    "upstream_proxy": "",
    "proxy_ca": "",
    # local Burp Suite MCP server, for `session import` (the operator's own proxy)
    "burp_mcp_url": "http://127.0.0.1:9876/mcp",
    "max_header_bytes": 16384,
    "max_single_header_bytes": 8192,
    "max_body_bytes": 1048576,
    "max_response_bytes": 8388608,
    "dns_resolver": "https://dns.google/resolve",
    # work distribution
    "max_running_intents": 3,
    "max_intents_per_host": 2,
    "max_intents_per_round": 4,
    "max_attempts": 2,
    "lease_ttl_s": 900,
    # hard lifetime of one claim, renewed or not (see work.claim_cap)
    "lease_max_s": {"intent": 7200, "plan": 1800, "verify": 1800, "report": 1800, "retest": 1800},
    # how long a planning round may wait for a verdict that a verifier is working on
    "plan_defer_max_s": 1200,
    "session_ttl_s": 2700,
    "wait_timeout_s": 1800,
    "wait_debounce_s": 4,
    # tool-call guard
    "browser_allowed": False,
    "hook_enforce": True,
}

DEFAULT_BUDGET: dict = {
    "max_plan_rounds": 30,
    "max_intents": 80,
    "max_requests": 0,  # 0 = no cap
    "deadline": None,   # epoch seconds, or None
}

BUILTIN_METRICS = ("confirmed_results", "confirmed_root_causes", "coverage_pct", "http_requests")
