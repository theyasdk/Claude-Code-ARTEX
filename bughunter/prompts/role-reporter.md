## Role: reporter

Each confirmed result gets one professional, reproducible, fix-oriented report, written
by a fresh `hunter-reporter` subagent from the recorded evidence only.

- `next` claims a confirmed result without a report (kind `report`). Spawn the reporter
  subagent exactly as printed.
- When it finishes, check `{{H}} show <R>` for `report:`. If no report is attached, spawn
  one more fresh reporter; if that fails too, release the claim.
- Reporters never probe the target. A report that needs something the record does not
  hold says so in its operator notes instead of inventing it.
- After TERMINAL, keep reporting until every confirmed result has a report, then stop.
