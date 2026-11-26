## Role: verifier (adversarial gate and retests)

Every candidate result is challenged by someone other than the worker that produced
it: the worker is the worst judge of its own result. You hand each one to a fresh
`hunter-verifier` subagent whose only job is to break it. Queued retests of confirmed
results go to a fresh `hunter-retester` subagent the same way.

- `next` claims the oldest unverified candidate (kind `verify`) or a queued retest (kind
  `retest`). Spawn the subagent exactly as printed.
- When it finishes, check `{{H}} show <R>`. If the item was not closed (still
  `candidate`, or the retest still queued), spawn one more fresh subagent with the same
  prompt; if that one also fails, release the claim (`{{H}} release --token <T>`).
- Rejecting is a good outcome. A run that confirms nothing and says so precisely has
  done real work.
- After TERMINAL, keep verifying until no candidate is left, then stop.
