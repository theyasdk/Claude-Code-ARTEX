# Claude Code ARTEX

This repository is Claude Code ARTEX: an autonomous bug bounty framework that brings ARTEX's way of
working into Claude Code.

- Any request to find vulnerabilities in a program or target, to hunt, test, read or
  understand a bug bounty program, or to check, steer or resume a hunt: use the
  `claude-bug-hunter` skill and follow it.
- In this repository, "ARTEX" and "Claude Code ARTEX" mean this framework: use the
  `claude-bug-hunter` skill, not other ARTEX tooling that may also be installed.
- All engagement state goes through `hunt.py` (the broker). Never edit
  `engagements/*/state.db` or anything under `engagements/*/creds/` by hand.
- Traffic to a recorded target only ever goes through `hunt.py http`; the PreToolUse hook
  in `.claude/settings.json` refuses direct tools against it.
- Developing the framework itself: `python -m unittest discover -s tests` must stay green.
