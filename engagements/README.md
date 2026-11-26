# engagements/

One folder per program, created by `hunt.py init` (usually through the
`claude-bug-hunter` skill). Everything in here except this file is ignored by git:
scope notes, traffic logs, saved response bodies, reports and session material stay on
the machine that produced them.

```
engagements/<name>/
  state.db           the broker for this engagement (changed only through hunt.py)
  PROGRAM.md         the program as read at intake: scope, rules, exclusions, sources
  evidence/bodies/   response bodies the gateway saved (untrusted data)
  evidence/files/    evidence you add yourself (proxy exports, screenshots)
  reports/           one report per confirmed result
  creds/             session cookies you provide; agents send them but never read them
  scripts/           anything specific to this program
```
