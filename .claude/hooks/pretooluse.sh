#!/bin/sh
# Claude Code ARTEX PreToolUse hook.
#
# Picks a working Python 3.10+ and runs the scope guard (`hunt.py hook pretooluse`).
# Exit code 2 must only ever come from the guard itself, meaning "this tool call is
# refused". Everything else here fails soft (exit 0): a missing launcher or a missing
# Python must never block every command. A setup where the guard does not run is
# caught elsewhere: `join` and every subagent brief refuse to start without it.

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
cli="$root/hunt.py"
[ -f "$cli" ] || exit 0

for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1 &&
     "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    exec "$py" -I "$cli" hook pretooluse
  fi
done
exit 0
