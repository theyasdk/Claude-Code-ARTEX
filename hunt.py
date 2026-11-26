"""Claude Code ARTEX command line. Run it as `python -I hunt.py ...` (isolated mode).

-I keeps Python from importing modules out of the current folder, which matters
because engagement folders hold untrusted downloaded data. This launcher adds its
own folder to the import path explicitly, and nothing else.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

from bughunter.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
