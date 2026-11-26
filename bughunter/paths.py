"""Where things live.

The repository root holds the framework: the `bughunter` package, the `hunt.py`
launcher and the Claude Code integration in `.claude/`. Engagement state lives in
`engagements/<name>/`, one folder per program, kept out of version control.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_DIR = PACKAGE_DIR.parent
LAUNCHER = REPO_DIR / "hunt.py"
RUNTIME_DIR = REPO_DIR / ".runtime"
PROMPTS_DIR = PACKAGE_DIR / "prompts"
CLAUDE_DIR = REPO_DIR / ".claude"

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")


def engagements_root(override: str | os.PathLike | None = None) -> Path:
    if override:
        return Path(override).resolve()
    env = os.environ.get("CBH_ENGAGEMENTS_ROOT")
    if env:
        return Path(env).resolve()
    return (REPO_DIR / "engagements").resolve()


def valid_name(name: str) -> bool:
    return bool(NAME_RE.match(name or ""))


def engagement_dir(name: str, root: str | os.PathLike | None = None) -> Path:
    return engagements_root(root) / name


def db_path(eng_dir: Path) -> Path:
    return eng_dir / "state.db"


def interpreter() -> str:
    """The Python command to print in instructions: short when it is on PATH."""
    name = "python" if os.name == "nt" else "python3"
    if shutil.which(name):
        return name
    exe = Path(sys.executable).as_posix()
    return f'"{exe}"' if " " in exe else exe


def invocation(engagement: str | None = None) -> str:
    """The exact command prefix agents should type. Absolute, so cwd never matters."""
    base = f'{interpreter()} -I "{LAUNCHER.as_posix()}"'
    return f"{base} -e {engagement}" if engagement else base


def inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False
