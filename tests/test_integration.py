"""The Claude Code side of the repository: skill, agents, settings, hook wrapper."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO, cli
from bughunter import cli as bh_cli

CLAUDE = REPO / ".claude"


def frontmatter(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, f"{path} has no frontmatter"
    out = {}
    for line in m.group(1).splitlines():
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip().strip('"')
    return out


class Integration(unittest.TestCase):
    def test_skill(self):
        fm = frontmatter(CLAUDE / "skills" / "claude-bug-hunter" / "SKILL.md")
        self.assertEqual(fm["name"], "claude-bug-hunter")
        for phrase in ("cari kerentanan", "baca dan pahami program", "find vulnerabilities", "Claude Code ARTEX"):
            self.assertIn(phrase, fm["description"])

    def test_project_name_and_disclaimer(self):
        for name in ("README.md", "NOTICE", "CLAUDE.md"):
            self.assertIn("Claude Code ARTEX", (REPO / name).read_text(encoding="utf-8"), name)
        for name in ("README.md", "NOTICE"):
            self.assertIn("not affiliated", (REPO / name).read_text(encoding="utf-8"), name)

    def test_agents_match_the_engine(self):
        names = sorted(p.stem for p in (CLAUDE / "agents").glob("hunter-*.md"))
        self.assertEqual(names, sorted(bh_cli.AGENTS))
        for n in names:
            self.assertEqual(frontmatter(CLAUDE / "agents" / f"{n}.md")["name"], n)
        from bughunter import briefs

        self.assertTrue(set(briefs.AGENT_FOR.values()) <= set(names))

    def test_settings_are_portable(self):
        data = json.loads((CLAUDE / "settings.json").read_text(encoding="utf-8"))
        cmds = [h["command"] for e in data["hooks"]["PreToolUse"] for h in e["hooks"]]
        self.assertTrue(any("$CLAUDE_PROJECT_DIR/.claude/hooks/pretooluse.sh" in c for c in cmds), cmds)
        self.assertNotIn(":/Users/", json.dumps(data))  # no machine-specific path in the shared file
        self.assertIn("Read(engagements/*/creds/**)", data["permissions"]["deny"])

    @unittest.skipUnless(shutil.which("sh"), "needs a POSIX sh")
    def test_hook_wrapper_never_blocks_on_a_broken_setup(self):
        tmp = Path(tempfile.mkdtemp(prefix="cbh-wrap-"))
        try:
            root = tmp / "engagements"
            out = cli("init", "w", "--title", "wrapper test", "--authorization",
                      "local wrapper test against a closed local port only", root=root)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(cli("-e", "w", "scope", "add", "127.0.0.1:9", "--mode", "rw", root=root).returncode, 0)
            env = dict(os.environ, CBH_ENGAGEMENTS_ROOT=str(root), CLAUDE_PROJECT_DIR=str(REPO))
            deny = json.dumps({"tool_name": "Bash", "tool_input": {"command": "curl http://127.0.0.1:9/"}})
            allow = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}})
            sh = [shutil.which("sh"), str(CLAUDE / "hooks" / "pretooluse.sh")]
            run = lambda data, e=env: subprocess.run(sh, input=data, env=e, capture_output=True, text=True, timeout=60)
            self.assertEqual(run(deny).returncode, 2)
            self.assertEqual(run(allow).returncode, 0)
            broken = dict(env, CLAUDE_PROJECT_DIR=str(tmp / "nowhere"))
            self.assertEqual(run(deny, broken).returncode, 0)  # a broken install fails soft, never blocks everything
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Publishable(unittest.TestCase):
    """The framework files must not carry the names of the programs you hunted.

    The names come from this machine's own engagements/ folder at test time, so the
    published test itself names nothing. On a fresh clone there is nothing to check.
    """

    @staticmethod
    def private_pattern():
        root = REPO / "engagements"
        names = sorted(p.name for p in root.iterdir() if p.is_dir()) if root.exists() else []
        names = [n for n in names if len(n) >= 5 and n != "demo"]
        return re.compile("|".join(re.escape(n) for n in names), re.I) if names else None

    def files(self):
        roots = [REPO / "bughunter", REPO / "tests", CLAUDE / "skills", CLAUDE / "agents", CLAUDE / "hooks",
                 REPO / "docs"]
        for r in roots:
            if r.exists():
                yield from (p for p in r.rglob("*") if p.is_file() and p.suffix in (".py", ".md", ".sh", ".json"))
        for name in ("README.md", "CLAUDE.md", "NOTICE", "hunt.py", ".gitignore"):
            if (REPO / name).exists():
                yield REPO / name

    def test_no_private_program_names(self):
        pattern = self.private_pattern()
        if pattern is None:
            self.skipTest("no local engagements to compare against")
        bad = [str(p.relative_to(REPO)) for p in self.files()
               if pattern.search(p.read_text(encoding="utf-8", errors="replace"))]
        self.assertEqual(bad, [])

    def test_no_machine_paths(self):
        home = Path.home().as_posix().lower()
        bad = [str(p.relative_to(REPO)) for p in self.files()
               if home in p.read_text(encoding="utf-8", errors="replace").replace("\\", "/").lower()]
        self.assertEqual(bad, [])

    def test_gitignore_keeps_engagements_private(self):
        gi = (REPO / ".gitignore").read_text(encoding="utf-8")
        for rule in ("engagements/*", ".claude/settings.local.json", ".runtime/"):
            self.assertIn(rule, gi)


if __name__ == "__main__":
    unittest.main()
