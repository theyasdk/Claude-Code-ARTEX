"""The PreToolUse hook: what it refuses and what it leaves alone."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest

from helpers import REPO, EngagementCase
from bughunter import hook, scope
from bughunter.store import Store


class Hook(EngagementCase):
    def setUp(self):
        super().setUp()
        scope.rule_add(self.store, "*.example.test", "deny")
        scope.rule_add(self.store, "crt.sh", "passive")
        self.engs = hook.load_protection(self.root)

    def bash(self, cmd, cwd=None):
        return hook.decide({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd}, self.engs)

    def test_direct_tools_refused(self):
        for cmd in (f"curl -s https://{self.host}/api/me",
                    f"wget https://shop.example.test/",
                    f"curl.exe https://{self.host}/",
                    f"Invoke-WebRequest -Uri https://{self.host}/",
                    f"timeout 10 curl https://{self.host}/",
                    f"nmap -p 443 {self.host}",
                    f"bash -c 'curl https://{self.host}/'",
                    f"python -c \"import urllib.request; urllib.request.urlopen('https://{self.host}/')\"",
                    f"echo hi && curl https://{self.host}/x"):
            self.assertIsNotNone(self.bash(cmd), cmd)

    def test_left_alone(self):
        for cmd in (f"grep -r {self.host} recon/",
                    f"echo \"curl https://{self.host}/\"",
                    "curl https://github.com/",
                    "curl https://crt.sh/?q=example.test",
                    "python run.py",
                    "cat report.md notes.txt",
                    f'python -I "C:/x/claude-code-artex/hunt.py" -e t http GET https://{self.host}/api/me --intent I1',
                    f"python -I hunt.py -e t http GET https://{self.host}/ && python3 -I ./hunt.py -e t status"):
            self.assertIsNone(self.bash(cmd), cmd)

    def test_cli_segment_does_not_cover_the_rest(self):
        self.assertIsNotNone(self.bash(f"python -I hunt.py -e t status; curl https://{self.host}/"))

    def test_scripts(self):
        bad = self.tmp / "run.py"
        bad.write_text(f"import requests\nrequests.get('https://{self.host}/api')\n", encoding="utf-8")
        self.assertIsNotNone(self.bash(f"python {bad}"))
        good = self.tmp / "ok.py"
        good.write_text(f"from bughunter.gateway import Gateway\nURL='https://{self.host}/api'\n", encoding="utf-8")
        self.assertIsNone(self.bash(f"python {good}"))
        sh = self.tmp / "go.sh"
        sh.write_text(f"#!/bin/sh\ncurl https://{self.host}/\n", encoding="utf-8")
        self.assertIsNotNone(self.bash(f"bash {sh}"))
        self.assertIsNotNone(self.bash(f"python3 - <<'EOF'\nimport urllib.request\n"
                                       f"urllib.request.urlopen('https://{self.host}/')\nEOF"))

    def test_creds_folder(self):
        self.assertIsNotNone(self.bash(f"cat {self.dir.as_posix()}/creds/a.local"))
        self.assertIsNotNone(self.bash("type engagements\\t\\creds\\a.local"))

    def test_webfetch_and_browser(self):
        wf = {"tool_name": "WebFetch", "tool_input": {"url": f"https://{self.host}/x"}}
        self.assertIsNotNone(hook.decide(wf, self.engs))
        wf["tool_input"]["url"] = "https://docs.python.org/3/"
        self.assertIsNone(hook.decide(wf, self.engs))
        nav = {"tool_name": "mcp__Claude_Browser__navigate", "tool_input": {"url": f"https://{self.host}/"}}
        self.assertIsNotNone(hook.decide(nav, self.engs))
        batch = {"tool_name": "mcp__Claude_Browser__browser_batch",
                 "tool_input": {"actions": [{"name": "navigate", "input": {"url": f"https://{self.host}/"}}]}}
        self.assertIsNotNone(hook.decide(batch, self.engs))
        with self.store.tx():
            self.store.set_meta("config", {"browser_allowed": True})
        engs = hook.load_protection(self.root)
        self.assertIsNone(hook.decide(nav, engs))

    def test_hook_enforce_off(self):
        with self.store.tx():
            self.store.set_meta("config", {"hook_enforce": False})
        self.assertEqual(hook.load_protection(self.root), [])

    def test_main_exit_codes_and_markers(self):
        ev = {"tool_name": "Bash", "session_id": "s1",
              "tool_input": {"command": f"curl https://{self.host}/"}}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(hook.main(json.dumps(ev)), 2)
        self.assertIn("without the gateway", err.getvalue())
        self.assertEqual(hook.main("not json"), 0)
        self.assertEqual(hook.main(""), 0)
        ev["tool_input"]["command"] = 'python -I "C:/x/claude-code-artex/hunt.py" -e t join --as zed-77 --roles planner'
        self.assertEqual(hook.main(json.dumps(ev)), 0)
        self.assertTrue(hook.hook_seen(["join", "zed-77"]))
        self.assertFalse(hook.hook_seen(["join", "nobody-else"]))

    def test_real_entrypoint(self):
        """The exact command settings.json runs: JSON on stdin, exit 2 and a reason on stderr."""
        env = dict(os.environ, CBH_ENGAGEMENTS_ROOT=str(self.root))
        ev = {"tool_name": "Bash", "tool_input": {"command": f"curl https://{self.host}/"}}
        p = subprocess.run([sys.executable, "-I", str(REPO / "hunt.py"), "hook", "pretooluse"], input=json.dumps(ev),
                           env=env, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("without the gateway", p.stderr)
        ev["tool_input"]["command"] = "ls -la"
        p = subprocess.run([sys.executable, "-I", str(REPO / "hunt.py"), "hook", "pretooluse"], input=json.dumps(ev),
                           env=env, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_no_engagements_allows_everything(self):
        self.assertIsNone(hook.decide({"tool_name": "Bash", "tool_input": {"command": f"curl https://{self.host}/"}}, []))


if __name__ == "__main__":
    unittest.main()
