"""The whole multi-session protocol over the real CLI, against the demo target.

Four "sessions" (planner, executor, verifier+reporter, main) are driven by this
test the way Claude Code sessions drive the CLI: background waits that wake on
events, claims through `next`, briefs for subagents, gateway traffic, verdicts,
a report, a goal close, and the run ending DONE with every session told.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import REPO, cli
from bughunter import demo


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cbh-e2e-"))
        self.root = self.tmp / "engagements"
        self.root.mkdir()
        self.srv, self.app = demo.start(0)
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def h(self, *args, code=0):
        p = cli("-e", "demo", *args, root=self.root)
        self.assertEqual(p.returncode, code, f"hunt.py {' '.join(args)}\n{p.stdout}\n{p.stderr}")
        return p.stdout + p.stderr

    def wait_bg(self, name):
        env = dict(os.environ, CBH_ENGAGEMENTS_ROOT=str(self.root), CBH_SKIP_HOOK_CHECK="1")
        return subprocess.Popen([sys.executable, "-I", str(REPO / "hunt.py"), "-e", "demo", "wait", "--as", name,
                                 "--timeout", "60", "--debounce", "0.5"], env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8")

    def test_full_run_reaches_done(self):
        out = cli("demo", "setup", "--port", str(self.port), root=self.root).stdout
        self.assertIn("created", out)
        demo.write_creds(self.root / "demo", self.app)
        for name, roles in (("planner", "planner"), ("exec", "executor"), ("rev", "verifier,reporter"),
                            ("main", "main")):
            card = self.h("join", "--as", name, "--roles", roles)
            self.assertIn(f"Claude Code ARTEX session `{name}`", card)

        exec_wait = self.wait_bg("exec")
        o = self.h("next", "--as", "planner")
        rid_plan = re.search(r"round (P\w+)", o).group(1)
        tok = re.search(r"token (\w+)", o).group(1)
        brief = self.h("brief", "planner", "--round", rid_plan, "--token", tok)
        self.assertIn("It APPLIES this round", brief)
        self.h("intent", "add", "--round", rid_plan, "--host", f"127.0.0.1:{self.port}", "--priority", "7",
               "--summary", f"Test whether GET {self.base}/api/users/<id> returns other users' profiles to alice")
        self.h("plan", "end", "--round", rid_plan, "--token", tok, "--note", "one IDOR check")
        woke = exec_wait.communicate(timeout=30)[0]
        self.assertIn("WAKE exec", woke)
        self.assertIn("intent.added", woke)

        rev_wait = self.wait_bg("rev")
        o = self.h("next", "--as", "exec")
        iid = re.search(r"intent (I\w+)", o).group(1)
        itok = re.search(r"token (\w+)", o).group(1)
        self.assertIn("subagent_type: hunter-worker", o)
        brief = self.h("brief", "worker", "--intent", iid, "--token", itok)
        self.assertIn(f"--intent {iid}", brief)
        self.h("brief", "worker", "--intent", iid, "--token", "notmine", code=3)
        o = self.h("http", "GET", f"{self.base}/api/users/3", "--intent", iid, "--cookie-file",
                   "creds/alice.cookie.local", "--as", "exec")
        self.assertIn("carol@demo.test", o)
        self.assertIn("<<<UNTRUSTED TARGET DATA", o)
        self.assertIn("<<<END UNTRUSTED TARGET DATA", o)
        seq = re.search(r"\[seq (\d+)\]", o).group(1)
        self.h("fact", "add", "--intent", iid, "--source", "tool_output", "--confidence", "observed",
               "--summary", "Alice's session reads carol's profile (email, phone) at /api/users/3",
               "--evidence", f"seq {seq}: 200 with user 3")
        o = self.h("result", "add", "--intent", iid, "--title", "IDOR on /api/users/{id} exposes other users' PII",
                   "--summary", "Any signed-in user reads any other user's email and phone by changing the id.",
                   "--proof-basis", "executed-live", "--seq", seq, "--root-cause-key", "users-idor",
                   "--measured-impact", "1 of 1 foreign profile ids returned email and phone")
        rid = re.search(r"(R\w+)\s+CANDIDATE", o).group(1)
        self.h("intent", "finish", iid, "--token", itok, "--state", "done",
               "--trace", f"alice read carol's profile (seq {seq}); candidate {rid}")
        self.assertIn("result.candidate", rev_wait.communicate(timeout=30)[0])

        o = self.h("next", "--as", "rev")
        vtok = re.search(r"token (\w+)", o).group(1)
        self.assertIn("hunter-verifier", o)
        vbrief = self.h("brief", "verifier", "--result", rid, "--token", vtok)
        ex = re.search(r"--exclusions-checked (\S+)", vbrief).group(1)
        self.h("result", "verify", rid, "--token", vtok, "--verdict", "confirmed", "--severity", "medium",
               "--reachability", "any signed-in user calls the endpoint directly",
               "--preconditions", "one free account; ids are small integers",
               "--downstream", f"nothing between request and data: seq {seq} body has the PII",
               "--scope", "127.0.0.1 demo target is the rw scope rule",
               "--simpler-cause", "alice is user 1 and the body is user 3: not her own data",
               "--exclusions-checked", ex, "--reason", f"seq {seq} returned carol's email and phone to alice")
        o = self.h("next", "--as", "rev")
        rtok = re.search(r"token (\w+)", o).group(1)
        rbrief = self.h("brief", "reporter", "--result", rid, "--token", rtok)
        self.assertIn("## Reproduction steps", rbrief)
        report = self.root / "demo" / "reports" / f"{rid}.md"
        report.write_text(f"# IDOR on /api/users/{{id}}\n\n{rid} | medium | 127.0.0.1 demo\n\n## Summary\nAny user reads "
                          "any profile.\n\n## Steps to reproduce\n1. GET /api/users/3 with <session cookie of test "
                          f"account A>.\n\n## Evidence\nseq {seq}: 200, body shows user 3.\n\n## Remediation\nEnforce "
                          "ownership on the server.\n", encoding="utf-8")
        self.h("result", "report", rid, "--token", rtok, "--file", f"reports/{rid}.md")

        o = self.h("next", "--as", "planner")
        p2 = re.search(r"round (P\w+)", o).group(1)
        t2 = re.search(r"token (\w+)", o).group(1)
        goal = re.search(r"\[(G\w+)\] UNMET", self.h("situation")).group(1)
        self.h("goal", "close", goal, "--evidence", f"F{iid[1:]}", "--reason", "not a real record", code=3)
        out = self.h("goal", "close", goal, "--evidence", rid, "--reason", "a confirmed, executed IDOR meets the goal")
        self.assertIn("DONE", out)
        self.h("plan", "end", "--round", p2, "--token", t2, "--note", "goal met")

        status = self.h("status")
        self.assertIn("OUTCOME DONE", status)
        inbox = self.h("inbox", "--as", "main")
        for kind in ("result.confirmed", "result.reported", "goal.met", "run.terminal"):
            self.assertIn(kind, inbox)
        self.assertIn("TERMINAL", self.wait_bg("exec").communicate(timeout=30)[0])

        # a vendor claims a fix: the retest goes to a verifier session as its own work item
        self.h("result", "retest-request", rid, "--reason", "vendor says the ownership check shipped")
        o = self.h("next", "--as", "rev")
        self.assertIn("hunter-retester", o)
        ttok = re.search(r"token (\w+)", o).group(1)
        self.assertIn("reproducible|fixed|inconclusive", self.h("brief", "retester", "--result", rid, "--token", ttok))
        self.h("result", "retest", rid, "--verdict", "fixed", "--summary", "looks fixed", "--token", ttok, code=3)
        r = self.h("http", "GET", f"{self.base}/api/users/3", "--cookie-file", "creds/alice.cookie.local",
                   "--note", f"retest {rid}", "--as", "rev")
        rseq = re.search(r"\[seq (\d+)\]", r).group(1)
        self.h("result", "retest", rid, "--token", ttok, "--verdict", "reproducible", "--seq", rseq,
               "--summary", "alice still reads carol's profile", "--evidence", f"seq {rseq}: 200 with user 3")
        self.assertIn("retest", self.h("show", rid))
        self.h("view")
        self.assertTrue((self.root / "demo" / "reports" / "view.html").exists())


if __name__ == "__main__":
    unittest.main()
