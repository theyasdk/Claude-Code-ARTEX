"""Role cards and subagent briefs render completely, for every kind."""

from __future__ import annotations

import re
import unittest

from helpers import EngagementCase
from bughunter import briefs, knowledge, work
from bughunter.store import now

UNFILLED = re.compile(r"\{\{[A-Z0-9_]+\}\}")


class Briefs(EngagementCase):
    def assertComplete(self, text: str) -> None:
        self.assertIsNone(UNFILLED.search(text), UNFILLED.findall(text))

    def _seq(self) -> int:
        with self.store.tx():
            return self.store.x("INSERT INTO http_log(ts, done_ts, method, url, host, mode, status) VALUES (?,?,?,?,?,?,?)",
                                (now(), now(), "GET", f"https://{self.host}/x", self.host, "rw", 200)).lastrowid

    def test_session_card_has_every_role(self):
        self.session("hunter", "main,planner,executor,verifier,reporter")
        card = briefs.session_card(self.store, "t", "hunter")
        self.assertComplete(card)
        for heading in ("Role: main", "Role: planner", "Role: executor", "Role: verifier", "Role: reporter"):
            self.assertIn(heading, card)

    def test_every_job_brief_renders(self):
        for n in ("planner", "x", "rev"):
            self.session(n, {"planner": "planner", "x": "executor", "rev": "verifier,reporter"}[n])
        p = self.plan()
        self.assertComplete(briefs.job_brief(self.store, "t", self.dir, "planner", p["id"], p["token"]))
        iid = self.add_intent(f"Test IDOR on https://{self.host}/api/users/{{id}} with test account A", round_id=p["id"])
        work.plan_end(self.store, p["id"], p["token"])
        item = work.next_work(self.store, "x")
        wb = briefs.job_brief(self.store, "t", self.dir, "worker", iid, item["token"])
        self.assertComplete(wb)
        self.assertIn("{{var:NAME}}", wb)  # gateway variable syntax survives rendering
        self.assertIn("TIME LIMIT: this claim ends at", wb)
        rid, _, _ = knowledge.result_add(self.store, self.dir, title="IDOR on users endpoint",
                                         summary="Account A reads account B's profile data.",
                                         proof_basis="executed-live", intent=iid, measured_impact="1 of 1",
                                         seqs=[self._seq()], root_cause_key="users-idor")
        v = work.next_work(self.store, "rev", {"verify"})
        self.assertComplete(briefs.job_brief(self.store, "t", self.dir, "verifier", rid, v["token"]))
        knowledge.result_verify(self.store, rid, v["token"], verdict="confirmed", reason="the seq shows it", severity="low",
                                axes={a: "evidence-backed answer here" for a in knowledge.AXES})
        r = work.next_work(self.store, "rev", {"report"})
        self.assertComplete(briefs.job_brief(self.store, "t", self.dir, "reporter", rid, r["token"]))
        knowledge.result_retest_request(self.store, rid, "vendor claims a fix")
        t = work.next_work(self.store, "rev", {"retest"})
        self.assertEqual(t["kind"], "retest")
        self.assertIn("hunter-retester", briefs.spawn_text(t, "t", "rev", self.store))
        self.assertComplete(briefs.job_brief(self.store, "t", self.dir, "retester", rid, t["token"]))

    def test_goals_brief_needs_no_engagement(self):
        text = briefs.goals_brief("newprog", "find bugs in newprog.example", None, root=self.root)
        self.assertComplete(text)
        self.assertIn("init newprog", text)
        self.assertIn("NO PROGRAM FOUND", text)
        again = briefs.goals_brief("t", "the program changed", "https://x.test/p", root=self.root)
        self.assertIn("ALREADY EXISTS", again)


if __name__ == "__main__":
    unittest.main()
