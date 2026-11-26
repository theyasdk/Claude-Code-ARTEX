"""The gates: scope first, provenance, acceptance bars, evidence, verification, reports."""

from __future__ import annotations

import unittest

from helpers import EngagementCase
from bughunter import knowledge, scope, work
from bughunter.gates import NotFound, Refused, Usage
from bughunter.store import now


class Authorization(EngagementCase):
    seed = False

    def test_engagement_needs_an_authorization_basis(self):
        from bughunter import engagement

        with self.assertRaises(Refused):
            engagement.create("noauth", "no basis", root=self.root)
        with self.assertRaises(Usage):
            engagement.create("badurl", "bad url", root=self.root, program_url="example.com")
        with self.assertRaises(Usage):
            engagement.create("short", "too short", root=self.root, authorization="yes")
        s, _ = engagement.create("ok", "operator scope", root=self.root,
                                 authorization="Operator owns staging.example.test and authorizes testing it")
        s.close()

    def test_work_refused_when_basis_is_missing(self):
        scope.rule_add(self.store, self.host, "rw")
        knowledge.goal_add(self.store, "At least one confirmed vulnerability on the app")
        knowledge.constraint_add(self.store, "allow", f"Only {self.host} is in scope.")
        with self.store.tx():
            self.store.set_meta("authorization", {})
        with self.assertRaises(Refused) as cm:
            work.intent_add(self.store, f"Test login rate limiting on https://{self.host}/login carefully")
        self.assertIn("authorization", str(cm.exception))


class ScopeFirst(EngagementCase):
    seed = False

    def test_work_refused_until_goal_and_constraint_exist(self):
        scope.rule_add(self.store, self.host, "rw")
        with self.assertRaises(Refused):
            work.intent_add(self.store, f"Test login rate limiting on https://{self.host}/login carefully")
        knowledge.goal_add(self.store, "At least one confirmed vulnerability on the app")
        with self.assertRaises(Refused):
            knowledge.fact_add(self.store, "the login page answers 200", source="tool_output", confidence="observed")
        knowledge.constraint_add(self.store, "allow", f"Only {self.host} is in scope.")
        work.intent_add(self.store, f"Test login rate limiting on https://{self.host}/login carefully")

    def test_exclude_constraints_do_not_count_as_scope(self):
        knowledge.goal_add(self.store, "At least one confirmed vulnerability on the app")
        knowledge.constraint_add(self.store, "exclude", "Missing security headers are not eligible.")
        with self.assertRaises(Refused):
            knowledge.fact_add(self.store, "the login page answers 200", source="tool_output", confidence="observed")


class Scope(EngagementCase):
    def test_classification_precedence(self):
        scope.rule_add(self.store, "*.example.test", "deny")
        scope.rule_add(self.store, "127.0.0.1:8765", "rw")
        rules = scope.rules(self.store)
        self.assertEqual(scope.classify(rules, self.host, None)[0], "rw")           # exact beats wildcard
        self.assertEqual(scope.classify(rules, "shop.example.test", None)[0], "deny")
        self.assertIsNone(scope.classify(rules, "example.test", None)[0])          # wildcard is not the apex
        self.assertIsNone(scope.classify(rules, self.host, 8443)[0])               # no port = 80/443 only
        self.assertEqual(scope.classify(rules, "127.0.0.1", 8765, "http")[0], "rw")
        self.assertIsNone(scope.classify(rules, "127.0.0.1", 8766, "http")[0])

    def test_intent_host_must_be_testable(self):
        scope.rule_add(self.store, "*.example.test", "deny")
        with self.assertRaises(Refused):
            work.intent_add(self.store, "Probe the customer site at https://shop.example.test for XSS issues",
                            hosts=["shop.example.test"])

    def test_bad_patterns(self):
        for bad in ("", "exa mple.com", "*.", "host:99999"):
            with self.assertRaises(Usage):
                scope.normalize_pattern(bad)
        self.assertEqual(scope.normalize_pattern("https://App.Example.test/path?x=1"), "app.example.test")


class Provenance(EngagementCase):
    def test_subject_reported_and_inferred_cannot_close(self):
        g = self.goal_id()
        f1, notes = knowledge.fact_add(self.store, "The server banner says it is fully patched",
                                       source="target_response", confidence="observed")
        self.assertTrue(notes)
        with self.assertRaises(Refused):
            knowledge.goal_close(self.store, g, f1, "the target says so")
        f2, _ = knowledge.fact_add(self.store, "The admin panel is probably reachable without auth",
                                   source="tool_output", confidence="inferred")
        with self.assertRaises(Refused):
            knowledge.goal_close(self.store, g, f2, "we think so")

    def test_acceptance_bar(self):
        g = self.goal_id()
        f, _ = knowledge.fact_add(self.store, "Measured directly: the export endpoint lists other tenants",
                                  source="tool_output", confidence="observed")
        with self.assertRaises(Refused) as cm:
            knowledge.goal_close(self.store, g, f, "observed directly")
        self.assertIn("confirmed_results=0", str(cm.exception))

    def test_measure_cannot_fake_builtin(self):
        with self.assertRaises(Refused):
            knowledge.measure(self.store, "confirmed_results", 5)
        knowledge.measure(self.store, "fixtures_checked", 20)
        self.assertEqual(knowledge.metrics(self.store)["fixtures_checked"], 20.0)


class Secrets(EngagementCase):
    def test_secret_in_fact_refused(self):
        for text in ("session is eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
                     "key AKIAIOSFODNN7EXAMPLE found in bundle",
                     "header Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"):
            with self.assertRaises(Refused):
                knowledge.fact_add(self.store, text, source="tool_output", confidence="observed")
        knowledge.fact_add(self.store, "Cookie sid=<redacted len=32 sha256=abc> is HttpOnly",
                           source="tool_output", confidence="observed")
        # the redaction marker itself carries a 12-hex digest; it must not look like a value
        knowledge.fact_add(self.store, "Request headers captured for the forwarding test",
                           detail="Cookie: <redacted len=21979 sha256=1a10fd536520>\nSet-Cookie: bt=<redacted len=40 "
                                  "sha256=6d515bbed98f>; Path=/", source="tool_output", confidence="observed")


class Results(EngagementCase):
    def _http_row(self, status=200) -> int:
        with self.store.tx():
            cur = self.store.x("INSERT INTO http_log(ts, done_ts, method, url, host, mode, status) VALUES (?,?,?,?,?,?,?)",
                               (now(), now(), "GET", f"https://{self.host}/x", self.host, "rw", status))
            return cur.lastrowid

    def _candidate(self, **kw) -> str:
        seq = self._http_row()
        args = dict(title="IDOR on profile endpoint", summary="Any user reads any other user's profile data.",
                    proof_basis="executed-live", intent=None, measured_impact="3 of 3 foreign ids returned PII",
                    seqs=[seq], root_cause_key="profile-idor")
        args.update(kw)
        rid, folded, _ = knowledge.result_add(self.store, self.dir, **args)
        self.assertFalse(folded)
        return rid

    def _verify_token(self, rid: str) -> str:
        self.session("rev", "verifier,reporter")
        item = work.next_work(self.store, "rev", {"verify"})
        self.assertEqual(item["id"], rid)
        return item["token"]

    AXES = {"reachability": "any signed-in user calls it directly", "preconditions": "one free account only",
            "downstream": "nothing between the request and the data", "scope": "the host is an rw scope rule",
            "simpler_cause": "not caching: the ids differ per request"}

    def test_executed_live_needs_traffic(self):
        with self.assertRaises(Refused):
            knowledge.result_add(self.store, self.dir, title="IDOR on profile endpoint",
                                 summary="Any user reads any other user's profile data.", proof_basis="executed-live",
                                 intent=None, measured_impact="1 of 1")
        with self.assertRaises(NotFound):
            knowledge.result_add(self.store, self.dir, title="IDOR on profile endpoint",
                                 summary="Any user reads any other user's profile data.", proof_basis="executed-live",
                                 intent=None, measured_impact="1 of 1", seqs=[999])

    def test_root_cause_fold(self):
        rid = self._candidate()
        seq = self._http_row()
        rid2, folded, _ = knowledge.result_add(self.store, self.dir, title="Same bug again on profile",
                                               summary="The same defect seen from another account.",
                                               proof_basis="executed-live", intent=None, seqs=[seq],
                                               root_cause_key="PROFILE-IDOR")
        self.assertTrue(folded)
        self.assertEqual(rid, rid2)

    def test_confirm_without_impact_is_forced_rejected(self):
        rid = self._candidate(measured_impact="", root_cause_key="k1")
        tok = self._verify_token(rid)
        with self.assertRaises(Refused):
            knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="looks real to me",
                                    severity="high", axes=self.AXES)
        self.assertEqual(knowledge.result_get(self.store, rid)["status"], "rejected")

    def test_confirm_needs_axes_exclusions_and_severity(self):
        cid, _ = knowledge.constraint_add(self.store, "exclude", "Self-XSS is not eligible.")
        rid = self._candidate()
        tok = self._verify_token(rid)
        with self.assertRaises(Refused):
            knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                    severity="high", axes={"reachability": "x"})
        with self.assertRaises(Refused):
            knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                    severity="high", axes=self.AXES, exclusions_checked=[])
        with self.assertRaises(Refused):
            knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                    severity=None, axes=self.AXES, exclusions_checked=[cid])
        self.assertEqual(knowledge.result_get(self.store, rid)["status"], "candidate")
        status, _ = knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                            severity="medium", axes=self.AXES, exclusions_checked=[cid])
        self.assertEqual(status, "confirmed")

    def test_verify_needs_the_lease(self):
        rid = self._candidate()
        with self.assertRaises(Refused):
            knowledge.result_verify(self.store, rid, "nottoken", verdict="rejected", reason="cannot reproduce it")

    def test_report_gates(self):
        rid = self._candidate()
        tok = self._verify_token(rid)
        (self.dir / "reports").mkdir(exist_ok=True)
        rp = self.dir / "reports" / f"{rid}.md"
        rp.write_text("# report\n" + "x" * 300, encoding="utf-8")
        with self.assertRaises(Refused):  # not confirmed yet, and no report lease
            knowledge.result_report(self.store, self.dir, rid, tok, f"reports/{rid}.md")
        knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                severity="low", axes=self.AXES)
        item = work.next_work(self.store, "rev", {"report"})
        rp.write_text("# report\nCookie: sid=0123456789abcdef0123\n" + "x" * 300, encoding="utf-8")
        with self.assertRaises(Refused):
            knowledge.result_report(self.store, self.dir, rid, item["token"], f"reports/{rid}.md")
        rp.write_text("# report\nCookie: sid=<redacted len=20 sha256=abc>\n" + "x" * 300, encoding="utf-8")
        rel = knowledge.result_report(self.store, self.dir, rid, item["token"], f"reports/{rid}.md")
        self.assertEqual(rel, f"reports/{rid}.md")
        outside = self.tmp / "elsewhere.md"
        outside.write_text("x" * 300, encoding="utf-8")
        with self.assertRaises(Refused):
            knowledge.result_report(self.store, self.dir, rid, item["token"], str(outside))

    def test_retest_fixed_needs_evidence(self):
        rid = self._candidate()
        tok = self._verify_token(rid)
        knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                severity="low", axes=self.AXES)
        with self.assertRaises(Refused):
            knowledge.result_retest(self.store, rid, verdict="fixed", summary="one request failed")
        knowledge.result_retest(self.store, rid, verdict="inconclusive", summary="one request failed")

    def test_queued_retest_is_a_leased_work_item(self):
        rid = self._candidate()
        tok = self._verify_token(rid)
        with self.assertRaises(Refused):
            knowledge.result_retest_request(self.store, rid, "too early: still a candidate")
        knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                severity="low", axes=self.AXES)
        knowledge.result_retest_request(self.store, rid, "vendor says it shipped a fix")
        with self.assertRaises(Refused):
            knowledge.result_retest_request(self.store, rid, "a second request while one is queued")
        item = work.next_work(self.store, "rev", {"retest"})
        self.assertEqual((item["kind"], item["id"]), ("retest", rid))
        with self.assertRaises(Refused):  # a queued retest is closed only by its lease holder
            knowledge.result_retest(self.store, rid, verdict="inconclusive", summary="no token given")
        knowledge.result_retest(self.store, rid, verdict="reproducible", summary="still returns the PII",
                                seqs=[self._http_row()], token=item["token"])
        r = knowledge.result_get(self.store, rid)
        self.assertIsNone(r["retest_requested_at"])
        self.assertEqual(r["status"], "confirmed")
        self.assertIsNone(work.next_work(self.store, "rev", {"retest"}))

    def test_goal_closes_on_confirmed_result_and_run_is_done(self):
        rid = self._candidate()
        tok = self._verify_token(rid)
        knowledge.result_verify(self.store, rid, tok, verdict="confirmed", reason="the seq shows it",
                                severity="low", axes=self.AXES)
        msg = knowledge.goal_close(self.store, self.goal_id(), rid, "a confirmed executed result")
        self.assertIn("DONE", msg)
        self.assertEqual(work.latched(self.store)["state"], "done")
        with self.assertRaises(Refused):
            self.add_intent(f"Keep testing https://{self.host}/api after the run ended")


if __name__ == "__main__":
    unittest.main()
