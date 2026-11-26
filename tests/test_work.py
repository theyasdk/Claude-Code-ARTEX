"""Leases, claims, caps, planning rounds, the floor and termination."""

from __future__ import annotations

import time
import unittest

from helpers import EngagementCase
from bughunter import bus, knowledge, work
from bughunter.gates import NotFound, Refused, Usage
from bughunter.store import now


class Intents(EngagementCase):
    def test_dedup_against_in_flight(self):
        self.add_intent(f"Test whether https://{self.host}/api/users/{{id}} leaks other users' profiles")
        with self.assertRaises(Refused):
            self.add_intent(f"Test whether https://{self.host}/api/users/{{id}} leaks other users profiles")
        self.add_intent(f"Test whether https://{self.host}/api/invoices/{{id}} leaks other users' invoices")

    def test_redo_rules(self):
        self.session("x", "executor")
        iid = self.add_intent(f"Check the password reset flow on https://{self.host}/reset for token reuse")
        item = work.next_work(self.store, "x")
        work.intent_finish(self.store, iid, item["token"], "done", "tested reset token reuse; tokens are single use")
        again = f"Check the password reset flow on https://{self.host}/reset for token reuse"
        with self.assertRaises(Refused):
            self.add_intent(again)
        with self.assertRaises(Refused):
            self.add_intent(again, redo_of=iid)
        self.add_intent(again, redo_of=iid, why_different="a second reset endpoint /v2/reset was found in JS")

    def test_round_cap_and_forced_rules(self):
        self.session("planner", "planner")
        p = self.plan()
        for i in range(4):
            self.add_intent(f"Direction number {i} against endpoint /e{i} on https://{self.host} for bug class {i}",
                            round_id=p["id"])
        with self.assertRaises(Refused):
            self.add_intent(f"Direction number five against /zz on https://{self.host} something else", round_id=p["id"])
        with self.assertRaises(Usage):
            self.add_intent(f"A forced intent without a round on https://{self.host}/x", forced=True)

    def test_claim_order_caps_and_approval(self):
        self.session("x", "executor")
        with self.store.tx():
            cfg = self.store.meta("config", {}) or {}
            cfg.update({"max_intents_per_host": 1, "max_running_intents": 5})
            self.store.set_meta("config", cfg)
        low = self.add_intent(f"Low priority look at https://{self.host}/robots.txt and the sitemap", priority=2)
        high = self.add_intent(f"High priority IDOR check on https://{self.host}/api/orders/{{id}}", priority=9)
        appr = self.add_intent(f"Send a test email invitation from https://{self.host}/invite to the operator",
                               priority=10, needs_approval=True)
        first = work.next_work(self.store, "x")
        self.assertEqual(first["id"], high)                  # approval-gated one skipped, priority wins
        self.assertIsNone(work.next_work(self.store, "x"))   # per-host cap of 1 holds the other back
        work.intent_finish(self.store, high, first["token"], "done", "checked orders; ownership enforced (403)")
        self.assertEqual(work.next_work(self.store, "x")["id"], low)
        work.intent_approve(self.store, appr, by="main")
        self.assertIsNone(work.next_work(self.store, "x"))   # still capped by the running low one

    def test_after_dependency_and_cascade(self):
        self.session("x", "executor")
        a = self.add_intent(f"Step one: find the export endpoint id format on https://{self.host}/exports")
        b = self.add_intent(f"Step two: fetch another tenant's export file on https://{self.host}/exports/<id>",
                            after_ids=[a])
        item = work.next_work(self.store, "x")
        self.assertEqual(item["id"], a)
        self.assertIsNone(work.next_work(self.store, "x"))
        work.intent_finish(self.store, a, item["token"], "blocked", "export generation needs an account we lack")
        self.assertEqual(work.intent_get(self.store, b)["state"], "cancelled")

    def test_fencing_and_cancel(self):
        self.session("x", "executor")
        iid = self.add_intent(f"Probe https://{self.host}/api/admin for missing authorization checks")
        item = work.next_work(self.store, "x")
        with self.assertRaises(Refused):
            work.intent_finish(self.store, iid, "wrong", "done", "this should be refused for the wrong token")
        work.intent_cancel(self.store, iid, "operator changed direction", by="main")
        with self.assertRaises(Refused):
            work.intent_finish(self.store, iid, item["token"], "done", "finished after cancel should be refused")
        ev = self.store.one("SELECT audience FROM events WHERE kind='intent.cancelled'")
        self.assertIn("@x", ev["audience"])

    def test_lease_expiry_returns_then_parks(self):
        self.session("x", "executor")
        with self.store.tx():
            self.store.set_meta("config", {"max_attempts": 1})
        iid = self.add_intent(f"Probe https://{self.host}/graphql introspection and field authorization")
        for attempt in (1, 2):
            item = work.next_work(self.store, "x")
            self.assertEqual(item["id"], iid)
            with self.store.tx():
                self.store.x("UPDATE leases SET expires_at=? WHERE token=?", (now() - 1, item["token"]))
            work.sweep(self.store)
        it = work.intent_get(self.store, iid)
        self.assertEqual(it["state"], "blocked")
        self.assertIn("parked", it["trace"])

    def test_claim_cap_beats_renewal_of_a_dead_worker(self):
        """The session's wait keeps renewing, but a claim still ends at its hard limit."""
        self.session("x", "executor")
        iid = self.add_intent(f"Probe https://{self.host}/api/export for downloads without a session")
        item = work.next_work(self.store, "x")
        with self.store.tx():  # the worker died 3 hours ago; only the session's wait is still renewing
            self.store.x("UPDATE leases SET claimed_at=? WHERE token=?", (now() - 3 * 3600, item["token"]))
        work.renew_holder(self.store, "x")
        self.assertLess(work.lease_of(self.store, "intent", iid)["expires_at"], now())
        work.renew_ref(self.store, "intent", iid)  # gateway activity cannot extend it either
        self.assertLess(work.lease_of(self.store, "intent", iid)["expires_at"], now())
        work.sweep(self.store)
        it = work.intent_get(self.store, iid)
        self.assertEqual((it["state"], it["attempts"]), ("open", 1))
        ev = self.store.one("SELECT summary FROM events WHERE kind='intent.expired' ORDER BY id DESC LIMIT 1")
        self.assertIn("120-minute limit", ev["summary"])
        with self.assertRaises(Refused):
            work.intent_finish(self.store, iid, item["token"], "done", "a finish after the limit must be refused")

    def test_renewal_reports_the_cap(self):
        self.session("x", "executor")
        with self.store.tx():
            self.store.set_meta("config", {"lease_max_s": {"intent": 60}})
        self.add_intent(f"Probe https://{self.host}/api/import for an unchecked upload size limit")
        item = work.next_work(self.store, "x")
        lease = work.lease_of(self.store, "intent", item["id"])
        self.assertLessEqual(lease["expires_at"], lease["claimed_at"] + 60.01)
        r = work.renew(self.store, item["token"])
        self.assertTrue(r["capped"])
        # a partial override keeps the defaults for the other kinds
        self.assertEqual(work.claim_cap(self.store.config(), "plan"), 1800.0)

    def test_steer_delivered_once(self):
        self.session("x", "executor")
        iid = self.add_intent(f"Test CSRF on the profile update form at https://{self.host}/settings")
        work.next_work(self.store, "x")
        work.steer_add(self.store, iid, "stop the CSRF angle; check the email change flow instead", by="main")
        self.assertEqual(len(work.steers_deliver(self.store, iid)), 1)
        self.assertEqual(len(work.steers_deliver(self.store, iid)), 0)

    def test_handoff_one_command(self):
        with self.assertRaises(Refused):
            work.handoff_add(self.store, "need a cookie", "cd x && cat y", "paste it", from_session="x")
        hid = work.handoff_add(self.store, "need trial B's session", "copy the cookie into creds/trial-b.local",
                               "say done", from_session="x")
        st, why = work.evaluate(self.store)
        self.assertEqual(st, "continue")  # a planning round is still due, so not blocked yet
        self.assertTrue(hid.startswith("H"))


class Planning(EngagementCase):
    def setUp(self):
        super().setUp()
        self.session("planner", "planner")
        self.session("x", "executor")

    def test_first_round_due_then_not(self):
        p = self.plan()
        self.assertTrue(p["floor"])
        self.assertIsNone(work.plan_begin(self.store, "planner"))  # one round at a time
        self.add_intent(f"Map the API surface of https://{self.host} from the JS bundles", round_id=p["id"])
        work.plan_end(self.store, p["id"], p["token"])
        self.assertFalse(work.plan_due(self.store)[0])

    def test_two_barren_rounds_end_exhausted(self):
        p = self.plan()
        r = work.plan_end(self.store, p["id"], p["token"])
        self.assertEqual(r["streak"], 1)
        self.assertTrue(r["warning"])
        self.assertEqual(work.evaluate(self.store)[0], "continue")
        p2 = self.plan()
        with self.assertRaises(Refused):  # the floor forces exactly one retry
            self.add_intent(f"Forced re-check of https://{self.host}/login lockout", round_id=p2["id"], forced=True)
        r2 = work.plan_end(self.store, p2["id"], p2["token"])
        self.assertEqual(r2["outcome"], "exhausted")
        self.assertEqual(work.latched(self.store)["state"], "exhausted")

    def test_forced_intent_does_not_reset_streak(self):
        p = self.plan()
        iid = self.add_intent(f"Forced re-check of https://{self.host}/login lockout behaviour", round_id=p["id"],
                              forced=True)
        r = work.plan_end(self.store, p["id"], p["token"])
        self.assertEqual((r["volunteered"], r["forced"], r["streak"]), (0, 1, 1))
        item = work.next_work(self.store, "x")
        work.intent_finish(self.store, iid, item["token"], "done", "lockout after 5 tries; nothing new")
        p2 = self.plan()
        r2 = work.plan_end(self.store, p2["id"], p2["token"])
        self.assertEqual(r2["outcome"], "exhausted")

    def test_volunteered_intent_resets_streak(self):
        p = self.plan()
        work.plan_end(self.store, p["id"], p["token"])
        p2 = self.plan()
        self.add_intent(f"New direction: test SSRF in the webhook URL field on https://{self.host}/hooks",
                        round_id=p2["id"])
        self.assertEqual(work.plan_end(self.store, p2["id"], p2["token"])["streak"], 0)

    def test_round_waits_for_active_verification(self):
        p = self.plan()
        iid = self.add_intent(f"Test IDOR on https://{self.host}/api/users/{{id}} with account A", round_id=p["id"])
        work.plan_end(self.store, p["id"], p["token"])
        item = work.next_work(self.store, "x")
        with self.store.tx():
            seq = self.store.x("INSERT INTO http_log(ts, done_ts, method, url, host, mode, status) VALUES (?,?,?,?,?,?,?)",
                               (now(), now(), "GET", "https://x/", self.host, "rw", 200)).lastrowid
        knowledge.result_add(self.store, self.dir, title="IDOR on users", summary="Account A reads account B's profile.",
                             proof_basis="executed-live", intent=iid, measured_impact="1 of 1", seqs=[seq])
        work.intent_finish(self.store, iid, item["token"], "done", "read B's profile as A; candidate recorded")
        self.assertTrue(work.plan_due(self.store)[0])
        self.session("rev", "verifier")
        work.next_work(self.store, "rev", {"verify"})
        due, why = work.plan_due(self.store)
        self.assertFalse(due)
        self.assertIn("verdict", why)
        # a verifier that never comes back does not hold planning forever
        with self.store.tx():
            self.store.x("UPDATE leases SET claimed_at=? WHERE kind='verify'", (now() - 1300,))
        self.assertTrue(work.plan_due(self.store)[0])

    def test_dead_planner_round_is_abandoned_at_its_limit(self):
        p = self.plan()
        with self.store.tx():
            self.store.x("UPDATE leases SET claimed_at=? WHERE token=?", (now() - 3600, p["token"]))
        work.renew_holder(self.store, "planner")
        work.sweep(self.store)
        self.assertEqual(self.store.val("SELECT state FROM plans WHERE id=?", (p["id"],)), "abandoned")
        self.assertTrue(work.plan_due(self.store)[0])
        with self.assertRaises(Refused):
            work.plan_end(self.store, p["id"], p["token"])

    def test_budget_rounds(self):
        with self.store.tx():
            self.store.set_meta("budget", {"max_plan_rounds": 1, "max_intents": 80, "max_requests": 0, "deadline": None})
        p = self.plan()
        self.add_intent(f"Map the API surface of https://{self.host} from the JS bundles", round_id=p["id"])
        r = work.plan_end(self.store, p["id"], p["token"])
        self.assertEqual(r["outcome"], "budget")

    def test_halt_blocks_claims_and_outcome(self):
        p = self.plan()
        self.add_intent(f"Map the API surface of https://{self.host} from the JS bundles", round_id=p["id"])
        work.plan_end(self.store, p["id"], p["token"])
        work.halt_raise(self.store, "seq 9: HTTP 429", by="x")
        self.assertIsNone(work.next_work(self.store, "x"))
        self.assertEqual(work.evaluate(self.store)[0], "blocked")
        work.halt_clear(self.store, "operator checked the site loads normally", by="main")
        self.assertIsNotNone(work.next_work(self.store, "x"))

    def test_blocked_on_handoff_when_idle(self):
        p = self.plan()
        iid = self.add_intent(f"Test the invite flow on https://{self.host}/invite with account B", round_id=p["id"])
        work.plan_end(self.store, p["id"], p["token"])
        item = work.next_work(self.store, "x")
        work.handoff_add(self.store, "account B is missing", "create trial account B and save its cookie",
                         "say done", from_intent=iid, from_session="x")
        work.intent_finish(self.store, iid, item["token"], "blocked", "needs account B (handoff raised)")
        p2 = self.plan()
        work.plan_end(self.store, p2["id"], p2["token"])
        state, why = work.evaluate(self.store)
        self.assertEqual(state, "blocked")
        self.assertIn("handoff", why)

    def test_release_and_resume(self):
        p = self.plan()
        work.release(self.store, p["token"], by="planner")
        self.assertEqual(self.store.one("SELECT state FROM plans WHERE id=?", (p["id"],))["state"], "abandoned")
        p2 = self.plan()
        work.plan_end(self.store, p2["id"], p2["token"])
        p3 = self.plan()
        work.plan_end(self.store, p3["id"], p3["token"])
        self.assertEqual(work.latched(self.store)["state"], "exhausted")
        work.resume(self.store, by="main", reason="operator added a new lead")
        self.assertIsNone(work.latched(self.store))


class Bus(EngagementCase):
    def test_audience_cursor_and_actor_exclusion(self):
        self.session("p", "planner")
        self.session("x", "executor")
        work.intent_add(self.store, f"Look for an exposed .git folder on https://{self.host}", hosts=[self.host], by="p")
        self.assertEqual([e["kind"] for e in bus.pending(self.store, "x")], ["intent.added"])
        self.assertEqual(bus.pending(self.store, "p"), [])           # planners do not hear intent.added
        evs, _ = bus.inbox(self.store, "x")
        self.assertEqual(len(evs), 1)
        self.assertEqual(bus.pending(self.store, "x"), [])
        work.hint_add(self.store, "focus on the billing API next", by="x")
        self.assertEqual(bus.pending(self.store, "x"), [])           # own events never wake you
        self.assertEqual([e["kind"] for e in bus.pending(self.store, "p")], ["hint.added"])

    def test_wait_wakes_and_times_out(self):
        self.session("x", "executor")
        lines = []
        t0 = time.monotonic()
        bus.wait(self.store, "x", timeout=2, debounce=0, out=lines.append)
        self.assertGreaterEqual(time.monotonic() - t0, 1.9)
        self.assertTrue(lines[0].startswith("HEARTBEAT"))
        work.intent_add(self.store, f"Look for an exposed .git folder on https://{self.host}", hosts=[self.host])
        lines.clear()
        bus.wait(self.store, "x", timeout=30, debounce=0, out=lines.append)
        self.assertTrue(lines[0].startswith("WAKE"))

    def test_note_addressing(self):
        self.session("x", "executor")
        self.session("v", "verifier")
        bus.note(self.store, "the API lives on api.example.test", by="v", to="x")
        self.assertEqual([e["kind"] for e in bus.pending(self.store, "x")], ["note"])

    def test_names(self):
        with self.assertRaises(Usage):
            bus.join(self.store, "Bad Name", ["planner"])
        with self.assertRaises(Usage):
            bus.parse_roles("planner,hacker")
        with self.assertRaises(NotFound):
            bus.session(self.store, "ghost")


if __name__ == "__main__":
    unittest.main()
