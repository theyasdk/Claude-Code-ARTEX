"""Many processes at once: no double claims, no lost writes, pacing holds."""

from __future__ import annotations

import concurrent.futures as cf
import re
import unittest

from helpers import EngagementCase, cli
from bughunter import bus, work


class Concurrency(EngagementCase):
    def test_parallel_claims_are_exclusive(self):
        with self.store.tx():
            self.store.set_meta("config", {"max_running_intents": 50, "max_intents_per_host": 50})
        ids = {self.add_intent(f"Independent direction number {i} against endpoint /e{i} with technique t{i}")
               for i in range(8)}
        names = [f"e{i}" for i in range(10)]
        for n in names:
            bus.join(self.store, n, ["executor"])
        with cf.ThreadPoolExecutor(max_workers=10) as pool:
            outs = list(pool.map(lambda n: cli("-e", "t", "next", "--as", n, root=self.root), names))
        claimed = [m.group(1) for o in outs for m in [re.search(r"CLAIMED intent (I\w+)", o.stdout)] if m]
        self.assertEqual(len(claimed), 8, [o.stdout + o.stderr for o in outs])
        self.assertEqual(set(claimed), ids)
        self.assertEqual(sum("NOTHING" in o.stdout for o in outs), 2)

    def test_parallel_writes_are_not_lost(self):
        def add(i):
            return cli("-e", "t", "fact", "add", "--summary", f"Observation number {i} recorded concurrently",
                       "--source", "tool_output", "--confidence", "observed", root=self.root)

        with cf.ThreadPoolExecutor(max_workers=12) as pool:
            outs = list(pool.map(add, range(12)))
        self.assertTrue(all(o.returncode == 0 for o in outs), [o.stderr for o in outs])
        self.assertEqual(self.store.val("SELECT COUNT(*) FROM facts"), 12)

    def test_parallel_plan_begin_gives_one_round(self):
        for n in ("p1", "p2", "p3", "p4"):
            bus.join(self.store, n, ["planner"])
        with cf.ThreadPoolExecutor(max_workers=4) as pool:
            outs = list(pool.map(lambda n: cli("-e", "t", "next", "--as", n, root=self.root), ["p1", "p2", "p3", "p4"]))
        self.assertEqual(sum("CLAIMED planning round" in o.stdout for o in outs), 1)
        self.assertEqual(self.store.val("SELECT COUNT(*) FROM plans WHERE state='running'"), 1)


if __name__ == "__main__":
    unittest.main()
