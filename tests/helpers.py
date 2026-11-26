"""Shared fixtures: a throwaway engagements root and a seeded engagement."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from bughunter import bus, engagement, knowledge, scope, work  # noqa: E402
from bughunter.store import Store  # noqa: E402

os.environ["CBH_SKIP_HOOK_CHECK"] = "1"
PROGRAM = "https://bugbounty.example.test/program"


class EngagementCase(unittest.TestCase):
    """A fresh engagement per test, under a temporary engagements root."""

    seed = True
    host = "app.example.test"

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cbh-test-"))
        self.root = self.tmp / "engagements"
        self.root.mkdir()
        os.environ["CBH_ENGAGEMENTS_ROOT"] = str(self.root)
        self.store, self.dir = engagement.create("t", "test engagement", "brief", root=self.root,
                                                 program_url=PROGRAM)
        if self.seed:
            self.seed_scope()

    def tearDown(self) -> None:
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def seed_scope(self, goals: int = 1) -> None:
        scope.rule_add(self.store, self.host, "rw")
        knowledge.constraint_add(self.store, "allow", f"Only {self.host} is in scope, through the gateway.")
        for i in range(goals):
            knowledge.goal_add(self.store, f"At least one confirmed vulnerability number {i + 1} on {self.host}",
                               metric="confirmed_results", op=">=", value=i + 1)

    def session(self, name: str, roles: str) -> None:
        bus.join(self.store, name, bus.parse_roles(roles))

    def plan(self, holder: str = "planner") -> dict:
        r = work.plan_begin(self.store, holder)
        self.assertIsNotNone(r, "a planning round should be due")
        return r

    def add_intent(self, summary: str, round_id: str | None = None, **kw) -> str:
        kw.setdefault("hosts", [self.host])
        iid, _ = work.intent_add(self.store, summary, round_id=round_id, **kw)
        return iid

    def goal_id(self, n: int = 0) -> str:
        return self.store.q("SELECT id FROM goals ORDER BY created_at")[n]["id"]


def cli(*args: str, root: Path, timeout: float = 60.0, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, CBH_ENGAGEMENTS_ROOT=str(root), CBH_SKIP_HOOK_CHECK="1")
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-I", str(REPO / "hunt.py"), *args], env=env, capture_output=True,
                          text=True, encoding="utf-8", timeout=timeout)
