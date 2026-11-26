"""Forks: a session name is bound to the Claude Code session that joined with it."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from helpers import EngagementCase
from bughunter import bus, hook
from bughunter.gates import Refused
from bughunter.store import Store, now


class ForkGuard(EngagementCase):
    def test_fork_cannot_act_as_the_original(self):
        bus.join(self.store, "hunter", ["executor"], claude_id="A")
        bus.check_identity(self.store, "hunter", "A")  # the original carries on
        with self.assertRaises(Refused) as cm:
            bus.check_identity(self.store, "hunter", "B")  # a fork using the same name
        self.assertIn("hunter-2", str(cm.exception))
        with self.assertRaises(Refused):
            bus.join(self.store, "hunter", ["executor"], claude_id="B")
        info = bus.join(self.store, "hunter-2", ["executor"], claude_id="B")  # the fork as itself
        self.assertFalse(info["rejoined"])
        bus.check_identity(self.store, "hunter-2", "B")
        bus.check_identity(self.store, "hunter", None)  # no id known: nothing to check

    def test_takeover_and_stale_rebind(self):
        bus.join(self.store, "hunter", ["planner"], claude_id="A")
        self.assertTrue(bus.join(self.store, "hunter", ["planner"], claude_id="B", takeover=True)["took_over"])
        with self.assertRaises(Refused):
            bus.check_identity(self.store, "hunter", "A")  # the old owner is now the outsider
        with self.store.tx():
            self.store.x("UPDATE sessions SET last_seen=?, wait_beat=NULL WHERE name='hunter'", (now() - 10 * 3600,))
        self.assertTrue(bus.join(self.store, "hunter", ["planner"], claude_id="C")["took_over"])  # stale: no flag needed

    def test_first_sighting_binds_an_unbound_name(self):
        bus.join(self.store, "old", ["executor"])  # joined where no id was known
        bus.check_identity(self.store, "old", "A")
        with self.assertRaises(Refused):
            bus.check_identity(self.store, "old", "B")

    def test_marker_lookup_is_exact_and_per_engagement(self):
        tmp = Path(tempfile.mkdtemp(prefix="cbh-markers-"))
        saved = hook.MARKER_DIR
        hook.MARKER_DIR = tmp
        try:
            t = time.time()
            rows = [("A", ["-e", "x", "next", "--as", "hunter"]), ("B", ["-e", "x", "next", "--as", "hunter-2"]),
                    ("C", ["-e", "y", "next", "--as", "hunter"])]
            for i, (sid, tail) in enumerate(rows):
                (tmp / f"{i}.json").write_text(json.dumps({"ts": t - 3 + i, "session": sid, "tail": tail}))
            self.assertEqual(hook.marker_session(["next", "hunter", "x"]), "A")  # not hunter-2, not engagement y
            self.assertEqual(hook.marker_session(["next", "hunter-2", "x"]), "B")
            self.assertEqual(hook.marker_session(["next", "hunter", "y"]), "C")
            self.assertIsNone(hook.marker_session(["inbox", "hunter", "x"]))
        finally:
            hook.MARKER_DIR = saved
            shutil.rmtree(tmp, ignore_errors=True)


class Migration(unittest.TestCase):
    def test_an_older_database_gets_the_new_columns(self):
        tmp = Path(tempfile.mkdtemp(prefix="cbh-migrate-"))
        try:
            db = tmp / "state.db"
            con = sqlite3.connect(db)
            con.executescript(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
                "CREATE TABLE sessions (name TEXT PRIMARY KEY, roles TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'active',"
                " cursor INTEGER NOT NULL DEFAULT 0, joined_at REAL NOT NULL, last_seen REAL NOT NULL,"
                " wait_pid INTEGER, wait_beat REAL, note TEXT);"
                "CREATE TABLE results (id TEXT PRIMARY KEY, title TEXT NOT NULL);")
            con.close()
            s = Store(db)
            sessions = {r[1] for r in s.conn.execute("PRAGMA table_info(sessions)")}
            results = {r[1] for r in s.conn.execute("PRAGMA table_info(results)")}
            s.close()
            self.assertIn("claude_id", sessions)
            self.assertTrue({"retest_requested_at", "retest_reason", "retest_by"} <= results)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
