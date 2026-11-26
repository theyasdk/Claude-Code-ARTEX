"""The broker store: one SQLite file per engagement, safe for many processes.

Every session and every subagent runs the CLI as a short-lived process, so the
store has to serialise writers across processes. SQLite in WAL mode does that
with BEGIN IMMEDIATE: one writer at a time, readers never blocked, no lost
updates. That replaces agentloop's JSON file, where two interleaved
load-modify-save calls could silently drop one write.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import const

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS goals (
  id TEXT PRIMARY KEY, statement TEXT NOT NULL,
  metric TEXT, op TEXT, value REAL,
  state TEXT NOT NULL DEFAULT 'unmet', evidence_id TEXT, reason TEXT,
  created_at REAL NOT NULL, met_at REAL, by TEXT
);
CREATE TABLE IF NOT EXISTS constraints (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, text TEXT NOT NULL,
  created_at REAL NOT NULL, by TEXT
);
CREATE TABLE IF NOT EXISTS scope_rules (
  pattern TEXT PRIMARY KEY, mode TEXT NOT NULL,
  https_only INTEGER NOT NULL DEFAULT 0, note TEXT,
  created_at REAL NOT NULL, by TEXT
);
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, parent_id TEXT,
  in_scope INTEGER NOT NULL DEFAULT 0, attrs TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL, by TEXT,
  UNIQUE (kind, key)
);
CREATE TABLE IF NOT EXISTS intents (
  id TEXT PRIMARY KEY, summary TEXT NOT NULL, norm TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'open', priority INTEGER NOT NULL DEFAULT 5,
  hosts TEXT NOT NULL DEFAULT '[]', asset_ids TEXT NOT NULL DEFAULT '[]',
  parent_ids TEXT NOT NULL DEFAULT '[]', after_ids TEXT NOT NULL DEFAULT '[]',
  needs_approval INTEGER NOT NULL DEFAULT 0, approved_by TEXT, approved_at REAL,
  forced INTEGER NOT NULL DEFAULT 0, round_id TEXT,
  redo_of TEXT, why_different TEXT, est_minutes REAL,
  attempts INTEGER NOT NULL DEFAULT 0, holder TEXT,
  trace TEXT NOT NULL DEFAULT '', cancel_reason TEXT,
  created_at REAL NOT NULL, by TEXT, started_at REAL, finished_at REAL
);
CREATE TABLE IF NOT EXISTS facts (
  id TEXT PRIMARY KEY, summary TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL, confidence TEXT NOT NULL,
  from_intent TEXT, asset_ids TEXT NOT NULL DEFAULT '[]',
  lead INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, by TEXT
);
CREATE TABLE IF NOT EXISTS results (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'candidate', proof_basis TEXT NOT NULL,
  measured_impact TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
  evidence_seqs TEXT NOT NULL DEFAULT '[]', evidence_files TEXT NOT NULL DEFAULT '[]',
  counterevidence TEXT NOT NULL DEFAULT '', confidence_rationale TEXT NOT NULL DEFAULT '',
  root_cause_key TEXT, severity TEXT, cvss TEXT,
  from_intent TEXT, asset_ids TEXT NOT NULL DEFAULT '[]', duplicate_of TEXT,
  verdict_reason TEXT, verify_axes TEXT, verified_by TEXT, verified_at REAL,
  report_path TEXT, report_sha256 TEXT, reported_at REAL,
  retests TEXT NOT NULL DEFAULT '[]', retest_requested_at REAL, retest_reason TEXT, retest_by TEXT,
  created_at REAL NOT NULL, by TEXT
);
CREATE TABLE IF NOT EXISTS metrics (
  name TEXT PRIMARY KEY, value REAL NOT NULL, evidence_id TEXT,
  updated_at REAL NOT NULL, by TEXT
);
CREATE TABLE IF NOT EXISTS handoffs (
  id TEXT PRIMARY KEY, reason TEXT NOT NULL, command TEXT NOT NULL,
  paste_back TEXT NOT NULL, from_intent TEXT, from_session TEXT,
  state TEXT NOT NULL DEFAULT 'open', answer TEXT,
  created_at REAL NOT NULL, answered_at REAL, answered_by TEXT
);
CREATE TABLE IF NOT EXISTS hints (
  id TEXT PRIMARY KEY, text TEXT NOT NULL, by TEXT,
  created_at REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS steers (
  id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, text TEXT NOT NULL, by TEXT,
  created_at REAL NOT NULL, delivered_at REAL
);
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY, n INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'running',
  holder TEXT, floor_applied INTEGER NOT NULL DEFAULT 0,
  idle_at_begin INTEGER NOT NULL DEFAULT 0, seen_event INTEGER NOT NULL DEFAULT 0,
  volunteered INTEGER NOT NULL DEFAULT 0, forced INTEGER NOT NULL DEFAULT 0,
  note TEXT, started_at REAL NOT NULL, ended_at REAL
);
CREATE TABLE IF NOT EXISTS leases (
  kind TEXT NOT NULL, ref_id TEXT NOT NULL, holder TEXT NOT NULL,
  token TEXT NOT NULL UNIQUE, claimed_at REAL NOT NULL, expires_at REAL NOT NULL,
  PRIMARY KEY (kind, ref_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  name TEXT PRIMARY KEY, roles TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'active',
  cursor INTEGER NOT NULL DEFAULT 0, joined_at REAL NOT NULL, last_seen REAL NOT NULL,
  wait_pid INTEGER, wait_beat REAL, note TEXT, claude_id TEXT
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL,
  actor TEXT, audience TEXT NOT NULL DEFAULT '', ref TEXT,
  summary TEXT NOT NULL DEFAULT '', data TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS halts (
  id TEXT PRIMARY KEY, reason TEXT NOT NULL, seq INTEGER,
  raised_at REAL NOT NULL, raised_by TEXT,
  cleared_at REAL, cleared_by TEXT, clear_reason TEXT
);
CREATE TABLE IF NOT EXISTS http_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, done_ts REAL,
  session TEXT, intent TEXT, method TEXT NOT NULL, url TEXT NOT NULL,
  host TEXT NOT NULL, mode TEXT NOT NULL, status INTEGER, reason TEXT,
  elapsed_ms INTEGER, req_headers TEXT, req_body TEXT, resp_headers TEXT,
  body_len INTEGER, body_sha256 TEXT, body_path TEXT, error TEXT, note TEXT,
  expect_error INTEGER NOT NULL DEFAULT 0, halted INTEGER NOT NULL DEFAULT 0,
  imported INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pacing (
  bucket TEXT PRIMARY KEY, next_slot REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_kind ON events (kind);
CREATE INDEX IF NOT EXISTS ix_intents_state ON intents (state);
CREATE INDEX IF NOT EXISTS ix_http_done ON http_log (done_ts);
CREATE INDEX IF NOT EXISTS ix_leases_exp ON leases (expires_at);
"""


class StoreError(Exception):
    pass


def now() -> float:
    return time.time()


def new_id(prefix: str) -> str:
    return f"{prefix}{uuid.uuid4().hex[:8]}"


def new_token() -> str:
    return uuid.uuid4().hex[:12]


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def loads(text: str | None, default: Any = None) -> Any:
    if text is None or text == "":
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


def iso(ts: float | None) -> str:
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def ago(ts: float | None) -> str:
    if not ts:
        return "never"
    d = max(0, int(now() - ts))
    if d < 90:
        return f"{d}s ago"
    if d < 5400:
        return f"{d // 60}m ago"
    return f"{d // 3600}h{(d % 3600) // 60:02d}m ago"


class Store:
    def __init__(self, path: str | Path, *, create: bool = False) -> None:
        self.path = Path(path)
        if not create and not self.path.exists():
            raise StoreError(f"no engagement database at {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=30000")
        if create:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)
            if self.meta("schema_version") is None:
                self.set_meta("schema_version", SCHEMA_VERSION)
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._migrate()
        self._depth = 0
        self._config: dict | None = None

    # Columns added after the first release. An engagement created by an older
    # version gets them on open, so upgrading never breaks an existing hunt.
    _ADDED_COLUMNS = {
        "sessions": (("claude_id", "TEXT"),),
        "results": (("retest_requested_at", "REAL"), ("retest_reason", "TEXT"), ("retest_by", "TEXT")),
    }

    def _migrate(self) -> None:
        for table, cols in self._ADDED_COLUMNS.items():
            have = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            if not have:
                continue
            for name, kind in cols:
                if name not in have:
                    try:
                        self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
                    except sqlite3.OperationalError:
                        pass  # another process added it first

    def close(self) -> None:
        self.conn.close()

    # -- transactions ------------------------------------------------------

    @contextmanager
    def tx(self) -> Iterator["Store"]:
        """A write transaction. Nested calls join the outermost one."""
        if self._depth:
            self._depth += 1
            try:
                yield self
            finally:
                self._depth -= 1
            return
        self.conn.execute("BEGIN IMMEDIATE")
        self._depth = 1
        self._config = None
        try:
            yield self
        except BaseException:
            self._depth = 0
            self.conn.execute("ROLLBACK")
            raise
        else:
            self._depth = 0
            self.conn.execute("COMMIT")

    # -- queries -------------------------------------------------------------

    def q(self, sql: str, args: tuple | list = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple | list = ()) -> sqlite3.Row | None:
        return self.conn.execute(sql, args).fetchone()

    def val(self, sql: str, args: tuple | list = (), default: Any = None) -> Any:
        row = self.conn.execute(sql, args).fetchone()
        if row is None or row[0] is None:
            return default
        return row[0]

    def x(self, sql: str, args: tuple | list = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, args)

    # -- meta, config, budget ------------------------------------------------

    def meta(self, key: str, default: Any = None) -> Any:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return loads(row[0], default) if row else default

    def set_meta(self, key: str, value: Any) -> None:
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, dumps(value)),
        )
        if key == "config":
            self._config = None

    def config(self) -> dict:
        if self._config is None or self._depth:
            cfg = dict(const.DEFAULT_CONFIG)
            cfg.update(self.meta("config", {}) or {})
            self._config = cfg
        return dict(self._config)

    def budget(self) -> dict:
        b = dict(const.DEFAULT_BUDGET)
        b.update(self.meta("budget", {}) or {})
        return b

    def title(self) -> str:
        return self.meta("title", "") or ""

    # -- events --------------------------------------------------------------

    def emit(
        self,
        kind: str,
        *,
        actor: str | None = None,
        audience: str | None = None,
        ref: str | None = None,
        summary: str = "",
        data: dict | None = None,
    ) -> int:
        aud = const.AUDIENCE.get(kind, "") if audience is None else audience
        aud = " ".join(dict.fromkeys(aud.split()))
        cur = self.conn.execute(
            "INSERT INTO events(ts, kind, actor, audience, ref, summary, data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (now(), kind, actor, aud, ref, (summary or "")[:600], dumps(data or {})),
        )
        return int(cur.lastrowid)

    def max_event(self) -> int:
        return int(self.val("SELECT MAX(id) FROM events", default=0))
