"""控制面 SQLite 持久层。

约定：
- WAL 是库级设置，只在初始化时设置一次；`synchronous=NORMAL`、`busy_timeout` 是每连接设置。
- 进程级 `RLock` + `BEGIN IMMEDIATE` 把写事务串行化；一次状态变更与它产生的审计、
  幂等响应、队列作业在同一事务里原子提交；`write()` 可嵌套（内层复用外层事务，不提交）。
- 每线程复用一个连接（`check_same_thread=False`），避免 Windows 上每次建连的 PRAGMA 开销。

表分组：
- 录制数据：`cases`（案例）+ `blobs`（gzip 压缩、按 sha256 内容寻址去重）+ `ingest_batches`（批次幂等）；
- 策略/目标：`targets`、`policies`、`policy_versions`（不可变版本）；
- 回放执行：`runs`、`run_cases`（数据集清单快照）、`replay_jobs`（租约队列）、`results`、`run_clusters`、`cluster_triage`、`gate_evaluations`；
- 接入：`api_keys`、`idempotency`、`audit_log`。
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

-- 内容寻址正文块（gzip 压缩，sha256 为压缩前内容的摘要）
CREATE TABLE IF NOT EXISTS blobs (
  sha        TEXT PRIMARY KEY,
  raw_bytes  INTEGER NOT NULL,
  stored     BLOB NOT NULL
);

-- 录入批次幂等：同 batch_id 同 payload 重放，异 payload 409
CREATE TABLE IF NOT EXISTS ingest_batches (
  batch_id    TEXT PRIMARY KEY,
  source      TEXT NOT NULL,
  payload_sha TEXT NOT NULL,
  response    TEXT NOT NULL,
  created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
  id                   TEXT PRIMARY KEY,
  source               TEXT NOT NULL,
  case_key             TEXT NOT NULL,
  method               TEXT NOT NULL,
  path                 TEXT NOT NULL,
  query                TEXT NOT NULL DEFAULT '',
  request_headers      TEXT NOT NULL DEFAULT '{}',
  request_body_sha     TEXT,
  request_body_len     INTEGER NOT NULL DEFAULT 0,
  baseline_status      INTEGER NOT NULL,
  baseline_headers     TEXT NOT NULL DEFAULT '{}',
  baseline_body_sha    TEXT,
  baseline_body_len    INTEGER NOT NULL DEFAULT 0,
  baseline_content_type TEXT NOT NULL DEFAULT '',
  case_sha             TEXT NOT NULL,
  recorded_at          REAL,
  created_at           REAL NOT NULL,
  UNIQUE (source, case_key)
);
CREATE INDEX IF NOT EXISTS idx_cases_source ON cases(source);
CREATE INDEX IF NOT EXISTS idx_cases_path ON cases(path);

CREATE TABLE IF NOT EXISTS targets (
  id             TEXT PRIMARY KEY,
  name           TEXT NOT NULL UNIQUE,
  base_url       TEXT NOT NULL,
  headers        TEXT NOT NULL DEFAULT '{}',
  allow_mutating INTEGER NOT NULL DEFAULT 0,
  description    TEXT NOT NULL DEFAULT '',
  version        INTEGER NOT NULL DEFAULT 1,
  created_at     REAL NOT NULL,
  updated_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL,
  created_at  REAL NOT NULL
);

-- 不可变策略版本：只追加，无 UPDATE/DELETE 接口
CREATE TABLE IF NOT EXISTS policy_versions (
  policy_id      TEXT NOT NULL,
  version        INTEGER NOT NULL,
  parent_version INTEGER,
  spec           TEXT NOT NULL,
  spec_sha       TEXT NOT NULL,
  note           TEXT NOT NULL DEFAULT '',
  created_by     TEXT NOT NULL,
  created_at     REAL NOT NULL,
  PRIMARY KEY (policy_id, version)
);

CREATE TABLE IF NOT EXISTS runs (
  id                       TEXT PRIMARY KEY,
  name                     TEXT NOT NULL,
  status                   TEXT NOT NULL,
  baseline_mode            TEXT NOT NULL,
  baseline_target_id       TEXT,
  candidate_target_id      TEXT NOT NULL,
  baseline_target_snapshot TEXT,
  candidate_target_snapshot TEXT NOT NULL,
  policy_id                TEXT NOT NULL,
  policy_version           INTEGER NOT NULL,
  policy_spec_sha          TEXT NOT NULL,
  options                  TEXT NOT NULL,
  gate                     TEXT NOT NULL,
  dataset_filter           TEXT NOT NULL DEFAULT '{}',
  case_count               INTEGER NOT NULL,
  manifest_sha             TEXT NOT NULL,
  completed_count          INTEGER NOT NULL DEFAULT 0,
  matched_count            INTEGER NOT NULL DEFAULT 0,
  mismatched_count         INTEGER NOT NULL DEFAULT 0,
  error_count              INTEGER NOT NULL DEFAULT 0,
  skipped_count            INTEGER NOT NULL DEFAULT 0,
  verdict                  TEXT,
  verdict_at               REAL,
  cancel_requested         INTEGER NOT NULL DEFAULT 0,
  breaker_open             INTEGER NOT NULL DEFAULT 0,
  breaker_reason           TEXT,
  created_by               TEXT NOT NULL,
  created_at               REAL NOT NULL,
  started_at               REAL,
  finished_at              REAL
);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status, created_at);

CREATE TABLE IF NOT EXISTS run_cases (
  run_id    TEXT NOT NULL,
  case_id   TEXT NOT NULL,
  case_sha  TEXT NOT NULL,
  PRIMARY KEY (run_id, case_id)
);

CREATE TABLE IF NOT EXISTS replay_jobs (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id       TEXT NOT NULL,
  case_id      TEXT NOT NULL,
  state        TEXT NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL,
  visible_at   REAL NOT NULL,
  lease_owner  TEXT,
  lease_token  INTEGER NOT NULL DEFAULT 0,
  lease_until  REAL,
  error_kind   TEXT,
  created_at   REAL NOT NULL,
  updated_at   REAL NOT NULL,
  UNIQUE (run_id, case_id)
);
CREATE INDEX IF NOT EXISTS idx_jobs_claim ON replay_jobs(state, visible_at);
CREATE INDEX IF NOT EXISTS idx_jobs_run ON replay_jobs(run_id, state);
CREATE INDEX IF NOT EXISTS idx_jobs_lease ON replay_jobs(state, lease_until);

CREATE TABLE IF NOT EXISTS results (
  run_id          TEXT NOT NULL,
  case_id         TEXT NOT NULL,
  status          TEXT NOT NULL,
  error_side      TEXT,
  error_kind      TEXT,
  error_message   TEXT,
  baseline_status INTEGER,
  candidate_status INTEGER,
  baseline_ms     REAL,
  candidate_ms    REAL,
  diff_count      INTEGER NOT NULL DEFAULT 0,
  truncated       INTEGER NOT NULL DEFAULT 0,
  diffs           TEXT NOT NULL DEFAULT '[]',
  fingerprint     TEXT,
  baseline_sha    TEXT,
  candidate_sha   TEXT,
  created_at      REAL NOT NULL,
  PRIMARY KEY (run_id, case_id)
);
CREATE INDEX IF NOT EXISTS idx_results_status ON results(run_id, status, case_id);
CREATE INDEX IF NOT EXISTS idx_results_fp ON results(run_id, fingerprint);

CREATE TABLE IF NOT EXISTS run_clusters (
  run_id       TEXT NOT NULL,
  fingerprint  TEXT NOT NULL,
  kinds        TEXT NOT NULL,
  patterns     TEXT NOT NULL,
  paths        TEXT NOT NULL DEFAULT '[]',
  case_count   INTEGER NOT NULL DEFAULT 1,
  sample_cases TEXT NOT NULL DEFAULT '[]',
  updated_at   REAL NOT NULL,
  PRIMARY KEY (run_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS cluster_triage (
  run_id      TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  decision    TEXT NOT NULL,
  reason      TEXT NOT NULL,
  actor       TEXT NOT NULL,
  updated_at  REAL NOT NULL,
  PRIMARY KEY (run_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS gate_evaluations (
  run_id     TEXT NOT NULL,
  seq        INTEGER NOT NULL,
  verdict    TEXT NOT NULL,
  trigger    TEXT NOT NULL,
  metrics    TEXT NOT NULL,
  reasons    TEXT NOT NULL,
  actor      TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS api_keys (
  id         TEXT PRIMARY KEY,
  prefix     TEXT NOT NULL UNIQUE,
  key_hash   TEXT NOT NULL,
  name       TEXT NOT NULL,
  scopes     TEXT NOT NULL,
  created_at REAL NOT NULL,
  disabled   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS idempotency (
  key_id     TEXT NOT NULL,
  idem_key   TEXT NOT NULL,
  method     TEXT NOT NULL,
  path       TEXT NOT NULL,
  body_sha   TEXT NOT NULL,
  status     INTEGER NOT NULL,
  response   TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (key_id, idem_key)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts        REAL NOT NULL,
  actor     TEXT NOT NULL,
  action    TEXT NOT NULL,
  target    TEXT NOT NULL,
  detail    TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  hash      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""


class Database:
    def __init__(self, path: str, timeout: float = 10.0) -> None:
        self.path = str(path)
        self.timeout = float(timeout)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        # 按线程缓存的连接登记表：close() 时需要关闭所有线程创建过的连接
        # （TestClient/uvicorn 的工作线程各自建连，线程退出后连接不会自动从池中移除）。
        self._conns: set[sqlite3.Connection] = set()
        self._conn_lock = threading.Lock()
        parent = Path(self.path).expanduser().resolve().parent
        parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _raw_connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None,
                               check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=%d" % int(self.timeout * 1000))
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        conn = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT OR IGNORE INTO meta(k, v) VALUES ('schema_version', '1')")
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def conn(self) -> sqlite3.Connection:
        cached: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if cached is None:
            cached = self._raw_connect()
            self._local.conn = cached
            self._local.depth = 0
            with self._conn_lock:
                self._conns.add(cached)
        return cached

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            conn = self.conn()
            depth = int(getattr(self._local, "depth", 0))
            if depth > 0:
                self._local.depth = depth + 1
                try:
                    yield conn
                finally:
                    self._local.depth = depth
                return
            conn.execute("BEGIN IMMEDIATE")
            self._local.depth = 1
            try:
                yield conn
            except BaseException:
                self._local.depth = 0
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            else:
                self._local.depth = 0
                conn.execute("COMMIT")

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        conn = self.conn()
        if conn.in_transaction:
            yield conn
            return
        conn.execute("BEGIN")
        try:
            yield conn
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    def close(self) -> None:
        with self._conn_lock:
            conns = list(self._conns)
            self._conns.clear()
        self._local.conn = None
        self._local.depth = 0
        for conn in conns:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self.read() as conn:
            return conn.execute(sql, params).fetchone()

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self.read() as conn:
            return conn.execute(sql, params).fetchall()
