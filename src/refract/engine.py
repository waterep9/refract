"""Refract 领域引擎：录制摄入、目标/策略版本、回放运行、对比聚类、人工判定与发布门禁。

核心不变量：
- 案例入库即脱敏且不可变；同一 `(source, case_key)` 内容不同直接 409，整批回滚；
- 策略版本只追加；运行创建时钉住策略 `spec_sha`、目标快照与数据集清单 `manifest_sha`，
  回放作业执行前逐项复核，篡改在 `verify_all` 中可检出；
- 运行创建、数据集快照、作业入队、审计在同一事务；作业完成、结果、聚类、熔断、收尾与门禁评估同一事务；
- 作业租约带 `lease_token` 围栏：过期重领令牌 +1，迟到写回直接丢弃（lost）；
- 门禁 fail-closed：错误率/未豁免差异率超阈值判 `fail`；覆盖不足或候选熔断判 `inconclusive`（同样阻断发布）；
- 人工判定只改变聚类标签，不自动改写历史门禁结论；需要重新评估必须显式追加一条门禁评估记录。
"""

from __future__ import annotations

import gzip
import hmac
import json
import logging
import re
import threading
import time
from typing import Any

from .audit import AuditLog
from .clock import Clock
from .config import Settings
from .db import Database
from .errors import ApiError, PolicyError, ReplayError
from .metrics import Metrics, MetricsRenderer
from .policy import CompiledPolicy, diff_responses, normalize_spec
from .redact import (
    REDACTION_VERSION,
    filter_request_headers,
    filter_response_headers,
    redact_body,
)
from .replay import (
    execute_request,
    validate_base_url,
    validate_case_path,
    validate_query,
    validate_target_headers,
)
from .security import (
    Principal,
    RateLimiter,
    generate_key,
    hash_secret,
    normalize_scopes,
    parse_token,
)
from .util import canonical, new_id, sha256_bytes, sha256_hex

log = logging.getLogger("refract")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
DECISIONS = ("open", "expected", "noise", "bug")
RUN_FINISHED = ("completed", "cancelled")
RESULT_STATUSES = ("match", "mismatch", "error", "skipped")

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
_BATCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")

_METRIC_HELP = {
    "refract_http_requests_total": "HTTP 请求数（按方法与状态码）",
    "refract_auth_failures_total": "鉴权失败次数",
    "refract_rate_limited_total": "被令牌桶限流的请求数",
    "refract_idempotent_replays_total": "幂等键命中重放次数",
    "refract_cases_ingested_total": "新入库案例数",
    "refract_targets_created_total": "创建的目标数",
    "refract_policies_created_total": "创建的策略数",
    "refract_policy_versions_created_total": "追加的策略版本数",
    "refract_runs_created_total": "创建的回放运行数",
    "refract_run_breakers_opened_total": "触发候选目标熔断的运行数",
    "refract_jobs_processed_total": "已完成的回放作业数（按结果状态）",
    "refract_job_errors_total": "回放作业传输层错误数（按侧别与类别）",
    "refract_job_lease_lost_total": "迟到写回被租约围栏丢弃的次数",
    "refract_job_lease_reclaims_total": "过期租约被回收的次数",
    "refract_gate_verdicts_total": "门禁评估结论数（自动 + 人工）",
    "refract_gate_evaluations_total": "人工追加的门禁评估数",
    "refract_outbound_requests_total": "回放对外发出的 HTTP 请求数",
    "refract_outbound_errors_total": "回放对外请求失败数（按类别）",
}


def _skipped(kind: str, message: str = "") -> dict[str, Any]:
    return {
        "status": "skipped", "error_side": None, "error_kind": kind,
        "error_message": message[:300], "baseline_status": None, "candidate_status": None,
        "baseline_ms": None, "candidate_ms": None, "diff_count": 0, "truncated": False,
        "diffs": [], "fingerprint": None, "baseline_sha": None, "candidate_sha": None,
        "kinds": [], "patterns": [], "paths": [],
    }


def _error_result(side: str, kind: str, message: str, baseline_status: int | None = None,
                  baseline_ms: float | None = None, baseline_sha: str | None = None) -> dict[str, Any]:
    return {
        "status": "error", "error_side": side, "error_kind": kind,
        "error_message": message[:300], "baseline_status": baseline_status,
        "candidate_status": None, "baseline_ms": baseline_ms, "candidate_ms": None,
        "diff_count": 0, "truncated": False, "diffs": [], "fingerprint": None,
        "baseline_sha": baseline_sha, "candidate_sha": None, "kinds": [], "patterns": [], "paths": [],
    }


class Engine:
    def __init__(self, db: Database, settings: Settings, clock: Clock | None = None) -> None:
        self.db = db
        self.settings = settings
        self.clock = clock or Clock()
        self.audit = AuditLog()
        self.metrics = Metrics()
        self.limiter = RateLimiter(settings.rate_capacity, settings.rate_refill)
        self._policy_cache: dict[str, CompiledPolicy] = {}
        self._policy_lock = threading.Lock()
        self._rate_buckets: dict[str, dict[str, float]] = {}
        self._rate_lock = threading.Lock()

    # ------------------------------------------------------------------
    # 基础设施
    # ------------------------------------------------------------------

    def now(self) -> float:
        return float(self.clock.now())

    def _compiled_policy(self, spec: dict[str, Any], spec_sha: str) -> CompiledPolicy:
        with self._policy_lock:
            cached = self._policy_cache.get(spec_sha)
        if cached is not None:
            return cached
        compiled = CompiledPolicy(spec)
        with self._policy_lock:
            if len(self._policy_cache) > 128:
                self._policy_cache.clear()
            self._policy_cache[spec_sha] = compiled
        return compiled

    def _forget_run_rate(self, run_id: str) -> None:
        with self._rate_lock:
            self._rate_buckets.pop(run_id, None)

    # -- 幂等 -----------------------------------------------------------

    @staticmethod
    def _idem_lookup(c: Any, idem: dict[str, Any] | None) -> tuple[int, dict[str, Any], bool] | None:
        if not idem:
            return None
        row = c.execute(
            "SELECT * FROM idempotency WHERE key_id=? AND idem_key=?",
            (idem["key_id"], idem["idem_key"]),
        ).fetchone()
        if row is None:
            return None
        if (row["body_sha"] != idem["body_sha"] or row["method"] != idem["method"]
                or row["path"] != idem["path"]):
            raise ApiError(409, "idempotency_conflict",
                           "同一 Idempotency-Key 被用于不同的请求（方法/路径/请求体不一致）")
        return int(row["status"]), json.loads(row["response"]), True

    @staticmethod
    def _idem_store(c: Any, idem: dict[str, Any] | None, status: int,
                    payload: dict[str, Any], ts: float) -> None:
        if not idem:
            return
        c.execute(
            "INSERT INTO idempotency(key_id, idem_key, method, path, body_sha, status, response, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (idem["key_id"], idem["idem_key"], idem["method"], idem["path"],
             idem["body_sha"], int(status), json.dumps(payload, ensure_ascii=False), ts),
        )

    # -- 内容寻址正文块 ---------------------------------------------------

    def _blob_put(self, c: Any, data: bytes | None) -> tuple[str | None, int]:
        if not data:
            return None, 0
        sha = sha256_bytes(data)
        raw = len(data)
        row = c.execute("SELECT raw_bytes FROM blobs WHERE sha=?", (sha,)).fetchone()
        if row is None:
            c.execute("INSERT INTO blobs(sha, raw_bytes, stored) VALUES (?, ?, ?)",
                      (sha, raw, gzip.compress(data, compresslevel=6)))
        return sha, raw

    def _blob_get(self, c: Any, sha: str | None) -> bytes | None:
        if not sha:
            return None
        row = c.execute("SELECT raw_bytes, stored FROM blobs WHERE sha=?", (sha,)).fetchone()
        if row is None:
            raise ApiError(500, "blob_missing", f"内容块缺失: {sha[:12]}")
        try:
            data = gzip.decompress(row["stored"])
        except (OSError, EOFError, ValueError) as exc:
            raise ApiError(500, "blob_corrupted", f"内容块损坏: {sha[:12]}") from exc
        if len(data) != row["raw_bytes"] or sha256_bytes(data) != sha:
            raise ApiError(500, "blob_corrupted", f"内容块校验失败: {sha[:12]}")
        return data

    @staticmethod
    def _preview_blob(data: bytes | None, limit: int = 4000) -> tuple[str, bool]:
        if not data:
            return "", False
        text = data.decode("utf-8", errors="replace")
        if len(text) > limit:
            return text[:limit], True
        return text, False

    # ------------------------------------------------------------------
    # API Key 与鉴权
    # ------------------------------------------------------------------

    def authenticate(self, token: str) -> Principal | None:
        parsed = parse_token(token)
        if parsed is None:
            return None
        prefix, secret = parsed
        row = self.db.query_one("SELECT * FROM api_keys WHERE prefix=?", (prefix,))
        if row is None or int(row["disabled"]):
            return None
        if not hmac.compare_digest(row["key_hash"], hash_secret(secret)):
            return None
        try:
            scopes = frozenset(json.loads(row["scopes"]))
        except (ValueError, TypeError):
            return None
        return Principal(id=row["id"], prefix=row["prefix"], name=row["name"], scopes=scopes)

    def create_key(self, name: str, scopes: list[str] | tuple[str, ...], actor: str = "api") -> dict[str, Any]:
        if not isinstance(name, str) or not name.strip() or len(name) > 64:
            raise ApiError(422, "invalid_key_name", "Key 名称长度必须在 1..64 之间")
        try:
            norm_scopes = normalize_scopes(list(scopes))
        except ValueError as exc:
            raise ApiError(422, "invalid_scopes", str(exc)) from exc
        key_id, prefix, digest, token, _secret = generate_key()
        ts = self.now()
        with self.db.write() as c:
            c.execute(
                "INSERT INTO api_keys(id, prefix, key_hash, name, scopes, created_at, disabled) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)",
                (key_id, prefix, digest, name.strip(), canonical(norm_scopes), ts),
            )
            self.audit.append(c, ts, actor, "key.created", key_id,
                              {"name": name.strip(), "scopes": norm_scopes, "prefix": prefix})
        return {"id": key_id, "prefix": prefix, "name": name.strip(),
                "scopes": norm_scopes, "token": token, "created_at": ts}

    def list_keys(self) -> list[dict[str, Any]]:
        rows = self.db.query_all("SELECT id, prefix, name, scopes, created_at, disabled FROM api_keys ORDER BY created_at")
        return [{"id": r["id"], "prefix": r["prefix"], "name": r["name"],
                 "scopes": json.loads(r["scopes"]), "created_at": r["created_at"],
                 "disabled": bool(r["disabled"])} for r in rows]

    # ------------------------------------------------------------------
    # 案例摄入与浏览
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_name(value: Any, label: str) -> str:
        if not isinstance(value, str) or not _NAME_RE.match(value):
            raise ApiError(422, "invalid_name",
                           f"{label} 必须匹配 {_NAME_RE.pattern}（字母数字开头，可含 _ . -，最长 64）")
        return value

    @staticmethod
    def _validate_description(value: Any) -> str:
        if value is None:
            return ""
        if not isinstance(value, str) or len(value) > 500:
            raise ApiError(422, "invalid_description", "description 必须是不超过 500 字符的字符串")
        return value

    def ingest_cases(self, payload: dict[str, Any], actor: str,
                     idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        payload_sha = sha256_hex(canonical(payload))
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            batch_id = payload.get("batch_id")
            source = payload.get("source")
            if not isinstance(batch_id, str) or not _BATCH_RE.match(batch_id):
                raise ApiError(422, "invalid_batch_id", "batch_id 非法（字母数字开头，可含 _ . : -，最长 128）")
            self._validate_name(source, "source")
            cases = payload.get("cases")
            if not isinstance(cases, list) or not cases:
                raise ApiError(422, "empty_batch", "cases 必须是非空数组")
            if len(cases) > self.settings.max_cases_per_batch:
                raise ApiError(422, "batch_too_large",
                               f"单批案例数超过上限 {self.settings.max_cases_per_batch}")

            existing_batch = c.execute("SELECT * FROM ingest_batches WHERE batch_id=?", (batch_id,)).fetchone()
            if existing_batch is not None:
                if existing_batch["payload_sha"] != payload_sha:
                    raise ApiError(409, "batch_conflict",
                                   f"批次 {batch_id} 已存在且内容不同，拒绝覆盖",
                                   extra={"batch_id": batch_id})
                stored = json.loads(existing_batch["response"])
                self._idem_store(c, idem, 200, stored, ts)
                return 200, stored, True

            accepted = 0
            duplicates = 0
            new_ids: list[str] = []

            for idx, item in enumerate(cases):
                if not isinstance(item, dict):
                    raise ApiError(422, "invalid_case", "案例必须是对象", extra={"index": idx})
                case_key = item.get("case_key")
                if (not isinstance(case_key, str) or not case_key or len(case_key) > 128
                        or any(ord(ch) < 32 or ch.isspace() for ch in case_key)):
                    raise ApiError(422, "invalid_case", "case_key 必须是 1..128 字符且不含空白",
                                   extra={"index": idx, "field": "case_key"})
                method = item.get("method")
                method = method.strip().upper() if isinstance(method, str) else ""
                if method not in ALLOWED_METHODS:
                    raise ApiError(422, "invalid_case", f"不支持的 HTTP 方法 {item.get('method')!r}",
                                   extra={"index": idx, "case_key": case_key, "field": "method"})
                try:
                    path = validate_case_path(item.get("path"))
                    query = validate_query(item.get("query", ""))
                except ReplayError as exc:
                    raise ApiError(422, "invalid_case", exc.message,
                                   extra={"index": idx, "case_key": case_key, "field": "path"}) from exc

                raw_headers = item.get("headers") or {}
                if not isinstance(raw_headers, dict):
                    raise ApiError(422, "invalid_case", "headers 必须是对象",
                                   extra={"index": idx, "case_key": case_key, "field": "headers"})
                req_headers = filter_request_headers(raw_headers)

                req_body = item.get("body")
                if req_body is not None and not isinstance(req_body, str):
                    raise ApiError(422, "invalid_case", "body 必须是字符串或 null",
                                   extra={"index": idx, "case_key": case_key, "field": "body"})
                req_bytes = req_body.encode("utf-8") if req_body is not None else b""
                if len(req_bytes) > self.settings.max_case_body_bytes:
                    raise ApiError(422, "case_too_large",
                                   f"请求体超过上限 {self.settings.max_case_body_bytes} 字节",
                                   extra={"index": idx, "case_key": case_key})
                redacted_req = redact_body(req_bytes, req_headers.get("content-type", ""))
                req_sha, req_len = self._blob_put(c, redacted_req)

                resp = item.get("response")
                if not isinstance(resp, dict):
                    raise ApiError(422, "invalid_case", "response 必须是对象",
                                   extra={"index": idx, "case_key": case_key, "field": "response"})
                status = resp.get("status")
                if isinstance(status, bool) or not isinstance(status, int) or not (100 <= status <= 599):
                    raise ApiError(422, "invalid_case", "response.status 必须是 100..599 的整数",
                                   extra={"index": idx, "case_key": case_key, "field": "response.status"})
                raw_resp_headers = resp.get("headers") or {}
                if not isinstance(raw_resp_headers, dict):
                    raise ApiError(422, "invalid_case", "response.headers 必须是对象",
                                   extra={"index": idx, "case_key": case_key, "field": "response.headers"})
                resp_headers = filter_response_headers(raw_resp_headers)
                resp_body = resp.get("body")
                if resp_body is not None and not isinstance(resp_body, str):
                    raise ApiError(422, "invalid_case", "response.body 必须是字符串或 null",
                                   extra={"index": idx, "case_key": case_key, "field": "response.body"})
                resp_bytes = resp_body.encode("utf-8") if resp_body is not None else b""
                if len(resp_bytes) > self.settings.max_case_body_bytes:
                    raise ApiError(422, "case_too_large",
                                   f"响应体超过上限 {self.settings.max_case_body_bytes} 字节",
                                   extra={"index": idx, "case_key": case_key})
                resp_ct = resp_headers.get("content-type", "")
                redacted_resp = redact_body(resp_bytes, resp_ct)
                resp_sha, resp_len = self._blob_put(c, redacted_resp)

                recorded_at = item.get("recorded_at")
                if recorded_at is not None and (isinstance(recorded_at, bool) or not isinstance(recorded_at, (int, float))):
                    raise ApiError(422, "invalid_case", "recorded_at 必须是数字或 null",
                                   extra={"index": idx, "case_key": case_key, "field": "recorded_at"})

                case_sha = sha256_hex(canonical({
                    "method": method, "path": path, "query": query,
                    "request_headers": req_headers, "request_body_sha": req_sha,
                    "baseline_status": status, "baseline_headers": resp_headers,
                    "baseline_body_sha": resp_sha,
                }))
                existing = c.execute(
                    "SELECT id, case_sha FROM cases WHERE source=? AND case_key=?",
                    (source, case_key),
                ).fetchone()
                if existing is not None:
                    if existing["case_sha"] == case_sha:
                        duplicates += 1
                        continue
                    raise ApiError(409, "case_conflict",
                                   f"案例 {source}/{case_key} 已存在且内容不同，拒绝覆盖",
                                   extra={"index": idx, "source": source, "case_key": case_key,
                                          "existing_case_id": existing["id"]})
                case_id = new_id("case", 6)
                c.execute(
                    "INSERT INTO cases(id, source, case_key, method, path, query, request_headers, "
                    "request_body_sha, request_body_len, baseline_status, baseline_headers, "
                    "baseline_body_sha, baseline_body_len, baseline_content_type, case_sha, recorded_at, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (case_id, source, case_key, method, path, query, canonical(req_headers),
                     req_sha, req_len, status, canonical(resp_headers), resp_sha, resp_len,
                     resp_ct, case_sha, float(recorded_at) if recorded_at is not None else None, ts),
                )
                accepted += 1
                new_ids.append(case_id)

            response = {
                "batch_id": batch_id, "source": source, "accepted": accepted,
                "duplicates": duplicates, "total": len(cases),
                "case_ids": new_ids, "content_sha": payload_sha[:16],
            }
            c.execute(
                "INSERT INTO ingest_batches(batch_id, source, payload_sha, response, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (batch_id, source, payload_sha, json.dumps(response, ensure_ascii=False), ts),
            )
            self.audit.append(c, ts, actor, "cases.ingested", batch_id, {
                "source": source, "accepted": accepted, "duplicates": duplicates,
                "total": len(cases), "content_sha": payload_sha[:16],
            })
            self.metrics.inc("refract_cases_ingested_total", value=accepted)
            self._idem_store(c, idem, 200, response, ts)
            return 200, response, False

    @staticmethod
    def _like_prefix(prefix: str) -> str:
        escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return escaped + "%"

    def list_cases(self, source: str | None = None, method: str | None = None,
                   path_prefix: str | None = None, limit: int = 50,
                   offset: int = 0) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if method:
            clauses.append("method = ?")
            params.append(method.upper())
        if path_prefix:
            if not path_prefix.startswith("/"):
                raise ApiError(422, "invalid_filter", "path_prefix 必须以 / 开头")
            clauses.append("path LIKE ? ESCAPE '\\'")
            params.append(self._like_prefix(path_prefix))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.db.read() as c:
            total = int(c.execute(f"SELECT COUNT(*) AS c FROM cases{where}", tuple(params)).fetchone()["c"])
            rows = c.execute(
                f"SELECT id, source, case_key, method, path, query, baseline_status, "
                f"baseline_content_type, request_body_len, baseline_body_len, case_sha, recorded_at, created_at "
                f"FROM cases{where} ORDER BY source, case_key LIMIT ? OFFSET ?",
                tuple(params) + (int(limit), int(offset)),
            ).fetchall()
        items = [{
            "id": r["id"], "source": r["source"], "case_key": r["case_key"],
            "method": r["method"], "path": r["path"], "query": r["query"],
            "baseline_status": r["baseline_status"], "baseline_content_type": r["baseline_content_type"],
            "request_body_len": r["request_body_len"], "baseline_body_len": r["baseline_body_len"],
            "case_sha": r["case_sha"], "recorded_at": r["recorded_at"], "created_at": r["created_at"],
        } for r in rows]
        return {"items": items, "total": total, "limit": int(limit), "offset": int(offset)}

    def get_case(self, case_id: str) -> dict[str, Any]:
        with self.db.read() as c:
            row = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
            if row is None:
                raise ApiError(404, "case_not_found", f"案例不存在: {case_id}")
            req_body = self._blob_get(c, row["request_body_sha"])
            base_body = self._blob_get(c, row["baseline_body_sha"])
            req_prev, req_trunc = self._preview_blob(req_body, 4000)
            base_prev, base_trunc = self._preview_blob(base_body, 4000)
        return {
            "id": row["id"], "source": row["source"], "case_key": row["case_key"],
            "method": row["method"], "path": row["path"], "query": row["query"],
            "request_headers": json.loads(row["request_headers"]),
            "request_body_preview": req_prev, "request_body_truncated": req_trunc,
            "request_body_len": row["request_body_len"],
            "baseline_status": row["baseline_status"],
            "baseline_headers": json.loads(row["baseline_headers"]),
            "baseline_content_type": row["baseline_content_type"],
            "baseline_body_preview": base_prev, "baseline_body_truncated": base_trunc,
            "baseline_body_len": row["baseline_body_len"],
            "case_sha": row["case_sha"], "redaction_version": REDACTION_VERSION,
            "recorded_at": row["recorded_at"], "created_at": row["created_at"],
        }

    # ------------------------------------------------------------------
    # 目标（回放目标版本 / 写保护）
    # ------------------------------------------------------------------

    @staticmethod
    def _snapshot(row: Any) -> dict[str, Any]:
        return {
            "target_id": row["id"], "name": row["name"], "base_url": row["base_url"],
            "headers": json.loads(row["headers"]), "allow_mutating": bool(row["allow_mutating"]),
            "version": row["version"],
        }

    @staticmethod
    def _snapshot_view(snap: dict[str, Any] | None) -> dict[str, Any] | None:
        if not snap:
            return None
        return {
            "target_id": snap.get("target_id"), "name": snap.get("name"),
            "base_url": snap["base_url"], "allow_mutating": bool(snap.get("allow_mutating")),
            "header_names": sorted((snap.get("headers") or {}).keys()),
            "version": snap.get("version"),
        }

    def _target_row(self, c: Any, target_id: str) -> Any:
        row = c.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
        if row is None:
            raise ApiError(404, "target_not_found", f"目标不存在: {target_id}")
        return row

    @staticmethod
    def _target_view(row: Any) -> dict[str, Any]:
        headers = json.loads(row["headers"])
        return {
            "id": row["id"], "name": row["name"], "base_url": row["base_url"],
            "header_names": sorted(headers.keys()), "allow_mutating": bool(row["allow_mutating"]),
            "description": row["description"], "version": row["version"],
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        }

    def create_target(self, body: dict[str, Any], actor: str,
                      idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            name = self._validate_name(body.get("name"), "目标 name")
            description = self._validate_description(body.get("description"))
            try:
                base_url = validate_base_url(body.get("base_url"), self.settings.allowed_target_hosts)
                headers = validate_target_headers(body.get("headers") or {})
            except ReplayError as exc:
                raise ApiError(422, exc.kind, exc.message) from exc
            allow_mutating = body.get("allow_mutating", False)
            if not isinstance(allow_mutating, bool):
                raise ApiError(422, "invalid_allow_mutating", "allow_mutating 必须是布尔值")
            if c.execute("SELECT 1 FROM targets WHERE name=?", (name,)).fetchone() is not None:
                raise ApiError(409, "target_name_exists", f"目标名称已存在: {name}")
            tid = new_id("tgt", 6)
            c.execute(
                "INSERT INTO targets(id, name, base_url, headers, allow_mutating, description, version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (tid, name, base_url, canonical(headers), int(allow_mutating), description, ts, ts),
            )
            self.audit.append(c, ts, actor, "target.created", tid, {
                "name": name, "base_url": base_url, "allow_mutating": allow_mutating,
                "header_names": sorted(headers.keys()),
            })
            self.metrics.inc("refract_targets_created_total")
            payload = {"target": self._target_view(self._target_row(c, tid))}
            self._idem_store(c, idem, 201, payload, ts)
            return 201, payload, False

    def list_targets(self) -> dict[str, Any]:
        rows = self.db.query_all("SELECT * FROM targets ORDER BY name")
        return {"items": [self._target_view(r) for r in rows]}

    def get_target(self, target_id: str) -> dict[str, Any]:
        with self.db.read() as c:
            return {"target": self._target_view(self._target_row(c, target_id))}

    def update_target(self, target_id: str, body: dict[str, Any], actor: str,
                      idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            row = self._target_row(c, target_id)
            changes: dict[str, Any] = {}
            fields: list[str] = []
            if "base_url" in body and body["base_url"] is not None:
                try:
                    base_url = validate_base_url(body["base_url"], self.settings.allowed_target_hosts)
                except ReplayError as exc:
                    raise ApiError(422, exc.kind, exc.message) from exc
                if base_url != row["base_url"]:
                    fields.append("base_url")
                changes["base_url"] = base_url
            if "headers" in body and body["headers"] is not None:
                try:
                    headers = validate_target_headers(body["headers"])
                except ReplayError as exc:
                    raise ApiError(422, exc.kind, exc.message) from exc
                if canonical(headers) != canonical(json.loads(row["headers"])):
                    fields.append("headers")
                changes["headers"] = canonical(headers)
            if "allow_mutating" in body and body["allow_mutating"] is not None:
                if not isinstance(body["allow_mutating"], bool):
                    raise ApiError(422, "invalid_allow_mutating", "allow_mutating 必须是布尔值")
                if bool(body["allow_mutating"]) != bool(row["allow_mutating"]):
                    fields.append("allow_mutating")
                changes["allow_mutating"] = int(body["allow_mutating"])
            if "description" in body and body["description"] is not None:
                description = self._validate_description(body["description"])
                if description != row["description"]:
                    fields.append("description")
                changes["description"] = description
            if not changes:
                raise ApiError(422, "no_fields", "没有提供可更新的字段")
            new_version = int(row["version"]) + 1
            sets = ", ".join(f"{col}=?" for col in list(changes) + ["version", "updated_at"])
            c.execute(
                f"UPDATE targets SET {sets} WHERE id=?",
                tuple(changes.values()) + (new_version, ts, target_id),
            )
            self.audit.append(c, ts, actor, "target.updated", target_id, {
                "fields": fields, "new_version": new_version,
            })
            payload = {"target": self._target_view(self._target_row(c, target_id))}
            self._idem_store(c, idem, 200, payload, ts)
            return 200, payload, False

    def probe_target(self, target_id: str, path: str, actor: str = "api") -> dict[str, Any]:
        try:
            probe_path = validate_case_path(path or "/")
        except ReplayError as exc:
            raise ApiError(422, exc.kind, exc.message) from exc
        with self.db.read() as c:
            snap = self._snapshot(self._target_row(c, target_id))
        ok = True
        status: int | None = None
        elapsed_ms: float | None = None
        error_kind: str | None = None
        message = ""
        try:
            resp = execute_request(snap, {"method": "GET", "path": probe_path, "query": "",
                                          "headers": {}, "body": None},
                                   timeout_ms=min(self.settings.default_timeout_ms, 3000),
                                   max_response_bytes=64 * 1024)
            status = resp.status
            elapsed_ms = resp.elapsed_ms
        except ReplayError as exc:
            ok = False
            error_kind = exc.kind
            message = exc.message
        ts = self.now()
        with self.db.write() as c:
            self.audit.append(c, ts, actor, "target.probed", target_id, {
                "path": probe_path, "ok": ok, "status": status, "error_kind": error_kind,
            })
        return {"target_id": target_id, "path": probe_path, "ok": ok, "status": status,
                "elapsed_ms": elapsed_ms, "error_kind": error_kind, "message": message}

    # ------------------------------------------------------------------
    # 策略（不可变版本）
    # ------------------------------------------------------------------

    def _policy_row(self, c: Any, policy_id: str) -> Any:
        row = c.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
        if row is None:
            raise ApiError(404, "policy_not_found", f"策略不存在: {policy_id}")
        return row

    def _policy_version_row(self, c: Any, policy_id: str, version: int) -> Any:
        self._policy_row(c, policy_id)
        row = c.execute(
            "SELECT * FROM policy_versions WHERE policy_id=? AND version=?",
            (policy_id, int(version)),
        ).fetchone()
        if row is None:
            raise ApiError(404, "policy_version_not_found", f"策略版本不存在: {policy_id}@{version}")
        return row

    @staticmethod
    def _policy_view(row: Any) -> dict[str, Any]:
        return {"id": row["id"], "name": row["name"], "description": row["description"],
                "created_by": row["created_by"], "created_at": row["created_at"]}

    @staticmethod
    def _policy_version_view(row: Any) -> dict[str, Any]:
        return {
            "policy_id": row["policy_id"], "version": row["version"],
            "parent_version": row["parent_version"], "spec": json.loads(row["spec"]),
            "spec_sha": row["spec_sha"], "note": row["note"],
            "created_by": row["created_by"], "created_at": row["created_at"],
        }

    @staticmethod
    def _normalize_or_422(raw_spec: Any) -> dict[str, Any]:
        try:
            return normalize_spec(raw_spec)
        except PolicyError as exc:
            raise ApiError(422, "invalid_policy", str(exc)) from exc

    def create_policy(self, body: dict[str, Any], actor: str,
                      idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            name = self._validate_name(body.get("name"), "策略 name")
            description = self._validate_description(body.get("description"))
            spec = self._normalize_or_422(body.get("spec") or {})
            if c.execute("SELECT 1 FROM policies WHERE name=?", (name,)).fetchone() is not None:
                raise ApiError(409, "policy_name_exists", f"策略名称已存在: {name}")
            pid = new_id("pol", 6)
            spec_sha = sha256_hex(canonical(spec))
            c.execute(
                "INSERT INTO policies(id, name, description, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
                (pid, name, description, actor, ts),
            )
            c.execute(
                "INSERT INTO policy_versions(policy_id, version, parent_version, spec, spec_sha, note, created_by, created_at) "
                "VALUES (?, 1, NULL, ?, ?, 'initial', ?, ?)",
                (pid, canonical(spec), spec_sha, actor, ts),
            )
            self.audit.append(c, ts, actor, "policy.created", pid, {
                "name": name, "version": 1, "spec_sha": spec_sha,
            })
            self.metrics.inc("refract_policies_created_total")
            payload = {
                "policy": {**self._policy_view(self._policy_row(c, pid)), "latest_version": 1},
                "version": self._policy_version_view(self._policy_version_row(c, pid, 1)),
            }
            self._idem_store(c, idem, 201, payload, ts)
            return 201, payload, False

    def add_policy_version(self, policy_id: str, body: dict[str, Any], actor: str,
                           idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            self._policy_row(c, policy_id)
            latest = c.execute(
                "SELECT * FROM policy_versions WHERE policy_id=? ORDER BY version DESC LIMIT 1",
                (policy_id,),
            ).fetchone()
            latest_version = int(latest["version"])
            parent = body.get("parent_version")
            if parent is not None and int(parent) != latest_version:
                raise ApiError(409, "policy_version_conflict",
                               "parent_version 不是当前最新版本，请先读取最新版本",
                               extra={"latest_version": latest_version})
            spec = self._normalize_or_422(body.get("spec"))
            spec_text = canonical(spec)
            if spec_text == latest["spec"]:
                raise ApiError(409, "policy_no_change", "新 spec 与最新版本一致，无需创建新版本")
            note = body.get("note") or ""
            if not isinstance(note, str) or len(note) > 500:
                raise ApiError(422, "invalid_note", "note 必须是不超过 500 字符的字符串")
            new_version = latest_version + 1
            spec_sha = sha256_hex(spec_text)
            c.execute(
                "INSERT INTO policy_versions(policy_id, version, parent_version, spec, spec_sha, note, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (policy_id, new_version, latest_version, spec_text, spec_sha, note, actor, ts),
            )
            self.audit.append(c, ts, actor, "policy.version_created", policy_id, {
                "version": new_version, "parent_version": latest_version,
                "spec_sha": spec_sha, "note": note,
            })
            self.metrics.inc("refract_policy_versions_created_total")
            payload = {"version": self._policy_version_view(self._policy_version_row(c, policy_id, new_version))}
            self._idem_store(c, idem, 201, payload, ts)
            return 201, payload, False

    def list_policies(self) -> dict[str, Any]:
        with self.db.read() as c:
            rows = c.execute(
                "SELECT p.*, v.version AS latest_version, v.spec_sha AS latest_spec_sha, "
                "v.created_at AS latest_created_at "
                "FROM policies p JOIN policy_versions v ON v.policy_id=p.id "
                "AND v.version=(SELECT MAX(version) FROM policy_versions WHERE policy_id=p.id) "
                "ORDER BY p.name"
            ).fetchall()
        return {"items": [{
            "id": r["id"], "name": r["name"], "description": r["description"],
            "latest_version": r["latest_version"], "latest_spec_sha": r["latest_spec_sha"],
            "latest_created_at": r["latest_created_at"], "created_by": r["created_by"],
            "created_at": r["created_at"],
        } for r in rows]}

    def get_policy(self, policy_id: str) -> dict[str, Any]:
        with self.db.read() as c:
            prow = self._policy_row(c, policy_id)
            versions = c.execute(
                "SELECT * FROM policy_versions WHERE policy_id=? ORDER BY version", (policy_id,)
            ).fetchall()
        latest = self._policy_version_view(versions[-1])
        return {
            "policy": {**self._policy_view(prow), "latest_version": latest["version"]},
            "latest": latest,
            "versions": [{
                "version": v["version"], "parent_version": v["parent_version"],
                "spec_sha": v["spec_sha"], "note": v["note"],
                "created_by": v["created_by"], "created_at": v["created_at"],
            } for v in versions],
        }

    def get_policy_version(self, policy_id: str, version: int) -> dict[str, Any]:
        with self.db.read() as c:
            return {"version": self._policy_version_view(self._policy_version_row(c, policy_id, version))}

    def preview_diff(self, body: dict[str, Any]) -> dict[str, Any]:
        with self.db.read() as c:
            prow = self._policy_version_row(c, body["policy_id"], int(body["policy_version"]))
        spec = json.loads(prow["spec"])
        if sha256_hex(canonical(spec)) != prow["spec_sha"]:
            raise ApiError(500, "policy_corrupted", "策略版本内容与摘要不一致")

        def to_input(raw: dict[str, Any]) -> dict[str, Any]:
            headers = {k.lower(): v for k, v in (raw.get("headers") or {}).items()}
            return {
                "status": int(raw["status"]), "headers": headers,
                "content_type": headers.get("content-type", ""),
                "body": (raw.get("body") or "").encode("utf-8"),
            }

        outcome = diff_responses(spec, to_input(body["baseline"]), to_input(body["candidate"]))
        return {"policy_id": body["policy_id"], "policy_version": int(body["policy_version"]),
                "spec_sha": prow["spec_sha"], **outcome}

    # ------------------------------------------------------------------
    # 运行创建与视图
    # ------------------------------------------------------------------

    @staticmethod
    def _run_options(raw: dict[str, Any], settings: Settings) -> dict[str, Any]:
        merged = {
            "timeout_ms": settings.default_timeout_ms, "retries": 0, "rate_limit_rps": 0.0,
            "allow_unsafe_methods": False, "breaker_min_calls": 5, "breaker_error_ratio": 0.8,
        }
        merged.update({k: v for k, v in (raw or {}).items() if v is not None})
        timeout_ms = merged["timeout_ms"]
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not (50 <= timeout_ms <= settings.max_timeout_ms):
            raise ApiError(422, "invalid_options", f"timeout_ms 必须在 50..{settings.max_timeout_ms} 之间")
        retries = merged["retries"]
        if isinstance(retries, bool) or not isinstance(retries, int) or not (0 <= retries <= settings.max_retries):
            raise ApiError(422, "invalid_options", f"retries 必须在 0..{settings.max_retries} 之间")
        rps = merged["rate_limit_rps"]
        if isinstance(rps, bool) or not isinstance(rps, (int, float)) or not (0 <= float(rps) <= 5000):
            raise ApiError(422, "invalid_options", "rate_limit_rps 必须在 0..5000 之间（0 表示不限速）")
        if not isinstance(merged["allow_unsafe_methods"], bool):
            raise ApiError(422, "invalid_options", "allow_unsafe_methods 必须是布尔值")
        min_calls = merged["breaker_min_calls"]
        if isinstance(min_calls, bool) or not isinstance(min_calls, int) or not (1 <= min_calls <= 1000):
            raise ApiError(422, "invalid_options", "breaker_min_calls 必须在 1..1000 之间")
        ratio = merged["breaker_error_ratio"]
        if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not (0 <= float(ratio) <= 1):
            raise ApiError(422, "invalid_options", "breaker_error_ratio 必须在 0..1 之间")
        return {
            "timeout_ms": timeout_ms, "retries": retries, "rate_limit_rps": float(rps),
            "allow_unsafe_methods": merged["allow_unsafe_methods"],
            "breaker_min_calls": min_calls, "breaker_error_ratio": float(ratio),
        }

    @staticmethod
    def _run_gate(raw: dict[str, Any]) -> dict[str, Any]:
        merged = {"max_mismatch_ratio": 0.0, "max_error_ratio": 0.0, "min_coverage": 1.0}
        merged.update({k: v for k, v in (raw or {}).items() if v is not None})
        out: dict[str, Any] = {}
        for key in ("max_mismatch_ratio", "max_error_ratio", "min_coverage"):
            value = merged[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not (0 <= float(value) <= 1):
                raise ApiError(422, "invalid_gate", f"{key} 必须在 0..1 之间")
            out[key] = float(value)
        return out

    def create_run(self, body: dict[str, Any], actor: str,
                   idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            name = body.get("name")
            if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
                raise ApiError(422, "invalid_run_name", "name 必须是 1..120 字符的非空字符串")
            name = name.strip()

            baseline_mode = body.get("baseline_mode") or "recorded"
            if baseline_mode not in ("recorded", "target"):
                raise ApiError(422, "invalid_baseline_mode", "baseline_mode 只能是 recorded 或 target")
            prow = self._policy_version_row(c, body.get("policy_id"), int(body.get("policy_version")))
            policy_spec = json.loads(prow["spec"])
            if sha256_hex(canonical(policy_spec)) != prow["spec_sha"]:
                raise ApiError(500, "policy_corrupted", "策略版本内容与摘要不一致")

            cand_row = self._target_row(c, body.get("candidate_target_id"))
            cand_snap = self._snapshot(cand_row)
            base_snap: dict[str, Any] | None = None
            base_tid: str | None = None
            baseline_target_id = body.get("baseline_target_id")
            if baseline_mode == "target":
                if not baseline_target_id:
                    raise ApiError(422, "baseline_target_required", "baseline_mode=target 时必须提供 baseline_target_id")
                base_row = self._target_row(c, baseline_target_id)
                base_snap = self._snapshot(base_row)
                base_tid = baseline_target_id
            elif baseline_target_id:
                raise ApiError(422, "baseline_target_not_allowed",
                               "baseline_mode=recorded 下不允许指定 baseline_target_id")

            options = self._run_options(body.get("options") or {}, self.settings)
            gate = self._run_gate(body.get("gate") or {})

            case_ids = body.get("case_ids")
            flt = body.get("filter")
            if case_ids is not None and flt is not None:
                raise ApiError(422, "ambiguous_selection", "不能同时提供 case_ids 与 filter")
            selected: list[Any] = []
            dataset_desc: dict[str, Any]
            if case_ids is not None:
                if not isinstance(case_ids, list) or not case_ids:
                    raise ApiError(422, "empty_selection", "case_ids 必须是非空数组")
                seen: list[str] = []
                for cid in case_ids:
                    if not isinstance(cid, str) or not cid:
                        raise ApiError(422, "invalid_selection", "case_ids 必须是字符串数组")
                    if cid not in seen:
                        seen.append(cid)
                if len(seen) > self.settings.max_cases_per_run:
                    raise ApiError(422, "dataset_too_large",
                                   f"数据集超过上限 {self.settings.max_cases_per_run} 条")
                found: dict[str, Any] = {}
                for i in range(0, len(seen), 400):
                    chunk = seen[i:i + 400]
                    marks = ",".join("?" * len(chunk))
                    for r in c.execute(
                        f"SELECT id, case_sha, method FROM cases WHERE id IN ({marks})", tuple(chunk)
                    ).fetchall():
                        found[r["id"]] = r
                missing = [cid for cid in seen if cid not in found]
                if missing:
                    raise ApiError(404, "case_not_found", "部分案例不存在",
                                   extra={"missing": missing[:10], "missing_count": len(missing)})
                selected = [found[cid] for cid in sorted(seen)]
                dataset_desc = {"mode": "case_ids", "requested": len(seen)}
            else:
                f = flt or {}
                limit = f.get("limit", min(500, self.settings.max_cases_per_run))
                if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= self.settings.max_cases_per_run):
                    raise ApiError(422, "invalid_filter", f"limit 必须在 1..{self.settings.max_cases_per_run} 之间")
                clauses: list[str] = []
                params: list[Any] = []
                if f.get("source"):
                    clauses.append("source = ?")
                    params.append(f["source"])
                if f.get("method"):
                    clauses.append("method = ?")
                    params.append(str(f["method"]).upper())
                if f.get("path_prefix"):
                    prefix = str(f["path_prefix"])
                    if not prefix.startswith("/"):
                        raise ApiError(422, "invalid_filter", "path_prefix 必须以 / 开头")
                    clauses.append("path LIKE ? ESCAPE '\\'")
                    params.append(self._like_prefix(prefix))
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                matched = int(c.execute(f"SELECT COUNT(*) AS c FROM cases{where}", tuple(params)).fetchone()["c"])
                selected = c.execute(
                    f"SELECT id, case_sha, method FROM cases{where} ORDER BY source, case_key LIMIT ?",
                    tuple(params) + (limit,),
                ).fetchall()
                if not selected:
                    raise ApiError(422, "empty_selection", "筛选条件下没有匹配的案例")
                dataset_desc = {"mode": "filter", "filter": {k: f[k] for k in ("source", "method", "path_prefix") if f.get(k)},
                                "limit": limit, "matched_count": matched, "selected_count": len(selected)}

            if len(selected) > self.settings.max_cases_per_run:
                raise ApiError(422, "dataset_too_large",
                               f"数据集超过上限 {self.settings.max_cases_per_run} 条")

            unsafe = sorted({r["method"] for r in selected if r["method"] not in SAFE_METHODS})
            if unsafe:
                allowed = (bool(options["allow_unsafe_methods"]) and bool(cand_snap["allow_mutating"])
                           and (baseline_mode != "target" or bool(base_snap and base_snap["allow_mutating"])))
                if not allowed:
                    raise ApiError(422, "unsafe_method_blocked",
                                   "数据集含非安全方法；需同时满足 options.allow_unsafe_methods=true 与目标 allow_mutating=true",
                                   extra={"methods": unsafe})

            manifest_pairs = sorted([[r["id"], r["case_sha"]] for r in selected], key=lambda x: x[0])
            manifest_sha = sha256_hex(canonical(manifest_pairs))
            rid = new_id("run", 6)
            c.execute(
                "INSERT INTO runs(id, name, status, baseline_mode, baseline_target_id, candidate_target_id, "
                "baseline_target_snapshot, candidate_target_snapshot, policy_id, policy_version, policy_spec_sha, "
                "options, gate, dataset_filter, case_count, manifest_sha, created_by, created_at) "
                "VALUES (?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (rid, name, baseline_mode, base_tid, cand_snap["target_id"],
                 canonical(base_snap) if base_snap else None, canonical(cand_snap),
                 body["policy_id"], int(body["policy_version"]), prow["spec_sha"],
                 canonical(options), canonical(gate), canonical(dataset_desc),
                 len(selected), manifest_sha, actor, ts),
            )
            c.executemany(
                "INSERT INTO run_cases(run_id, case_id, case_sha) VALUES (?, ?, ?)",
                [(rid, r["id"], r["case_sha"]) for r in selected],
            )
            c.executemany(
                "INSERT INTO replay_jobs(run_id, case_id, state, attempts, max_attempts, visible_at, "
                "lease_token, created_at, updated_at) VALUES (?, ?, 'queued', 0, ?, ?, 0, ?, ?)",
                [(rid, r["id"], self.settings.job_max_attempts, ts, ts, ts) for r in selected],
            )
            self.audit.append(c, ts, actor, "run.created", rid, {
                "name": name, "case_count": len(selected), "baseline_mode": baseline_mode,
                "candidate_target_id": cand_snap["target_id"],
                "baseline_target_id": base_tid,
                "policy": {"policy_id": body["policy_id"], "version": int(body["policy_version"]),
                           "spec_sha": prow["spec_sha"]},
                "manifest_sha": manifest_sha,
            })
            self.metrics.inc("refract_runs_created_total")
            payload = {"run": self._run_view(c, rid)}
            self._idem_store(c, idem, 202, payload, ts)
            return 202, payload, False

    def _run_row(self, c: Any, run_id: str) -> Any:
        row = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            raise ApiError(404, "run_not_found", f"回放运行不存在: {run_id}")
        return row

    def _run_view(self, c: Any, run_id: str) -> dict[str, Any]:
        row = self._run_row(c, run_id)
        base_snap = json.loads(row["baseline_target_snapshot"]) if row["baseline_target_snapshot"] else None
        cand_snap = json.loads(row["candidate_target_snapshot"])
        latest = c.execute(
            "SELECT * FROM gate_evaluations WHERE run_id=? ORDER BY seq DESC LIMIT 1", (run_id,)
        ).fetchone()
        cl = c.execute(
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(CASE WHEN t.decision IS NULL OR t.decision='open' THEN 1 ELSE 0 END), 0) AS open_count "
            "FROM run_clusters cl LEFT JOIN cluster_triage t ON t.run_id=cl.run_id AND t.fingerprint=cl.fingerprint "
            "WHERE cl.run_id=?", (run_id,),
        ).fetchone()
        return {
            "id": row["id"], "name": row["name"], "status": row["status"],
            "baseline_mode": row["baseline_mode"],
            "baseline_target": self._snapshot_view(base_snap),
            "candidate_target": self._snapshot_view(cand_snap),
            "policy": {"policy_id": row["policy_id"], "version": row["policy_version"],
                       "spec_sha": row["policy_spec_sha"]},
            "options": json.loads(row["options"]),
            "gate": json.loads(row["gate"]),
            "dataset_filter": json.loads(row["dataset_filter"]),
            "case_count": row["case_count"],
            "counts": {
                "completed": row["completed_count"], "matched": row["matched_count"],
                "mismatched": row["mismatched_count"], "error": row["error_count"],
                "skipped": row["skipped_count"],
            },
            "verdict": row["verdict"], "verdict_at": row["verdict_at"],
            "cancel_requested": bool(row["cancel_requested"]),
            "breaker": {"open": bool(row["breaker_open"]), "reason": row["breaker_reason"]},
            "manifest_sha": row["manifest_sha"],
            "clusters": {"total": cl["total"], "open": cl["open_count"]},
            "latest_gate": None if latest is None else {
                "seq": latest["seq"], "verdict": latest["verdict"], "trigger": latest["trigger"],
                "reasons": json.loads(latest["reasons"]), "metrics": json.loads(latest["metrics"]),
                "actor": latest["actor"], "created_at": latest["created_at"],
            },
            "created_by": row["created_by"], "created_at": row["created_at"],
            "started_at": row["started_at"], "finished_at": row["finished_at"],
        }

    def get_run(self, run_id: str) -> dict[str, Any]:
        with self.db.read() as c:
            view = self._run_view(c, run_id)
            history = c.execute(
                "SELECT * FROM gate_evaluations WHERE run_id=? ORDER BY seq", (run_id,)
            ).fetchall()
        view["gate_history"] = [{
            "seq": h["seq"], "verdict": h["verdict"], "trigger": h["trigger"],
            "metrics": json.loads(h["metrics"]), "reasons": json.loads(h["reasons"]),
            "actor": h["actor"], "created_at": h["created_at"],
        } for h in history]
        return view

    def list_runs(self, status: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        with self.db.read() as c:
            if status:
                if status not in ("queued", "running", "completed", "cancelled"):
                    raise ApiError(422, "invalid_status", "status 只能是 queued/running/completed/cancelled")
                total = int(c.execute("SELECT COUNT(*) AS c FROM runs WHERE status=?", (status,)).fetchone()["c"])
                rows = c.execute(
                    "SELECT id FROM runs WHERE status=? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                    (status, int(limit), int(offset)),
                ).fetchall()
            else:
                total = int(c.execute("SELECT COUNT(*) AS c FROM runs").fetchone()["c"])
                rows = c.execute(
                    "SELECT id FROM runs ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                    (int(limit), int(offset)),
                ).fetchall()
            items = [self._run_view(c, r["id"]) for r in rows]
        return {"items": items, "total": total, "limit": int(limit), "offset": int(offset)}

    def list_results(self, run_id: str, status: str | None = None, cluster: str | None = None,
                     limit: int = 50, offset: int = 0) -> dict[str, Any]:
        clauses = ["r.run_id = ?"]
        params: list[Any] = [run_id]
        if status:
            if status not in RESULT_STATUSES:
                raise ApiError(422, "invalid_status", "status 只能是 match/mismatch/error/skipped")
            clauses.append("r.status = ?")
            params.append(status)
        if cluster:
            clauses.append("r.fingerprint = ?")
            params.append(cluster)
        where = " AND ".join(clauses)
        with self.db.read() as c:
            self._run_row(c, run_id)
            total = int(c.execute(f"SELECT COUNT(*) AS c FROM results r WHERE {where}", tuple(params)).fetchone()["c"])
            rows = c.execute(
                f"SELECT r.case_id, r.status, r.error_side, r.error_kind, r.error_message, "
                f"r.baseline_status, r.candidate_status, r.baseline_ms, r.candidate_ms, r.diff_count, "
                f"r.truncated, r.fingerprint, r.created_at, cs.source, cs.case_key, cs.method, cs.path, cs.query, "
                f"t.decision AS triage_decision, t.reason AS triage_reason "
                f"FROM results r LEFT JOIN cases cs ON cs.id = r.case_id "
                f"LEFT JOIN cluster_triage t ON t.run_id = r.run_id AND t.fingerprint = r.fingerprint "
                f"WHERE {where} ORDER BY r.case_id LIMIT ? OFFSET ?",
                tuple(params) + (int(limit), int(offset)),
            ).fetchall()
        items = [{
            "case_id": r["case_id"], "source": r["source"], "case_key": r["case_key"],
            "method": r["method"], "path": r["path"], "query": r["query"],
            "status": r["status"], "error_side": r["error_side"], "error_kind": r["error_kind"],
            "error_message": r["error_message"], "baseline_status": r["baseline_status"],
            "candidate_status": r["candidate_status"], "baseline_ms": r["baseline_ms"],
            "candidate_ms": r["candidate_ms"], "diff_count": r["diff_count"],
            "truncated": bool(r["truncated"]), "fingerprint": r["fingerprint"],
            "triage_decision": r["triage_decision"] or ("open" if r["fingerprint"] else None),
            "triage_reason": r["triage_reason"], "created_at": r["created_at"],
        } for r in rows]
        return {"items": items, "total": total, "limit": int(limit), "offset": int(offset)}

    def get_result(self, run_id: str, case_id: str) -> dict[str, Any]:
        with self.db.read() as c:
            self._run_row(c, run_id)
            row = c.execute(
                "SELECT r.*, cs.source, cs.case_key, cs.method, cs.path, cs.query, cs.recorded_at, "
                "cs.request_headers, cs.request_body_sha, cs.baseline_headers, cs.baseline_body_sha "
                "FROM results r LEFT JOIN cases cs ON cs.id = r.case_id "
                "WHERE r.run_id=? AND r.case_id=?",
                (run_id, case_id),
            ).fetchone()
            if row is None:
                raise ApiError(404, "result_not_found", f"结果不存在: {run_id}/{case_id}")
            try:
                diffs = json.loads(row["diffs"])
            except (ValueError, TypeError):
                diffs = []
            cluster = None
            if row["fingerprint"]:
                crow = c.execute(
                    "SELECT cl.*, t.decision, t.reason, t.actor, t.updated_at AS triaged_at "
                    "FROM run_clusters cl LEFT JOIN cluster_triage t "
                    "ON t.run_id=cl.run_id AND t.fingerprint=cl.fingerprint "
                    "WHERE cl.run_id=? AND cl.fingerprint=?",
                    (run_id, row["fingerprint"]),
                ).fetchone()
                if crow is not None:
                    cluster = {
                        "fingerprint": crow["fingerprint"], "kinds": json.loads(crow["kinds"]),
                        "patterns": json.loads(crow["patterns"]), "paths": json.loads(crow["paths"]),
                        "case_count": crow["case_count"], "sample_cases": json.loads(crow["sample_cases"]),
                        "triage": {
                            "decision": crow["decision"] or "open",
                            "reason": crow["reason"] or "", "actor": crow["actor"],
                            "updated_at": crow["triaged_at"],
                        },
                    }
            case_info = None
            if row["source"] is not None:
                req_prev, req_trunc = self._preview_blob(self._blob_get(c, row["request_body_sha"]), 2000)
                base_prev, base_trunc = self._preview_blob(self._blob_get(c, row["baseline_body_sha"]), 2000)
                case_info = {
                    "id": case_id, "source": row["source"], "case_key": row["case_key"],
                    "method": row["method"], "path": row["path"], "query": row["query"],
                    "recorded_at": row["recorded_at"],
                    "request_headers": json.loads(row["request_headers"]),
                    "baseline_headers": json.loads(row["baseline_headers"]),
                    "request_body_preview": req_prev, "request_body_truncated": req_trunc,
                    "baseline_body_preview": base_prev, "baseline_body_truncated": base_trunc,
                }
        has_error = row["error_kind"] is not None and row["status"] in ("error", "skipped")
        return {
            "run_id": run_id, "case_id": case_id, "status": row["status"],
            "error": ({"side": row["error_side"], "kind": row["error_kind"],
                       "message": row["error_message"]} if has_error else None),
            "baseline_status": row["baseline_status"], "candidate_status": row["candidate_status"],
            "baseline_ms": row["baseline_ms"], "candidate_ms": row["candidate_ms"],
            "baseline_sha": row["baseline_sha"], "candidate_sha": row["candidate_sha"],
            "diff_count": row["diff_count"], "truncated": bool(row["truncated"]),
            "fingerprint": row["fingerprint"], "diffs": diffs,
            "cluster": cluster, "case": case_info, "created_at": row["created_at"],
        }

    def list_clusters(self, run_id: str) -> dict[str, Any]:
        with self.db.read() as c:
            self._run_row(c, run_id)
            rows = c.execute(
                "SELECT cl.*, t.decision, t.reason, t.actor, t.updated_at AS triaged_at "
                "FROM run_clusters cl LEFT JOIN cluster_triage t "
                "ON t.run_id=cl.run_id AND t.fingerprint=cl.fingerprint "
                "WHERE cl.run_id=? ORDER BY cl.case_count DESC, cl.fingerprint",
                (run_id,),
            ).fetchall()
        items = [{
            "run_id": run_id, "fingerprint": r["fingerprint"],
            "kinds": json.loads(r["kinds"]), "patterns": json.loads(r["patterns"]),
            "paths": json.loads(r["paths"]), "case_count": r["case_count"],
            "sample_cases": json.loads(r["sample_cases"]), "updated_at": r["updated_at"],
            "triage": {"decision": r["decision"] or "open", "reason": r["reason"] or "",
                       "actor": r["actor"], "updated_at": r["triaged_at"]},
        } for r in rows]
        return {"run_id": run_id, "items": items, "total": len(items)}

    # ------------------------------------------------------------------
    # 人工判定 / 策略提升 / 门禁
    # ------------------------------------------------------------------

    def _promote_paths(self, c: Any, run: Any, cluster: Any, actor: str, ts: float) -> dict[str, Any] | None:
        paths = [p for p in json.loads(cluster["paths"]) if p.startswith("$.") or p.startswith("$[")]
        if not paths:
            raise ApiError(409, "no_promotable_paths",
                           "该聚类只包含状态码/响应头/整段文本差异，无法自动生成 JSON 忽略路径")
        latest = c.execute(
            "SELECT * FROM policy_versions WHERE policy_id=? ORDER BY version DESC LIMIT 1",
            (run["policy_id"],),
        ).fetchone()
        spec = json.loads(latest["spec"])
        existing = list(spec["body"]["ignore_paths"])
        added = sorted(p for p in set(paths) if p not in existing)
        if not added:
            raise ApiError(409, "policy_no_change", "聚类中的忽略路径已在最新策略版本中")
        merged = sorted(set(existing) | set(added))
        if len(merged) > 100:
            raise ApiError(409, "ignore_paths_limit", "合并后的忽略路径超过 100 条上限，请人工整理策略")
        spec["body"]["ignore_paths"] = merged
        norm = self._normalize_or_422(spec)
        spec_text = canonical(norm)
        spec_sha = sha256_hex(spec_text)
        new_version = int(latest["version"]) + 1
        note = f"promoted from run {run['id']} cluster {cluster['fingerprint']}"
        c.execute(
            "INSERT INTO policy_versions(policy_id, version, parent_version, spec, spec_sha, note, created_by, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run["policy_id"], new_version, latest["version"], spec_text, spec_sha, note, actor, ts),
        )
        self.audit.append(c, ts, actor, "policy.version_created", run["policy_id"], {
            "version": new_version, "parent_version": latest["version"], "spec_sha": spec_sha,
            "note": note, "added_ignore_paths": added,
        })
        self.metrics.inc("refract_policy_versions_created_total")
        return {"policy_id": run["policy_id"], "version": new_version, "added_ignore_paths": added}

    def triage_cluster(self, run_id: str, fingerprint: str, body: dict[str, Any], actor: str,
                       idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        decision = body.get("decision")
        if decision not in DECISIONS:
            raise ApiError(422, "invalid_decision", "decision 只能是 open/expected/noise/bug")
        reason = body.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 500:
            raise ApiError(422, "reason_required", "reason 必须是 1..500 字符的非空字符串")
        reason = reason.strip()
        promote = body.get("promote_to_policy", False)
        if not isinstance(promote, bool):
            raise ApiError(422, "invalid_promote", "promote_to_policy 必须是布尔值")
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            run = self._run_row(c, run_id)
            cluster = c.execute(
                "SELECT * FROM run_clusters WHERE run_id=? AND fingerprint=?", (run_id, fingerprint)
            ).fetchone()
            if cluster is None:
                raise ApiError(404, "cluster_not_found", f"聚类不存在: {fingerprint}")
            prev = c.execute(
                "SELECT decision FROM cluster_triage WHERE run_id=? AND fingerprint=?",
                (run_id, fingerprint),
            ).fetchone()
            c.execute(
                "INSERT INTO cluster_triage(run_id, fingerprint, decision, reason, actor, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(run_id, fingerprint) DO UPDATE SET "
                "decision=excluded.decision, reason=excluded.reason, actor=excluded.actor, updated_at=excluded.updated_at",
                (run_id, fingerprint, decision, reason, actor, ts),
            )
            self.audit.append(c, ts, actor, "cluster.triaged", f"{run_id}/{fingerprint}", {
                "decision": decision, "previous": prev["decision"] if prev else "open",
                "reason": reason, "case_count": cluster["case_count"],
            })
            promoted = None
            if promote:
                promoted = self._promote_paths(c, run, cluster, actor, ts)
            payload = {
                "run_id": run_id, "fingerprint": fingerprint,
                "triage": {"decision": decision, "reason": reason, "actor": actor, "updated_at": ts},
                "promoted": promoted,
            }
            self._idem_store(c, idem, 200, payload, ts)
            return 200, payload, False

    def _compute_gate(self, c: Any, run: Any) -> dict[str, Any]:
        row = c.execute(
            "SELECT COUNT(*) AS total, COALESCE(SUM(status='match'),0) AS matched, "
            "COALESCE(SUM(status='mismatch'),0) AS mismatched, COALESCE(SUM(status='error'),0) AS errors, "
            "COALESCE(SUM(status='skipped'),0) AS skipped FROM results WHERE run_id=?",
            (run["id"],),
        ).fetchone()
        total = int(row["total"])
        matched = int(row["matched"])
        mismatched = int(row["mismatched"])
        errors = int(row["errors"])
        skipped = int(row["skipped"])
        executed = total - skipped
        suppressed = int(c.execute(
            "SELECT COUNT(*) AS c FROM results r JOIN cluster_triage t "
            "ON t.run_id=r.run_id AND t.fingerprint=r.fingerprint "
            "WHERE r.run_id=? AND r.status='mismatch' AND t.decision IN ('expected','noise')",
            (run["id"],),
        ).fetchone()["c"])
        effective_mismatch = mismatched - suppressed
        coverage = (executed / total) if total else 0.0
        mismatch_ratio = (effective_mismatch / executed) if executed else 0.0
        raw_mismatch_ratio = (mismatched / executed) if executed else 0.0
        error_ratio = (errors / executed) if executed else 0.0
        gate = json.loads(run["gate"])
        metrics = {
            "total": total, "executed": executed, "matched": matched, "mismatched": mismatched,
            "suppressed": suppressed, "effective_mismatch": effective_mismatch,
            "errors": errors, "skipped": skipped,
            "coverage": round(coverage, 6), "mismatch_ratio": round(mismatch_ratio, 6),
            "raw_mismatch_ratio": round(raw_mismatch_ratio, 6), "error_ratio": round(error_ratio, 6),
            "gate": gate,
        }
        eps = 1e-12
        reasons: list[dict[str, Any]] = []
        if run["status"] == "cancelled":
            verdict = "inconclusive"
            reasons.append({"code": "run_cancelled", "message": "回放被取消，结果不完整"})
        elif total == 0:
            verdict = "inconclusive"
            reasons.append({"code": "no_results", "message": "没有任何结果"})
        else:
            fail_reasons: list[dict[str, Any]] = []
            if error_ratio > gate["max_error_ratio"] + eps:
                fail_reasons.append({"code": "error_ratio_exceeded", "actual": round(error_ratio, 6),
                                     "threshold": gate["max_error_ratio"]})
            if mismatch_ratio > gate["max_mismatch_ratio"] + eps:
                fail_reasons.append({"code": "mismatch_ratio_exceeded", "actual": round(mismatch_ratio, 6),
                                     "threshold": gate["max_mismatch_ratio"]})
            block_reasons: list[dict[str, Any]] = []
            if coverage < gate["min_coverage"] - eps:
                block_reasons.append({"code": "coverage_below_minimum", "actual": round(coverage, 6),
                                      "threshold": gate["min_coverage"]})
            if run["breaker_open"]:
                block_reasons.append({"code": "candidate_circuit_open",
                                      "message": run["breaker_reason"] or "候选目标熔断打开"})
            if fail_reasons:
                verdict = "fail"
                reasons.extend(fail_reasons)
            elif block_reasons:
                verdict = "inconclusive"
                reasons.extend(block_reasons)
            else:
                verdict = "pass"
        return {"verdict": verdict, "reasons": reasons, "metrics": metrics}

    def _append_gate(self, c: Any, run_id: str, trigger: str, actor: str, ts: float) -> dict[str, Any]:
        run = self._run_row(c, run_id)
        result = self._compute_gate(c, run)
        seq = int(c.execute(
            "SELECT COALESCE(MAX(seq), 0) AS s FROM gate_evaluations WHERE run_id=?", (run_id,)
        ).fetchone()["s"]) + 1
        c.execute(
            "INSERT INTO gate_evaluations(run_id, seq, verdict, trigger, metrics, reasons, actor, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, seq, result["verdict"], trigger,
             json.dumps(result["metrics"], ensure_ascii=False),
             json.dumps(result["reasons"], ensure_ascii=False), actor, ts),
        )
        c.execute("UPDATE runs SET verdict=?, verdict_at=? WHERE id=?", (result["verdict"], ts, run_id))
        self.metrics.inc("refract_gate_verdicts_total", {"verdict": result["verdict"]})
        return {"seq": seq, "verdict": result["verdict"], "trigger": trigger,
                "metrics": result["metrics"], "reasons": result["reasons"],
                "actor": actor, "created_at": ts}

    def evaluate_gate(self, run_id: str, actor: str,
                      idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            run = self._run_row(c, run_id)
            if run["status"] not in RUN_FINISHED:
                raise ApiError(409, "run_not_finished", "运行尚未结束，不能追加门禁评估",
                               extra={"status": run["status"]})
            ev = self._append_gate(c, run_id, "manual", actor, ts)
            self.audit.append(c, ts, actor, "gate.evaluated", run_id, {
                "seq": ev["seq"], "verdict": ev["verdict"],
                "reasons": [r["code"] for r in ev["reasons"]],
            })
            self.metrics.inc("refract_gate_evaluations_total")
            payload = {"run_id": run_id, "verdict": ev["verdict"], "evaluation": ev}
            self._idem_store(c, idem, 200, payload, ts)
            return 200, payload, False

    def cancel_run(self, run_id: str, actor: str,
                   idem: dict[str, Any] | None = None) -> tuple[int, dict[str, Any], bool]:
        ts = self.now()
        with self.db.write() as c:
            replayed = self._idem_lookup(c, idem)
            if replayed is not None:
                return replayed
            run = self._run_row(c, run_id)
            if run["status"] in RUN_FINISHED:
                raise ApiError(409, "run_already_finished", "运行已结束，无法取消",
                               extra={"status": run["status"]})
            c.execute("UPDATE runs SET cancel_requested=1 WHERE id=?", (run_id,))
            queued = c.execute(
                "SELECT case_id FROM replay_jobs WHERE run_id=? AND state='queued'", (run_id,)
            ).fetchall()
            for q in queued:
                c.execute(
                    "INSERT OR IGNORE INTO results(run_id, case_id, status, error_kind, error_message, created_at) "
                    "VALUES (?, ?, 'skipped', 'cancelled', '运行被取消', ?)",
                    (run_id, q["case_id"], ts),
                )
            c.execute(
                "UPDATE replay_jobs SET state='cancelled', error_kind='cancelled', updated_at=? "
                "WHERE run_id=? AND state='queued'", (ts, run_id),
            )
            self.audit.append(c, ts, actor, "run.cancel_requested", run_id, {
                "queued_cancelled": len(queued),
            })
            self._recount(c, run_id)
            self._finalize_if_done(c, run_id, ts, actor=actor)
            payload = {"run": self._run_view(c, run_id)}
            self._idem_store(c, idem, 200, payload, ts)
            return 200, payload, False

    # ------------------------------------------------------------------
    # 回放作业队列（租约 + 围栏 + 熔断）
    # ------------------------------------------------------------------

    @staticmethod
    def _recount(c: Any, run_id: str) -> None:
        row = c.execute(
            "SELECT COUNT(*) AS total, COALESCE(SUM(status='match'),0) AS matched, "
            "COALESCE(SUM(status='mismatch'),0) AS mismatched, COALESCE(SUM(status='error'),0) AS errors, "
            "COALESCE(SUM(status='skipped'),0) AS skipped FROM results WHERE run_id=?",
            (run_id,),
        ).fetchone()
        c.execute(
            "UPDATE runs SET completed_count=?, matched_count=?, mismatched_count=?, error_count=?, skipped_count=? "
            "WHERE id=?",
            (int(row["total"]), int(row["matched"]), int(row["mismatched"]),
             int(row["errors"]), int(row["skipped"]), run_id),
        )

    def _finalize_if_done(self, c: Any, run_id: str, ts: float, actor: str = "system") -> str | None:
        pending = int(c.execute(
            "SELECT COUNT(*) AS n FROM replay_jobs WHERE run_id=? AND state IN ('queued','leased')",
            (run_id,),
        ).fetchone()["n"])
        if pending:
            return None
        run = self._run_row(c, run_id)
        if run["status"] in RUN_FINISHED:
            return None
        final = "cancelled" if run["cancel_requested"] else "completed"
        self._recount(c, run_id)
        c.execute("UPDATE runs SET status=?, finished_at=? WHERE id=?", (final, ts, run_id))
        ev = self._append_gate(c, run_id, "auto", actor, ts)
        self.audit.append(c, ts, actor,
                          "run.cancelled" if final == "cancelled" else "run.completed", run_id, {
                              "verdict": ev["verdict"],
                              "reasons": [r["code"] for r in ev["reasons"]],
                              "case_count": run["case_count"],
                          })
        self._forget_run_rate(run_id)
        return final

    def _claim_job(self, owner: str) -> dict[str, Any] | None:
        ts = self.now()
        with self.db.write() as c:
            row = c.execute(
                "SELECT j.id AS job_id, j.run_id, j.case_id, j.lease_token AS old_token, j.attempts "
                "FROM replay_jobs j JOIN runs r ON r.id=j.run_id "
                "WHERE j.state='queued' AND j.visible_at<=? AND r.cancel_requested=0 AND r.breaker_open=0 "
                "AND r.status IN ('queued','running') ORDER BY j.run_id, j.case_id LIMIT 1",
                (ts,),
            ).fetchone()
            if row is None:
                return None
            new_token = int(row["old_token"]) + 1
            cur = c.execute(
                "UPDATE replay_jobs SET state='leased', lease_owner=?, lease_token=?, lease_until=?, "
                "attempts=attempts+1, updated_at=? WHERE id=? AND state='queued'",
                (owner, new_token, ts + self.settings.lease_seconds, ts, row["job_id"]),
            )
            if cur.rowcount != 1:
                return None
            run = self._run_row(c, row["run_id"])
            if run["status"] == "queued":
                c.execute("UPDATE runs SET status='running', started_at=COALESCE(started_at, ?) WHERE id=?",
                          (ts, run["id"]))
            case = c.execute("SELECT * FROM cases WHERE id=?", (row["case_id"],)).fetchone()
            manifest = c.execute(
                "SELECT case_sha FROM run_cases WHERE run_id=? AND case_id=?",
                (run["id"], row["case_id"]),
            ).fetchone()
            pv = c.execute(
                "SELECT spec, spec_sha FROM policy_versions WHERE policy_id=? AND version=?",
                (run["policy_id"], run["policy_version"]),
            ).fetchone()
            case_bundle = None
            if case is not None:
                case_bundle = {
                    "id": case["id"], "case_sha": case["case_sha"], "method": case["method"],
                    "path": case["path"], "query": case["query"],
                    "request_headers": json.loads(case["request_headers"]),
                    "request_body": self._blob_get(c, case["request_body_sha"]),
                    "baseline_status": case["baseline_status"],
                    "baseline_headers": json.loads(case["baseline_headers"]),
                    "baseline_content_type": case["baseline_content_type"],
                    "baseline_body": self._blob_get(c, case["baseline_body_sha"]),
                }
            return {
                "job_id": row["job_id"], "run_id": run["id"], "case_id": row["case_id"],
                "lease_token": new_token, "owner": owner, "attempts": int(row["attempts"]) + 1,
                "manifest_case_sha": manifest["case_sha"] if manifest is not None else None,
                "case": case_bundle,
                "policy": {"spec": pv["spec"], "spec_sha": pv["spec_sha"]} if pv is not None else None,
                "run": {
                    "id": run["id"], "baseline_mode": run["baseline_mode"],
                    "baseline_target_snapshot": (json.loads(run["baseline_target_snapshot"])
                                                 if run["baseline_target_snapshot"] else None),
                    "candidate_target_snapshot": json.loads(run["candidate_target_snapshot"]),
                    "options": json.loads(run["options"]), "gate": json.loads(run["gate"]),
                    "case_count": run["case_count"], "policy_id": run["policy_id"],
                    "policy_version": run["policy_version"], "policy_spec_sha": run["policy_spec_sha"],
                },
            }

    def _execute_with_retries(self, snapshot: dict[str, Any], request: dict[str, Any],
                              timeout_ms: int, retries: int, max_bytes: int) -> Any:
        last: ReplayError | None = None
        for attempt in range(retries + 1):
            try:
                self.metrics.inc("refract_outbound_requests_total")
                return execute_request(snapshot, request, timeout_ms=timeout_ms, max_response_bytes=max_bytes)
            except ReplayError as exc:
                last = exc
                self.metrics.inc("refract_outbound_errors_total", {"kind": exc.kind})
                if exc.kind in ("invalid_target_url", "target_host_not_allowed", "invalid_case_path"):
                    raise
                if attempt >= retries:
                    raise
                time.sleep(min(0.2, 0.02 * (2 ** attempt)))
        assert last is not None
        raise last

    def _execute_job(self, job: dict[str, Any]) -> dict[str, Any]:
        run = job["run"]
        options = run["options"]
        case = job["case"]
        if case is None:
            return _skipped("case_missing", "案例不存在")
        req_body = case["request_body"] or b""
        base_body_raw = case["baseline_body"] or b""
        recomputed = sha256_hex(canonical({
            "method": case["method"], "path": case["path"], "query": case["query"],
            "request_headers": case["request_headers"],
            "request_body_sha": sha256_bytes(req_body) if req_body else None,
            "baseline_status": int(case["baseline_status"]),
            "baseline_headers": case["baseline_headers"],
            "baseline_body_sha": sha256_bytes(base_body_raw) if base_body_raw else None,
        }))
        if (job["manifest_case_sha"] is None or case["case_sha"] != job["manifest_case_sha"]
                or recomputed != job["manifest_case_sha"]):
            return _skipped("case_tampered", "案例内容与运行清单不一致")
        if job["policy"] is None:
            return _skipped("policy_missing", "策略版本不存在")
        try:
            spec = json.loads(job["policy"]["spec"])
        except (ValueError, TypeError):
            return _skipped("policy_invalid", "策略快照无法解析")
        if (job["policy"]["spec_sha"] != run["policy_spec_sha"]
                or sha256_hex(canonical(spec)) != run["policy_spec_sha"]):
            return _skipped("policy_tampered", "策略快照校验失败")
        try:
            compiled = self._compiled_policy(spec, run["policy_spec_sha"])
        except PolicyError as exc:
            return _skipped("policy_invalid", str(exc))

        method = case["method"]
        baseline_snap = run["baseline_target_snapshot"]
        candidate_snap = run["candidate_target_snapshot"]
        if method not in SAFE_METHODS:
            allowed = (bool(options.get("allow_unsafe_methods"))
                       and bool(candidate_snap.get("allow_mutating"))
                       and (run["baseline_mode"] != "target"
                            or bool((baseline_snap or {}).get("allow_mutating"))))
            if not allowed:
                return _skipped("unsafe_method", f"方法 {method} 被安全策略拦截")

        request = {
            "method": method, "path": case["path"], "query": case["query"],
            "headers": case["request_headers"], "body": case["request_body"],
        }
        timeout_ms = int(options["timeout_ms"])
        retries = int(options["retries"])
        max_bytes = self.settings.max_response_bytes

        baseline_ms: float | None = None
        baseline_sha: str | None = None
        if run["baseline_mode"] == "recorded":
            base_body = case["baseline_body"] or b""
            baseline_input = {
                "status": int(case["baseline_status"]),
                "headers": case["baseline_headers"],
                "content_type": case["baseline_content_type"],
                "body": base_body,
            }
            baseline_sha = sha256_bytes(base_body)
        else:
            assert baseline_snap is not None
            try:
                base_resp = self._execute_with_retries(baseline_snap, request, timeout_ms, retries, max_bytes)
            except ReplayError as exc:
                return _error_result("baseline", exc.kind, exc.message)
            baseline_ms = base_resp.elapsed_ms
            base_body = redact_body(base_resp.body, base_resp.content_type)
            baseline_sha = sha256_bytes(base_body)
            baseline_input = {
                "status": base_resp.status, "headers": base_resp.headers,
                "content_type": base_resp.content_type, "body": base_body,
            }

        try:
            cand_resp = self._execute_with_retries(candidate_snap, request, timeout_ms, retries, max_bytes)
        except ReplayError as exc:
            return _error_result("candidate", exc.kind, exc.message,
                                 baseline_status=baseline_input["status"],
                                 baseline_ms=baseline_ms, baseline_sha=baseline_sha)
        cand_body = redact_body(cand_resp.body, cand_resp.content_type)
        cand_sha = sha256_bytes(cand_body)
        candidate_input = {
            "status": cand_resp.status, "headers": cand_resp.headers,
            "content_type": cand_resp.content_type, "body": cand_body,
        }
        outcome = diff_responses(compiled.spec, baseline_input, candidate_input)
        status = "match" if outcome["diff_count"] == 0 else "mismatch"
        return {
            "status": status, "error_side": None, "error_kind": None, "error_message": None,
            "baseline_status": baseline_input["status"], "candidate_status": cand_resp.status,
            "baseline_ms": baseline_ms, "candidate_ms": cand_resp.elapsed_ms,
            "diff_count": outcome["diff_count"], "truncated": outcome["truncated"],
            "diffs": outcome["diffs"], "fingerprint": outcome["fingerprint"],
            "baseline_sha": baseline_sha, "candidate_sha": cand_sha,
            "kinds": outcome["kinds"], "patterns": outcome["patterns"],
            "paths": outcome["promotable_paths"],
        }

    @staticmethod
    def _upsert_cluster(c: Any, run_id: str, res: dict[str, Any], case_id: str, ts: float) -> None:
        fp = res["fingerprint"]
        row = c.execute(
            "SELECT * FROM run_clusters WHERE run_id=? AND fingerprint=?", (run_id, fp)
        ).fetchone()
        kinds = canonical(res.get("kinds") or [])
        patterns = canonical(res.get("patterns") or [])
        paths = canonical(res.get("paths") or [])
        if row is None:
            c.execute(
                "INSERT INTO run_clusters(run_id, fingerprint, kinds, patterns, paths, case_count, sample_cases, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
                (run_id, fp, kinds, patterns, paths, canonical([case_id]), ts),
            )
        else:
            samples = json.loads(row["sample_cases"])
            if case_id not in samples and len(samples) < 5:
                samples.append(case_id)
            c.execute(
                "UPDATE run_clusters SET case_count=case_count+1, kinds=?, patterns=?, paths=?, "
                "sample_cases=?, updated_at=? WHERE run_id=? AND fingerprint=?",
                (kinds, patterns, paths, canonical(samples), ts, run_id, fp),
            )

    def _maybe_open_breaker(self, c: Any, run: Any, run_id: str, ts: float) -> None:
        opts = json.loads(run["options"])
        min_calls = int(opts["breaker_min_calls"])
        ratio = float(opts["breaker_error_ratio"])
        row = c.execute(
            "SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status='error' AND error_side IN ('candidate','both') "
            "THEN 1 ELSE 0 END), 0) AS cerr FROM results WHERE run_id=?", (run_id,),
        ).fetchone()
        total = int(row["total"])
        cerr = int(row["cerr"])
        if total < min_calls or cerr / total < ratio:
            return
        reason = f"候选目标错误率 {cerr}/{total} 达到熔断阈值 {ratio}"
        c.execute("UPDATE runs SET breaker_open=1, breaker_reason=? WHERE id=?", (reason, run_id))
        queued = c.execute(
            "SELECT case_id FROM replay_jobs WHERE run_id=? AND state='queued'", (run_id,)
        ).fetchall()
        for q in queued:
            c.execute(
                "INSERT OR IGNORE INTO results(run_id, case_id, status, error_kind, error_message, created_at) "
                "VALUES (?, ?, 'skipped', 'breaker_open', '候选目标熔断打开，剩余案例跳过', ?)",
                (run_id, q["case_id"], ts),
            )
        c.execute(
            "UPDATE replay_jobs SET state='done', error_kind='breaker_open', updated_at=? "
            "WHERE run_id=? AND state='queued'", (ts, run_id),
        )
        self.audit.append(c, ts, "worker", "run.breaker_opened", run_id, {
            "errors": cerr, "executed_so_far": total, "skipped_cases": len(queued),
            "threshold": ratio,
        })
        self.metrics.inc("refract_run_breakers_opened_total")

    def _complete_job(self, job: dict[str, Any], result: dict[str, Any]) -> str | None:
        ts = self.now()
        with self.db.write() as c:
            j = c.execute("SELECT * FROM replay_jobs WHERE id=?", (job["job_id"],)).fetchone()
            if (j is None or j["state"] != "leased" or j["lease_owner"] != job["owner"]
                    or int(j["lease_token"]) != int(job["lease_token"])):
                self.metrics.inc("refract_job_lease_lost_total")
                return None
            run = self._run_row(c, job["run_id"])
            res = dict(result)
            if run["cancel_requested"]:
                res = _skipped("cancelled", "运行已取消")
            c.execute(
                "INSERT OR IGNORE INTO results(run_id, case_id, status, error_side, error_kind, error_message, "
                "baseline_status, candidate_status, baseline_ms, candidate_ms, diff_count, truncated, diffs, "
                "fingerprint, baseline_sha, candidate_sha, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (job["run_id"], job["case_id"], res["status"], res.get("error_side"), res.get("error_kind"),
                 res.get("error_message"), res.get("baseline_status"), res.get("candidate_status"),
                 res.get("baseline_ms"), res.get("candidate_ms"), int(res.get("diff_count") or 0),
                 int(bool(res.get("truncated"))), json.dumps(res.get("diffs") or [], ensure_ascii=False),
                 res.get("fingerprint"), res.get("baseline_sha"), res.get("candidate_sha"), ts),
            )
            error_kind = res.get("error_kind") if res["status"] in ("skipped", "error") else None
            c.execute(
                "UPDATE replay_jobs SET state='done', lease_owner=NULL, lease_until=NULL, error_kind=?, updated_at=? "
                "WHERE id=?", (error_kind, ts, job["job_id"]),
            )
            if res["status"] == "mismatch" and res.get("fingerprint"):
                self._upsert_cluster(c, job["run_id"], res, job["case_id"], ts)
            if res["status"] == "error":
                self.metrics.inc("refract_job_errors_total",
                                 {"side": res.get("error_side") or "unknown", "kind": res.get("error_kind") or "unknown"})
            if not run["cancel_requested"] and not run["breaker_open"]:
                self._maybe_open_breaker(c, run, job["run_id"], ts)
            self._recount(c, job["run_id"])
            self._finalize_if_done(c, job["run_id"], ts, actor="worker")
            self.metrics.inc("refract_jobs_processed_total", {"status": res["status"]})
            return res["status"]

    def _acquire_rate(self, run_id: str, rps: float) -> None:
        while True:
            with self._rate_lock:
                bucket = self._rate_buckets.get(run_id)
                now = time.monotonic()
                if bucket is None:
                    bucket = {"tokens": 1.0, "last": now}
                    self._rate_buckets[run_id] = bucket
                elapsed = max(0.0, now - bucket["last"])
                bucket["tokens"] = min(1.0, bucket["tokens"] + elapsed * rps)
                bucket["last"] = now
                if bucket["tokens"] >= 1.0:
                    bucket["tokens"] -= 1.0
                    return
                wait = (1.0 - bucket["tokens"]) / rps
            time.sleep(min(max(wait, 0.001), 0.25))

    def reap_expired(self) -> int:
        ts = self.now()
        with self.db.read() as c:
            if c.execute(
                "SELECT 1 FROM replay_jobs WHERE state='leased' AND lease_until<=? LIMIT 1", (ts,)
            ).fetchone() is None:
                return 0
        with self.db.write() as c:
            rows = c.execute(
                "SELECT j.id, j.run_id, j.case_id, j.attempts, j.max_attempts, r.cancel_requested "
                "FROM replay_jobs j JOIN runs r ON r.id=j.run_id "
                "WHERE j.state='leased' AND j.lease_until<=? LIMIT 100", (ts,),
            ).fetchall()
            affected: set[str] = set()
            for row in rows:
                if int(row["attempts"]) >= int(row["max_attempts"]) or row["cancel_requested"]:
                    kind = "cancelled" if row["cancel_requested"] else "worker_lease_expired"
                    c.execute(
                        "INSERT OR IGNORE INTO results(run_id, case_id, status, error_kind, error_message, created_at) "
                        "VALUES (?, ?, 'skipped', ?, '作业租约过期且已达重试上限或运行已取消', ?)",
                        (row["run_id"], row["case_id"], kind, ts),
                    )
                    c.execute(
                        "UPDATE replay_jobs SET state='dead', lease_owner=NULL, lease_until=NULL, "
                        "error_kind=?, updated_at=? WHERE id=?", (kind, ts, row["id"]),
                    )
                else:
                    c.execute(
                        "UPDATE replay_jobs SET state='queued', lease_owner=NULL, lease_until=NULL, "
                        "visible_at=?, error_kind='lease_expired', updated_at=? WHERE id=?",
                        (ts + 0.5, ts, row["id"]),
                    )
                affected.add(row["run_id"])
                self.metrics.inc("refract_job_lease_reclaims_total")
            for rid in affected:
                self._recount(c, rid)
                self._finalize_if_done(c, rid, ts, actor="sweeper")
            return len(rows)

    def process_one(self, owner: str = "worker") -> bool:
        self.reap_expired()
        try:
            job = self._claim_job(owner)
        except Exception:
            log.exception("refract claim failed")
            return False
        if job is None:
            return False
        rps = float(job["run"]["options"].get("rate_limit_rps") or 0.0)
        if rps > 0:
            self._acquire_rate(job["run_id"], rps)
        try:
            result = self._execute_job(job)
        except Exception as exc:  # 防御：未预期异常也不得让租约悬挂
            log.exception("refract job execution failed")
            result = _skipped("worker_internal_error", f"{type(exc).__name__}: {str(exc)[:160]}")
        self._complete_job(job, result)
        return True

    def drain(self, max_jobs: int = 10000, owner: str = "inline") -> int:
        """测试/脚本辅助：同步消费队列直到为空。"""
        done = 0
        while done < max_jobs and self.process_one(owner):
            done += 1
        return done

    # ------------------------------------------------------------------
    # 概览、指标与巡检
    # ------------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        with self.db.read() as c:
            def one(sql: str, params: tuple[Any, ...] = ()) -> Any:
                return c.execute(sql, params).fetchone()

            runs_by_status = {r["status"]: int(r["c"]) for r in c.execute(
                "SELECT status, COUNT(*) AS c FROM runs GROUP BY status").fetchall()}
            verdicts = {r["verdict"]: int(r["c"]) for r in c.execute(
                "SELECT verdict, COUNT(*) AS c FROM runs WHERE verdict IS NOT NULL GROUP BY verdict").fetchall()}
            results_by_status = {r["status"]: int(r["c"]) for r in c.execute(
                "SELECT status, COUNT(*) AS c FROM results GROUP BY status").fetchall()}
            triage_counts = {r["decision"]: int(r["c"]) for r in c.execute(
                "SELECT decision, COUNT(*) AS c FROM cluster_triage GROUP BY decision").fetchall()}
            blobs = one("SELECT COUNT(*) AS c, COALESCE(SUM(raw_bytes),0) AS raw, "
                        "COALESCE(SUM(LENGTH(stored)),0) AS stored FROM blobs")
            jobs = one("SELECT COUNT(*) AS total, COALESCE(SUM(state='queued'),0) AS queued, "
                       "COALESCE(SUM(state='leased'),0) AS leased FROM replay_jobs")
            raw_bytes = int(blobs["raw"])
            stored_bytes = int(blobs["stored"])
            return {
                "cases": int(one("SELECT COUNT(*) AS c FROM cases")["c"]),
                "sources": int(one("SELECT COUNT(DISTINCT source) AS c FROM cases")["c"]),
                "ingest_batches": int(one("SELECT COUNT(*) AS c FROM ingest_batches")["c"]),
                "targets": int(one("SELECT COUNT(*) AS c FROM targets")["c"]),
                "policies": int(one("SELECT COUNT(*) AS c FROM policies")["c"]),
                "policy_versions": int(one("SELECT COUNT(*) AS c FROM policy_versions")["c"]),
                "runs": {
                    "total": sum(runs_by_status.values()),
                    "by_status": runs_by_status,
                    "by_verdict": verdicts,
                    "active": runs_by_status.get("queued", 0) + runs_by_status.get("running", 0),
                },
                "results": results_by_status,
                "clusters": {
                    "total": int(one("SELECT COUNT(*) AS c FROM run_clusters")["c"]),
                    "open": int(one(
                        "SELECT COUNT(*) AS c FROM run_clusters cl LEFT JOIN cluster_triage t "
                        "ON t.run_id=cl.run_id AND t.fingerprint=cl.fingerprint "
                        "WHERE t.decision IS NULL OR t.decision='open'")["c"]),
                    "triage": triage_counts,
                },
                "jobs": {"total": int(jobs["total"]), "queued": int(jobs["queued"]), "leased": int(jobs["leased"])},
                "blobs": {
                    "count": int(blobs["c"]), "raw_bytes": raw_bytes, "stored_bytes": stored_bytes,
                    "ratio": round(stored_bytes / raw_bytes, 4) if raw_bytes else None,
                },
                "audit": {"entries": int(one("SELECT COUNT(*) AS c FROM audit_log")["c"])},
                "keys": int(one("SELECT COUNT(*) AS c FROM api_keys WHERE disabled=0")["c"]),
                "config": {
                    "worker_threads": self.settings.worker_threads,
                    "allowed_target_hosts": list(self.settings.allowed_target_hosts),
                    "max_cases_per_run": self.settings.max_cases_per_run,
                    "max_cases_per_batch": self.settings.max_cases_per_batch,
                    "max_response_bytes": self.settings.max_response_bytes,
                    "default_timeout_ms": self.settings.default_timeout_ms,
                    "lease_seconds": self.settings.lease_seconds,
                    "redaction_version": REDACTION_VERSION,
                },
            }

    def metrics_text(self) -> str:
        renderer = MetricsRenderer()
        for name, samples in sorted(self.metrics.families("refract_").items()):
            renderer.counter_family(name, _METRIC_HELP.get(name, name),
                                    [(labels or None, value) for labels, value in samples])
        with self.db.read() as c:
            runs_status = [( {"status": r["status"]}, int(r["c"])) for r in c.execute(
                "SELECT status, COUNT(*) AS c FROM runs GROUP BY status").fetchall()]
            verdicts = [({"verdict": r["verdict"]}, int(r["c"])) for r in c.execute(
                "SELECT verdict, COUNT(*) AS c FROM runs WHERE verdict IS NOT NULL GROUP BY verdict").fetchall()]
            results = [({"status": r["status"]}, int(r["c"])) for r in c.execute(
                "SELECT status, COUNT(*) AS c FROM results GROUP BY status").fetchall()]
            jobs = [({"state": r["state"]}, int(r["c"])) for r in c.execute(
                "SELECT state, COUNT(*) AS c FROM replay_jobs GROUP BY state").fetchall()]
            cases_total = int(c.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"])
            open_clusters = int(c.execute(
                "SELECT COUNT(*) AS c FROM run_clusters cl LEFT JOIN cluster_triage t "
                "ON t.run_id=cl.run_id AND t.fingerprint=cl.fingerprint "
                "WHERE t.decision IS NULL OR t.decision='open'").fetchone()["c"])
            queued_jobs = int(c.execute("SELECT COUNT(*) AS c FROM replay_jobs WHERE state='queued'").fetchone()["c"])
        renderer.gauge("refract_runs", "按状态统计的回放运行数", runs_status)
        renderer.gauge("refract_run_verdicts", "按门禁结论统计的回放运行数", verdicts)
        renderer.gauge("refract_results", "按状态统计的对比结果数", results)
        renderer.gauge("refract_replay_jobs", "按状态统计的回放作业数", jobs)
        renderer.gauge("refract_cases_current", "当前案例总数", [(None, cases_total)])
        renderer.gauge("refract_open_clusters", "尚未判定（open）的差异聚类数", [(None, open_clusters)])
        renderer.gauge("refract_jobs_queued", "等待执行的回放作业数", [(None, queued_jobs)])
        return renderer.render()

    def verify_all(self) -> dict[str, Any]:
        errors: list[dict[str, Any]] = []

        def err(code: str, detail: str) -> None:
            if len(errors) < 50:
                errors.append({"code": code, "detail": detail})

        with self.db.read() as c:
            audit_rep = self.audit.verify(c)
            counts: dict[str, int] = {}
            blob_ok: dict[str, bool] = {}

            def check_blob(sha: str | None, where: str) -> None:
                if not sha:
                    return
                if sha in blob_ok:
                    if not blob_ok[sha]:
                        err("blob_corrupted", f"{where}: {sha[:12]}")
                    return
                row = c.execute("SELECT raw_bytes, stored FROM blobs WHERE sha=?", (sha,)).fetchone()
                if row is None:
                    blob_ok[sha] = False
                    err("blob_missing", f"{where}: {sha[:12]}")
                    return
                try:
                    data = gzip.decompress(row["stored"])
                except Exception:  # noqa: BLE001 - 任何解压失败都视为损坏
                    data = None
                ok = data is not None and len(data) == row["raw_bytes"] and sha256_bytes(data) == sha
                blob_ok[sha] = ok
                if not ok:
                    err("blob_corrupted", f"{where}: {sha[:12]}")

            pvs = c.execute("SELECT * FROM policy_versions ORDER BY policy_id, version").fetchall()
            counts["policy_versions"] = len(pvs)
            for pv in pvs:
                try:
                    spec = json.loads(pv["spec"])
                    norm = normalize_spec(spec)
                except Exception as exc:  # noqa: BLE001
                    err("policy_invalid", f"{pv['policy_id']}@{pv['version']}: {exc}")
                    continue
                if spec != norm or sha256_hex(canonical(norm)) != pv["spec_sha"]:
                    err("policy_spec_sha_mismatch", f"{pv['policy_id']}@{pv['version']}")

            cases = c.execute("SELECT * FROM cases ORDER BY id").fetchall()
            counts["cases"] = len(cases)
            case_actual_sha: dict[str, str] = {}
            for cs in cases:
                check_blob(cs["request_body_sha"], f"case:{cs['id']}:request")
                check_blob(cs["baseline_body_sha"], f"case:{cs['id']}:baseline")
                try:
                    expect = sha256_hex(canonical({
                        "method": cs["method"], "path": cs["path"], "query": cs["query"],
                        "request_headers": json.loads(cs["request_headers"]),
                        "request_body_sha": cs["request_body_sha"],
                        "baseline_status": cs["baseline_status"],
                        "baseline_headers": json.loads(cs["baseline_headers"]),
                        "baseline_body_sha": cs["baseline_body_sha"],
                    }))
                except Exception as exc:  # noqa: BLE001
                    err("case_corrupt", f"{cs['id']}: {exc}")
                    continue
                case_actual_sha[cs["id"]] = expect
                if expect != cs["case_sha"]:
                    err("case_sha_mismatch", cs["id"])

            runs = c.execute("SELECT * FROM runs ORDER BY created_at, id").fetchall()
            counts["runs"] = len(runs)
            for r in runs:
                rid = r["id"]
                pairs = c.execute(
                    "SELECT rc.case_id, rc.case_sha, cs.case_sha AS actual_sha FROM run_cases rc "
                    "LEFT JOIN cases cs ON cs.id=rc.case_id WHERE rc.run_id=? ORDER BY rc.case_id", (rid,),
                ).fetchall()
                if len(pairs) != int(r["case_count"]):
                    err("run_case_count_mismatch", f"{rid}: run_cases={len(pairs)} case_count={r['case_count']}")
                for p in pairs:
                    if p["actual_sha"] is None:
                        err("run_case_missing", f"{rid}: {p['case_id']}")
                    elif case_actual_sha.get(p["case_id"], p["actual_sha"]) != p["case_sha"]:
                        err("run_case_tampered", f"{rid}: {p['case_id']}")
                msha = sha256_hex(canonical([[p["case_id"], p["case_sha"]] for p in pairs]))
                if msha != r["manifest_sha"]:
                    err("manifest_sha_mismatch", rid)
                pv = c.execute(
                    "SELECT spec_sha FROM policy_versions WHERE policy_id=? AND version=?",
                    (r["policy_id"], r["policy_version"]),
                ).fetchone()
                if pv is None:
                    err("run_policy_missing", f"{rid}: {r['policy_id']}@{r['policy_version']}")
                elif pv["spec_sha"] != r["policy_spec_sha"]:
                    err("run_policy_sha_mismatch", rid)
                res = c.execute(
                    "SELECT COUNT(*) AS total, COALESCE(SUM(status='match'),0) AS matched, "
                    "COALESCE(SUM(status='mismatch'),0) AS mismatched, COALESCE(SUM(status='error'),0) AS errors, "
                    "COALESCE(SUM(status='skipped'),0) AS skipped FROM results WHERE run_id=?", (rid,),
                ).fetchone()
                got = (int(res["total"]), int(res["matched"]), int(res["mismatched"]), int(res["errors"]), int(res["skipped"]))
                want = (int(r["completed_count"]), int(r["matched_count"]), int(r["mismatched_count"]),
                        int(r["error_count"]), int(r["skipped_count"]))
                if got != want:
                    err("run_counters_mismatch", f"{rid}: counters={want} actual={got}")
                jobs = c.execute(
                    "SELECT COUNT(*) AS total, COALESCE(SUM(state IN ('queued','leased')),0) AS pending, "
                    "COALESCE(SUM(state IN ('queued','leased','done')),0) AS active_total "
                    "FROM replay_jobs WHERE run_id=?", (rid,),
                ).fetchone()
                if int(jobs["total"]) != int(r["case_count"]):
                    err("run_job_count_mismatch", f"{rid}: jobs={jobs['total']} case_count={r['case_count']}")
                if r["status"] in RUN_FINISHED:
                    if int(jobs["pending"]) != 0:
                        err("finished_run_has_pending_jobs", rid)
                    if int(res["total"]) != int(r["case_count"]):
                        err("finished_run_results_incomplete", f"{rid}: results={res['total']} cases={r['case_count']}")
                    latest = c.execute(
                        "SELECT verdict FROM gate_evaluations WHERE run_id=? ORDER BY seq DESC LIMIT 1", (rid,)
                    ).fetchone()
                    if latest is None or latest["verdict"] != r["verdict"]:
                        err("run_verdict_mismatch", rid)
                else:
                    if int(res["total"]) + int(jobs["pending"]) != int(r["case_count"]):
                        err("running_run_accounting_mismatch",
                            f"{rid}: results={res['total']} pending={jobs['pending']} cases={r['case_count']}")
                actual_clusters = {row["fingerprint"]: int(row["c"]) for row in c.execute(
                    "SELECT fingerprint, COUNT(*) AS c FROM results WHERE run_id=? AND status='mismatch' "
                    "AND fingerprint IS NOT NULL GROUP BY fingerprint", (rid,)).fetchall()}
                stored_clusters = {row["fingerprint"]: int(row["case_count"]) for row in c.execute(
                    "SELECT fingerprint, case_count FROM run_clusters WHERE run_id=?", (rid,)).fetchall()}
                if actual_clusters != stored_clusters:
                    err("run_clusters_mismatch", f"{rid}: actual={len(actual_clusters)} stored={len(stored_clusters)}")
                bad_mismatch = int(c.execute(
                    "SELECT COUNT(*) AS c FROM results WHERE run_id=? AND status='mismatch' "
                    "AND (fingerprint IS NULL OR diff_count<=0)", (rid,)).fetchone()["c"])
                if bad_mismatch:
                    err("mismatch_without_diff", f"{rid}: {bad_mismatch}")

            counts["results"] = int(c.execute("SELECT COUNT(*) AS c FROM results").fetchone()["c"])
            counts["clusters"] = int(c.execute("SELECT COUNT(*) AS c FROM run_clusters").fetchone()["c"])
            counts["blobs"] = int(c.execute("SELECT COUNT(*) AS c FROM blobs").fetchone()["c"])
            counts["blobs_checked"] = len(blob_ok)
            counts["audit_entries"] = audit_rep["checked"]
            return {"ok": audit_rep["ok"] and not errors, "audit": audit_rep,
                    "counts": counts, "errors": errors}
