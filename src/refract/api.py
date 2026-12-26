"""FastAPI 接口层：鉴权、作用域、限流、请求体上限、严格模型、幂等键与错误映射。

路由只做协议转换；领域规则全部在 `engine.Engine`：
- 写接口支持 `Idempotency-Key`（与业务写、审计、响应缓存同事务提交，同键异体 409）；
- 请求体超过 `REFRACT_MAX_BODY_BYTES` 返回 413；
- `/demo/upstream/{version}/{rest:path}` 是内置演示上游（v1/v2），供本地种子与演练使用。
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .bootstrap import ensure_admin_key
from .clock import Clock
from .config import Settings
from .db import Database
from .demo import demo_response
from .engine import Engine
from .errors import ApiError, PolicyError, ReplayError
from .security import Principal
from .util import canonical

log = logging.getLogger("refract")


# ---------------------------------------------------------------------------
# 严格请求模型：拒绝隐式类型强转与未知字段
# ---------------------------------------------------------------------------


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class CaseResponseIn(StrictModel):
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None


class CaseIn(StrictModel):
    case_key: str
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    response: CaseResponseIn
    recorded_at: float | None = None


class IngestIn(StrictModel):
    batch_id: str
    source: str
    cases: list[CaseIn]


class TargetIn(StrictModel):
    name: str
    base_url: str
    headers: dict[str, str] = Field(default_factory=dict)
    allow_mutating: bool = False
    description: str = ""


class TargetPatchIn(StrictModel):
    base_url: str | None = None
    headers: dict[str, str] | None = None
    allow_mutating: bool | None = None
    description: str | None = None


class ProbeIn(StrictModel):
    path: str = "/"


class PolicyIn(StrictModel):
    name: str
    description: str = ""
    spec: dict[str, Any] = Field(default_factory=dict)


class PolicyVersionIn(StrictModel):
    spec: dict[str, Any]
    parent_version: int | None = None
    note: str = ""


class DiffResponseIn(StrictModel):
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None


class DiffPreviewIn(StrictModel):
    policy_id: str
    policy_version: int
    baseline: DiffResponseIn
    candidate: DiffResponseIn


class CaseFilterIn(StrictModel):
    source: str | None = None
    method: str | None = None
    path_prefix: str | None = None
    limit: int = 500


class RunOptionsIn(StrictModel):
    timeout_ms: int | None = None
    retries: int | None = None
    rate_limit_rps: float | None = None
    allow_unsafe_methods: bool | None = None
    breaker_min_calls: int | None = None
    breaker_error_ratio: float | None = None


class GateIn(StrictModel):
    max_mismatch_ratio: float | None = None
    max_error_ratio: float | None = None
    min_coverage: float | None = None


class RunIn(StrictModel):
    name: str
    baseline_mode: Literal["recorded", "target"] = "recorded"
    baseline_target_id: str | None = None
    candidate_target_id: str
    policy_id: str
    policy_version: int
    case_ids: list[str] | None = None
    filter: CaseFilterIn | None = None
    options: RunOptionsIn = Field(default_factory=RunOptionsIn)
    gate: GateIn = Field(default_factory=GateIn)


class TriageIn(StrictModel):
    decision: Literal["open", "expected", "noise", "bug"]
    reason: str
    promote_to_policy: bool = False


class EmptyIn(StrictModel):
    pass


# ---------------------------------------------------------------------------
# 请求体上限中间件
# ---------------------------------------------------------------------------


class BodyLimitMiddleware:
    """限制请求体大小。带 Content-Length 的请求直接按声明值判定（不预读）；
    无 Content-Length 的流式请求先按上限收齐再重放，超限返回 413。"""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = int(max_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                if int(raw_cl) > self.max_bytes:
                    await self._reject(send)
                    return
            except ValueError:
                pass
            await self.app(scope, receive, send)
            return
        if scope.get("method", "GET").upper() not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return
        total = 0
        chunks: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_bytes:
                await self._reject(send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        delivered = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(send: Any) -> None:
        body = canonical({"error": "payload_too_large", "message": "请求体超过大小限制"}).encode("utf-8")
        await send({
            "type": "http.response.start", "status": 413,
            "headers": [(b"content-type", b"application/json; charset=utf-8"),
                        (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})


# ---------------------------------------------------------------------------
# 后台回放工人
# ---------------------------------------------------------------------------


def _worker_loop(engine: Engine, settings: Settings, stop: threading.Event, index: int) -> None:
    owner = f"w{index}:{os.getpid()}"
    while not stop.is_set():
        try:
            processed = engine.process_one(owner)
        except Exception:  # noqa: BLE001 - 工人线程不得退出
            log.exception("refract worker tick failed")
            processed = False
        stop.wait(0.02 if processed else settings.worker_interval)


# ---------------------------------------------------------------------------
# 应用工厂
# ---------------------------------------------------------------------------


def create_app(settings: Settings | None = None, clock: Clock | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate()
    clock = clock or Clock()
    db = Database(settings.db_path)
    engine = Engine(db, settings, clock)
    ensure_admin_key(engine, settings.resolved_token_file, settings.admin_token)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop = threading.Event()
        threads: list[threading.Thread] = []
        app.state.stop_event = stop
        app.state.worker_threads = threads
        if settings.start_workers and settings.worker_threads > 0:
            for idx in range(settings.worker_threads):
                t = threading.Thread(target=_worker_loop, args=(engine, settings, stop, idx),
                                     name=f"refract-worker-{idx}", daemon=True)
                t.start()
                threads.append(t)
        try:
            yield
        finally:
            stop.set()
            for t in threads:
                t.join(timeout=2.5)

    app = FastAPI(
        title="Refract — 流量录制回放与响应对比验证平台",
        version=__version__,
        description=(
            "把生产录制流量脱敏后回放到候选版本，与录制基线做结构化 Diff，按差异指纹聚类、人工判定，"
            "并以 fail-closed 发布门禁给出 pass/fail/inconclusive 结论。"
        ),
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.clock = clock
    app.state.db = db
    app.state.engine = engine
    app.state.svc = engine

    def require(*scopes: str):
        def dep(request: Request) -> Principal:
            token = ""
            auth = request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
            if not token:
                token = request.headers.get("x-api-key", "").strip()
            if not token:
                engine.metrics.inc("refract_auth_failures_total")
                raise ApiError(401, "unauthorized", "缺少 API Key（X-API-Key 或 Authorization: Bearer）")
            principal = engine.authenticate(token)
            if principal is None:
                engine.metrics.inc("refract_auth_failures_total")
                raise ApiError(401, "invalid_token", "API Key 无效或已停用")
            ok, wait = engine.limiter.check(principal.id, engine.clock.now())
            if not ok:
                engine.metrics.inc("refract_rate_limited_total")
                raise ApiError(429, "rate_limited", "API Key 触发限流", extra={"retry_after": wait})
            if scopes and not principal.allows(*scopes):
                raise ApiError(403, "insufficient_scope", f"缺少作用域：{' 或 '.join(scopes)}")
            return principal

        return dep

    # ---------------- 异常映射 ----------------

    @app.exception_handler(ApiError)
    async def handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        headers: dict[str, str] = {}
        if exc.status_code == 429:
            retry = exc.extra.get("retry_after")
            headers["Retry-After"] = str(max(1, int(math.ceil(float(retry or 1.0)))))
        return JSONResponse(status_code=exc.status_code, content=exc.as_dict(), headers=headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        for err in exc.errors()[:20]:
            details.append({
                "loc": [str(x) for x in err.get("loc", [])],
                "msg": str(err.get("msg", "")),
                "type": str(err.get("type", "")),
            })
        return JSONResponse(status_code=400, content={
            "error": "invalid_request", "message": "请求参数校验失败", "details": details,
        })

    @app.exception_handler(PolicyError)
    async def handle_policy(_request: Request, exc: PolicyError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"error": "invalid_policy", "message": str(exc)})

    @app.exception_handler(ReplayError)
    async def handle_replay(_request: Request, exc: ReplayError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"error": exc.kind, "message": exc.message})

    @app.exception_handler(StarletteHTTPException)
    async def handle_http(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse(status_code=exc.status_code,
                            content={"error": code, "message": str(exc.detail)})

    @app.exception_handler(Exception)
    async def handle_unexpected(_request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error: %s", exc)
        return JSONResponse(status_code=500, content={"error": "internal_error", "message": "服务内部错误"})

    @app.middleware("http")
    async def metrics_middleware(request: Request, call_next: Any) -> Any:
        try:
            response = await call_next(request)
        except Exception:
            engine.metrics.inc("refract_http_requests_total",
                               {"method": request.method, "status": "500"})
            raise
        engine.metrics.inc("refract_http_requests_total",
                           {"method": request.method, "status": str(response.status_code)})
        return response

    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)

    # ---------------- 工具 ----------------

    def idem_for(request: Request, principal: Principal, body_obj: Any) -> dict[str, Any] | None:
        raw = request.headers.get("idempotency-key")
        if raw is None:
            return None
        key = raw.strip()
        if not key or len(key) > 128:
            raise ApiError(400, "invalid_idempotency_key", "Idempotency-Key 长度必须在 1..128 之间")
        return {
            "key_id": principal.id, "idem_key": key, "method": request.method,
            "path": request.url.path,
            "body_sha": hashlib.sha256(canonical(body_obj).encode("utf-8")).hexdigest(),
        }

    def reply(result: tuple[int, dict[str, Any], bool]) -> JSONResponse:
        status, payload, replayed = result
        headers = {"Idempotent-Replay": "true"} if replayed else None
        if replayed:
            engine.metrics.inc("refract_idempotent_replays_total")
        return JSONResponse(status_code=status, content=payload, headers=headers)

    # ---------------- 基础 ----------------

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "time": engine.now()}

    @app.get("/", include_in_schema=False)
    def index() -> Any:
        path = Path(settings.static_dir) / "index.html"
        if not path.exists():
            return JSONResponse(status_code=404,
                                content={"error": "console_missing", "message": "控制台静态文件不存在"})
        return FileResponse(str(path), media_type="text/html; charset=utf-8",
                            headers={"Cache-Control": "no-cache"})

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(principal: Principal = Depends(require("metrics:read"))) -> PlainTextResponse:
        return PlainTextResponse(engine.metrics_text(),
                                 media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/v1/overview")
    def overview(principal: Principal = Depends(require("cases:read", "runs:read"))) -> dict[str, Any]:
        return engine.overview()

    # ---------------- 内置演示上游 ----------------

    @app.api_route("/demo/upstream/{version}/{rest:path}",
                   methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def demo_upstream(version: str, rest: str, request: Request) -> JSONResponse:
        status, payload, headers = demo_response(version, request.method, "/" + rest, str(request.url.query))
        return JSONResponse(status_code=status, content=payload, headers=headers)

    # ---------------- 案例 ----------------

    @app.post("/api/v1/cases/ingest")
    def cases_ingest(request: Request, body: IngestIn,
                     principal: Principal = Depends(require("cases:write"))) -> JSONResponse:
        idem = idem_for(request, principal, body.model_dump())
        return reply(engine.ingest_cases(body.model_dump(), principal.actor, idem))

    @app.get("/api/v1/cases")
    def cases_list(source: str | None = None, method: str | None = None,
                   path_prefix: str | None = None,
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                   principal: Principal = Depends(require("cases:read"))) -> dict[str, Any]:
        return engine.list_cases(source, method, path_prefix, limit, offset)

    @app.get("/api/v1/cases/{case_id}")
    def case_detail(case_id: str,
                    principal: Principal = Depends(require("cases:read"))) -> dict[str, Any]:
        return engine.get_case(case_id)

    # ---------------- 目标 ----------------

    @app.post("/api/v1/targets")
    def targets_create(request: Request, body: TargetIn,
                       principal: Principal = Depends(require("targets:write"))) -> JSONResponse:
        idem = idem_for(request, principal, body.model_dump())
        return reply(engine.create_target(body.model_dump(), principal.actor, idem))

    @app.get("/api/v1/targets")
    def targets_list(principal: Principal = Depends(require("targets:read"))) -> dict[str, Any]:
        return engine.list_targets()

    @app.get("/api/v1/targets/{target_id}")
    def target_detail(target_id: str,
                      principal: Principal = Depends(require("targets:read"))) -> dict[str, Any]:
        return engine.get_target(target_id)

    @app.patch("/api/v1/targets/{target_id}")
    def target_patch(target_id: str, request: Request, body: TargetPatchIn,
                     principal: Principal = Depends(require("targets:write"))) -> JSONResponse:
        raw = body.model_dump(exclude_unset=True)
        idem = idem_for(request, principal, raw)
        return reply(engine.update_target(target_id, raw, principal.actor, idem))

    @app.post("/api/v1/targets/{target_id}/probe")
    def target_probe(target_id: str, body: ProbeIn | None = None,
                     principal: Principal = Depends(require("targets:write"))) -> dict[str, Any]:
        payload = body or ProbeIn()
        return engine.probe_target(target_id, payload.path, principal.actor)

    # ---------------- 策略 ----------------

    @app.post("/api/v1/policies")
    def policies_create(request: Request, body: PolicyIn,
                        principal: Principal = Depends(require("policies:write"))) -> JSONResponse:
        idem = idem_for(request, principal, body.model_dump())
        return reply(engine.create_policy(body.model_dump(), principal.actor, idem))

    @app.get("/api/v1/policies")
    def policies_list(principal: Principal = Depends(require("policies:read"))) -> dict[str, Any]:
        return engine.list_policies()

    @app.post("/api/v1/policies/preview-diff")
    def policies_preview_diff(body: DiffPreviewIn,
                              principal: Principal = Depends(require("policies:read"))) -> dict[str, Any]:
        return engine.preview_diff(body.model_dump())

    @app.get("/api/v1/policies/{policy_id}")
    def policy_detail(policy_id: str,
                      principal: Principal = Depends(require("policies:read"))) -> dict[str, Any]:
        return engine.get_policy(policy_id)

    @app.post("/api/v1/policies/{policy_id}/versions")
    def policy_add_version(policy_id: str, request: Request, body: PolicyVersionIn,
                           principal: Principal = Depends(require("policies:write"))) -> JSONResponse:
        idem = idem_for(request, principal, body.model_dump())
        return reply(engine.add_policy_version(policy_id, body.model_dump(), principal.actor, idem))

    @app.get("/api/v1/policies/{policy_id}/versions/{version}")
    def policy_version_detail(policy_id: str, version: int,
                              principal: Principal = Depends(require("policies:read"))) -> dict[str, Any]:
        return engine.get_policy_version(policy_id, version)

    # ---------------- 回放运行 ----------------

    @app.post("/api/v1/runs")
    def runs_create(request: Request, body: RunIn,
                    principal: Principal = Depends(require("runs:write"))) -> JSONResponse:
        idem = idem_for(request, principal, body.model_dump())
        return reply(engine.create_run(body.model_dump(), principal.actor, idem))

    @app.get("/api/v1/runs")
    def runs_list(status: str | None = None, limit: int = Query(50, ge=1, le=100),
                  offset: int = Query(0, ge=0),
                  principal: Principal = Depends(require("runs:read"))) -> dict[str, Any]:
        return engine.list_runs(status, limit, offset)

    @app.get("/api/v1/runs/{run_id}")
    def run_detail(run_id: str,
                   principal: Principal = Depends(require("runs:read"))) -> dict[str, Any]:
        return engine.get_run(run_id)

    @app.post("/api/v1/runs/{run_id}/cancel")
    def run_cancel(run_id: str, request: Request, body: EmptyIn | None = None,
                   principal: Principal = Depends(require("runs:write"))) -> JSONResponse:
        idem = idem_for(request, principal, {})
        return reply(engine.cancel_run(run_id, principal.actor, idem))

    @app.get("/api/v1/runs/{run_id}/results")
    def run_results(run_id: str, status: str | None = None, cluster: str | None = None,
                    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                    principal: Principal = Depends(require("runs:read"))) -> dict[str, Any]:
        return engine.list_results(run_id, status, cluster, limit, offset)

    @app.get("/api/v1/runs/{run_id}/results/{case_id}")
    def run_result_detail(run_id: str, case_id: str,
                          principal: Principal = Depends(require("runs:read"))) -> dict[str, Any]:
        return engine.get_result(run_id, case_id)

    @app.get("/api/v1/runs/{run_id}/clusters")
    def run_clusters(run_id: str,
                     principal: Principal = Depends(require("runs:read"))) -> dict[str, Any]:
        return engine.list_clusters(run_id)

    @app.post("/api/v1/runs/{run_id}/clusters/{fingerprint}/triage")
    def cluster_triage(run_id: str, fingerprint: str, request: Request, body: TriageIn,
                       principal: Principal = Depends(require("runs:write"))) -> JSONResponse:
        idem = idem_for(request, principal, body.model_dump())
        return reply(engine.triage_cluster(run_id, fingerprint, body.model_dump(),
                                           principal.actor, idem))

    @app.post("/api/v1/runs/{run_id}/gate/evaluate")
    def gate_evaluate(run_id: str, request: Request, body: EmptyIn | None = None,
                      principal: Principal = Depends(require("runs:write"))) -> JSONResponse:
        idem = idem_for(request, principal, {})
        return reply(engine.evaluate_gate(run_id, principal.actor, idem))

    # ---------------- 审计 ----------------

    @app.get("/api/v1/audit")
    def audit_list(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                   after: int | None = None, action: str | None = None,
                   target: str | None = None,
                   principal: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        with engine.db.read() as c:
            items = engine.audit.list(c, limit, offset, after, action, target)
            total = engine.audit.count_filtered(c, after, action, target)
        return {"items": items, "total": total, "count": len(items)}

    @app.get("/api/v1/audit/verify")
    def audit_verify(principal: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        with engine.db.read() as c:
            return engine.audit.verify(c)

    # ---------------- 管理 ----------------

    @app.get("/api/v1/admin/verify")
    def admin_verify(principal: Principal = Depends(require("admin"))) -> dict[str, Any]:
        return engine.verify_all()

    return app
