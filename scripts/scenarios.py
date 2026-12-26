#!/usr/bin/env python3
"""Refract 端到端演练：鉴权、脱敏摄入、SSRF 防护、策略版本、回放、聚类判定、门禁与故障场景。

脚本使用进程内 FastAPI 应用 + 可注入时钟（ManualClock）+ 本地临时 SQLite 数据库，
回放目标使用本机真实 HTTP 服务（ThreadingHTTPServer），所有控制面调用都走真实 HTTP 路由与中间件。
回放工人用 `engine.drain()` 同步驱动，保证结果可重复。

运行：
    python scripts/scenarios.py
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from refract.api import create_app  # noqa: E402
from refract.clock import ManualClock  # noqa: E402
from refract.config import Settings  # noqa: E402

T0 = 1_800_000_000.0


# ---------------------------------------------------------------------------
# 断言器
# ---------------------------------------------------------------------------


class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, cond: Any, label: str) -> bool:
        if cond:
            self.passed += 1
            print(f"  [PASS] {label}")
            return True
        self.failed.append(label)
        print(f"  [FAIL] {label}")
        return False

    def eq(self, got: Any, want: Any, label: str) -> bool:
        if got != want:
            return self.check(False, f"{label}: got={got!r} want={want!r}")
        return self.check(True, label)


# ---------------------------------------------------------------------------
# 本地回放目标（真实 HTTP）
# ---------------------------------------------------------------------------


class DropConnection(Exception):
    pass


class TargetHTTPServer:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: list[dict[str, Any]] = []
        self.responder: Any = lambda method, path, query, headers, body: (200, {}, {"ok": True})
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
                return

            def _handle(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(length) if length else b""
                split = urlsplit(self.path)
                headers = {k.lower(): v for k, v in self.headers.items()}
                with owner._lock:
                    owner._calls.append({
                        "method": self.command, "path": split.path, "query": split.query,
                        "headers": headers, "body": body,
                    })
                try:
                    status, extra_headers, payload = owner.responder(
                        self.command, split.path, split.query, headers, body)
                except DropConnection:
                    self.close_connection = True
                    return
                if isinstance(payload, (dict, list)):
                    data = json.dumps(payload).encode("utf-8")
                    ctype = "application/json"
                elif isinstance(payload, bytes):
                    data = payload
                    ctype = "application/octet-stream"
                else:
                    data = str(payload).encode("utf-8")
                    ctype = "text/plain; charset=utf-8"
                headers_out = {"Content-Type": ctype, "Content-Length": str(len(data))}
                for k, v in (extra_headers or {}).items():
                    headers_out[k] = v
                self.send_response(int(status))
                for k, v in headers_out.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def calls(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._calls)

    def reset(self) -> None:
        with self._lock:
            self._calls.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


# ---------------------------------------------------------------------------
# 通用辅助
# ---------------------------------------------------------------------------


def H(token: str, idem: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if idem:
        headers["Idempotency-Key"] = idem
    return headers


def make_app(tmp: Path, clock: ManualClock | None = None, **overrides: Any):
    clock = clock or ManualClock(T0)
    db_path = tmp / "refract.db"
    token_file = tmp / "admin.token"
    settings = Settings(db_path=str(db_path), token_file=str(token_file),
                        start_workers=False, **overrides)
    app = create_app(settings, clock)
    client = TestClient(app)
    client.__enter__()
    admin = token_file.read_text(encoding="utf-8").strip()
    return app, client, clock, admin


def mk_key(app: Any, name: str, scopes: list[str]) -> str:
    return app.state.engine.create_key(name, scopes)["token"]


def make_case(case_key: str, *, method: str = "GET", path: str = "/api/x", query: str = "",
              headers: dict[str, str] | None = None, body: str | dict[str, Any] | None = None,
              status: int = 200, resp_headers: dict[str, str] | None = None,
              resp_body: Any = None) -> dict[str, Any]:
    if resp_body is None:
        resp_text = json.dumps({"ok": True, "path": path}, ensure_ascii=False)
    elif isinstance(resp_body, (dict, list)):
        resp_text = json.dumps(resp_body, ensure_ascii=False)
    else:
        resp_text = str(resp_body)
    body_text = json.dumps(body, ensure_ascii=False) if isinstance(body, (dict, list)) else body
    return {
        "case_key": case_key, "method": method, "path": path, "query": query,
        "headers": headers if headers is not None else {"accept": "application/json",
                                                        "content-type": "application/json"},
        "body": body_text,
        "response": {
            "status": status,
            "headers": resp_headers if resp_headers is not None else {"content-type": "application/json"},
            "body": resp_text,
        },
    }


def ingest(client: TestClient, token: str, cases: list[dict[str, Any]], *,
           source: str = "svc", batch_id: str = "b-1", idem: str | None = None,
           expect: int = 200) -> Any:
    r = client.post("/api/v1/cases/ingest", headers=H(token, idem),
                    json={"batch_id": batch_id, "source": source, "cases": cases})
    if r.status_code != expect:
        raise AssertionError(f"ingest 期望 {expect} 实际 {r.status_code}: {r.text}")
    return r.json()


def make_target(client: TestClient, token: str, name: str, base_url: str, *,
                headers: dict[str, str] | None = None, allow_mutating: bool = False,
                expect: int = 201) -> Any:
    r = client.post("/api/v1/targets", headers=H(token), json={
        "name": name, "base_url": base_url, "headers": headers or {},
        "allow_mutating": allow_mutating, "description": f"target {name}",
    })
    if r.status_code != expect:
        raise AssertionError(f"target 期望 {expect} 实际 {r.status_code}: {r.text}")
    return r.json()


def make_policy(client: TestClient, token: str, name: str, spec: dict[str, Any] | None = None, *,
                expect: int = 201) -> Any:
    r = client.post("/api/v1/policies", headers=H(token),
                    json={"name": name, "description": f"policy {name}", "spec": spec or {}})
    if r.status_code != expect:
        raise AssertionError(f"policy 期望 {expect} 实际 {r.status_code}: {r.text}")
    return r.json()


def create_run(client: TestClient, token: str, body: dict[str, Any], *, expect: int = 202) -> Any:
    r = client.post("/api/v1/runs", headers=H(token), json=body)
    if r.status_code != expect:
        raise AssertionError(f"run 期望 {expect} 实际 {r.status_code}: {r.text}")
    return r.json()["run"] if "run" in r.json() else r.json()


def finish(app: Any, client: TestClient, admin: str, run_id: str) -> dict[str, Any]:
    app.state.engine.drain(owner="scenarios")
    r = client.get(f"/api/v1/runs/{run_id}", headers=H(admin))
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------
# 演练
# ---------------------------------------------------------------------------


def main() -> int:
    c = Checker()
    target = TargetHTTPServer()
    with tempfile.TemporaryDirectory(prefix="refract-scn-") as td:
        root = Path(td)
        app, client, clock, admin = make_app(root)
        engine = app.state.engine
        writer = mk_key(app, "writer", ["cases:write", "cases:read", "runs:read"])
        releaser = mk_key(app, "releaser", ["cases:read", "policies:read", "policies:write",
                                            "targets:read", "targets:write", "runs:read", "runs:write"])
        auditor = mk_key(app, "auditor", ["cases:read", "runs:read", "audit:read"])
        metrics_key = mk_key(app, "metrics", ["metrics:read"])
        admin_only = mk_key(app, "admin-only", ["admin"])

        try:
            # ------------------------------------------------------------------
            print("\n[场景 1] 鉴权、作用域、限流与基础端点")
            r = client.get("/healthz")
            c.check(r.status_code == 200 and r.json()["status"] == "ok", "healthz 无鉴权可用")
            r = client.get("/api/v1/overview")
            c.check(r.status_code == 401 and r.json()["error"] == "unauthorized", "缺失 Key → 401 unauthorized")
            r = client.get("/api/v1/overview", headers=H("rf_deadbeef.nope"))
            c.check(r.status_code == 401 and r.json()["error"] == "invalid_token", "伪造 Key → 401 invalid_token")
            r = client.get("/api/v1/overview", headers={"X-API-Key": writer})
            c.check(r.status_code == 200, "X-API-Key 头等价可用")
            r = client.post("/api/v1/cases/ingest", headers=H(writer), json={})
            c.check(r.status_code == 400 and r.json()["error"] == "invalid_request", "严格模型拒绝缺字段")
            r = client.post("/api/v1/cases/ingest", headers=H(auditor), json={"batch_id": "b", "source": "s", "cases": []})
            c.check(r.status_code == 403 and r.json()["error"] == "insufficient_scope", "只读 Key 写 → 403")
            c.check(client.get("/metrics", headers=H(metrics_key)).status_code == 200, "metrics 作用域读 /metrics")
            c.check(client.get("/metrics", headers=H(writer)).status_code == 403, "非 metrics 作用域读 /metrics → 403")
            c.check(client.get("/api/v1/admin/verify", headers=H(admin_only)).status_code == 200, "admin 作用域可巡检")
            c.check(client.get("/api/v1/audit/verify", headers=H(auditor)).json()["ok"] is True, "auditor 可验审计链")
            console = client.get("/")
            c.check(console.status_code == 200 and "text/html" in console.headers.get("content-type", ""),
                    "GET / 返回单页控制台 HTML")
            r = client.get("/demo/upstream/v2/api/catalog/products/sku-1003")
            c.check(r.status_code == 200 and r.json()["item"]["price"] == 2099.0,
                    "内置演示上游 v2 返回回归价格 2099")
            r = client.get("/api/v1/nope", headers=H(admin))
            c.check(r.status_code == 404 and r.json()["error"] == "not_found", "未知路径 → 404 not_found")

            # 限流：临时收紧限流器参数，验证每 Key 独立令牌桶（测完立即还原）
            rl_key = mk_key(app, "rl", ["cases:read"])
            engine.limiter.capacity = 10.0
            engine.limiter.refill = 0.0
            ok_count = 0
            limited = 0
            for _ in range(20):
                resp = client.get("/api/v1/cases", headers=H(rl_key))
                if resp.status_code == 200:
                    ok_count += 1
                elif resp.status_code == 429:
                    limited += 1
                    c.check(resp.headers.get("retry-after") is not None, "429 带 Retry-After 头")
                    break
            c.check(limited == 1 and ok_count == 10, f"令牌桶耗尽后限流（成功 {ok_count} 次后 429）")
            c.check(client.get("/api/v1/overview", headers=H(writer)).status_code == 200,
                    "限流按 Key 隔离，其他 Key 不受影响")
            engine.limiter.capacity = 2400.0
            engine.limiter.refill = 1200.0

            # ------------------------------------------------------------------
            print("\n[场景 2] 案例摄入：脱敏、幂等、冲突与内容去重")
            pii_case = make_case(
                "pii", path="/api/users/me", query="token=secret",
                headers={"authorization": "Bearer super-secret-token", "cookie": "sid=abc",
                         "accept": "application/json", "x-trace": "trace-1"},
                resp_headers={"content-type": "application/json", "set-cookie": "sid=xyz",
                              "x-version": "1.2.3", "x-request-id": "req-1"},
                resp_body={"user": "alice@example.com", "phone": "13800138000",
                           "card": "4111 1111 1111 1111", "idcard": "11010519491231002X",
                           "note": "contact bob@example.com or 13900139000",
                           "ok": True},
            )
            batch = {"batch_id": "scn-b1", "source": "shop", "cases": [pii_case]}
            r = client.post("/api/v1/cases/ingest", headers=H(writer, "idem-ingest-1"), json=batch)
            c.check(r.status_code == 200 and r.json()["accepted"] == 1, "首次摄入 1 条")
            first = r.json()
            r = client.post("/api/v1/cases/ingest", headers=H(writer, "idem-ingest-1"), json=batch)
            c.check(r.status_code == 200 and r.headers.get("idempotent-replay") == "true"
                    and r.json()["case_ids"] == first["case_ids"], "Idempotency-Key 重放不加新案例")
            r = client.post("/api/v1/cases/ingest", headers=H(writer),
                            json={"batch_id": "scn-b1-again", "source": "shop", "cases": [pii_case]})
            c.check(r.status_code == 200 and r.json()["accepted"] == 0 and r.json()["duplicates"] == 1,
                    "不同批次重复提交按案例内容识别为 duplicate")
            conflict = make_case("pii", path="/api/users/me", query="token=secret",
                                 headers={"authorization": "Bearer other", "accept": "application/json"},
                                 resp_body={"changed": True})
            r = client.post("/api/v1/cases/ingest", headers=H(writer),
                            json={"batch_id": "scn-b2", "source": "shop", "cases": [conflict]})
            c.check(r.status_code == 409 and r.json()["error"] == "case_conflict", "同 case_key 异内容 → 409 整批回滚")
            r = client.post("/api/v1/cases/ingest", headers=H(writer),
                            json={"batch_id": "scn-b1", "source": "shop", "cases": [make_case("other")]})
            c.check(r.status_code == 409 and r.json()["error"] == "batch_conflict", "同 batch_id 异载荷 → 409 batch_conflict")
            cid = first["case_ids"][0]
            detail = client.get(f"/api/v1/cases/{cid}", headers=H(writer))
            c.check(detail.status_code == 200, "案例详情可读")
            dj = detail.json()
            c.check("super-secret-token" not in json.dumps(dj) and "sid=abc" not in json.dumps(dj),
                    "请求头敏感字段未落库")
            c.check(dj["request_headers"] == {"accept": "application/json"},
                    "请求头仅保留 accept/content-type，authorization/cookie/x-trace 被剥离")
            c.check(dj["baseline_headers"].get("x-version") == "1.2.3"
                    and "set-cookie" not in dj["baseline_headers"] and "x-request-id" not in dj["baseline_headers"],
                    "响应头仅保留白名单")
            preview = dj["baseline_body_preview"]
            c.check("alice@example.com" not in preview and "13800138000" not in preview
                    and "4111 1111 1111 1111" not in preview and "11010519491231002X" not in preview
                    and "bob@example.com" not in preview and "13900139000" not in preview,
                    "响应体邮箱/手机/卡号/身份证已不可逆脱敏")
            c.check(json.loads(preview)["ok"] is True and json.loads(preview)["user"].startswith("[REDACTED:"),
                    "非敏感字段保留、敏感字段替换为掩码标记")
            with engine.db.read() as conn:
                raw = json.dumps([dict(r) for r in conn.execute("SELECT * FROM cases").fetchall()], ensure_ascii=False)
            c.check("super-secret-token" not in raw and "alice@example.com" not in raw, "数据库行内无明文敏感信息")
            # 内容块去重：同请求体与同响应体只存一份
            dedupe_cases = [
                make_case("d1", method="POST", path="/api/echo", body={"x": 1}, resp_body={"same": True}),
                make_case("d2", method="POST", path="/api/echo", body={"x": 1}, resp_body={"same": True}),
            ]
            before = engine.db.query_one("SELECT COUNT(*) AS c FROM blobs")["c"]
            ingest(client, writer, dedupe_cases, source="dedupe", batch_id="scn-dedupe")
            after = engine.db.query_one("SELECT COUNT(*) AS c FROM blobs")["c"]
            c.check(after - before == 2, f"两个同体案例仅新增 2 个内容块（实际新增 {after - before}）")

            # 超大请求体 413
            big = "x" * (1024 * 1024 + 16)
            r = client.post("/api/v1/cases/ingest", headers=H(writer), content=big)
            c.check(r.status_code == 413 and r.json()["error"] == "payload_too_large", "超过 1MiB 请求体 → 413")

            # ------------------------------------------------------------------
            print("\n[场景 3] 目标 SSRF 防护、写保护与策略版本")
            for bad, label in [
                ("http://169.254.169.254/latest/meta-data", "云元数据地址被拒"),
                ("http://10.0.0.8:8080/api", "私网地址不在白名单被拒"),
                ("http://user:pass@127.0.0.1:8080", "URL 内嵌凭据被拒"),
                ("ftp://127.0.0.1/x", "非 http/https 协议被拒"),
                ("http://127.0.0.1:8080/api?x=1", "base_url 带查询串被拒"),
                ("http://127.0.0.1:8080/a/../b", "路径穿越被拒"),
            ]:
                r = client.post("/api/v1/targets", headers=H(releaser),
                                json={"name": f"bad-{abs(hash(bad)) % 10000}", "base_url": bad,
                                      "headers": {}, "allow_mutating": False, "description": ""})
                c.check(r.status_code == 422, f"目标创建：{label}（{r.json().get('error')}）")
            r = client.post("/api/v1/targets", headers=H(releaser),
                            json={"name": "bad-header", "base_url": target.base_url,
                                  "headers": {"Host": "evil"}, "allow_mutating": False, "description": ""})
            c.check(r.status_code == 422 and r.json()["error"] == "invalid_target_headers",
                    "目标头禁止覆盖 Host")
            target.responder = lambda m, p, q, h, b: (200, {}, {"version": "v1", "path": p})
            t_cand = make_target(client, releaser, "candidate-v1", target.base_url)["target"]
            c.check(t_cand["version"] == 1 and "headers" not in t_cand and t_cand["header_names"] == [],
                    "目标视图只暴露 header_names 不泄露值")
            r = client.post("/api/v1/targets", headers=H(releaser),
                            json={"name": "candidate-v1", "base_url": target.base_url,
                                  "headers": {}, "allow_mutating": False, "description": ""})
            c.check(r.status_code == 409 and r.json()["error"] == "target_name_exists", "目标重名 → 409")
            r = client.post(f"/api/v1/targets/{t_cand['id']}/probe", headers=H(releaser), json={"path": "/health"})
            c.check(r.status_code == 200 and r.json()["ok"] is True and r.json()["status"] == 200, "目标探测成功")
            r = client.patch(f"/api/v1/targets/{t_cand['id']}", headers=H(releaser),
                             json={"headers": {"x-env": "test"}})
            c.check(r.status_code == 200 and r.json()["target"]["version"] == 2, "目标更新版本号递增")

            p_strict = make_policy(client, releaser, "strict", {})["policy"]
            c.check(p_strict["latest_version"] == 1, "策略创建默认 v1")
            r = client.post("/api/v1/policies", headers=H(releaser),
                            json={"name": "bad-policy", "description": "", "spec": {"status_match": "fuzzy"}})
            c.check(r.status_code == 422 and r.json()["error"] == "invalid_policy", "非法策略字段 → 422 invalid_policy")
            r = client.post("/api/v1/policies", headers=H(releaser),
                            json={"name": "bad-policy", "description": "",
                                  "spec": {"body": {"ignore_paths": ["items[*].stock"]}}})
            c.check(r.status_code == 422, "非法 JSONPath（缺 $ 前缀）→ 422")
            r = client.post(f"/api/v1/policies/{p_strict['id']}/versions", headers=H(releaser),
                            json={"spec": {}, "parent_version": 1, "note": "same"})
            c.check(r.status_code == 409 and r.json()["error"] == "policy_no_change", "无变化新版本 → 409")
            r = client.post(f"/api/v1/policies/{p_strict['id']}/versions", headers=H(releaser),
                            json={"spec": {"body": {"ignore_paths": ["$.items[*].stock"]}},
                                  "parent_version": 1, "note": "ignore stock"})
            c.check(r.status_code == 201 and r.json()["version"]["version"] == 2, "策略追加 v2 成功")
            r = client.post(f"/api/v1/policies/{p_strict['id']}/versions", headers=H(releaser),
                            json={"spec": {"body": {"ignore_paths": ["$.x"]}}, "parent_version": 1, "note": "stale"})
            c.check(r.status_code == 409 and r.json()["error"] == "policy_version_conflict", "陈旧 parent_version → 409")
            r = client.post("/api/v1/policies/preview-diff", headers=H(releaser), json={
                "policy_id": p_strict["id"], "policy_version": 2,
                "baseline": {"status": 200, "headers": {"content-type": "application/json"},
                             "body": json.dumps({"items": [{"id": 1, "stock": 5}], "total": 1})},
                "candidate": {"status": 200, "headers": {"content-type": "application/json"},
                              "body": json.dumps({"items": [{"id": 1, "stock": 9}], "total": 1})},
            })
            c.check(r.status_code == 200 and r.json()["equal"] is True, "策略试算：v2 忽略 stock 后判等")

            # ------------------------------------------------------------------
            print("\n[场景 4] 回放运行：匹配通过、门禁与审计链")
            ok_cases = [
                make_case("list", path="/api/items", resp_body={"items": [{"id": 1, "name": "a"}]}),
                make_case("get", path="/api/items/1", resp_body={"id": 1, "name": "a"}),
            ]
            ids = ingest(client, writer, ok_cases, source="catalog", batch_id="scn-ok")["case_ids"]
            target.responder = lambda m, p, q, h, b: (
                (200, {}, {"items": [{"id": 1, "name": "a"}]}) if p == "/api/items"
                else (200, {}, {"id": 1, "name": "a"}))
            target.reset()
            run = create_run(client, releaser, {
                "name": "ok-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 2, "case_ids": ids,
            })
            c.check(run["status"] == "queued" and run["case_count"] == 2, "运行创建为 queued 且清单 2 条")
            done = finish(app, client, admin, run["id"])
            c.check(done["status"] == "completed" and done["verdict"] == "pass"
                    and done["counts"]["matched"] == 2, "全部匹配 → gate pass")
            c.check(all(call["headers"].get("x-env") == "test" for call in target.calls()),
                    "回放请求携带目标快照头 x-env")
            c.check(len(target.calls()) == 2, "每个案例恰好回放一次")

            # ------------------------------------------------------------------
            print("\n[场景 5] 差异聚类、人工判定、门禁重评与策略提升")
            def drift_responder(method, path, query, headers, body):
                if path == "/api/items":
                    return 200, {}, {"items": [{"id": 1, "name": "a", "stock": 7}], "total": 2}
                if path == "/api/items/1":
                    return 200, {"X-Version": "2"}, {"id": 1, "name": "A", "price": 100}
                return 200, {}, {"ok": True}

            target.responder = drift_responder
            # 策略 v3：保留忽略 stock，并调大 max_diffs，使差异聚焦到 total/name/price/x-version
            r = client.post(f"/api/v1/policies/{p_strict['id']}/versions", headers=H(releaser),
                            json={"spec": {"body": {"ignore_paths": ["$.items[*].stock"], "max_diffs": 50}},
                                  "parent_version": 2, "note": "raise max_diffs"})
            c.check(r.status_code == 201 and r.json()["version"]["version"] == 3, "策略 v3（max_diffs=50）")
            run2 = create_run(client, releaser, {
                "name": "drift-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 3, "case_ids": ids,
            })
            done2 = finish(app, client, admin, run2["id"])
            c.check(done2["status"] == "completed" and done2["verdict"] == "fail", "存在差异 → gate fail")
            c.check(done2["counts"]["mismatched"] == 2 and done2["counts"]["error"] == 0, "2 条 mismatch")
            clusters = client.get(f"/api/v1/runs/{run2['id']}/clusters", headers=H(auditor)).json()
            c.check(clusters["total"] >= 1, "差异按指纹聚类")
            paths_all = sorted({p for item in clusters["items"] for p in item["paths"]})
            c.check("$.items[*].stock" not in paths_all, "被忽略的 stock 路径不出现在差异路径中")
            c.check(any(p in paths_all for p in ("$.total", "$.name", "$.price", "$header.x-version")),
                    "差异路径包含 total/name/price/x-version 之一")

            # 全部聚类标为 expected 后重评应通过（不自动改写历史结论）
            for item in clusters["items"]:
                r = client.post(f"/api/v1/runs/{run2['id']}/clusters/{item['fingerprint']}/triage",
                                headers=H(releaser),
                                json={"decision": "expected", "reason": "v2 预期变更", "promote_to_policy": False})
                c.check(r.status_code == 200, f"聚类 {item['fingerprint']} 标记 expected")
            before_verdict = client.get(f"/api/v1/runs/{run2['id']}", headers=H(admin)).json()["verdict"]
            c.check(before_verdict == "fail", "人工判定不自动改写历史门禁结论")
            r = client.post(f"/api/v1/runs/{run2['id']}/gate/evaluate", headers=H(releaser), json={})
            c.check(r.status_code == 200 and r.json()["verdict"] == "pass",
                    "显式重评后 expected 差异被豁免 → pass")
            hist = client.get(f"/api/v1/runs/{run2['id']}", headers=H(admin)).json()["gate_history"]
            c.check(len(hist) == 2 and hist[0]["trigger"] == "auto" and hist[1]["trigger"] == "manual",
                    "门禁评估历史只追加（auto → manual）")

            # 提升差异路径到策略：找一个含 JSON 路径的聚类
            json_cluster = None
            for item in clusters["items"]:
                if any(p.startswith("$.") for p in item["paths"]):
                    json_cluster = item
                    break
            c.check(json_cluster is not None, "存在可提升的 JSON 路径聚类")
            if json_cluster is not None:
                r = client.post(f"/api/v1/runs/{run2['id']}/clusters/{json_cluster['fingerprint']}/triage",
                                headers=H(releaser),
                                json={"decision": "expected", "reason": "把差异路径并入策略", "promote_to_policy": True})
                c.check(r.status_code == 200 and r.json()["promoted"] is not None
                        and r.json()["promoted"]["version"] == 4, "promote_to_policy 生成策略 v4")
                pol = client.get(f"/api/v1/policies/{p_strict['id']}", headers=H(releaser)).json()
                ignored = set(pol["latest"]["spec"]["body"]["ignore_paths"])
                c.check("$.items[*].stock" in ignored and all(p in ignored for p in json_cluster["paths"]),
                        "策略 v4 的 ignore_paths 含原有与新增路径")
                # 重复提升同一聚类 → 无变化 409
                r = client.post(f"/api/v1/runs/{run2['id']}/clusters/{json_cluster['fingerprint']}/triage",
                                headers=H(releaser),
                                json={"decision": "expected", "reason": "再提升", "promote_to_policy": True})
                c.check(r.status_code == 409 and r.json()["error"] == "policy_no_change", "重复提升同一聚类 → 409")

            # 非 JSON 差异聚类不能提升
            target.responder = lambda m, p, q, h, b: (500, {"Content-Type": "text/plain"}, "Internal Server Error")
            run_np = create_run(client, releaser, {
                "name": "non-json", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": [ids[0]],
            })
            finish(app, client, admin, run_np["id"])
            cl_np = client.get(f"/api/v1/runs/{run_np['id']}/clusters", headers=H(auditor)).json()["items"]
            c.check(len(cl_np) == 1 and all(not p.startswith("$.") for p in cl_np[0]["paths"]),
                    "非 JSON 差异聚类只有状态码/响应头路径")
            r = client.post(f"/api/v1/runs/{run_np['id']}/clusters/{cl_np[0]['fingerprint']}/triage",
                            headers=H(releaser),
                            json={"decision": "bug", "reason": "尝试提升", "promote_to_policy": True})
            c.check(r.status_code == 409 and r.json()["error"] == "no_promotable_paths",
                    "不可提升聚类 → 409 且整笔回滚")
            still = client.get(f"/api/v1/runs/{run_np['id']}/clusters", headers=H(auditor)).json()["items"][0]
            c.check(still["triage"]["decision"] == "open", "提升失败后 triage 保持原状（事务回滚）")

            # ------------------------------------------------------------------
            print("\n[场景 6] 取消、熔断与租约围栏")
            many = [make_case(f"c{i}", path=f"/api/c/{i}", resp_body={"ok": True}) for i in range(6)]
            ids_many = ingest(client, writer, many, source="flaky", batch_id="scn-many")["case_ids"]
            target.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
            run_c = create_run(client, releaser, {
                "name": "cancel-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": ids_many,
            })
            r = client.post(f"/api/v1/runs/{run_c['id']}/cancel", headers=H(releaser), json={})
            c.check(r.status_code == 200 and r.json()["run"]["status"] == "cancelled"
                    and r.json()["run"]["verdict"] == "inconclusive", "取消 queued 运行 → cancelled/inconclusive")
            reasons = [x["code"] for x in r.json()["run"]["latest_gate"]["reasons"]]
            c.check(reasons == ["run_cancelled"], "取消结论原因 run_cancelled")
            c.check(client.post(f"/api/v1/runs/{run_c['id']}/cancel", headers=H(releaser), json={}).status_code == 409,
                    "已结束运行重复取消 → 409")

            # 熔断：候选持续 5xx
            target.responder = lambda m, p, q, h, b: (_ for _ in ()).throw(DropConnection())
            run_b = create_run(client, releaser, {
                "name": "breaker-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": ids_many,
                "options": {"timeout_ms": 300, "breaker_min_calls": 2, "breaker_error_ratio": 0.5},
                "gate": {"max_mismatch_ratio": 0.0, "max_error_ratio": 1.0, "min_coverage": 0.0},
            })
            done_b = finish(app, client, admin, run_b["id"])
            c.check(done_b["breaker"]["open"] is True, "候选连续错误触发熔断")
            c.check(done_b["counts"]["error"] == 2 and done_b["counts"]["skipped"] == 4,
                    "熔断后剩余 queued 作业转 skipped（2 error + 4 skipped）")
            c.check(done_b["verdict"] == "inconclusive"
                    and "candidate_circuit_open" in [x["code"] for x in done_b["latest_gate"]["reasons"]],
                    "熔断运行 fail-closed 为 inconclusive")

            # 租约到期 + 迟到持有者围栏
            target.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
            run_l = create_run(client, releaser, {
                "name": "lease-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": [ids[0]],
            })
            stale = engine._claim_job("stale-worker")
            c.check(stale is not None and stale["lease_token"] == 1, "工作线程领取作业 lease_token=1")
            clock.advance(60)
            c.check(engine.reap_expired() == 1, "租约过期被回收重排")
            clock.advance(1)
            fresh = engine._claim_job("fresh-worker")
            c.check(fresh is not None and fresh["lease_token"] == 2 and fresh["attempts"] == 2,
                    "新持有者以 lease_token=2 重新领取")
            engine._complete_job(stale, engine._execute_job(stale))
            c.check(engine.metrics.get("refract_job_lease_lost_total") == 1, "迟到写回被围栏拒绝并计数")
            c.check(engine.db.query_one("SELECT COUNT(*) AS c FROM results WHERE run_id=?",
                                        (run_l["id"],))["c"] == 0, "迟到结果未落库")
            c.check(engine._complete_job(fresh, engine._execute_job(fresh)) == "mismatch",
                    "新持有者写回成功（候选返回与录制的差异结果）")
            c.check(engine.db.query_one("SELECT COUNT(*) AS c FROM results WHERE run_id=?",
                                        (run_l["id"],))["c"] == 1, "仅新持有者的结果落库")

            # ------------------------------------------------------------------
            print("\n[场景 7] 写保护（非安全方法）与 target 基线模式")
            target.responder = lambda m, p, q, h, b: (
                (201, {}, {"added": True}) if m == "POST"
                else (200, {}, {"ok": True}))
            post_ids = ingest(client, writer, [
                make_case("post-cart", method="POST", path="/api/cart", body={"qty": 2},
                          status=201, resp_body={"added": True}),
            ], source="cart", batch_id="scn-post")["case_ids"]
            r = client.post("/api/v1/runs", headers=H(releaser), json={
                "name": "unsafe", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": post_ids,
            })
            c.check(r.status_code == 422 and r.json()["error"] == "unsafe_method_blocked"
                    and r.json()["methods"] == ["POST"], "默认拒绝非安全方法（POST）")
            t_mut = make_target(client, releaser, "mutating", target.base_url, allow_mutating=True)["target"]
            r = client.post("/api/v1/runs", headers=H(releaser), json={
                "name": "unsafe-2", "baseline_mode": "recorded",
                "candidate_target_id": t_mut["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": post_ids,
                "options": {"allow_unsafe_methods": True},
            })
            c.check(r.status_code == 202, "目标 allow_mutating + options 显式允许后可创建")
            done_p = finish(app, client, admin, r.json()["run"]["id"])
            c.check(done_p["verdict"] == "pass" and done_p["counts"]["matched"] == 1, "POST 回放请求体与 201 匹配")
            post_call = [call for call in target.calls() if call["method"] == "POST"][-1]
            c.check(post_call["body"] == b'{"qty":2}', "POST 回放保留原请求体")

            # baseline_mode=target：基线与候选均为目标
            target.responder = lambda m, p, q, h, b: (200, {}, {"ok": True, "path": p})
            t_base = make_target(client, releaser, "baseline-target", target.base_url)["target"]
            run_t = create_run(client, releaser, {
                "name": "target-baseline", "baseline_mode": "target",
                "baseline_target_id": t_base["id"],
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": [ids[0]],
            })
            done_t = finish(app, client, admin, run_t["id"])
            c.check(done_t["verdict"] == "pass", "双目标实时对比一致 → pass")
            detail = client.get(f"/api/v1/runs/{run_t['id']}/results/{ids[0]}", headers=H(auditor)).json()
            c.check(detail["baseline_ms"] is not None and detail["candidate_ms"] is not None,
                    "target 基线模式记录两侧耗时")

            # ------------------------------------------------------------------
            print("\n[场景 8] 篡改检测：案例内容被改写时跳过并让巡检报错")
            target.responder = lambda m, p, q, h, b: (200, {}, {"ok": True, "path": p})
            tamper_ids = ingest(client, writer, [make_case("t1", path="/api/x", resp_body={"ok": True})],
                                source="tamper", batch_id="scn-tamper")["case_ids"]
            run_tp = create_run(client, releaser, {
                "name": "tamper-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": tamper_ids,
            })
            with engine.db.write() as conn:
                conn.execute("UPDATE cases SET path='/api/evil' WHERE id=?", (tamper_ids[0],))
            done_tp = finish(app, client, admin, run_tp["id"])
            c.check(done_tp["status"] == "completed" and done_tp["verdict"] == "inconclusive",
                    "案例被篡改 → 作业跳过 → 门禁 inconclusive")
            dt = client.get(f"/api/v1/runs/{run_tp['id']}/results/{tamper_ids[0]}", headers=H(auditor)).json()
            c.check(dt["status"] == "skipped" and dt["error"]["kind"] == "case_tampered",
                    "结果错误原因 case_tampered")
            report = client.get("/api/v1/admin/verify", headers=H(admin)).json()
            codes = {e["code"] for e in report["errors"]}
            c.check(report["ok"] is False and "case_sha_mismatch" in codes and "run_case_tampered" in codes,
                    "巡检同时报 case_sha_mismatch 与 run_case_tampered")

            # ------------------------------------------------------------------
            print("\n[场景 9] 瞬时失败重试与审计链、指标")
            attempts = {"n": 0}

            def flaky(m, p, q, h, b):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise DropConnection()
                return 200, {}, {"ok": True}

            target.responder = flaky
            retry_ids = ingest(client, writer, [make_case("r1", path="/api/retry", resp_body={"ok": True})],
                               source="retry", batch_id="scn-retry")["case_ids"]
            run_r = create_run(client, releaser, {
                "name": "retry-run", "baseline_mode": "recorded",
                "candidate_target_id": t_cand["id"], "policy_id": p_strict["id"],
                "policy_version": 4, "case_ids": retry_ids,
                "options": {"retries": 2, "timeout_ms": 1000},
            })
            done_r = finish(app, client, admin, run_r["id"])
            c.check(done_r["verdict"] == "pass" and attempts["n"] == 2, "瞬时传输错误重试一次后成功")
            audit = client.get("/api/v1/audit", headers=H(auditor), params={"limit": 200}).json()
            actions = {item["action"] for item in audit["items"]}
            c.check({"cases.ingested", "target.created", "policy.created", "run.created",
                     "cluster.triaged", "gate.evaluated", "run.cancelled", "run.completed"} <= actions,
                    "审计日志覆盖全生命周期动作")
            verify = client.get("/api/v1/audit/verify", headers=H(auditor)).json()
            c.check(verify["ok"] is True and verify["checked"] == verify["total"], "审计哈希链全量校验通过")
            mtext = client.get("/metrics", headers=H(metrics_key)).text
            c.check("refract_runs_created_total" in mtext and "refract_gate_verdicts_total" in mtext
                    and "refract_job_lease_lost_total" in mtext, "Prometheus 指标输出关键计数器")
            r = client.get("/api/v1/overview", headers=H(rl_key))
            c.check(r.status_code == 429, "限流耗尽的 Key 继续 429（refill=0）")
            ov = client.get("/api/v1/overview", headers=H(admin)).json()
            c.check(ov["cases"] >= 10 and ov["runs"]["total"] >= 6 and ov["audit"]["entries"] >= 20,
                    "概览计数覆盖案例/运行/审计")
            c.check(ov["blobs"]["count"] >= 5 and ov["blobs"]["ratio"] is not None,
                    "内容块按 sha256 内容寻址计费与统计可用")
            time.sleep(0.01)
            final = client.get("/api/v1/admin/verify", headers=H(admin)).json()
            c.check(final["ok"] is False and any(e["code"] == "case_sha_mismatch" for e in final["errors"]),
                    "最终巡检仍如实报告被篡改的案例")
        finally:
            target.close()
            client.__exit__(None, None, None)
            app.state.db.close()

    print(f"\n演练结果：{c.passed} 项通过，{len(c.failed)} 项失败")
    if c.failed:
        for item in c.failed:
            print(f"  - {item}")
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
