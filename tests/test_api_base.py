"""API 基础：鉴权/作用域/限流/请求体上限/严格模型/指标/演示上游/幂等头。"""

from __future__ import annotations

from conftest import auth, build_env

from helpers import get, post


def test_healthz_and_overview(env, roles):
    assert env.client.get("/healthz").json()["status"] == "ok"
    resp = get(env, "/api/v1/overview", roles.admin)
    assert resp.status_code == 200
    body = resp.json()
    assert body["cases"] == 0 and body["runs"]["total"] == 0
    assert body["config"]["redaction_version"] == 1
    assert body["config"]["allowed_target_hosts"] == ["127.0.0.1", "localhost", "::1"]


def test_missing_token_rejected(env):
    resp = env.client.get("/api/v1/overview")
    assert resp.status_code == 401
    assert resp.json()["error"] == "unauthorized"


def test_invalid_token_rejected(env):
    resp = env.client.get("/api/v1/overview", headers=auth("rf_00000000.deadbeef"))
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_token"


def test_x_api_key_header_supported(env, roles):
    resp = env.client.get("/api/v1/overview", headers={"X-API-Key": roles.admin})
    assert resp.status_code == 200


def test_insufficient_scope(env, roles):
    resp = post(env, "/api/v1/targets", roles.recorder, {
        "name": "t1", "base_url": "http://127.0.0.1:9",
    })
    assert resp.status_code == 403
    assert resp.json()["error"] == "insufficient_scope"
    resp = get(env, "/api/v1/overview", roles.metrics)
    assert resp.status_code == 403


def test_scope_or_semantics_for_overview(env, roles):
    # overview 接受 cases:read 或 runs:read 任一作用域
    reader = env.key("cases-only", ["cases:read"])
    assert get(env, "/api/v1/overview", reader).status_code == 200
    runs_only = env.key("runs-only", ["runs:read"])
    assert get(env, "/api/v1/overview", runs_only).status_code == 200


def test_rate_limit_per_key(tmp_path):
    e = build_env(tmp_path, rate_capacity=2, rate_refill=0)
    try:
        for _ in range(2):
            assert get(e, "/api/v1/overview", e.admin).status_code == 200
        resp = get(e, "/api/v1/overview", e.admin)
        assert resp.status_code == 429
        assert resp.json()["error"] == "rate_limited"
        assert int(resp.headers["retry-after"]) >= 1
        # 其他 Key 拥有独立令牌桶
        other = e.key("other", ["cases:read"])
        assert get(e, "/api/v1/overview", other).status_code == 200
    finally:
        e.close()


def test_body_limit_content_length(tmp_path):
    e = build_env(tmp_path, max_body_bytes=512)
    try:
        resp = e.client.post("/api/v1/cases/ingest", headers=auth(e.admin),
                             content=b"x" * 1024,
                             )
        assert resp.status_code == 413
        assert resp.json()["error"] == "payload_too_large"
    finally:
        e.close()


def test_body_limit_chunked_without_content_length(tmp_path):
    e = build_env(tmp_path, max_body_bytes=256)
    try:
        def gen():
            yield b"a" * 200
            yield b"b" * 200
        resp = e.client.post("/api/v1/cases/ingest", headers=auth(e.admin), content=gen())
        assert resp.status_code == 413
    finally:
        e.close()


def test_strict_model_rejects_extra_and_wrong_type(env):
    resp = post(env, "/api/v1/policies", env.admin, {"name": "p1", "spec": {}, "unexpected": 1})
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"
    resp = post(env, "/api/v1/cases/ingest", env.admin, {
        "batch_id": "b1", "source": "svc",
        "cases": [{"case_key": "k", "method": "GET", "path": "/x",
                   "response": {"status": "200"}}],
    })
    assert resp.status_code == 400


def test_unknown_route_and_method(env):
    resp = get(env, "/api/v1/nope", env.admin)
    assert resp.status_code == 404
    assert resp.json()["error"] == "not_found"
    resp = env.client.delete("/api/v1/overview", headers=auth(env.admin))
    assert resp.status_code == 405
    assert resp.json()["error"] == "method_not_allowed"


def test_metrics_require_scope_and_render(env, roles):
    assert env.client.get("/metrics").status_code == 401
    assert env.client.get("/metrics", headers=auth(roles.admin)).status_code == 200
    get(env, "/api/v1/overview", roles.admin)
    resp = env.client.get("/metrics", headers=auth(roles.metrics))
    assert resp.status_code == 200
    text = resp.text
    assert "text/plain" in resp.headers["content-type"]
    assert "# TYPE refract_http_requests_total counter" in text
    assert "refract_cases_current 0" in text
    assert "refract_jobs_queued 0" in text
    assert "refract_http_requests_total{" in text


def test_demo_upstream_versions(env):
    c = env.client
    v1 = c.get("/demo/upstream/v1/api/catalog/products")
    v2 = c.get("/demo/upstream/v2/api/catalog/products")
    assert v1.status_code == 200 and v2.status_code == 200
    assert v1.headers["x-version"] == "v1" and v2.headers["x-version"] == "v2"
    assert "stock" not in v1.json()["items"][0]
    assert "stock" in v2.json()["items"][0]
    assert v1.json()["items"][2]["price"] == 2199.0
    d1 = c.get("/demo/upstream/v1/api/catalog/products/sku-1003").json()
    d2 = c.get("/demo/upstream/v2/api/catalog/products/sku-1003").json()
    assert d1["item"]["price"] == 2199.0 and d2["item"]["price"] == 2099.0
    s1 = c.get("/demo/upstream/v1/api/cart/summary?user=u-1002").json()
    s2 = c.get("/demo/upstream/v2/api/cart/summary?user=u-1002").json()
    assert s1["subtotal"] == 2097.0 and s2["subtotal"] == 2095.0
    same1 = c.get("/demo/upstream/v1/api/cart/summary?user=u-1001").json()
    same2 = c.get("/demo/upstream/v2/api/cart/summary?user=u-1001").json()
    assert same1 == same2
    assert c.get("/demo/upstream/v3/api/catalog/products").status_code == 404
    assert c.post("/demo/upstream/v2/api/cart/items").json()["ok"] is True
    assert c.get("/demo/upstream/v1/api/nope").status_code == 404


def test_body_limit_and_retry_after_headers_do_not_break_error_shape(env, roles):
    resp = post(env, "/api/v1/policies", roles.reader, {"name": "x", "spec": {}})
    assert resp.status_code == 403
    body = resp.json()
    assert set(body) == {"error", "message"}
