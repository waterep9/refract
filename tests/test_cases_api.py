"""案例摄入：批次/案例幂等、内容冲突整批回滚、校验、脱敏落库、内容块去重与查询。"""

from __future__ import annotations

import gzip
import json
import sqlite3

from helpers import get, ingest, make_case, post


def _db_rows(env, sql, params=()):
    conn = sqlite3.connect(str(env.db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def test_ingest_accepts_and_lists(env, roles):
    payload = ingest(env, [make_case("k1", path="/api/a"), make_case("k2", path="/api/b")],
                     source="svc-a", batch_id="b1", token=roles.recorder)
    assert payload["accepted"] == 2 and payload["duplicates"] == 0 and payload["total"] == 2
    assert len(payload["case_ids"]) == 2 and len(payload["content_sha"]) == 16

    listing = get(env, "/api/v1/cases", roles.recorder).json()
    assert listing["total"] == 2
    assert [i["case_key"] for i in listing["items"]] == ["k1", "k2"]
    assert listing["items"][0]["method"] == "GET"


def test_batch_replay_same_payload_is_idempotent(env):
    body = {"batch_id": "b1", "source": "svc", "cases": [make_case("k1")]}
    first = post(env, "/api/v1/cases/ingest", env.admin, body)
    assert first.status_code == 200
    second = post(env, "/api/v1/cases/ingest", env.admin, body)
    assert second.status_code == 200
    assert second.headers.get("idempotent-replay") == "true"
    assert second.json() == first.json()
    assert get(env, "/api/v1/cases", env.admin).json()["total"] == 1


def test_batch_conflict_rejected(env):
    post(env, "/api/v1/cases/ingest", env.admin, {"batch_id": "b1", "source": "svc", "cases": [make_case("k1")]})
    resp = post(env, "/api/v1/cases/ingest", env.admin,
                {"batch_id": "b1", "source": "svc", "cases": [make_case("k1", path="/other")]})
    assert resp.status_code == 409
    assert resp.json()["error"] == "batch_conflict"


def test_duplicate_case_same_content_counted(env):
    case = make_case("k1")
    ingest(env, [case], batch_id="b1")
    payload = ingest(env, [case, make_case("k2")], batch_id="b2")
    assert payload["accepted"] == 1 and payload["duplicates"] == 1


def test_case_conflict_rolls_back_whole_batch(env):
    ingest(env, [make_case("k1", path="/api/a")], batch_id="b1")
    resp = post(env, "/api/v1/cases/ingest", env.admin, {
        "batch_id": "b2", "source": "svc",
        "cases": [make_case("new-one", path="/api/new"), make_case("k1", path="/api/changed")],
    })
    assert resp.status_code == 409
    body = resp.json()
    assert body["error"] == "case_conflict" and body["case_key"] == "k1" and body["index"] == 1
    listing = get(env, "/api/v1/cases", env.admin).json()
    assert listing["total"] == 1
    assert listing["items"][0]["case_key"] == "k1"
    # 失败的批次不留下 ingest_batches 记录，也不留下孤儿 blob
    assert _db_rows(env, "SELECT COUNT(*) AS c FROM ingest_batches")[0]["c"] == 1
    assert _db_rows(env, "SELECT COUNT(*) AS c FROM blobs")[0]["c"] == 1  # 只含 k1 的响应体（GET 无请求体）


def test_idempotency_key_on_ingest(env):
    body = {"batch_id": "b1", "source": "svc", "cases": [make_case("k1")]}
    first = post(env, "/api/v1/cases/ingest", env.admin, body, idem="idem-1")
    assert first.status_code == 200 and "idempotent-replay" not in first.headers
    second = post(env, "/api/v1/cases/ingest", env.admin, body, idem="idem-1")
    assert second.status_code == 200 and second.headers["idempotent-replay"] == "true"
    assert second.json() == first.json()
    resp = post(env, "/api/v1/cases/ingest", env.admin,
                {"batch_id": "b2", "source": "svc", "cases": [make_case("k9")]}, idem="idem-1")
    assert resp.status_code == 409
    assert resp.json()["error"] == "idempotency_conflict"


def test_invalid_cases_rejected(env):
    base = make_case("k1")
    cases = []

    def with_field(**changes):
        c = json.loads(json.dumps(base))
        c.update(changes)
        return c

    cases.append(("bad method", with_field(method="TRACE")))
    cases.append(("relative path", with_field(path="api/x")))
    cases.append(("path traversal", with_field(path="/api/../admin")))
    cases.append(("path dot", with_field(path="/api/./x")))
    cases.append(("path double slash", with_field(path="/api//x")))
    cases.append(("path query", with_field(path="/api/x?y=1")))
    cases.append(("path space", with_field(path="/api/x y")))
    cases.append(("query fragment", with_field(query="a=1#frag")))
    cases.append(("bad status", with_field(response={"status": 99, "headers": {}, "body": ""})))
    cases.append(("status bool", with_field(response={"status": True, "headers": {}, "body": ""})))
    cases.append(("bad case_key", with_field(case_key="has space")))
    for idx, (label, case) in enumerate(cases):
        resp = post(env, "/api/v1/cases/ingest", env.admin,
                    {"batch_id": f"b-{idx}", "source": "svc", "cases": [case]})
        assert resp.status_code in (400, 422), f"{label}: {resp.text}"
        assert resp.json()["error"] in ("invalid_case", "invalid_request"), f"{label}: {resp.text}"
    assert get(env, "/api/v1/cases", env.admin).json()["total"] == 0


def test_batch_level_validation(env):
    assert post(env, "/api/v1/cases/ingest", env.admin, {"batch_id": "b1", "source": "svc", "cases": []}).status_code == 422
    assert post(env, "/api/v1/cases/ingest", env.admin,
                {"batch_id": "bad id", "source": "svc", "cases": [make_case("k")]}).json()["error"] == "invalid_batch_id"
    assert post(env, "/api/v1/cases/ingest", env.admin,
                {"batch_id": "b1", "source": "bad source", "cases": [make_case("k")]}).json()["error"] == "invalid_name"


def test_case_body_size_limit(tmp_path):
    from conftest import build_env
    e = build_env(tmp_path, max_case_body_bytes=64)
    try:
        big = "x" * 200
        resp = post(e, "/api/v1/cases/ingest", e.admin, {
            "batch_id": "b1", "source": "svc",
            "cases": [make_case("k", body=big)],
        })
        assert resp.status_code == 422 and resp.json()["error"] == "case_too_large"
        resp = post(e, "/api/v1/cases/ingest", e.admin, {
            "batch_id": "b1", "source": "svc",
            "cases": [make_case("k", resp_body=big)],
        })
        assert resp.status_code == 422 and resp.json()["error"] == "case_too_large"
    finally:
        e.close()


def test_batch_too_large(tmp_path):
    from conftest import build_env
    e = build_env(tmp_path, max_cases_per_batch=2)
    try:
        resp = post(e, "/api/v1/cases/ingest", e.admin, {
            "batch_id": "b1", "source": "svc",
            "cases": [make_case("k1"), make_case("k2"), make_case("k3")],
        })
        assert resp.status_code == 422 and resp.json()["error"] == "batch_too_large"
    finally:
        e.close()


def test_redaction_at_ingest_and_in_storage(env):
    case = make_case(
        "pii-1",
        method="POST",
        path="/api/users",
        headers={"authorization": "Bearer super-secret-token-123", "cookie": "sid=abc",
                 "content-type": "application/json", "accept": "application/json"},
        body={"email": "alice@example.com", "phone": "13912345678", "password": "hunter2",
              "note": "联系 bob@example.com"},
        resp_headers={"content-type": "application/json", "set-cookie": "sid=xyz",
                      "location": "https://svc.test/u/alice@example.com"},
        resp_body={"id": "u_1", "email": "alice@example.com", "token": "tok_live_123",
                   "id_card": "110101199003071234"},
    )
    payload = ingest(env, [case], batch_id="b-pii")
    detail = get(env, f"/api/v1/cases/{payload['case_ids'][0]}", env.admin).json()
    assert detail["request_headers"] == {"accept": "application/json", "content-type": "application/json"}
    req_body = json.loads(detail["request_body_preview"])
    assert req_body["email"] == "[REDACTED:email]"
    assert req_body["phone"] == "[REDACTED:phone]"
    assert req_body["password"] == "[REDACTED:field]"
    assert req_body["note"] == "联系 [REDACTED:email]"
    resp_body = json.loads(detail["baseline_body_preview"])
    assert resp_body["email"] == "[REDACTED:email]"
    assert resp_body["token"] == "[REDACTED:field]"
    assert resp_body["id_card"] == "[REDACTED:field]"
    assert detail["baseline_headers"] == {"content-type": "application/json", "location": "https://svc.test/u/[REDACTED:email]"}
    # 原始 PII 不会以明文出现在任何 blob 中
    for row in _db_rows(env, "SELECT stored FROM blobs"):
        raw = gzip.decompress(row["stored"]).decode("utf-8")
        for secret in ("alice@example.com", "13912345678", "hunter2", "tok_live_123",
                       "110101199003071234", "super-secret-token-123", "sid=xyz"):
            assert secret not in raw, secret


def test_blob_dedupe_for_identical_bodies(env):
    c1 = make_case("k1", method="POST", path="/api/x", body={"q": 1},
                   resp_body={"ok": True, "path": "/api/x"})
    c2 = make_case("k2", method="POST", path="/api/x", body={"q": 1},
                   resp_body={"ok": True, "path": "/api/x"})
    ingest(env, [c1, c2], batch_id="b1")
    # 请求体（相同）与响应体（相同）各 1 个 blob
    assert _db_rows(env, "SELECT COUNT(*) AS c FROM blobs")[0]["c"] == 2
    assert env.engine.overview()["blobs"]["count"] == 2


def test_list_cases_filters_and_pagination(env):
    ingest(env, [
        make_case("a1", path="/api/a/1"),
        make_case("a2", path="/api/a/2"),
        make_case("b1", method="POST", path="/api/b/1", body="{}"),
    ], source="svc-a", batch_id="b1")
    ingest(env, [make_case("c1", path="/api/c/1")], source="svc-b", batch_id="b2")

    assert get(env, "/api/v1/cases", env.admin, {"source": "svc-a"}).json()["total"] == 3
    assert get(env, "/api/v1/cases", env.admin, {"method": "POST"}).json()["total"] == 1
    r = get(env, "/api/v1/cases", env.admin, {"path_prefix": "/api/a"}).json()
    assert r["total"] == 2 and {i["case_key"] for i in r["items"]} == {"a1", "a2"}
    # LIKE 通配符按字面处理
    assert get(env, "/api/v1/cases", env.admin, {"path_prefix": "/api/%"}).json()["total"] == 0
    page = get(env, "/api/v1/cases", env.admin, {"limit": 2, "offset": 2}).json()
    assert page["total"] == 4 and len(page["items"]) == 2
    bad = get(env, "/api/v1/cases", env.admin, {"path_prefix": "api/a"})
    assert bad.status_code == 422 and bad.json()["error"] == "invalid_filter"


def test_unknown_case_404(env):
    resp = get(env, "/api/v1/cases/case_missing", env.admin)
    assert resp.status_code == 404 and resp.json()["error"] == "case_not_found"
