"""目标（SSRF 防护/写保护/版本）与策略（不可变版本/校验/试算）API 测试。"""

from __future__ import annotations

import socket

from helpers import get, make_policy, make_target, patch, post


class _Stub:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# ---------------------------------------------------------------------------
# 目标
# ---------------------------------------------------------------------------


def test_target_create_masks_headers_and_versions(env, roles):
    resp = post(env, "/api/v1/targets", roles.releaser, {
        "name": "catalog-b", "base_url": "http://127.0.0.1:8080/demo/v2/",
        "headers": {"Authorization": "Bearer top-secret", "X-Tenant": "acme"},
        "allow_mutating": False, "description": "候选版本",
    })
    assert resp.status_code == 201, resp.text
    target = resp.json()["target"]
    assert target["base_url"] == "http://127.0.0.1:8080/demo/v2"  # 末尾斜杠去掉
    assert target["header_names"] == ["authorization", "x-tenant"]
    assert "headers" not in target and "top-secret" not in json_dumps(resp.json())
    assert target["version"] == 1

    listing = get(env, "/api/v1/targets", roles.reader).json()
    assert len(listing["items"]) == 1
    assert "top-secret" not in json_dumps(listing)

    audit = get(env, "/api/v1/audit", env.admin, {"action": "target.created"}).json()
    assert audit["total"] == 1
    assert "top-secret" not in json_dumps(audit)
    assert audit["items"][0]["detail"]["header_names"] == ["authorization", "x-tenant"]


def json_dumps(obj) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False)


def test_target_rejects_ssrf_and_bad_urls(env):
    bad_urls = [
        ("http://169.254.169.254/latest/meta-data", "target_host_not_allowed"),
        ("http://example.com/api", "target_host_not_allowed"),
        ("https://evil.test", "target_host_not_allowed"),
        ("ftp://127.0.0.1/x", "invalid_target_url"),
        ("http://user:pass@127.0.0.1:8080", "invalid_target_url"),
        ("http://127.0.0.1:8080/x?a=1", "invalid_target_url"),
        ("http://127.0.0.1:8080/x#f", "invalid_target_url"),
        ("http://127.0.0.1:8080/a/../b", "invalid_target_url"),
        ("http://", "invalid_target_url"),
        ("not a url", "invalid_target_url"),
        (" http://127.0.0.1:8080", "invalid_target_url"),
    ]
    for idx, (url, code) in enumerate(bad_urls):
        resp = post(env, "/api/v1/targets", env.admin, {"name": f"t{idx}", "base_url": url})
        assert resp.status_code == 422, f"{url}: {resp.text}"
        assert resp.json()["error"] == code, f"{url}: {resp.text}"


def test_target_header_validation(env):
    resp = post(env, "/api/v1/targets", env.admin, {
        "name": "t1", "base_url": "http://127.0.0.1:9", "headers": {"Host": "evil"},
    })
    assert resp.status_code == 422 and resp.json()["error"] == "invalid_target_headers"
    resp = post(env, "/api/v1/targets", env.admin, {
        "name": "t1", "base_url": "http://127.0.0.1:9", "headers": {"bad name": "x"},
    })
    assert resp.status_code == 422
    resp = post(env, "/api/v1/targets", env.admin, {
        "name": "t1", "base_url": "http://127.0.0.1:9", "headers": {"x-a": "line\nbreak"},
    })
    assert resp.status_code == 422
    resp = post(env, "/api/v1/targets", env.admin, {
        "name": "t1", "base_url": "http://127.0.0.1:9",
        "headers": {f"x-h{i}": "v" for i in range(21)},
    })
    assert resp.status_code == 422


def test_target_name_rules_and_duplicates(env):
    make_target(env, _Stub("http://127.0.0.1:9"), name="dup")
    resp = post(env, "/api/v1/targets", env.admin, {"name": "dup", "base_url": "http://127.0.0.1:9"})
    assert resp.status_code == 409 and resp.json()["error"] == "target_name_exists"
    resp = post(env, "/api/v1/targets", env.admin, {"name": "-bad", "base_url": "http://127.0.0.1:9"})
    assert resp.status_code == 422 and resp.json()["error"] == "invalid_name"
    resp = post(env, "/api/v1/targets", env.admin, {"name": "t2", "base_url": "http://127.0.0.1:9",
                                                    "description": "x" * 501})
    assert resp.status_code == 422 and resp.json()["error"] == "invalid_description"


def test_target_update_bumps_version(env):
    t = make_target(env, _Stub("http://127.0.0.1:9"), name="upd",
                    headers={"x-a": "1"})
    tid = t["id"]
    resp = patch(env, f"/api/v1/targets/{tid}", env.admin, {"base_url": "http://127.0.0.1:10/v2",
                                                            "headers": {"x-b": "2"}})
    assert resp.status_code == 200, resp.text
    view = resp.json()["target"]
    assert view["version"] == 2 and view["header_names"] == ["x-b"]
    assert view["base_url"] == "http://127.0.0.1:10/v2"
    audit = get(env, "/api/v1/audit", env.admin, {"action": "target.updated"}).json()
    detail = audit["items"][0]["detail"]
    assert set(detail["fields"]) == {"base_url", "headers"}
    assert "x-a" not in json_dumps(detail) and "x-b" not in json_dumps(detail)
    empty = patch(env, f"/api/v1/targets/{tid}", env.admin, {})
    assert empty.status_code == 422 and empty.json()["error"] == "no_fields"
    missing = patch(env, "/api/v1/targets/tgt_missing", env.admin, {"description": "x"})
    assert missing.status_code == 404 and missing.json()["error"] == "target_not_found"


def test_target_probe_ok_and_failure(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"probe": True})
    t = make_target(env, target_server, name="probe-ok")
    resp = post(env, f"/api/v1/targets/{t['id']}/probe", env.admin, {"path": "/healthz"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["ok"] is True and body["status"] == 200
    calls = target_server.calls()
    assert calls[-1]["path"] == "/healthz" and calls[-1]["method"] == "GET"

    dead = make_target(env, _Stub(f"http://127.0.0.1:{_closed_port()}"), name="probe-dead")
    resp = post(env, f"/api/v1/targets/{dead['id']}/probe", env.admin, {})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False and body["error_kind"] in ("connect_error", "timeout")

    bad = post(env, f"/api/v1/targets/{t['id']}/probe", env.admin, {"path": "no-slash"})
    assert bad.status_code == 422


# ---------------------------------------------------------------------------
# 策略
# ---------------------------------------------------------------------------


def test_policy_create_defaults_and_list(env, roles):
    created = make_policy(env, "strict", None, token=roles.releaser)
    policy = created["policy"]
    version = created["version"]
    assert policy["name"] == "strict" and policy["latest_version"] == 1
    assert version["version"] == 1 and version["parent_version"] is None
    assert version["spec"]["status_match"] == "exact"
    assert version["spec"]["header_allowlist"] == ["content-type"]
    assert version["spec"]["body"]["ignore_paths"] == []
    listing = get(env, "/api/v1/policies", roles.reader).json()
    assert listing["items"][0]["latest_version"] == 1
    detail = get(env, f"/api/v1/policies/{policy['id']}", roles.reader).json()
    assert detail["latest"]["version"] == 1 and len(detail["versions"]) == 1


def test_policy_validation_fail_closed(env):
    bad_specs = [
        {"status_match": "nope"},
        {"unknown": 1},
        {"header_allowlist": []},
        {"header_allowlist": ["x-secret"]},
        {"body": {"mode": "yaml"}},
        {"body": {"ignore_paths": ["items"]}},
        {"body": {"keyed_paths": {"$.items": "bad key"}}},
        {"body": {"unordered_paths": ["$.a"], "keyed_paths": {"$.a": "id"}}},
        {"body": {"numeric_tolerance": {"abs": -1}}},
        {"body": {"max_diffs": 999}},
    ]
    for idx, spec in enumerate(bad_specs):
        resp = post(env, "/api/v1/policies", env.admin, {"name": f"p{idx}", "spec": spec})
        assert resp.status_code == 422, f"{spec}: {resp.text}"
        assert resp.json()["error"] == "invalid_policy"
    assert get(env, "/api/v1/policies", env.admin).json()["items"] == []
    assert post(env, "/api/v1/policies", env.admin, {"name": "Bad Name", "spec": {}}).status_code == 422
    resp = post(env, "/api/v1/policies", env.admin, {"name": "dup", "spec": {}})
    assert resp.status_code == 201
    assert post(env, "/api/v1/policies", env.admin, {"name": "dup", "spec": {}}).status_code == 409


def test_policy_versions_are_immutable_and_conflict_checked(env):
    created = make_policy(env, "p", {"body": {"ignore_paths": ["$.meta"]}})
    pid = created["policy"]["id"]
    resp = post(env, f"/api/v1/policies/{pid}/versions", env.admin, {
        "spec": {"body": {"ignore_paths": ["$.meta", "$.trace"]}},
        "parent_version": 1, "note": "加一条忽略",
    })
    assert resp.status_code == 201, resp.text
    v2 = resp.json()["version"]
    assert v2["version"] == 2 and v2["parent_version"] == 1
    # 旧版本内容保持不变
    v1 = get(env, f"/api/v1/policies/{pid}/versions/1", env.admin).json()["version"]
    assert v1["spec"]["body"]["ignore_paths"] == ["$.meta"]
    # 陈旧 parent_version 冲突
    stale = post(env, f"/api/v1/policies/{pid}/versions", env.admin, {
        "spec": {"body": {"ignore_paths": ["$.x"]}}, "parent_version": 1,
    })
    assert stale.status_code == 409
    assert stale.json()["error"] == "policy_version_conflict" and stale.json()["latest_version"] == 2
    # 无变化直接拒绝
    same = post(env, f"/api/v1/policies/{pid}/versions", env.admin, {
        "spec": {"body": {"ignore_paths": ["$.meta", "$.trace"]}},
    })
    assert same.status_code == 409 and same.json()["error"] == "policy_no_change"
    assert get(env, f"/api/v1/policies/{pid}/versions/9", env.admin).status_code == 404
    assert get(env, "/api/v1/policies/pol_missing", env.admin).status_code == 404
    assert post(env, "/api/v1/policies/pol_missing/versions", env.admin, {"spec": {}}).status_code == 404


def test_policy_preview_diff_matches_engine(env):
    base_policy = make_policy(env, "preview", {})["policy"]["id"]
    body = {
        "policy_id": base_policy, "policy_version": 1,
        "baseline": {"status": 200, "headers": {"content-type": "application/json"},
                     "body": '{"items":[{"id":1,"price":10}],"v":1}'},
        "candidate": {"status": 200, "headers": {"content-type": "application/json"},
                      "body": '{"items":[{"id":1,"price":11,"stock":2}],"v":1}'},
    }
    resp = post(env, "/api/v1/policies/preview-diff", env.admin, body)
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["equal"] is False and len(out["diffs"]) == 2
    assert out["patterns"] == ["$.items[*].price", "$.items[*].stock"]
    assert out["fingerprint"] is not None

    tolerant = make_policy(env, "tolerant", {"body": {"ignore_paths": ["$.items[*].stock"],
                                                      "numeric_tolerance": {"abs": 1}}})
    body2 = dict(body, policy_id=tolerant["policy"]["id"])
    out2 = post(env, "/api/v1/policies/preview-diff", env.admin, body2).json()
    assert out2["equal"] is True and out2["fingerprint"] is None

    bad = post(env, "/api/v1/policies/preview-diff", env.admin, dict(body, policy_version=7))
    assert bad.status_code == 404 and bad.json()["error"] == "policy_version_not_found"
    forbidden = post(env, "/api/v1/policies/preview-diff", env.key("cases-only", ["cases:read"]), body)
    assert forbidden.status_code == 403
