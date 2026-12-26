"""回放运行端到端测试：对比 → 聚类 → 人工判定 → 策略提升 → 门禁；熔断、超时、重试、取消、租约围栏与篡改。"""

from __future__ import annotations

import socket
import time

from conftest import TargetHTTPServer, DropConnection, build_env

from helpers import create_run, drive, finish_run, get, ingest, make_case, make_policy, make_target, patch, post


class _Stub:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _prepare(env, server, cases, *, policy_spec=None, responder=None, allow_mutating=False,
             target_path="", target_headers=None, source="svc"):
    if responder is not None:
        server.responder = responder
    payload = ingest(env, cases, source=source, batch_id=f"batch-{len(cases)}")
    target = make_target(env, server, name="cand", path=target_path, headers=target_headers,
                         allow_mutating=allow_mutating)
    policy = make_policy(env, "pol", policy_spec or {})["policy"]["id"]
    return payload["case_ids"], target["id"], policy


def _triage(env, run_id, fingerprint, decision="expected", reason="已知变化", promote=False,
            token=None, expect=200):
    resp = post(env, f"/api/v1/runs/{run_id}/clusters/{fingerprint}/triage", token or env.admin,
                {"decision": decision, "reason": reason, "promote_to_policy": promote})
    assert resp.status_code == expect, resp.text
    return resp.json()


def _evaluate(env, run_id, token=None, expect=200):
    resp = post(env, f"/api/v1/runs/{run_id}/gate/evaluate", token or env.admin, {})
    assert resp.status_code == expect, resp.text
    return resp.json()


# ---------------------------------------------------------------------------
# 主流程：匹配 / 差异 / 聚类 / 判定 / 门禁
# ---------------------------------------------------------------------------


def test_match_run_completes_and_passes(env, roles, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True, "path": p})
    ids, tid, pid = _prepare(env, target_server, [make_case("k1", path="/api/x"), make_case("k2", path="/api/x")])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids, token=roles.releaser)
    assert run["status"] == "queued" and run["case_count"] == 2
    assert run["counts"] == {"completed": 0, "matched": 0, "mismatched": 0, "error": 0, "skipped": 0}
    assert run["verdict"] is None and run["policy"]["spec_sha"]

    done = finish_run(env, run["id"])
    assert done["status"] == "completed"
    assert done["counts"] == {"completed": 2, "matched": 2, "mismatched": 0, "error": 0, "skipped": 0}
    assert done["verdict"] == "pass"
    assert done["breaker"] == {"open": False, "reason": None}
    assert done["clusters"] == {"total": 0, "open": 0}
    assert done["started_at"] is not None and done["finished_at"] is not None
    assert len(done["gate_history"]) == 1
    gate = done["gate_history"][0]
    assert gate["seq"] == 1 and gate["trigger"] == "auto" and gate["verdict"] == "pass"
    assert gate["reasons"] == []
    assert gate["metrics"]["coverage"] == 1.0 and gate["metrics"]["mismatch_ratio"] == 0.0
    assert len(target_server.calls()) == 2

    results = get(env, f"/api/v1/runs/{run['id']}/results", roles.reader).json()
    assert results["total"] == 2
    assert all(i["status"] == "match" and i["fingerprint"] is None for i in results["items"])
    detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", roles.reader).json()
    assert detail["status"] == "match" and detail["diffs"] == [] and detail["cluster"] is None
    assert detail["case"]["source"] == "svc" and detail["case"]["path"] == "/api/x"

    audit_actions = [a["action"] for a in get(env, "/api/v1/audit", env.admin, {"target": run["id"]}).json()["items"]]
    assert "run.completed" in audit_actions and "run.created" in audit_actions
    assert env.engine.verify_all()["ok"] is True


def test_mismatch_fails_gate_then_triage_and_reevaluate(env, roles, target_server):
    def responder(method, path, query, headers, body):
        if path == "/api/a":
            return 200, {}, {"ok": True, "v": 2}
        return 200, {}, {"ok": True}

    cases = [
        make_case("a", path="/api/a", resp_body={"ok": True, "v": 1}),
        make_case("b", path="/api/b", resp_body={"ok": True}),
        make_case("b2", path="/api/b", resp_body={"ok": True}),
    ]
    ids, tid, pid = _prepare(env, target_server, cases, responder=responder)
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    done = finish_run(env, run["id"])
    assert done["status"] == "completed" and done["verdict"] == "fail"
    assert done["counts"]["matched"] == 2 and done["counts"]["mismatched"] == 1
    reasons = done["latest_gate"]["reasons"]
    assert [r["code"] for r in reasons] == ["mismatch_ratio_exceeded"]
    assert reasons[0]["actual"] == round(1 / 3, 6) and reasons[0]["threshold"] == 0.0
    assert done["clusters"] == {"total": 1, "open": 1}

    clusters = get(env, f"/api/v1/runs/{run['id']}/clusters", roles.reader).json()
    assert clusters["total"] == 1
    cl = clusters["items"][0]
    fp = cl["fingerprint"]
    assert cl["kinds"] == ["value_changed"] and cl["patterns"] == ["$.v"]
    assert cl["paths"] == ["$.v"] and cl["case_count"] == 1
    assert cl["sample_cases"] == [ids[0]]
    assert cl["triage"] == {"decision": "open", "reason": "", "actor": None, "updated_at": None}

    detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", env.admin).json()
    assert detail["status"] == "mismatch" and detail["fingerprint"] == fp
    assert detail["diffs"] == [{"path": "$.v", "kind": "value_changed", "expected": 1, "actual": 2}]
    assert detail["cluster"]["triage"]["decision"] == "open"

    # 判定不自动改写历史门禁结论
    triaged = _triage(env, run["id"], fp, "expected", "v2 有意升级版本号", token=roles.releaser)
    assert triaged["triage"]["decision"] == "expected"
    assert triaged["promoted"] is None
    before = get(env, f"/api/v1/runs/{run['id']}", env.admin).json()
    assert before["verdict"] == "fail" and len(before["gate_history"]) == 1

    # 显式追加门禁评估：差异被豁免后通过
    ev = _evaluate(env, run["id"], token=roles.releaser)
    assert ev["verdict"] == "pass" and ev["evaluation"]["seq"] == 2
    assert ev["evaluation"]["trigger"] == "manual" and ev["evaluation"]["reasons"] == []
    assert ev["evaluation"]["metrics"]["suppressed"] == 1
    assert ev["evaluation"]["metrics"]["mismatch_ratio"] == 0.0
    after = get(env, f"/api/v1/runs/{run['id']}", env.admin).json()
    assert after["verdict"] == "pass" and len(after["gate_history"]) == 2
    actions = [a["action"] for a in get(env, "/api/v1/audit", env.admin, {"target": run["id"]}).json()["items"]]
    assert "gate.evaluated" in actions
    audit_cluster = get(env, "/api/v1/audit", env.admin, {"action": "cluster.triaged"}).json()
    assert audit_cluster["total"] == 1
    assert audit_cluster["items"][0]["detail"]["previous"] == "open"
    assert env.engine.verify_all()["ok"] is True


def test_triage_decisions_bug_noise_open(env, target_server):
    def responder(method, path, query, headers, body):
        return 200, {}, {"ok": True, "v": 2}

    ids, tid, pid = _prepare(env, target_server, [make_case("k", path="/api/a", resp_body={"ok": True, "v": 1})],
                             responder=responder)
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    finish_run(env, run["id"])
    fp = get(env, f"/api/v1/runs/{run['id']}/clusters", env.admin).json()["items"][0]["fingerprint"]

    _triage(env, run["id"], fp, "bug", "确认是回归缺陷")
    r1 = _evaluate(env, run["id"])["evaluation"]
    assert r1["seq"] == 2 and r1["verdict"] == "fail" and r1["metrics"]["suppressed"] == 0

    _triage(env, run["id"], fp, "noise", "上游时间字段不稳定")
    r2 = _evaluate(env, run["id"])["evaluation"]
    assert r2["seq"] == 3 and r2["verdict"] == "pass" and r2["metrics"]["suppressed"] == 1

    _triage(env, run["id"], fp, "open", "重新打开")
    r3 = _evaluate(env, run["id"])["evaluation"]
    assert r3["verdict"] == "fail" and r3["metrics"]["suppressed"] == 0
    run_after = get(env, f"/api/v1/runs/{run['id']}", env.admin).json()
    assert [g["verdict"] for g in run_after["gate_history"]] == ["fail", "fail", "pass", "fail"]
    assert env.engine.verify_all()["ok"] is True


def test_promote_cluster_to_policy_version_and_rerun(env, target_server):
    baseline = {"items": [{"id": 1, "price": 10}]}
    candidate = {"items": [{"id": 1, "price": 10, "stock": 5}]}
    ids, tid, pid = _prepare(
        env, target_server,
        [make_case("k1", path="/api/items", resp_body=baseline),
         make_case("k2", path="/api/items", resp_body=baseline)],
        responder=lambda m, p, q, h, b: (200, {}, candidate),
    )
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    finish_run(env, run["id"])
    cluster = get(env, f"/api/v1/runs/{run['id']}/clusters", env.admin).json()["items"][0]
    fp = cluster["fingerprint"]
    assert cluster["paths"] == ["$.items[*].stock"] and cluster["case_count"] == 2

    out = _triage(env, run["id"], fp, "expected", "新增库存字段", promote=True)
    promoted = out["promoted"]
    assert promoted["policy_id"] == pid and promoted["version"] == 2
    assert promoted["added_ignore_paths"] == ["$.items[*].stock"]
    pdetail = get(env, f"/api/v1/policies/{pid}", env.admin).json()
    assert pdetail["latest"]["version"] == 2
    assert pdetail["latest"]["spec"]["body"]["ignore_paths"] == ["$.items[*].stock"]
    assert "promoted from run" in pdetail["latest"]["note"]
    assert pdetail["versions"][0]["spec_sha"] != pdetail["versions"][1]["spec_sha"]

    # 再次提升：路径已在最新策略中（事务回滚，不产生版本 3）
    again = _triage(env, run["id"], fp, "expected", "重复提升", promote=True, expect=409)
    assert again["error"] == "policy_no_change"
    assert get(env, f"/api/v1/policies/{pid}", env.admin).json()["latest"]["version"] == 2

    # 新版本策略重跑 → 全部匹配
    run2 = create_run(env, name="run-tol", target_id=tid, policy_id=pid, policy_version=2, case_ids=ids)
    done2 = finish_run(env, run2["id"])
    assert done2["verdict"] == "pass" and done2["counts"]["matched"] == 2
    assert done2["clusters"]["total"] == 0
    assert env.engine.verify_all()["ok"] is True


def test_promote_non_promotable_cluster_conflict_rolls_back_triage(env, target_server):
    ids, tid, pid = _prepare(
        env, target_server,
        [make_case("k", path="/api/a", resp_body={"ok": True})],
        responder=lambda m, p, q, h, b: (500, {"Content-Type": "text/plain"}, '{"ok": true}'),
    )
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    finish_env = finish_run(env, run["id"])
    cluster = get(env, f"/api/v1/runs/{run['id']}/clusters", env.admin).json()["items"][0]
    assert cluster["patterns"] == ["$header.content-type", "$status"]
    assert cluster["paths"] == []
    resp = post(env, f"/api/v1/runs/{run['id']}/clusters/{cluster['fingerprint']}/triage", env.admin,
                {"decision": "bug", "reason": "500 回归", "promote_to_policy": True})
    assert resp.status_code == 409 and resp.json()["error"] == "no_promotable_paths"
    # 整个事务回滚：判定没有落库
    cl_after = get(env, f"/api/v1/runs/{run['id']}/clusters", env.admin).json()["items"][0]
    assert cl_after["triage"]["decision"] == "open" and cl_after["triage"]["reason"] == ""
    assert finish_env["verdict"] == "fail"


def test_triage_validation_and_unknown_cluster(env, target_server):
    ids, tid, pid = _prepare(
        env, target_server, [make_case("k", path="/api/a", resp_body={"ok": True})],
        responder=lambda m, p, q, h, b: (200, {}, {"ok": False}),
    )
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    finish_run(env, run["id"])
    fp = get(env, f"/api/v1/runs/{run['id']}/clusters", env.admin).json()["items"][0]["fingerprint"]
    assert _triage(env, run["id"], "0000000000000000", expect=404)["error"] == "cluster_not_found"
    bad = post(env, f"/api/v1/runs/{run['id']}/clusters/{fp}/triage", env.admin,
               {"decision": "invalid", "reason": "x"})
    assert bad.status_code in (400, 422)
    resp = post(env, f"/api/v1/runs/{run['id']}/clusters/{fp}/triage", env.admin,
                {"decision": "bug", "reason": "   "})
    assert resp.status_code == 422 and resp.json()["error"] == "reason_required"
    assert _triage(env, "run_missing", fp, expect=404)["error"] == "run_not_found"


# ---------------------------------------------------------------------------
# 基线模式、目标快照与写保护
# ---------------------------------------------------------------------------


def test_baseline_mode_target_and_snapshot_pinning(env):
    base = TargetHTTPServer()
    cand = TargetHTTPServer()
    try:
        base.responder = lambda m, p, q, h, b: (200, {}, {"v": 1, "path": p})
        cand.responder = lambda m, p, q, h, b: (200, {}, {"v": 1, "path": p})
        ids = ingest(env, [make_case("k", path="/api/x", resp_body={"ignored": True})])["case_ids"]
        t_base = make_target(env, base, name="base", headers={"x-origin": "base"})
        t_cand = make_target(env, cand, name="cand", headers={"x-origin": "cand"})
        pid = make_policy(env, "p")["policy"]["id"]

        run = create_run(env, target_id=t_cand["id"], policy_id=pid, case_ids=ids,
                         baseline_mode="target", baseline_target_id=t_base["id"])
        done = finish_run(env, run["id"])
        assert done["verdict"] == "pass" and done["counts"]["matched"] == 1
        assert base.calls()[0]["headers"]["x-origin"] == "base"
        assert cand.calls()[0]["headers"]["x-origin"] == "cand"
        assert done["baseline_target"]["header_names"] == ["x-origin"]
        assert "headers" not in done["candidate_target"]
        detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", env.admin).json()
        assert detail["baseline_ms"] is not None and detail["candidate_ms"] is not None

        # 运行创建时钉住目标快照：之后修改目标不影响已创建运行
        cand.reset()
        run2 = create_run(env, name="pinned", target_id=t_cand["id"], policy_id=pid,
                          case_ids=ids, baseline_mode="target", baseline_target_id=t_base["id"])
        resp = patch(env, f"/api/v1/targets/{t_cand['id']}", env.admin,
                     {"headers": {"x-origin": "changed"}})
        assert resp.status_code == 200 and resp.json()["target"]["version"] == 2
        assert finish_run(env, run2["id"])["verdict"] == "pass"
        call = cand.calls()[0]
        assert call["path"] == "/api/x" and call["headers"]["x-origin"] == "cand"

        # 新运行使用更新后的目标配置（新头 + 新响应）
        cand.reset()
        cand.responder = lambda m, p, q, h, b: (200, {}, {"v": 2, "path": p})
        run3 = create_run(env, name="after-update", target_id=t_cand["id"], policy_id=pid,
                          case_ids=ids, baseline_mode="recorded")
        done3 = finish_run(env, run3["id"])
        assert done3["counts"]["mismatched"] == 1 and done3["verdict"] == "fail"
        assert cand.calls()[0]["headers"]["x-origin"] == "changed"
    finally:
        base.close()
        cand.close()


def test_baseline_target_failure_is_baseline_error(env, target_server):
    ids = ingest(env, [make_case("k", path="/api/x", resp_body={"ok": True})])["case_ids"]
    dead_base = make_target(env, _Stub(f"http://127.0.0.1:{_closed_port()}"), name="dead-base")
    cand = make_target(env, target_server, name="cand")
    pid = make_policy(env, "p")["policy"]["id"]
    run = create_run(env, target_id=cand["id"], policy_id=pid, case_ids=ids,
                     baseline_mode="target", baseline_target_id=dead_base["id"],
                     options={"timeout_ms": 100})
    finish_run(env, run["id"])
    detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", env.admin).json()
    assert detail["status"] == "error"
    assert detail["error"]["side"] == "baseline"
    assert detail["error"]["kind"] in ("connect_error", "timeout")
    assert len(target_server.calls()) == 0  # 基线失败后不再打候选


def test_unsafe_methods_blocked_until_explicitly_allowed(env, target_server):
    def responder(method, path, query, headers, body):
        if method == "POST" and path == "/api/cart":
            assert body == b'{"qty":2}'
            return 201, {}, {"added": True}
        return 200, {}, {"ok": True}

    target_server.responder = responder
    cases = [make_case("post-1", method="POST", path="/api/cart", body={"qty": 2},
                       status=201, resp_body={"added": True})]
    ids = ingest(env, cases)["case_ids"]
    pid = make_policy(env, "p")["policy"]["id"]

    safe_target = make_target(env, target_server, name="safe")  # allow_mutating=False
    run = create_run(env, target_id=safe_target["id"], policy_id=pid, case_ids=ids, expect=422)
    assert run["error"] == "unsafe_method_blocked" and run["methods"] == ["POST"]

    mut_target = make_target(env, target_server, name="mut", allow_mutating=True)
    blocked = create_run(env, target_id=mut_target["id"], policy_id=pid, case_ids=ids, expect=422)
    assert blocked["error"] == "unsafe_method_blocked"

    blocked_safe = create_run(env, target_id=safe_target["id"], policy_id=pid, case_ids=ids,
                              options={"allow_unsafe_methods": True}, expect=422)
    assert blocked_safe["error"] == "unsafe_method_blocked"

    run_ok = create_run(env, target_id=mut_target["id"], policy_id=pid, case_ids=ids,
                        options={"allow_unsafe_methods": True})
    done = finish_run(env, run_ok["id"])
    assert done["verdict"] == "pass" and done["counts"]["matched"] == 1
    calls = target_server.calls()
    assert calls[-1]["method"] == "POST" and calls[-1]["body"] == b'{"qty":2}'
    assert calls[-1]["headers"]["content-type"] == "application/json"


# ---------------------------------------------------------------------------
# 数据集选择与创建校验
# ---------------------------------------------------------------------------


def test_selection_filters_limit_and_validation(env, target_server, roles):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    all_cases = [
        make_case("a1", path="/api/a/1", resp_body={"ok": True}),
        make_case("a2", path="/api/a/2", resp_body={"ok": True}),
        make_case("b1", method="POST", path="/api/b/1", body="{}", resp_body={"ok": True}),
    ]
    ids_a = ingest(env, all_cases, source="svc-a", batch_id="ba")["case_ids"]
    ids_b = ingest(env, [make_case("c1", path="/api/c/1", resp_body={"ok": True})],
                   source="svc-b", batch_id="bb")["case_ids"]
    tid = make_target(env, target_server, name="cand")["id"]
    pid = make_policy(env, "p")["policy"]["id"]

    run = create_run(env, target_id=tid, policy_id=pid,
                     flt={"source": "svc-a", "method": "GET", "path_prefix": "/api/a"})
    assert run["case_count"] == 2
    assert run["dataset_filter"]["matched_count"] == 2 and run["dataset_filter"]["selected_count"] == 2
    assert run["dataset_filter"]["filter"] == {"source": "svc-a", "method": "GET", "path_prefix": "/api/a"}
    drive(env)
    assert get(env, f"/api/v1/runs/{run['id']}", env.admin).json()["verdict"] == "pass"

    run_limited = create_run(env, name="limited", target_id=tid, policy_id=pid,
                             flt={"source": "svc-a", "method": "GET", "limit": 1})
    assert run_limited["case_count"] == 1 and run_limited["dataset_filter"]["matched_count"] == 2
    assert run_limited["dataset_filter"]["selected_count"] == 1
    drive(env)

    run_dedupe = create_run(env, name="dedupe", target_id=tid, policy_id=pid,
                            case_ids=[ids_a[0], ids_a[0], ids_a[1]])
    assert run_dedupe["case_count"] == 2
    drive(env)

    assert create_run(env, name="both", target_id=tid, policy_id=pid, case_ids=ids_a,
                      flt={"source": "svc-a"}, expect=422)["error"] == "ambiguous_selection"
    assert create_run(env, name="empty", target_id=tid, policy_id=pid, case_ids=[], expect=422)["error"] == "empty_selection"
    assert create_run(env, name="nomatch", target_id=tid, policy_id=pid,
                      flt={"source": "nope"}, expect=422)["error"] == "empty_selection"
    missing = create_run(env, name="missing", target_id=tid, policy_id=pid,
                         case_ids=[ids_b[0], "case_missing"], expect=404)
    assert missing["error"] == "case_not_found" and missing["missing"] == ["case_missing"]
    assert create_run(env, name="badfilter", target_id=tid, policy_id=pid,
                      flt={"path_prefix": "api"}, expect=422)["error"] == "invalid_filter"
    assert create_run(env, name="badbase", target_id=tid, policy_id=pid, case_ids=ids_a,
                      baseline_mode="target", expect=422)["error"] == "baseline_target_required"
    assert create_run(env, name="badbase2", target_id=tid, policy_id=pid, case_ids=ids_a,
                      baseline_target_id=ids_a[0], expect=422)["error"] == "baseline_target_not_allowed"
    assert create_run(env, name="notarget", target_id="tgt_missing", policy_id=pid,
                      case_ids=ids_a, expect=404)["error"] == "target_not_found"
    assert create_run(env, name="nopolicy", target_id=tid, policy_id="pol_missing",
                      case_ids=ids_a, expect=404)["error"] == "policy_not_found"
    assert create_run(env, name="", target_id=tid, policy_id=pid, case_ids=ids_a, expect=422)["error"] == "invalid_run_name"
    assert create_run(env, name="badopt", target_id=tid, policy_id=pid, case_ids=ids_a,
                      options={"timeout_ms": 10}, expect=422)["error"] == "invalid_options"
    assert create_run(env, name="badgate", target_id=tid, policy_id=pid, case_ids=ids_a,
                      gate={"min_coverage": 1.5}, expect=422)["error"] == "invalid_gate"
    assert create_run(env, name="badmethod", target_id=tid, policy_id=pid, case_ids=ids_a,
                      flt={"source": "svc-a"}, expect=422)["error"] == "ambiguous_selection"
    assert env.engine.verify_all()["ok"] is True


def test_dataset_cap_enforced(tmp_path, target_server):
    e = build_env(tmp_path, max_cases_per_run=2)
    try:
        ids = ingest(e, [make_case(f"k{i}", path=f"/api/{i}") for i in range(3)])["case_ids"]
        tid = make_target(e, target_server, name="cand")["id"]
        pid = make_policy(e, "p")["policy"]["id"]
        resp = create_run(e, target_id=tid, policy_id=pid, case_ids=ids, expect=422)
        assert resp["error"] == "dataset_too_large"
        resp = create_run(e, target_id=tid, policy_id=pid, flt={"limit": 3}, expect=422)
        assert resp["error"] in ("invalid_filter", "dataset_too_large")
        ok = create_run(e, target_id=tid, policy_id=pid, flt={"limit": 2})
        assert ok["case_count"] == 2
    finally:
        e.close()


# ---------------------------------------------------------------------------
# 门禁阈值、错误率、熔断、超时、重试
# ---------------------------------------------------------------------------


def test_gate_threshold_boundaries(env, target_server):
    def responder(method, path, query, headers, body):
        if path == "/api/wrong":
            return 200, {}, {"ok": False}
        return 200, {}, {"ok": True}

    cases = [make_case(f"k{i}", path="/api/ok" if i else "/api/wrong", resp_body={"ok": True}) for i in range(4)]
    ids, tid, pid = _prepare(env, target_server, cases, responder=responder)

    strict = finish_run(env, create_run(env, name="strict", target_id=tid, policy_id=pid, case_ids=ids)["id"])
    assert strict["verdict"] == "fail"
    r = strict["latest_gate"]["reasons"][0]
    assert r == {"code": "mismatch_ratio_exceeded", "actual": 0.25, "threshold": 0.0}

    exact = finish_run(env, create_run(env, name="exact-threshold", target_id=tid, policy_id=pid, case_ids=ids,
                                       gate={"max_mismatch_ratio": 0.25})["id"])
    assert exact["verdict"] == "pass"  # 恰好等于阈值不拦截

    below = finish_run(env, create_run(env, name="below", target_id=tid, policy_id=pid, case_ids=ids,
                                       gate={"max_mismatch_ratio": 0.2})["id"])
    assert below["verdict"] == "fail"
    assert env.engine.verify_all()["ok"] is True


def test_error_ratio_and_executed_semantics(env):
    ids = ingest(env, [make_case("k", path="/api/x", resp_body={"ok": True})])["case_ids"]
    dead = make_target(env, _Stub(f"http://127.0.0.1:{_closed_port()}"), name="dead")
    pid = make_policy(env, "p")["policy"]["id"]

    strict = finish_run(env, create_run(env, target_id=dead["id"], policy_id=pid, case_ids=ids,
                                        options={"timeout_ms": 100})["id"])
    assert strict["verdict"] == "fail"
    assert [r["code"] for r in strict["latest_gate"]["reasons"]] == ["error_ratio_exceeded"]

    tolerant = finish_run(env, create_run(env, name="tolerant", target_id=dead["id"], policy_id=pid, case_ids=ids,
                                          options={"timeout_ms": 100},
                                          gate={"max_error_ratio": 1.0})["id"])
    # 传输错误仍属于「已执行」，因此覆盖率 1.0；门禁显式允许 100% 错误率时通过
    assert tolerant["verdict"] == "pass"
    assert tolerant["latest_gate"]["metrics"]["error_ratio"] == 1.0
    assert tolerant["latest_gate"]["metrics"]["coverage"] == 1.0

    detail = get(env, f"/api/v1/runs/{strict['id']}/results/{ids[0]}", env.admin).json()
    assert detail["status"] == "error" and detail["error"]["side"] == "candidate"
    assert detail["diffs"] == [] and detail["fingerprint"] is None


def test_candidate_breaker_opens_skips_remaining_and_gate_semantics(env):
    cases = [make_case(f"k{i}", path=f"/api/{i}", resp_body={"ok": True}) for i in range(6)]
    ids = ingest(env, cases)["case_ids"]
    dead = make_target(env, _Stub(f"http://127.0.0.1:{_closed_port()}"), name="dead")
    pid = make_policy(env, "p")["policy"]["id"]
    options = {"timeout_ms": 100, "breaker_min_calls": 3, "breaker_error_ratio": 0.5}

    run = create_run(env, target_id=dead["id"], policy_id=pid, case_ids=ids, options=options,
                     gate={"max_mismatch_ratio": 0.0, "max_error_ratio": 0.5, "min_coverage": 0.5})
    done = finish_run(env, run["id"])
    assert done["status"] == "completed"
    assert done["counts"] == {"completed": 6, "matched": 0, "mismatched": 0, "error": 3, "skipped": 3}
    assert done["breaker"]["open"] is True and "熔断阈值" in done["breaker"]["reason"]
    assert done["verdict"] == "fail"
    assert [r["code"] for r in done["latest_gate"]["reasons"]] == ["error_ratio_exceeded"]
    skipped = get(env, f"/api/v1/runs/{run['id']}/results", env.admin, {"status": "skipped"}).json()
    assert skipped["total"] == 3
    assert all(i["error_kind"] == "breaker_open" for i in skipped["items"])
    audit_actions = [a["action"] for a in get(env, "/api/v1/audit", env.admin, {"target": run["id"]}).json()["items"]]
    assert "run.breaker_opened" in audit_actions

    # 错误率阈值放宽到 1.0、覆盖率阈值降到 0：仍因熔断打开判 inconclusive（fail-closed）
    run2 = create_run(env, name="loose", target_id=dead["id"], policy_id=pid, case_ids=ids, options=options,
                      gate={"max_mismatch_ratio": 0.0, "max_error_ratio": 1.0, "min_coverage": 0.0})
    done2 = finish_run(env, run2["id"])
    assert done2["breaker"]["open"] is True
    assert done2["verdict"] == "inconclusive"
    assert [r["code"] for r in done2["latest_gate"]["reasons"]] == ["candidate_circuit_open"]
    assert env.engine.verify_all()["ok"] is True


def test_timeout_is_candidate_error(env, target_server):
    def slow(method, path, query, headers, body):
        time.sleep(0.35)
        return 200, {}, {"ok": True}

    ids, tid, pid = _prepare(env, target_server, [make_case("k", path="/api/slow", resp_body={"ok": True})],
                             responder=slow)
    started = time.monotonic()
    done = finish_run(env, create_run(env, target_id=tid, policy_id=pid, case_ids=ids,
                                      options={"timeout_ms": 100})["id"])
    elapsed = time.monotonic() - started
    assert done["counts"]["error"] == 1 and done["verdict"] == "fail"
    detail = get(env, f"/api/v1/runs/{done['id']}/results/{ids[0]}", env.admin).json()
    assert detail["error"]["kind"] == "timeout" and detail["error"]["side"] == "candidate"
    assert detail["baseline_status"] == 200 and detail["candidate_status"] is None
    assert elapsed < 1.0  # 超时预算生效，不等待慢请求


def test_transport_error_retries_until_success(env, target_server):
    attempts = {"n": 0}

    def flaky(method, path, query, headers, body):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise DropConnection()
        return 200, {}, {"ok": True}

    ids, tid, pid = _prepare(env, target_server, [make_case("k", path="/api/flaky", resp_body={"ok": True})],
                             responder=flaky)
    done = finish_run(env, create_run(env, target_id=tid, policy_id=pid, case_ids=ids,
                                      options={"retries": 2, "timeout_ms": 2000})["id"])
    assert done["verdict"] == "pass" and done["counts"]["matched"] == 1
    assert len(target_server.calls()) == 3 and attempts["n"] == 3

    # 不重试时同样故障直接成为候选侧错误
    attempts["n"] = 0
    target_server.reset()
    done2 = finish_run(env, create_run(env, name="no-retry", target_id=tid, policy_id=pid, case_ids=ids)["id"])
    assert done2["counts"]["error"] == 1 and done2["verdict"] == "fail"
    assert len(target_server.calls()) == 1


# ---------------------------------------------------------------------------
# 取消、租约回收与围栏
# ---------------------------------------------------------------------------


def test_cancel_queued_run_is_final_and_inconclusive(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    ids, tid, pid = _prepare(env, target_server,
                             [make_case("k1", path="/api/x", resp_body={"ok": True}),
                              make_case("k2", path="/api/x", resp_body={"ok": True})])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    resp = post(env, f"/api/v1/runs/{run['id']}/cancel", env.admin, {})
    assert resp.status_code == 200, resp.text
    body = resp.json()["run"]
    assert body["status"] == "cancelled" and body["cancel_requested"] is True
    assert body["counts"] == {"completed": 2, "matched": 0, "mismatched": 0, "error": 0, "skipped": 2}
    assert body["verdict"] == "inconclusive"
    assert [r["code"] for r in body["latest_gate"]["reasons"]] == ["run_cancelled"]
    assert target_server.calls() == []
    assert drive(env) == 0  # 无作业可领

    again = post(env, f"/api/v1/runs/{run['id']}/cancel", env.admin, {})
    assert again.status_code == 409 and again.json()["error"] == "run_already_finished"
    ev = _evaluate(env, run["id"])
    assert ev["verdict"] == "inconclusive" and ev["evaluation"]["seq"] == 2
    assert env.engine.verify_all()["ok"] is True


def test_cancel_while_job_leased_discards_late_result(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    ids, tid, pid = _prepare(env, target_server,
                             [make_case("k1", path="/api/x", resp_body={"ok": True}),
                              make_case("k2", path="/api/x", resp_body={"ok": True})])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    job = env.engine._claim_job("t1")
    assert job is not None and job["run_id"] == run["id"]

    resp = post(env, f"/api/v1/runs/{run['id']}/cancel", env.admin, {})
    assert resp.status_code == 200
    mid = resp.json()["run"]
    assert mid["status"] == "running" and mid["cancel_requested"] is True
    assert mid["counts"]["skipped"] == 1 and mid["verdict"] is None

    result = env.engine._execute_job(job)  # 模拟已租用作业在取消后才执行完（外部调用已发生）
    assert result["status"] == "match"
    assert env.engine._complete_job(job, result) == "skipped"
    done = get(env, f"/api/v1/runs/{run['id']}", env.admin).json()
    assert done["status"] == "cancelled" and done["verdict"] == "inconclusive"
    assert done["counts"] == {"completed": 2, "matched": 0, "mismatched": 0, "error": 0, "skipped": 2}
    assert len(target_server.calls()) == 1
    assert env.engine.verify_all()["ok"] is True


def test_lease_expiry_requeues_and_stale_owner_is_fenced(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    ids, tid, pid = _prepare(env, target_server,
                             [make_case("k", path="/api/x", resp_body={"ok": True})])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    stale = env.engine._claim_job("stale-worker")
    assert stale is not None and stale["lease_token"] == 1
    assert env.engine._claim_job("other") is None  # 唯一作业已被租用

    env.clock.advance(60)
    assert env.engine.reap_expired() == 1
    env.clock.advance(1)
    fresh = env.engine._claim_job("fresh-worker")
    assert fresh is not None and fresh["lease_token"] == 2 and fresh["attempts"] == 2

    # 过期持有者迟到写回：租约围栏拒绝，且不产生结果
    assert env.engine._complete_job(stale, env.engine._execute_job(stale)) is None
    row = env.engine.db.query_one("SELECT COUNT(*) AS c FROM results WHERE run_id=?", (run["id"],))
    assert row["c"] == 0
    assert env.engine.metrics.get("refract_job_lease_lost_total") == 1

    result = env.engine._execute_job(fresh)
    assert env.engine._complete_job(fresh, result) == "match"
    done = get(env, f"/api/v1/runs/{run['id']}", env.admin).json()
    assert done["status"] == "completed" and done["verdict"] == "pass"
    assert done["counts"]["matched"] == 1
    job_row = env.engine.db.query_one("SELECT attempts, state FROM replay_jobs WHERE run_id=?", (run["id"],))
    assert job_row["attempts"] == 2 and job_row["state"] == "done"
    assert env.engine.verify_all()["ok"] is True


def test_lease_exhaustion_marks_skipped_and_fails_closed(tmp_path, target_server):
    e = build_env(tmp_path, job_max_attempts=1)
    try:
        target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
        ids = ingest(e, [make_case("k", path="/api/x", resp_body={"ok": True})])["case_ids"]
        tid = make_target(e, target_server, name="cand")["id"]
        pid = make_policy(e, "p")["policy"]["id"]
        run = create_run(e, target_id=tid, policy_id=pid, case_ids=ids)
        job = e.engine._claim_job("crashy")
        assert job is not None
        e.clock.advance(60)
        assert e.engine.reap_expired() == 1
        done = get(e, f"/api/v1/runs/{run['id']}", e.admin).json()
        assert done["status"] == "completed" and done["verdict"] == "inconclusive"
        assert [r["code"] for r in done["latest_gate"]["reasons"]] == ["coverage_below_minimum"]
        detail = get(e, f"/api/v1/runs/{run['id']}/results/{ids[0]}", e.admin).json()
        assert detail["status"] == "skipped" and detail["error"]["kind"] == "worker_lease_expired"
        job_row = e.engine.db.query_one("SELECT state, attempts FROM replay_jobs WHERE run_id=?", (run["id"],))
        assert job_row["state"] == "dead" and job_row["attempts"] == 1
        assert e.engine.verify_all()["ok"] is True
    finally:
        e.close()


# ---------------------------------------------------------------------------
# 快照篡改防护、限速与内部异常防御
# ---------------------------------------------------------------------------


def test_tampered_case_is_skipped_and_verify_reports(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    ids, tid, pid = _prepare(env, target_server, [make_case("k", path="/api/x", resp_body={"ok": True})])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    with env.engine.db.write() as c:
        c.execute("UPDATE cases SET path='/api/evil' WHERE id=?", (ids[0],))
    done = finish_run(env, run["id"])
    assert done["status"] == "completed" and done["verdict"] == "inconclusive"
    detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", env.admin).json()
    assert detail["status"] == "skipped" and detail["error"]["kind"] == "case_tampered"
    assert target_server.calls() == []
    report = env.engine.verify_all()
    assert report["ok"] is False
    codes = {e["code"] for e in report["errors"]}
    assert "case_sha_mismatch" in codes and "run_case_tampered" in codes


def test_tampered_policy_spec_is_skipped_and_verify_reports(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    ids, tid, pid = _prepare(env, target_server, [make_case("k", path="/api/x", resp_body={"ok": True})])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    with env.engine.db.write() as c:
        c.execute("UPDATE policy_versions SET spec=? WHERE policy_id=? AND version=1",
                  ('{"status_match":"class","header_allowlist":["content-type"],"body":{"mode":"auto",'
                   '"ignore_paths":[],"unordered_paths":[],"keyed_paths":{},"numeric_tolerance":'
                   '{"abs":0.0,"rel":0.0},"string":{"ignore_whitespace":false,"ignore_case":false},'
                   '"treat_missing_as_null":false,"max_diffs":20}}', pid))
    finish_run(env, run["id"])
    detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", env.admin).json()
    assert detail["status"] == "skipped" and detail["error"]["kind"] == "policy_tampered"
    assert target_server.calls() == []
    report = env.engine.verify_all()
    assert report["ok"] is False
    assert any(e["code"] == "policy_spec_sha_mismatch" for e in report["errors"])


def test_run_rate_limit_paces_requests(env, target_server):
    target_server.responder = lambda m, p, q, h, b: (200, {}, {"ok": True})
    ids, tid, pid = _prepare(env, target_server,
                             [make_case(f"k{i}", path="/api/x", resp_body={"ok": True}) for i in range(3)])
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids, options={"rate_limit_rps": 25.0})
    started = time.monotonic()
    drive(env)
    elapsed = time.monotonic() - started
    done = get(env, f"/api/v1/runs/{run['id']}", env.admin).json()
    assert done["verdict"] == "pass" and done["counts"]["matched"] == 3
    assert elapsed >= 0.05  # 3 个作业、25 rps：第 1 个立即，后两个各等约 40ms


def test_unexpected_execution_exception_is_contained(env, target_server, monkeypatch):
    ids, tid, pid = _prepare(env, target_server, [make_case("k", path="/api/x", resp_body={"ok": True})])

    def boom(job):
        raise RuntimeError("boom")

    monkeypatch.setattr(env.engine, "_execute_job", boom)
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    done = finish_run(env, run["id"])
    detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", env.admin).json()
    assert detail["status"] == "skipped" and detail["error"]["kind"] == "worker_internal_error"
    assert done["status"] == "completed" and done["verdict"] == "inconclusive"
    assert env.engine.verify_all()["ok"] is True


# ---------------------------------------------------------------------------
# 结果查询
# ---------------------------------------------------------------------------


def test_results_endpoints_filters_and_error_shapes(env, roles, target_server):
    def responder(method, path, query, headers, body):
        if path == "/api/a":
            return 200, {}, {"v": 2}
        if path == "/api/c":
            raise DropConnection()
        return 200, {}, {"ok": True}

    cases = [
        make_case("a", path="/api/a", resp_body={"v": 1}),
        make_case("b", path="/api/b", resp_body={"ok": True}),
        make_case("c", path="/api/c", resp_body={"ok": True}),
    ]
    ids, tid, pid = _prepare(env, target_server, cases, responder=responder)
    run = create_run(env, target_id=tid, policy_id=pid, case_ids=ids)
    done = finish_run(env, run["id"])
    assert done["counts"] == {"completed": 3, "matched": 1, "mismatched": 1, "error": 1, "skipped": 0}
    assert sorted(r["code"] for r in done["latest_gate"]["reasons"]) == ["error_ratio_exceeded", "mismatch_ratio_exceeded"]

    mism = get(env, f"/api/v1/runs/{run['id']}/results", roles.reader, {"status": "mismatch"}).json()
    assert mism["total"] == 1
    item = mism["items"][0]
    assert item["case_key"] == "a" and item["status"] == "mismatch"
    assert item["triage_decision"] == "open" and item["diff_count"] == 1
    fp = item["fingerprint"]
    by_cluster = get(env, f"/api/v1/runs/{run['id']}/results", roles.reader, {"cluster": fp}).json()
    assert by_cluster["total"] == 1

    errs = get(env, f"/api/v1/runs/{run['id']}/results", roles.reader, {"status": "error"}).json()
    assert errs["total"] == 1 and errs["items"][0]["error_kind"] == "connect_error"
    assert errs["items"][0]["error_side"] == "candidate"
    assert get(env, f"/api/v1/runs/{run['id']}/results", roles.reader, {"status": "skipped"}).json()["total"] == 0

    page = get(env, f"/api/v1/runs/{run['id']}/results", roles.reader, {"limit": 2, "offset": 1}).json()
    assert page["total"] == 3 and len(page["items"]) == 2
    bad = get(env, f"/api/v1/runs/{run['id']}/results", roles.reader, {"status": "weird"})
    assert bad.status_code == 422 and bad.json()["error"] == "invalid_status"
    assert get(env, "/api/v1/runs/run_missing/results", roles.reader).status_code == 404
    assert get(env, f"/api/v1/runs/{run['id']}/results/case_missing", roles.reader).status_code == 404
    assert get(env, f"/api/v1/runs/{run['id']}/results/{ids[0]}", roles.reader, ).json()["case"]["baseline_body_preview"]

    err_detail = get(env, f"/api/v1/runs/{run['id']}/results/{ids[2]}", roles.reader).json()
    assert err_detail["status"] == "error" and err_detail["error"]["side"] == "candidate"
    assert err_detail["diffs"] == [] and err_detail["cluster"] is None

    # 运行列表与过滤、分页、未知状态
    runs = get(env, "/api/v1/runs", roles.reader).json()
    assert runs["total"] == 1 and runs["items"][0]["id"] == run["id"]
    assert get(env, "/api/v1/runs", roles.reader, {"status": "completed"}).json()["total"] == 1
    assert get(env, "/api/v1/runs", roles.reader, {"status": "cancelled"}).json()["total"] == 0
    assert get(env, "/api/v1/runs", roles.reader, {"status": "bogus"}).status_code == 422
    assert get(env, "/api/v1/runs/run_missing", roles.reader).status_code == 404
    assert get(env, "/api/v1/runs/run_missing/clusters", roles.reader).status_code == 404
