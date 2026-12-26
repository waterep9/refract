"""测试辅助：案例构造、HTTP 快捷调用、目标/策略/运行创建与同步回放。"""

from __future__ import annotations

import json
from typing import Any

from conftest import auth

DEFAULT_RESP_HEADERS = {"content-type": "application/json"}


def make_case(case_key: str, *, method: str = "GET", path: str = "/api/x", query: str = "",
              headers: dict[str, str] | None = None, body: str | dict[str, Any] | None = None,
              status: int = 200, resp_headers: dict[str, str] | None = None,
              resp_body: Any = None) -> dict[str, Any]:
    if resp_body is None:
        resp_body_text = json.dumps({"ok": True, "path": path}, ensure_ascii=False)
    elif isinstance(resp_body, (dict, list)):
        resp_body_text = json.dumps(resp_body, ensure_ascii=False)
    else:
        resp_body_text = str(resp_body)
    if isinstance(body, (dict, list)):
        body_text: str | None = json.dumps(body, ensure_ascii=False)
    else:
        body_text = body
    return {
        "case_key": case_key,
        "method": method,
        "path": path,
        "query": query,
        "headers": headers if headers is not None else {"accept": "application/json",
                                                        "content-type": "application/json"},
        "body": body_text,
        "response": {
            "status": status,
            "headers": resp_headers if resp_headers is not None else dict(DEFAULT_RESP_HEADERS),
            "body": resp_body_text,
        },
    }


def post(env: Any, path: str, token: str, body: Any = None, idem: str | None = None) -> Any:
    headers = auth(token)
    if idem is not None:
        headers["Idempotency-Key"] = idem
    if body is None:
        return env.client.post(path, headers=headers)
    return env.client.post(path, headers=headers, json=body)


def get(env: Any, path: str, token: str, params: Any = None) -> Any:
    return env.client.get(path, headers=auth(token), params=params)


def patch(env: Any, path: str, token: str, body: Any = None, idem: str | None = None) -> Any:
    headers = auth(token)
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return env.client.patch(path, headers=headers, json=body if body is not None else {})


def ingest(env: Any, cases: list[dict[str, Any]], *, source: str = "svc", batch_id: str = "batch-1",
           token: str | None = None, idem: str | None = None, expect: int = 200) -> dict[str, Any]:
    resp = post(env, "/api/v1/cases/ingest", token or env.admin,
                {"batch_id": batch_id, "source": source, "cases": cases}, idem=idem)
    assert resp.status_code == expect, resp.text
    return resp.json()


def make_target(env: Any, server: Any, name: str = "candidate", *, path: str = "",
                headers: dict[str, str] | None = None, allow_mutating: bool = False,
                token: str | None = None, expect: int = 201) -> dict[str, Any]:
    resp = post(env, "/api/v1/targets", token or env.admin, {
        "name": name, "base_url": server.base_url + path,
        "headers": headers or {}, "allow_mutating": allow_mutating,
        "description": f"target {name}",
    })
    assert resp.status_code == expect, resp.text
    return resp.json()["target"]


def make_policy(env: Any, name: str = "strict", spec: dict[str, Any] | None = None,
                token: str | None = None, expect: int = 201) -> dict[str, Any]:
    resp = post(env, "/api/v1/policies", token or env.admin, {
        "name": name, "description": f"policy {name}", "spec": spec or {},
    })
    assert resp.status_code == expect, resp.text
    return resp.json()


def create_run(env: Any, *, name: str = "run-1", target_id: str, policy_id: str, policy_version: int = 1,
               case_ids: list[str] | None = None, flt: dict[str, Any] | None = None,
               baseline_mode: str = "recorded", baseline_target_id: str | None = None,
               options: dict[str, Any] | None = None, gate: dict[str, Any] | None = None,
               token: str | None = None, idem: str | None = None, expect: int = 202) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": name, "baseline_mode": baseline_mode,
        "candidate_target_id": target_id, "policy_id": policy_id,
        "policy_version": policy_version,
    }
    if baseline_target_id is not None:
        body["baseline_target_id"] = baseline_target_id
    if case_ids is not None:
        body["case_ids"] = case_ids
    if flt is not None:
        body["filter"] = flt
    if options:
        body["options"] = options
    if gate:
        body["gate"] = gate
    resp = post(env, "/api/v1/runs", token or env.admin, body, idem=idem)
    assert resp.status_code == expect, resp.text
    payload = resp.json()
    return payload["run"] if "run" in payload else payload


def drive(env: Any) -> int:
    """同步消费所有待回放作业（替代后台工人线程）。"""
    return env.engine.drain(owner="test-worker")


def finish_run(env: Any, run_id: str) -> dict[str, Any]:
    drive(env)
    resp = get(env, f"/api/v1/runs/{run_id}", env.admin)
    assert resp.status_code == 200, resp.text
    return resp.json()
