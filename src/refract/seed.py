"""演示数据种子：目录服务 v1 录制案例、v1/v2 目标、严格与容忍两套策略，以及一条待回放运行。

种子只写控制面数据（不发起网络请求）；运行创建为 `queued`，服务启动后由后台回放工人
对内置演示上游 `/demo/upstream/v2` 发起真实回放并产出对比结果与门禁结论。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .demo import demo_case

DEFAULT_BASE_URL = "http://127.0.0.1:8080"

_KEY_SPECS = (
    ("admin", ["*"]),
    ("recorder", ["cases:write", "cases:read", "runs:read"]),
    ("releaser", ["cases:read", "policies:read", "policies:write", "targets:read",
                  "targets:write", "runs:read", "runs:write"]),
    ("auditor", ["cases:read", "runs:read", "audit:read"]),
    ("metrics", ["metrics:read"]),
)


def _write_tokens_file(path_text: str, keys: dict[str, dict[str, Any]]) -> None:
    path = Path(path_text)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"keys": keys}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def seed_demo(engine: Any, tokens_file: str, base_url: str = DEFAULT_BASE_URL) -> dict[str, Any]:
    base_url = base_url.rstrip("/")
    keys: dict[str, dict[str, Any]] = {}
    for name, scopes in _KEY_SPECS:
        created = engine.create_key(f"demo-{name}", scopes, actor="cli:seed")
        keys[name] = {"id": created["id"], "prefix": created["prefix"],
                      "scopes": created["scopes"], "token": created["token"]}
    _write_tokens_file(tokens_file, keys)
    admin = keys["admin"]["token"]

    cases = [
        demo_case("catalog-products", "GET", "/api/catalog/products"),
        demo_case("catalog-product-1001", "GET", "/api/catalog/products/sku-1001"),
        demo_case("catalog-product-1002", "GET", "/api/catalog/products/sku-1002"),
        demo_case("catalog-product-1003", "GET", "/api/catalog/products/sku-1003"),
        demo_case("cart-summary-u1001", "GET", "/api/cart/summary", query="user=u-1001"),
        demo_case("cart-summary-u1002", "GET", "/api/cart/summary", query="user=u-1002"),
        demo_case("cart-add-item", "POST", "/api/cart/items", body={"sku": "sku-1001", "qty": 2}),
    ]
    _status, ingested, _ = engine.ingest_cases(
        {"batch_id": "seed-catalog-v1", "source": "catalog-api", "cases": cases}, "cli:seed"
    )
    get_case_ids = ingested["case_ids"][:6]

    _status, t1, _ = engine.create_target({
        "name": "catalog-v1", "base_url": f"{base_url}/demo/upstream/v1",
        "description": "目录服务旧版本（基线）", "allow_mutating": False,
    }, "cli:seed")
    _status, t2, _ = engine.create_target({
        "name": "catalog-v2", "base_url": f"{base_url}/demo/upstream/v2",
        "description": "目录服务候选版本（含新增字段与两处回归缺陷）", "allow_mutating": False,
    }, "cli:seed")
    _status, p1, _ = engine.create_policy({
        "name": "catalog-default", "description": "严格策略：状态码精确、JSON 无容差",
        "spec": {},
    }, "cli:seed")
    _status, p2, _ = engine.create_policy({
        "name": "catalog-tolerant", "description": "容忍策略：忽略 v2 新增的 stock 字段",
        "spec": {"body": {"ignore_paths": ["$.items[*].stock"]}},
    }, "cli:seed")
    _status, run_payload, _ = engine.create_run({
        "name": "catalog-v2-smoke",
        "baseline_mode": "recorded",
        "candidate_target_id": t2["target"]["id"],
        "policy_id": p1["policy"]["id"],
        "policy_version": 1,
        "case_ids": get_case_ids,
        "gate": {"max_mismatch_ratio": 0.0, "max_error_ratio": 0.0, "min_coverage": 1.0},
    }, "cli:seed")
    report = engine.verify_all()
    overview = engine.overview()
    return {
        "keys": keys,
        "tokens_file": tokens_file,
        "base_url": base_url,
        "cases": {"batch_id": "seed-catalog-v1", "accepted": ingested["accepted"],
                  "duplicates": ingested["duplicates"]},
        "targets": {"catalog-v1": t1["target"]["id"], "catalog-v2": t2["target"]["id"]},
        "policies": {"catalog-default": p1["policy"]["id"], "catalog-tolerant": p2["policy"]["id"]},
        "run": {"id": run_payload["run"]["id"], "status": run_payload["run"]["status"],
                "case_count": run_payload["run"]["case_count"]},
        "admin_token_hint": admin[:6] + "…",
        "audit_entries": overview["audit"]["entries"],
        "verify_ok": report["ok"],
    }
