"""内置演示上游：模拟变更前后的目录服务（v1 旧版 / v2 候选版）。

用途：种子数据、场景演练和不依赖外部服务的本地演示。`v2` 故意包含三类典型变化：
1. `GET /api/catalog/products`：每个商品多出 `stock` 字段（无害的增量字段，可用忽略规则豁免）；
2. `GET /api/catalog/products/sku-1003`：价格从 2199 改为 2099（回归缺陷）；
3. `GET /api/cart/summary?user=u-1002`：小计 2097 错算为 2095（回归缺陷）。
其余路径/用户与 v1 完全一致。
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs

PRODUCTS: tuple[dict[str, Any], ...] = (
    {"id": "sku-1001", "name": "机械键盘", "price": 399.0, "category": "peripherals", "currency": "CNY"},
    {"id": "sku-1002", "name": "人体工学椅", "price": 1299.0, "category": "furniture", "currency": "CNY"},
    {"id": "sku-1003", "name": "4K 显示器", "price": 2199.0, "category": "display", "currency": "CNY"},
)
STOCKS = (12, 4, 0)


def demo_response(version: str, method: str, path: str, query: str = "") -> tuple[int, dict[str, Any], dict[str, str]]:
    """返回 (status, json_payload, headers)。headers 仅包含演示需要的头。"""
    if version not in ("v1", "v2"):
        return 404, {"error": "unknown_version"}, {}
    headers = {"content-type": "application/json", "x-version": version}
    method = method.upper()

    if method == "GET" and path == "/api/catalog/products":
        items = []
        for idx, product in enumerate(PRODUCTS):
            item = dict(product)
            if version == "v2":
                item["stock"] = STOCKS[idx]
            items.append(item)
        return 200, {"items": items, "total": len(items), "page": 1}, headers

    if method == "GET" and path.startswith("/api/catalog/products/"):
        sku = path.rsplit("/", 1)[-1]
        for idx, product in enumerate(PRODUCTS):
            if product["id"] == sku:
                item = dict(product)
                if version == "v2":
                    item["stock"] = STOCKS[idx]
                    if sku == "sku-1003":
                        item["price"] = 2099.0
                return 200, {"item": item}, headers
        return 404, {"error": "product_not_found", "sku": sku}, headers

    if method == "GET" and path == "/api/cart/summary":
        user = parse_qs(query).get("user", [""])[0]
        if user == "u-1001":
            items = [{"sku": "sku-1001", "qty": 1, "unit": 399.0}]
            subtotal = 399.0
        elif user == "u-1002":
            items = [
                {"sku": "sku-1001", "qty": 2, "unit": 399.0},
                {"sku": "sku-1002", "qty": 1, "unit": 1299.0},
            ]
            subtotal = 2097.0
        else:
            return 404, {"error": "cart_not_found", "user": user}, headers
        payload = {"user": user, "items": items, "subtotal": subtotal, "currency": "CNY"}
        if version == "v2" and user == "u-1002":
            payload["subtotal"] = 2095.0
        return 200, payload, headers

    if method == "POST" and path == "/api/cart/items":
        return 201, {"ok": True, "added": True}, headers

    return 404, {"error": "demo_not_found", "path": path}, headers


def demo_case(case_key: str, method: str, path: str, query: str = "",
              body: dict[str, Any] | None = None) -> dict[str, Any]:
    """基于 v1 合成一条录制案例（用于种子数据与场景脚本）。"""
    status, payload, headers = demo_response("v1", method, path, query)
    resp_headers = {k: v for k, v in headers.items() if k != "content-type"}
    if "content-type" in headers:
        resp_headers["content-type"] = headers["content-type"]
    return {
        "case_key": case_key,
        "method": method,
        "path": path,
        "query": query,
        "headers": {"content-type": "application/json", "accept": "application/json",
                    "authorization": "Bearer demo-secret-token"},
        "body": json.dumps(body, ensure_ascii=False) if body is not None else None,
        "response": {
            "status": status,
            "headers": resp_headers,
            "body": json.dumps(payload, ensure_ascii=False),
        },
    }
