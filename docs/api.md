# Refract API 文档

- **Base URL**：`http://<host>:<port>`（默认 `http://127.0.0.1:8080`）
- **业务前缀**：`/api/v1`
- **交互式文档**：FastAPI 自动提供 `/docs`（Swagger UI）与 `/openapi.json`
- **内容类型**：请求与响应均为 `application/json; charset=utf-8`（`/metrics` 为 `text/plain; version=0.0.4`，`/` 为 HTML）
- **鉴权**：`Authorization: Bearer <api_key>` 或 `X-API-Key: <api_key>`
- **Key 格式**：`rf_<8位十六进制>.<secret>`；仅在创建时返回一次完整密钥，服务端只存 `sha256`

## 通用约定

### 作用域

| 作用域 | 允许的操作 |
| --- | --- |
| `*` | 全部（不等于自动包含其他名字，但 `allows` 命中 `*` 直接通过） |
| `cases:read` / `cases:write` | 案例列表、详情 / 摄入 |
| `policies:read` / `policies:write` | 策略查询与试算 / 创建与追加版本 |
| `targets:read` / `targets:write` | 目标查询 / 创建、更新、探测 |
| `runs:read` / `runs:write` | 运行、结果、聚类查询 / 创建、取消、判定、门禁重评 |
| `audit:read` | 审计列表与审计链校验 |
| `metrics:read` | `GET /metrics` |
| `admin` | `GET /api/v1/admin/verify` |

多作用域路由（如 `/api/v1/overview` 需要 `cases:read` 或 `runs:read`）满足任一即可。

### 幂等键 `Idempotency-Key`

适用于全部写接口：`POST /cases/ingest`、`POST/PATCH /targets`、`POST /policies`、`POST /policies/{id}/versions`、`POST /runs`、`POST /runs/{id}/cancel`、`POST /runs/{id}/clusters/{fp}/triage`、`POST /runs/{id}/gate/evaluate`。

- 作用域是「API Key + 幂等键 + 方法 + 路径」；请求体摘要参与比较。
- 相同键 + 相同请求体：重放首次的状态码与响应体，并带响应头 `Idempotent-Replay: true`，指标 `refract_idempotent_replays_total` 递增。
- 相同键 + 不同请求体：`409 idempotency_conflict`。
- 幂等记录与业务写、审计、响应缓存在同一事务中提交；业务失败（4xx/5xx）不会写入缓存。
- 键长度 1..128，否则 `400 invalid_idempotency_key`。

### 错误响应形状

```json
{"error": "error_code", "message": "中文说明", "extra_field": "按错误附带"}
```

`400/422` 校验类错误可能带 `details` 或上下文字段（如 `index`、`case_key`、`field`、`methods`、`missing`）。`401` 鉴权失败、`403` 作用域不足、`429` 限流带 `Retry-After`、`413` 请求体过大。

### 常见错误码

| HTTP | 错误码 | 触发 |
| --- | --- | --- |
| 400 | `invalid_request` | Pydantic 严格模型校验失败（未知字段、类型不符） |
| 400 | `invalid_idempotency_key` | 幂等键为空或超过 128 字符 |
| 401 | `unauthorized` / `invalid_token` | 缺少 Key / Key 无效或已停用 |
| 403 | `insufficient_scope` | 缺少所需作用域 |
| 404 | `case_not_found` / `target_not_found` / `policy_not_found` / `policy_version_not_found` / `run_not_found` / `result_not_found` / `cluster_not_found` / `not_found` | 资源不存在或路径未匹配 |
| 405 | `method_not_allowed` | 方法不支持 |
| 409 | `batch_conflict` / `case_conflict` | 批次 / 案例幂等冲突 |
| 409 | `idempotency_conflict` | 同幂等键异请求体 |
| 409 | `target_name_exists` / `policy_name_exists` | 名称重复 |
| 409 | `policy_version_conflict` / `policy_no_change` | 追加版本的 `parent_version` 非最新 / 与最新 spec 相同 |
| 409 | `run_already_finished` / `run_not_finished` | 已结束运行再取消 / 未结束运行求重评 |
| 409 | `no_promotable_paths` / `ignore_paths_limit` | 聚类没有可提升 JSON 路径 / 合并后忽略路径超过 100 条（整笔回滚） |
| 413 | `payload_too_large` | 请求体超过 `max_body_bytes`（默认 1 MiB） |
| 422 | `invalid_policy` | 策略 spec 校验失败（未知字段、越界、非法路径等） |
| 422 | `invalid_case` / `invalid_batch_id` / `invalid_name` / `invalid_filter` / `invalid_selection` / `empty_selection` / `empty_batch` / `batch_too_large` / `case_too_large` / `dataset_too_large` | 摄入或选择器校验失败 |
| 422 | `invalid_options` / `invalid_gate` / `invalid_baseline_mode` / `baseline_target_required` / `baseline_target_not_allowed` | 运行参数错误 |
| 422 | `unsafe_method_blocked` | 数据集含非安全方法且双开关未同时满足，附 `methods` |
| 422 | `invalid_decision` / `reason_required` / `invalid_promote` | 聚类判定参数错误 |
| 422 | `invalid_target_url` / `target_host_not_allowed` / `invalid_target_headers` / `invalid_case_path` | 出站安全校验失败 |
| 422 | `invalid_name` / `invalid_description` / `invalid_note` / `invalid_key_name` / `invalid_scopes` / `no_fields` / `invalid_allow_mutating` / `invalid_status` / `invalid_run_name` | 通用字段错误 |
| 429 | `rate_limited` | 该 Key 令牌桶耗尽；`Retry-After` 秒数向上取整 |
| 500 | `blob_missing` / `blob_corrupted` / `policy_corrupted` / `internal_error` | 存储损坏或未预期异常 |

回放错误类别（出现在结果 `error.kind`、`skipped` 原因或 `/targets/{id}/probe` 的 `error_kind`）：`timeout`、`connect_error`、`response_too_large`、`invalid_target_url`、`target_host_not_allowed`、`invalid_case_path`；作业跳过类别还有 `case_missing`、`case_tampered`、`policy_missing`、`policy_invalid`、`policy_tampered`、`unsafe_method`、`cancelled`、`breaker_open`、`worker_lease_expired`、`worker_internal_error`。

---

## 基础端点

### `GET /healthz`

无鉴权。返回 `{"status":"ok","version":"1.0.0","time":1798249210.6}`。

### `GET /`

返回单页控制台 `static/index.html`（`Cache-Control: no-cache`）。支持查询参数 `?token=<key>` 自动填入（控制台会保存在浏览器 localStorage）与 hash 深链 `#overview`、`#cases/<case_id>`、`#runs/<run_id>`、`#targets`、`#policies`、`#audit`、`#verify`。未放置静态文件时返回 `404 console_missing`。

### `GET /metrics`

需要 `metrics:read`。返回 Prometheus 文本格式，含 `refract_*` 计数器与即时 gauge（见 `docs/architecture.md` 第 9 节）。

### `GET /api/v1/overview`

需要 `cases:read` 或 `runs:read`。返回：

```json
{
  "cases": 7, "sources": 1, "ingest_batches": 1,
  "targets": 2, "policies": 2, "policy_versions": 2,
  "runs": {"total": 1, "by_status": {"completed": 1}, "by_verdict": {"fail": 1}, "active": 0},
  "results": {"match": 1, "mismatch": 5},
  "clusters": {"total": 4, "open": 4, "triage": {}},
  "jobs": {"total": 6, "queued": 0, "leased": 0},
  "blobs": {"count": 8, "raw_bytes": 922, "stored_bytes": 874, "ratio": 0.9479},
  "audit": {"entries": 12}, "keys": 5,
  "config": {"worker_threads": 2, "allowed_target_hosts": ["127.0.0.1", "localhost", "::1"],
             "max_cases_per_run": 1000, "max_cases_per_batch": 500,
             "max_response_bytes": 524288, "default_timeout_ms": 2000,
             "lease_seconds": 45.0, "redaction_version": 1}
}
```

### 内置演示上游 `GET/POST /demo/upstream/{v1|v2}/{path}`

无鉴权，仅用于本地演示与演练：

- `GET /demo/upstream/v1/api/catalog/products`、`GET /demo/upstream/v2/api/catalog/products`（v2 每项多 `stock`）
- `GET /demo/upstream/v{1,2}/api/catalog/products/sku-1001|1002|1003`（v2 的 `1003` 价格 2099）
- `GET /demo/upstream/v{1,2}/api/cart/summary?user=u-1001|u-1002`（v2 的 `u-1002` 小计 2095）
- `POST /demo/upstream/v{1,2}/api/cart/items` → 201 `{"ok":true,"added":true}`
- 响应头包含 `content-type: application/json`、`x-version: v1|v2`；未知版本 404 `unknown_version`，未知路径 404 `demo_not_found`。

---

## 案例

### `POST /api/v1/cases/ingest`

作用域 `cases:write`。请求体（严格模型，拒绝未知字段）：

```json
{
  "batch_id": "catalog-2026-12-26-001",
  "source": "catalog-api",
  "cases": [
    {
      "case_key": "product-list",
      "method": "GET",
      "path": "/api/catalog/products",
      "query": "",
      "headers": {"accept": "application/json", "authorization": "Bearer raw-secret", "cookie": "sid=raw"},
      "body": null,
      "response": {
        "status": 200,
        "headers": {"content-type": "application/json", "set-cookie": "sid=raw", "x-version": "v1"},
        "body": "{\"items\":[{\"id\":\"sku-1001\",\"price\":399.0}],\"total\":1}"
      },
      "recorded_at": 1798249210.5
    }
  ]
}
```

约束：`batch_id` 须匹配 `^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$`（字母数字开头，可含 `_ . : -`，最长 128；非法 → `invalid_batch_id`）；`source` 须匹配 `^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`（最长 64；非法 → `invalid_name`）；`cases` 1..`max_cases_per_batch`；`method` 属于 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS；`headers` 为字符串字典；`body` 字符串或 `null`；`response.body` 字符串或 `null` 且编码后 ≤ `max_case_body_bytes`。`response.headers` 的键会被小写化。

成功响应 200：

```json
{"batch_id": "catalog-2026-12-26-001", "source": "catalog-api",
 "accepted": 1, "duplicates": 0, "total": 1,
 "case_ids": ["case_1a2b3c4d5e6f"], "content_sha": "9f2c1d7b4e0a1234"}
```

- 重放同一 `batch_id` + 相同载荷：返回首次响应（内容一致，新增 0 条）；同 `batch_id` 不同载荷 → `409 batch_conflict`。
- 不同批次提交相同 `(source, case_key)` 且内容相同：`duplicates` 递增，`accepted` 不增；内容不同 → `409 case_conflict`，**整批回滚**（包括同批此前已写入的案例与内容块）。
- 脱敏发生在落库前：上例入库后的 `request_headers` 只剩 `{"accept":"application/json"}`，`baseline_headers` 只剩 `{"content-type":"application/json","x-version":"v1"}`，响应体中的邮箱/手机号/卡号/身份证/令牌被替换为掩码。

### `GET /api/v1/cases`

作用域 `cases:read`。查询参数：`source`、`method`、`path_prefix`（必须以 `/` 开头，否则 422 `invalid_filter`）、`limit`（1..200，默认 50）、`offset`（≥0，默认 0）。

```json
{"items": [{"id": "case_…", "source": "catalog-api", "case_key": "product-list",
            "method": "GET", "path": "/api/catalog/products", "query": "",
            "baseline_status": 200, "baseline_content_type": "application/json",
            "request_body_len": 0, "baseline_body_len": 317,
            "case_sha": "b53b58e8e423…", "recorded_at": null, "created_at": 1798249210.5}],
 "total": 7, "limit": 50, "offset": 0}
```

### `GET /api/v1/cases/{case_id}`

作用域 `cases:read`。返回完整案例：`request_headers`、`request_body_preview`（最多 4000 字符，带 `request_body_truncated`）、`request_body_len`、`baseline_status`、`baseline_headers`、`baseline_content_type`、`baseline_body_preview`、`baseline_body_truncated`、`baseline_body_len`、`case_sha`、`redaction_version`、`recorded_at`、`created_at`。预览内容已脱敏。

---

## 回放目标

### `POST /api/v1/targets`

作用域 `targets:write`。请求体：

```json
{"name": "catalog-v2", "base_url": "http://127.0.0.1:8080/demo/upstream/v2",
 "headers": {"x-env": "staging"}, "allow_mutating": false, "description": "目录服务候选版本"}
```

- `name` 格式同批次标识，重复 → `409 target_name_exists`，非法 → `422 invalid_name`。
- `base_url` 规则见 README「SSRF 与写保护」：只允许 http/https；主机必须在 `allowed_target_hosts`；禁止 userinfo、query、fragment、`..`、空段、空白、反斜杠、控制字符；长度 ≤ 2048。
- `headers` 最多 20 个；名字 `[A-Za-z0-9_-]{1,64}`；禁止 `host`、`content-length`、`connection`、`transfer-encoding`、`upgrade`、`expect`；值 ≤ 1024 且不能含 CR/LF；存储时小写化。
- 成功 201：`{"target": {"id":"tgt_…","name":"catalog-v2","base_url":"…","header_names":["x-env"],"allow_mutating":false,"description":"…","version":1,"created_at":…,"updated_at":…}}`。**响应不返回请求头的值，只返回名字。**

### `GET /api/v1/targets` / `GET /api/v1/targets/{target_id}`

作用域 `targets:read`。列表 `{"items": [...]}`；详情 `{"target": {...}}`。

### `PATCH /api/v1/targets/{target_id}`

作用域 `targets:write`。可更新字段：`base_url`、`headers`、`allow_mutating`、`description`（均为可选，未知字段拒绝）。每次成功更新 `version + 1`；不提供任何可更新字段 → `422 no_fields`。审计 `target.updated` 只记录变更字段名与新版本，不记录头值。

### `POST /api/v1/targets/{target_id}/probe`

作用域 `targets:write`。请求体可选 `{"path": "/health"}`（默认 `/`，按案例路径规则校验）。对目标发起一次真实 `GET`（受同样 SSRF / 流式限长约束，超时 `min(default_timeout_ms, 3000)`，响应上限 64 KiB），写审计 `target.probed`。返回：

```json
{"target_id": "tgt_…", "path": "/health", "ok": true, "status": 200,
 "elapsed_ms": 1.2, "error_kind": null, "message": ""}
```

失败时 `ok=false`、`error_kind` 为 `timeout`/`connect_error` 等、`message` 为说明；接口本身仍返回 200。

---

## 对比策略

### `POST /api/v1/policies`

作用域 `policies:write`。请求体 `{"name": "catalog-tolerant", "description": "…", "spec": {...}}`；`spec` 缺省为 `{}`（规范化为全默认严格策略）。成功 201：

```json
{"policy": {"id": "pol_…", "name": "catalog-tolerant", "description": "…",
            "created_by": "rf_…", "created_at": 1798249210.5, "latest_version": 1},
 "version": {"policy_id": "pol_…", "version": 1, "parent_version": null,
             "spec": {"status_match": "exact", "header_allowlist": ["content-type"],
                      "body": {"mode": "auto", "ignore_paths": [], "unordered_paths": [],
                               "keyed_paths": {}, "numeric_tolerance": {"abs": 0.0, "rel": 0.0},
                               "string": {"ignore_whitespace": false, "ignore_case": false},
                               "treat_missing_as_null": false, "max_diffs": 20}},
             "spec_sha": "e508fd…", "note": "initial", "created_by": "rf_…", "created_at": …}}
```

注意：`header_allowlist` 缺省为 `["content-type"]`（只比较内容类型）。策略名重复 `409 policy_name_exists`。

### `GET /api/v1/policies` / `GET /api/v1/policies/{policy_id}`

作用域 `policies:read`。列表项含 `id/name/description/latest_version/latest_spec_sha/latest_created_at/created_by/created_at`。详情返回 `{"policy": {..., "latest_version": N}, "latest": {完整最新版本}, "versions": [{version, parent_version, spec_sha, note, created_by, created_at}]}`。

### `POST /api/v1/policies/{policy_id}/versions`

作用域 `policies:write`。请求体 `{"spec": {...}, "parent_version": N, "note": "…"}`。

- `parent_version` 可省略；提供且不是当前最新 → `409 policy_version_conflict`（附 `latest_version`）。
- 规范化后与最新版本相同 → `409 policy_no_change`。
- 成功 201：`{"version": {完整版本对象}}`。策略版本不可变：没有修改或删除接口。

### `GET /api/v1/policies/{policy_id}/versions/{version}`

作用域 `policies:read`。返回 `{"version": {...}}`；策略或版本不存在 404。

### `POST /api/v1/policies/preview-diff`

作用域 `policies:read`。请求体：

```json
{"policy_id": "pol_…", "policy_version": 2,
 "baseline": {"status": 200, "headers": {"content-type": "application/json"},
              "body": "{\"items\":[{\"id\":1,\"stock\":5}]}"},
 "candidate": {"status": 200, "headers": {"content-type": "application/json"},
               "body": "{\"items\":[{\"id\":1,\"stock\":9}]}"}}
```

`headers`/`body` 为可选字符串；返回：

```json
{"policy_id": "pol_…", "policy_version": 2, "spec_sha": "…",
 "equal": true, "diffs": [], "diff_count": 0, "truncated": false,
 "fingerprint": null, "kinds": [], "patterns": [], "promotable_paths": []}
```

不写库、不发网络请求。每条差异结构：`{path, pattern, kind, baseline, candidate, message?, promotable}`（键 `baseline`/`candidate` 在缺失一侧可能省略；数组超长时已截断值域）。`equal` 等价于 `diff_count == 0`。

---

## 回放运行

### `POST /api/v1/runs`

作用域 `runs:write`。成功返回 202：

```json
{
  "name": "catalog-v2-regression",
  "baseline_mode": "recorded",
  "candidate_target_id": "tgt_…",
  "policy_id": "pol_…",
  "policy_version": 2,
  "case_ids": ["case_a", "case_b"],
  "gate": {"max_mismatch_ratio": 0.0, "max_error_ratio": 0.0, "min_coverage": 1.0},
  "options": {"timeout_ms": 2000, "retries": 0, "rate_limit_rps": 0.0,
              "allow_unsafe_methods": false, "breaker_min_calls": 5, "breaker_error_ratio": 0.8}
}
```

字段说明：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `name` | 是 | 1..120 字符非空 |
| `baseline_mode` | 否 | `recorded`（默认）或 `target` |
| `candidate_target_id` | 是 | 候选目标 id |
| `baseline_target_id` | `target` 模式必填 | `recorded` 模式下提供会 422 |
| `policy_id` / `policy_version` | 是 | 必须是已存在的具体版本 |
| `case_ids` | 与 `filter` 二选一 | 非空字符串数组，自动去重；共 2 个选择器同时提供 → 422 `ambiguous_selection` |
| `filter` | 与 `case_ids` 二选一 | `{source?, method?, path_prefix?, limit?}`，`limit` 默认 `min(500, max_cases_per_run)` |
| `options` | 否 | 见上表默认值；`timeout_ms ∈ [50, max_timeout_ms]`、`retries ∈ [0, max_retries]`、`rate_limit_rps ∈ [0, 5000]` |
| `gate` | 否 | 三项均在 `[0,1]`，默认 `0 / 0 / 1` |

响应 202：

```json
{"run": {"id": "run_…", "name": "catalog-v2-regression", "status": "queued",
         "baseline_mode": "recorded",
         "baseline_target": null,
         "candidate_target": {"target_id": "tgt_…", "name": "catalog-v2",
                              "base_url": "http://127.0.0.1:8080/demo/upstream/v2",
                              "allow_mutating": false, "header_names": ["x-env"], "version": 2},
         "policy": {"policy_id": "pol_…", "version": 2, "spec_sha": "…"},
         "options": {...}, "gate": {...}, "dataset_filter": {"mode": "case_ids", "requested": 2},
         "case_count": 2,
         "counts": {"completed": 0, "matched": 0, "mismatched": 0, "error": 0, "skipped": 0},
         "verdict": null, "verdict_at": null, "cancel_requested": false,
         "breaker": {"open": false, "reason": null},
         "manifest_sha": "9f5bda2…",
         "clusters": {"total": 0, "open": 0}, "latest_gate": null,
         "created_by": "rf_…", "created_at": 1798249210.5, "started_at": null, "finished_at": null}}
```

`dataset_filter`：`case_ids` 模式为 `{"mode":"case_ids","requested":N}`；`filter` 模式为 `{"mode":"filter","filter":{非空条件},"limit":N,"matched_count":M,"selected_count":S}`。响应中的目标快照只含 `header_names`，不含头的值。

### `GET /api/v1/runs`

作用域 `runs:read`。`status` 可选（`queued/running/completed/cancelled`，其他 422 `invalid_status`）；`limit` 1..100（默认 50）；`offset` ≥ 0。返回 `{"items":[运行视图...],"total":N,"limit":L,"offset":O}`，按 `created_at DESC, id DESC`。

### `GET /api/v1/runs/{run_id}`

作用域 `runs:read`。在运行视图基础上附加：

```json
"gate_history": [
  {"seq": 1, "verdict": "fail", "trigger": "auto",
   "metrics": {"total": 6, "executed": 6, "matched": 1, "mismatched": 5, "suppressed": 0,
               "effective_mismatch": 5, "errors": 0, "skipped": 0,
               "coverage": 1.0, "mismatch_ratio": 0.833333, "raw_mismatch_ratio": 0.833333,
               "error_ratio": 0.0, "gate": {"max_mismatch_ratio": 0.0, "max_error_ratio": 0.0, "min_coverage": 1.0}},
   "reasons": [{"code": "mismatch_ratio_exceeded", "actual": 0.833333, "threshold": 0.0}],
   "actor": "worker", "created_at": 1798249211.2}
]
```

`latest_gate` 是 `gate_history` 的最后一条（无历史时为 `null`）。结论文本：`pass`、`fail`、`inconclusive`；原因代码：`run_cancelled`、`no_results`、`error_ratio_exceeded`、`mismatch_ratio_exceeded`、`coverage_below_minimum`、`candidate_circuit_open`。`run_cancelled`/`no_results` 的 reason 只有 `code` 与 `message`；`candidate_circuit_open` 只有 `code` 与 `message`；比值类原因含 `actual` 与 `threshold`。

### `POST /api/v1/runs/{run_id}/cancel`

作用域 `runs:write`。请求体可省略或 `{}`。成功 200：`{"run": 运行视图}`（`status` 可能为 `cancelled`，或仍有 `leased` 作业时为 `running` 且 `cancel_requested=true`）。已结束运行 → `409 run_already_finished`。

### `GET /api/v1/runs/{run_id}/results`

作用域 `runs:read`。参数 `status`（`match/mismatch/error/skipped`）、`cluster`（指纹）、`limit`（1..200）、`offset`。返回：

```json
{"items": [{"case_id": "case_…", "source": "catalog-api", "case_key": "catalog-product-1003",
            "method": "GET", "path": "/api/catalog/products/sku-1003", "query": "",
            "status": "mismatch", "error_side": null, "error_kind": null, "error_message": null,
            "baseline_status": 200, "candidate_status": 200,
            "baseline_ms": null, "candidate_ms": 2.41, "diff_count": 2, "truncated": false,
            "fingerprint": "093787ea4837f8f6",
            "triage_decision": "open", "triage_reason": null, "created_at": 1798249211.0}],
 "total": 6, "limit": 50, "offset": 0}
```

### `GET /api/v1/runs/{run_id}/results/{case_id}`

作用域 `runs:read`。返回 `status`、`error:{side,kind,message}|null`、两侧状态码/耗时/摘要、`diff_count`、`truncated`、`fingerprint`、`diffs`（每条 `{path, pattern, kind, baseline?, candidate?, message?, promotable}`）、`cluster`（该结果指纹对应的聚类与当前判定，或 `null`）、`case`（案例元数据与请求/基线响应预览，最多 2000 字符，或 `null`）、`created_at`。

### `GET /api/v1/runs/{run_id}/clusters`

作用域 `runs:read`。返回：

```json
{"run_id": "run_…",
 "items": [{"run_id": "run_…", "fingerprint": "0c58a6c564a579ed",
            "kinds": ["key_added"], "patterns": ["$.item.stock"],
            "paths": ["$.item.stock"], "case_count": 3,
            "sample_cases": ["case_a", "case_b", "case_c"],
            "updated_at": 1798249211.0,
            "triage": {"decision": "open", "reason": "", "actor": null, "updated_at": null}}],
 "total": 4}
```

按 `case_count DESC, fingerprint` 排序。`paths` 只包含可提升的 JSON 路径；`patterns` 是提示用模式列表（如 `$status`、`$header.content-type`、`$.items[*].price`）。

### `POST /api/v1/runs/{run_id}/clusters/{fingerprint}/triage`

作用域 `runs:write`。请求体：

```json
{"decision": "expected", "reason": "v2 新增库存字段，确认无害", "promote_to_policy": true}
```

`decision ∈ {open, expected, noise, bug}`；`reason` 去空白后 1..500 字符。成功 200：

```json
{"run_id": "run_…", "fingerprint": "0c58a6c564a579ed",
 "triage": {"decision": "expected", "reason": "…", "actor": "rf_…", "updated_at": 1798249300.1},
 "promoted": {"policy_id": "pol_…", "version": 2, "added_ignore_paths": ["$.item.stock"]}}
```

- 不勾选提升时 `promoted` 为 `null`。
- 提升基于**策略最新版本**生成新版本（不是运行钉住的版本）；不可提升（无 JSON 路径）→ `409 no_promotable_paths`；路径已全在最新策略 → `409 policy_no_change`；合并后超过 100 条 → `409 ignore_paths_limit`。这三种失败都会回滚本次 triage 写入。
- 判定**不会**自动重算门禁；`expected/noise` 在下一次门禁评估时影响 `mismatch_ratio`（`bug/open` 仍计为差异）。

### `POST /api/v1/runs/{run_id}/gate/evaluate`

作用域 `runs:write`。请求体可省略或 `{}`。运行未结束 → `409 run_not_finished`。成功 200：

```json
{"run_id": "run_…", "verdict": "pass",
 "evaluation": {"seq": 2, "verdict": "pass", "trigger": "manual",
                "metrics": {...}, "reasons": [], "actor": "rf_…", "created_at": 1798249350.0}}
```

同事务更新 `runs.verdict`、`verdict_at`，写审计 `gate.evaluated`。

---

## 审计与完整性

### `GET /api/v1/audit`

作用域 `audit:read`。参数：`limit`（1..500，默认 100）、`offset`（≥0）、`after`（只返回 `seq > after`）、`action`、`target`。返回：

```json
{"items": [{"seq": 12, "ts": 1798249211.2, "actor": "worker", "action": "run.completed",
            "target": "run_…", "detail": {"verdict": "fail", "reasons": ["mismatch_ratio_exceeded"], "case_count": 6},
            "prev_hash": "…", "hash": "dfeac741e94f…"}],
 "total": 12, "count": 1}
```

`total` 是符合过滤条件的总数；`count` 是本页条数。常见 `action`：`cases.ingested`、`target.created`、`target.updated`、`target.probed`、`policy.created`、`policy.version_created`、`run.created`、`run.cancel_requested`、`run.completed`、`run.cancelled`、`run.breaker_opened`、`cluster.triaged`、`gate.evaluated`、`key.created`。

### `GET /api/v1/audit/verify`

作用域 `audit:read`。返回 `{"ok": true, "checked": 12, "total": 12, "broken_at": null, "reason": null, "head": "<sha256>"}`。断链时 `ok=false`，`broken_at` 为第一条不一致的 `seq`，`reason` 说明原因（`prev_hash_mismatch` / `hash_mismatch` 等）。

### `GET /api/v1/admin/verify`

作用域 `admin`。返回：

```json
{"ok": true,
 "audit": {"ok": true, "checked": 12, "total": 12, "broken_at": null, "reason": null, "head": "…"},
 "counts": {"policy_versions": 2, "cases": 7, "runs": 1, "results": 6, "clusters": 4,
            "blobs": 8, "blobs_checked": 8, "audit_entries": 12},
 "errors": []}
```

`ok = audit.ok && errors 为空`；`errors` 最多 50 条，每条 `{code, detail}`，错误码清单与检查含义见 `docs/architecture.md` 第 8 节。

---

## 完整 curl 示例

```bash
BASE=http://127.0.0.1:8080
TOK=$(python -c "import json;print(json.load(open('data/demo_tokens.json',encoding='utf-8'))['keys']['admin']['token'])")
H="Authorization: Bearer $TOK"

# 1) 建目标 + 建策略
curl -s -X POST -H "$H" -H 'Content-Type: application/json' -d '{
  "name":"demo-v2","base_url":"http://127.0.0.1:8080/demo/upstream/v2",
  "headers":{},"allow_mutating":false,"description":"演示候选"}' $BASE/api/v1/targets
curl -s -X POST -H "$H" -H 'Content-Type: application/json' -d '{
  "name":"demo-policy","description":"忽略 stock","spec":{"body":{"ignore_paths":["$.item.stock","$.items[*].stock"]}}}' $BASE/api/v1/policies

# 2) 用筛选创建运行（202），等待完成
curl -s -X POST -H "$H" -H 'Content-Type: application/json' -H 'Idempotency-Key: demo-run-1' -d '{
  "name":"demo-tolerant-run","baseline_mode":"recorded","candidate_target_id":"<tgt_id>",
  "policy_id":"<pol_id>","policy_version":1,"filter":{"source":"catalog-api","method":"GET","limit":10}}' $BASE/api/v1/runs

# 3) 查看聚类并判定
curl -s -H "$H" $BASE/api/v1/runs/<run_id>/clusters
curl -s -X POST -H "$H" -H 'Content-Type: application/json' -d '{
  "decision":"bug","reason":"sku-1003 价格回归，需要修复"}' \
  $BASE/api/v1/runs/<run_id>/clusters/<fingerprint>/triage

# 4) 显式重新评估门禁
curl -s -X POST -H "$H" -H 'Content-Type: application/json' -d '{}' $BASE/api/v1/runs/<run_id>/gate/evaluate

# 5) 巡检与指标
curl -s -H "$H" $BASE/api/v1/admin/verify
curl -s -H "Authorization: Bearer <metrics-token>" $BASE/metrics | head -20
```
