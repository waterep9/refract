# Refract

**流量录制回放与响应对比验证平台**：把生产（或预发）录制下来的 API 流量**不可逆脱敏**后落库为不可变案例，回放到候选版本，与录制基线做**结构化 Diff**，把差异按**归一化指纹聚类**，交由人工判定 `expected / noise / bug`，并由 **fail-closed 发布门禁**给出 `pass / fail / inconclusive` 结论；需要时可把确认无害的差异路径**一键提升**为策略的忽略规则。

> 解决的典型问题：老系统重写、框架升级、接口返回结构调整后，怎么在发布前证明「候选版本与线上行为一致」？
> 只做状态码比对会漏掉字段级回归，直接回放真实流量又会把用户 PII、Cookie、Token 带到新服务里；差异成千上万条时，人工一条条看也不现实。
> Refract 的答案是：**写入前脱敏 + 内容寻址去重 + 确定性 JSON 结构化 Diff + 指纹聚类 + 人工判定入策略 + 可解释的门禁数学**。

![控制台总览](docs/console-overview.png)

## 核心能力

| 能力 | 说明 |
| --- | --- |
| 不可逆脱敏摄入 | 字段名掩码 + 正则掩码（邮箱 / 手机号 / 身份证 / 卡号 / Bearer 等）；按字段名/结构递归脱敏 JSON，文本走正则，二进制原样；只保留可回放请求头（`accept`、`content-type`）与白名单响应头 |
| 批次 / 案例双层幂等 | `batch_id` 同载荷重放、异载荷 409；`(source, case_key)` 唯一，同键异内容 409 并整批回滚；`Idempotency-Key` 与业务、审计、响应缓存同事务提交 |
| 内容寻址存储 | 请求体 / 基线响应体按 `sha256` 寻址、gzip 存储，天然去重；读取与巡检都校验解压长度与摘要 |
| 不可变案例 + 运行清单 | 运行创建时记录 `run_cases` 与 `manifest_sha`；每次作业执行前**重算案例摘要**，被篡改则跳过并让巡检报错 |
| 策略即代码 | 对比策略版本只追加不可变；`status_match`、`header_allowlist`、`ignore_paths`、`unordered_paths`、`keyed_paths`、`numeric_tolerance`、`string`、`treat_missing_as_null`、`max_diffs`；未知字段/非法路径直接 422 |
| 确定性结构化 Diff | 状态码（精确/类别）、响应头（白名单 + `content-type` 去 charset 归一）、JSON 递归（key 新增/删除、类型变化、数组按下标/主键/多重集对齐、数值容差、字符串空白/大小写）、文本/二进制兜底；路径归一化 `[*]`，深度上限 64 |
| 差异指纹聚类 | 指纹 = `sha256(sorted(kind\|归一化路径))[:16]`，同一类回归（如所有列表项都多出 `stock` 字段）自动合并为一个聚类 |
| 人工判定与策略提升 | 聚类判定 `expected / noise / bug / open`；`promote_to_policy=true` 把 JSON 差异路径并入策略最新版本生成新版本（幂等：重复提升 409）；判定**不自动改写历史门禁结论**，需显式重评 |
| 租约队列 + 围栏 | 回放作业 `queued → leased → done/dead/cancelled`；`lease_token` 单调递增围栏拒绝迟到写回；过期回收、尝试上限、指数退避仅用于瞬时传输错误 |
| 熔断与取消 | 候选侧错误率连续达到阈值打开熔断，剩余作业转 `skipped`，门禁 fail-closed 为 `inconclusive`；取消 queued 直接跳过，leased 作业归还时结果被丢弃 |
| SSRF 与写保护 | 出站回放主机白名单（默认仅回环），禁止 userinfo / 查询串 / 片段 / 路径穿越 / 控制字符 / 反斜杠；目标头禁止覆盖 `Host` 等传输头；不跟随重定向；响应流式限长；非安全方法需 `allow_mutating + allow_unsafe_methods` 双开关 |
| fail-closed 门禁 | 覆盖率、有效差异率、错误率三项指标；阈值**恰好等于不拦截**；取消 → `run_cancelled`、按自动公式为 fail 的原因优先，其次覆盖不足/熔断 → `inconclusive`，否则 `pass` |
| 审计与巡检 | 审计哈希链只追加；`/api/v1/admin/verify` 与 `refract verify` 覆盖审计链、内容块、策略摘要、案例摘要、运行清单与计数、门禁最新结论、聚类计数等 20+ 不变量 |
| 安全接入 | API Key 只存 `sha256`、9 个作用域、每 Key 令牌桶（429 + `Retry-After`）、1 MiB 请求体上限 413、严格 Pydantic 模型拒绝未知字段与隐式类型转换 |
| 可观测与界面 | 自实现 Prometheus 文本指标（计数器 + 即时 gauge）、中文单页控制台（概览 / 案例 / 目标 / 策略 / 运行 / 差异聚类判定 / 门禁历史 / 审计 / 巡检） |

## 架构

```mermaid
flowchart LR
    subgraph Client["客户端 / 控制台 / CLI"]
      C1[录制器 / CI / 发布流水线]
      C2[单页控制台]
      C3[refract CLI]
    end

    subgraph API["接入层 api.py"]
      A1[鉴权 + 作用域 + 令牌桶]
      A2[BodyLimit 413]
      A3[严格 Pydantic 模型]
      A4[幂等键 Idempotency-Key]
      A5[异常映射 /metrics]
    end

    subgraph Domain["领域层 engine.py"]
      D1[案例摄入 + 脱敏 + 内容寻址]
      D2[目标 / 策略版本]
      D3[运行编排 + 清单钉住]
      D4[作业队列 租约/围栏/熔断]
      D5[Diff 判定 + 聚类 + 人工判定]
      D6[门禁计算与历史]
      D7[完整性巡检]
    end

    subgraph Kernel["内核模块"]
      K1[redact.py 脱敏器]
      K2[policy.py 规范化 + 结构化 Diff]
      K3[replay.py 受限出站执行器]
      K4[audit.py 审计哈希链]
      K5[security.py Key / 令牌桶]
      K6[metrics.py Prometheus]
    end

    subgraph Workers["后台回放工人"]
      W1[worker-0]
      W2[worker-1]
    end

    subgraph Store["持久化"]
      S1[(SQLite WAL<br/>cases / blobs / policies<br/>runs / replay_jobs / results<br/>run_clusters / gate_evaluations<br/>audit_log / api_keys / idempotency)]
    end

    subgraph Target["回放目标（候选 / 基线）"]
      T1[候选版本 API]
      T2[基线版本 API 或录制响应]
    end

    C1 --> API
    C2 --> API
    C3 --> Domain
    API --> Domain
    Domain --> Kernel
    Store <--> Domain
    Workers --> Domain
    Workers --> K3 --> T1
    K3 --> T2
```

**分层职责**

| 层 | 文件 | 职责 |
| --- | --- | --- |
| 接入层 | `api.py` | 路由、鉴权作用域、限流、413、严格模型、幂等键、异常映射、生命周期启动后台工人 |
| 领域层 | `engine.py` | 案例 / 目标 / 策略 / 运行 / 作业 / 聚类 / 判定 / 门禁 / 巡检全部业务不变量，写操作在单个 `db.write()` 事务内完成 |
| 策略与 Diff | `policy.py` | 策略 spec 的 fail-closed 规范化；JSONPath-lite 路径解析；`Differ` 引擎与指纹 |
| 脱敏 | `redact.py` | 字段名敏感表、正则集合、头白名单，摄入与实时回放共用同一脱敏器 |
| 回放执行 | `replay.py` | URL / 路径 / 请求头安全校验；线程本地复用 `httpx.Client` 的流式执行与限长 |
| 持久化 | `db.py` | SQLite WAL、线程本地连接、`RLock + BEGIN IMMEDIATE` 串行写、可嵌套读事务 |
| 安全 | `security.py` | API Key 生成与常数时间校验、作用域、令牌桶 |
| 审计 / 指标 | `audit.py` / `metrics.py` | 哈希链追加/校验；Prometheus 文本渲染 |
| 演示与入口 | `demo.py` / `seed.py` / `cli.py` | 内置 v1/v2 演示上游、种子数据、`serve/seed/verify/info/key` 子命令 |
| 控制台 | `static/index.html` | 无外部依赖的原生 JS 单页控制台 |

更详细的设计推导、状态机与不变量见 [`docs/architecture.md`](docs/architecture.md)，完整接口说明见 [`docs/api.md`](docs/api.md)。

## 快速开始

要求 Python ≥ 3.10（开发与验证环境为 Python 3.12，依赖 FastAPI 0.168 / pydantic v2 / httpx 0.29 / SQLite 3.49）。

```bash
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install -e ".[dev]"
# Linux/macOS:
.venv/bin/python -m pip install -e ".[dev]"

# 1) 写入演示数据（7 条录制案例、v1/v2 两个目标、严格/容忍两套策略、1 条待回放运行）
.venv/bin/python -m refract --db data/refract.db seed --tokens-file data/demo_tokens.json

# 2) 启动服务与控制台（包含后台回放工人）
.venv/bin/python -m refract --db data/refract.db serve --host 127.0.0.1 --port 8080
```

打开 <http://127.0.0.1:8080/>，把 `data/demo_tokens.json` 中 `admin.token` 粘贴到右上角后点击「连接」（或直接访问 `http://127.0.0.1:8080/?token=<token>#overview`）。

种子运行 `catalog-v2-smoke` 会把 6 条 GET 案例回放到内置演示上游 `/demo/upstream/v2`，预期在数秒内完成并得到 `verdict=fail`（1 match / 5 mismatch / 4 个聚类），其中 `sku-1003` 价格从 2199 改成 2099、`u-1002` 购物车小计从 2097 错算为 2095 是两处真实回归，其余为无害的 `stock` 新增字段。

### 用 curl 走一遍完整闭环

```bash
TOK=$(python -c "import json;print(json.load(open('data/demo_tokens.json',encoding='utf-8'))['keys']['admin']['token'])")
H="Authorization: Bearer $TOK"

# 查看种子运行与聚类
RUN=$(curl -s -H "$H" http://127.0.0.1:8080/api/v1/runs | python -c "import sys,json;print(json.load(sys.stdin)['items'][0]['id'])")
curl -s -H "$H" http://127.0.0.1:8080/api/v1/runs/$RUN | python -m json.tool
curl -s -H "$H" http://127.0.0.1:8080/api/v1/runs/$RUN/clusters | python -m json.tool

# 把「stock 新增字段」聚类判为 expected，并提升为策略忽略路径（生成策略 v2）
curl -s -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"decision":"expected","reason":"v2 新增库存字段，确认无害","promote_to_policy":true}' \
  http://127.0.0.1:8080/api/v1/runs/$RUN/clusters/<stock聚类指纹>/triage

# 用策略 v2 新建运行（只调大 max_diffs 以便展示全部差异）
curl -s -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"name":"catalog-v2-tolerant","baseline_mode":"recorded","candidate_target_id":"<catalog-v2>","policy_id":"<catalog-tolerant>","policy_version":1,"filter":{"source":"catalog-api","method":"GET","limit":10}}' \
  http://127.0.0.1:8080/api/v1/runs

# 剩余差异判定为 bug（不豁免），等待运行完成后重新评估门禁：仍为 fail
curl -s -X POST -H "$H" -H 'Content-Type: application/json' -d '{}' \
  http://127.0.0.1:8080/api/v1/runs/$RUN/gate/evaluate

# 完整性与审计
curl -s -H "$H" http://127.0.0.1:8080/api/v1/admin/verify | python -m json.tool
curl -s -H "$H" http://127.0.0.1:8080/api/v1/audit/verify | python -m json.tool
```

![运行详情与差异聚类](docs/console-run.png)

## 对比策略（Policy）说明

策略 spec 创建时由 `normalize_spec` 规范化（幂等）：缺省字段补全、未知字段拒绝、路径语法校验、`header_allowlist` 只能从录制白名单中选择。

```json
{
  "status_match": "exact",
  "header_allowlist": ["content-type", "x-version"],
  "body": {
    "mode": "auto",
    "ignore_paths": ["$.items[*].stock", "$.request_id"],
    "unordered_paths": ["$.tags"],
    "keyed_paths": {"$.items": "id"},
    "numeric_tolerance": {"abs": 0.01, "rel": 0.001},
    "string": {"ignore_whitespace": true, "ignore_case": false},
    "treat_missing_as_null": false,
    "max_diffs": 20
  }
}
```

| 字段 | 取值 | 语义 |
| --- | --- | --- |
| `status_match` | `exact`（默认） / `class` | 精确相等，或仅比较 `2xx/3xx/4xx/5xx` 类别 |
| `header_allowlist` | 录制响应头白名单的子集 | 仅比较列出的响应头；`content-type` 比较前去掉 `; charset=...` |
| `body.mode` | `auto`（默认） / `json` / `text` / `ignore` | `auto`：任一侧声明为 JSON 就尝试按 JSON 对比，解析失败回退文本（绝不静默判等） |
| `body.ignore_paths` | 路径数组，最多 100 条 | 命中路径（及其子树）不参与比较；`["*"]` 通配数组元素；支持 `[0]` 精确下标 |
| `body.unordered_paths` | 路径数组，最多 50 条 | 该数组按元素多重集比较（忽略顺序与重复次数差异） |
| `body.keyed_paths` | `{数组路径: 主键字段名}`，最多 50 条 | 数组按主键对齐；主键缺失/重复时回退为按位置比较，并在差异里体现 |
| `body.numeric_tolerance` | `abs ∈ [0, 1e12]`，`rel ∈ [0, 1]` | 两侧均为数值时满足 `abs(a-b) <= abs_tol` 或 `<= rel_tol * max(|a|,|b|)` 即视为相等 |
| `body.string` | `ignore_whitespace` / `ignore_case` | 字符串比较前去除首尾空白 / 统一大小写（仅文本与 JSON 字符串值） |
| `body.treat_missing_as_null` | 布尔 | 一侧缺失键、另一侧值为 `null` 时视为相同 |
| `body.max_diffs` | 1..100（默认 20） | 单案例最多记录差异条数，超出置 `truncated=true` 并停止比较（不会判等） |

路径语法（JSONPath-lite）：`$` 根；`.name` 对象字段；`["x y"]` 含特殊字符的字段；`[*]` 任意数组元素；`[0]` 精确下标。归一化路径把具体下标折叠为 `[*]`，因此 `$.items[3].price` 与 `$.items[7].price` 聚为同一类。

## 数据模型

| 表 | 主键 / 唯一约束 | 说明 |
| --- | --- | --- |
| `blobs` | `sha` PK | gzip 压缩后的请求/响应字节，`raw_bytes` 为原始长度 |
| `ingest_batches` | `batch_id` PK | 摄入批次幂等：`payload_sha` 相同重放响应，不同则 409 |
| `cases` | `id` PK；`UNIQUE(source, case_key)` | 不可变脱敏案例；`case_sha` 覆盖方法/路径/查询/请求头与体摘要/基线状态/头/体摘要 |
| `targets` | `id` PK；`UNIQUE(name)` | 回放目标（base_url、固定头、`allow_mutating`、`version` 乐观递增） |
| `policies` / `policy_versions` | `policy_id`；`PK(policy_id, version)` | 只追加策略版本；`spec` 规范 JSON 与 `spec_sha` |
| `runs` | `id` PK | 运行：钉住策略版本与摘要、两侧目标快照、选项、门禁阈值、`manifest_sha`、计数器、结论 |
| `run_cases` | `PK(run_id, case_id)` | 运行清单（`case_sha` 快照） |
| `replay_jobs` | `UNIQUE(run_id, case_id)` | 作业队列：`state`、`attempts/max_attempts`、`visible_at`、`lease_owner`、`lease_token`、`lease_until` |
| `results` | `PK(run_id, case_id)` | 结果：`status`（match/mismatch/error/skipped）、状态码、耗时、`diffs` JSON、`fingerprint` |
| `run_clusters` | `PK(run_id, fingerprint)` | 差异聚类：`kinds`、`patterns`、`paths`（可提升路径）、`case_count`、样例 |
| `cluster_triage` | `PK(run_id, fingerprint)` | 人工判定与理由、操作者、时间 |
| `gate_evaluations` | `PK(run_id, seq)` | 只追加门禁评估历史：结论、触发方式（auto/manual）、指标、原因 |
| `api_keys` | `id` PK | 密钥仅存前缀与 `sha256`、作用域、启用状态 |
| `idempotency` | `PK(key_id, idem_key, method, path)` | 幂等响应缓存与请求体指纹（同键异体 409） |
| `audit_log` | 自增 `seq` | 哈希链：`prev_hash`、`hash`、动作、对象、详情 JSON |

## 关键设计取舍

1. **脱敏在写入前完成，而不是读取时**：PII 一旦落库就无法靠「展示时打码」补救（备份、日志、副本都会泄露）。Refract 在 `ingest_cases` 里就对请求头/响应头/响应体做不可逆脱敏，库内与内容块里都不含明文；回放基线用脱敏后的录制响应，候选实时响应过同一脱敏器后再 Diff，保证两侧在同一信息层面上比较。代价是录制器不能依赖原始响应做精确重放（例如签名头），这是有意的安全边界。
2. **案例与运行清单双层摘要**：只存「运行创建时的 `case_sha` 列表」还不够——若 `cases` 表被直接改写，作业读到的就是被改过的路径。Refract 在每次作业执行前按当前字段与内容块**重算案例摘要**并与 `manifest_sha` 比对，不一致直接 `skipped: case_tampered`；策略同理复核 `spec` 规范化结果与 `spec_sha`。这是纵深防御，不是对 SQLite 文件权限的替代。
3. **结构化 Diff 而不是整段文本对比**：整段 JSON 文本对比会把键序、数值格式（`1` vs `1.0`）、数组顺序差异全部报成回归，导致聚类不可用。Refract 先把差异拆到**归一化路径**（`$.items[*].price`），再以 `kind|路径` 集合做指纹；同一类缺陷天然合并成一个聚类，人工只需判定一次。对语义上确实无序的数组（标签、集合）用 `unordered_paths`，对象数组用 `keyed_paths` 按主键对齐，并且对齐失败会保守回退到按位置比较。
4. **人工判定不自动改写历史结论**：门禁结论是发布流水线消费的事实记录。把聚类改成 `expected` 后，历史 `gate_evaluations` 保持原样，必须显式调用 `POST /runs/{id}/gate/evaluate` 追加一条 `manual` 评估；新的运行也会重新按当时策略计算。这样审计能区分「自动收尾结论」与「人工复核后的结论」，也能防止误点判定悄悄放行。
5. **策略提升是生成新版本而非原地修改**：`promote_to_policy` 把聚类中的 JSON 路径并入策略最新版本的 `ignore_paths`，生成只追加的新版本（`note` 记录来源 run 与指纹），超过 100 条上限或路径无变化时整笔回滚（包括同事务的 triage 写入），避免「判定成功但策略没变」的半成品状态。
6. **租约队列 + 围栏，不追求高并发吞吐**：回放作业由后台线程池以租约领取，`lease_token` 每次领取递增并在写回时校验。这样 worker 崩溃后作业可被安全重领，迟到写回不会覆盖新结果（计入 `refract_job_lease_lost_total`）。单机 SQLite + 进程内线程模型适合中小规模回归（千级案例），不是面向互联网级流量回放的分布式方案；接口与队列语义为将来换成外部队列预留了位置。
7. **熔断 fail-closed**：候选持续 5xx/断连时，继续打只会浪费预算并可能拖垮候选。熔断打开后剩余作业标 `skipped: breaker_open`，此时即使把错误率阈值放宽到 100%、覆盖率阈值降到 0，门禁也因 `candidate_circuit_open` 判 `inconclusive`——数据不完整就不能给 `pass`。反过来说，`inconclusive` 在发布流水线里应当被当作「阻断放行」，而不是「通过」。
8. **出站执行器最小权限**：回放会带着生产流量的形状访问任意配置的 `base_url`，是典型的 SSRF 风险点。Refract 用主机白名单（默认仅回环）、禁止 userinfo/查询串/片段/路径穿越、禁止覆盖传输头、不跟随重定向、流式读取限长（超限判 `response_too_large` 而不是截断比较）来收敛风险；对会改变状态的方法额外要求目标 `allow_mutating` 与运行 `allow_unsafe_methods` 双开关，并且默认数据集仍可只跑安全方法。
9. **幂等键与业务同事务**：`Idempotency-Key` 的响应缓存与业务写、审计、指标在同一事务提交；同键异请求体 409。这样既不会「写成功但客户端没收到响应后重试」造成重复运行，也不会把半途失败的结果缓存下来。
10. **性能取舍：连接复用优先于每次新建客户端**：初版 `execute_request` 每次新建 `httpx.Client`，在 Windows 上单次闭环约 500ms，吞吐只有 1.5 闭环/s；改为线程本地复用连接池后（配合请求级超时）达到 15.4 闭环/s，测试耗时也从 35s 降到 23s。复用带来的连接池状态隔离依靠每线程独立 client 与 `trust_env=False` 保证。

## API 一览

所有业务接口前缀 `/api/v1`，鉴权支持 `Authorization: Bearer <key>` 与 `X-API-Key: <key>`。

| 方法与路径 | 作用域 | 说明 |
| --- | --- | --- |
| `GET /healthz` | 无 | 健康检查 |
| `GET /` | 无 | 单页控制台 |
| `GET /metrics` | `metrics:read` | Prometheus 文本指标 |
| `GET /api/v1/overview` | `cases:read` 或 `runs:read` | 控制面总览 |
| `POST /api/v1/cases/ingest` | `cases:write` | 批量摄入案例（脱敏、幂等、409 冲突） |
| `GET /api/v1/cases` | `cases:read` | 列表/筛选 `source` `method` `path_prefix` `limit` `offset` |
| `GET /api/v1/cases/{case_id}` | `cases:read` | 案例详情与预览 |
| `POST /api/v1/targets` | `targets:write` | 注册回放目标 |
| `GET /api/v1/targets` / `GET /api/v1/targets/{id}` | `targets:read` | 列表 / 详情（头只暴露名称） |
| `PATCH /api/v1/targets/{id}` | `targets:write` | 更新并递增 `version`，审计只记录字段名 |
| `POST /api/v1/targets/{id}/probe` | `targets:write` | 按 SSRF 规则发一次 GET 探测 |
| `POST /api/v1/policies` | `policies:write` | 新建策略 v1 |
| `GET /api/v1/policies` / `GET /api/v1/policies/{id}` | `policies:read` | 列表 / 详情与全部版本 |
| `POST /api/v1/policies/{id}/versions` | `policies:write` | 追加版本（`parent_version` 必须是当前最新，否则 409） |
| `GET /api/v1/policies/{id}/versions/{version}` | `policies:read` | 指定版本 spec |
| `POST /api/v1/policies/preview-diff` | `policies:read` | 用指定策略版本对两份响应试算 Diff |
| `POST /api/v1/runs` | `runs:write` | 创建回放运行（202，`queued`） |
| `GET /api/v1/runs` / `GET /api/v1/runs/{id}` | `runs:read` | 列表 / 详情（含 `latest_gate` 与 `gate_history`） |
| `POST /api/v1/runs/{id}/cancel` | `runs:write` | 取消 queued/running 运行 |
| `GET /api/v1/runs/{id}/results` | `runs:read` | 结果列表（`status` / `cluster` 过滤） |
| `GET /api/v1/runs/{id}/results/{case_id}` | `runs:read` | 单条结果、差异明细、聚类与案例快照 |
| `GET /api/v1/runs/{id}/clusters` | `runs:read` | 差异聚类与当前判定 |
| `POST /api/v1/runs/{id}/clusters/{fingerprint}/triage` | `runs:write` | 人工判定，可同时提升路径到策略 |
| `POST /api/v1/runs/{id}/gate/evaluate` | `runs:write` | 追加一次人工门禁评估 |
| `GET /api/v1/audit` | `audit:read` | 审计列表（`after` `action` `target` `limit` `offset`） |
| `GET /api/v1/audit/verify` | `audit:read` | 校验审计哈希链 |
| `GET /api/v1/admin/verify` | `admin` | 全量完整性巡检 |
| `GET/POST /demo/upstream/{v1\|v2}/{path}` | 无 | 内置演示上游（仅用于本地演示与场景脚本） |

写接口统一支持 `Idempotency-Key`（同键同体重放并返回 `Idempotent-Replay: true`，同键异体 409 `idempotency_conflict`）。作用域：`*`、`cases:read/write`、`policies:read/write`、`targets:read/write`、`runs:read/write`、`audit:read`、`metrics:read`、`admin`；多作用域要求为「任一满足」。

请求体示例、响应形状与错误码表见 [`docs/api.md`](docs/api.md)。

## 测试与验证

以下均为在本机（Windows，Python 3.12，单进程）实际运行的结果：

| 项目 | 命令 | 结果 |
| --- | --- | --- |
| 静态检查 | `python -m pyflakes src tests scripts` | 0 告警 |
| 单元 / 集成测试 | `python -m pytest tests --tb=short` | **161 passed**（策略规范化与脱敏 61、Diff 引擎 37、API 基础 14、案例摄入 14、目标与策略 10、运行闭环 25） |
| HTTP 端到端演练 | `python scripts/scenarios.py` | **100 / 100 通过**（9 组场景，含真实本地 HTTP 目标、限流、SSRF、脱敏、聚类判定与提升、熔断、租约围栏、取消、篡改检测、重试、审计链） |
| 真实服务冒烟 | `refract seed` → `refract serve` → 访问 API/控制台 → `refract verify` | 种子运行完成：`completed / fail`，`6` 结果（1 match / 5 mismatch / 4 聚类）；巡检 `ok=true`，审计链 `12/12` 有效，8 个内容块校验通过 |
| 基准压测 | `python scripts/bench.py --duration 2 --levels 1,4,8` | 见下表，全部档位 0 错误 |

### 压测结果（单进程 uvicorn，回环 127.0.0.1，每档 2 秒，0 错误）

| 场景 | c=1 ops/s · p50 | c=4 ops/s · p50 | c=8 ops/s · p50 |
| --- | --- | --- | --- |
| `read_overview`（`GET /api/v1/overview`） | 607.2 · 1.31ms | 542.6 · 5.86ms | 372.2 · 14.59ms |
| `cases_list`（`GET /api/v1/cases?limit=50`） | 477.2 · 1.64ms | 553.0 · 5.58ms | 415.2 · 12.44ms |
| `run_detail`（`GET /api/v1/runs/{id}`） | 330.4 · 2.59ms | 370.7 · 7.49ms | 472.7 · 11.62ms |
| `clusters`（`GET /api/v1/runs/{id}/clusters`） | 523.3 · 1.42ms | 610.7 · 5.05ms | 479.0 · 11.56ms |
| `ingest`（每请求 5 条案例，脱敏 + 内容寻址 + 幂等表） | 339.9 · 2.17ms | 326.6 · 8.56ms | 322.7 · 14.24ms |
| `replay_cycle`（创建运行 → 后台回放 3 条 GET → 收尾，闭环/秒；延迟=闭环 ms） | 15.4 · 61.01ms | 15.8 · 75.93ms（p99 1497ms） | 11.2 · 374.23ms（p99 1634ms） |

解读与边界：读路径在 c=1/4 时约 330–610 rps，c=8 时吞吐下降、延迟线性上升，符合**单进程 GIL + SQLite 单写者**饱和特征；`ingest` 受写事务串行化约束稳定在 ~320–340 rps（即 ~1600 条案例/s 的摄入吞吐，5 条/请求）。`replay_cycle` 的瓶颈是后台工人数量（2 线程）、每个运行 3 次真实 HTTP 回放和 SQLite 写事务，不是 CPU 基准；高并发档 p99 的抬升来自排队等待而非单次回放变慢。Windows 计时与调度精度有限，这些数字用于相对比较与容量直觉，不构成 SLA 承诺。

### 演示数据

`refract seed` 会创建 5 个不同作用域的 Key（写入 `--tokens-file`，默认 `data/demo_tokens.json`；标准输出只显示 id 与作用域，不泄露密钥）：
`admin`（`*`）、`recorder`（`cases:write, cases:read, runs:read`）、`releaser`（策略/目标/运行读写）、`auditor`（审计与只读）、`metrics`（仅 `/metrics`）。

种子内置的演示上游 `demo.py` 模拟目录服务 v1 → v2：
- `GET /api/catalog/products`：v2 每个商品多出 `stock` 字段（无害增量，可用 `ignore_paths` 豁免）；
- `GET /api/catalog/products/sku-1001..1003`：v2 的 `sku-1003` 价格 2199 → 2099（回归）；
- `GET /api/cart/summary?user=u-1002`：v2 小计 2097 → 2095（回归）；
- 其余路径与用户保持一致（用于验证匹配路径）。

## 部署

### 本地

```bash
make install lint test scenarios      # 或直接执行对应 python 命令
make seed serve                       # 启动于 127.0.0.1:8080
make verify info
```

主要环境变量（均以 `REFRACT_` 开头，详见 `src/refract/config.py`）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `REFRACT_DB` | `data/refract.db` | SQLite 数据库路径（`--db` 优先） |
| `REFRACT_TOKEN_FILE` | 与 DB 同名的 `.token` | 首次启动生成管理员 Key 的落盘位置（不含种子时） |
| `REFRACT_WORKERS` / `REFRACT_WORKER_THREADS` | `1` / `2` | 是否启用后台回放工人及线程数（`--workers/--no-workers` 可覆盖） |
| `REFRACT_WORKER_INTERVAL` | `0.2` | 工人空闲轮询间隔（秒） |
| `REFRACT_LEASE_SECONDS` / `REFRACT_JOB_MAX_ATTEMPTS` | `45` / `3` | 作业租约时长与最大尝试次数 |
| `REFRACT_ALLOWED_TARGET_HOSTS` | `127.0.0.1,localhost,::1` | 出站回放主机白名单；拒绝 `*` |
| `REFRACT_MAX_BODY_BYTES` | `1048576` | 请求体上限（超限 413） |
| `REFRACT_MAX_CASES_PER_BATCH` / `REFRACT_MAX_CASES_PER_RUN` | `500` / `1000` | 单批摄入 / 单运行案例上限 |
| `REFRACT_MAX_CASE_BODY_BYTES` / `REFRACT_MAX_RESPONSE_BYTES` | `262144` / `524288` | 案例单侧体上限 / 回放响应流式上限 |
| `REFRACT_DEFAULT_TIMEOUT_MS` / `REFRACT_MAX_TIMEOUT_MS` / `REFRACT_MAX_RETRIES` | `2000` / `20000` / `2` | 回放超时与重试默认/上限 |
| `REFRACT_RATE_CAPACITY` / `REFRACT_RATE_REFILL` | `2400` / `1200` | 每 Key 令牌桶容量与每秒补充 |
| `REFRACT_ADMIN_TOKEN` | 空 | 显式指定管理员 Key（不指定则首次启动随机生成并写入令牌文件） |
| `REFRACT_STATIC_DIR` | 包内 `static/` | 控制台目录 |

### Docker / Compose

```bash
docker build -t refract:local .
docker run --rm -p 8080:8080 -v refract-data:/data refract:local
# 或
docker compose up --build -d
docker compose exec refract refract --db /data/refract.db key create --name demo-admin --scopes '*'
```

> 说明：本机开发环境没有 Docker，**镜像与 compose 未实机运行**；已完成的验证是 `docker-compose.yml` 的 YAML 结构校验（PyYAML），以及 `pip install --no-deps --no-build-isolation --target <dir> .` 验证非可编辑安装包含 `refract/static/index.html` 与控制台脚本入口。容器内默认只听 127.0.0.1 之外的回放目标会被白名单拒绝——这是有意的安全默认值，需要回放其他主机时请显式设置 `REFRACT_ALLOWED_TARGET_HOSTS`。

### 从零克隆验证

```bash
git clone https://github.com/waterep9/refract.git && cd refract
python -m venv .venv && .venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest tests --tb=short
.venv/bin/python scripts/scenarios.py
```

## 目录结构

```
refract/
├── src/refract/
│   ├── api.py            # FastAPI 接入层（路由/鉴权/限流/413/幂等/异常映射）
│   ├── engine.py         # 领域核心（摄入/目标/策略/运行/作业/聚类/判定/门禁/巡检）
│   ├── policy.py         # 策略规范化 + 结构化 Diff 内核 + 聚类指纹
│   ├── redact.py         # 不可逆脱敏器（字段名/正则/头白名单）
│   ├── replay.py         # 受限出站执行器（SSRF 防护 + 连接复用 + 流式限长）
│   ├── db.py             # SQLite WAL、线程本地连接、可嵌套写事务
│   ├── audit.py          # 审计哈希链
│   ├── security.py       # API Key、作用域、令牌桶
│   ├── metrics.py        # Prometheus 文本指标
│   ├── config.py         # 配置与启动校验
│   ├── demo.py / seed.py # 内置演示上游与种子数据
│   ├── cli.py            # serve / seed / verify / info / key
│   └── static/index.html # 原生 JS 中文控制台
├── tests/                # 161 个 pytest 用例
├── scripts/
│   ├── scenarios.py      # 100 项端到端 HTTP 演练
│   └── bench.py          # 基准压测（真实 uvicorn 子进程 + 多并发）
├── docs/
│   ├── architecture.md   # 架构与不变量详解
│   ├── api.md            # 接口、请求/响应示例、错误码
│   └── console-*.png     # 控制台截图
├── Dockerfile
├── docker-compose.yml
├── Makefile
└── pyproject.toml
```

## 已知边界

- **不是流量镜像 / 代理**：Refract 消费的是录制器提交的 HTTP 请求-响应样本，不接入在线流量复制；更适合发布前回归、接口重写验收与灰度前验证。
- **不支持 WebSocket、gRPC、multipart 文件上传**的语义级对比；案例响应体与请求体按字节存储，JSON/文本/二进制分别处理（multipart 会落到文本或二进制兜底，不做分段解析）。
- **脱敏是规则驱动**：字段名表 + 正则覆盖常见 PII 与凭据，但无法识别业务自定义的敏感编码（例如自研加密字段、图片中的文字）。高敏场景应在录制侧先做一层业务脱敏，再交给 Refract。脱敏是**不可逆**的：被掩码的值不能从 Refract 还原。
- **单机边界**：SQLite WAL + 进程内线程模型，单实例部署。不支持多实例共享同一 DB 文件（SQLite 锁语义与 NFS 不可靠），也没有跨节点 worker 池；规模超过十万级案例或多 TB 响应体时应拆分存储与队列。
- **Diff 的语义边界**：只做结构与字面量对比，不理解业务语义（例如「价格 100 改成 101 在误差内」「等价时区格式」需要靠数值容差/字符串选项/忽略路径或前置规范化表达）；`unordered_paths` 是多重集比较，元素重复次数不同仍会报差异。
- **重试只针对传输层瞬时错误**：超时/断连按 `retries` 指数退避重试；HTTP 4xx/5xx 是业务响应，作为对比输入或候选侧错误参与统计，不会被重试。
- **演示上游仅用于本地**：`/demo/upstream/*` 没有鉴权与隔离，生产部署请勿暴露或反向代理该路径（可在网关层屏蔽）。
- **Windows 数字**：压测与测试耗时来自开发机 Windows + Python 3.12，单进程吞吐受 GIL 限制；Linux 与多 worker 部署的表现会不同，未在本文档中声称。

## License

MIT，见 [`LICENSE`](LICENSE)。
