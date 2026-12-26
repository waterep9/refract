# Refract 架构与不变量

本文记录 Refract 的领域模型、关键状态机、判定算法与一致性约束，面向需要修改代码或评估边界的人。接口层面的请求/响应示例见 [`api.md`](api.md)。

## 1. 问题与边界

**问题**：服务重写、框架升级、返回结构重构后，如何在上线前回答「候选版本对真实请求的响应，与旧版本是否一致？哪些差异是预期变更，哪些是回归？」。

**不变量（Invariants）**

1. **库内无明文敏感信息**：案例的请求头、响应头、请求体与基线响应体在写入 `cases` / `blobs` 之前已完成不可逆脱敏；后续任何读取路径不再接触原始值。
2. **案例不可变**：`(source, case_key)` 唯一；同键同内容视为重复（幂等），同键异内容整批 409 回滚。
3. **运行钉住快照**：一个运行从创建到结束，使用的策略内容、目标基址/头、数据集清单不可被后续 PATCH / 新版本 / 编辑所改变；作业执行前还会重新校验摘要。
4. **结果与作业一一对应**：`replay_jobs` 与 `results` 对 `(run_id, case_id)` 均有唯一约束；作业写回在租约围栏内进行，迟到写回不得产生或覆盖结果。
5. **门禁可解释、可追溯**：每次结论（自动收尾或人工重评）以 `gate_evaluations` 只追加记录，`runs.verdict` 始终等于最新一条评估；门禁只消费已落库结果，不猜测缺失数据。
6. **失败向安全一侧关闭（fail-closed）**：无法确定是否等价时（跳过、错误、熔断、覆盖不足）不得给 `pass`。

**非目标**：不做在线流量镜像；不做业务语义理解；不做多节点分布式队列；不提供原始流量导出（脱敏不可逆）。

## 2. 模块与数据流

```
HTTP 请求
  │  api.py: 鉴权 → 限流 → BodyLimit → 严格模型 → idem_for
  ▼
engine.py  ── 单事务 db.write()（RLock + BEGIN IMMEDIATE）
  ├─ cases/ingest : 校验 → 脱敏（redact.py）→ 内容寻址（blobs）→ case_sha → 批次幂等 → 审计
  ├─ targets      : URL/头校验（replay.py）→ 版本递增 → 审计（只记字段名）
  ├─ policies     : normalize_spec（policy.py）→ spec_sha → 版本追加 → 审计
  ├─ runs         : 校验选项/门禁/选择器/写保护 → 快照 + manifest_sha → run_cases + replay_jobs → 审计
  └─ triage/gate  : 聚类存在性 → 判定/提升 →（可选）追加门禁评估 → 审计
        ▲
        │ 后台线程 w0/w1：process_one = reap_expired → _claim_job →（限速）→ _execute_job → _complete_job
        │   _execute_job：复核 case_sha / policy spec_sha → 受限出站（replay.py）
        │                 → 实时响应再过同一脱敏器 → diff_responses → 结构化差异 + 指纹
        ▼
SQLite WAL（单文件，线程局部连接）
```

### 2.1 数据库事务模型

- 每线程一个 SQLite 连接（`check_same_thread=False`），WAL 模式，`busy_timeout` 指数退避。
- 所有写操作走 `Database.write()`：进程内 `RLock` 串行化 + `BEGIN IMMEDIATE`；支持嵌套（内层复用外层事务）。
- 读操作走 `Database.read()`，与外层写事务同线程时复用同一连接，读到自己未提交的写入。
- 业务写、审计追加、幂等响应缓存、指标计数在同一事务边界内提交；异常（`ApiError` 等）触发整事务回滚。

## 3. 摄入与脱敏

### 3.1 批次与案例校验顺序（`engine.ingest_cases`）

1. 形状与规模：`batch_id` / `source` 格式；`cases` 非空且不超过 `max_cases_per_batch`（422）。
2. 批次幂等：同一 `batch_id` + 相同 `payload_sha` → 直接重放原响应（不增加任何行）；不同 `payload_sha` → 409 `batch_conflict`。
3. 逐条校验方法（GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS）、路径（`/` 绝对路径、禁 `..`/空段/空白/控制字符/反斜杠/查询串）、查询串（禁 `#`/CR/LF/NUL）、头（数量、名字、值长度、禁 CRLF）、体大小与类型。
4. 脱敏：见 3.2；结果写入内容寻址 `blobs`（gzip + sha256）。
5. 计算 `case_sha = sha256(canonical({method, path, query, request_headers, request_body_sha, baseline_status, baseline_headers, baseline_body_sha}))`。
6. 查 `(source, case_key)`：存在且 `case_sha` 相同 → `duplicates += 1`；存在且不同 → **抛 409 `case_conflict`（整批回滚，包括此前已写入的案例与 blob）**；不存在则插入。
7. 写 `ingest_batches`（`batch_id`、`payload_sha`、响应 JSON）、审计 `cases.ingested`、指标 `refract_cases_ingested_total`、幂等响应缓存。

空请求体/空响应体不生成 blob：`*_body_sha = NULL`，`*_body_len = 0`。`_blob_get` 对 `NULL` 返回 `b""`。

### 3.2 脱敏器（`redact.py`，`REDACTION_VERSION = 1`）

| 对象 | 规则 |
| --- | --- |
| 请求头 | 仅保留 `accept`、`content-type`（小写键）；其余（`authorization`、`cookie`、`x-*` 等）全部丢弃 |
| 响应头 | 仅保留白名单：`allow`、`cache-control`、`content-type`、`etag`、`location`、`x-api-version`、`x-version`；值再过文本正则 |
| JSON 体 | 键名（小写、去 `-_` 后）命中敏感表 → 值替换为 `[REDACTED:<原键名>]`；否则递归；字符串值过正则 |
| 文本体 | 正则替换：邮箱、手机号、身份证号、银行卡号、`Bearer <token>`、`token=...` 等 |
| 二进制/非 UTF-8 体 | 不做内容改写（无法安全解析），依赖字段级/接入侧控制 |

脱敏后的 JSON 以紧凑 `canonical` 序列化（键排序、无多余空白）。这带来一个副作用：基线响应体在入库时被重新序列化，因此 Diff 两侧看到的是同一规范化表示；`content-type` 仍决定按 JSON 还是文本解析。

**为何不可逆**：掩码替换丢失原值，正则替换不可逆推；不保存映射表。若业务需要「按 ID 回查被脱敏值」，属于设计外需求，应在录制侧保留受控映射而不是交给 Refract。

### 3.3 内容寻址

`blobs(sha PK, raw_bytes, stored)`；`sha = sha256(raw)`；`stored = gzip.compress(raw, mtime=0)`（确定性压缩）。相同请求体/响应体只存一份。读取时 `_blob_get` 解压并校验长度与 `sha256`，不一致返回 500 `blob_corrupted` / `blob_missing`。

## 4. 策略版本与 Diff 引擎

### 4.1 规范化（`policy.normalize_spec`）

- 顶层允许字段：`status_match`、`header_allowlist`、`body`；未知字段直接 `PolicyError`（API 映射 422 `invalid_policy`）。
- `body` 允许字段：`mode`、`ignore_paths`、`unordered_paths`、`keyed_paths`、`numeric_tolerance`、`string`、`treat_missing_as_null`、`max_diffs`。
- `status_match ∈ {exact, class}`，默认 `exact`。
- `header_allowlist` 只能是 `CAPTURED_RESPONSE_HEADERS` 的去重子集（录制都不保留的头，比较时没有意义）。
- 路径数组逐条解析校验（`parse_path`），去重并升序排序；`ignore_paths` 最多 100 条，`unordered_paths` 与 `keyed_paths` 各最多 50 条。
- `unordered_paths` 与 `keyed_paths` 的键不得冲突（一个数组不能同时按无序与按主键对齐）。
- `numeric_tolerance.abs ∈ [0, 1e12]`、`rel ∈ [0, 1]`，`max_diffs ∈ [1, 100]`。
- 规范化幂等：`normalize_spec(normalize_spec(x)) == normalize_spec(x)`；`spec_sha = sha256(canonical(spec))`。创建版本时若 `spec` 文本与最新版本相同 → 409 `policy_no_change`；`parent_version` 不是最新 → 409 `policy_version_conflict`。
- Diff 内核收到的 `CompiledPolicy.spec` 是**内存中的规范化结果**，不会因为库中策略被改坏而使用非法路径；但 `_execute_job` 在编译前仍校验 `sha256(canonical(spec)) == run.policy.spec_sha`，被改写则 `skipped: policy_tampered`。

### 4.2 响应比较顺序（`Differ.run`）

输入为 `{status, headers, content_type, body: bytes}`，两侧都先过脱敏器（录制侧入库前已脱敏；候选实时响应在 `_execute_job` 里脱敏）。

1. **状态码**：`$status`。`exact` 要求相等；`class` 比较 `status // 100`。差异类型 `status_changed`。
2. **响应头**：只比较 `header_allowlist` 中的头。`content-type` 去掉 `; charset=...` 后按小写比较；其他头做字符串首尾空白归一。缺失/新增分别记 `header_missing` / `header_unexpected`，值不同记 `header_changed`；路径 `$header.<name>`。
3. **响应体**：
   - `ignore`：跳过。
   - 字节完全相等：相等。
   - `auto`：任一侧 `content-type` 为 JSON（`application/json`、`+json`）就尝试解析两侧；**两侧都解析成功**才走结构化 JSON Diff；任一侧解析失败则回退文本/二进制比较（保守，绝不把「解析不了」当成相等）。
   - `json`：同上，但即使 `content-type` 不是 JSON 也尝试解析。
   - 文本：两侧可 UTF-8 解码则按 `string` 选项归一后比较，不等记 `text_changed`（路径 `$`）；不可解码则按摘要记 `binary_changed`（路径 `$`）。两种都不作为可提升路径。

### 4.3 JSON 结构化 Diff

`_walk(b, c, path)`：

- 深度超过 `MAX_JSON_DEPTH=64`：记 `depth_limit_exceeded` 并停止该分支（fail-closed：不判等）。
- 路径命中 `ignore_paths`（精确或祖先被忽略，或通配匹配）：跳过该子树。
- 类型不同：`type_changed`（数值 `int/float` 视为同族，除非一方是 `bool`；`bool` 不与数值混同）。
- 字典：逐键比较。缺失记 `key_removed` / `key_added`（`treat_missing_as_null` 且另一侧为 `null` 时不报）；其余递归。
- 列表：按策略选择三种对齐方式（见 4.4）。长度不同记 `array_length_changed`；多出/缺少的元素记 `array_item_added` / `array_item_removed`（路径带归一化下标）。
- 标量：数值走容差（`_numbers_equal`：`abs(a-b) <= abs_tol` 或 `abs(a-b) <= rel_tol * max(|a|,|b|)`）；字符串先做可选归一（去首尾空白、统一大小写）；其余 `==`。不等记 `value_changed`。
- 每个新增差异检查 `max_diffs`：达到上限后 `truncated = true` 并停止比较。

### 4.4 数组对齐策略

| 条件 | 对齐方式 | 差异路径示例 |
| --- | --- | --- |
| 路径在 `unordered_paths` | 多重集比较：把每个元素序列化为 canonical 字符串做计数；只在计数不同时记 `array_item_added` / `array_item_removed` | `$.tags[*]` |
| 路径在 `keyed_paths`（主键字段 `k`）且两侧都是对象数组、主键值不缺失且各自唯一 | 按主键值对齐后递归比较元素 | `$.items[*].price` |
| 其他 | 按下标逐位对齐，长度差单独报告 | `$.items[*].sku` |

主键缺失或重复时**回退到按位置比较**（不猜测身份映射），并在差异中体现位置错位；这是有意的保守选择。

### 4.5 聚类指纹

对每条差异收集 `kind` 与归一化 `pattern`：路径中的数组下标已折叠为 `*`（`format_path(..., normalize_indices=True)`）。指纹：

```
fingerprint = sha256( ";".join(sorted(f"{kind}|{pattern}" for each diff)) )[:16]
```

聚类维度是 `(run_id, fingerprint)`：同一运行内相同「差异形状」的案例归入同一聚类；`kinds`、`patterns`、`paths`（仅 JSON 路径且 `promotable=True`）、`case_count`、最多 5 个样例案例。`promotable` 仅对路径落在 JSON 正文（以 `$.` 或 `$[` 开头）的差异为真——状态码、响应头、整段文本、二进制、深度超限都不能自动生成忽略规则。

## 5. 运行、队列与围栏

### 5.1 运行创建（`create_run`，返回 202）

在单个写事务内按顺序校验：

1. `name` 非空 ≤ 120；`baseline_mode ∈ {recorded, target}`。
2. 策略版本存在、`spec` 规范化摘要与 `spec_sha` 一致；目标存在（baseline target 仅在 `target` 模式提供）。
3. 快照：`candidate_target_snapshot`（及基线快照）= `{target_id, name, base_url, headers, allow_mutating, version}`。
4. 选项 `_run_options`：`timeout_ms ∈ [50, max_timeout_ms]`；`retries ∈ [0, max_retries]`；`rate_limit_rps ∈ [0, 5000]`；`allow_unsafe_methods` 必须布尔；`breaker_min_calls ∈ [1, 1000]`；`breaker_error_ratio ∈ [0, 1]`。
5. 门禁 `_run_gate`：`max_mismatch_ratio`、`max_error_ratio`、`min_coverage ∈ [0, 1]`；缺省 `0 / 0 / 1`。
6. 选择器：`case_ids` 与 `filter` 互斥；`case_ids` 去重后非空、全部存在（404 `case_not_found`，附缺失列表）；`filter` 支持 `source`、`method`、`path_prefix`（必须以 `/` 开头并转义 LIKE 通配）、`limit ∈ [1, max_cases_per_run]`；空选择 422；超过 `max_cases_per_run` 422 `dataset_too_large`。
7. **写保护**：数据集中出现非 `GET/HEAD/OPTIONS` 方法时，必须同时满足 `options.allow_unsafe_methods=true`、候选 `allow_mutating=true`、且 `target` 模式的基线目标 `allow_mutating=true`，否则 422 `unsafe_method_blocked`（附 `methods`）。创建后目标若被改成 `allow_mutating=false`，执行时仍按快照判定并再次拦截（`skipped: unsafe_method`）。
8. 生成 `manifest_sha = sha256(canonical(sorted([[case_id, case_sha]])))`；插入 `runs`、`run_cases`、每个案例一条 `replay_jobs(state='queued', visible_at=now)`；写审计 `run.created` 与幂等缓存。

### 5.2 状态机

```
run:     queued ──(首个作业领取)──▶ running ──(无 pending 作业)──▶ completed
            │                           │
            └────────── cancel ─────────┴──────────────────────────▶ cancelled（收尾时）
job:     queued ──claim──▶ leased ──complete──▶ done
            ▲                  │
            └─ reap（attempts < max）─┘
                               └─ reap（attempts ≥ max 或 cancel）──▶ dead / cancelled
result:  match | mismatch | error | skipped
```

- `_claim_job(owner)`：只挑 `queued && visible_at <= now && run.cancel_requested=0 && run.breaker_open=0 && run.status ∈ {queued, running}` 的作业，`ORDER BY run_id, case_id`；`lease_token = old + 1`，`attempts += 1`，`lease_until = now + lease_seconds`；同一事务把运行从 `queued` 推进到 `running`（记 `started_at`）。返回的 job 携带案例内容（含请求/基线体）、运行快照、策略 spec、`manifest_case_sha`。
- `_execute_job(job)`：见 5.3。
- `_complete_job(job, result)`：写事务内先核对 `(state='leased', lease_owner, lease_token)`，不匹配则 `refract_job_lease_lost_total += 1` 并返回 `None`（迟到写回被丢弃）；匹配则 `INSERT OR IGNORE results`、`jobs.state='done'`、mismatch 时更新聚类、必要时评估熔断、重算计数并尝试收尾。若运行已 `cancel_requested`，结果被替换为 `skipped: cancelled`。
- `reap_expired()`：租约 `lease_until <= now` 的作业，`attempts >= max_attempts` 或运行已请求取消 → 写 `skipped` 结果（`worker_lease_expired` / `cancelled`）与 `jobs.state='dead'`；否则回到 `queued` 并把 `visible_at = now + 0.5s`（下次重领）。随后对受影响运行重算计数并尝试收尾。
- `_finalize_if_done`：无 `queued/leased` 作业时，把运行置为 `cancelled`（若曾请求取消）或 `completed`，追加一次 `trigger=auto` 的门禁评估，写审计 `run.completed` / `run.cancelled`。

### 5.3 执行前复核与出站

`_execute_job` 的顺序是**先证明输入未被篡改，再发请求**：

1. 案例存在；按当前 `cases` 行字段与内容块重算 `case_sha`，要求 `case["case_sha"] == manifest_case_sha` 且重算值等于两者；否则 `skipped: case_tampered`（不发出站请求）。
2. 策略存在且 `sha256(canonical(spec)) == policy.spec_sha == run.policy_spec_sha`；否则 `skipped: policy_tampered`；规范化失败为 `policy_invalid`。
3. 非安全方法写保护复核（快照）。
4. 基线：
   - `recorded`：直接使用入库的基线响应（已脱敏）；计算 `baseline_sha`。
   - `target`：对基线目标执行请求；失败返回 `error(side=baseline)`，**不请求候选**。
5. 候选请求；失败返回 `error(side=candidate)`（带基线状态与耗时）。
6. 对候选响应体过 `redact_body` 后与基线输入交给 `Differ`；得到 `match/mismatch`、差异、指纹、聚类素材。

传输错误分类：`timeout`、`connect_error`、`response_too_large`、`invalid_target_url`、`target_host_not_allowed`、`invalid_case_path` 等。重试（`_execute_with_retries`）只对非 URL 安全类错误生效，最多 `retries` 次，退避 `min(0.2, 0.02 * 2^attempt)` 秒。

### 5.4 熔断

每次候选侧 `error` 写回后调用 `_maybe_open_breaker`：统计该运行当前结果中 `error && error_side ∈ {candidate, both}` 的数量 `cerr` 与结果总数 `total`；当 `total >= breaker_min_calls` 且 `cerr / total >= breaker_error_ratio`（含等于）时：

- `runs.breaker_open = 1`，记录 `breaker_reason`；
- 该运行剩余 `queued` 作业全部写入 `skipped: breaker_open` 结果并置 `state='done'`；
- 审计 `run.breaker_opened`，指标 `refract_run_breakers_opened_total`。

熔断只影响本运行，不跨运行共享状态。已领取（leased）的作业继续执行，其写回结果正常计入。

### 5.5 取消

- 已结束运行取消 → 409 `run_already_finished`。
- 事务内：`cancel_requested=1`；所有 `queued` 作业写 `skipped: cancelled` 结果并置 `state='cancelled'`；审计 `run.cancel_requested`；重算计数并尝试收尾（若没有 leased 作业立即 `cancelled` + `run_cancelled` 结论）。
- 仍在 `leased` 的作业：`_complete_job` 写回时发现 `cancel_requested` 会把结果替换为 `skipped: cancelled`；`reap_expired` 对已取消运行的过期租约直接 `dead`。因此取消后的运行最多等租约到期（或工人返回）就会收尾。

### 5.6 运行级限速

若运行 `options.rate_limit_rps > 0`，工人领取作业后、执行前调用 `_acquire_rate(run_id, rps)`，使用进程内按运行的令牌桶（容量 1、按单调时钟补充；`time.sleep` 切片上限 0.25s）。它限制的是**单运行对目标的发压速率**，与 API Key 令牌桶（限制控制面调用）互不替代。

### 5.7 策略试算（preview-diff）

`POST /api/v1/policies/preview-diff` 读取指定策略版本，校验 `spec_sha`，把请求里两份 `{status, headers, body}` 转成 Diff 输入并返回：
`{policy_id, policy_version, spec_sha, equal, diffs, diff_count, truncated, fingerprint, kinds, patterns, promotable_paths}`。该接口不写任何状态，不发起网络请求，适合在改策略前验证规则。

## 6. 人工判定、策略提升与门禁

### 6.1 聚类判定（`triage_cluster`）

- 校验：`decision ∈ {open, expected, noise, bug}`；`reason` 去空白后 1..500 字符（422 `reason_required`）；`promote_to_policy` 布尔。
- 单事务内：确认运行存在、聚类存在；UPSERT `cluster_triage`；审计 `cluster.triaged {decision, previous, reason, case_count}`。
- 若 `promote_to_policy=true`，调用 `_promote_paths`：
  - 取聚类 `paths` 中 JSON 路径；没有 → 409 `no_promotable_paths`（**回滚本事务中的 triage 写入**）；
  - 读取策略**最新版本**（不是运行钉住的版本）的 `spec`，并集现有与新增 `ignore_paths`，排序去重；
  - 新增为空 → 409 `policy_no_change`（回滚）；合并后超过 100 条 → 409 `ignore_paths_limit`（回滚）；
  - 重新规范化、计算 `spec_sha`、追加新版本（`parent_version = latest`，`note` 记录来源运行与指纹），审计 `policy.version_created {added_ignore_paths}`。
- 判定**不会**自动重算门禁结论；返回体包含 `triage` 与 `promoted`（或 `null`）。

### 6.2 门禁公式（`_compute_gate`）

记 `results` 中：

- `total`：结果总数；`matched / mismatched / errors / skipped` 按 `status` 统计；
- `executed = total - skipped`（`error` 属于已执行：候选给了错误但确实跑过）；
- `suppressed`：`status='mismatch'` 且其聚类 `cluster_triage.decision ∈ {expected, noise}` 的结果数；
- `effective_mismatch = mismatched - suppressed`；
- `coverage = executed / total`（`total=0` 时为 0）；
- `mismatch_ratio = effective_mismatch / executed`（`executed=0` 时为 0，同时 `error_ratio` 亦为 0，但此时覆盖率通常不足）；
- `error_ratio = errors / executed`（`executed=0` 时为 0）。

判定（`eps = 1e-12`，阈值比较是**严格大于才算超限**，恰好等于不拦截）：

1. 运行状态为 `cancelled` → `inconclusive`，原因 `run_cancelled`。
2. `total == 0` → `inconclusive`，原因 `no_results`。
3. 计算 `fail_reasons`：
   - `error_ratio > max_error_ratio + eps` → `error_ratio_exceeded {actual, threshold}`；
   - `mismatch_ratio > max_mismatch_ratio + eps` → `mismatch_ratio_exceeded {actual, threshold}`。
4. 计算 `block_reasons`：
   - `coverage < min_coverage - eps` → `coverage_below_minimum {actual, threshold}`；
   - `breaker_open` → `candidate_circuit_open {message}`。
5. 优先级：`fail_reasons` 非空 → `fail`（只列 fail 原因）；否则 `block_reasons` 非空 → `inconclusive`（列触发原因）；否则 `pass`。

`metrics` 同时记录 `raw_mismatch_ratio`（未豁免的 mismatch/executed）与 `effective_mismatch`、`suppressed`，方便解释「判定豁免后通过」的情形。

手动重评 `POST /runs/{id}/gate/evaluate`：要求运行已结束（`completed` 或 `cancelled`），否则 409 `run_not_finished`；在同一事务中调用 `_append_gate(trigger='manual')` 并写审计 `gate.evaluated`。`runs.verdict` 与 `verdict_at` 更新为最新结论。

## 7. 安全模型

### 7.1 API Key 与作用域

- 格式 `rf_<8位hex>.<secret>`；库中只保存 `key_id`（`rf_…` 前缀部分）与整串的 `sha256`；校验用 `hmac.compare_digest`。
- 作用域集合：`*`、`cases:read/write`、`policies:read/write`、`targets:read/write`、`runs:read/write`、`audit:read`、`metrics:read`、`admin`。
- `Principal.allows(*required)`：`*` 或任一 required 命中即通过（多作用域为「或」）。
- 每 Key 一个 `TokenBucket(rate_capacity, rate_refill)`，超限返回 429 + `Retry-After`（向上取整秒）。
- 管理 Key：首次启动若库内无 Key，则生成 `admin`（`*`）并写入 `<db>.token`（0600）或 `REFRACT_TOKEN_FILE`；种子脚本自己创建 5 个演示 Key 并写入独立文件。

### 7.2 请求面防护

- `BodyLimitMiddleware`：带 `Content-Length` 且超限 → 直接 413；无长度（chunked）的 POST/PUT/PATCH 按上限收齐后重放，超限 413；不预读 GET（避免干扰静态文件流）。
- 严格 Pydantic 模型（`strict=True, extra="forbid"`）：未知字段、类型不符 → 400 `invalid_request`（附 `details`）。
- `Idempotency-Key`：长度 1..128；按 `(key_id, idem_key, method, path)` 命中时比较 `body_sha`，相同则重放存储的状态码与响应体并加 `Idempotent-Replay: true`；不同则 409 `idempotency_conflict`。缓存与业务写同事务。
- 请求体/响应体/查询串/路径的字节级检查在 `engine` 与 `replay` 中重复执行（不依赖路由层“已经校验过”的假设）。

### 7.3 出站回放防护（`replay.py`）

- 目标 `base_url`：只允许 `http/https`；拒绝 userinfo、查询串、片段、空白；主机必须在 `allowed_target_hosts`（启动时拒绝 `*`）；路径段禁止 `..`、空段与控制字符；长度上限 2048。
- 案例路径/查询串：`/` 开头、≤ 2048、禁 `? # .. . //`、空白、反斜杠、控制字符；查询串去前导 `?`，禁 `# CR LF NUL`。
- 目标头：≤ 20 个；名字 `[A-Za-z0-9_-]{1,64}`；禁止 `host`、`content-length`、`connection`、`transfer-encoding`、`upgrade`、`expect`；值 ≤ 1024 且无 CRLF；全部小写化。录制头只透传 `accept`、`content-type`，目标头覆盖录制头；默认补 `accept: application/json`。
- 出站客户端：`trust_env=False`（忽略环境代理）、`follow_redirects=False`；方法 GET/HEAD 不发送体；超时按请求设置；响应流式读取累计超过 `max_response_bytes` 立即判 `response_too_large`。
- 捕获响应头再过 `redact_text` 并只保留响应头白名单，保证实时对比不会把上游的 `Set-Cookie` 等写入结果或聚类。

### 7.4 审计哈希链

`audit_log(seq PK, ts, actor, action, target, detail, prev_hash, hash)`；`GENESIS = "0"*64`；`hash = sha256(f"{prev_hash}|{ts:.6f}|{actor}|{action}|{target}|{detail_json}")`。追加时取当前最大 `seq` 行的 `hash` 作为 `prev_hash`（同一写事务内因此天然串行）。`audit.verify` 重算整条链并返回 `{ok, checked, total, broken_at, reason, head}`；`verify_all` 把它并入总结果。

> 已知边界：整条审计链与业务表在同一个 SQLite 文件中。能直接改数据库文件的人可以把链一起重写；哈希链防的是「事后单独改业务行」与「无意破坏」，不防拥有文件写权限的攻击者。需要更强保证时，应把审计头定期锚定到外部只追加存储。

## 8. 完整性巡检（`GET /api/v1/admin/verify`、`refract verify`）

`engine.verify_all` 只读检查，最多收集 50 条错误，`ok = audit.ok && errors 为空`。当前覆盖：

| 对象 | 检查 | 错误码 |
| --- | --- | --- |
| 审计 | 哈希链从头重算 | 并入 `audit`（`ok=false`，`broken_at`） |
| 策略版本 | `spec` 可解析、规范化幂等、`spec != norm` 或 `sha256(canonical(norm)) != spec_sha` | `policy_invalid`、`policy_spec_sha_mismatch` |
| 内容块 | 行存在、gzip 可解压、`len(raw) == raw_bytes`、`sha256(raw) == sha` | `blob_missing`、`blob_corrupted` |
| 案例 | 所有引用的内容块存在且完好；按字段重组 `case_sha` | `case_corrupt`、`case_sha_mismatch` |
| 运行清单 | `run_cases` 数量 = `case_count`；引用的案例存在；`run_cases.case_sha` 等于案例**当前重算摘要**；`manifest_sha` 等于 `canonical(run_cases)` 摘要；策略版本存在且 `spec_sha` 等于 `runs.policy_spec_sha` | `run_case_count_mismatch`、`run_case_missing`、`run_case_tampered`、`manifest_sha_mismatch`、`run_policy_missing`、`run_policy_sha_mismatch` |
| 运行计数 | `results` 各状态计数 = `runs.*_count`；`replay_jobs` 总数 = `case_count` | `run_counters_mismatch`、`run_job_count_mismatch` |
| 已结束运行 | 无 `queued/leased` 作业；`results` 数 = `case_count`；最新 `gate_evaluations` 结论 = `runs.verdict` | `finished_run_has_pending_jobs`、`finished_run_results_incomplete`、`run_verdict_mismatch` |
| 进行中运行 | `results` 数 + pending 作业数 = `case_count` | `running_run_accounting_mismatch` |
| 聚类 | 按结果指纹统计的 mismatch 分布 = `run_clusters.case_count`；mismatch 必有指纹且 `diff_count > 0` | `run_clusters_mismatch`、`mismatch_without_diff` |

返回 `{ok, audit, counts: {policy_versions, cases, runs, results, clusters, blobs, blobs_checked, audit_entries}, errors: [{code, detail}]}`。

## 9. 性能与可观测

- **指标**：`refract_http_requests_total{method,status}`、`refract_auth_failures_total`、`refract_rate_limited_total`、`refract_idempotent_replays_total`、`refract_cases_ingested_total`、`refract_runs_created_total`、`refract_jobs_processed_total{status}`、`refract_job_errors_total{side,kind}`、`refract_job_lease_lost_total`、`refract_job_lease_reclaims_total`、`refract_run_breakers_opened_total`、`refract_gate_verdicts_total{verdict}`、`refract_gate_evaluations_total`、`refract_outbound_requests_total`、`refract_outbound_errors_total{kind}`，以及即时 gauge：`refract_runs{status}`、`refract_run_verdicts{verdict}`、`refract_results{status}`、`refract_replay_jobs{state}`、`refract_cases_current`、`refract_open_clusters`、`refract_jobs_queued`。
- **后台工人**：lifespan 启动 `worker_threads` 个守护线程（默认 2）；每轮 `process_one`，有产出后等待 0.02s，空闲按 `worker_interval`（默认 0.2s）轮询。`process_one` 内捕获 `_claim_job` 与 `_execute_job` 的任何异常并转为 `skipped: worker_internal_error`，保证租约不会悬挂。
- **连接复用**：`replay._client()` 按线程缓存 `httpx.Client`（`trust_env=False`、不跟随重定向、连接池 32/16、keepalive 30s），超时由每次请求覆盖。首版每次新建 Client 时 `replay_cycle` 单闭环约 500ms（1.5 闭环/s）；复用后 c=1 达 15.4 闭环/s、p50 61ms，pytest 全套从 35s 降到 23s。
- **SQLite**：`synchronous` 与 `journal_mode` 在连接创建时设置（注意 per-connection）；`reap_expired` 先只读判断是否有过期租约（避免空转进写事务）；查询用 `lastrowid` 与索引避免全表扫描。

### 压测数据（Windows，单进程，2 秒/档，0 错误）

| 场景 | c=1 | c=4 | c=8 |
| --- | --- | --- | --- |
| `read_overview` | 607.2 rps / 1.31ms | 542.6 / 5.86ms | 372.2 / 14.59ms |
| `cases_list` | 477.2 / 1.64ms | 553.0 / 5.58ms | 415.2 / 12.44ms |
| `run_detail` | 330.4 / 2.59ms | 370.7 / 7.49ms | 472.7 / 11.62ms |
| `clusters` | 523.3 / 1.42ms | 610.7 / 5.05ms | 479.0 / 11.56ms |
| `ingest`（5 条/请求） | 339.9 / 2.17ms | 326.6 / 8.56ms | 322.7 / 14.24ms |
| `replay_cycle`（闭环/秒） | 15.4 / 61.01ms | 15.8 / 75.93ms（p99 1497ms） | 11.2 / 374.23ms（p99 1634ms） |

读路径在 c=8 吞吐下降、延迟线性上升：单进程 GIL + SQLite 读事务 + Python JSON 解析饱和的典型表现；`ingest` 稳定在 ~320–340 rps 是单写者串行化的结果；`replay_cycle` 受 2 个后台线程与真实 HTTP 往返约束。压测脚本按「所有线程都在发请求的负载窗口」计算吞吐，延迟只统计成功请求，错误计入 `err` 不中断。

## 10. 代码地图

| 关注点 | 入口 |
| --- | --- |
| 新增 API 路由 | `api.py`（模型放文件顶部，作用域用 `require(...)`，写接口接 `idem_for`/`reply`） |
| 新增业务规则 | `engine.py`（写操作必须在 `db.write()` 内，同时写审计与指标） |
| 新增 Diff 字段/选项 | `policy.py::normalize_spec` + `Differ` + `tests/test_policy_spec.py` / `test_diff_engine.py` |
| 新增可脱敏类型 | `redact.py::SENSITIVE_FIELD_NAMES` / 正则表 / `CAPTURED_RESPONSE_HEADERS` |
| 新增数据库表 | `db.py::SCHEMA`（同时确认 `verify_all` 的不变量与索引） |
| 新增指标 | `engine.py::_METRIC_HELP` 与对应 `metrics.inc` |
| 内置演示数据 | `demo.py`、`seed.py` |
| 控制台 | `src/refract/static/index.html`（原生 JS，无构建步骤；改完刷新即生效，服务端 `FileResponse` 每次读盘） |
