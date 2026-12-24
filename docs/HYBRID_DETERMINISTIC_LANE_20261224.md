# 混合确定性执行车道 (Hybrid Deterministic Lane) — 20261224

## 为什么要它：task 7 的账单

这套改动是从一次真实运行(task 7，`extra.typemoon.cloud`，数据已抽到
`ref7/artex-cloud-task7-extra-20261224/`)倒推出来的。几个硬数字：

| 指标 | 数值 |
|---|---|
| 总 token | **72.07M** |
| worker 侧 input token | 62.5M（其中 **cache_read 61.46M**），1452 次调用 |
| planner 侧 input token | 5.6M，193 次调用 |
| 意图总数 | 52（`done` 12，**`exhausted` 32**，`stopped`/`paused` 各 4） |
| 调用量最高的 worker 工具 | `record_fact` 62、`traffic_search` 47、`traffic_get` 31、`insert_assets` 22、`node_detail` 18、`list_assets` 15、`graph_overview` 6 |

两个结论：

1. **token 不是花在"判断"上，而是花在"把枚举结果搬进上下文又反复重读"上。** worker
   的 62.5M input 里 98% 是 cache_read——同一堆枚举输出被一轮轮重新读进模型。调用量最高
   的那几把工具(`traffic_search/traffic_get/node_detail/graph_overview/list_assets`)
   全是纯确定性的图检索，本不需要模型。
2. **一半以上意图 `exhausted`。** 32/52 条意图把 token 烧在"侦察/枚举，最后什么都没发现"
   上。而其中最典型的三条，本来就是任何人都知道该做、且完全确定性的侦察：
   - `深度分析前端资产/抓取审计 app.js i18n.js guard.js 梳理 API 端点`
   - `路径发现与配置错误/信息泄露排查(.git/source maps/.env/robots/CORS/HTTP方法)`
   - `CVE 匹配`

真正需要留给 AI 的判断点只有少数几个：把前端发现的 admin-secret 串成利用链、裁定假阳性、
解读一个没见过的哪吒(Nezha)监控面板。

**这条车道的目标**：让确定性代码跑掉侦察/枚举(≈0 token)，只有当一条规则说"这里真的需要
判断"时才叫醒 AI。

## 架构总览

```
                       ┌─────────────────────────────────────────────┐
  task start ─────────▶│ 模板规划者 (agent/template_planner.go)        │ 0 token
  (opt-in)             │  把确定性侦察意图直接写进图 (lane=det)     │
                       └───────────────┬─────────────────────────────┘
                                       ▼
  worker 池取意图 ──┬── lane=="ai" ───────────▶ LLM Worker (agent/worker.go)   ← 原路径，逐字未变
  (server/engine.go)│
                    └── lane=="deterministic" ─▶ RuleWorker (agent/ruleworker.go)   0 token
                                                   │  查 ExecPlaybook (playbooks/execplaybook)
                                                   │  跑 DAG：http_fetch / scan_js / probe_paths…
                                                   │  用代码直接写 Fact/Asset 进图（绕过 record_fact）
                                                   ▼
                                                 升级门 (agent/escalation.go)
                                                   │  谓词表求值 (escalation.json)
                                 ┌─────────────────┴───────────────────┐
                                 ▼                                     ▼
                       escalate: lane→ai, 退回 open,            close: 就地标 done/exhausted
                       NotifyDone 唤醒 planner                   （0 token 收口）
```

## 1. 车道 + 预算 (intent lane / budget)

**存储选择：payload JSON，不加列。** `exploration_nodes.payload` 是 jsonb，已经承载
`summary/asset_ids/expected_gain` 等规划者字段。车道与预算作为两个可选键塞进去：

```jsonc
{
  "summary": "...",
  "asset_ids": [2586, 2583],
  "lane": "deterministic",          // 缺省 = "ai"，既有意图行为逐字不变
  "token_budget": 1500,             // 可选，0/缺省 = 不限额
  "playbook": "frontend-asset-audit"// 可选，确定性车道要跑的剧本类别
}
```

选 payload 而非新列的理由（取低风险项）：不动 `schema.sql`、不需要迁移、所有既有读路径对
缺字段的意图行为完全不变（`LaneFromPayload` 把"字段不存在"解释为 `lane:"ai"`）。读写都在
Go 侧整体改写 payload（读出→改键→写回），所以同一套代码在 PostgreSQL 与测试用的内存
sqlite 上行为一致。

**文件：`db/exploration_lane.go`**
- 常量 `LaneAI="ai"` / `LaneDeterministic="deterministic"`
- `IntentLane{Lane, TokenBudget, Playbook}`
- `NormalizeLane(string)` — 未知/空一律回落 `ai`（坏数据最多退回默认行为，绝不误入确定性车道）
- `LaneFromPayload(json.RawMessage) IntentLane` — 容错解析
- `(*ExplorationStore) IntentLane(id)` — 读；节点不存在/非 intent 报错
- `(*ExplorationStore) SetIntentLane(id, lane, budget, playbook)` — 事务内整体改写 payload，其余字段逐字保留
- `(*ExplorationStore) EscalateIntentToAI(id)` — 翻回 ai 车道（保留 playbook 作溯源），已在 ai 车道时幂等 no-op
- `(*ExplorationStore) AddLaneIntent(payload, priority, anchors, origin, lane, budget, playbook)` — 写一条指定车道的 open 意图

## 2. 可执行剧本层 (ExecPlaybook)

**新包 `playbooks/execplaybook/`**（独立于既有的只读文档剧本 `playbooks` 包，二者按同一套
`class` 键对齐，互不覆盖；`playbooks.Load/PlaybookFor` 行为逐字未变）。

> 为什么另起一个包：`playbooks/playbooks_test.go` 已经 `import agent`，而确定性车道的
> `agent` 侧要 `import` 可执行剧本层——放同一个包会产生 `import cycle`。把可执行层放进
> 子包 `execplaybook` 彻底避开，且文档剧本的既有测试一行不用动。

一张 `ExecPlaybook` 是具名、带参数的确定性步骤 DAG：

```go
type ExecStep struct { Name, Action string; Needs []string; With map[string]string; Optional bool }
type ExecPlaybook struct { Class, Title, Summary, DocClass string; Params []string; Steps []ExecStep }
```

- 注册表内嵌 `exec_registry.json`（`//go:embed`），`LoadExec()` 宽容加载（坏条目记 issue 跳过，不 panic）。
- `Run(ctx, *Env, params)` 按 Kahn 拓扑序执行（同层保持声明顺序 → 任何机器上执行顺序一致）；
  校验步骤名唯一、动作已登记、依赖存在、无环。
- 缺必需参数直接报错——一张缺 `base_url` 的 recon 图跑出来的"什么都没发现"是假阴性，比报错更危险。
- 预算：`Env.MaxFetch`（默认 48）单次执行请求上限，`Env.MaxBody`（默认 512KB）单响应体保留上限。

**11 个已登记动作**（`playbooks/execplaybook/exec_actions.go`，全部只读探测 + 正则解析）：
`http_fetch, extract_refs, fetch_refs, scan_js, probe_paths, http_methods, header_audit,
fingerprint, cve_lookup, run_command, summarize`。

**三张随包发货的侦察剧本**（直接对应 task 7 里烧掉的三条意图）：

| class | 做什么 | 产出 | 对应 task 7 意图 |
|---|---|---|---|
| `frontend-asset-audit` | 抓首页 → 提取同源 JS/CSS → 下载 → 正则抽 API 端点 / 硬编码密钥(打码) / DOM sink | endpoint 资产 + 事实；置 `AuthSurface`/`InjectableSink`/`SecretsFound` 信号 | 深度分析前端资产/抓取审计 app.js… |
| `path-config-disclosure` | 探固定字典(.git/.env/robots/sitemap/source map/backup/admin/actuator…) + HTTP 方法 + CORS/安全头 | endpoint 资产 + 事实；`DisclosureHits`/`InjectableSink` | 路径发现与配置错误/信息泄露排查 |
| `cve-fingerprint-match` | Server/X-Powered-By/正文版本号 → 指纹 → vulndb 查候选 CVE（标 `inferred`，非已确认） | 事实；`CVEWithPoC`/`UnknownBanner` | CVE 匹配 |

每个步骤把结果以 `Fact`/`Asset` 攒进 `Result`，由 `RuleWorker` 直接写进图谱——**绕过 AI 的
`record_fact`/`insert_assets` 工具路径，这就是 token 省下来的地方**。

**执行环境 `Env`**（零值可用：缺依赖的步骤优雅跳过并记 issue，整张图仍收尾）：
- `Fetch Fetcher` — 唯一网络出口。生产实现 `NewHTTPFetcher`（`exec_fetcher.go`）走记录代理 +
  信任其 CA + 平台统一 UA(`internal/httpidentity`)，所以剧本探测与 worker 的 curl 同一条出口、同样留痕。
- `CVE CVELookup` — vulndb 只读子集；nil 时 `cve_lookup` 降级为"库不可用"而非报错。
- `Cmd Commander` — 沙箱命令出口（toolguard 在宿主侧包一层即可）；自带三张剧本不用它，留给后续作者。
- `Traffic TrafficRecorder` — 把探测记进流量库；nil = 不记录。

### 如何新增一张 ExecPlaybook

1. 在 `playbooks/execplaybook/exec_registry.json` 的 `playbooks` 数组加一个条目：`class/title/
   summary/params/steps`。`steps[].action` 必须取自 `playbooks/execplaybook.Actions()`。
2. 若现有动作不够用，在 `exec_actions.go` 写一个 `ActionFunc` 并在 `exec.go` 的 `actions` 映射
   里登记。动作只做只读探测 + 解析，用 `st.addFact/st.addAsset/st.note` 产出，用 `st.fetch`
   发请求（自动计入预算与流量记录）。
3. 在 `agent/ruleworker.go` 的 `ResolvePlaybookClass` 加关键词映射（或让规划者在意图 payload
   里显式写 `"playbook":"your-class"`）。
4. 加一个用内存 `Fetcher` 的单测（见 `exec_test.go`）。无需数据库/模型/网络。

## 3. RuleWorker

**文件：`agent/ruleworker.go`** — Worker 的非 LLM 对应物。`NewRuleWorker(reg, env)` 不构造
任何 `llm.Provider`。

- `Execute(ctx, name, taskID, as, ts, intent, emit) (RuleRun, error)`：解析剧本 → 解析 base_url →
  `pb.Run` → 用 `ToolSet` 的写回管线落库 → 升级门求值。
- **复用 Worker 的写回管线**：`persist` 构造一个 `ToolSet`（`SetTaskID/SetCoverageEnabled/
  SetAssetStore/SetOwnerNode`），资产走 `tsx.insertAssets().Call(...)`、事实走
  `tsx.recordOneFact(...)`——与 LLM worker 写回时**同一条代码路径**，所以资产闸门、自动范围、
  锚定血缘、enrich 触发行为逐字一致，只是中间没有模型。
- `ResolvePlaybookClass`：先看 payload 显式 `playbook`，再按 summary 关键词（中英双语）匹配；
  **匹配不到返回空串 → 请求升级交回 AI**，绝不随便挑一张剧本跑（跑错剧本的否定结论就是假阴性）。
- 刻意不做：不产出 `finding`（`report_finding` 只在 AI 车道由真实触发产生）、不生成新方向。
- `RuleRun{Reason, Writes, Verdict, Playbook, Result, Summary}`。`emit` 产生的 activity 形状与
  LLM worker 一致（`worker`=执行者名、`node_id`=意图 id、`tool`=`exec_playbook:<class>`），UI 无需另开展示路径。

## 4. 升级门 (escalation gate)

**文件：`agent/escalation.go` + `playbooks/execplaybook/escalation.json`。**

声明式谓词表，默认内嵌在 `escalation.json`，运行期可用环境变量 `ARTEX_ESCALATION_RULES`
指向外部文件覆盖（解析失败回落内嵌默认表并记 issue，一张写坏的规则文件不会让确定性车道失灵）。

```jsonc
{
  "format_version": 1,
  "rules": [
    { "id": "cve-with-poc", "when": [{"field":"cve_with_poc","op":"is_true"}], "verdict":"escalate", "reason":"..." },
    ...
  ]
}
```

- **求值顺序即优先级**，第一条命中的规则给出裁决；全不命中 = 不升级（0 token 收口）。
  把一条 `verdict:"close"` 放在最前，就能把某类信号排除掉——不改一行 Go 代码。
- 条件操作符：`is_true/is_false/gte/lte/eq`。字段取自 `playbooks/execplaybook.Signals` 摊平后
  的键，加上 `facts_written/assets_written/issues/exhausted`。
- **未知字段永不命中**：字段名写错不会变成"永远升级"。
- 写坏的规则（缺 id/缺条件/未知操作符/缺阈值）被 `ParseEscalationRules` 剔除并记 issue。

默认表的 7 条规则，直接对应 task 7 里"本该留给 AI"的判断点：

| 规则 id | 触发信号 | 对应场景 |
|---|---|---|
| `cve-with-poc` | `cve_with_poc` | 带 PoC 的候选 CVE 需实测，版本比对不算确认 |
| `injectable-sink` | `injectable_sink` | DOM sink / 过宽 CORS，数据是否可控需判断 |
| `auth-surface-or-secret` | `secrets_found >= 1` | 硬编码密钥（task 7 的 muse admin-secret 成链） |
| `unknown-service-banner` | `unknown_banner` | 自研/小众面板（Nezha 探针） |
| `conflicting-tools` | `conflicting_tools` | 假阳性裁定 |
| `confidence-on-boundary` | `0.35 ≤ confidence ≤ 0.75` 且有写回 | 结论既不能确认也不能排除 |
| `disclosure-hits` | `disclosure_hits >= 1` | 可访问敏感路径的价值与后续利用需判断 |

## 5. 引擎接线 (server/engine.go + server/engine_lane.go)

**默认路径 `lane=="ai"` 一个字节都不改。** `workerLoop` 取意图后只多一个分叉：

```go
if db.LaneFromPayload(intent.Payload).Lane == db.LaneDeterministic {
    e.runRuleIntent(ctx, t, name, intent)   // 0 token
} else {
    e.runIntent(ctx, t, name, worker, intent, "", "")  // 原路径
}
```

`runRuleIntent`（`engine_lane.go`）是 `runIntent` 在确定性车道上的对应物：同样负责终态落库
与规划者唤醒，但不碰 LLM、不做 model_error 重试退避（确定性执行没有那种失败形态）。

升级裁决落地：`escalateIntent` 把意图 `EscalateIntentToAI` + 退回 `open`（剧本已写回的事实/
资产全部保留，成为 AI 那一轮的起点），并**复用操作员补丁的 `NotifyDone` 唤醒路径**叫醒规划者。
不升级则就地标 `done`（有产出）或 `exhausted`（跑过没探到）。

`Engine` 新增两个默认 nil 的字段 `hybridSeed`/`ruleResolve`（通过 `SetHybridSeed` /
`SetRuleWorkerResolver` 接线）。

### 5.1 默认接线 + opt-in（v2 新增）

本版把 `hybridSeed` 从"默认 nil = 全关"改成**默认接上一个 inert 的实现**，这样播种能力
在整机上线但对既有任务依然零影响：

- `NewEngine` 里新增两行：`e.seedTarget = e.readSeedTargetFromAssets` 与
  `e.SetHybridSeed(e.DefaultHybridSeed)`。
- `DefaultHybridSeed(t *Task) (baseURL string, assetIDs []int64, ok bool)`（`engine_lane.go`）：
  - **先过 opt-in 门 `hybridSeedOptIn`，未选入直接 `ok=false`**——不播种，调度路径与接线前
    逐字一致。这是"默认关"的落点。
  - 选入后从任务的 **scope `root_domain`/`subdomain` 与 http(s) `service` 资产**派生目标，
    **绝不自造协议**：`baseURL` 优先取某条 web 资产已有的 http(s) `URL`，`assetIDs` 取与它
    **同主机**的全部 web 资产（根 web 资产）；没有 web 资产时才用 scope 根域按 `https://`
    兜底（与 `agent.normalizeBase` 同一约定），`assetIDs` 为空。派生不出任何目标则 `ok=false`。
  - 纯派生逻辑抽成 `deriveHybridSeedTarget`（无 DB），读 DB 的部分是可注入的
    `e.seedTarget` 桩，所以 `DefaultHybridSeed` 能脱离 Postgres 单测。
- 于是 `Run`→`seedTemplateIntents`（`engine.go` 现有调用点）对**选入**的任务真正落种，对
  其余任务仍是 no-op。

**opt-in 机制（最低风险、贴合库约定，默认 OFF）**，满足其一即选入：

1. **逐任务**：任务 `Remark` 含标记 `[hybrid-seed]`（`HybridSeedMarker`）。给个别任务开。
2. **进程级**：环境变量 `ARTEX_HYBRID_SEED=1`（`HybridSeedEnvVar`）。给整机/灰度/压测开。

两者默认都不成立。没有新增 `tasks` 列、不动 schema——`coverage_enabled` 之类是整型开关，
而这里"选入"本质是个布尔意图，用现成的 `Remark`（备注）承载比加一列更轻、且可运行期改。

### 如何打开

- 开单个任务：在任务备注里加 `[hybrid-seed]`。
- 开整机：部署时 `export ARTEX_HYBRID_SEED=1`。
- 全关（默认）：两者都不设即可，确定性车道的执行分叉仍在，但没有意图会被播成 `deterministic`，
  所以 worker 池永远走不到 `runRuleIntent`。

## 6. 模板规划者（0-token 播种）

**文件：`agent/template_planner.go`。** 任务启动时**不调用 LLM 规划者**，直接把
`SeedPlaybookClasses`（现为五张剧本）展开进图：`origin="planner"`、`lane="deterministic"`。

- `SeedTemplateIntents(ts, reg, baseURL, assetIDs, classes, budget) ([]int64, error)`
- **幂等**：同一剧本类别已有未删除意图时跳过——重启自动恢复或重复调用不会把图撑成三份。
- **门控 + 默认关闭**：只有引擎侧 `Engine.SetHybridSeed` 显式接线的任务才播种
  （`engine_lane.go` 的 `seedTemplateIntents` 在 `Run` 里调用，未接线 = no-op）。AI 规划者的
  第一轮因此推迟到这些确定性意图跑完（或升级门触发）之后，那时它读到的是已填好的事实，而非空图。

## 7. 车道 2：两张新剧本（v2 新增）

沿用 §2 的组合约定——新剧本只由动作拼 DAG，确实表达不出的步骤才加新动作（签名
`func(ctx, env *Env, st *state, step ExecStep) error`，与既有 11 个同样登记进 `exec.go` 的
`actions` 表）。两张剧本都 ground 在 `ref7/` 的真实发现上。

新增 5 个动作（`exec_actions_lane2.go`）：`auth_probe`、`idor_probe`、`rate_limit_probe`、
`detect_fronting`、`origin_probe`。新增 6 个升级信号（`Signals` 字段 + `Signals.Map()`）：
`unauth_sensitive`、`shared_secret`、`idor_candidate`、`rate_limit_missing`、`cloudflare_front`、
`origin_exposed`。`Fetcher` 的生产实现新增一处：`headers["Host"]` 写进 `req.Host`（net/http 会
忽略 Header 里的 Host），源站直连带原始 Host 头正依赖它。

### 7.1 `auth-idor-probe`（认证面 / IDOR / 频率限制）

DAG：`root → refs → assets(fetch_refs)` 备好同源 JS，然后：
- `auth_probe`：对已知认证/账号/钱包/管理端点（`/kiosk/api/service-state`、`/api/progress`、
  `/api/account`、`/api/wallet/balance`、`/api/admin/stats|sales`、`/api/redeem` 等）发**未带凭据**
  的 GET。敏感端点返回 200 且正文是数据（JSON，非 SPA 首页）→ `unauth_sensitive`；从 JS/响应里
  命中 `X-Admin-Secret` 式头名 → `shared_secret`。
- `idor_probe`（optional）：对带 `{id}` 占位的端点用顺序 id 探测，多个 id 都 200 且**内容互异** →
  `idor_candidate`。
- `rate_limit_probe`（optional）：对敏感端点（默认 `/api/redeem`）重复 N 次，全程无 429、无任何
  限流头 → `rate_limit_missing`。
- `wrap`：`summarize`。

Ground：task 7 的 muse `X-Admin-Secret` 成链（`shared_secret`）、`/api/redeem` 无限放大
（`rate_limit_missing`）、`/api/progress`、`/kiosk/api/service-state` 未授权（`unauth_sensitive`）、
sales/account 遍历（`idor_candidate`）。**一律只写候选事实 + 置信号，是否可成链交 AI 裁决。**

### 7.2 `origin-ip-discovery`（Cloudflare 源站暴露）

DAG：`detect_fronting → origin_probe → wrap`。
- `detect_fronting`：抓首页，`Server=cloudflare` / `CF-Ray` / `CF-Cache-Status` → `cloudflare_front`，
  前置响应留作比对基线。
- `origin_probe`：对**候选源站 IP**（见下）带**原始 Host 头**直连，响应不含 CF 标志且与前置
  一致（标题相同或 200 且正文长度 ±20%）→ `origin_exposed`，登记源站 `service` 资产。
- 候选 IP 来源：`RuleWorker.Execute` 从任务 **scope 的 `ip`/`cidr` 行**（只取单主机 /32、/128、
  裸 IP，不展开大段）+ 意图锚定资产的 IP 收集，注入为 `candidate_ips` 参数
  （`scopeCandidateIPs`，仅当剧本声明了该占位时才查 scope）；单测可用步骤 `with` 直接给。
  占位符未被替换时 `ipToURL` 用 `net.ParseIP` 把它当"无候选"丢弃，绝不乱连。

Ground：task 7 的 medium 发现「Cloudflare 源站 IP 暴露（8.213.213.41 带 Host 直连绕过 CF）」+
scope 里的 `8.213.213.41/32` 等 ip 行。

### 7.3 升级门 + 播种接入

- `escalation.json` 新增 5 条规则：`origin-ip-exposed`、`shared-secret-header`、
  `unauth-sensitive-endpoint`、`idor-candidate`、`rate-limit-missing`，分别命中对应信号。
  `cloudflare_front` **不单独升级**（前置本身不是漏洞）。
- `ResolvePlaybookClass` 增两组关键词；刻意具体，单独的"越权"**不**触发（纯业务逻辑越权仍留
  AI），必须出现 `idor/钱包/鉴权绕过/redeem/x-admin` 或 `源站/直连源站/绕过 cloudflare` 等确定性标记。
- `SeedPlaybookClasses` 追加两张；因播种整体受 §5.1 opt-in 门控，默认关，故不改变既有默认行为。

## 省 token 的逻辑链（回到 task 7 的数字）

- 三条 `exhausted` 的侦察意图 + 它们引出的 `traffic_search(47)/traffic_get(31)/node_detail(18)/
  list_assets(15)` 检索调用，全部可由确定性代码完成 → 这部分 worker 调用从"模型读整堆枚举
  输出"变成"代码直接写图"，input/cache_read token ≈ 归零。
- 首轮规划里"想出这三条谁都知道该做的侦察"也不再烧 planner 上下文（模板播种）。
- 省下来的 token 全部留给真正需要判断的点，而升级门保证这些点**不会**被确定性车道静默吞掉
  （`secrets_found`/`unknown_banner`/`conflicting_tools`/`cve_with_poc` 四条规则正是 task 7 里
  那几个该留给 AI 的场景）。

## 改动/新增文件清单

新增：
- `db/exploration_lane.go` — 车道/预算读写
- `db/exploration_lane_test.go` — 车道单测（内存 sqlite）
- `playbooks/execplaybook/exec.go` — ExecPlaybook/Env/Result/Signals/DAG 执行引擎
- `playbooks/execplaybook/exec_actions.go` — 11 个确定性动作 + 正则分析器 + 字典
- `playbooks/execplaybook/exec_fetcher.go` — 生产 HTTP Fetcher（记录代理 + CA + 平台 UA）
- `playbooks/execplaybook/exec_registry.json` — 侦察剧本（v1 三张，v2 增至五张）
- `playbooks/execplaybook/exec_test.go` — DAG/动作/预算/拓扑单测（无 DB/LLM/网络）
- `playbooks/execplaybook/escalation.json` — 默认升级谓词表
- `playbooks/execplaybook/escalation_defaults.go` — 内嵌谓词表访问器
- `agent/escalation.go` — 升级门（谓词表解析 + 求值）
- `agent/escalation_test.go` — 升级裁决单测
- `agent/ruleworker.go` — RuleWorker（非 LLM 执行者）
- `agent/ruleworker_test.go` — RuleWorker 端到端 + 播种单测（内存 sqlite）
- `agent/template_planner.go` — 模板规划者（0-token 播种）
- `server/engine_lane.go` — 引擎侧确定性车道调度/升级/播种

v2 新增：
- `playbooks/execplaybook/exec_actions_lane2.go` — 车道 2 的 5 个动作（auth/idor/rate-limit/
  detect-fronting/origin-probe）+ 字典 + 小工具
- `playbooks/execplaybook/exec_lane2_test.go` — 两张新剧本的 DAG/信号/事实单测（无 DB/LLM/网络）
- `agent/ruleworker_lane2_test.go` — RuleWorker 端到端跑 auth-idor-probe 并升级 + 车道 2 升级门单测 +
  车道 2 关键词解析单测
- `server/engine_lane_seed_test.go` — `DefaultHybridSeed` opt-in 门控 + 目标派生单测（注入桩，无 PG）
- `server/engine_lane_seedfire_test.go` — 选入任务 `seedTemplateIntents` 真正落种 / 未选入 no-op（内存 sqlite）

v2 修改：
- `playbooks/execplaybook/exec.go` — `Signals` 加 6 个车道 2 信号 + `Signals.Map()` 摊平；`actions` 表
  登记 5 个新动作
- `playbooks/execplaybook/exec_registry.json` — 追加 `auth-idor-probe`、`origin-ip-discovery` 两张剧本
  （现共 5 张）
- `playbooks/execplaybook/escalation.json` — 追加 5 条车道 2 升级规则
- `playbooks/execplaybook/exec_fetcher.go` — `headers["Host"]` 写进 `req.Host`（源站直连带原始 Host 头）
- `playbooks/execplaybook/exec_test.go` — 剧本数断言 3 → 5
- `agent/ruleworker.go` — `ResolvePlaybookClass` 增车道 2 关键词；`Execute` 注入 `candidate_ips`；
  新增 `scopeCandidateIPs`/`playbookWantsCandidateIPs`
- `agent/template_planner.go` — `SeedPlaybookClasses` 追加两张（受播种 opt-in 门控）

修改：
- `server/engine.go` — `Engine` 加 `hybridSeed`/`ruleResolve` 两个默认 nil 字段；`workerLoop`
  取意图后按车道分叉；`Run` 里调一次 `seedTemplateIntents`。默认路径逐字未变。
  **v2**：再加 `seedTarget` 字段；`NewEngine` 里 `e.seedTarget = e.readSeedTargetFromAssets` +
  `e.SetHybridSeed(e.DefaultHybridSeed)`（inert：未 opt-in 的任务 `ok=false`，行为逐字不变）。

## 构建验证 (build verification)

工具链：
```
export GOROOT=/workspace/.toolchains/go; export PATH=$GOROOT/bin:$PATH
export GOPATH=/workspace/.gocache/gopath; export GOCACHE=/workspace/.gocache/build; export GOFLAGS=-mod=mod
cd /workspace/work/ARTEX-EXTRA
```
`go version` → `go version go1.27.5 linux/arm64`

v2 刷新后的实测输出（`go version` → `go version go1.27.5 linux/arm64`）：

```
$ go build ./...
BUILD_EXIT=0        # 无输出

$ go vet ./...
VET_EXIT=0          # 无输出

$ go test -count=1 ./db/... ./agent/... ./playbooks/...
ok  	github.com/Autumn-27/artex/db	0.121s
ok  	github.com/Autumn-27/artex/agent	0.591s
ok  	github.com/Autumn-27/artex/playbooks	0.226s
ok  	github.com/Autumn-27/artex/playbooks/execplaybook	0.004s

$ go vet ./server/...          # server 测试二进制编译（其运行时测试需真实 Postgres 才能跑）
SERVER_VET_EXIT=0

# 本补丁新增的 server 单测用注入桩/内存 sqlite，不需要 Postgres，可直接跑：
$ go test -count=1 -run 'TestDefaultHybridSeed|TestDeriveHybridSeedTarget|TestSeedTemplateIntents' ./server/
ok  	github.com/Autumn-27/artex/server	0.049s

$ go test -count=1 -run xxx_nope_xxx ./server/...
ok  	github.com/Autumn-27/artex/server	0.038s [no tests to run]   # 测试二进制成功编译
```

本补丁新增的单测全部用内存 sqlite / 内存 Fetcher / 注入桩，**不需要数据库、模型或网络**：
- `playbooks/execplaybook`：DAG 拓扑/动作解析/预算/**五张**剧本产出/升级判据发货（含车道 2 的
  auth-idor-probe、origin-ip-discovery 的信号与事实断言、Host 头直连断言、占位符不乱连断言）
- `db`：车道默认 ai、SetIntentLane 保字段、归一、幂等升级
- `agent`：升级门在构造信号上的裁决（含车道 2 五个新信号）、RuleWorker 端到端写回图谱并升级
  （0 LLM，含 auth-idor-probe）、剧本解析（含车道 2 关键词与"纯业务逻辑越权仍留 AI"）、模板播种幂等
- `server`：`DefaultHybridSeed` opt-in 门控（默认关=ok false、标记/环境变量选入=ok true 并给出
  baseURL+资产 id）、`deriveHybridSeedTarget` 优先 http(s) 资产不自造协议、`seedTemplateIntents`
  对选入任务落种 / 未选入 no-op

`server` 包的**运行时**测试需要 `ARTEX_PG_DSN` 指向真实 Postgres（本宿主不具备），按要求验证其
**编译**（`go vet ./server/...` 通过 + 测试二进制成功构建）；新增的播种/派生单测不依赖 PG，已实跑通过。

## 什么都没 stub

全部按设计实现，无降级 stub、无 `TODO`。`run_command` 动作与 `Commander`/`TrafficRecorder`
接口是为后续作者预留的扩展点（自带剧本不依赖它们），不是未完成的功能。cdncheck 虽在 go.mod，
本版 `origin-ip-discovery` 刻意用**响应头**（`CF-Ray`/`Server=cloudflare`）判前置而非 cdncheck 的
实时 DNS——这样 CF 检测离线可测、且与库内既有 header 式判定一致；真正的漏洞判据是"带 Host 头
直连候选 IP 比对响应"，与 cdncheck 无关。
