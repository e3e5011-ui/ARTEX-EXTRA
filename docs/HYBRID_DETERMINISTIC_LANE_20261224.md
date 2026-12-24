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
  (opt-in)             │  把 3 条确定性侦察意图直接写进图 (lane=det)     │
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
`SetRuleWorkerResolver` 接线）；不接线时整条确定性车道与模板播种都是 no-op。

## 6. 模板规划者（0-token 播种）

**文件：`agent/template_planner.go`。** 任务启动时**不调用 LLM 规划者**，直接把
`SeedPlaybookClasses`（上面三张剧本）展开进图：`origin="planner"`、`lane="deterministic"`。

- `SeedTemplateIntents(ts, reg, baseURL, assetIDs, classes, budget) ([]int64, error)`
- **幂等**：同一剧本类别已有未删除意图时跳过——重启自动恢复或重复调用不会把图撑成三份。
- **门控 + 默认关闭**：只有引擎侧 `Engine.SetHybridSeed` 显式接线的任务才播种
  （`engine_lane.go` 的 `seedTemplateIntents` 在 `Run` 里调用，未接线 = no-op）。AI 规划者的
  第一轮因此推迟到这些确定性意图跑完（或升级门触发）之后，那时它读到的是已填好的事实，而非空图。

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
- `playbooks/execplaybook/exec_registry.json` — 三张侦察剧本
- `playbooks/execplaybook/exec_test.go` — DAG/动作/预算/拓扑单测（无 DB/LLM/网络）
- `playbooks/execplaybook/escalation.json` — 默认升级谓词表
- `playbooks/execplaybook/escalation_defaults.go` — 内嵌谓词表访问器
- `agent/escalation.go` — 升级门（谓词表解析 + 求值）
- `agent/escalation_test.go` — 升级裁决单测
- `agent/ruleworker.go` — RuleWorker（非 LLM 执行者）
- `agent/ruleworker_test.go` — RuleWorker 端到端 + 播种单测（内存 sqlite）
- `agent/template_planner.go` — 模板规划者（0-token 播种）
- `server/engine_lane.go` — 引擎侧确定性车道调度/升级/播种

修改：
- `server/engine.go` — `Engine` 加 `hybridSeed`/`ruleResolve` 两个默认 nil 字段；`workerLoop`
  取意图后按车道分叉；`Run` 里调一次 `seedTemplateIntents`。默认路径逐字未变。

## 构建验证 (build verification)

工具链：
```
export GOROOT=/workspace/.toolchains/go; export PATH=$GOROOT/bin:$PATH
export GOPATH=/workspace/.gocache/gopath; export GOCACHE=/workspace/.gocache/build; export GOFLAGS=-mod=mod
cd /workspace/work/ARTEX-EXTRA
```
`go version` → `go version go1.27.5 linux/arm64`

```
$ go build ./...
BUILD_EXIT=0        # 无输出

$ go vet ./...
VET_EXIT=0          # 无输出

$ go test ./db/... ./agent/... ./playbooks/...
ok  	github.com/Autumn-27/artex/db	0.131s
ok  	github.com/Autumn-27/artex/agent	0.564s
ok  	github.com/Autumn-27/artex/playbooks	2.460s
ok  	github.com/Autumn-27/artex/playbooks/execplaybook	0.003s

$ go vet ./server/...          # server 测试二进制编译（其测试需真实 Postgres 才能跑）
SERVER_VET_EXIT=0

$ go test -run xxx_nope_xxx ./server/...
ok  	github.com/Autumn-27/artex/server	0.033s [no tests to run]   # 测试二进制成功编译
```

本补丁新增的单测全部用内存 sqlite / 内存 Fetcher，**不需要数据库、模型或网络**：
- `playbooks/execplaybook`：DAG 拓扑/动作解析/预算/三张剧本产出/升级判据发货
- `db`：车道默认 ai、SetIntentLane 保字段、归一、幂等升级
- `agent`：升级门在构造信号上的裁决、RuleWorker 端到端写回图谱并升级（0 LLM）、剧本解析、模板播种幂等

`server` 包的测试需要 `ARTEX_PG_DSN` 指向真实 Postgres（本宿主不具备），按要求只验证其**编译**
（`go vet ./server/...` 通过 + 测试二进制成功构建）。

## 什么都没 stub

全部按设计实现，无降级 stub、无 `TODO`。`run_command` 动作与 `Commander`/`TrafficRecorder`
接口是为后续作者预留的扩展点（自带三张剧本不依赖它们），不是未完成的功能。
