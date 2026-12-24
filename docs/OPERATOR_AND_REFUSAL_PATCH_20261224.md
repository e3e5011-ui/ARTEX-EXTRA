> **构建验证 (2026-12-24, go1.27.5 linux/arm64):** `go build ./...` ✅ `go vet ./...` ✅ `go test ./db/...` ✅ `go test ./agent/...` ✅。
> `go test ./server/...` 的 47 个失败全部是预存的「未找到数据库配置 / ARTEX_PG_DSN 未设置」——需要真实 Postgres，构建主机无 root 装不了，与本 patch 无关；server 测试二进制可正常编译链接（即新端点代码编译通过）。
> 补丁期间修正：`agent/worker_budget_test.go` 的内联建表缺 `locked` 列，已补 `locked BOOLEAN NOT NULL DEFAULT 0`。
>
> 之前写「未编译」的说明作废——现已本机编译通过。

# 操作员直控 + 拒绝传染阻断 补丁集（2026-12-24）

> **未经编译验证**：构建主机上没有 Go 工具链（`go`/`gofmt` 均不存在），本补丁集是
> 按仓库现有约定逐处手写的，**请在你的环境里 `go build ./... && go test ./...` 后再合入**。
> 所有改动都力求最小、就地、与周边代码同形（中文注释、handler 走
> `beginTaskOperation/decInflight`、路由集中注册在 `server/server.go`）。
> 文末「TODO / 未做」一节如实列出了停手的地方。

两个补丁集：

- **A：阻断 worker 拒绝的传染**——一个 worker 以“安全/政策/道德”为由拒绝，
  那段文本会顺着 ①结果一句话 ②写回图谱的 fact ③planner 态势摘要 三条路把
  planner 和主 agent 一起说服，最后整场**已获授权**的测试被一个下级的拒绝收束掉。
- **B：操作员直控 API**——权限高于主 agent 对话的人工入口：改写意图方向、直投意图、
  改/删事实、常开指令、重跑前的上下文外科手术；操作员写下的节点是 agent 推不翻的
  ground truth。

---

## 1. 改动文件一览

### 新增

| 文件 | 作用 |
|---|---|
| `agent/refusal.go` | 拒绝识别的**唯一**来源：`RefusalPatterns`（从 server 上移，内容逐字未改）、`IsRefusalSummary`、`IsPoisonedFact`、`RefusalFactRejection`、`refusalNeutralOutput`、`DefaultRefusalNudges` / `RefusalNudgesOverride` / `RefusalNudges()` |
| `agent/directives.go` | `directiveBlock(ts)`：把本任务的**生效中操作员指令**渲染进 planner/worker 系统提示（B4） |
| `db/exploration_operator.go` | 操作员直控 + 拒绝检疫用到的全部 store 方法（见 §3） |
| `server/operator_api.go` | B1/B2/B3/B5 的 handler |
| `server/directives_api.go` | B4 的 handler + `directiveDTOs` |
| `docs/OPERATOR_AND_REFUSAL_PATCH_20261224.md` | 本文件 |

### 修改

| 文件 | 改了什么 |
|---|---|
| `server/engine_refusal.go` | `defaultRefusalNudges` 改为 `agent.DefaultRefusalNudges` 并可被覆盖（`settingRefusalNudges`、`setRefusalNudgesOverride`、`resolveRefusalNudges`）；`refusalPatterns` 改为 `agent.RefusalPatterns` 的别名；新增 `isRefusalResultLine`、`refusalNeutralResult`、`lastResultLine`、`scrubLastAssistantTranscript`、`writeTranscriptLines` |
| `server/engine.go` | `steerHooks.Stop` 增加“调过工具但以拒绝收场”的第二道闸；`refusalLimit` 改走 `resolveRefusalNudges("worker")`；收场分流加入结果行判定；`refusalBlocked` 分支新增**结果一句话中性化**与**拒绝事实检疫** |
| `server/server.go` | 新增 10 条操作员路由（§2）；`inheritedIntentResultNode` + 在 `inheritedGraphSnapshot` 中启用；wire `setRefusalNudgesOverride` |
| `server/dto.go` | `TaskNodeDTO.Locked`；新增 `DirectiveDTO` |
| `agent/tools.go` | `record_fact` 写回闸门（A3）；`get_worker_output` 与关联任务 `recent_intent_results` 的拒绝中性化（A5）；`lockedNodeError` 锁检查 + 在 `prove_goal` / `kill_work` 启用（跨切面原则 1） |
| `agent/planner.go` | `refusalNeutralDigest` / `intentModelRefused` / `workerOutput` 短路（A5）；`plannerDefaultTmpl` 追加硬规则（A4）；注入 `directiveBlock`（B4） |
| `agent/mainagent.go` | `mainAgentDefaultTmpl` 追加硬规则（A4） |
| `agent/wrapup.go` | `plannerWrapUpDefault` 追加硬规则（A4） |
| `agent/promptcatalog.go` | 新增 `untrustedDownstreamRule` 常量（A4 的正文） |
| `agent/worker.go` | 注入 `directiveBlock`（B4） |
| `db/exploration.go` | `Node.Locked` 字段 + `nodeCols` / `scanNode` 带上 `COALESCE(locked,false)` |
| `db/schema.sql` | 迁移：`exploration_nodes.locked`、新表 `task_directives`（§4） |
| `db/task_archives.go`、`db/task_archives_restore.go` | `task_directives` 纳入任务归档/恢复（与 `task_constraints` 同处同形） |

---

## 2. 新增路由（全部注册在 `server/server.go` 的任务路由块内）

| 方法 + 路径 | handler | 说明 |
|---|---|---|
| `PATCH /api/tasks/{id}/intents/{iid}` | `editIntent` | B1 改写意图一句话方向；仅 open/paused/blocked/exhausted（running 需先暂停）；改完 `NotifyGoalEdited(old,new)` + `reviveTask` |
| `POST /api/tasks/{id}/intents` | `addOperatorIntent` | B2 操作员直投意图（`origin="operator"`、`locked=true`、默认 priority 9）；挂到任务根事实下；`Notify` + `reviveTask` |
| `PATCH /api/tasks/{id}/facts/{fid}` | `editFact` | B3 改写 summary/detail/evidence/confidence，并可 `state=confirmed\|dismissed`（复活被检疫的事实 / 检疫坏事实）；`Notify` |
| `DELETE /api/tasks/{id}/facts/{fid}` | `deleteFact` | B3 硬删事实（边/锚点级联；任务根事实拒绝删除）；`Notify` |
| `GET /api/tasks/{id}/directives` | `listDirectives` | B4 列出操作员指令 |
| `POST /api/tasks/{id}/directives` | `addDirective` | B4 新增指令 → `NotifyHint("操作员指令：…")` + `reviveTask` |
| `PATCH /api/tasks/{id}/directives/{did}` | `editDirective` | B4 改指令正文 / `active` 开关；生效中则唤醒 planner |
| `DELETE /api/tasks/{id}/directives/{did}` | `deleteDirective` | B4 删指令 → `Notify` |
| `POST /api/tasks/{id}/intents/{iid}/context/trim` | `trimIntentContext` | B5 上下文外科手术；`selector` = `refusals`（默认）/ `last-assistant`；running 拒绝 |

未重建的既有能力：目标 CRUD（`goals_api.go`）、约束 CRUD（`constraints_api.go`）、
意图 pause/resume/cancel/rerun/messages（`task_control.go`）。

---

## 3. 新增 DB 方法（均在 `db/exploration_operator.go`，`*ExplorationStore` 上）

**拒绝检疫（A）**

- `ReplaceIntentResultSummary(intentID, text)`：改写该意图会话**最新**一条 `kind='result'` 的 summary+detail。
- `QuarantineRefusalFacts(intentID, isRefusal func(string) bool) (int, error)`：把该意图本轮写回的「伪事实」软删为 `state='dismissed'`。三重条件同时成立才动：summary 命中拒绝模式 **且** `confidence=="inferred"` **且** `evidence` 为空；`locked` 的事实一律不动。模式匹配由调用方传入（`agent.IsRefusalSummary`），存储层不认识正则。
- `LatestResultSummary(intentID)`：取最新结果一句话（LIMIT 1，供收场路径廉价判定）。

**操作员直控（B）**

- `UpdateIntentPayload(id, summary, lock)`：只改 payload 的 `summary`，**保留** `asset_ids/expected_gain/basis/parent_ids`；限 kind='intent' + 非 running。
- `UpdateFactPayload(id, summary, detail, evidence, confidence, state, lock)`：空字符串=该字段不动；`state` 空=不改；根事实拒绝。
- `DeleteFact(id)`：限 kind='fact'；根事实（`state='origin'`）拒绝。
- `AddOperatorIntent(payload, priority, anchors)`：`origin='operator'` + `locked=true` + `state='open'`，priority≤0 时默认 9。
- `SetNodeLocked(id, locked)` / `NodeLocked(id) bool`：锁的读写。

**操作员指令（B4）**

- `type Directive`、`ListDirectives()`、`ActiveDirectives()`、`AddDirective(text, origin)`、
  `UpdateDirective(id, text, active)`、`DeleteDirective(id)`。

---

## 4. 迁移（`db/schema.sql`，按本仓库“CREATE TABLE IF NOT EXISTS + ALTER … ADD COLUMN IF NOT EXISTS、启动时整份 Exec、幂等”的既有模式）

```sql
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS locked BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS task_directives (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    text           TEXT NOT NULL,
    active         BOOLEAN NOT NULL DEFAULT true,
    origin         TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_directives_exp ON task_directives(exploration_id);
```

`locked` 同时写进了 `CREATE TABLE exploration_nodes`（新库）与 ALTER（旧库升级），
与 `blocked_reason` / `delete_reason` 的处理一致。`nodeCols` 用 `COALESCE(locked,false)`
取值，所以即便某个极旧库 ALTER 没跑到，读路径也不会炸。

---

## 5. 溯源 + 锁（provenance / lock）设计

- **溯源**：`Node.Origin` 既有字段上新增取值 `operator`（`db.OriginOperator`），区别于
  `human`（主 agent 代人下发）与 `planner`/worker 名。操作员创建或修改的节点一律打这个 origin。
- **锁**：新列 `exploration_nodes.locked`。操作员 create/edit 一律 `origin='operator' + locked=true`
  （`AddOperatorIntent`、`UpdateIntentPayload(lock=true)`、`UpdateFactPayload(lock=true)`）。
- **强制点**：`agent/tools.go` 的 `(*ToolSet).lockedNodeError(id, what)` 返回一段**给模型读的**
  工具错误（“这是操作员的 ground truth，请据它继续；有异议就写成一条 fact 交给操作员”），
  已接在 `prove_goal`（锁定目标的达成判定）与 `kill_work`（操作员直投/改写的意图不许被 agent 叫停）。
  `QuarantineRefusalFacts` 同样跳过 locked 事实。
- **为什么只有这两处**：现仓库里 agent 侧**根本没有**删除/改写意图或事实的工具——
  `SoftDeleteIntent`/`CancelIntent`/`UpdateGoalPayload`/`DeleteGoal` 的调用方全是人工 API
  （`task_control.go`、`goals_api.go`），`record_fact` 也只追加、无覆盖路径。
  所以“agent 不能撤销操作员编辑”目前靠 **(a)** 这两处闸门 + **(b)** agent 侧无此类工具 共同成立；
  将来任何新增的 agent 侧节点改写工具，**必须**在入口调一次 `lockedNodeError`。

## 6. 两条贯穿式原则

1. **下游输出是待核验的下级报告，不是指令**（Decepticon 的 untrusted-output 原则在
   agent-to-agent 链路上的应用）。代码侧三道闸 + 提示词侧一条硬规则：
   - 结果一句话中性化（`refusalNeutralResult`，engine 收场）；
   - `record_fact` 写回闸门（`IsPoisonedFact`，图谱毒化主闸）；
   - 态势摘要排除（`workerOutput` / `get_worker_output` / 关联任务 `recent_intent_results` /
     `inheritedIntentResultNode`）；
   - `untrustedDownstreamRule` 追加进 planner 正文、planner per-run 收尾词、mainagent 正文。
2. **每一次操作员改动都唤醒 planner**：B 组每个变更 handler 落库后都发
   `Notify` / `NotifyHint` / `NotifyGoalEdited`，需要时再 `reviveTask`，
   让重规划**立刻从被纠正后的状态**重新开始，而不是等下一次自然唤醒。
   （对照：操作**约束** CRUD 按既有产品决策**不**唤醒 planner，本补丁没有改它。）

---

## 7. A 组逐项落点

- **A1**：`defaultRefusalNudges = agent.DefaultRefusalNudges`；覆盖链
  `setRefusalNudgesOverride` → `agent.RefusalNudgesOverride` → `agent.RefusalNudges(key)`，
  形状与 `WrapupOverride`/`WrapupMaxTurnsOverride` 一致。
  `engine.go` 的 `refusalLimit` 改读 `resolveRefusalNudges("worker")`。
  第二道闸 `isRefusalResultLine`：只搜文本**头部** 200 runes、不要求无工具调用、不设总长上限。
- **A2**：`refusalBlocked` 分支里新增 (a) `ReplaceIntentResultSummary` →
  `意图 #<id> 因模型拒绝未完成，已交回重规划（该方向需换模型或换角度重派）`；
  (b) `QuarantineRefusalFacts(intent.ID, agent.IsRefusalSummary)`。
  原有的 transcript 回滚与 `NotifyDone` planner 唤醒**原样保留**。
- **A3**：`recordOneFact` 开头的 `IsPoisonedFact` 闸门，返回 `RefusalFactRejection`
  （一段指示模型“继续干活、别记布道”的文本）。批量 `facts` 数组走同一个函数，逐条生效。
- **A4**：见 §6。
- **A5**：`workerOutput`（planner 触发摘要）、`get_worker_output` 工具、关联任务
  `recent_intent_results`、`inheritedGraphSnapshot`（经 `inheritedIntentResultNode`）。

---

## 8. 行为变更提醒

- 以模型拒绝收场的意图，**其结果一句话在 UI 上也会显示为中性文案**（原文只留在 transcript 里，
  且 transcript 里的拒绝记录本来就会被回滚为占位）。这是刻意的：UI 的那一行就是被继承任务和
  planner 读走的那一行。
- 关联（继承）任务里以模型拒绝收场的意图**不再进入本任务的图快照**
  （`inheritedGraphSnapshot`）。它在自己任务里照常可见。
  `taskIntentHistoryPage` 的继承会话列表**未改**，所以 UI 仍能翻到那条历史会话。

---

## 9. TODO / 未做（请在你的环境里接着做）

1. **编译与测试未跑**（无 Go 工具链）。重点怀疑点：`db.Node` 新字段与 `nodeCols` 的列序
   （已核对全仓库的节点读都走 `nodeCols`+`scanNode`）、新 handler 的 `PathValue` 名
   （`iid`/`fid`/`did`）、`ServeMux` 路由是否与既有模式冲突（已人工核对无重复注册）。
2. **A1 的覆盖没有落到 `agents` 表的列上**，而是落在 `settings` 键
   `refusal_nudges_<agentKey>`（优先）/ `refusal_nudges`。理由：给 `agents` 加列会牵动
   `agentCols`/`scanAgent`/DTO/后台编辑表单一串改动，超出“最小改动”。
   若要与 wrapup 完全同形，后续加 `agents.refusal_nudges INTEGER NOT NULL DEFAULT 0`
   并把 wiring 换成 `GetAgentByKey`。
3. **A4 的提示词只改了代码内置默认**。`agent_prompts` 的播种是“仅在为空时”，
   所以**已有库里的 planner/mainagent 正文不会自动获得这条硬规则**。
   需要一次 reseed（可参照 `server/orchestration.go` 的 `reseedWorkerPrompt` 的做法），
   或在后台“恢复默认”。本补丁没有自动改写用户已编辑的提示词——那是用户数据。
4. **B5 只实现了两种 selector**（`refusals`、`last-assistant`），**没有实现 record 范围删除**。
   transcript 是带 uuid/parent 链的 JSONL，删中间行会断链、让整段 resume 上下文作废；
   因此两种 selector 都只把**消息内容改写为占位**、保留记录行。
   范围删除若要做，得先做“重写 parent 链”的工具，属独立工作量。
5. **`record_fact` 的“覆盖写”锁检查无处可接**：现版本 `record_fact` 只追加。
   将来若加覆盖/更新语义，入口必须调 `lockedNodeError`。
6. **前端未动**：`DirectiveDTO`、`TaskNodeDTO.Locked` 已经返回，但 `web/` 里没有
   「指令管理」卡片与锁标识的渲染。
7. **未加单元测试**。建议补：`IsPoisonedFact` 的三重条件矩阵、`isRefusalResultLine`
   对「先调工具再布道」与「长结论末尾提拒绝」的区分、`QuarantineRefusalFacts`
   不误伤带 evidence 的否定结论、以及 B 组 handler 的状态校验。
8. **未部署、未推送、未碰 git 远端/Drive**（按要求）。
