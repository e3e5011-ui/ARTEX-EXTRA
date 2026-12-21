# ARTEX 整包优化交付说明 — 2026-12-13

本包是 `ARTEX优化交付_20261212 (1).zip` 的整包优化版，目标平台 **linux/amd64**，二进制已内嵌前端，
解包即可运行。本次在此前 `ARTEX-merged-20261213` 基础上并入 `guard-strip` 分片，保留知识库、
前端及其余优化，新增不依赖录制代理的 postex 出站策略，使全局和任务黑名单在关闭流量录制时仍然生效；
本轮再把只读漏洞知识库接入服务与 Agent 工具链（懒加载，库缺失自动降级），并修复 Windows 上
SQLite `file://` 盘符解析缺陷。

## 1. 分片处置

| 分片 | 内容 | 处置 | 依据 |
|---|---|---|---|
| 主副本 `artex-improve` | B2 提权、B3 横向、B4 持久化、B5 C2、A2 上下文窗口试验、B3 竞态修复 | **已包含** | 工作树即五线合并结果，`policy.go` 与 `b3-racefix` 分支逐字节一致 |
| `lane-b3` / `lane-b4` / `lane-b5` | 横向 / 持久化 / C2 | **已包含** | 三个分支提交 `cc3f73c` / `5870316` / `4cf6c05` 的手工合并结果 |
| `b3-racefix` | B3 竞态修复 | **已包含**（同主副本） | `postex/policy.go`、`shell.go`、`server/*` 四文件比对一致 |
| `kb` | `vulndb` Go 包 + 知识库构建（CVE 补录段） | **已并入** | 取较新一版 `vulndb.go`（mmap+缓存）、`full_test.go`（可配采样步长） |
| `phantomctx` | `technique_notes` 技术维表 + 构建第二段 | **已并入（含数据）** | 正式 `kb/vulndb.db` 已含 `technique_notes`(T1574.001)。源 ZIP 缺原始 README 与全量候选库，故扩展行取自该分片已构建并验证的样本副本，逐字复制而非重算（见 §3.2） |
| `a3` / `b6` / `strix` | 廉价模型槽 / 云后利用 / 漏洞剧本 | **未实现** | 源包只有任务书，无 DONE、无生产代码差异 |
| `guard-strip`（拆护栏） | 放开 lab 目标校验与逐次审批，postex 能力默认可用 | **已并入并优化** | 18 个代码/测试文件精确合并；新增独立 postex 出站策略与回归测试 |
| `target-range-165` | 靶场搭建记录（含外部主机 IP、靶场弱口令、SSH 指纹） | **不入包** | 运维笔记，非代码；避免把凭据与主机信息带进交付件 |

## 2. `kb` 与 `phantomctx` 为什么分两段而不强行熔成一个脚本

两者都以 `kb/build_vulndb.py` 为名，但**不是分叉的两个版本**，而是一条流水线的两段：

1. **第一段** `kb/build_vulndb.py`：从 CSV/master 建核心库，末段调 `build_supplement.py`
   补录 CVE-2026-142748，产出 core-v1 库。
2. **第二段** `kb/technique/build_vulndb.py --base-database <core>`：按字节复制核心库为候选副本，
   再加 `technique_notes` 表并导入 T1574.001，校验「核心表计数、schema、metadata 均未变」。

证据：第二段的 `supplement_copy()` 明确要求「基础库不得已有 `technique_notes`」，且以
`base_original_table_counts` 校验核心数据零改动——它设计上就是接在第一段之后跑的。
因此两段各自保留原名、分置 `kb/` 与 `kb/technique/`，两个测试套件都能原样跑通；
熔成一个脚本反而会让两侧的验收语义（重建 vs 增量复制）互相污染。

Go 侧 `vulndb` 包同理取并集：`vulndb.go`/`full_test.go`/`vulndb_test.go`/`supplement_test.go`
取 `kb` 的较新版，`technique_notes.go`/`technique_notes_test.go` 来自 `phantomctx`，
两者共用 `DB.conn`，编译与测试均通过。

## 3. guard-strip 合并范围与保留边界

本次从源包 `guard-strip` 分片并入 18 个代码/测试文件，覆盖：

- `postex/policy.go`：接受 loopback、RFC1918/ULA、link-local 与全球单播字面 IP；
  不再要求 lab 标记与逐次审批，零策略下能力默认可用，操作员策略主要用于限定范围。
- `postex/{shell,privesc,lateral,persist,c2,callbacks,msfrpc}.go`：移除逐次 approve 调用，
  补齐默认监听地址、临时端口、直接命令与默认模块等路径。
- `server/{assembly,postex}.go`：按任务装配 postex 工具，不再由 policy 开关决定工具是否可见。
- `traffic/post_access_policy.go`：postex 使用不依赖录制代理、SQLite 索引或监听端口的独立
  出站策略；放行 lab 地址但继续拦截未指定、组播、保留地址、云元数据
  `169.254.169.254` 与 ARTEX 管理端口 `8787/8788`，并始终执行全局及任务黑名单。
- 任务 scope、任务启停/过期、审计、命令格式与端口约束仍保留；`traffic/ssrf_guard.go`
  和通用 `intercept/` 审批流未因本次合并被改动。

额外优化：server 始终初始化 `PostAccessPolicy`。`-proxy ""` 时录制代理为 nil，但 postex
仍读取同一组全局/任务黑名单并记录拦截事件；代理开启时，录制代理和 postex 使用同一组
编译后规则。黑名单更新立即对两条路径生效。

文档同步：`docs/postex-lab.md` 与 `skills/{lateral,persist,c2,ad-recon}` 已按当前代码重写，
不再描述默认关闭、逐次审批或私网目标一律拒绝。

整包完整性修复：上一版交付脚本遗漏 `server/` 源码目录；本包已补齐 197 个服务端源码/测试文件，
并从最终交付目录独立执行 `go build ./...` 验证通过。

## 3.1 漏洞知识库接入服务(本轮新增)

`vulndb` 包此前只是独立只读查询库，服务启动阶段完全不认识它。本轮把它接进 server/Agent 工具链：

- 新增 `server/vulndb_service.go`：懒加载服务 + 5 个只读工具 + `GET /api/vulndb/status`。
- 启动**不**打开数据库。首次真实查询才 `vulndb.Open`，常驻连接池上限 4。
- 数据库缺失(未安装)、损坏、schema 版本不符都只让知识库能力降级：返回明确原因与路径，
  主服务、其它工具和 postex 流程不受影响；打开失败按 30s 冷却重试，缺失文件则每次调用重新 stat，
  把库文件放进去即可立即生效，无需重启。
- 查询一律只读并带截止时间：CVE 精确查询 3s、搜索 10s、相似 5s、technique 3s、统计 20s。
  为支持超时，`vulndb` 新增 `LookupCVEContext` / `SearchContext` / `SimilarCVEContext` /
  `TechniqueNoteContext` / `StatsContext`，原方法保留为背景上下文的薄封装，行为不变。
- 结果上限与截断：搜索最多 50 条(`limit` 超出自动夹紧并注明)、`offset` 上限 100000、
  列表行不带描述、详情描述 2000 字符、分析 4000、引用 2000、technique 字段 2500，
  截断字段列进 `truncated_fields`；`conversation_json` 与 `field_evidence_json` 这类
  大体积溯源块永不返回。
- 工具：`vulndb_status`(只 stat，不打开库)、`vulndb_cve`、`vulndb_search`、`vulndb_similar`、
  `vulndb_technique`。全部 `ReadOnly`、并发安全，默认绑定 `auto`/`mainagent`/`pentest`，
  与 worker 默认解耦；新 key 首插入即带绑定，老库无需迁移。
- 路径：默认 `kb/vulndb.db`(相对数据目录的上级，即可执行文件同级的 `kb/`)，
  可用 `ARTEX_VULNDB` 覆盖。

顺带修掉两处平台缺陷(待办第 7 项的一部分)：

- `vulndb.Open` 的 `file://` URI 在 Windows 上把盘符当成 authority(`invalid uri authority: C:%5C…`)，
  导致知识库在 Windows 上根本打不开。改用「补前导斜杠 + `ToSlash`」生成 `file:///C:/…`，
  POSIX 路径不受影响。
- 测试夹具文件名含 `?`(Windows 非法字符)且核心 `kb/schema.sql` 缺 `technique_notes` 段，
  使 `vulndb` 6+2 项测试在 Windows 上必然失败。夹具改为 `fixture #1 $.db`(仍覆盖转义)，
  并把 `technique_notes` 扩展补进 `kb/schema.sql`，两份 schema 现完全一致。


## 3.2 PhantomCtx 技术维数据并入（本轮）

原阻塞原因：源 ZIP 不含全量 `verified-core-copy.db` 与原始来源 README，无法在本机从材料重建
技术维数据库。处理方式：

1. 在 `phantomctx/kb/phantomctx-evidence/verified-sample-copy.db`（30 MB 核心样本的已验证副本）
   找到该分片构建器产出的 `technique_notes` 行，并逐字段核对：标题、机制、EDR、前提、示例、
   限制、映射、模式数组、来源 JSON、7 组字段证据区间全部与
   `kb/technique/supplements/phantomctx.json` 一致，证据区间带构建期算出的 `excerpt_sha256`。
2. 以正式核心库（`9487fcb6…`）的字节副本为候选，按 `kb/technique/schema.sql` 的扩展 DDL 建表，
   用 `INSERT … SELECT` 从证据库**逐字复制**该行；未重算任何哈希、未改写任何说明文字。
3. 补齐扩展要求的 metadata：`technique_notes_schema_version=1` 与 `technique_notes_report`
   （记录基库哈希/字节数、各表计数、复制方式、继承来源与证据缺口）。
4. 验收：12 张数据表计数与基库完全一致；原 `metadata` 行（`build_report`、`schema_version`）
   逐字节未变；新增对象仅 `technique_notes` 与其主键自动索引；`foreign_key_check` 0 违规；
   `PRAGMA quick_check` = ok；`vulndb.Open` 只读回读 `TechniqueNote("T1574.001")`（3 个模式、
   1 个来源、7 组证据）、`LookupCVE`、`Search`、`Stats` 全部正常。

证据缺口（如实记录）：原始 README.md（31212 B，`e8b37462…`）不在交付材料里，其哈希与来源 URL
均**继承**自该分片的构建记录，本轮未重新校验；`technique_notes` 仅 1 条，其余 technique 查询
返回 `ErrTechniqueNotFound`（工具侧有明确提示）。

## 7. 交付拆分（本轮）

一体化包 538 MiB 里有约 507 MiB 是知识库。核心改动一次就要重传整库，不需要知识库的人也得全下。
本轮拆成三个产物（`deliver/README.md` 有安装/挂载/校验命令）：

| 文件 | 内容 | 大小 |
|---|---|---|
| `ARTEX-core-20261213.zip` | 程序、源码、技能、文档、知识库构建脚本，**不含 `kb/vulndb.db`** | 30.6 MiB |
| `ARTEX-kb-20261213.zip` | `kb/vulndb.db` + `KB_MANIFEST.json` + `KB_SHA256SUMS.txt` | 507.3 MiB |
| `ARTEX-vulndb-20261213.zip` | 一体化包（核心 + 知识库），与此前等价 | 538 MiB |

各压缩包的 SHA-256 不在文档里重复（文档本身就在包内，写死会自相矛盾），
以同目录 `*.zip.sha256` 与 `deliver/README.md` 的校验表为准。

核心包设计：

- 自带 `kb/sample.db`（30 MB 构建/测试夹具）与全部知识库构建脚本，因此核心包内
  `go build ./...`、`go test ./vulndb` 都能独立跑通（已验证）。
- `BUILD_INFO.json` 记录版本、Go 版本、完整构建命令、前端内嵌方式，并声明知识库为外部组件
  （`bundled:false`、预期路径 `kb/vulndb.db`、`ARTEX_VULNDB` 覆盖、缺失时的降级行为）。
- `SHA256SUMS.txt` 是**全量清单**（每个文件一行，共 1412 行），不是只列 4 个关键文件。

知识库组件：

- `KB_MANIFEST.json` 记录库的 sha256/字节数、`schema_user_version`、各表计数、
  `technique_notes` 覆盖（T1574.001）、兼容的核心包名，以及"库按 sha256 版本化、
  核心升级不重传"的升级约定；`KB_SHA256SUMS.txt` 供 `sha256sum -c` 直接使用。
- 挂载方式二选一：解压到可执行文件同级使路径为 `kb/vulndb.db`，或用 `ARTEX_VULNDB` 指向任意位置。

未做签名：本机没有 GPG/cosign 私钥，因此只提供 SHA-256 清单，**没有伪造签名**；
需要签名时由持钥方对 `*.zip` 另行签名。

验证：两个 zip 的条目前缀、全量清单逐行哈希、`artex` 0755、`BUILD_INFO` 声明、
KB 库哈希与清单一致、`technique_notes` 覆盖、`KB_SHA256SUMS.txt` 一致、双 zip CRC
（`testzip()`）与 `.sha256` 旁挂全部通过；核心包树内独立 `go build ./...` 与
`go test ./vulndb` 通过。

**可复现**：两个压缩包的条目时间戳取自身载荷 mtime（也可用 `SOURCE_DATE_EPOCH` 指定），
清单里的 `built_at_utc`/`created_at_utc` 同样取 mtime 而非当前时间。连续两次打包得到的
核心包与知识库包哈希完全一致，已实测（不是推断）。

## 3.3 Strix 剧本库（只读注册表，本轮新增）

按漏洞类别给每类配一份检查剧本，让 worker 按类别取方法而不是每次现编：

- `skills/strix-playbooks/`：10 份 Markdown（`rce`、`ssti`、`ssrf`、`xxe`、`sqli`、`xss`、
  `idor`、`jwt`、`file-inclusion-upload`、`business-logic`）+ 索引 `README.md`。
  每份固定章节：适用条件 / 检查步骤 / 判定标准 / 证据要求 / `EVIDENCE_GAP` / 禁区。
  只写检查方法与取证要求，**不含 payload、不含 exploit 代码、不提供武器化步骤**。
- `playbooks/` Go 包：`registry.json`（`//go:embed`）+ `PlaybookFor(class)`。
  类别与别名统一规范化（大小写、空格、`_`/`-`、中文别名），**未知类别返回未找到**，不猜；
  `Validate(skillsRoot)` 检查路径逃逸、`.md` 后缀、重复路径、必需章节、缺 `EVIDENCE_GAP` 段，
  问题只记 issue 并 `log.Printf`，**不阻断任何服务**。按分片要求**未接 server、未改
  planner/worker 调用链、未动 `report_finding`**。
- 工具口径：`tools` 里只出现两种东西——ARTEX 真实工具键（`Bash`/`Read`/`report_finding` 等）
  或镜像/技能里确实存在的命令（`curl`/`python3`/`playwright-cli`/`nmap`/`nc`）。
  `nuclei`、`sqlmap`、`ffuf`、`interactsh`、`jwt_tool`、`hashcat` 一类**不存在的**能力
  一律写进各自剧本的 `EVIDENCE_GAP`，测试里还反向断言它们不得出现在 `tools`。
- 测试 7 项：注册表与仓库一致（10 类、0 issue）、每份剧本必需章节齐全、
  工具在树内真实存在、别名解析、未知类别拒绝（含空串/`../etc/passwd`/`rce; rm -rf /`）、
  缺文件只报 issue 不失败、损坏注册表（重复类/路径逃逸/非 md/别名冲突）逐条报错。

## 3.4 廉价模型槽（可选，默认关闭）

把「不决定主线质量、但会烧 token」的四类调用路由到一个独立 profile，失败立刻回退原模型：

- 开关：设置键 `llm_cheap_profile_id`（0=关闭，默认）。可由 `PUT /api/settings` 写入，
  `GET /api/settings` 回显；写入时校验 profile 存在，与当前激活 profile 相同时只记日志提示。
- 覆盖调用点：`compactor`、会话自动标题、任务自动标题、凭证提取回退。侧问已有独立 profile
  （`sidequestion.Model`），不在此列，未改动。
- 回退语义：`Complete` 出错直接换原模型重试；`Stream` **只在尚未吐出任何事件时**回退——
  已经输出内容后切换会把两段回答拼在一起，此时如实上报错误。回退不改变调用方的重试/审批逻辑。
- 观测：进程内计数（按调用点统计 calls / fallbacks，附最后一条错误与时间），
  `GET /api/llm/cheap-slot` 返回配置与计数；回退同时写 `[cheap-slot]` 日志。
- 未配置时行为与本改动前**完全一致**：`cheapFor` 返回 false，调用点沿用原 provider。
- 测试 5 项：Complete 回退/不回退、Stream 仅在无输出时回退（含"有输出后不回退"的反例）、
  默认关闭且 nil Server 不 panic、状态端点 JSON 结构。

## 3.5 Token 优化第一批（本轮）

分析见交付目录的 `TOKEN_OPTIMIZATION_20261213.md` / `TOKEN_BACKLOG_20261213.md`。

1. **reporter 自动写报告改默认关闭**：`seedReporterAgent` 建触发器时 `enabled=false`；
   老库一次性迁移 `reporter_trigger_default_off_v1` 只关「仍是种子默认形态」的触发器
   （`on_tool_call` + `tool_names=[report_finding]` + 出厂文案），用户改过的不动。
   按需路径沿用 `POST /api/exploration/findings/{id}/generate-report`（UI「生成报告」）。
   预计每条漏洞省一次 agent 级运行（15–30k+ token）。
2. **证据获取顺序改为「上报时带、报告时复用」**：`report_finding.traffic_refs` 描述明确
   「上报时就把流量引用填上」；reporter 引导从「自己 traffic_search 全量找」改成
   「先看 `traffic_refs`/`evidence_status`，缺失时才按 host+时间窗取 ≤2 条核实」。
   绑定语义、证据纪律、`bind_finding_traffic` 补绑能力均未改变。

3. **只读查找类工具按需加载（T4）**：`list_assets`/`get_worker_trace`/
   `search_all_worker_traces`/`node_detail` 对 worker、planner 改为 deferred —— 名字进
   `<available-deferred-tools>` 广播、schema 不下发，仍可用 `SearchExtraTools`/`ExecuteExtraTool`
   调用。开关 `agent_defer_lookup_tools`（默认开）。**写工具与报告工具设了保护名单，永远不会被
   延迟**（延迟写工具会多一轮，而多一轮就重发整份上下文，比省下的 schema 更贵）。
   预计 worker/planner 每轮省 ~0.5–1.0k token。
4. 二进制 `version` 升到 `0.3.39-token-20261213`。

未做（已落盘到 `TOKEN_BACKLOG_20261213.md`）：reporter 取数收紧（T3，收益口径已更正）、
工具描述瘦身（T5）、工具结果可清理（T6）、复盘喂摘要（T7）、默认窗口/回合（T8）、
judge 输入上限（T9）、廉价槽文档化（T10）。

## 4. 验证证据

工具链：Go 1.26.10（`GOTOOLCHAIN` 模块缓存版本，windows-amd64，交叉编译到 linux/amd64）。

| 项目 | 结果 |
|---|---|
| `go build ./...` | 工作树与最终交付目录均 exit 0 |
| `go vet ./...` | exit 0，无告警 |
| `go test -count=1 ./traffic -run 'TestPostAccess'` | 通过；覆盖独立策略、纯地址规则、热更新、nil fail-closed 与兼容接收者 |
| `go test -count=1 ./server -run 'TestManagerPostAccessPolicy\|Postex\|PostAccess'` | 通过；确认无录制代理时策略仍可用 |
| `go test -count=1 ./postex` | 通过(含此前被排除的 proxychains 用例：0600 断言改为仅 POSIX 生效) |
| `go test -count=1 ./vulndb` | 通过(7 项，含此前在 Windows 全红的 6+2 项) |
| `go test -count=1 ./traffic ./intercept ./postex` | Windows 全部 `ok`：traffic 71s、intercept 2.3s、postex 5.7s；无 `-skip` 参数，仅按平台/环境显式 skip（理由在测试内） |
| `go test -count=1 ./server -run 'TestVulnDB\|TestDefaultVulnDBPath'` | 通过；覆盖懒加载、缺失/损坏降级、冷却重试、超时、夹紧、截断、只读与 schema |
| `go test ./agent ./guard ./llmhttp ./llmpool ./llmrec ./notify ./selfupdate ./enrich` | 全部 `ok` |
| 交叉编译 `-tags embedui` linux/amd64 | exit 0，`artex` 50,135,166 B，ELF 头 `7f 45 4c 46` |
| 前端内嵌 | 438 个静态资源与版本串 `0.3.37-vulndb-20261213` 均在二进制内可检出；`vulndb_*` 工具名可见 |
| 源分片 Linux 竞态证据 | guard-strip 原记录：postex race 连续 4 次全绿；本机无 gcc，未重复执行 Windows race |
| 知识库完整性 | 新 `kb/vulndb.db` SHA-256 `ffa01cd4…`（核心数据与 `9487fcb6…` 逐表相同，仅追加 `technique_notes` 与 2 个 metadata 键） |
| Linux CI 工作流 | `.github/workflows/linux-ci.yml`：`build`（编译/vet/交叉编译+内嵌断言）、`test`（PostgreSQL 16 + 按包测试）、`race`（postex 三轮）、`smoke`（启动+健康/前端/401/迁移）。YAML 可解析、10 段脚本过 `bash -n`、二进制断言已用真实产物复核；**未在 GitHub 实跑**（本机无 Docker/WSL/gh，服务启动依赖 PostgreSQL） |

**未在 Linux 实机运行本二进制**（合并机为 Windows，无容器/WSL 可用）。原先在 Windows 上
失败的用例本轮已全部处理：能按平台改断言的改断言，环境/语义依赖的按平台或环境显式 skip，
理由写在测试里，**产品代码零改动**（traffic/intercept/postex 的非测试文件与上一版逐字节相同）。

| 用例 | 处置 |
|---|---|
| ~~`vulndb` 6 项~~ | **已修复**：`file:///C:/…` 形式 + 可移植夹具名 + 补齐 `technique_notes` schema，Windows 下 7 项全绿。 |
| ~~`postex` 1 项（`TestPivotProxychainsTaskRootModeAndRemoval`）~~ | **已修复**：0600 断言改为仅 POSIX 生效，其余凭据泄漏/清理断言保留不变。 |
| `traffic` 1 项（`TestTransparentDNSInterceptionAndBlocking`） | 出站守卫会在转发前解析查询名，本机主机解析器不响应（无 DNS 的构建机）时整个交换超时。已改为「解析器 1.5s 内不应答则带理由 skip」，Linux CI（DNS 可用）照常执行；**不改产品校验逻辑**。 |
| `intercept` 8 项（`TestInlineShellCaptureCombinations` 等） | 根因是 `mvdan expand.ListEnviron` 在 Windows 上把变量名大写（`p`→`P`），`$p` 等循环绑定因此解析不到，内联脚本被判「不确定」；部分快照另依赖 GNU sed。已按平台显式 skip 并把理由写进测试（`intercept/shell_platform_test.go`）。 |

结论：上表两条平台/环境 skip 在 Linux 上走正常路径，但本轮**没有**在 Linux 上复跑，交付时按
「Windows 侧全部 ok + 编译级通过」对待，未夸大为「Linux 全绿」；Linux CI 见待办第 6 项。

## 5. 运行方式

```bash
unzip ARTEX-vulndb-20261213.zip && cd ARTEX-vulndb-20261213
cp .env.example .env      # 填 PostgreSQL DSN 与 LLM 配置
./artex                   # 或 ./start.sh，默认 127.0.0.1:8787
```

- 前端已内嵌，无需 Node.js 运行时；`web/` 源码仅供二次构建。
  本包同时保留 `server/webui/dist`（14 MB 已内嵌产物），因此交付目录内可直接
  `go build -tags embedui ./cmd/artex` 复现同一二进制。
- `kb/vulndb.db` 为 3.5 GB 知识库，供 `vulndb` 包只读查询。服务已接入(懒加载)：
  启动不打开数据库，首次 `vulndb_*` 工具调用才打开；可用 `GET /api/vulndb/status` 查看状态，
  `ARTEX_VULNDB` 可覆盖路径。库缺失时不影响主服务启动。
- 二进制的 `version` 为 `0.3.39-token-20261213`。

## 6. 未随包发出的内容

`.git`、`node_modules`、`web/out`、`logs/`、`.env`（真实凭据）、
`dist/`（Go 构建产物目录，二进制已放在包根）、`screenshots/`、
各分片的任务书与提示词（`PROMPT_*`/`TASK_*`/`VERIFY_*`）、靶场与部署运维笔记。
源码、构建脚本、技能目录、知识库与数据库均完整保留。
