# ARTEX × artex-arsenal-kit 融合报告 — 2026-12-21

来源：`JoasASantos/artex-arsenal-kit` → 合入 `ARTEX-EXTRA`。
原则：零代码执行风险、按你给的 4 点范围，MCP 预设不融。

## 1. 技能（+11，纯 Markdown 拷贝）

arsenal 的 29 个技能里，ARTEX-EXTRA 已有 18 个（含 AD 六件套大部、cloud、mobile、
reverse、ai-redteam、web-payloads、decoy、stealth），**只补入缺的 11 个**：

| 新增技能 | references |
|---|---|
| ad-engagement-contract | 0 |
| c2-operations | 5 |
| end-to-end-pentest | 3 |
| exploit-development | 7 |
| pentest-internal-network | 2 |
| pentest-mobile | 1 |
| pentest-web-methodology | 2 |
| post-exploitation | 6 |
| red-team-operations | 27 |
| redirector-operations | 1 |
| web-exploitation | 29 |

落盘到 `skills/<name>/`，frontmatter 与现有技能同格式（`name` + `description`），
由 `skill.LoadDir` 自动发现。**可见性**是运行时 DB（`agent_skill_visibility` 每
(agent,skill) 一行），仓库里设不了——用 `arsenal/import_arsenal.py` 或后台「技能可见性」
开启。你之前描述的 AD/云/移动/逆向/AI/web-payloads/decoy/stealth 多数本就在库，这次是补齐。

## 2. 六条拦截规则（原生 seed，开机自动装）

新增 `db/intercept_seed_v4.go` 的 `seedDefaultInterceptRulesV4()`，按 v3 同款幂等模式
（`intercept_default_rules_v4` 标志 + `WHERE NOT EXISTS name`），已接到 `db.go`
seed 链 v3 之后。六条（match_target 均 tool_input / regex）：

| 规则 | action | 超时 |
|---|---|---|
| 第三方代码/exploit 站点下载 | ask | 1800s→deny |
| git clone | ask | 1800s→deny |
| 装包 | ask | — |
| 远程内容管道入 shell | ask | — |
| 读服务器密钥/DSN | **deny** | — |
| 蜜罐 artifact 执行（pickle/.pyc/memfd/canary，ArtexPot 式） | ask | — |

规则字段与 `db.InterceptRule` 结构体 1:1，优先级 70（删除类接口 v3 规则为 80）。
正好补「防反杀 / 防踩蜜罐」面，和你现有的删除接口、密钥外带等内置规则不重叠。

## 3. 自定义工具（+10，纯 stdlib 探针）

按你点名的清单入库，全部 `kind=script`、`deferred=true`、纯 Python 标准库、**不执行目标
artifact、不调外部二进制**（已核对主逻辑无 `run([...])` 外部命令调用）：

decoy_detect · hash_identify · jwt_decode · jwt_alg_none · jwt_crack ·
cors_check · s3_bucket_check · secret_scan · tech_fingerprint · tls_inspect

JSON 格式与 `server.customToolReq`（key/description/schema/agents/enabled/kind/exec/
deferred）完全一致，可直接 POST `/api/tools/custom`。暂存在 `arsenal/custom-tools/`，
用 `import_arsenal.py` 一键导入（已存在的 key 默认跳过，`ARTEX_FORCE=1` 改为 PUT 覆盖）。

**未入库**（需外部二进制或主动攻击，按你范围排除）：nmap/nuclei/ffuf/sqlmap/
subfinder/httpx 等扫描器类，以及 cve_lookup/dns_* 等未点名项。

## 4. 去指纹 UA —— 已满足，无需融

ARTEX-EXTRA 早已实现得比 arsenal 更干净：`internal/httpidentity/useragent.go` 内置 20 条
标准桌面浏览器 UA 池（Chrome/Edge/Firefox/Safari，2026-11-11 核对），未设
`ARTEX_HTTP_USER_AGENT` 时随机取样，无工具标识、无默认 ARTEX UA（见 `HTTP_USER_AGENT.md`）。
arsenal 的 `presets/env/*.env` 用的是上游变量名 `ARTEX_TARGET_USER_AGENT`（且写死一个 Chrome/131，
反而更易指纹），ARTEX-EXTRA 不读该变量。**不融 env 预设，保留现有随机池。**

## 明确不融
- 12 个 MCP 预设（`mcps/`）—— 按你的指示。
- `c2/`（Cobalt Strike/Sliver/Adaptix 适配器）、`redirector/` —— 超出本次范围，未并入。

## 验证
- 技能 11 个 frontmatter 全部以 `---` 开头、references 齐全。
- `intercept_seed_v4.go`：6 条规则结构体、6 个 backtick 原始串，大括号平衡；`db.go` 已接线。
  （本机无 Go 工具链，未能 `go build`/`gofmt`，仅做语法与字面量安全核对，需你本地编译确认。）
- 10 个工具 JSON 全部可解析、kind=script、无外部命令调用。

## 本地落地
```
# 1. 编译（装回六条规则 seed 会在 DB 初始化时自动执行）
go build ./... && ./artex ...
# 2. 导入工具 + 开技能可见性
ARTEX_BASE=http://127.0.0.1:8080 ARTEX_TOKEN=... python3 arsenal/import_arsenal.py
```
