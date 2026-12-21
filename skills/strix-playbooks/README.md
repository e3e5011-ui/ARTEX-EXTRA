# Strix 剧本库

按已确认的 Web 漏洞类别取用检查剧本。剧本只写**检查方法与证据要求**，不含 payload、
不提供 exploit 代码、不接自动执行。

## 目录

| 类别 | 文件 | 说明 |
|---|---|---|
| `rce` | `rce.md` | 命令执行/注入：标记串证明，无副作用 |
| `ssti` | `ssti.md` | 模板注入：算术表达式求值 |
| `ssrf` | `ssrf.md` | 服务端请求伪造：回连证明 |
| `xxe` | `xxe.md` | XML 外部实体：自建标记文件 |
| `sqli` | `sqli.md` | SQL 注入：布尔/报错差异，不做写操作 |
| `xss` | `xss.md` | 跨站脚本：DOM 上下文判定 |
| `idor` | `idor.md` | 越权：双账号对照 |
| `jwt` | `jwt.md` | 令牌校验：篡改与 alg 处理 |
| `file-inclusion-upload` | `file-inclusion-upload.md` | 包含/上传/穿越：自建无害文件 |
| `business-logic` | `business-logic.md` | 逻辑与竞态：测试数据、少量并发 |

机器可读的注册表在 `playbooks/registry.json`（Go 包 `playbooks`，`PlaybookFor(class)`
解析类别与别名；未知类别返回未找到，不猜）。

## 使用方式

1. 先确认漏洞类别（`report_finding` 的 `vuln_class` 或人工判断）。
2. 取对应剧本，按「适用条件 → 检查步骤 → 判定标准 → 证据要求 → 禁区」执行。
3. 证据齐备才允许把 finding 记为 confirmed；否则按疑似记录。
4. 剧本内 `## EVIDENCE_GAP` 列出的工具/能力本树不具备，**不要假装已有**。

## 统一约束

- 只读为主；任何写操作必须在实验环境、可回滚、且仅针对自有测试数据。
- 每个验证点最多 3 次请求；不做批量枚举、不做压力测试。
- 不读取并外传凭据、不建立持久化、不触碰真实资金与真实用户数据。
- 命令与请求优先用 `Bash`（`curl`/`python3`）复现；页面类用 `playwright-cli` 取快照。

## 未覆盖（EVIDENCE_GAP 汇总）

- 自动化扫描器：`nuclei`、`sqlmap`、`ffuf`/`gobuster`、`XSStrike`、`jwt_tool` 均未安装。
- 带外交互（OAST）：`interactsh` 类回调平台未接线，带外验证需受控主机或本地 `nc`。
- 浏览器代理/历史分析（Caido 类）：未接入，流量证据靠 `Bash`/`playwright-cli` 产出。
- 未覆盖类别：反序列化、CSRF、HTTP 请求走私、缓存投毒、GraphQL 专项——本片不做，
  不要用现有剧本强行套用。
