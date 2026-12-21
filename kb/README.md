# ARTEX 离线漏洞知识库

本目录构建可选的 SQLite 数据库；`../vulndb/` 是同一 Go 模块内的独立只读查询包。数据库文件由既有 `*.db` 规则排除出 git。实际计数、字节数、SHA-256、耗时和输入缺口见根目录 `TASK_LANE_KB_DONE.md` 及本目录 JSON 报告。

> **当前交付库状态（2026-12-13）**：`vulndb.db` 已在核心数据不变的前提下并入
> `technique_notes` 扩展（1 条：T1574.001，Activation Context 劫持方法笔记）与
> `metadata.technique_notes_schema_version=1`。扩展行逐字取自 phantomctx 分片已构建并验证的
> 样本副本，未重算来源哈希；12 张数据表计数、原 `metadata` 行均与并入前一致。
> 复制脚本与报告不随包（构建器仍是 `kb/technique/build_vulndb.py`）。其余 technique 查询返回未收录。

## 构建

依赖 Python 3.11+ 标准库、支持 FTS5 的 sqlite3。Go 查询包使用模块已有的 `modernc.org/sqlite`，无需 CGO。全量输入约 3GB，构建时需同时容纳旧库、新库和排序临时文件。

本次验证使用 Go 1.26.10，工具链恢复在用户缓存 `/home/hatch/.cache/kb-go1.26.10/go/bin`。当前机器若 `go` 不在 PATH，可在 shell 中先运行 `export PATH="/home/hatch/.cache/kb-go1.26.10/go/bin:$PATH"`；未修改模块版本或系统安装。

在仓库根目录运行：

```sh
python3 -B kb/build_vulndb.py --limit 1000 --output kb/sample.db --report kb/sample-build-1.json
python3 -B kb/build_vulndb.py --limit 1000 --output kb/sample.db --report kb/sample-build-2.json
python3 -B kb/build_vulndb.py --output kb/vulndb.db --report kb/full-build-1.json
python3 -B kb/build_vulndb.py --output kb/vulndb.db --report kb/full-build-2.json
python3 -B -m unittest discover -s kb -p 'test_build_vulndb.py' -v
go test ./vulndb -count=1
python3 -B kb/verify_vulndb.py --report kb/verification.json --build-report kb/full-build-2.json --skip-duplicate-integrity-scan
VULNDB_FULL_DB="$PWD/kb/vulndb.db" VULNDB_FULL_REPORT="$PWD/kb/go-full-verification.json" go test ./vulndb -run '^TestFullDatabase$' -count=1 -v
```

`--input-root` 默认 `/home/hatch/workspace/cve-kb`；只以读模式打开其中的文件。脚本拒绝把 DB 或报告写入输入目录。不读取原始 zip，不连接网络。`--limit 1000` 仅限制 CSV、master 和通用问答 JSONL 的前 1,000 条，MITRE 和小型 JSON 数据集完整导入。源文件摘要仍覆盖完整文件。

每次从空的 `*.db.building` 重建，验证 SQLite 完整性、外键及 FTS 内容后 `os.replace` 原子替换输出库。失败保留上一份完整 DB；同一输出路径有 `flock` 并发锁。报告含每步输入数、保留数、去重数和耗时，以及全部读取文件的 SHA-256。重跑保证计数和保留记录一致；报告内计时不同，因此不保证两次数据库二进制哈希相同。

## 表结构与来源

完整 DDL 位于 `schema.sql`，`PRAGMA user_version=1`。

| 表 | 内容和关键字段 |
| --- | --- |
| `vuln` | 真正 CSV 解析器导入原 22 列，`id` 主键，`cve_id` 唯一索引；空 CVE/数值转 SQL NULL；其他文本逐字保留；`source_row` 为表头之后的逻辑记录号 |
| `vuln_cwe` | CSV CWE 列中的精确 CWE token，支持多 CWE，无子串误命中 |
| `vuln_product` | CSV 分号分隔的完整 `vendor:product` token，小写化，仅用于相似度交集 |
| `cve_knowledge` | 按 CVE 保留一份完整 assistant 分析；原 JSONL 对话、源文件、源行号、分析字符数及各提取字段证据均保留 |
| `mitre_technique` / `mitre_tactic` / `mitre_group` | 原始元数据和完整 `content_json`，原文件及记录号 |
| `technique_tactic` | technique 原 `tactics` token 精确匹配 tactic `shortname` 的边，含来源和原 token |
| `guides` | 950 条 CVE instruction、300 条 MITRE instruction、defense-guides、通用 ShareGPT 问答、real expansion、其余 7 个领域的小 playbook；保留完整 `content_json` 和源文件/记录号 |
| `guide_cve` | 从显式 CVE 或仅包含单个 CVE 的用户问题关联 guide；不从 assistant 顺带提及的 CVE 关联方法 |
| `cve_cwe` | CSV CWE、保留 master 分析和 CVE instruction 中明确出现的 CVE→CWE 证据 |
| `cwe_technique` | 仅允许 instruction 中明确结构化关系/映射语句或 technique 描述中的明确 CWE 关系；当前数据没有此类关系，表为空 |
| `vuln_fts` | FTS5，`title + description`，external content 指向 `vuln` |
| `knowledge_fts` | FTS5，`analysis`，external content 指向 `cve_knowledge` |
| `metadata` | schema 版本和构建来源清单/计数 |

普通索引包含 `cvss_score`、`cwe`、`kev`、`epss`、`published`、`vendor_product`；归一化 CWE/产品有反向索引。直接修改 DB 会破坏 external-content FTS 一致性；全量更新需重建，单条审阅补充由下述增量入口在同一事务内维护知识行和对应 FTS 文档。

master 主 CVE 优先来自有效的 `cve_id` / `source_id`（去首尾空白），其次是只包含一个 CVE 的用户问题。无明确 CVE 的工具问答不强行归入 CVE。每个 CVE 选全部 assistant 回复拼接后字符数最长的一条，字符数并列选最早源行；整条选中，不拼凑不同对话。去重丢弃数与无 CVE 跳过数分别记录。

`attack_vector` 提取原始向量或明确问答/段落；`impact` 与 `remediation` 提取原段落/明确问题的回答/已有修复语句。引用是原文 URL 的去重 JSON 数组。缺失字段为空字符串/空数组。每个字段有 `field_evidence_json` 指明选取规则和原文片段。数据源自带的模板化建议仍只是来源内容，查询不会生成新建议，也不表示已验证适用于该产品。

## Go 查询

```go
package main

import (
    "fmt"
    "log"
    "github.com/Autumn-27/artex/vulndb"
)

func main() {
    db, err := vulndb.Open("kb/vulndb.db")
    if err != nil { log.Fatal(err) }
    defer db.Close()

    record, err := db.LookupCVE("CVE-2023-5877")
    if err != nil { log.Fatal(err) }
    fmt.Println(record.CVEID, record.Vulnerability, record.Knowledge)

    minScore, minEPSS, onlyKEV := 7.0, 0.2, true
    hits, err := db.Search("WordPress", vulndb.Filters{
        MinCVSS: &minScore, MinEPSS: &minEPSS, KEV: &onlyKEV,
        PublishedFrom: "2020-01-01", PublishedTo: "2026-12-11", Limit: 20,
    })
    if err != nil { log.Fatal(err) }
    fmt.Println(hits)
    method, err := db.MethodFor("CVE-2023-5877")
    if err != nil { log.Fatal(err) }
    fmt.Println(method.Sources, method.Mappings)
}
```

- `Open` 要求已有的完整版本 1 DB，以 `mode=ro` 和每连接 `query_only` 打开；复用点查预编译语句，每连接页缓存上限约 64MiB，最多 4 个连接；有 `Close`，并发读取安全。
- `LookupCVE` 返回 CSV 和 knowledge 的独立可空指针；历史 CVE 可以仅存在 knowledge，例如 `CVE-1999-0095`，不会伪造 CSV 记录。
- `Search` 默认 20、最多 1,000 条，可设置 offset；关键词按空白分词、逐词 FTS 引号转义、AND 匹配。返回命中顺序，不做全体命中的昂贵排序。普通查询覆盖含无 CVE 的 CSV 行；`Filters.Knowledge=true` 用 knowledge FTS 匹配后返回其中 CSV 也存在的条目。单独 `CWE-862` 自动走精确 CWE 索引；也可同时传关键词和 `CWE` 过滤。
- 分数边界含端点，NULL 分数不通过相应阈值。`KEV=nil/true/false` 分别表示不限/仅 yes/仅 no。`VendorProduct` 是大小写不敏感的字面子串，不把用户 `%`/`_` 当通配符。时间支持 `YYYY-MM-DD` 或 ISO-8601，按真实时刻比较偏移，未标时区的源时间按 UTC 解释；日期型结束边界包含 UTC 整天。
- `SimilarCVE` 同时要求精确 CWE 和完整 vendor:product 有交集，排除自身和无 CVE 行，按 CVSS 差值、ID 排序，缺分排后，最多 20 条。
- `MethodFor` 返回保留分析和关联 instruction 的原始方法字段、引用及来源，并保留 CSV 描述和引用；`Mappings` 只含双边证据完整的路径。CSV 已知但方法缺失时返回空方法字段和已有引用；CVE 在所有可查询资料中均不存在则返回 `ErrNotFound`。
- `Stats` 返回行数、非 CVE 数、KEV 数、各 MITRE/guide 表数量、发布时间范围与覆盖年份。年份按保留的源时间戳统计；原聚合使用上海日期筛选，因此 UTC 年末边界记录可能落在前一年的原始年份。

## 验收证据

`verify_vulndb.py` 独立逐字段比对全部 CSV，重新扫描 master 选出指定 20 个 CVE 的最长版本，核对完整分析、原 JSONL、源行号、字段原文及引用，检查三组 FTS 预期结果、tactic 边和输入 SHA-256。

两轮构建都执行完整 `integrity_check`、外键和 FTS5 external-content 校验。验收脚本传 `--build-report` 时先核对 DB 与已完成构建报告的完整 SHA-256，再复用该完整性结论；默认另执行独立 `quick_check`，不传构建报告时执行完整 `integrity_check`。可同时显式加 `--skip-duplicate-integrity-scan`，以已通过且完整 DB 哈希一致的构建结果代替重复的完整性/外键扫描。该参数要求 `--build-report`，报告会明确记下复用依据和未重复扫描的事实。全部原文、字段、FTS、计数和来源检查始终执行。本次最终复核采用此参数；先前启动的独立 quick_check 因耗时主动中止，不把那次未完成扫描记为通过。

本次第二轮在独立文件 `vulndb-repeat.db` 上构建、核验，完成后原子替换为交付路径 `vulndb.db`。构建报告保留当时输出路径，`finalization.json` 记录最终路径和哈希。第一轮验收的原文比对日志保留为 `verification-1.log`；第二轮中止的重复扫描日志是 `verification-final.log`。最终核验日志是 `verification-accepted.log`，最终验收数据以 `verification.json` 为准。

常规 Go 测试现场生成 36 条合成记录，覆盖只读、历史 knowledge-only、空值、全部过滤器、FTS 特殊字符、相似排序、方法证据和多连接只读。全量延迟测试需显式设置 `VULNDB_FULL_DB`；它分别记录 1,000 个抽样 CVE 的首次访问及预热后重复访问，每词记录一次首次搜索和 100 次限 20 条预热搜索。点查包含 Go 扫描和 JSON 解析；首次打开时间独立记录。最终测试的 `latency_targets_met` 要求首次访问和预热后的点查/搜索都达标，同时保留两个分项结果。此前的 `go-full-verification*.json` 历史报告仅按预热数据判定总标志，不能当成首次访问也通过；最终数据见 `go-full-verification-final.json`。测试未清理操作系统页缓存，因此首次访问也不等同于严格冷缓存。

当前可明确归属的 CVE 计数低于任务书目标，详见 DONE 的 `EVIDENCE_GAP`。master 原始 `cve_id` 字符串、正文提及的 CVE 与可明确归属的主 CVE 使用不同口径，诊断分别保存在 `master-cve-field-profile.json`、`master-cve-gap-profile.json` 和 `master-id-profile.json`。数据库不把旁引的 CVE 自动转成独立分析。只新增 KB 和查询包，无 server 接线、自动加载或部署。

CSV 数量已核实：`vulnerabilities_2020-2026_combined.csv` 有 480,864 个物理换行（含表头），因引号字段内有换行，`csv.DictReader` 得到 252,668 条逻辑记录，其中 `cve_id` 非空且不同的有 248,920 个。这个逻辑记录数与输入目录自带的 `merge_stats_2025_2020.json` 的 `combined_total_rows` 一致。物理行数不能作 SQLite 行数目标。

## CVE-2026-142748 审阅补充

`supplements/CVE-2026-142748.json` 是与 21 个原始输入分开的脱敏方法文本，包含三条 gadget、触发条件、修复说明、方法摘要、原包文件哈希及静态证据范围。原包只读，两个 PoC 均未执行或导入，回连执行器代码不入库。材料的 KB/版本与效果声明保留归属；未独立复现，不把截图或演示当本片实测。

`build_supplement.py` 只允许这一条 CVE，拒绝覆盖不同的已有 knowledge；相同记录重跑不写行。增量入口要求已存在的 DB 副本，在事务中插入 `cve_knowledge` 和单个 `knowledge_fts` 文档，不改 `vuln`、metadata 或其他内容，不重建 FTS。默认最终库与 `.bak-supp` 受到路径保护。操作顺序是先核原库哈希、备份 `vulndb.db.bak-supp`、复制为 `vulndb-supp.db`，再运行：

```sh
python3 -B kb/build_supplement.py --database kb/vulndb-supp.db --report kb/supplement-evidence/apply.json
python3 -B kb/verify_supplement.py --baseline kb/vulndb.db.bak-supp --database kb/vulndb-supp.db --report kb/supplement-evidence/sqlite-verification.json --row-export kb/supplement-evidence/sqlite-row.json
python3 -B -m unittest discover -s kb -p 'test_build*.py' -v
VULNDB_SUPPLEMENT_DB="$PWD/kb/vulndb-supp.db" VULNDB_SUPPLEMENT_SQLITE_ROW="$PWD/kb/supplement-evidence/sqlite-row.json" go test ./vulndb -count=1 -v
```

副本须经直接 SQLite 行核对、原有数据全量差异核验和 Go `LookupCVE` / `MethodFor` / 知识搜索验证后，才可决定是否原子替换。增量报告独立保存，原库的 `metadata.build_report` 是历史构建快照，不改写成新的计数/哈希；补后当前状态见本片 `TASK_LANE_KB_SUPP_DONE.md` 及 `supplement-evidence/`，历史 `full-build-2.json` 不再代表补后整库哈希。

全量构建器在 `knowledge_fields` 后调用同一个补充函数，随后使用原有 FTS 构建步骤。原始输入清单仍只有原 21 个文件；补充源独立列在构建报告 `supplemental_inputs` 中，含 SHA-256、字节数与记录数，验证阶段再次核对源哈希。`source_line=1` 表示 JSON 的第一条根记录，原包依据的行范围另存于 provenance。未来原始数据若已有不同的同 CVE 分析，构建会显式报冲突并停止，不默默覆盖来源。本片只通过小型合成构建验证此接入，不重建全量库。
