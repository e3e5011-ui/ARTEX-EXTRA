# ARTEX 离线漏洞知识库

本目录构建可选的 SQLite 数据库；`../vulndb/` 是同一 Go 模块内的独立只读查询包。数据库文件由既有 `*.db` 规则排除出 git。实际计数、字节数、SHA-256、耗时和输入缺口见根目录 `TASK_LANE_KB_DONE.md` 及本目录 JSON 报告。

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
| `technique_notes` | 可选技术维方法笔记；`technique_id` 主键并外键关联 MITRE，机制、EDR 自述、模式、前提、示例、限制、来源与字段证据独立保存，不关联 CVE |
| `technique_tactic` | technique 原 `tactics` token 精确匹配 tactic `shortname` 的边，含来源和原 token |
| `guides` | 950 条 CVE instruction、300 条 MITRE instruction、defense-guides、通用 ShareGPT 问答、real expansion、其余 7 个领域的小 playbook；保留完整 `content_json` 和源文件/记录号 |
| `guide_cve` | 从显式 CVE 或仅包含单个 CVE 的用户问题关联 guide；不从 assistant 顺带提及的 CVE 关联方法 |
| `cve_cwe` | CSV CWE、保留 master 分析和 CVE instruction 中明确出现的 CVE→CWE 证据 |
| `cwe_technique` | 仅允许 instruction 中明确结构化关系/映射语句或 technique 描述中的明确 CWE 关系；当前数据没有此类关系，表为空 |
| `vuln_fts` | FTS5，`title + description`，external content 指向 `vuln` |
| `knowledge_fts` | FTS5，`analysis`，external content 指向 `cve_knowledge` |
| `metadata` | schema 版本和构建来源清单/计数 |

普通索引包含 `cvss_score`、`cwe`、`kev`、`epss`、`published`、`vendor_product`；归一化 CWE/产品有反向索引。直接修改 DB 会破坏 external-content FTS 一致性，更新需重建。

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

## PhantomCtx 技术维扩展

`supplements/phantomctx.json` 是根据本地上游 README 整理的中文方法文本，关联已有 `T1574.001`。这部分是人工整理摘要，区别于 CVE 方法 API 的原文摘录约定。内容包括 Activation Context / SxS DLL redirection、同地址 section view 替换、三模式、前提、mpnotify.exe DLL proxying 示例及证据限制。没有 PhantomCtx C 源码、载荷、编译方法或执行命令。README 中关于 EDR 的结果保留为作者自述，未在本片复现。

新增表仅依赖 `mitre_technique`，无需更改 CVE 表、映射或 FTS。核心 `user_version=1` 保留；导入笔记时另写 `metadata.technique_notes_schema_version=1`。一条 technique ID 当前只保存一份整理笔记，重复 ID 或未知 MITRE ID 会报错；将来需要多份独立笔记时应另行评审主键设计。

字段为 `technique_id`、`title`、`mechanism_summary`、`edr_evasion`、`modes_json`、`prerequisites`、`example`、`limitations`、`mapping_evidence`、`sources_json`、`field_evidence_json`、`source_file`、`source_record`。JSON 分别要求数组/对象；每个内容字段包含 README 标题、起止行和该行段的 SHA-256。行段摘要采用 UTF-8、LF 连接并保留结尾 LF，不内联段落。`sources_json` 保留 README 大小、完整 SHA-256 与其中的引用 URL；不会抓取博客或截图。

补充输入必须显式指定，不会因存在补充 JSON 就自动导入：

```sh
python3 -B kb/build_vulndb.py --limit 1000 \
  --technique-notes kb/supplements/phantomctx.json \
  --technique-source-root /home/hatch/workspace/kb-additions-review/PhantomCtx \
  --output kb/phantomctx-sample.db --report kb/phantomctx-sample.build.json
```

报告中的 `inputs` 仍只列原来的 21 个文件；`supplemental_inputs` 单列整理 JSON 与只读 README 的大小和 SHA-256。导入前验证 README 固定哈希、引用链接、行号和标题，结束前重核补充输入。读取范围限制为源根内 Markdown，不读取或运行工具源码。

使用已核的核心库时，构建器可以只读打开它，对关闭后的非 WAL 快照作字节复制，核对完整 SHA-256 后打开新的临时库，再增加技术笔记。WAL 模式会被拒绝，基库在复制前后及导入结束时复核哈希。输出必须位于本片工作目录；以下输出为候选副本：

```sh
python3 -B kb/build_vulndb.py \
  --base-database /home/hatch/workspace/artex-improve-lanes/kb/kb/vulndb.db.bak-supp \
  --technique-notes kb/supplements/phantomctx.json \
  --technique-source-root /home/hatch/workspace/kb-additions-review/PhantomCtx \
  --output kb/phantomctx-evidence/verified-core-copy.db \
  --report kb/phantomctx-evidence/core-copy-build.json
```

本次基库选用 SHA-256 与原 KB 验收报告一致的 `vulndb.db.bak-supp`。当前 `vulndb.db` 已由 CVE 补录片更新；本片只读旧快照，在自己的目录产生候选副本。该路径拒绝已含 `technique_notes` 的基库；更新时仍从原核心库生成新副本。构建器拒绝输出覆盖基库、补充 JSON 或写入只读输入根；失败不会替换已有输出。复制模式保留全部原 `metadata`，包含原来的 21 输入清单和 `build_report`；新增 `technique_notes_report` 记录基库哈希及独立补充哈希，`inherited_original_input_count` 标识继承来源数量。它不声称重新读取了原 21 个文件。复制模式只检查新表完整性/外键和原表计数、结构、原 metadata；原库的完整性结论来自哈希对应的已完成 KB 构建，不把它写成此次完整扫描。

> **交付库已并入（2026-12-13）**：正式 `kb/vulndb.db` 现含 `technique_notes`（T1574.001）与
> `metadata.technique_notes_schema_version=1`。因原始 README 与全量候选库不在交付材料中，
> 扩展行是从本文档提到的样本副本 `verified-sample-copy.db` 逐字复制，来源哈希沿用该副本构建记录，
> 未在本机重新校验 README；复制后核心表计数与原 metadata 均未变，见根目录 `MERGE_NOTES_20261213.md` §3.2。

Go 使用同一只读连接池：

```go
note, err := db.TechniqueNote("T1574.001")
// note.MechanismSummary, note.EDREvasion, note.Modes, note.Prerequisites,
// note.Example, note.Limitations, note.Sources, note.FieldEvidence
```

返回类型为 `*TechniqueKnowledge`。ID 去首尾空白并转大写，仅接受 MITRE technique 格式；不存在的笔记返回 `ErrTechniqueNotFound`。核心版本 1 旧库仍可正常 `Open` 和查询 CVE；只在调用新方法时返回 `ErrTechniqueNotesUnavailable`。`ErrNotFound` 的既有 CVE 语义保持不变。

验证命令：

```sh
python3 -B -m unittest discover -s kb -p 'test*.py' -v
go test ./vulndb -count=1 -v
python3 -B kb/verify_technique_notes.py \
  --database kb/phantomctx-evidence/verified-core-copy.db \
  --base-database /home/hatch/workspace/artex-improve-lanes/kb/kb/vulndb.db.bak-supp \
  --source-root /home/hatch/workspace/kb-additions-review/PhantomCtx \
  --report kb/phantomctx-evidence/core-copy-verification.json
PHANTOMCTX_TEST_DB="$PWD/kb/phantomctx-evidence/verified-core-copy.db" \
  go test ./vulndb -run '^TestTechniqueNoteFromBuilder$' -count=1 -v
```

独立核验器逐字段比较整理 JSON、README 行段摘要、引用和来源清单；带 `--base-database` 时，还按 SQLite 类型与长度编码计算每个原物理表的全部值摘要，比较原结构和 metadata。FTS 对比其物理 shadow 表，避免把 external-content 正文重复算成另一份数据。常规 Python 测试使用合成输入，README 派生核验使用 `PHANTOMCTX_SOURCE_ROOT` 或上述默认源根；外部 README 不在时只跳过该项并明确报告。跨 Python 构建器到 Go 的测试用 `PHANTOMCTX_TEST_DB` 显式启动，可分别指向合成库和真实库副本。

本片结果与范围以根目录 `TASK_LANE_PHANTOMCTX_DONE.md` 及 `phantomctx-evidence/` 为准。既有 `TASK_LANE_KB_DONE.md` 及本目录历史报告描述核心库验收，不因新增技术笔记改变其证据缺口或性能结论。

本次完整库副本因工作区配额失败（字节复制返回 `Disk quota exceeded`，reflink 为 `Operation not permitted`），未生成 `verified-core-copy.db`，上面的完整库命令是恢复资源后的复验方法。本片实际另在已核的真实输入样本 `.../kb/kb/sample.db`（1,000 条漏洞、1,000 条知识、完整 MITRE 数据）上生成 `phantomctx-evidence/verified-sample-copy.db`，相应报告为 `sample-copy-build.json`、`sample-copy-verification.json`、`go-sample-copy-e2e.log`。小型合成库和真实输入样本副本各自验证；不把样本验收称为完整库验收。精确已执行命令见 `phantomctx-evidence/commands.txt`。
