# 脚本复用库(第四层)— 2026-12-21

按你的 spec 建的第一版(先不接嵌入召回)。与 `vulndb_local.go`(漏洞库沉淀)同构,落到独立
SQLite,懒加载,库缺失/损坏只让这组工具降级,不影响主服务。

## 落点
- `server/scriptlib.go`：`scriptLibStore`(SQLite `scripts` 表)+ 四个 host 工具。
- `server/scriptlib_builtins/*.py`：14 个内置脚本(go:embed 进二进制,首启幂等 seed)。
- 接线：`orchestration.go` 的 `hostTools()` 追加 `scriptLibTools()`；`seedOrchestrationTools()`
  用 `SeedTool` 把四个 key 默认绑定 `worker,pentest,mainagent,auto,planner`(worker 必须有,
  才能"先搜库再写")。`server.go` 加 `scriptLibOnce/Store/Err` 三字段。

## 表 `scripts`
`id, name, lang, tags, purpose, params, risk, output, code, sha256(唯一), origin(builtin|agent|task),
based_on, version, uses, successes, created_by, created_at, updated_at`。
sha256 唯一索引 = 内容去重;检索排序 builtin 优先、再按 successes/uses。

## 四个工具
- `script_search(query,tag,lang,limit)`：只读,按 tag/关键词召回**元数据**(不含全文),省 token。
- `script_get(id)`：取全文 + 用法,计一次 use。
- `script_save(name,code,lang,tags,purpose,params,risk,output,based_on)`：存改版。护栏见下。
- `script_list(limit)`：总览。

## 元数据头
每个脚本顶部注释携带 `# @name/@lang/@tags/@risk/@purpose/@params/@output`,seed 和 save 都从这里
抽取,agent 靠 tag 检索、拿到即改参数跑,不必读全文理解。输出统一 JSON lines。

## 护栏(save 时)
1. **语法检查**：python 走 `py_compile`、bash 走 `bash -n`,不过不存。
2. **lint 写死目标/凭据**：正则拦截字面 `http(s)://真实域名/IP` 和 `secret=... ` 赋值;放行
   占位符/元数据/公共服务(crt.sh、云存储端点、169.254 等)。命中即拒,要求参数化。
3. **大小上限** 64KB。
4. **内置只读**：改内置自动 fork 成 `*_fork`/`*_v2` 新条目并记 `based_on`,不覆盖原件。
5. **审计**：每次 save 落 `evolution_audit`(复用你现有审计表)。执行仍在 sandbox,平台不直接跑库内脚本。

## 14 个内置脚本(全部 py_compile 通过、lint 干净)
web_fingerprint · dir_backup_fuzz · js_endpoint_secret · subdomain_ct · port_banner ·
sqli_probe(布尔+时间) · ssrf_probe(OOB+元数据) · idor_matrix(授权矩阵) · jwt_alg_kid_check ·
hash_identify · cloud_bucket_anon(S3/GCS/Azure) · smb_ldap_enum(nmap NSE + 匿名 LDAP) ·
wp_plugin_enum · api_schema_fuzz(OpenAPI/Swagger/GraphQL 内省)
参数全走 env/argv,不写死目标;高风险项(sqli/ssrf/idor)注释标注"仅授权目标"。

## 复用闭环(建议的最后一步,未改你提示词)
worker 提示词加一句"写脚本前先 `script_search`;跑通的改版 `script_save` 存回,带 based_on"。
你有 `reseedWorkerPrompt()` 一次性迁移机制,建议在那里加这一句,我没擅自改。

## 验证
- 14 脚本 `py_compile` 全过;lint 规则跑过内置零误报零漏报。
- SQLite schema + seed 幂等 + tag/关键词检索 + sha256 去重 + fork `_v2` 用 Python 等价实现跑通。
- Go 侧符号无包内重名冲突;**本机无 Go 工具链,未能 `go build`/`go test`**,需你本地
  `go build ./... && go test ./server/` 确认(重点看 go:embed 与 modernc sqlite 打开)。

## 待你定
- 嵌入召回(coldgraph/embedding)这版没接,检索是 LIKE。要接的话按 tag 先过滤再向量重排。
- `task` origin 的脚本是否要随任务删除级联(现无外键,跨任务存活,同 skill_usage 策略)。
