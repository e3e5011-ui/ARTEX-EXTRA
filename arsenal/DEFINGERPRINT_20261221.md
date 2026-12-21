# 去指纹补丁 — 2026-12-21（@LandscapeThreat IOC）

threatlandscape 公开了两类 ARTEX 自暴露指纹，五家安全团队本月在"文件夹/账号名/注册邮箱/命令"里
抓到过。这版补丁源头堵 + 出口拦，两层。

## IOC（对手在搜什么）
1. 硬编码扫描器 UA:`Mozilla/5.0 (artex-recon)`、`spa-api-recon[ spider]`、`artex/1.0`、
   `ARTEX-worker/1.0`。
2. 任务/意图 ID 指纹:字母 i 后接 3+ 位数字,被意外复用进目标侧命名。
   regex `(^|[/\\s"])i\d{3,}[\_/\\@]`。

## 源头修复（根因，agent 侧）
- `agent/worker.go`:worker 每意图的运行目录不再叫 `i<intentID>`。新 `intentDirName(taskID,
  intentID)` 产出 `run-<FNV-1a 8位hex>`(字母表 0-9a-f,永不含"i+数字"),确定性(resume 映同一
  目录),不暴露原始 ID。改了两处一致:`ensureRunDir`(建目录)和 `wrapSandboxFileTools` 的
  defaultSubdir(第 ~441 行),`HostToContainerPath` 只做翻译自动跟上。
  - 为什么这是根因:目标侧的文件夹/文件名/命令里的 `i<id>`,多半是 agent 把运行目录 basename
    或意图号回显出去的。改掉目录 token,最常见的泄漏路径就断了。
- 自查:`grep '"i"+strconv.FormatInt(intent'` 已 0 残留;FNV 三组样例输出 run-86dd7105 等,均不
  匹配 `i\d{3,}`。
- 未改 `WorkerSessionID`(仍 `exp%d-worker-i%d`):它是 transcript 的 session key + 发给**自家
  LLM** 的 header(provider.go:79),不进目标侧四类面,属内部可见,改它会破 transcript key 格式和
  其单测。留注记,非对外泄漏点。

## 出口拦截（兜底,db/intercept_seed_v5.go,匹配 tool_input）
拦截引擎只看 tool_input=我们发出去的东西,正好是这俩信号所在。两条,own flag v5,幂等,v1-v4 库也补。
- `[arsenal] Self-fingerprint: ARTEX scanner User-Agent` → **deny**:请求里出现五个硬编码扫描器
  UA 任一,直接拦(目标请求上这些 UA 永无正当用途,走 httpidentity 轮换浏览器 UA)。
- `[arsenal] Self-fingerprint: task-ID i<digits> token in outbound value` → **ask**(超时 deny):
  command/url/text/paste/path/dir/folder/name/account/username/email/subject/filename 这些字符串值
  里出现 `i\d{3,}[\_/@.\-]`(镜像公开 IOC)。ask 而非静默拦,留操作员对"目标自己恰好像 i1234 的
  路径"放行的口子。
  - 正则已按"值首即 i<id>"和"分隔符后 i<id>"两分支修过,避免把 `api1234`/`file1234`/`china1234`
    这类误伤;5 正例全中,5 反例全不中(含 api1234、file1234)。

## 验证 / 待你做
- 两条正则:Python 近似 RE2 跑过正反例(见上)。Go RE2 无反向引用,本补丁也没用,等价。
- Go 代码:符号/导入/一致性自查过;**本机无 Go 工具链未编译**。你本地:
  `go build ./... && go test ./server/ ./agent/`(注意 agent 有 WorkerSessionID 的单测,未动它应仍过)。
- 升级既有库:v5 seed 启动自动跑一次(db.go 已接 seedDefaultInterceptRulesV5)。
- 想连带把内部 session key 也换成非 i 形式的话说一声,那是另一处且要同步改单测。
