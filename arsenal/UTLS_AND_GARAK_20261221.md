# uTLS JA3 补丁 + garak 内置 — 2026-12-21

## A. uTLS JA3 归一化（补丁，需你本地 go mod tidy + 编译）

目标:让 target-facing HTTP 客户端的 TLS 握手指纹(JA3/JA4)和我们声称的浏览器 UA 对齐,
堵上"伪 UA + OpenSSL ClientHello"这个 WAF 一眼识破的破绽。

改动:
- 新文件 `internal/httpidentity/utls.go`:`ApplyUTLS(tr *http.Transport, ua string)`。按 UA 选
  uTLS ClientHello 预设(Chrome/Firefox/Safari/Edge→对应 HelloXxx_Auto),用 `HelloCustom`+
  `ApplyPreset` 把 ALPN 钉成 http/1.1 后握手,honor 现有 TLSClientConfig(RootCAs/
  InsecureSkipVerify/SNI)。`ARTEX_HTTP_UTLS` 开关,默认关,不改现有行为。
- 接线:`internal/webfetch/webfetch.go` 的 `newFetchClient` 和 `server/customtool.go` 的 http
  工具直连分支,各加一行 `httpidentity.ApplyUTLS(tr, ua)`。
- `go.mod` 加 `github.com/refraction-networking/utls v1.6.7`。

诚实边界(都写进代码注释了):
- 只在**直连**和 **SOCKS 代理**生效(走 DialTLSContext)。**HTTP CONNECT 代理**下 Go 自己做
  TLS、不调 DialTLSContext,uTLS 不生效——要代理下归一化就用 SOCKS5 节点,或走真 Chromium。
- ALPN 钉 http/1.1:预设 hello 本来宣告 h2,但 net/http 在 DialTLSContext 返回的 conn 上只说
  HTTP/1.1,宣告 h2 又说 1.1 会把选 h2 的服务器弄挂。钉 1.1 保住 cipher/curve/扩展顺序(JA3
  主体),代价是 ALPN 这一项。要恢复 h2 得在 uTLS conn 上接 x/net/http2,留给下一版。
- **go.sum 没法离线生成**:我加了 go.mod require,但 utls 和它的传递依赖(cloudflare/circl 等)
  的 go.sum 哈希得你本地 `go mod tidy`(或 `GOFLAGS=-mod=mod go build`)拉。本机无 Go 工具链,
  没法替你补 go.sum,也没法编译验证。重点测:ApplyPreset/ALPNExtension 的 uTLS API 版本匹配
  (v1.6.x),以及直连抓包确认 JA3 变成浏览器样。
- `tls_ja3_self` 脚本可在开关前后各跑一次,直接看 JA3 有没有对齐 UA。

## B. garak 内置（LLM 红队扫描器）

@wilming 那条讲的 NVIDIA garak = "LLM 界的 nmap+Metasploit",190+ 探针(越狱/DAN、提示注入、
系统提示词提取、编码绕过、包幻觉、恶意代码、Agent 破坏、多模态),按 OWASP LLM Top 10/CWE 打标。
正好补你 ai-redteam skill 的"规模化执行"一环。

- 自定义工具 `arsenal/custom-tools/garak_scan.json`(script/deferred,绑 5 核心):包
  `python3 -m garak`,参数 target_type/target_name/probes/spec(如 tag:owasp:llm01)/generations/
  endpoint;**authorized=true 强制闸**(不设就拒跑);解析 `*.report.jsonl` 出每探针命中数与
  通过率(通过率越低漏洞越多);garak 没装时提示用 build-arg 装。
- skill `llm-redteam-garak`:何时用、怎么选探针/目标(本地 HF/Ollama/GGUF 或 API 或 REST)、
  怎么把命中落成 finding(映射 OWASP LLM ID/CWE)、仅授权目标、key 走环境不进 prompt。
- `Dockerfile.sandbox`:加 `ARG ARTEX_INSTALL_GARAK=false`(同 impacket 风格,默认关,lab 镜像
  `--build-arg ARTEX_INSTALL_GARAK=true` 开),依赖重故不默认装。
- 导入:`python3 arsenal/import_arsenal.py` 会一并把 garak_scan 入库(已在 custom-tools/)。

## 验证
- garak_scan:authorized 闸、未装检测、参数拼装用 Python 跑过。
- uTLS:Go 侧符号/导入自查(context/net/net/http/os/strings/time/utls),无包内重名;
  **未编译**(无 Go 工具链 + go.sum 待 tidy)。需你 `go mod tidy && go build ./...`。
