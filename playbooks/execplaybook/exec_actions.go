package execplaybook

// 确定性动作的实现。每个动作只做只读探测 + 正则解析，产出 Fact/Asset/Signals。
// 所有正则都是保守的识别式，宁可漏报不误伤：确定性车道只负责"确定能判的"，拿不准的
// 交给升级门(agent/escalation.go)翻 AI。

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	// 前端引用：<script src=...> / <link href=...> / fetch('...') / import ... from '...'
	reScriptSrc = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	reLinkHref  = regexp.MustCompile(`(?i)<link[^>]+href=["']([^"']+\.css[^"']*)["']`)
	reFetchURL  = regexp.MustCompile(`(?i)(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	reImportSrc = regexp.MustCompile(`(?i)(?:import\s[^"'` + "`" + `]*from\s*|import\s*\(\s*)["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// API 端点：代码里出现的以 / 开头、看着像接口的路径(含 api/v1 等)。
	reAPIPath = regexp.MustCompile(`["'` + "`" + `](/(?:api|v\d|rest|graphql|auth|admin|user|wallet|login|logout|account|token|oauth)[A-Za-z0-9_\-/.{}:]*)["'` + "`" + `]`)
	// 硬编码密钥/令牌：常见前缀与高熵赋值。
	reSecret       = regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|passwd|password|authorization|bearer|aws_access_key_id|aws_secret|private[_-]?key|client[_-]?secret)\s*[:=]\s*["'` + "`" + `]([A-Za-z0-9_\-+/=.]{12,})["'` + "`" + `]`)
	reSecretPrefix = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	// DOM sink：可能把数据写进可执行上下文的接口。
	reDOMSink = regexp.MustCompile(`(?i)\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function|setAttribute\s*\(\s*["']on\w+|dangerouslySetInnerHTML)\b`)
	// 认证面：代码/页面里出现登录/注册/密码字段的标记。
	reAuthSurface = regexp.MustCompile(`(?i)(type=["']password["']|name=["'](?:password|passwd|login|username)["']|/login\b|/signin\b|/oauth\b|Authorization:)`)
	// 版本指纹：Server/X-Powered-By 这类带版本号的 banner，用于 CVE 匹配。
	reVersion = regexp.MustCompile(`([A-Za-z][A-Za-z0-9.\-]*?)[/ ]v?(\d+(?:\.\d+){1,3})`)
)

// actionHTTPFetch 抓一个或多个 URL(逗号分隔的 "urls" 参数，或 base_url + 指定 path)。
func actionHTTPFetch(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	targets := splitCSV(st.with(step, "urls", ""))
	if len(targets) == 0 {
		targets = []string{base}
	}
	method := strings.ToUpper(st.with(step, "method", "GET"))
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：HTTP 探测已跳过")
	}
	for _, raw := range targets {
		u := absURL(base, raw)
		if u == "" {
			continue
		}
		resp, ok := st.fetch(ctx, env, step, method, u, nil)
		if !ok {
			break
		}
		if resp.Err != "" {
			st.res.Issues = append(st.res.Issues, fmt.Sprintf("%s 抓取失败: %s", u, resp.Err))
			continue
		}
		if title := htmlTitle(resp.Body); title != "" {
			st.addAsset(Asset{Type: "service", URL: u, StatusCode: intPtr(resp.Status), PageTitle: title, Technologies: bannerTech(resp)})
		}
	}
	return nil
}

// actionExtractRefs 从前序抓到的 HTML 里提取 JS/CSS 引用，供 fetch_refs 下载。
func actionExtractRefs(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	var refs []string
	for _, resp := range st.inputs(step) {
		for _, m := range reScriptSrc.FindAllStringSubmatch(resp.Body, -1) {
			refs = append(refs, absURL(base, m[1]))
		}
		for _, m := range reLinkHref.FindAllStringSubmatch(resp.Body, -1) {
			refs = append(refs, absURL(base, m[1]))
		}
	}
	refs = sameHostOnly(base, dedup(refs))
	st.refs[step.Name] = refs
	if len(refs) > 0 {
		st.addFact(Fact{
			Summary:    fmt.Sprintf("解析出 %d 个前端静态资源引用(JS/CSS)", len(refs)),
			Detail:     strings.Join(capSlice(refs, 40), "\n"),
			Evidence:   fmt.Sprintf("从 %d 个页面的 <script src>/<link href> 提取", len(st.inputs(step))),
			Confidence: "observed",
		})
	}
	return nil
}

// actionFetchRefs 下载 extract_refs 解析出的资源(受预算约束)，为 scan_js 备好正文。
func actionFetchRefs(ctx context.Context, env *Env, st *state, step ExecStep) error {
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：资源下载已跳过")
	}
	var refs []string
	for _, need := range step.Needs {
		refs = append(refs, st.refs[need]...)
	}
	limit := st.withInt(step, "limit", 24)
	for i, u := range dedup(refs) {
		if i >= limit {
			break
		}
		resp, ok := st.fetch(ctx, env, step, "GET", u, nil)
		if !ok {
			break
		}
		if resp.Err == "" && resp.Status == 200 {
			st.addAsset(Asset{Type: "service", URL: u, StatusCode: intPtr(resp.Status)})
		}
	}
	return nil
}

// actionScanJS 审计下载到的 JS/HTML 正文：抽 API 端点、硬编码密钥、DOM sink。
// 这是 "深度分析前端资产/抓取审计 app.js i18n.js guard.js 梳理 API 端点" 的确定性替身。
func actionScanJS(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	var endpoints, secrets, sinks []string
	for _, resp := range st.inputs(step) {
		body := resp.Body
		for _, m := range reAPIPath.FindAllStringSubmatch(body, -1) {
			endpoints = append(endpoints, m[1])
		}
		for _, m := range reFetchURL.FindAllStringSubmatch(body, -1) {
			if p := apiLike(m[1]); p != "" {
				endpoints = append(endpoints, p)
			}
		}
		for _, m := range reSecret.FindAllStringSubmatch(body, -1) {
			secrets = append(secrets, redact(m[0]))
		}
		for _, m := range reSecretPrefix.FindAllString(body, -1) {
			secrets = append(secrets, redact(m))
		}
		for _, m := range reDOMSink.FindAllString(body, -1) {
			sinks = append(sinks, m)
		}
	}
	endpoints = dedup(endpoints)
	secrets = dedup(secrets)
	sinks = dedup(sinks)
	sort.Strings(endpoints)

	for _, ep := range capSlice(endpoints, 60) {
		u := absURL(base, ep)
		st.addAsset(Asset{Type: "endpoint", URL: u, Method: "GET"})
	}
	st.res.Signals.EndpointsFound += len(endpoints)
	st.res.Signals.SecretsFound += len(secrets)

	if len(endpoints) > 0 {
		st.addFact(Fact{
			Summary:    fmt.Sprintf("前端代码审计梳理出 %d 个 API 端点", len(endpoints)),
			Detail:     strings.Join(capSlice(endpoints, 60), "\n"),
			Evidence:   "对已下载的 JS/HTML 正文做端点/调用点正则抽取",
			Confidence: "observed",
		})
	}
	if len(secrets) > 0 {
		st.res.Signals.AuthSurface = true
		st.addFact(Fact{
			Summary:    fmt.Sprintf("前端代码中发现 %d 处疑似硬编码密钥/令牌", len(secrets)),
			Detail:     strings.Join(capSlice(secrets, 20), "\n"),
			Evidence:   "api_key/secret/token 赋值与 sk-/ghp_/AKIA/JWT 前缀匹配(已打码)",
			Confidence: "observed",
		})
	}
	if len(sinks) > 0 {
		st.res.Signals.InjectableSink = true
		st.addFact(Fact{
			Summary:    fmt.Sprintf("前端代码中发现 %d 类 DOM sink，存在 XSS 风险面", len(sinks)),
			Detail:     strings.Join(capSlice(sinks, 20), "\n"),
			Evidence:   "innerHTML/eval/document.write/dangerouslySetInnerHTML 等接口命中",
			Confidence: "inferred", // 仅发现 sink，是否可控需 AI 判定利用链
		})
		st.note("发现 DOM sink，需判定数据是否可控(潜在 XSS)")
	}
	return nil
}

// actionProbePaths 探一张固定路径字典：.git/.env/robots/sitemap/source-map/backup/admin 等。
// 这是 "路径发现与配置错误/信息泄露排查" 的确定性替身。
func actionProbePaths(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：路径探测已跳过")
	}
	paths := splitCSV(st.with(step, "paths", ""))
	if len(paths) == 0 {
		paths = defaultDisclosurePaths
	}
	var hits []string
	for _, p := range paths {
		u := absURL(base, p)
		resp, ok := st.fetch(ctx, env, step, "GET", u, nil)
		if !ok {
			break
		}
		if resp.Err != "" {
			continue
		}
		if disclosurePositive(p, resp) {
			hits = append(hits, fmt.Sprintf("%s -> %d (%d bytes)", p, resp.Status, resp.Len))
			st.res.Signals.DisclosureHits++
			st.addAsset(Asset{Type: "endpoint", URL: u, Method: "GET", StatusCode: intPtr(resp.Status)})
			if strings.Contains(p, ".git") || strings.Contains(p, ".env") || strings.Contains(p, "backup") {
				st.note("可访问敏感文件 " + p + "，疑似信息泄露")
			}
		}
	}
	if len(hits) > 0 {
		st.addFact(Fact{
			Summary:    fmt.Sprintf("路径探测命中 %d 个可访问的敏感路径/文件", len(hits)),
			Detail:     strings.Join(hits, "\n"),
			Evidence:   "固定字典探测：状态码/正文特征判定可访问",
			Confidence: "observed",
		})
	} else {
		st.addFact(Fact{
			Summary:    "固定敏感路径字典未命中可访问的信息泄露点",
			Evidence:   fmt.Sprintf("探测 %d 条路径，均为 404/403/重定向", len(paths)),
			Confidence: "observed",
		})
	}
	return nil
}

// actionHTTPMethods 对 base_url 探一组 HTTP 方法(OPTIONS/PUT/DELETE/TRACE)，看是否被放开。
func actionHTTPMethods(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：方法探测已跳过")
	}
	methods := splitCSV(st.with(step, "methods", "OPTIONS,PUT,DELETE,TRACE,PATCH"))
	var allowed []string
	for _, m := range methods {
		resp, ok := st.fetch(ctx, env, step, strings.ToUpper(m), base, nil)
		if !ok {
			break
		}
		if resp.Err != "" {
			continue
		}
		if m == "OPTIONS" {
			if a := resp.HeaderValue("Allow"); a != "" {
				allowed = append(allowed, "Allow: "+a)
			}
		} else if resp.Status < 400 && resp.Status != 405 && resp.Status != 501 {
			allowed = append(allowed, fmt.Sprintf("%s -> %d", m, resp.Status))
		}
	}
	if len(allowed) > 0 {
		st.addFact(Fact{
			Summary:    "发现被放开的非常规 HTTP 方法",
			Detail:     strings.Join(allowed, "\n"),
			Evidence:   "方法探测：响应未返回 405/501",
			Confidence: "observed",
		})
	}
	return nil
}

// actionHeaderAudit 审计 CORS 与安全响应头。CORS 反射 Origin / ACAC=true 是高风险信号。
func actionHeaderAudit(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：响应头审计已跳过")
	}
	probeOrigin := "https://evil.example.com"
	resp, ok := st.fetch(ctx, env, step, "GET", base, map[string]string{"Origin": probeOrigin})
	if !ok {
		return nil
	}
	if resp.Err != "" {
		return nil
	}
	var issues []string
	acao := resp.HeaderValue("Access-Control-Allow-Origin")
	acac := resp.HeaderValue("Access-Control-Allow-Credentials")
	if acao == probeOrigin || acao == "*" {
		detail := "ACAO=" + acao
		if strings.EqualFold(acac, "true") {
			detail += " 且 ACAC=true（可携带凭据的跨域读取）"
			st.res.Signals.InjectableSink = true
		}
		issues = append(issues, "CORS 配置过宽: "+detail)
		st.note("CORS 反射/通配，可能导致跨域数据读取")
	}
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options"} {
		if resp.HeaderValue(h) == "" {
			issues = append(issues, "缺少安全响应头 "+h)
		}
	}
	if len(issues) > 0 {
		conf := "observed"
		st.addFact(Fact{
			Summary:    fmt.Sprintf("响应头审计发现 %d 项 CORS/安全头问题", len(issues)),
			Detail:     strings.Join(issues, "\n"),
			Evidence:   "带伪造 Origin 探测 + 安全头缺失检查",
			Confidence: conf,
		})
		st.res.Signals.DisclosureHits += len(issues)
	}
	return nil
}

// actionFingerprint 从前序响应的 Server/X-Powered-By/正文里抽技术栈与版本号，供 CVE 匹配。
func actionFingerprint(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	resps := st.inputs(step)
	if len(resps) == 0 && env.Fetch != nil {
		if resp, ok := st.fetch(ctx, env, step, "GET", base, nil); ok && resp.Err == "" {
			resps = append(resps, resp)
		}
	}
	var fps []string
	known := false
	for _, resp := range resps {
		for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"} {
			if v := resp.HeaderValue(h); v != "" {
				fps = append(fps, v)
				if isKnownStack(v) {
					known = true
				}
			}
		}
		for _, m := range reVersion.FindAllStringSubmatch(resp.Body, -1) {
			fps = append(fps, m[1]+" "+m[2])
		}
	}
	fps = dedup(fps)
	st.tokens[step.Name] = fps
	st.res.Signals.Fingerprints = append(st.res.Signals.Fingerprints, fps...)
	if len(fps) == 0 {
		st.res.Signals.UnknownBanner = true
		st.note("未能从 banner 识别已知技术栈，服务指纹未知")
		return nil
	}
	if !known {
		// 有 banner 但不在已知栈清单里：可能是自研/小众面板(如 Nezha)，交给 AI。
		st.res.Signals.UnknownBanner = true
		st.note("banner 不属于常见已知技术栈，需人工/模型判定")
	}
	st.addFact(Fact{
		Summary:    fmt.Sprintf("指纹识别出 %d 项技术栈/版本标记", len(fps)),
		Detail:     strings.Join(fps, "\n"),
		Evidence:   "Server/X-Powered-By 响应头 + 正文版本号匹配",
		Confidence: "observed",
	})
	return nil
}

// actionCVELookup 拿 fingerprint 的输出去查漏洞库。命中带 PoC 的 CVE 会置 CVEWithPoC 信号。
func actionCVELookup(ctx context.Context, env *Env, st *state, step ExecStep) error {
	var fps []string
	for _, need := range step.Needs {
		fps = append(fps, st.tokens[need]...)
	}
	fps = dedup(fps)
	if len(fps) == 0 {
		return fmt.Errorf("无可用指纹，CVE 匹配跳过")
	}
	if env.CVE == nil {
		st.res.Issues = append(st.res.Issues, step.Name+": 漏洞库未接入，CVE 匹配降级")
		st.note("指纹已提取但漏洞库不可用，CVE 匹配待 AI 车道补做")
		return nil
	}
	limit := st.withInt(step, "limit", 6)
	var hits []CVEHit
	for i, q := range fps {
		if i >= limit {
			break
		}
		found, err := env.CVE.SearchFingerprint(ctx, q)
		if err != nil {
			st.res.Issues = append(st.res.Issues, fmt.Sprintf("%s: 查询 %q 失败: %v", step.Name, q, err))
			continue
		}
		hits = append(hits, found...)
	}
	if len(hits) == 0 {
		st.addFact(Fact{
			Summary:    "指纹未匹配到漏洞库中的已知 CVE",
			Evidence:   fmt.Sprintf("对 %d 个指纹查询 vulndb，无命中", len(fps)),
			Confidence: "observed",
		})
		return nil
	}
	var lines []string
	poc := false
	for _, h := range hits {
		tag := ""
		if h.HasPoC {
			tag, poc = " [PoC]", true
		}
		lines = append(lines, fmt.Sprintf("%s %s (%s)%s", h.ID, h.Title, h.Severity, tag))
	}
	st.res.Signals.CVEWithPoC = poc
	conf := "inferred" // 版本匹配到 CVE 是嫌疑，不是已触发——与 worker 系统提示红线一致
	st.addFact(Fact{
		Summary:    fmt.Sprintf("指纹匹配到 %d 条候选 CVE(版本比对，未实际触发)", len(hits)),
		Detail:     strings.Join(capSlice(lines, 30), "\n"),
		Evidence:   "vulndb 指纹查询，结果为嫌疑项，需 AI 车道验证可利用性",
		Confidence: conf,
	})
	if poc {
		st.note("存在带 PoC 的候选 CVE，建议升级验证")
	}
	return nil
}

// actionRunCommand 走沙箱命令出口(toolguard)。本补丁自带剧本不用它；保留给后续作者。
func actionRunCommand(ctx context.Context, env *Env, st *state, step ExecStep) error {
	cmd := st.with(step, "command", "")
	if cmd == "" {
		return fmt.Errorf("缺少 command")
	}
	if env.Cmd == nil {
		return fmt.Errorf("无 Commander：命令步骤跳过")
	}
	out, code, err := env.Cmd.Run(ctx, cmd)
	if err != nil {
		return err
	}
	st.addFact(Fact{
		Summary:    "执行确定性命令步骤 " + step.Name,
		Detail:     out,
		Evidence:   fmt.Sprintf("%s (exit=%d)", cmd, code),
		Confidence: "observed",
	})
	return nil
}

// actionSummarize 收口：把本次执行的信号凝练成一条总结事实，便于升级门与 UI 读。
func actionSummarize(ctx context.Context, env *Env, st *state, step ExecStep) error {
	sig := st.res.Signals
	parts := []string{
		fmt.Sprintf("端点 %d", sig.EndpointsFound),
		fmt.Sprintf("密钥 %d", sig.SecretsFound),
		fmt.Sprintf("泄露/配置 %d", sig.DisclosureHits),
	}
	if sig.InjectableSink {
		parts = append(parts, "存在可注入面")
	}
	if sig.CVEWithPoC {
		parts = append(parts, "存在带 PoC 的 CVE")
	}
	if sig.UnknownBanner {
		parts = append(parts, "指纹未知")
	}
	st.addFact(Fact{
		Summary:    "确定性剧本执行完成：" + strings.Join(parts, "，"),
		Detail:     strings.Join(sig.Notes, "\n"),
		Evidence:   fmt.Sprintf("共发出 %d 次只读探测", st.res.Requests),
		Confidence: "observed",
	})
	return nil
}

// ---------- 固定字典与小工具 ----------

// defaultDisclosurePaths 是 path-config-disclosure 剧本的默认探测字典。
var defaultDisclosurePaths = []string{
	"/.git/HEAD", "/.git/config", "/.env", "/.env.local", "/.env.production",
	"/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
	"/app.js.map", "/main.js.map", "/index.js.map",
	"/backup.zip", "/backup.sql", "/db.sql", "/dump.sql",
	"/admin", "/admin/", "/api", "/api/", "/actuator", "/actuator/env",
	"/.svn/entries", "/.DS_Store", "/config.json", "/phpinfo.php",
	"/server-status", "/.htaccess", "/web.config",
}

// disclosurePositive 判定一个敏感路径是否真的可访问(而非被统一 404/重定向到首页)。
func disclosurePositive(path string, resp HTTPResponse) bool {
	if resp.Status >= 300 && resp.Status < 400 {
		return false
	}
	if resp.Status == 404 || resp.Status == 403 {
		// .git/.env 的 403 本身也值得记(存在但被挡)，但正文像首页的不算。
		return false
	}
	if resp.Status != 200 {
		return false
	}
	body := resp.Body
	switch {
	case strings.Contains(path, ".git"):
		return strings.Contains(body, "ref:") || strings.Contains(body, "[core]") || strings.Contains(body, "repositoryformatversion")
	case strings.Contains(path, ".env"):
		return strings.Contains(body, "=") && !strings.Contains(strings.ToLower(body), "<html")
	case strings.HasSuffix(path, ".map"):
		return strings.Contains(body, "\"sources\"") || strings.Contains(body, "\"mappings\"")
	case path == "/robots.txt":
		return strings.Contains(strings.ToLower(body), "user-agent") || strings.Contains(strings.ToLower(body), "disallow")
	case strings.HasSuffix(path, ".sql") || strings.HasSuffix(path, ".zip"):
		return resp.Len > 0 && !strings.Contains(strings.ToLower(body), "<html")
	default:
		// 其余路径：返回 200 且正文不是明显的 SPA 首页兜底。
		return !strings.Contains(strings.ToLower(htmlTitle(body)), "not found")
	}
}

// knownStacks 是"确定性能自行认领"的常见技术栈。不在其列的 banner 置 UnknownBanner。
var knownStacks = []string{"nginx", "apache", "openresty", "iis", "tomcat", "express",
	"php", "node", "cloudflare", "gunicorn", "jetty", "caddy", "envoy", "kestrel", "werkzeug"}

func isKnownStack(v string) bool {
	lv := strings.ToLower(v)
	for _, k := range knownStacks {
		if strings.Contains(lv, k) {
			return true
		}
	}
	return false
}

func bannerTech(resp HTTPResponse) []string {
	var out []string
	for _, h := range []string{"Server", "X-Powered-By"} {
		if v := resp.HeaderValue(h); v != "" {
			out = append(out, v)
		}
	}
	return out
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func htmlTitle(body string) string {
	m := reTitle.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(oneLine(m[1], 120))
}

// apiLike 把一个 fetch/axios 的实参收敛为 API 路径(只保留以 / 开头、像接口的)。
func apiLike(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "/") && len(raw) > 1 {
		return raw
	}
	if u, err := url.Parse(raw); err == nil && u.Path != "" && u.Path != "/" {
		return u.Path
	}
	return ""
}

// absURL 把相对引用解析成绝对 URL。解析失败返回空串。
func absURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "javascript:") {
		return ""
	}
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return b.ResolveReference(r).String()
}

// sameHostOnly 只保留与 base 同主机的引用，避免把 CDN/第三方脚本也拉下来审计。
func sameHostOnly(base string, refs []string) []string {
	b, err := url.Parse(base)
	if err != nil {
		return refs
	}
	var out []string
	for _, r := range refs {
		u, err := url.Parse(r)
		if err != nil {
			continue
		}
		if u.Host == "" || u.Host == b.Host {
			out = append(out, r)
		}
	}
	return out
}

// redact 对疑似密钥打码：保留前后几位，中间星号，既留证据又不落明文。
func redact(s string) string {
	s = strings.TrimSpace(s)
	// 只对 = / : 之后的值部分打码，键名保留。
	for _, sep := range []string{"=", ":"} {
		if i := strings.LastIndex(s, sep); i >= 0 && i < len(s)-1 {
			key := s[:i+1]
			val := strings.Trim(s[i+1:], " \"'`")
			return key + maskVal(val)
		}
	}
	return maskVal(s)
}

func maskVal(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + strings.Repeat("*", 6) + v[len(v)-2:]
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func intPtr(n int) *int { return &n }

// dedup 保序去重。
func dedup(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// capSlice 截断到 n 条，并在被截断时追加一行提示，避免 detail 无限膨胀。
func capSlice(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	out := make([]string, 0, n+1)
	out = append(out, in[:n]...)
	return append(out, fmt.Sprintf("...(另有 %d 条已省略)", len(in)-n))
}

// oneLine 压成一行并截断。
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
