package execplaybook

// 车道 2 的确定性动作：认证面/IDOR 侦察(auth-idor-probe)与 Cloudflare 源站暴露
// (origin-ip-discovery)。与车道 1 的动作同一套约定——只做只读探测 + 保守解析，产出
// Fact/Asset/Signals，拿不准的交给升级门(agent/escalation.go)翻 AI。
//
// 为什么(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §7)：task 7 里真正该留给 AI 的
// 几个点——muse 的静态 X-Admin-Secret 成链、/api/redeem 无频率限制、/api/progress 的 IDOR、
// 以及 8.213.213.41 源站带 Host 头直连绕过 CF——其"发现"动作全是确定性的：枚举已知端点
// 看谁未授权即返回内容、对候选源站 IP 带 Host 头直连比对响应。确定性代码把这些点探出来
// (0 token)，只在"是否可成链/可利用"需要判断时才升级。

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	// 静态共享密钥头模式：JS/响应里出现的 X-Admin-Secret 式头名(task 7 muse admin API)。
	reSharedSecretHeader = regexp.MustCompile(`(?i)(x-admin-secret|x-admin-token|admin[_-]?secret|shared[_-]?secret|x-api-secret)`)
	// 频率限制响应头：出现任一即视为"有节流"。
	rateLimitHeaders = []string{"Retry-After", "RateLimit-Limit", "RateLimit-Remaining",
		"X-RateLimit-Limit", "X-RateLimit-Remaining", "X-Rate-Limit-Limit"}
)

// defaultAuthEndpoints 是认证/账号/钱包/管理面的已知端点字典，取自 task 7 的
// extra(kiosk)与 muse 两套应用。确定性车道只枚举它们看"本应鉴权的是否未授权可达"。
var defaultAuthEndpoints = []string{
	"/kiosk/api/service-state", "/kiosk/api/state", "/kiosk/api/account",
	"/kiosk/api/wallet/balance", "/kiosk/api/device/enter", "/kiosk/api/device/key-login",
	"/api/progress", "/api/state", "/api/account", "/api/wallet/balance",
	"/api/admin/stats", "/api/admin/sales", "/api/redeem",
	"/api/setting", "/api/v1/setting",
}

// sensitiveEndpointMarkers 判定一个端点是否"本应鉴权"(命中即算敏感)。
var sensitiveEndpointMarkers = []string{"wallet", "balance", "account", "admin", "service-state",
	"progress", "stats", "sales", "redeem", "setting", "metrics", "/state", "key-login", "device/enter", "user"}

func isSensitiveEndpoint(ep string) bool {
	l := strings.ToLower(ep)
	for _, m := range sensitiveEndpointMarkers {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

// looksLikeData 判定一个 200 响应是否像"返回了数据"而非 SPA 兜底首页/登录页。
// 保守：要求 JSON 内容类型或正文以 {/[ 起头，且不是 HTML 文档——避免把 index.html 当命中。
func looksLikeData(resp HTTPResponse) bool {
	if resp.Status != 200 {
		return false
	}
	ct := strings.ToLower(resp.HeaderValue("Content-Type"))
	body := strings.TrimSpace(resp.Body)
	if strings.Contains(strings.ToLower(body), "<html") {
		return false
	}
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "text/json") {
		return true
	}
	return strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[")
}

// actionAuthProbe 对已知认证/账号/钱包/管理端点做未授权 GET，判定"本应鉴权却未授权
// 即返回内容"(UnauthSensitive)，并从前序抓到的 JS/响应里识别静态共享密钥头模式
// (SharedSecret，task 7 muse 的 X-Admin-Secret 成链)。
func actionAuthProbe(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：认证面探测已跳过")
	}
	endpoints := splitCSV(st.with(step, "endpoints", ""))
	if len(endpoints) == 0 {
		endpoints = defaultAuthEndpoints
	}
	var unauth, guarded []string
	for _, ep := range endpoints {
		u := absURL(base, ep)
		if u == "" {
			continue
		}
		resp, ok := st.fetch(ctx, env, step, "GET", u, nil)
		if !ok {
			break
		}
		if resp.Err != "" {
			continue
		}
		switch {
		case isSensitiveEndpoint(ep) && looksLikeData(resp):
			unauth = append(unauth, fmt.Sprintf("%s -> 200 (%d bytes, 未带任何凭据)", ep, resp.Len))
			st.res.Signals.UnauthSensitive = true
			st.res.Signals.AuthSurface = true
			st.addAsset(Asset{Type: "endpoint", URL: u, Method: "GET", StatusCode: intPtr(resp.Status)})
			st.note("未授权可达的敏感端点 " + ep + "：需判定泄露内容价值与越权影响")
		case resp.Status == 401 || resp.Status == 403:
			guarded = append(guarded, fmt.Sprintf("%s -> %d", ep, resp.Status))
			// 鉴权端点的 WWW-Authenticate / 错误体里若出现共享密钥头名，也算一处线索。
			if reSharedSecretHeader.MatchString(resp.HeaderValue("WWW-Authenticate")) ||
				reSharedSecretHeader.MatchString(resp.Body) {
				st.res.Signals.SharedSecret = true
			}
		}
	}

	// 从前序抓到的 JS/HTML 正文里找静态共享密钥头模式(X-Admin-Secret 式)。
	for _, resp := range st.inputs(step) {
		if reSharedSecretHeader.MatchString(resp.Body) {
			st.res.Signals.SharedSecret = true
			break
		}
	}

	if len(unauth) > 0 {
		st.addFact(Fact{
			Summary:    fmt.Sprintf("认证面探测发现 %d 个未授权即可读的敏感端点", len(unauth)),
			Detail:     strings.Join(capSlice(unauth, 30), "\n"),
			Evidence:   "对已知账号/钱包/管理端点发未带凭据的 GET，返回 200 且正文为数据",
			Confidence: "observed",
		})
	}
	if st.res.Signals.SharedSecret {
		st.addFact(Fact{
			Summary:    "发现静态共享密钥头(X-Admin-Secret 式)鉴权模式",
			Detail:     strings.Join(capSlice(guarded, 20), "\n"),
			Evidence:   "前端 JS/响应头或 401/403 错误体中命中 x-admin-secret 等头名",
			Confidence: "inferred", // 密钥值能否实际使用、成链影响面需 AI 判定(task 7 muse)
		})
		st.note("疑似静态共享密钥头鉴权：凭据能否实际使用、影响面需 AI 接手(task 7 muse admin-secret)")
	}
	if len(unauth) == 0 && !st.res.Signals.SharedSecret {
		st.addFact(Fact{
			Summary:    "认证面探测未发现未授权敏感端点或静态共享密钥模式",
			Evidence:   fmt.Sprintf("探测 %d 个端点，敏感端点均要求鉴权", len(endpoints)),
			Confidence: "observed",
		})
	}
	return nil
}

// actionIDORProbe 对带 {id} 占位的端点模板用顺序 id 探测，若多个顺序 id 都返回 200 且
// 正文互不相同，判为疑似 IDOR/越权读取(task 7 muse /api/progress、sales 遍历)。
func actionIDORProbe(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：IDOR 探测已跳过")
	}
	targets := splitCSV(st.with(step, "targets", ""))
	if len(targets) == 0 {
		targets = defaultIDORTargets
	}
	ids := splitCSV(st.with(step, "ids", "1,2,3"))
	if len(ids) < 2 {
		ids = []string{"1", "2"}
	}
	var candidates []string
	for _, tmpl := range targets {
		if !strings.Contains(tmpl, "{id}") {
			continue // 只对带 {id} 占位的模板做顺序探测，不猜其它参数
		}
		var hitIDs []string
		distinct := map[string]bool{}
		budgetHit := false
		for _, id := range ids {
			u := absURL(base, strings.ReplaceAll(tmpl, "{id}", id))
			resp, cont := st.fetch(ctx, env, step, "GET", u, nil)
			if !cont {
				budgetHit = true
				break
			}
			if resp.Err == "" && resp.Status == 200 && looksLikeData(resp) {
				hitIDs = append(hitIDs, id)
				distinct[fmt.Sprintf("%s|%d", bodyDigest(resp.Body), resp.Len)] = true
			}
		}
		if len(hitIDs) >= 2 && len(distinct) >= 2 { // 不同 id 拿到不同对象 = 可遍历
			st.res.Signals.IDORCandidate = true
			candidates = append(candidates, fmt.Sprintf("%s：id∈{%s} 均 200 且内容互异",
				tmpl, strings.Join(hitIDs, ",")))
			st.addAsset(Asset{Type: "endpoint", URL: absURL(base, tmpl), Method: "GET"})
		}
		if budgetHit {
			break
		}
	}
	if len(candidates) > 0 {
		st.addFact(Fact{
			Summary:    fmt.Sprintf("发现 %d 个疑似 IDOR/越权可遍历端点", len(candidates)),
			Detail:     strings.Join(candidates, "\n"),
			Evidence:   "对带顺序 id 的端点请求多个 id，均返回 200 且对象内容互不相同",
			Confidence: "inferred", // 顺序可读是嫌疑，是否真属他人资源需 AI 判定
		})
		st.note("疑似 IDOR：顺序 id 可读不同对象，需判定是否跨越权限边界")
	}
	return nil
}

// actionRateLimitProbe 对一个敏感端点重复请求 N 次，若全程未见 429 / 任何频率限制头，
// 判为频率限制缺失(task 7 muse /api/redeem 可无限放大)。
func actionRateLimitProbe(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：频率限制探测已跳过")
	}
	ep := st.with(step, "endpoint", "/api/redeem")
	method := strings.ToUpper(st.with(step, "method", "GET"))
	count := st.withInt(step, "count", 5)
	if count < 2 {
		count = 2
	}
	u := absURL(base, ep)
	var ok2xx, throttled int
	headerSeen := false
	for i := 0; i < count; i++ {
		resp, cont := st.fetch(ctx, env, step, method, u, nil)
		if !cont {
			break
		}
		if resp.Err != "" {
			continue
		}
		if resp.Status == 429 {
			throttled++
		}
		if resp.Status >= 200 && resp.Status < 300 {
			ok2xx++
		}
		for _, h := range rateLimitHeaders {
			if resp.HeaderValue(h) != "" {
				headerSeen = true
			}
		}
	}
	if ok2xx >= 2 && throttled == 0 && !headerSeen {
		st.res.Signals.RateLimitMissing = true
		st.addFact(Fact{
			Summary:    fmt.Sprintf("端点 %s 无频率限制：连续 %d 次调用均放行，未见 429 或任何限流头", ep, ok2xx),
			Evidence:   "重复请求同一端点，无 429、无 Retry-After/RateLimit-* 响应头",
			Confidence: "inferred", // 缺节流是嫌疑，是否可被放大利用需 AI 判定(task 7 redeem)
		})
		st.note("敏感端点缺频率限制：可被循环/并发放大，需判定业务影响(task 7 redeem)")
	}
	return nil
}

// actionDetectFronting 判定目标是否经 Cloudflare 前置(CF-Ray / Server=cloudflare /
// CF-Cache-Status)。前置响应留在本步的 fetched 里，供 origin_probe 直连比对。
func actionDetectFronting(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：CDN 前置检测已跳过")
	}
	resp, ok := st.fetch(ctx, env, step, "GET", base, nil)
	if !ok {
		return nil
	}
	if resp.Err != "" {
		return nil
	}
	if isCloudflareFronted(resp) {
		st.res.Signals.CloudflareFront = true
		st.addFact(Fact{
			Summary:    "目标经 Cloudflare 前置(CDN/WAF)",
			Detail:     "Server=" + resp.HeaderValue("Server") + " CF-Ray=" + resp.HeaderValue("CF-Ray"),
			Evidence:   "响应头出现 cloudflare/CF-Ray/CF-Cache-Status",
			Confidence: "observed",
		})
	} else {
		st.note("未检测到 Cloudflare 前置：源站暴露探测意义有限")
	}
	return nil
}

// actionOriginProbe 对候选源站 IP 带原始 Host 头直连，若响应不走 CF 且与前置响应一致，
// 判为源站暴露 = WAF/CDN 可绕过(task 7 8.213.213.41 带 Host 直连绕过 Cloudflare)。
// candidate_ips 由 RuleWorker 从任务 scope 的 ip 行注入(见 agent/ruleworker.go)；
// 单元测试可用步骤 with 直接给。
func actionOriginProbe(ctx context.Context, env *Env, st *state, step ExecStep) error {
	base := st.with(step, "base_url", st.params["base_url"])
	if base == "" {
		return fmt.Errorf("缺少 base_url")
	}
	if env.Fetch == nil {
		return fmt.Errorf("无 Fetcher：源站直连探测已跳过")
	}
	ips := splitCSV(st.with(step, "candidate_ips", st.params["candidate_ips"]))
	if len(ips) == 0 {
		st.note("无候选源站 IP(scope 无 ip 行)：源站直连探测跳过")
		return nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return fmt.Errorf("base_url 无法解析主机: %q", base)
	}
	host := u.Hostname()
	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}
	// 前置响应(来自 detect_fronting 的 needs)用作比对基线；没有则现抓一次。
	var fronted HTTPResponse
	if in := st.inputs(step); len(in) > 0 {
		fronted = in[len(in)-1]
	} else if r, ok := st.fetch(ctx, env, step, "GET", base, nil); ok {
		fronted = r
	}
	var hits, tested []string
	for _, ip := range dedup(ips) {
		target := ipToURL(scheme, ip)
		if target == "" {
			continue
		}
		resp, cont := st.fetch(ctx, env, step, "GET", target, map[string]string{"Host": host})
		if !cont {
			break
		}
		if resp.Err != "" {
			continue
		}
		tested = append(tested, fmt.Sprintf("%s -> %d", ip, resp.Status))
		if isCloudflareFronted(resp) {
			continue // 这个 IP 还是 CF 边缘，不是源站
		}
		if originMatches(fronted, resp) {
			st.res.Signals.OriginExposed = true
			hits = append(hits, fmt.Sprintf("%s (带 Host: %s 直连 -> %d，内容与 CF 前置一致)", ip, host, resp.Status))
			st.addAsset(Asset{Type: "service", URL: target, IP: ip, StatusCode: intPtr(resp.Status),
				PageTitle: htmlTitle(resp.Body)})
			st.note("源站 IP " + ip + " 带 Host 直连可绕过 Cloudflare：WAF/CDN 防护失效")
		}
	}
	if len(hits) > 0 {
		st.addFact(Fact{
			Summary:    fmt.Sprintf("Cloudflare 源站 IP 暴露：%d 个候选 IP 带 Host 头直连可绕过 CDN/WAF", len(hits)),
			Detail:     strings.Join(hits, "\n"),
			Evidence:   "对候选 IP 带原始 Host 头直连，响应不含 CF 标志且与前置内容一致",
			Confidence: "observed",
		})
	} else if len(tested) > 0 {
		st.addFact(Fact{
			Summary:    "候选源站 IP 直连未命中暴露",
			Detail:     strings.Join(capSlice(tested, 20), "\n"),
			Evidence:   "带 Host 头直连候选 IP，响应仍走 CF 或与前置不一致",
			Confidence: "observed",
		})
	}
	return nil
}

// ---------- 车道 2 的固定字典与小工具 ----------

// defaultIDORTargets 是带 {id} 占位的候选越权端点(task 7 extra/muse)。
var defaultIDORTargets = []string{
	"/kiosk/api/account?id={id}",
	"/api/admin/sales?id={id}",
	"/api/v1/server/{id}/metrics",
	"/kiosk/api/stories/{id}/messages",
	"/api/order/{id}",
}

// isCloudflareFronted 判定一个响应是否由 Cloudflare 边缘返回。
func isCloudflareFronted(resp HTTPResponse) bool {
	if strings.Contains(strings.ToLower(resp.HeaderValue("Server")), "cloudflare") {
		return true
	}
	return resp.HeaderValue("CF-Ray") != "" || resp.HeaderValue("CF-Cache-Status") != ""
}

// originMatches 判定直连源站的响应是否与 CF 前置响应"同一个应用"。保守：标题相同(都非空)，
// 或都是 200 且正文长度相近(±20%)。宁可漏报也不误判——误判一个"源站暴露"代价很高。
func originMatches(fronted, direct HTTPResponse) bool {
	if direct.Status >= 500 || direct.Status == 0 {
		return false
	}
	ft := htmlTitle(fronted.Body)
	dt := htmlTitle(direct.Body)
	if ft != "" && dt != "" {
		return strings.EqualFold(ft, dt)
	}
	if fronted.Status == 200 && direct.Status == 200 && fronted.Len > 0 && direct.Len > 0 {
		lo, hi := fronted.Len, direct.Len
		if lo > hi {
			lo, hi = hi, lo
		}
		return float64(hi-lo) <= 0.20*float64(hi)
	}
	// 前置没抓到基线时，直连拿到非 CF 的 2xx/3xx/4xx 响应本身即是源站迹象。
	return fronted.Len == 0 && direct.Status > 0 && direct.Status < 500
}

// ipToURL 把一个候选 IP 拼成直连 URL(IPv6 加方括号)。非法 IP（含未被替换的
// {{candidate_ips}} 占位符、带 /NN 的 CIDR 等）返回空串，调用方据此跳过。
func ipToURL(scheme, ip string) string {
	ip = strings.TrimSpace(ip)
	if i := strings.IndexByte(ip, '/'); i >= 0 { // 容忍 scope 传入的 8.213.213.41/32
		ip = ip[:i]
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if parsed.To4() == nil { // IPv6 需方括号
		ip = "[" + ip + "]"
	}
	return scheme + "://" + ip + "/"
}

// bodyDigest 取正文的一个短摘要用于 IDOR 的"内容互异"比较(避免存整段正文)。
func bodyDigest(body string) string {
	b := strings.Join(strings.Fields(body), " ")
	if len(b) > 160 {
		return b[:160]
	}
	return b
}
