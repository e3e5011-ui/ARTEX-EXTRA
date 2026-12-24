package execplaybook

// 车道 2 两张剧本的 DAG 测试：内存 Fetcher，无数据库/模型/网络。
// 断言拓扑执行、信号置位与事实写回——与车道 1 的 exec_test.go 同一套手法。

import (
	"context"
	"strings"
	"testing"
)

// hostFetcher 按 URL 返回预置响应；记录每次请求连带的 Host 头，供源站直连断言。
type hostFetcher struct {
	pages map[string]HTTPResponse
	hosts []string // 每次请求的 Host 头(空串表示没传)
	calls []string
}

func (f *hostFetcher) Fetch(_ context.Context, method, url string, headers map[string]string) HTTPResponse {
	f.calls = append(f.calls, method+" "+url)
	f.hosts = append(f.hosts, headers["Host"])
	if resp, ok := f.pages[url]; ok {
		return resp
	}
	return HTTPResponse{Status: 404, Body: "not found"}
}

func jsonResp(status int, body string) HTTPResponse {
	return HTTPResponse{Status: status, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}
}

func TestAuthIDORProbeFlagsUnauthSecretIDORAndRateLimit(t *testing.T) {
	base := "https://target.test"
	fetch := &hostFetcher{pages: map[string]HTTPResponse{
		base: {Status: 200, Body: `<html><title>App</title><script src="/app.js"></script></html>`},
		// 前端 JS 里出现静态共享密钥头名 → SharedSecret。
		base + "/app.js": {Status: 200, Body: `fetch("/api/admin/stats",{headers:{"X-Admin-Secret":ADMIN_SECRET}});`},
		// 未授权即返回数据的敏感端点 → UnauthSensitive。
		base + "/kiosk/api/service-state": jsonResp(200, `{"textProvider":"openai","devMode":false}`),
		base + "/api/progress":            jsonResp(200, `{"day":9,"earned":6700}`),
		// 顺序 id 读到互异对象 → IDORCandidate。
		base + "/api/admin/sales?id=1": jsonResp(200, `{"order":1,"buyer":"a"}`),
		base + "/api/admin/sales?id=2": jsonResp(200, `{"order":2,"buyer":"b"}`),
		// 重复调用无限流 → RateLimitMissing。
		base + "/api/redeem": jsonResp(200, `{"ok":true}`),
	}}
	pb, ok := reg(t).ExecPlaybookFor("auth-idor-probe")
	if !ok {
		t.Fatal("剧本缺失")
	}
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Signals.UnauthSensitive {
		t.Error("未识别未授权敏感端点")
	}
	if !res.Signals.SharedSecret {
		t.Error("未识别静态共享密钥头(X-Admin-Secret)")
	}
	if !res.Signals.IDORCandidate {
		t.Error("未识别 IDOR 可遍历端点")
	}
	if !res.Signals.RateLimitMissing {
		t.Error("未识别频率限制缺失")
	}
	joined := ""
	for _, f := range res.Facts {
		joined += f.Summary + "|" + f.Detail + "\n"
	}
	for _, want := range []string{"未授权", "共享密钥", "IDOR", "频率限制"} {
		if !strings.Contains(joined, want) {
			t.Errorf("事实缺少 %q 结论:\n%s", want, joined)
		}
	}
	// 未授权端点必须登记为资产。
	var haveEndpoint bool
	for _, a := range res.Assets {
		if a.Type == "endpoint" && strings.Contains(a.URL, "service-state") {
			haveEndpoint = true
		}
	}
	if !haveEndpoint {
		t.Errorf("未授权端点未登记为资产: %+v", res.Assets)
	}
}

func TestAuthIDORProbeStaysQuietOnAWellGuardedApp(t *testing.T) {
	base := "https://safe.test"
	// 所有敏感端点都 401，没有共享密钥头，redeem 也 401 → 不该置任何升级信号。
	guarded := HTTPResponse{Status: 401, Body: `{"error":"unauthorized"}`,
		Header: map[string][]string{"Content-Type": {"application/json"}}}
	pages := map[string]HTTPResponse{base: {Status: 200, Body: "<html><title>Safe</title></html>"}}
	for _, ep := range defaultAuthEndpoints {
		pages[absURL(base, ep)] = guarded
	}
	fetch := &hostFetcher{pages: pages}
	pb, _ := reg(t).ExecPlaybookFor("auth-idor-probe")
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Signals.UnauthSensitive || res.Signals.SharedSecret || res.Signals.IDORCandidate || res.Signals.RateLimitMissing {
		t.Errorf("鉴权良好的应用被误报: %+v", res.Signals)
	}
}

func TestOriginIPDiscoveryDetectsExposedOrigin(t *testing.T) {
	base := "https://cf.target.test"
	cfHeader := map[string][]string{"Server": {"cloudflare"}, "CF-Ray": {"abc123-SJC"}}
	fronted := HTTPResponse{Status: 200, Header: cfHeader, Body: "<html><title>MuseSite</title>body body body</html>"}
	fetch := &hostFetcher{pages: map[string]HTTPResponse{
		base: fronted,
		// 真实源站：带 Host 直连，响应不含 CF 标志、标题与前置一致 → OriginExposed。
		"https://8.213.213.41/": {Status: 200, Header: map[string][]string{"Server": {"nginx/1.24.0"}},
			Body: "<html><title>MuseSite</title>body body body</html>"},
		// 还是 CF 边缘 → 跳过。
		"https://1.1.1.1/": {Status: 200, Header: cfHeader, Body: "<html><title>MuseSite</title></html>"},
	}}
	pb, ok := reg(t).ExecPlaybookFor("origin-ip-discovery")
	if !ok {
		t.Fatal("剧本缺失")
	}
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch},
		map[string]string{"base_url": base, "candidate_ips": "8.213.213.41, 1.1.1.1"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Signals.CloudflareFront {
		t.Error("未识别 Cloudflare 前置")
	}
	if !res.Signals.OriginExposed {
		t.Fatalf("未识别源站暴露: %+v", res.Signals)
	}
	// 必须真的带了原始 Host 头去直连源站 IP。
	var sawHost bool
	for i, c := range fetch.calls {
		if strings.Contains(c, "8.213.213.41") && fetch.hosts[i] == "cf.target.test" {
			sawHost = true
		}
	}
	if !sawHost {
		t.Errorf("直连源站未带原始 Host 头: calls=%v hosts=%v", fetch.calls, fetch.hosts)
	}
	var haveService bool
	for _, a := range res.Assets {
		if a.Type == "service" && a.IP == "8.213.213.41" {
			haveService = true
		}
	}
	if !haveService {
		t.Errorf("暴露的源站未登记为服务资产: %+v", res.Assets)
	}
	joined := ""
	for _, f := range res.Facts {
		joined += f.Summary + "\n"
	}
	if !strings.Contains(joined, "源站") {
		t.Errorf("缺少源站暴露事实:\n%s", joined)
	}
}

func TestOriginIPDiscoverySkipsWhenNoCandidateIPs(t *testing.T) {
	base := "https://cf.only.test"
	fetch := &hostFetcher{pages: map[string]HTTPResponse{
		base: {Status: 200, Header: map[string][]string{"CF-Ray": {"z-1"}}, Body: "<title>x</title>"},
	}}
	pb, _ := reg(t).ExecPlaybookFor("origin-ip-discovery")
	// 不传 candidate_ips：占位符 {{candidate_ips}} 保持字面量，必须被当作"无候选"而非乱连。
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Signals.OriginExposed {
		t.Error("无候选 IP 却报了源站暴露")
	}
	for _, c := range fetch.calls {
		if strings.Contains(c, "candidate_ips") || strings.Contains(c, "{{") {
			t.Errorf("把未替换的占位符当成了 IP 去连: %s", c)
		}
	}
}
