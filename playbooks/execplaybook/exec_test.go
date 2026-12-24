package execplaybook

// 这些测试不碰数据库、不碰模型、不碰网络：Fetcher 与 CVELookup 都是内存实现，
// 所以整张 DAG 的行为（抓取顺序、解析结果、写回内容、升级信号）都是可断言的。

import (
	"context"
	"strings"
	"testing"
)

// memFetcher 按 URL 返回预置响应；记录调用顺序，用来断言 DAG 的执行次序。
type memFetcher struct {
	pages map[string]HTTPResponse
	calls []string
}

func (m *memFetcher) Fetch(_ context.Context, method, url string, headers map[string]string) HTTPResponse {
	m.calls = append(m.calls, method+" "+url)
	if resp, ok := m.pages[url]; ok {
		if headers["Origin"] != "" && resp.Header != nil {
			// CORS 反射：把探测 Origin 回显，供 header_audit 判定。
			if _, ok := resp.Header["Access-Control-Allow-Origin"]; ok {
				cp := resp
				cp.Header = map[string][]string{}
				for k, v := range resp.Header {
					cp.Header[k] = v
				}
				cp.Header["Access-Control-Allow-Origin"] = []string{headers["Origin"]}
				return cp
			}
		}
		return resp
	}
	return HTTPResponse{Status: 404, Body: "not found"}
}

type memCVE struct{ hits []CVEHit }

func (m *memCVE) SearchFingerprint(_ context.Context, q string) ([]CVEHit, error) {
	var out []CVEHit
	for _, h := range m.hits {
		if strings.Contains(strings.ToLower(q), strings.ToLower(h.Query)) {
			out = append(out, h)
		}
	}
	return out, nil
}

func reg(t *testing.T) *ExecRegistry {
	t.Helper()
	r := LoadExec()
	if issues := r.ExecIssues(); len(issues) != 0 {
		t.Fatalf("内嵌可执行剧本注册表有问题: %v", issues)
	}
	return r
}

func TestEmbeddedExecRegistryShipsThreeReconPlaybooks(t *testing.T) {
	r := reg(t)
	classes := r.ExecClasses()
	if len(classes) != 5 {
		t.Fatalf("剧本数 = %d, 期望 5: %+v", len(classes), classes)
	}
	want := map[string]bool{"frontend-asset-audit": true, "path-config-disclosure": true, "cve-fingerprint-match": true,
		"auth-idor-probe": true, "origin-ip-discovery": true}
	for _, pb := range classes {
		if !want[pb.Class] {
			t.Errorf("未预期的剧本类别 %s", pb.Class)
		}
		if pb.Title == "" || pb.Summary == "" || len(pb.Steps) == 0 {
			t.Errorf("%s 缺少标题/摘要/步骤", pb.Class)
		}
		for _, step := range pb.Steps {
			if _, ok := actions[step.Action]; !ok {
				t.Errorf("%s 的步骤 %s 引用了未登记动作 %s", pb.Class, step.Name, step.Action)
			}
		}
	}
	// 大小写/分隔符归一与文档剧本一致。
	if _, ok := r.ExecPlaybookFor("Frontend_Asset Audit"); !ok {
		t.Error("类别归一失败")
	}
	if _, ok := r.ExecPlaybookFor("不存在的类别"); ok {
		t.Error("未知类别必须返回未找到，不能猜")
	}
}

func TestFrontendAssetAuditWritesEndpointsSecretsAndSinks(t *testing.T) {
	base := "https://target.test"
	fetch := &memFetcher{pages: map[string]HTTPResponse{
		base: {Status: 200, Header: map[string][]string{"Server": {"nginx/1.25.3"}},
			Body: `<html><head><title>Target</title>
<script src="/app.js"></script><script src="https://cdn.other.test/x.js"></script>
<link rel="stylesheet" href="/style.css"></head><body></body></html>`},
		base + "/app.js": {Status: 200, Body: `
const API_KEY = "sk-abcdef0123456789abcdef";
fetch("/api/v1/wallet", {headers:{Authorization: "Bearer "+t}});
axios.get("/api/v1/login");
document.getElementById("x").innerHTML = data.msg;
`},
		base + "/style.css": {Status: 200, Body: "body{}"},
	}}
	pb, ok := reg(t).ExecPlaybookFor("frontend-asset-audit")
	if !ok {
		t.Fatal("剧本缺失")
	}
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// 第三方 CDN 脚本不应被抓取(只审同源)。
	for _, call := range fetch.calls {
		if strings.Contains(call, "cdn.other.test") {
			t.Errorf("抓取了非同源资源: %s", call)
		}
	}
	if res.Signals.EndpointsFound < 2 {
		t.Errorf("端点数 = %d, 期望 >=2 (/api/v1/wallet, /api/v1/login)", res.Signals.EndpointsFound)
	}
	if res.Signals.SecretsFound < 1 || !res.Signals.AuthSurface {
		t.Errorf("未识别硬编码密钥: %+v", res.Signals)
	}
	if !res.Signals.InjectableSink {
		t.Error("未识别 innerHTML DOM sink")
	}
	if res.Exhausted {
		t.Error("有产出却被判为 exhausted")
	}
	var haveEndpointAsset bool
	for _, a := range res.Assets {
		if a.Type == "endpoint" && strings.Contains(a.URL, "/api/v1/wallet") {
			haveEndpointAsset = true
		}
	}
	if !haveEndpointAsset {
		t.Errorf("端点未登记为资产: %+v", res.Assets)
	}
	joined := ""
	for _, f := range res.Facts {
		joined += f.Summary + "|" + f.Detail + "\n"
	}
	if !strings.Contains(joined, "API 端点") || !strings.Contains(joined, "硬编码密钥") {
		t.Errorf("事实缺少端点/密钥结论:\n%s", joined)
	}
	if strings.Contains(joined, "sk-abcdef0123456789abcdef") {
		t.Error("密钥明文写进了事实，必须打码")
	}
	// 执行顺序必须是拓扑序：先首页，再资源。
	if len(fetch.calls) < 2 || !strings.HasSuffix(fetch.calls[0], base) {
		t.Errorf("首个请求不是首页: %v", fetch.calls)
	}
}

func TestPathConfigDisclosureFlagsRealHitsOnly(t *testing.T) {
	base := "https://target.test"
	spa := `<html><title>App</title></html>` // SPA 兜底页：任何路径都回它 → 不算命中
	pages := map[string]HTTPResponse{
		base:                 {Status: 200, Body: spa, Header: map[string][]string{"Access-Control-Allow-Origin": {"*"}, "Access-Control-Allow-Credentials": {"true"}}},
		base + "/.git/HEAD":  {Status: 200, Body: "ref: refs/heads/main\n"},
		base + "/robots.txt": {Status: 200, Body: "User-agent: *\nDisallow: /admin\n"},
		base + "/admin":      {Status: 200, Body: spa},
	}
	fetch := &memFetcher{pages: pages}
	pb, _ := reg(t).ExecPlaybookFor("path-config-disclosure")
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	detail := ""
	for _, f := range res.Facts {
		detail += f.Summary + "\n" + f.Detail + "\n"
	}
	if !strings.Contains(detail, "/.git/HEAD") || !strings.Contains(detail, "/robots.txt") {
		t.Errorf("真实命中未被记录:\n%s", detail)
	}
	if res.Signals.DisclosureHits < 2 {
		t.Errorf("命中计数 = %d, 期望 >=2", res.Signals.DisclosureHits)
	}
	// CORS 通配 + 携带凭据 → 可注入面信号。
	if !res.Signals.InjectableSink {
		t.Errorf("过宽 CORS 未置信号: %+v", res.Signals)
	}
	// 未命中的 .env 不得出现在结论里。
	if strings.Contains(detail, "/.env ->") {
		t.Errorf("把 404 当成了命中:\n%s", detail)
	}
}

func TestCVEFingerprintMatchEscalatesOnlyWithPoC(t *testing.T) {
	base := "https://target.test"
	fetch := &memFetcher{pages: map[string]HTTPResponse{
		base: {Status: 200, Header: map[string][]string{"Server": {"nginx/1.25.3"}}, Body: "<title>x</title>"},
	}}
	cve := &memCVE{hits: []CVEHit{{ID: "CVE-2024-0001", Title: "nginx issue", Severity: "high", HasPoC: true, Query: "nginx"}}}
	pb, _ := reg(t).ExecPlaybookFor("cve-fingerprint-match")
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch, CVE: cve}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Signals.CVEWithPoC {
		t.Errorf("带 PoC 的命中未置信号: %+v", res.Signals)
	}
	var cveFact *Fact
	for i := range res.Facts {
		if strings.Contains(res.Facts[i].Summary, "候选 CVE") {
			cveFact = &res.Facts[i]
		}
	}
	if cveFact == nil {
		t.Fatalf("没有 CVE 事实: %+v", res.Facts)
	}
	if cveFact.Confidence != "inferred" {
		t.Errorf("版本比对出的 CVE 必须标 inferred，当前 %q", cveFact.Confidence)
	}
	// 漏洞库缺席时降级而不是报错。
	res2, err := pb.Run(context.Background(), &Env{Fetch: &memFetcher{pages: fetch.pages}}, map[string]string{"base_url": base})
	if err != nil {
		t.Fatalf("无漏洞库时 Run 失败: %v", err)
	}
	if res2.Signals.CVEWithPoC {
		t.Error("无漏洞库却声称命中带 PoC 的 CVE")
	}
}

func TestRunRequiresParamsAndRespectsFetchBudget(t *testing.T) {
	pb, _ := reg(t).ExecPlaybookFor("path-config-disclosure")
	if _, err := pb.Run(context.Background(), &Env{}, nil); err == nil {
		t.Fatal("缺 base_url 必须报错，而不是跑出一个假的『什么都没发现』")
	}
	fetch := &memFetcher{pages: map[string]HTTPResponse{}}
	res, err := pb.Run(context.Background(), &Env{Fetch: fetch, MaxFetch: 3}, map[string]string{"base_url": "https://t.test"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Requests != 3 {
		t.Errorf("请求数 = %d, 期望被预算卡在 3", res.Requests)
	}
	if len(res.Issues) == 0 {
		t.Error("预算耗尽应留下 issue")
	}
}

func TestTopoSortRejectsCyclesAndUnknownActions(t *testing.T) {
	cyclic := []byte(`{"format_version":1,"playbooks":[
	 {"class":"c","title":"t","summary":"s","steps":[
	  {"name":"a","action":"summarize","needs":["b"]},
	  {"name":"b","action":"summarize","needs":["a"]}]},
	 {"class":"u","title":"t","summary":"s","steps":[{"name":"a","action":"nope"}]},
	 {"class":"ok","title":"t","summary":"s","steps":[{"name":"a","action":"summarize"}]}]}`)
	r, err := ParseExec(cyclic)
	if err != nil {
		t.Fatalf("ParseExec: %v", err)
	}
	if _, ok := r.ExecPlaybookFor("c"); ok {
		t.Error("有环的剧本不得进表")
	}
	if _, ok := r.ExecPlaybookFor("u"); ok {
		t.Error("引用未知动作的剧本不得进表")
	}
	if _, ok := r.ExecPlaybookFor("ok"); !ok {
		t.Error("合法剧本被误杀")
	}
	if len(r.ExecIssues()) != 2 {
		t.Errorf("issues = %v, 期望 2 条", r.ExecIssues())
	}
}

func TestDefaultEscalationRulesAreShipped(t *testing.T) {
	raw := DefaultEscalationRules()
	if len(raw) == 0 || !strings.Contains(string(raw), "cve_with_poc") {
		t.Fatalf("内嵌升级判据缺失: %d 字节", len(raw))
	}
	raw[0] = 'X' // 必须是副本，改它不能影响后续读取
	if DefaultEscalationRules()[0] == 'X' {
		t.Error("DefaultEscalationRules 返回了内部切片")
	}
}
