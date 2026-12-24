package agent

// 车道 2 的 agent 侧测试：RuleWorker 端到端跑 auth-idor-probe(sqlite 图谱 + 内存 Fetcher，
// 零 LLM)并断言升级裁决；以及升级门对车道 2 新信号(含源站暴露)的裁决。

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbooks/execplaybook"
)

func TestRuleWorkerRunsAuthIDORProbeAndEscalates(t *testing.T) {
	d := ruleFixture(t)
	ts := d.Exploration(10)
	base := "https://extra.example.test"
	intentID, err := ts.AddLaneIntent(map[string]any{
		"summary":  "测试 extra 的认证与账号/钱包后端接口：越权/IDOR（钱包余额、账号资料）、redeem 速率限制",
		"base_url": base,
	}, 8, nil, "planner", db.LaneDeterministic, 0, "auth-idor-probe")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("读取意图失败: %v", err)
	}
	fetch := &stubFetcher{pages: map[string]execplaybook.HTTPResponse{
		base:                              {Status: 200, Body: `<html><title>App</title><script src="/app.js"></script></html>`},
		base + "/app.js":                  {Status: 200, Body: `fetch("/api/admin/stats",{headers:{"X-Admin-Secret":S}})`},
		base + "/kiosk/api/service-state": {Status: 200, Body: `{"textProvider":"openai"}`},
		base + "/api/admin/sales?id=1":    {Status: 200, Body: `{"order":1}`},
		base + "/api/admin/sales?id=2":    {Status: 200, Body: `{"order":2}`},
		base + "/api/redeem":              {Status: 200, Body: `{"ok":true}`},
	}}
	rw := NewRuleWorker(nil, &execplaybook.Env{Fetch: fetch})
	rw.SetEscalationRules(defaultRules(t))

	run, err := rw.Execute(context.Background(), "rule#1", 1, nil, ts, intent, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Playbook != "auth-idor-probe" {
		t.Fatalf("剧本解析错误: %q", run.Playbook)
	}
	if run.Writes.Facts == 0 {
		t.Fatalf("没有事实被写回: %+v", run.Writes)
	}
	if run.Writes.Findings != 0 {
		t.Error("确定性车道不应产出 finding")
	}
	if !run.Verdict.Escalate {
		t.Fatalf("发现未授权端点/共享密钥/IDOR/限流缺失却没升级: %+v", run.Verdict)
	}
	// 升级原因应落在车道 2 的某条新规则上。
	okRule := map[string]bool{"unauth-sensitive-endpoint": true, "shared-secret-header": true,
		"idor-candidate": true, "rate-limit-missing": true, "auth-surface-or-secret": true}
	if !okRule[run.Verdict.RuleID] {
		t.Errorf("升级规则 id 非预期: %q", run.Verdict.RuleID)
	}
	facts, _ := ts.ListByKind(db.KindFact, 20)
	joined := ""
	for _, f := range facts {
		joined += string(f.Payload) + "\n"
	}
	if !strings.Contains(joined, "未授权") {
		t.Errorf("未授权端点结论未入图:\n%s", joined)
	}
}

func TestResolvePlaybookClassForLane2(t *testing.T) {
	reg := execplaybook.LoadExec()
	cases := map[string]string{
		"测试登录认证绕过、越权/IDOR（钱包余额）、速率限制":            "auth-idor-probe",
		"打 /api/admin/* 管理接口，测 x-admin-secret 头": "auth-idor-probe",
		"发现真实源站 IP 并验证能否绕过 CF 直连源站（带 Host 头）":    "origin-ip-discovery",
		"路径发现与信息泄露排查(.git/robots/CORS)":          "path-config-disclosure",
		"用业务逻辑链条验证越权推理":                          "", // 纯业务逻辑越权仍留 AI，不被车道 2 误收
	}
	for summary, want := range cases {
		node := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":` + quote(summary) + `}`)}
		if got := ResolvePlaybookClass(reg, node); got != want {
			t.Errorf("ResolvePlaybookClass(%q) = %q, 期望 %q", summary, got, want)
		}
	}
}

func TestEscalationOnLane2Signals(t *testing.T) {
	rules := defaultRules(t)
	cases := []struct {
		name   string
		in     EscalationInput
		ruleID string
	}{
		{"源站暴露", EscalationInput{Signals: execplaybook.Signals{OriginExposed: true, Confidence: 0.9}, FactsWritten: 1}, "origin-ip-exposed"},
		{"静态共享密钥头", EscalationInput{Signals: execplaybook.Signals{SharedSecret: true, Confidence: 0.9}, FactsWritten: 1}, "shared-secret-header"},
		{"未授权敏感端点", EscalationInput{Signals: execplaybook.Signals{UnauthSensitive: true, Confidence: 0.9}, FactsWritten: 1}, "unauth-sensitive-endpoint"},
		{"IDOR 候选", EscalationInput{Signals: execplaybook.Signals{IDORCandidate: true, Confidence: 0.9}, FactsWritten: 1}, "idor-candidate"},
		{"限流缺失", EscalationInput{Signals: execplaybook.Signals{RateLimitMissing: true, Confidence: 0.9}, FactsWritten: 1}, "rate-limit-missing"},
	}
	for _, tc := range cases {
		v := rules.Evaluate(tc.in)
		if !v.Escalate || v.RuleID != tc.ruleID {
			t.Errorf("%s: 裁决 = %+v, 期望升级且规则 %q", tc.name, v, tc.ruleID)
		}
	}
	// 仅 Cloudflare 前置但未命中源站暴露：不该升级(前置本身不是漏洞)。
	if v := rules.Evaluate(EscalationInput{Signals: execplaybook.Signals{CloudflareFront: true, Confidence: 0.9}, FactsWritten: 1}); v.Escalate {
		t.Errorf("仅 CF 前置不应升级: %+v", v)
	}
}
