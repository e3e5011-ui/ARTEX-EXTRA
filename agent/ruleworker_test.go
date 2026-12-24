package agent

// RuleWorker 的端到端测试：sqlite 图谱 + 内存 Fetcher，没有任何 LLM 客户端被构造。
// 断言的核心是"事实确实落进了探索图"与"升级裁决符合信号"。

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbooks/execplaybook"
	"github.com/Autumn-27/norma/harness"
	_ "modernc.org/sqlite"
)

func ruleFixture(t *testing.T) *db.DB {
	t.Helper()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "rule.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`
CREATE TABLE exploration_nodes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, exploration_id INTEGER, kind TEXT,
 payload TEXT, priority INTEGER, state TEXT, origin TEXT, owner TEXT,
 blocked_reason TEXT, delete_reason TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 locked BOOLEAN NOT NULL DEFAULT 0, content_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE exploration_anchors (node_id INTEGER, asset_id INTEGER, UNIQUE(node_id, asset_id));
CREATE TABLE exploration_edges (
 exploration_id INTEGER, src_id INTEGER, rel TEXT, dst_id INTEGER,
 UNIQUE(exploration_id, src_id, rel, dst_id));
CREATE TABLE tasks (id INTEGER PRIMARY KEY, exploration_id INTEGER,
 description TEXT, goal TEXT, status TEXT, deleted_at TIMESTAMP);
CREATE TABLE task_relations (task_id INTEGER, source_task_id INTEGER, created_at TIMESTAMP);
INSERT INTO tasks VALUES (1,10,'local','fixture','running',NULL);
`); err != nil {
		t.Fatal(err)
	}
	return &db.DB{DB: conn}
}

type stubFetcher struct {
	pages map[string]execplaybook.HTTPResponse
	calls int
}

func (s *stubFetcher) Fetch(_ context.Context, method, url string, _ map[string]string) execplaybook.HTTPResponse {
	s.calls++
	if resp, ok := s.pages[url]; ok {
		return resp
	}
	return execplaybook.HTTPResponse{Status: 404, Body: "nope"}
}

func TestRuleWorkerWritesFactsAndEscalatesWithoutAnyLLM(t *testing.T) {
	d := ruleFixture(t)
	ts := d.Exploration(10)
	base := "https://extra.example.test"
	intentID, err := ts.AddLaneIntent(map[string]any{
		"summary":  "[确定性侦察] 深度分析前端资产：抓取审计 app.js 梳理 API 端点",
		"base_url": base,
	}, 8, nil, "planner", db.LaneDeterministic, 0, "frontend-asset-audit")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("读取意图失败: %v", err)
	}
	fetch := &stubFetcher{pages: map[string]execplaybook.HTTPResponse{
		base: {Status: 200, Body: `<html><title>Extra</title><script src="/app.js"></script></html>`},
		base + "/app.js": {Status: 200, Body: `
const ADMIN_SECRET = "s3cr3t-admin-key-value";
fetch("/api/v1/wallet");
el.innerHTML = untrusted;
`},
	}}
	rw := NewRuleWorker(nil, &execplaybook.Env{Fetch: fetch})
	rw.SetEscalationRules(defaultRules(t))

	var activities int
	run, err := rw.Execute(context.Background(), "rule#1", 1, nil, ts, intent,
		func(db.Activity) { activities++ })
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if run.Playbook != "frontend-asset-audit" {
		t.Fatalf("剧本解析错误: %q", run.Playbook)
	}
	if run.Reason != harness.ReasonCompleted {
		t.Fatalf("终态 = %s, 期望 completed", run.Reason)
	}
	if run.Writes.Facts == 0 {
		t.Fatalf("没有事实被写回: %+v", run.Writes)
	}
	if run.Writes.Findings != 0 {
		t.Error("确定性车道不应产出 finding")
	}
	if !run.Verdict.Escalate || run.Verdict.RuleID == "" {
		t.Fatalf("发现硬编码密钥与 DOM sink 却没升级: %+v", run.Verdict)
	}
	if activities == 0 {
		t.Error("没有 activity 产生，UI 将看不到确定性执行过程")
	}
	if fetch.calls == 0 {
		t.Error("剧本一次请求都没发")
	}

	// 事实真的落进了图，并挂在这条意图下。
	facts, err := ts.ListByKind(db.KindFact, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != run.Writes.Facts {
		t.Fatalf("图中事实数 = %d, 写回计数 = %d", len(facts), run.Writes.Facts)
	}
	joined := ""
	for _, f := range facts {
		joined += string(f.Payload) + "\n"
	}
	if !strings.Contains(joined, "API 端点") {
		t.Errorf("端点结论未入图:\n%s", joined)
	}
	if strings.Contains(joined, "s3cr3t-admin-key-value") {
		t.Error("密钥明文入图，必须打码")
	}
	yielded, err := ts.FactsYielded(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(yielded) != len(facts) {
		t.Fatalf("事实未连到意图: yields=%v facts=%d", yielded, len(facts))
	}
}

func TestRuleWorkerEscalatesWhenItCannotResolvePlaybookOrTarget(t *testing.T) {
	d := ruleFixture(t)
	ts := d.Exploration(10)

	// (1) 意图内容与任何剧本都不匹配 → 不猜，直接请求升级。
	id, err := ts.AddLaneIntent(map[string]any{"summary": "和业务逻辑有关的越权推理", "base_url": "https://t.test"},
		5, nil, "planner", db.LaneDeterministic, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	intent, _ := ts.GetNode(id)
	rw := NewRuleWorker(nil, &execplaybook.Env{})
	rw.SetEscalationRules(defaultRules(t))
	run, err := rw.Execute(context.Background(), "rule#1", 1, nil, ts, intent, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !run.Verdict.Escalate || run.Verdict.RuleID != "no-playbook" {
		t.Fatalf("无匹配剧本应请求升级: %+v", run.Verdict)
	}
	if run.Reason != harness.ReasonMaxTurns {
		t.Errorf("终态 = %s, 期望 max_turns(引擎据此标 exhausted)", run.Reason)
	}
	if run.Writes.Total() != 0 {
		t.Error("未执行剧本却写回了内容")
	}

	// (2) 剧本能解析但没有目标 URL → 同样升级，而不是跑出假阴性。
	id2, err := ts.AddLaneIntent(map[string]any{"summary": "路径发现与信息泄露排查"},
		5, nil, "planner", db.LaneDeterministic, 0, "path-config-disclosure")
	if err != nil {
		t.Fatal(err)
	}
	intent2, _ := ts.GetNode(id2)
	run2, err := rw.Execute(context.Background(), "rule#1", 1, nil, ts, intent2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !run2.Verdict.Escalate || run2.Verdict.RuleID != "no-target" {
		t.Fatalf("无目标 URL 应请求升级: %+v", run2.Verdict)
	}
}

func TestResolvePlaybookClassFromIntentText(t *testing.T) {
	reg := execplaybook.LoadExec()
	cases := map[string]string{
		"深度分析前端资产/抓取审计 app.js i18n.js guard.js 梳理 API 端点":            "frontend-asset-audit",
		"路径发现与配置错误/信息泄露排查(.git/source maps/.env/robots/CORS/HTTP方法)": "path-config-disclosure",
		"CVE 匹配":                               "cve-fingerprint-match",
		"probe CORS policy and path discovery": "path-config-disclosure",
		"用业务逻辑链条验证越权":                          "",
	}
	for summary, want := range cases {
		node := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":` + quote(summary) + `}`)}
		if got := ResolvePlaybookClass(reg, node); got != want {
			t.Errorf("ResolvePlaybookClass(%q) = %q, 期望 %q", summary, got, want)
		}
	}
	// payload 里显式指定的剧本优先于关键词；指定一个不存在的剧本必须返回空(交回 AI)。
	explicit := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":"CVE 匹配","lane":"deterministic","playbook":"path-config-disclosure"}`)}
	if got := ResolvePlaybookClass(reg, explicit); got != "path-config-disclosure" {
		t.Errorf("显式 playbook 未优先: %q", got)
	}
	bogus := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":"CVE 匹配","playbook":"does-not-exist"}`)}
	if got := ResolvePlaybookClass(reg, bogus); got != "" {
		t.Errorf("不存在的剧本应返回空: %q", got)
	}
}

func TestSeedTemplateIntentsIsIdempotentAndCostsNoTokens(t *testing.T) {
	d := ruleFixture(t)
	ts := d.Exploration(10)
	base := "https://extra.example.test"
	ids, err := SeedTemplateIntents(ts, execplaybook.LoadExec(), base, []int64{2586, 2583}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != len(SeedPlaybookClasses) {
		t.Fatalf("播种 %d 条，期望 %d 条", len(ids), len(SeedPlaybookClasses))
	}
	for _, id := range ids {
		lane, err := ts.IntentLane(id)
		if err != nil {
			t.Fatal(err)
		}
		if lane.Lane != db.LaneDeterministic || lane.Playbook == "" {
			t.Fatalf("播种意图 #%d 车道不对: %+v", id, lane)
		}
		node, _ := ts.GetNode(id)
		if node.Origin != "planner" || node.State != "open" {
			t.Fatalf("播种意图 #%d 应为 planner 的 open 意图: %+v", id, node)
		}
		if !strings.Contains(string(node.Payload), base) {
			t.Fatalf("播种意图 #%d 未带目标: %s", id, node.Payload)
		}
	}
	// 再播一次：已存在的类别全部跳过，图不会被撑成两份。
	again, err := SeedTemplateIntents(ts, execplaybook.LoadExec(), base, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("重复播种新建了 %d 条意图", len(again))
	}
	if _, err := SeedTemplateIntents(ts, nil, "", nil, nil, 0); err == nil {
		t.Error("缺目标 URL 必须报错")
	}
}

// quote 是最小化的 JSON 字符串转义(测试夹具用)。
func quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}
