package agent

// 升级门谓词表的单元测试：只对构造出来的信号求值，不碰数据库/模型/网络。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/playbooks/execplaybook"
)

func defaultRules(t *testing.T) *EscalationRules {
	t.Helper()
	set, err := ParseEscalationRules(execplaybook.DefaultEscalationRules())
	if err != nil {
		t.Fatalf("内嵌判据解析失败: %v", err)
	}
	if len(set.Issues) != 0 {
		t.Fatalf("内嵌判据有问题: %v", set.Issues)
	}
	if len(set.Rules) == 0 {
		t.Fatal("内嵌判据为空")
	}
	return set
}

func TestEscalationVerdictsOnCraftedSignals(t *testing.T) {
	rules := defaultRules(t)
	cases := []struct {
		name     string
		in       EscalationInput
		escalate bool
		ruleID   string
	}{
		{
			name:     "干净的枚举结果就地收口(0 token)",
			in:       EscalationInput{Signals: execplaybook.Signals{Confidence: 0.9, EndpointsFound: 12}, FactsWritten: 2, AssetsWritten: 12},
			escalate: false,
		},
		{
			name:     "什么都没探到也不升级",
			in:       EscalationInput{Signals: execplaybook.Signals{Confidence: 0.9}, Exhausted: true},
			escalate: false,
		},
		{
			name:     "带 PoC 的 CVE 必须交给 AI 实测",
			in:       EscalationInput{Signals: execplaybook.Signals{CVEWithPoC: true, Confidence: 0.9}, FactsWritten: 1},
			escalate: true, ruleID: "cve-with-poc",
		},
		{
			name:     "发现可注入面",
			in:       EscalationInput{Signals: execplaybook.Signals{InjectableSink: true, Confidence: 0.9}, FactsWritten: 1},
			escalate: true, ruleID: "injectable-sink",
		},
		{
			name:     "硬编码密钥(task 7 的 muse admin-secret 成链场景)",
			in:       EscalationInput{Signals: execplaybook.Signals{SecretsFound: 1, Confidence: 0.9}, FactsWritten: 1},
			escalate: true, ruleID: "auth-surface-or-secret",
		},
		{
			name:     "未知 banner(Nezha 面板这类自研服务)",
			in:       EscalationInput{Signals: execplaybook.Signals{UnknownBanner: true, Confidence: 0.9}, FactsWritten: 1},
			escalate: true, ruleID: "unknown-service-banner",
		},
		{
			name:     "工具结论互相矛盾(假阳性裁定)",
			in:       EscalationInput{Signals: execplaybook.Signals{ConflictingTools: true, Confidence: 0.9}, FactsWritten: 1},
			escalate: true, ruleID: "conflicting-tools",
		},
		{
			name:     "置信度落在边界带",
			in:       EscalationInput{Signals: execplaybook.Signals{Confidence: 0.5}, FactsWritten: 1},
			escalate: true, ruleID: "confidence-on-boundary",
		},
		{
			name:     "边界带但没有任何写回 → 不升级",
			in:       EscalationInput{Signals: execplaybook.Signals{Confidence: 0.5}},
			escalate: false,
		},
		{
			name:     "命中敏感路径",
			in:       EscalationInput{Signals: execplaybook.Signals{DisclosureHits: 2, Confidence: 0.9}, FactsWritten: 1},
			escalate: true, ruleID: "disclosure-hits",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rules.Evaluate(tc.in)
			if got.Escalate != tc.escalate {
				t.Fatalf("Escalate = %v, 期望 %v (裁决 %+v)", got.Escalate, tc.escalate, got)
			}
			if tc.ruleID != "" && got.RuleID != tc.ruleID {
				t.Fatalf("命中规则 = %q, 期望 %q", got.RuleID, tc.ruleID)
			}
			if got.Escalate && got.Reason == "" {
				t.Error("升级裁决必须带原因")
			}
		})
	}
}

func TestEscalationRulesAreOrderedAndExtensible(t *testing.T) {
	// 第一条命中的规则决定裁决：把 close 放在最前面即可把一类信号排除掉，
	// 不改一行 Go 代码。
	raw := []byte(`{"format_version":1,"rules":[
	 {"id":"ignore-sinks","when":[{"field":"injectable_sink","op":"is_true"}],"verdict":"close","reason":"本次演练忽略"},
	 {"id":"catch-all","when":[{"field":"facts_written","op":"gte","value":1}],"verdict":"escalate","reason":"兜底"}]}`)
	set, err := ParseEscalationRules(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := set.Evaluate(EscalationInput{Signals: execplaybook.Signals{InjectableSink: true}, FactsWritten: 3})
	if got.Escalate || got.RuleID != "ignore-sinks" {
		t.Fatalf("顺序优先级失效: %+v", got)
	}
	got = set.Evaluate(EscalationInput{FactsWritten: 1})
	if !got.Escalate || got.RuleID != "catch-all" {
		t.Fatalf("兜底规则未命中: %+v", got)
	}
}

func TestParseEscalationRulesDropsBrokenRules(t *testing.T) {
	raw := []byte(`{"format_version":1,"rules":[
	 {"id":"","when":[{"field":"a","op":"is_true"}]},
	 {"id":"no-conditions","when":[]},
	 {"id":"bad-op","when":[{"field":"a","op":"wat"}]},
	 {"id":"missing-value","when":[{"field":"secrets_found","op":"gte"}]},
	 {"id":"good","when":[{"field":"secrets_found","op":"gte","value":1}]}]}`)
	set, err := ParseEscalationRules(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) != 1 || set.Rules[0].ID != "good" {
		t.Fatalf("坏规则未被剔除: %+v", set.Rules)
	}
	if set.Rules[0].Verdict != "escalate" {
		t.Errorf("verdict 缺省应为 escalate，当前 %q", set.Rules[0].Verdict)
	}
	if len(set.Issues) != 4 {
		t.Errorf("issues = %v, 期望 4 条", set.Issues)
	}
	// 未知字段永不命中：写错字段名不该变成"永远升级"。
	unknown, err := ParseEscalationRules([]byte(`{"format_version":1,"rules":[{"id":"typo","when":[{"field":"scerets_found","op":"gte","value":1}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if unknown.Evaluate(EscalationInput{Signals: execplaybook.Signals{SecretsFound: 9}}).Escalate {
		t.Error("字段名写错却命中了规则")
	}
	if _, err := ParseEscalationRules([]byte(`{"format_version":9,"rules":[]}`)); err == nil {
		t.Error("不支持的 format_version 必须报错")
	}
}

func TestReloadEscalationRulesFallsBackToEmbedded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "escalation.json")
	if err := os.WriteFile(path, []byte("{ broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	set := ReloadEscalationRules(path)
	if len(set.Rules) == 0 {
		t.Fatal("写坏的规则文件应回落内嵌默认表，而不是让确定性车道失灵")
	}
	if len(set.Issues) == 0 {
		t.Error("回落应留下 issue")
	}
	if !set.Evaluate(EscalationInput{Signals: execplaybook.Signals{CVEWithPoC: true}}).Escalate {
		t.Error("回落后的默认表不生效")
	}
	// 外部文件可完整覆盖默认表。
	custom, _ := json.Marshal(map[string]any{"format_version": 1, "rules": []map[string]any{
		{"id": "only", "when": []map[string]any{{"field": "exhausted", "op": "is_true"}}, "verdict": "escalate", "reason": "x"},
	}})
	if err := os.WriteFile(path, custom, 0o644); err != nil {
		t.Fatal(err)
	}
	set = ReloadEscalationRules(path)
	if len(set.Rules) != 1 || set.Rules[0].ID != "only" {
		t.Fatalf("外部判据未生效: %+v", set.Rules)
	}
	if set.Evaluate(EscalationInput{Signals: execplaybook.Signals{CVEWithPoC: true}}).Escalate {
		t.Error("外部判据应完整替换默认表")
	}
	t.Cleanup(func() { ReloadEscalationRules("") })
}
