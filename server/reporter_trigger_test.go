package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 默认写报告触发器应当是「关」，只有用种子默认形态装出来的那一行才允许被一次性迁移关掉；
// 用户改过的配置必须原样保留（省 token 不能顺手改用户设置）。
func TestIsDefaultReporterAutoRun(t *testing.T) {
	base := func() *db.AgentTrigger {
		return &db.AgentTrigger{
			AgentKey:        "reporter",
			Enabled:         true,
			OnToolCall:      true,
			ToolNames:       []string{"report_finding"},
			ToolCallMessage: reporterToolCallMessage,
		}
	}

	if !isDefaultReporterAutoRun(base()) {
		t.Fatal("seeded shape must be recognised as the default auto-run trigger")
	}
	v1 := base()
	v1.ToolCallMessage = reporterToolCallMessageV1
	if !isDefaultReporterAutoRun(v1) {
		t.Fatal("pre-upgrade message is also a default shape")
	}

	cases := map[string]func(*db.AgentTrigger){
		"other tool":        func(t *db.AgentTrigger) { t.ToolNames = []string{"record_fact"} },
		"extra tool":        func(t *db.AgentTrigger) { t.ToolNames = []string{"report_finding", "record_fact"} },
		"not a tool call":   func(t *db.AgentTrigger) { t.OnToolCall = false; t.OnFinding = true },
		"customised msg":    func(t *db.AgentTrigger) { t.ToolCallMessage = "我们自己的报告话术" },
		"empty tool names":  func(t *db.AgentTrigger) { t.ToolNames = nil },
	}
	for name, mutate := range cases {
		tr := base()
		mutate(tr)
		if isDefaultReporterAutoRun(tr) {
			t.Errorf("%s: must NOT be treated as the default trigger", name)
		}
	}
	if isDefaultReporterAutoRun(nil) {
		t.Error("nil trigger must not match")
	}
}
