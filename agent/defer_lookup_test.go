package agent

import (
	"context"
	"testing"
)

// 只读查找工具延迟加载：schema 不下发但名字要广播；写工具与报告工具必须保持常驻，
// 否则每次上报/写回都要多一轮发现，反而更贵。
func TestDeferLookupToolsOnlyDefersPresentReadOnlyTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	base := ts.WorkerTools()

	calls := 0
	LookupToolsToDefer = func(agentKey string) []string {
		calls++
		if agentKey != "worker" {
			t.Fatalf("agentKey = %q", agentKey)
		}
		return []string{"list_assets", "get_worker_trace", "node_detail", "not_a_real_tool", "report_finding"}
	}
	t.Cleanup(func() { LookupToolsToDefer = nil })

	_, def, cleanup := AugmentTools(context.Background(), "worker", base)
	defer cleanup()
	if calls != 1 {
		t.Fatalf("hook called %d times, want 1", calls)
	}

	deferred := map[string]bool{}
	for _, n := range def.Deferred {
		deferred[n] = true
	}
	for _, want := range []string{"list_assets", "get_worker_trace"} {
		if !deferred[want] {
			t.Errorf("%s should be deferred (schema withheld)", want)
		}
	}
	if deferred["not_a_real_tool"] {
		t.Error("a tool the agent does not have must never be advertised as deferred")
	}
	if deferred["report_finding"] {
		t.Error("report_finding must stay resident: deferring it adds a round-trip per finding")
	}
	advertised := map[string]bool{}
	for _, n := range def.GlobalNames {
		advertised[n] = true
	}
	if !advertised["list_assets"] {
		t.Error("deferred tool name must be advertised in the deferred block")
	}
}

func TestDeferLookupToolsNoopWhenHookUnset(t *testing.T) {
	LookupToolsToDefer = nil
	ts := NewToolSet(nil, "")
	_, def, cleanup := AugmentTools(context.Background(), "worker", ts.WorkerTools())
	defer cleanup()
	if len(def.Deferred) != 0 || len(def.GlobalNames) != 0 {
		t.Fatalf("no deferral expected without a hook, got deferred=%v global=%v", def.Deferred, def.GlobalNames)
	}
}
