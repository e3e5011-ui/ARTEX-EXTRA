package server

import (
	"testing"
	"time"
)

func TestAgentTurnBudgetsWithoutDatabase(t *testing.T) {
	for _, server := range []*Server{{}, {m: &Manager{}}} {
		for key, want := range map[string]int{"worker": 60, "planner": 30, "mainagent": 0, "custom": 0} {
			if got := server.agentMaxTurns(key); got != want {
				t.Fatalf("%s fallback=%d, want=%d", key, got, want)
			}
		}
	}
}

func TestPlannerHeartbeatUsesNewDefaultAndStoredOverrides(t *testing.T) {
	for _, tc := range []struct{ stored, want int }{{0, 600}, {-1, 600}, {300, 600}, {600, 600}, {1800, 1800}, {3600, 3600}} {
		if got := plannerHeartbeatInterval(&Task{PlanHeartbeatSeconds: tc.stored}); got != time.Duration(tc.want)*time.Second {
			t.Fatalf("heartbeat(%d)=%v want=%ds", tc.stored, got, tc.want)
		}
	}
	var engine *Engine
	if retries, backoff := engine.modelErrorRetryPolicy(); retries != 1 || backoff != 3*time.Second {
		t.Fatalf("intent retry fallback=%d/%v, want 1/3s", retries, backoff)
	}
}
