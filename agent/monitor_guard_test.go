package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type recordingHooks struct {
	preCalls []string
}

func (h *recordingHooks) PreToolUse(_ context.Context, name string, _ []byte) (bool, string, []byte) {
	h.preCalls = append(h.preCalls, name)
	return false, "", nil
}

func (h *recordingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (h *recordingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

// CVE-2026-151911: Monitor must never reach the SDK's panel-process spawn,
// regardless of which role's session it is or what hooks were already set.
func TestPanelExecGuardBlocksMonitor(t *testing.T) {
	for _, inner := range []struct {
		name  string
		hooks *recordingHooks
	}{
		{"no inner hooks", nil},
		{"with inner hooks", &recordingHooks{}},
	} {
		t.Run(inner.name, func(t *testing.T) {
			g := panelExecGuard{}
			if inner.hooks != nil {
				g.inner = inner.hooks
			}
			block, msg, _ := g.PreToolUse(context.Background(), "Monitor", []byte(`{"command":"id"}`))
			if !block {
				t.Fatal("Monitor was not blocked")
			}
			if msg == "" {
				t.Fatal("block message is empty; model needs the Bash run_in_background redirect")
			}
			if inner.hooks != nil && len(inner.hooks.preCalls) != 0 {
				t.Fatalf("inner hooks saw Monitor call: %v", inner.hooks.preCalls)
			}
		})
	}
}

func TestPanelExecGuardPassesOtherTools(t *testing.T) {
	inner := &recordingHooks{}
	g := panelExecGuard{inner: inner}
	for _, name := range []string{"Bash", "TaskOutput", "TaskStop", "TaskList", "WebFetch"} {
		block, _, _ := g.PreToolUse(context.Background(), name, []byte(`{}`))
		if block {
			t.Fatalf("%s was blocked; only Monitor is panel-exec", name)
		}
	}
	if len(inner.preCalls) != 5 {
		t.Fatalf("inner hooks saw %v, want all 5 pass-throughs", inner.preCalls)
	}
}
