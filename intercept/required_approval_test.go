package intercept

import (
	"context"
	"testing"
)

func TestRequiredApprovalCannotUseAllowRuleOrDisabledTool(t *testing.T) {
	for _, action := range []string{"allow", "deny", "ask"} {
		t.Run(action, func(t *testing.T) {
			rule := testRule("tool_name", "contains", "msf_execute")
			rule.Action = action
			rule.TimeoutAction = "allow"
			i := interceptorWith(rule)
			i.enabledTools = map[string]bool{}
			if err := i.RequireApproval(context.Background(), "msf_execute", []byte(`{"target":"198.51.100.10"}`)); err == nil {
				t.Fatal("manual approval unavailable but operation allowed")
			}
		})
	}
	var missing *Interceptor
	if missing.RequireApproval(context.Background(), "msf_execute", nil) == nil {
		t.Fatal("missing intercept allowed request")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if interceptorWith().RequireApproval(ctx, "msf_execute", nil) == nil {
		t.Fatal("cancelled request allowed")
	}
}
