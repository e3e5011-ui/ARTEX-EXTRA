package intercept

import (
	"context"
	"errors"
)

// RequireApproval is the fail-closed entry for opt-in post-access tools. It
// evaluates the existing rules even if a tool has been removed from the normal
// intercept-enabled list. A deny still wins; an allow does not substitute for
// explicit human approval. Timeout never grants permission on this path.
func (i *Interceptor) RequireApproval(ctx context.Context, tool string, input []byte) error {
	if i == nil || ctx.Err() != nil {
		return errors.New("intercept approval unavailable or cancelled")
	}
	if _, err := i.rules(); err != nil {
		return errors.New("intercept rules unavailable")
	}
	ctx = WithCall(ctx, tool, input)
	dec, matched := i.Match(tool, input)
	if matched && dec.Action == "deny" {
		if i.db != nil {
			i.Log(ctx, ConvIDFromContext(ctx), dec, tool, input, "denied")
		}
		return errors.New("operation denied by ARTEX intercept rules")
	}
	if i.db == nil {
		return errors.New("intercept approval database unavailable")
	}
	dec.Action = "ask"
	dec.Message = "后利用能力需要操作员逐次明确审批（超时拒绝）"
	dec.TimeoutEnabled, dec.TimeoutSeconds, dec.TimeoutAction = true, 300, "deny"
	if !i.HandleAsk(ctx, ConvIDFromContext(ctx), dec, tool, input) {
		return errors.New("operator denied or approval expired")
	}
	return nil
}
