package agent

import (
	"context"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// panelExecGuard blocks SDK tools that execute shell commands in the panel
// process instead of the per-task sandbox.
//
// Norma injects Monitor (with TaskOutput/TaskStop/TaskList) into every
// session that does not set DisableBackgroundTasks. Unlike Bash — which
// toolguard routes into the task sandbox, including its background mode —
// Monitor spawns its command directly in the panel container. A scanned
// website that prompt-injects the agent (CVE-2026-151911) could therefore
// run commands as the panel user, read other tasks' transcripts, and plant
// persistent hooks, even with sandboxing enabled. This was the incomplete
// part of the upstream 0.7.1 fix, closed in 0.7.2 by wrapping Monitor;
// here Monitor is denied outright and the model is pointed at the
// sandbox-routed equivalent, Bash with run_in_background.
//
// The guard wraps whatever hooks the session already has and is installed
// in newAgentSession, the single construction point for worker, planner,
// mainagent, and chat sessions, so no role can reach Monitor. TaskOutput,
// TaskStop, and TaskList stay available: they only inspect or stop tasks
// the agent itself started through Bash.
type panelExecGuard struct {
	inner harness.HookRunner
}

const monitorBlockMessage = "Monitor is disabled: it would run the command in the ARTEX panel container, outside the task sandbox. " +
	"Use Bash with run_in_background=true instead — it runs inside the task sandbox — then read its output with TaskOutput and stop it with TaskStop."

func (g panelExecGuard) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if name == "Monitor" {
		return true, monitorBlockMessage, nil
	}
	if g.inner != nil {
		return g.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (g panelExecGuard) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if g.inner != nil {
		g.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (g panelExecGuard) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if g.inner != nil {
		return g.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
