package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"

	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	IntelligenceGuidance string
	CaseGuidance         string // independent of optional traffic binding

	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in base tools are kept as-is — never filtered (内置工具留代码层，不做可见性过滤).
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		out = historicalFindingCaseTools(out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	out, def.CaseGuidance = findingCaseWorkflow(agentKey, out)
	out, def.IntelligenceGuidance = intelligenceWorkflow(ctx, out)
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		def.FindingGuidance = ""
		def.CaseGuidance += historicalFindingReviewGuidance
	}
	deferLookupTools(agentKey, out, &def)
	for i, t := range out {
		out[i] = guardPanic(t)
	}
	return out, def, cleanup
}

// LookupToolsToDefer, when set by the server, names read-only lookup tools whose
// schema should be withheld from the model (only their names are advertised, and
// they stay callable through SearchExtraTools/ExecuteExtraTool). Only read-only
// tools belong here: a deferred write tool would add a discovery round-trip — and
// every extra turn costs a full context — which can cost more than the schema saves.
var LookupToolsToDefer func(agentKey string) []string

// deferNever lists tools that must always keep their schema. Deferring a hot write
// or reporting tool would add a discovery round-trip to every use, and one extra
// turn re-sends the whole context — the opposite of saving tokens.
var deferNever = map[string]bool{
	"report_finding": true, "insert_assets": true, "record_fact": true,
	"bind_finding_traffic": true, "update_finding_report": true, "get_finding_traffic": true,
	"Bash": true, "Read": true, "Write": true, "Edit": true, "MultiEdit": true,
	"Grep": true, "Glob": true, "LS": true, "SearchExtraTools": true, "ExecuteExtraTool": true,
}

// deferLookupTools moves the host-designated read-only lookups into the deferred
// set. Unknown names are ignored so a stale list can never advertise a tool the
// agent cannot call.
func deferLookupTools(agentKey string, tools []actool.CoreTool, def *DeferredInfo) {
	if LookupToolsToDefer == nil {
		return
	}
	want := LookupToolsToDefer(agentKey)
	if len(want) == 0 {
		return
	}
	have := make(map[string]bool, len(tools))
	for _, t := range tools {
		have[t.Name()] = true
	}
	seen := make(map[string]bool, len(def.Deferred))
	for _, n := range def.Deferred {
		seen[n] = true
	}
	for _, name := range want {
		if !have[name] || seen[name] || deferNever[name] {
			continue
		}
		seen[name] = true
		def.Deferred = append(def.Deferred, name)
		def.GlobalNames = append(def.GlobalNames, name)
		if def.Unlock != nil {
			def.Unlock.Add(name)
		}
	}
}

// Install the guarded handler before ToolResolve decorates it with DB defaults.
func guardedDefaultTools() []actool.CoreTool {
	tools := actool.DefaultTools()
	for i, t := range tools {
		if t.Name() == "Bash" {
			tools[i] = toolguard.NewBash()
		}
	}
	return tools
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
