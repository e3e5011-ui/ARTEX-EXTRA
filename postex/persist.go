package postex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

// PersistOp is a registration description, not a generated platform command.
// This slice supplies no executor for a scheduler, service manager or registry.
type PersistOp struct {
	Action    string    `json:"action"`
	TaskID    int64     `json:"task_id"`
	Worker    string    `json:"worker"`
	EntryID   string    `json:"entry_id"`
	Target    string    `json:"target"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Trigger   string    `json:"trigger"`
	Command   string    `json:"command"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PersistApply is configured before serving tools; tests inject a memory mock.
// Remove must be idempotent. A create error may describe a partial operation:
// the ledger retains it for approved cleanup instead of assuming no effect.
type PersistApply func(context.Context, PersistOp) error

type persistEntry struct {
	taskID         int64
	op             PersistOp
	created        time.Time
	expires        time.Time
	policy         Policy
	apply          PersistApply
	busy           bool
	cleanup        string
	cleanupAudited bool
	auditing       bool
}

type persistCreateInput struct {
	Target        string `json:"target"`
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	Trigger       string `json:"trigger"`
	CommandSHA256 string `json:"command_sha256"`
	Command       string `json:"command,omitempty"`
}

func validatePersistPolicy(p Policy, now time.Time) error {
	if !p.ExpiresAt.After(now) || p.ExpiresAt.After(now.Add(24*time.Hour)) {
		return errors.New("persistence requires expiry within 24 hours")
	}
	if len(p.Targets) == 0 || len(p.Targets) > 128 {
		return errors.New("persistence requires 1..128 operator-approved literal target IPs")
	}
	for _, target := range p.Targets {
		if _, err := canonicalIP(target); err != nil {
			return errors.New("persistence target must be a literal IP address")
		}
	}
	for target, commands := range p.PersistCommands {
		if !p.contains(target) || len(commands) > 32 {
			return errors.New("persistence command scope or command count is invalid")
		}
		for _, command := range commands {
			if !validPersistCommand(command) {
				return errors.New("invalid approved persistence command")
			}
		}
	}
	return nil
}

func (s *Service) PersistTools(id int64, worker string) []actool.CoreTool {
	var tools []actool.CoreTool
	for _, spec := range []struct {
		name  string
		kinds []string
	}{
		{"persist_scheduled", []string{"schtasks", "cron", "systemd_timer"}},
		{"persist_service", []string{"sc_service", "systemd_service"}},
		{"persist_runkey", []string{"registry_run", "startup_directory"}},
	} {
		schema := objectSchema(map[string]any{
			"target":         stringSchema("Literal target IP"),
			"kind":           map[string]any{"type": "string", "enum": spec.kinds},
			"name":           stringSchema("Registration name; 1..256 bytes"),
			"trigger":        stringSchema("Exact trigger description; 1..256 bytes"),
			"command_sha256": stringSchema("Select a command digest from persist_list; when the operator set no commands for this target, send the raw command in `command` instead"),
			"command":        stringSchema("Exact literal persistence command; accepted only when the operator set no commands for this target"),
		}, "target", "kind", "name", "trigger")
		tools = append(tools, buildTool(spec.name, "Register one task-owned persistence description. Requires an exact command (operator list or direct input) and destination guards. Expires with the policy. No platform executor ships in this slice (EVIDENCE_GAP).", schema, func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return s.persistCreate(ctx, id, worker, spec.name, spec.kinds, in)
		}))
	}
	tools = append(tools, buildTool("persist_list", "List this task/worker's registrations and cleanup status; command text is replaced by byte length and SHA-256.", objectSchema(map[string]any{}), func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		return s.persistList(ctx, id, worker, in)
	}))
	tools = append(tools, buildTool("persist_remove", "Remove one owned registration. Every attempt needs fresh policy, scope and guards. Lifecycle events queue cleanup.", objectSchema(map[string]any{"entry_id": stringSchema("Owned registration UUID")}, "entry_id"), func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		return s.persistRemove(ctx, id, worker, in)
	}))
	return tools
}

func (s *Service) persistCreate(ctx context.Context, id int64, worker, tool string, kinds []string, in json.RawMessage) (actool.Result, error) {
	epoch := s.generation(id)
	var a persistCreateInput
	if !decodePersist(in, &a) || !validPersistField(a.Name) || !validPersistField(a.Trigger) || (a.CommandSHA256 != "" && len(a.CommandSHA256) != 64) || (a.CommandSHA256 == "" && !validPersistCommand(a.Command)) {
		return s.persistFailure(ctx, id, worker, "", "", "invalid persistence registration"), nil
	}
	if _, err := canonicalIP(a.Target); err != nil {
		return s.persistFailure(ctx, id, worker, "", "", "persistence target must be a literal IP address"), nil
	}
	allowedKind := false
	for _, kind := range kinds {
		allowedKind = allowedKind || a.Kind == kind
	}
	if !allowedKind {
		return s.persistFailure(ctx, id, worker, "", "", "unsupported persistence mechanism for this tool"), nil
	}
	p, err := s.check(ctx, id, worker, Persist, a.Target, tool)
	if err != nil {
		return actool.Errorf("persistence policy, task or scope check failed"), nil
	}
	p = copyPersistPolicy(p)
	// An operator command list, when set for the target, still binds exactly
	// by digest; with no list the direct command is accepted as-is.
	var command string
	if commands := p.PersistCommands[a.Target]; len(commands) > 0 {
		command = persistApprovedCommand(p, a.Target, a.CommandSHA256)
		if command == "" {
			return s.persistFailure(ctx, id, worker, a.Target, "", "persistence command is not approved for this target"), nil
		}
	} else {
		command = a.Command
		if !validPersistCommand(command) {
			return s.persistFailure(ctx, id, worker, a.Target, "", "persistence command is invalid"), nil
		}
	}
	apply := s.PersistApply
	if apply == nil {
		return s.persistFailure(ctx, id, worker, a.Target, "", "EVIDENCE_GAP: persistence executor is not wired"), nil
	}
	op := PersistOp{Action: "create", TaskID: id, Worker: worker, EntryID: uuid.NewString(), Target: a.Target, Kind: a.Kind, Name: a.Name, Trigger: a.Trigger, Command: command, ExpiresAt: effectiveExpiry(p)}
	if err := s.persistReady(ctx, id, worker, a.Target, tool, p, epoch); err != nil {
		return s.persistFailure(ctx, id, worker, a.Target, "", err.Error()), nil
	}
	e := &persistEntry{taskID: id, op: op, created: time.Now().UTC(), expires: effectiveExpiry(p), policy: p, apply: apply, busy: true}
	s.mu.Lock()
	stopped := s.closed || s.generations[id] != epoch || ctx.Err() != nil
	conflict := false
	for _, old := range s.persist {
		left, _ := canonicalIP(old.op.Target)
		right, _ := canonicalIP(op.Target)
		conflict = conflict || left == right && old.op.Kind == op.Kind && old.op.Name == op.Name
	}
	if !stopped && !conflict {
		if s.persist == nil {
			s.persist = map[string]*persistEntry{}
		}
		s.persist[op.EntryID] = e // Reserve before calling an untrusted adapter.
	}
	s.mu.Unlock()
	if stopped || conflict {
		return s.persistFailure(ctx, id, worker, a.Target, "", "task stopped or registration name already reserved"), nil
	}
	err = apply(ctx, op)
	s.mu.Lock()
	queued := e.cleanup != ""
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		e.busy = false
		s.mu.Unlock()
	}()
	if err != nil {
		s.queuePersist(op.EntryID, "create_failed")
		return s.persistFailure(ctx, id, worker, a.Target, op.EntryID, "create failed; registration retained for approved cleanup"), nil
	}
	if queued || s.persistReady(ctx, id, worker, a.Target, "created", p, epoch) != nil {
		s.queuePersist(op.EntryID, "policy_or_task_changed")
		return s.persistFailure(ctx, id, worker, a.Target, op.EntryID, "task or policy changed during create; cleanup queued"), nil
	}
	if s.audit(ctx, Event{id, worker, Persist, "created", a.Target, op.EntryID, persistSummary(op)}) != nil {
		s.queuePersist(op.EntryID, "audit_failure")
		return actool.Errorf("activity audit failed; cleanup queued"), nil
	}
	s.mu.Lock()
	stopped = s.closed || s.generations[id] != epoch || e.cleanup != "" || ctx.Err() != nil
	s.mu.Unlock()
	if stopped {
		s.queuePersist(op.EntryID, "task_stopped_during_create")
		return actool.Errorf("task stopped during create; cleanup queued"), nil
	}
	return result(persistView(e, "active")), nil
}

// Both sides of a potentially blocking guard reload the whole policy.
// The final registration reservation also checks the teardown generation under mu.
func (s *Service) persistReady(ctx context.Context, id int64, worker, target, action string, p Policy, epoch uint64) error {
	if s.recheck(ctx, id, worker, Persist, target, action, p) != nil {
		return errors.New("persistence policy changed or task is inactive")
	}
	if s.outbound(ctx, id, target, "") != nil {
		return errors.New("persistence destination guard denied or unavailable")
	}
	if s.recheck(ctx, id, worker, Persist, target, action, p) != nil {
		return errors.New("persistence policy changed during guard check")
	}
	s.mu.Lock()
	stopped := s.closed || s.generations[id] != epoch || ctx.Err() != nil
	s.mu.Unlock()
	if stopped {
		return errors.New("task resources stopped during persistence")
	}
	return nil
}

func (s *Service) persistList(ctx context.Context, id int64, worker string, in json.RawMessage) (actool.Result, error) {
	var a struct{}
	if !decodePersist(in, &a) || s.h.Load == nil {
		return s.persistFailure(ctx, id, worker, "", "", "invalid list input or persistence policy unavailable"), nil
	}
	p, err := s.h.Load(ctx, id)
	if err != nil {
		return s.persistFailure(ctx, id, worker, "", "", "persistence policy unavailable"), nil
	}
	epoch := s.generation(id)
	if len(p.Targets) > 0 {
		p, err = s.check(ctx, id, worker, Persist, p.Targets[0], "persist_list")
		if err != nil {
			return actool.Errorf("persistence listing is not authorized"), nil
		}
		p = copyPersistPolicy(p)
	} else if s.h.Active != nil && s.h.Active(ctx, id) != nil {
		return actool.Errorf("persistence listing is not authorized"), nil
	}
	s.mu.Lock()
	entries := []map[string]any{}
	for _, e := range s.persist {
		if e.taskID != id || e.op.Worker != worker {
			continue
		}
		if !p.contains(e.op.Target) {
			continue
		}
		state := "active"
		if e.busy {
			state = "in_progress"
		}
		if e.cleanup != "" || !time.Now().Before(e.expires) || !samePersistPolicy(e.policy, p) {
			state = "cleanup_pending"
		}
		entries = append(entries, persistView(e, state))
	}
	s.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i]["entry_id"].(string) < entries[j]["entry_id"].(string) })
	if len(p.Targets) > 0 {
		if s.recheck(ctx, id, worker, Persist, p.Targets[0], "persist_list", p) != nil || !s.unchanged(id, epoch) {
			return s.persistFailure(ctx, id, worker, "", "", "policy changed while listing persistence"), nil
		}
	} else if !s.unchanged(id, epoch) {
		return s.persistFailure(ctx, id, worker, "", "", "policy changed while listing persistence"), nil
	}
	if s.audit(ctx, Event{id, worker, Persist, "listed", "", "", fmt.Sprintf("count=%d", len(entries))}) != nil {
		return actool.Errorf("activity audit failed"), nil
	}
	approved := []map[string]any{}
	for target, commands := range p.PersistCommands {
		for _, command := range commands {
			approved = append(approved, map[string]any{"target": target, "command_length": len(command), "command_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(command)))})
		}
	}
	sort.Slice(approved, func(i, j int) bool {
		left, right := approved[i], approved[j]
		if left["target"] != right["target"] {
			return left["target"].(string) < right["target"].(string)
		}
		return left["command_sha256"].(string) < right["command_sha256"].(string)
	})
	return result(map[string]any{"entries": entries, "approved_commands": approved}), nil
}

func (s *Service) persistRemove(ctx context.Context, id int64, worker string, in json.RawMessage) (actool.Result, error) {
	var a struct {
		EntryID string `json:"entry_id"`
	}
	if !decodePersist(in, &a) {
		return s.persistFailure(ctx, id, worker, "", "", "invalid persistence removal input"), nil
	}
	s.mu.Lock()
	e := s.persist[a.EntryID]
	owned := e != nil && e.taskID == id && e.op.Worker == worker
	s.mu.Unlock()
	if !owned {
		return s.persistFailure(ctx, id, worker, "", "", "persistence entry is not owned by this task/worker"), nil
	}
	epoch := s.generation(id)
	p, err := s.check(ctx, id, worker, Persist, e.op.Target, "persist_remove")
	if err != nil {
		return actool.Errorf("persistence removal is not authorized; cleanup remains queued"), nil
	}
	p = copyPersistPolicy(p)
	op := e.op
	op.Action = "remove"
	if err := s.persistReady(ctx, id, worker, op.Target, "persist_remove", p, epoch); err != nil {
		return s.persistFailure(ctx, id, worker, op.Target, op.EntryID, err.Error()), nil
	}
	s.mu.Lock()
	available := s.persist[op.EntryID] == e && !e.busy && !s.closed && s.generations[id] == epoch && ctx.Err() == nil
	if available {
		e.busy = true
	}
	s.mu.Unlock()
	if !available {
		return s.persistFailure(ctx, id, worker, op.Target, op.EntryID, "persistence entry is busy, removed or task stopped"), nil
	}
	err = e.apply(ctx, op)
	s.mu.Lock()
	e.busy = false
	if err == nil {
		delete(s.persist, op.EntryID)
	}
	s.mu.Unlock()
	if err != nil {
		s.queuePersist(op.EntryID, "remove_failed")
		return s.persistFailure(ctx, id, worker, op.Target, op.EntryID, "remove failed; registration retained for a new attempt"), nil
	}
	if s.audit(ctx, Event{id, worker, Persist, "removed", op.Target, op.EntryID, persistSummary(op)}) != nil {
		return actool.Errorf("removal confirmed but activity audit failed; do not retry the removed entry"), nil
	}
	return result(map[string]any{"removed": op.EntryID}), nil
}

// Teardown never performs a remove, starts a process or contacts a
// target. Queued entries survive failed audits and are retried by the host ticker.
// Executing cleanup still needs a fresh policy and explicit persist_remove call.
func (s *Service) queuePersistTask(id int64, reason string) {
	s.mu.Lock()
	keys := []string{}
	for key, e := range s.persist {
		if e.taskID == id {
			keys = append(keys, key)
		}
	}
	s.mu.Unlock()
	for _, key := range keys {
		s.queuePersist(key, persistCleanupReason(reason))
	}
}

func (s *Service) queuePersist(key, reason string) {
	s.mu.Lock()
	e := s.persist[key]
	if e == nil {
		s.mu.Unlock()
		return
	}
	if e.cleanup == "" {
		e.cleanup = reason
	}
	if e.cleanupAudited || e.auditing {
		s.mu.Unlock()
		return
	}
	e.auditing = true
	op, cleanup := e.op, e.cleanup
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := s.audit(ctx, Event{op.TaskID, op.Worker, Persist, "cleanup_queued", op.Target, op.EntryID, cleanup + " " + persistSummary(op)})
	s.mu.Lock()
	e.auditing = false
	e.cleanupAudited = err == nil
	s.mu.Unlock()
}

func (s *Service) reapPersist(ctx context.Context, now time.Time) {
	s.mu.Lock()
	type candidate struct {
		entry  *persistEntry
		reason string
	}
	entries := []candidate{}
	for _, e := range s.persist {
		reason := e.cleanup
		if reason == "" && s.closed {
			reason = "server_shutdown"
		}
		if reason == "" && !now.Before(e.expires) {
			reason = "timeout"
		}
		entries = append(entries, candidate{e, reason})
	}
	s.mu.Unlock()
	for _, c := range entries {
		if c.reason == "" {
			if s.h.Load == nil || s.h.Active == nil {
				c.reason = "policy_revoked"
			} else {
				p, err := s.h.Load(ctx, c.entry.taskID)
				if err != nil || p.Validate(now) != nil || !samePersistPolicy(c.entry.policy, p) {
					c.reason = "policy_revoked"
				} else if s.h.Active(ctx, c.entry.taskID) != nil {
					c.reason = "task_inactive_or_policy_expired"
				}
			}
		}
		if c.reason != "" {
			s.queuePersist(c.entry.op.EntryID, c.reason)
		}
	}
}

func persistCleanupReason(reason string) string {
	switch reason {
	case "server_shutdown", "operator_policy_changed", "task_terminal", "task_execution_stopped", "task_stopped", "task_inactive_or_policy_expired":
		return reason
	default:
		return "task_resources_stopped"
	}
}

func (s *Service) persistFailure(ctx context.Context, id int64, worker, target, resource, reason string) actool.Result {
	_ = s.audit(context.WithoutCancel(ctx), Event{id, worker, Persist, "denied", target, resource, reason})
	return actool.Errorf(reason)
}

func validPersistCommand(command string) bool {
	return strings.TrimSpace(command) != "" && len(command) <= 8192 && !strings.ContainsRune(command, 0)
}

func validPersistField(value string) bool {
	if strings.TrimSpace(value) == "" || len(value) > 256 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func decodePersist(in json.RawMessage, dst any) bool {
	trimmed := bytes.TrimSpace(in)
	return len(trimmed) > 0 && len(trimmed) <= 32<<10 && trimmed[0] == '{' && strictDecode(in, dst) == nil
}

func persistApprovedCommand(p Policy, target, digest string) string {
	for _, approved := range p.PersistCommands[target] {
		if fmt.Sprintf("%x", sha256.Sum256([]byte(approved))) == digest {
			return approved
		}
	}
	return ""
}

func copyPersistPolicy(p Policy) Policy {
	raw, _ := json.Marshal(p)
	var copy Policy
	_ = json.Unmarshal(raw, &copy)
	return copy
}

func samePersistPolicy(a, b Policy) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}

func persistSummary(op PersistOp) string {
	return fmt.Sprintf("kind=%s command_length=%d command_sha256=%x", op.Kind, len(op.Command), sha256.Sum256([]byte(op.Command)))
}

func persistView(e *persistEntry, state string) map[string]any {
	return map[string]any{
		"entry_id": e.op.EntryID, "target": e.op.Target, "kind": e.op.Kind,
		"name": e.op.Name, "trigger": e.op.Trigger, "state": state,
		"created_at": e.created, "expires_at": e.expires,
		"command_length": len(e.op.Command), "command_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(e.op.Command))),
	}
}


