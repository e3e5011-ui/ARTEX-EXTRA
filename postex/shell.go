package postex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

type ShellFactory func() []actool.CoreTool

// This tail heuristic is not proof of command completion. A program-specific
// expression can override it; the SDK still supplies quiet/deadline fallback.
const defaultPrompt = `(?m)(?:^|[\r\n])[^\r\n]{0,160}(?:[$#>] |[Pp]assword: ?)$`

type shellSession struct {
	taskID                    int64
	worker, target, backendID string
	tc                        *actool.ToolContext
	tools                     map[string]actool.CoreTool
	expires                   time.Time
	release                   func()
	io                        sync.Mutex
	revision                  uint64 // protected by Service.mu; generic input invalidates observations
}

type shellTool struct {
	actool.CoreTool
	s      *Service
	id     int64
	worker string
	schema map[string]any
}

func (t *shellTool) InputSchema() map[string]any { return t.schema }
func (t *shellTool) Description() string {
	return t.CoreTool.Description() + " Exact target scope and session ownership are mandatory. Sessions expire automatically."
}

func (s *Service) ShellSessionTools(id int64, worker string) []actool.CoreTool {
	if s.ShellTools == nil {
		return nil
	}
	var out []actool.CoreTool
	for _, tool := range s.ShellTools() {
		schema := map[string]any{}
		b, _ := json.Marshal(tool.InputSchema())
		_ = json.Unmarshal(b, &schema)
		if tool.Name() == "shell_open" {
			props, _ := schema["properties"].(map[string]any)
			if props == nil {
				props = map[string]any{}
				schema["properties"] = props
			}
			props["target"] = map[string]any{"type": "string", "description": "Literal target IP"}
			schema["required"] = []string{"target", "command"}
		}
		out = append(out, &shellTool{tool, s, id, worker, schema})
	}
	return out
}

func (t *shellTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil || in == nil {
		return actool.Errorf("invalid shell input"), nil
	}
	var target, command, sessionID, prompt string
	_ = json.Unmarshal(in["target"], &target)
	_ = json.Unmarshal(in["command"], &command)
	_ = json.Unmarshal(in["session_id"], &sessionID)
	_ = json.Unmarshal(in["prompt_regex"], &prompt)
	if prompt != "" {
		if len(prompt) > 1024 {
			return actool.Errorf("prompt_regex too long"), nil
		}
		if _, err := regexp.Compile(prompt); err != nil {
			return actool.Errorf("invalid prompt_regex"), nil
		}
	}
	s := t.s
	epoch := s.generation(t.id)
	if t.Name() == "shell_list" {
		s.mu.Lock()
		var entries []map[string]any
		for id, v := range s.sessions {
			if v.taskID == t.id && v.worker == t.worker {
				entries = append(entries, map[string]any{"session_id": id, "target": v.target, "expires_at": v.expires})
			}
		}
		s.mu.Unlock()
		// Listing needs no target: sessions are already scoped to this
		// task/worker. When the operator set a target list, check against it.
		if s.h.Load == nil {
			return actool.Errorf("shell policy unavailable"), nil
		}
		p, err := s.h.Load(ctx, t.id)
		if err != nil {
			return actool.Errorf("shell policy unavailable"), nil
		}
		if len(p.Targets) > 0 {
			if _, err := s.check(ctx, t.id, t.worker, Shell, p.Targets[0], t.Name()); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		return result(map[string]any{"sessions": entries}), nil
	}
	var sess *shellSession
	if t.Name() != "shell_open" {
		s.mu.Lock()
		sess = s.sessions[sessionID]
		s.mu.Unlock()
		if sess == nil || sess.taskID != t.id || sess.worker != t.worker {
			_ = s.audit(ctx, Event{t.id, t.worker, Shell, "denied", "", sessionID, "session ownership mismatch"})
			return actool.Errorf("session is not owned by this task/worker"), nil
		}
		target = sess.target
		if !time.Now().Before(sess.expires) {
			s.closeShell(sessionID, "timeout")
			return actool.Errorf("session expired"), nil
		}
		if t.Name() == "shell_send" || t.Name() == "shell_read" {
			if !sess.io.TryLock() {
				return actool.Errorf("session has an operation in progress"), nil
			}
			defer sess.io.Unlock()
		}
	}
	p, err := s.check(ctx, t.id, t.worker, Shell, target, t.Name())
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if t.Name() == "shell_open" {
		// An operator opening-command list, when set for the target, still
		// binds exactly; with no list any command may open the session.
		if commands := p.ShellCommands[target]; len(commands) > 0 {
			allowed := false
			for _, c := range commands {
				if c == command {
					allowed = true
				}
			}
			if !allowed {
				return actool.Errorf("opening command is not approved for this target"), nil
			}
		}
		if tc == nil {
			return actool.Errorf("shell tool context required"), nil
		}
	}
	// Re-read the policy before running: it may have changed meanwhile.
	if err := s.recheck(ctx, t.id, t.worker, Shell, target, t.Name(), p); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if !s.unchanged(t.id, epoch) {
		return actool.Errorf("task resources were stopped"), nil
	}
	if err := s.outbound(ctx, t.id, target, ""); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	delete(in, "target")
	if t.Name() == "shell_open" && prompt == "" {
		in["prompt_regex"], _ = json.Marshal(defaultPrompt)
	}
	backend := t.CoreTool
	if sess != nil {
		in["session_id"], _ = json.Marshal(sess.backendID)
		tc = sess.tc
		backend = sess.tools[t.Name()]
	}
	var release func()
	if t.Name() == "shell_open" && s.ShellContext != nil {
		tc, release, err = s.ShellContext(tc)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	raw, _ := json.Marshal(in)
	if sess != nil && t.Name() == "shell_send" {
		s.invalidatePrivEscSession(sessionID)
	}
	if sess != nil && t.Name() == "shell_close" {
		s.cancelPrivEscSession(sessionID, "operator_close")
	}
	res, err := backend.Call(ctx, raw, tc)
	if err != nil || res.IsError {
		if release != nil {
			release()
		}
		return res, err
	}
	if t.Name() == "shell_open" {
		var value map[string]any
		if json.Unmarshal([]byte(res.Flatten()), &value) != nil {
			if release != nil {
				release()
			}
			return actool.Errorf("EVIDENCE_GAP: unrecognized SDK shell response"), nil
		}
		backendID, _ := value["session_id"].(string)
		if backendID == "" {
			if release != nil {
				release()
			}
			return actool.Errorf("SDK did not return a session_id"), nil
		}
		ttl := p.SessionSeconds
		if ttl == 0 {
			ttl = 900
		}
		expires := time.Now().Add(time.Duration(ttl) * time.Second)
		if expires.After(effectiveExpiry(p)) {
			expires = effectiveExpiry(p)
		}
		tools := map[string]actool.CoreTool{}
		for _, tool := range s.ShellTools() {
			tools[tool.Name()] = tool
		}
		sess = &shellSession{taskID: t.id, worker: t.worker, target: target, backendID: backendID, tc: tc, tools: tools, expires: expires, release: release}
		sessionID = uuid.NewString()
		s.mu.Lock()
		s.sessions[sessionID] = sess
		s.mu.Unlock()
		if err := s.audit(ctx, Event{t.id, t.worker, Shell, "opened", target, sessionID, ""}); err != nil {
			s.closeShell(sessionID, "audit_failure")
			return actool.Errorf("activity audit failed"), nil
		}
		// Cancellation or task teardown racing the SDK's open cannot leak a session.
		if err := s.recheck(ctx, t.id, t.worker, Shell, target, "opened", p); err != nil {
			s.closeShell(sessionID, "policy_or_task_changed")
			return actool.Errorf(err.Error()), nil
		}
		value["session_id"] = sessionID
		if !s.unchanged(t.id, epoch) {
			s.closeShell(sessionID, "task_stopped_during_open")
			return actool.Errorf("task resources were stopped during shell open"), nil
		}
		value["expires_at"] = expires
		return result(value), nil
	}
	if t.Name() == "shell_close" {
		s.mu.Lock()
		delete(s.sessions, sessionID)
		s.mu.Unlock()
		s.cancelPrivEscSession(sessionID, "operator_close")
		if sess.release != nil {
			sess.release()
		}
		_ = s.audit(ctx, Event{t.id, t.worker, Shell, "closed", target, sessionID, "operator_close"})
		return result(map[string]any{"closed": sessionID}), nil
	}
	_ = s.audit(ctx, Event{t.id, t.worker, Shell, t.Name() + "_completed", target, sessionID, ""})
	var value map[string]any
	if json.Unmarshal([]byte(res.Flatten()), &value) == nil {
		if running, ok := value["running"].(bool); ok && !running {
			_ = s.audit(ctx, Event{t.id, t.worker, Shell, "exited", target, sessionID, "SDK reported running=false"})
		}
		if _, ok := value["session_id"]; ok {
			value["session_id"] = sessionID
			return result(value), nil
		}
	}
	return res, nil
}

func (s *Service) closeShell(id, reason string) {
	s.mu.Lock()
	sess := s.sessions[id]
	delete(s.sessions, id)
	s.mu.Unlock()
	s.cancelPrivEscSession(id, reason)
	if sess == nil {
		return
	}
	raw, _ := json.Marshal(map[string]string{"session_id": sess.backendID})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := errors.New("shell_close adapter unavailable")
	if tool := sess.tools["shell_close"]; tool != nil {
		res, callErr := tool.Call(ctx, raw, sess.tc)
		err = callErr
		if res.IsError {
			err = fmt.Errorf("SDK shell_close failed")
		}
	}
	if err != nil {
		reason += ": " + err.Error()
	}
	if sess.release != nil {
		sess.release()
	}
	action := "closed"
	if err != nil {
		action = "close_failed"
	}
	_ = s.audit(ctx, Event{sess.taskID, sess.worker, Shell, action, sess.target, id, reason})
}

func result(v any) actool.Result {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error())
	}
	return actool.Text(string(b))
}
