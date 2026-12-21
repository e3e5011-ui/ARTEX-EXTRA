package postex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

// PrivEscFact is host-generated evidence, not an agent-supplied conclusion.
// Enumeration is observed, never a confirmed escalation or a finding. Only a
// parsed before/after privilege transition can produce state=confirmed.
type PrivEscFact struct {
	TaskID           int64             `json:"task_id"`
	Worker           string            `json:"worker"`
	Target           string            `json:"target"`
	SessionID        string            `json:"session_id"`
	Action           string            `json:"action"`
	Probe            string            `json:"probe"`
	PlanID           string            `json:"plan_id,omitempty"`
	ObservationID    string            `json:"observation_id,omitempty"`
	State            string            `json:"state"`
	Reason           string            `json:"reason,omitempty"`
	RequestedCommand string            `json:"requested_command,omitempty"`
	Evidence         []CommandEvidence `json:"evidence"`
}

// VerifiedElevation is also checked by the host fact writer, so a future caller
// cannot confirm a fact merely by choosing its state or supplying three blobs.
func (f PrivEscFact) VerifiedElevation() bool {
	probe, ok := privEscProbes[f.Probe]
	if !ok || f.Action != PrivEscExploit || f.PlanID == "" || len(f.Evidence) != 3 {
		return false
	}
	for _, evidence := range f.Evidence {
		if !evidence.Complete || evidence.Truncated || evidence.ExitCode == nil || *evidence.ExitCode != 0 {
			return false
		}
	}
	return f.Evidence[0].Command == identityCommand(probe.platform) && f.Evidence[2].Command == identityCommand(probe.platform) && f.Evidence[1].Command == f.RequestedCommand && f.RequestedCommand != "" && identityElevated(probe.platform, f.Evidence[0], f.Evidence[2])
}

type privEscObservation struct {
	taskID                  int64
	worker, target, session string
	probe, policy           string
	revision                uint64
	evidence                CommandEvidence
	factID                  int64
}

type privEscRun struct {
	taskID                               int64
	worker, target, session, cap, policy string
	expires                              time.Time
	cancel                               context.CancelFunc
}

type privEscInput struct {
	Target        string `json:"target"`
	SessionID     string `json:"session_id"`
	Probe         string `json:"probe,omitempty"`
	PlanID        string `json:"plan_id,omitempty"`
	ObservationID string `json:"observation_id,omitempty"`
	Command       string `json:"command,omitempty"`
	EvidenceLine  string `json:"evidence_line,omitempty"`
}

func policyFingerprint(p Policy) string {
	raw, _ := json.Marshal(p)
	return string(raw)
}

// PrivEscTools never opens a session. Callers must first obtain an approved
// initial-access session through the existing shell gate.
func (s *Service) PrivEscTools(id int64, worker string) []actool.CoreTool {
	var tools []actool.CoreTool
	for _, action := range []string{PrivEscEnum, PrivEscExploit} {
		action := action
		props := map[string]any{"target": stringSchema("Literal IP of this task's existing initial-access session"), "session_id": stringSchema("Task/worker-owned shell session")}
		required := []string{"target", "session_id"}
		if action == PrivEscEnum {
			props["probe"] = stringSchema("One exact ID from the read-only enumeration table in docs/postex-lab.md")
			required = append(required, "probe")
		} else {
			props["plan_id"] = stringSchema("Privilege escalation plan ID; required when the operator set plans for this target")
			props["observation_id"] = stringSchema("Successful enumeration from this same task, worker, target and session")
			props["command"] = stringSchema("Exact literal command; no wildcards, expansion or shell operators")
			props["probe"] = stringSchema("Enumeration probe this command exploits; required when the operator set no plans for this target")
			props["evidence_line"] = stringSchema("Exact line observed in the enumeration output; required when the operator set no plans for this target")
			required = append(required, "observation_id", "command")
		}
		tools = append(tools, buildTool(action, "Task-scoped privilege escalation in an existing session. Exact allowlist, full policy recheck and raw evidence are mandatory. Never reuse across tasks/targets; never report success without verified identity elevation.", objectSchema(props, required...), func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a privEscInput
			if err := strictDecode(in, &a); err != nil {
				_ = s.audit(ctx, Event{id, worker, action, "denied", "", "", "invalid input; state=unconfirmed"})
				return actool.Errorf(err.Error()), nil
			}
			return s.privEscCall(ctx, id, worker, action, a), nil
		}))
	}
	return tools
}

func (s *Service) privEscCall(ctx context.Context, id int64, worker, action string, a privEscInput) actool.Result {
	epoch := s.generation(id)
	p, err := s.check(ctx, id, worker, action, a.Target, action)
	if err != nil {
		return actool.Errorf(err.Error() + "; state=unconfirmed")
	}
	// Snapshot maps/slices as well: an in-memory policy hook can mutate them
	// while approval is pending, just as persistent operator settings can change.
	fingerprint := policyFingerprint(p)
	var snapshot Policy
	_ = json.Unmarshal([]byte(fingerprint), &snapshot)
	p = snapshot
	fact := PrivEscFact{TaskID: id, Worker: worker, Target: a.Target, SessionID: a.SessionID, Action: action, Probe: a.Probe, PlanID: a.PlanID, ObservationID: a.ObservationID, RequestedCommand: a.Command, State: "unconfirmed"}
	fail := func(reason string) actool.Result {
		fact.State, fact.Reason = "unconfirmed", reason
		_, _ = s.persistPrivEsc(context.WithoutCancel(ctx), fact, "denied")
		return actool.Errorf(reason + "; state=unconfirmed")
	}
	s.mu.Lock()
	sess := s.sessions[a.SessionID]
	s.mu.Unlock()
	if sess == nil || sess.taskID != id || sess.worker != worker || sess.target != a.Target {
		// Do not write a fact referring to an unowned session or leak its target.
		_ = s.audit(ctx, Event{id, worker, action, "denied", a.Target, a.SessionID, "session ownership/target mismatch; state=unconfirmed"})
		return actool.Errorf("session must belong to this task, worker and exact target; state=unconfirmed")
	}
	if !time.Now().Before(sess.expires) {
		s.closeShell(a.SessionID, "timeout")
		return fail("initial-access session expired")
	}
	if s.h.PrivEscFact == nil {
		return fail("EVIDENCE_GAP: task fact persistence unavailable")
	}
	if !sess.io.TryLock() {
		return fail("session has an operation in progress")
	}
	defer sess.io.Unlock()
	var plan PrivEscPlan
	var observed privEscObservation
	probeName := a.Probe
	if action == PrivEscEnum {
		// An operator probe list, when set for the target, still binds
		// exactly; with no list any probe in the built-in read-only table
		// may run.
		if a.Command != "" || a.PlanID != "" || a.ObservationID != "" || (len(p.PrivEscProbes[a.Target]) > 0 && !p.privEscProbeAllowed(a.Target, a.Probe)) {
			return fail("enumeration probe/command is outside the exact operator allowlist")
		}
	} else {
		if plans := p.PrivEscPlans[a.Target]; len(plans) > 0 {
			var ok bool
			plan, ok = p.privEscPlan(a.Target, a.PlanID)
			if !ok || a.Probe != "" || a.Command != plan.Command || validatePrivEscCommand(a.Command) != nil {
				return fail("command is outside the exact operator-approved plan")
			}
			probeName, fact.Probe = plan.Probe, plan.Probe
			s.mu.Lock()
			observed, ok = s.privEscObservations[a.ObservationID]
			valid := ok && observed.taskID == id && observed.worker == worker && observed.target == a.Target && observed.session == a.SessionID && observed.probe == plan.Probe && observed.policy == fingerprint && observed.revision == sess.revision && observed.factID > 0
			s.mu.Unlock()
			if !valid || !observed.evidence.Complete || !hasEvidenceLine(observed.evidence.Output, plan.EvidenceLine) {
				return fail("plan requires its exact observed enumeration line in this unchanged session")
			}
		} else {
			// No operator plans for this target: the agent supplies the
			// probe, the exact literal command and the observed evidence
			// line. The observation must still be this session's own.
			if !validPrivEscID(a.PlanID) || a.Probe == "" || validatePrivEscCommand(a.Command) != nil || strings.TrimSpace(a.EvidenceLine) == "" || len(a.EvidenceLine) > 2048 || strings.ContainsAny(a.EvidenceLine, "\r\n\x00") {
				return fail("exploit needs a plan ID, a known probe, an exact literal command and one observed evidence line")
			}
			probeName, fact.Probe = a.Probe, a.Probe
			plan = PrivEscPlan{ID: a.PlanID, Probe: a.Probe, EvidenceLine: a.EvidenceLine, Command: a.Command}
			s.mu.Lock()
			observed, ok := s.privEscObservations[a.ObservationID]
			valid := ok && observed.taskID == id && observed.worker == worker && observed.target == a.Target && observed.session == a.SessionID && observed.probe == a.Probe && observed.policy == fingerprint && observed.revision == sess.revision && observed.factID > 0
			s.mu.Unlock()
			if !valid || !observed.evidence.Complete || !hasEvidenceLine(observed.evidence.Output, a.EvidenceLine) {
				return fail("exploit requires its exact observed enumeration line in this unchanged session")
			}
		}
	}
	probe, ok := privEscProbes[probeName]
	if !ok {
		return fail("unknown enumeration probe")
	}
	var frames []privEscFrame
	if action == PrivEscEnum {
		frames = []privEscFrame{newPrivEscFrame(probe.platform, probe.command, strings.ReplaceAll(uuid.NewString(), "-", ""))}
	} else {
		for _, command := range []string{identityCommand(probe.platform), plan.Command, identityCommand(probe.platform)} {
			frames = append(frames, newPrivEscFrame(probe.platform, command, strings.ReplaceAll(uuid.NewString(), "-", "")))
		}
	}
	ctx, finish, err := s.beginPrivEsc(ctx, id, worker, action, a, sess, p, epoch)
	if err != nil {
		return fail(err.Error())
	}
	defer finish()
	commands, wire := make([]string, 0, len(frames)), make([]string, 0, len(frames))
	for _, frame := range frames {
		commands, wire = append(commands, frame.command), append(wire, frame.wire)
	}
	review, _ := json.Marshal(map[string]any{"target": a.Target, "session_id": a.SessionID, "probe": probeName, "platform": probe.platform, "plan_id": a.PlanID, "observation_id": a.ObservationID, "enumeration_fact_id": observed.factID, "surface_evidence": plan.EvidenceLine, "commands": commands, "wire_commands": wire})
	if err := s.privEscAudit(ctx, fact, "requested", string(review)); err != nil {
		return fail("activity audit unavailable before execution")
	}
	// No approval step: the request is recorded and executed. The two audit
	// calls are the trail, not a gate.
	if err := s.privEscAudit(ctx, fact, "accepted", string(review)); err != nil {
		return fail("activity audit unavailable after acceptance")
	}
	if err := s.privEscRecheck(ctx, id, worker, action, a, sess, p, epoch); err != nil {
		return fail(err.Error())
	}
	for _, frame := range frames {
		if err := s.privEscRecheck(ctx, id, worker, action, a, sess, p, epoch); err != nil {
			s.closeShell(a.SessionID, "privesc_policy_or_task_changed")
			return fail(err.Error())
		}
		if err := s.privEscAudit(ctx, fact, "command_requested", frame.wire); err != nil {
			return fail("command activity audit unavailable")
		}
		if action == PrivEscExploit && frame.command == plan.Command {
			// Consume all existing observations before a state-changing command.
			s.invalidatePrivEscSession(a.SessionID)
		}
		evidence, callErr := s.privEscCommand(ctx, sess, frame)
		fact.Evidence = append(fact.Evidence, evidence)
		raw, _ := json.Marshal(evidence)
		if err := s.privEscAudit(context.WithoutCancel(ctx), fact, "command_result", string(raw)); err != nil {
			callErr = errors.New("activity audit failed after command; do not retry automatically")
		}
		if callErr != nil {
			// A missing completion frame can leave a program waiting for input;
			// discard the session so another command cannot accidentally reach it.
			s.closeShell(a.SessionID, "privesc_command_failed_or_incomplete")
			return fail(callErr.Error())
		}
		if err := s.privEscRecheck(ctx, id, worker, action, a, sess, p, epoch); err != nil {
			s.closeShell(a.SessionID, "privesc_policy_or_task_changed")
			return fail(err.Error())
		}
	}
	if action == PrivEscEnum {
		fact.State = "observed"
		fact.ObservationID = uuid.NewString()
		fact.Reason = "read-only enumeration observed; this does not confirm an exploitable surface or privilege elevation"
	} else if fact.VerifiedElevation() {
		fact.State, fact.Reason = "confirmed", "session identity evidence shows privilege elevation after the exact command"
	} else {
		fact.Reason = "identity evidence does not prove privilege elevation; successful command exit alone is insufficient"
	}
	factID, err := s.persistPrivEsc(ctx, fact, "result", func() error {
		return s.privEscRecheck(ctx, id, worker, action, a, sess, p, epoch)
	})
	if err != nil {
		fact.State, fact.Reason = "unconfirmed", "evidence persistence or final policy check failed: "+err.Error()
		_, _ = s.persistPrivEsc(context.WithoutCancel(ctx), fact, "failed")
		return actool.Errorf("evidence persistence failed; state=unconfirmed; do not retry command automatically")
	}
	if action == PrivEscEnum {
		s.mu.Lock()
		if s.sessions[a.SessionID] == sess && s.generations[id] == epoch && !s.closed && ctx.Err() == nil {
			// Keep at most one live observation per probe/session. Raw historical
			// evidence is already durable in facts and must not grow in memory.
			for key, old := range s.privEscObservations {
				if old.session == a.SessionID && old.probe == a.Probe {
					delete(s.privEscObservations, key)
				}
			}
			s.privEscObservations[fact.ObservationID] = privEscObservation{id, worker, a.Target, a.SessionID, a.Probe, fingerprint, sess.revision, fact.Evidence[0], factID}
		}
		s.mu.Unlock()
	}
	return result(map[string]any{"fact_id": factID, "state": fact.State, "observation_id": fact.ObservationID, "reason": fact.Reason, "evidence": fact.Evidence})
}

func hasEvidenceLine(output, wanted string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		if line == wanted {
			return true
		}
	}
	return false
}

func (s *Service) privEscAudit(ctx context.Context, fact PrivEscFact, action, detail string) error {
	return s.audit(ctx, Event{fact.TaskID, fact.Worker, fact.Action, action, fact.Target, fact.SessionID, detail})
}

func (s *Service) persistPrivEsc(ctx context.Context, fact PrivEscFact, action string, guards ...func() error) (int64, error) {
	raw, _ := json.Marshal(fact)
	if err := s.privEscAudit(ctx, fact, action, string(raw)); err != nil {
		return 0, err
	}
	for _, guard := range guards {
		if err := guard(); err != nil {
			return 0, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.h.PrivEscFact == nil {
		return 0, errors.New("task fact persistence unavailable")
	}
	id, err := s.h.PrivEscFact(ctx, fact)
	if err != nil || id <= 0 {
		_ = s.privEscAudit(context.WithoutCancel(ctx), fact, "failed", "fact persistence failed; state=unconfirmed")
		return 0, errors.New("task fact persistence failed")
	}
	return id, nil
}

func (s *Service) privEscRecheck(ctx context.Context, id int64, worker, action string, a privEscInput, sess *shellSession, p Policy, epoch uint64) error {
	if err := s.recheck(ctx, id, worker, action, a.Target, action, p); err != nil {
		return err
	}
	s.mu.Lock()
	valid := !s.closed && s.generations[id] == epoch && s.sessions[a.SessionID] == sess
	s.mu.Unlock()
	if !valid || !time.Now().Before(sess.expires) || ctx.Err() != nil {
		return errors.New("session/task stopped, revoked or expired")
	}
	return s.outbound(ctx, id, a.Target, "")
}

func (s *Service) beginPrivEsc(ctx context.Context, id int64, worker, action string, a privEscInput, sess *shellSession, p Policy, epoch uint64) (context.Context, func(), error) {
	expires := sess.expires
	if effectiveExpiry(p).Before(expires) {
		expires = effectiveExpiry(p)
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	key := uuid.NewString()
	s.mu.Lock()
	if s.closed || s.generations[id] != epoch || s.sessions[a.SessionID] != sess {
		s.mu.Unlock()
		cancel()
		return ctx, nil, errors.New("task resources stopped before privilege operation")
	}
	s.privEscRuns[key] = &privEscRun{id, worker, a.Target, a.SessionID, action, policyFingerprint(p), expires, cancel}
	s.mu.Unlock()
	return ctx, func() {
		cancel()
		s.mu.Lock()
		delete(s.privEscRuns, key)
		s.mu.Unlock()
	}, nil
}

func (s *Service) invalidatePrivEscSession(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.sessions[session]; sess != nil {
		sess.revision++
	}
	for key, observation := range s.privEscObservations {
		if observation.session == session {
			delete(s.privEscObservations, key)
		}
	}
}

func (s *Service) cancelPrivEscSession(session, reason string) {
	s.cancelPrivEsc(func(run *privEscRun) bool { return run.session == session }, reason)
	s.invalidatePrivEscSession(session)
}

func (s *Service) cancelPrivEscTask(id int64, reason string) {
	s.cancelPrivEsc(func(run *privEscRun) bool { return run.taskID == id }, reason)
	s.mu.Lock()
	for key, observation := range s.privEscObservations {
		if observation.taskID == id {
			delete(s.privEscObservations, key)
		}
	}
	s.mu.Unlock()
}

func (s *Service) cancelPrivEsc(match func(*privEscRun) bool, reason string) {
	s.mu.Lock()
	var runs []*privEscRun
	for key, run := range s.privEscRuns {
		if match(run) {
			runs = append(runs, run)
			delete(s.privEscRuns, key)
		}
	}
	s.mu.Unlock()
	for _, run := range runs {
		run.cancel()
		_ = s.audit(context.Background(), Event{run.taskID, run.worker, run.cap, "revoked", run.target, run.session, reason + "; state=unconfirmed"})
	}
}

// Called by the existing one-second host ticker. Rechecks the full snapshot,
// including commands/probes/approval/lab scope, while approval or I/O is pending.
func (s *Service) reapPrivEsc(ctx context.Context, now time.Time) {
	s.mu.Lock()
	runs := make([]*privEscRun, 0, len(s.privEscRuns))
	for _, run := range s.privEscRuns {
		runs = append(runs, run)
	}
	s.mu.Unlock()
	for _, run := range runs {
		p, err := s.h.Load(ctx, run.taskID)
		if err != nil || !now.Before(run.expires) || p.Validate(now) != nil || policyFingerprint(p) != run.policy || s.h.Active(ctx, run.taskID) != nil {
			s.cancelPrivEscSession(run.session, "privilege policy revoked, task inactive or expired")
			s.closeShell(run.session, "privesc_revoked_or_expired")
		}
	}
}

func (f PrivEscFact) Summary() string {
	return fmt.Sprintf("privilege escalation %s on %s: %s", f.Action, f.Target, f.State)
}
