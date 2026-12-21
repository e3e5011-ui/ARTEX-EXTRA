package postex

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

const (
	C2               = "c2"
	c2Protocol       = "c2_http"
	c2MaxAgents      = 64 // per task, including pending port reservations
	c2MaxTasks       = 64 // completed receipts also count; no unbounded history
	c2MaxDescription = 4096
	c2MaxBody        = 16384
	c2MaxRequest     = 24576 // headers and body together
	c2MaxConnections = 8
	c2ReadTimeout    = 2 * time.Second
)

// Agent records contain metadata only. Ownership, policy and the transient queue
// live separately; no heartbeat bytes, results or command text enter this record.
type c2AgentRecord struct {
	ID        string     `json:"id"`
	TaskID    int64      `json:"task_id"`
	Target    string     `json:"target"`
	FirstSeen *time.Time `json:"first_seen"`
	LastSeen  *time.Time `json:"last_seen"`
	Status    string     `json:"status"`
}

type c2Digest struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type c2TaskRecord struct {
	ID          string     `json:"id"`
	Status      string     `json:"status"`
	Description c2Digest   `json:"description"`
	Result      *c2Digest  `json:"result,omitempty"`
	EnqueuedAt  time.Time  `json:"enqueued_at"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

type c2Task struct {
	record      c2TaskRecord
	description string // exact text; erased on take or recycling
	busy        bool
}

type c2Agent struct {
	record       c2AgentRecord
	worker       string
	leaseID      string
	epoch        uint64
	policySHA256 string // full-policy fingerprint
	bindIP       string
	expires      time.Time
	tasks        []*c2Task
}

type c2Input struct {
	Target      string `json:"target"`
	AgentID     string `json:"agent_id,omitempty"`
	TaskID      string `json:"task_id,omitempty"`
	Description string `json:"description,omitempty"`
}

func digestC2(data []byte) c2Digest {
	return c2Digest{Bytes: len(data), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
}

func (d c2Digest) reason() string {
	return fmt.Sprintf("bytes=%d sha256=%s", d.Bytes, d.SHA256)
}

func (s *Service) denyC2(ctx context.Context, id int64, worker, target, resource, reason string) error {
	_ = s.audit(ctx, Event{id, worker, C2, "denied", target, resource, reason})
	return errors.New(reason)
}

// C2Tools only builds wrappers. New, C2Tools and a zero policy have no process,
// goroutine, socket or outbound effects. There is no execution backend here.
func (s *Service) C2Tools(id int64, worker string) []actool.CoreTool {
	var tools []actool.CoreTool
	for _, name := range []string{"c2_agent_register", "c2_agent_list", "c2_task_enqueue", "c2_task_list", "c2_task_result"} {
		props := map[string]any{"target": stringSchema("Literal source IP")}
		required := []string{"target"}
		if name == "c2_task_enqueue" || name == "c2_task_list" || name == "c2_task_result" {
			props["agent_id"] = stringSchema("Registration owned by this task and worker")
			required = append(required, "agent_id")
		}
		if name == "c2_task_enqueue" {
			props["description"] = map[string]any{"type": "string", "maxLength": c2MaxDescription, "description": "Exact task description. Never executed by ARTEX."}
			required = append(required, "description")
		}
		if name == "c2_task_result" {
			props["task_id"] = stringSchema("Queue item ID; returns digest metadata only")
			required = append(required, "task_id")
		}
		name := name
		tools = append(tools, buildTool(name, "Laboratory listener/registration/queue plumbing. No implant, payload, shell or result text. Registration opens one HTTP port; result is metadata lookup only.", objectSchema(props, required...), func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			v, err := s.callC2(ctx, id, worker, name, raw)
			if err != nil {
				_ = s.denyC2(ctx, id, worker, "", "", err.Error())
				return actool.Errorf(err.Error()), nil
			}
			return result(v), nil
		}))
	}
	return tools
}

func (s *Service) callC2(ctx context.Context, id int64, worker, name string, raw json.RawMessage) (any, error) {
	epoch := s.generation(id)
	var in c2Input
	if len(raw) > c2MaxRequest || strictDecode(raw, &in) != nil || strings.TrimSpace(worker) == "" {
		return nil, errors.New("invalid C2 input or task worker")
	}
	// Enforce the per-tool schema even for callers bypassing schema validation.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	for key := range fields {
		allowed := key == "target" || (key == "agent_id" && strings.HasPrefix(name, "c2_task_")) || (key == "description" && name == "c2_task_enqueue") || (key == "task_id" && name == "c2_task_result")
		if !allowed {
			return nil, errors.New("unsupported C2 input field")
		}
	}
	target, err := canonicalIP(in.Target)
	if err != nil {
		return nil, errors.New("C2 requires a literal target IP")
	}
	p, err := s.check(ctx, id, worker, C2, target, name)
	if err != nil {
		return nil, err
	}
	if name == "c2_agent_register" {
		return s.registerC2(ctx, id, worker, target, epoch, p)
	}
	if err := s.outbound(ctx, id, target, ""); err != nil {
		return nil, errors.New("C2 source rejected by outbound guard")
	}
	if name == "c2_agent_list" {
		if err := s.recheck(ctx, id, worker, C2, target, name, p); err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.generations[id] != epoch {
			return nil, errors.New("task resources stopped during C2 listing")
		}
		entries := []c2AgentRecord{}
		for _, a := range s.c2Agents {
			if a.record.TaskID == id && a.worker == worker && a.record.Target == target && a.policySHA256 == fingerprintC2(p) {
				entries = append(entries, a.record)
			}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
		return map[string]any{"agents": entries}, nil
	}
	s.mu.Lock()
	a := s.c2Agents[in.AgentID]
	owned := a != nil && a.record.TaskID == id && a.worker == worker && a.record.Target == target
	s.mu.Unlock()
	if !owned {
		return nil, errors.New("agent is not owned by this task/worker/target")
	}
	if err := s.checkC2Agent(ctx, a, name); err != nil {
		return nil, err
	}
	if name == "c2_task_enqueue" {
		if strings.TrimSpace(in.Description) == "" || len(in.Description) > c2MaxDescription {
			return nil, errors.New("task description must contain 1..4096 bytes")
		}
		// The exact bytes, target and registration form this single enqueue.
		if err := s.recheck(ctx, id, worker, C2, target, name, p); err != nil {
			return nil, err
		}
		if err := s.checkC2Agent(ctx, a, name); err != nil {
			return nil, err
		}
		task := &c2Task{record: c2TaskRecord{ID: uuid.NewString(), Status: "queued", Description: digestC2([]byte(in.Description)), EnqueuedAt: time.Now().UTC()}, description: in.Description}
		if err := s.audit(ctx, Event{id, worker, C2, "task_enqueued", target, task.record.ID, task.record.Description.reason()}); err != nil {
			return nil, errors.New("C2 enqueue audit unavailable")
		}
		// Audit hooks can race a stop, expiry or policy change. Re-read afterwards.
		if err := s.checkC2Agent(ctx, a, name); err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.liveC2Locked(a) || s.generations[id] != epoch {
			return nil, errors.New("agent stopped during task enqueue")
		}
		if len(a.tasks) >= c2MaxTasks {
			return nil, errors.New("C2 task receipt limit reached")
		}
		a.tasks = append(a.tasks, task)
		return task.record, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.liveC2Locked(a) || s.generations[id] != epoch {
		return nil, errors.New("agent stopped during C2 task lookup")
	}
	if name == "c2_task_list" {
		entries := []c2TaskRecord{}
		for _, task := range a.tasks {
			entries = append(entries, task.record)
		}
		return map[string]any{"tasks": entries}, nil
	}
	for _, task := range a.tasks {
		if task.record.ID == in.TaskID {
			return task.record, nil
		}
	}
	return nil, errors.New("task receipt is not owned by this agent")
}

func fingerprintC2(p Policy) string {
	raw, _ := json.Marshal(p)
	return digestC2(raw).SHA256
}

func (s *Service) registerC2(ctx context.Context, id int64, worker, target string, epoch uint64, p Policy) (any, error) {
	if err := s.recheck(ctx, id, worker, C2, target, "c2_agent_register", p); err != nil {
		return nil, err
	}
	if err := s.outbound(ctx, id, target, ""); err != nil {
		return nil, errors.New("C2 source rejected by outbound guard")
	}
	l, err := s.listenC2(ctx, id, worker, target, epoch, p)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			s.closeLease(l.id, "c2_registration_aborted")
		}
	}()
	a := &c2Agent{record: c2AgentRecord{ID: uuid.NewString(), TaskID: id, Target: target, Status: "registered"}, worker: worker, leaseID: l.id, epoch: epoch, policySHA256: fingerprintC2(p), bindIP: effectiveBindIP(p), expires: effectiveExpiry(p)}
	if err := s.recheck(ctx, id, worker, C2, target, "c2_agent_register", p); err != nil {
		return nil, err
	}
	for _, action := range []string{"listener_opened", "agent_registered"} {
		if err := s.audit(ctx, Event{id, worker, C2, action, target, a.record.ID, l.address}); err != nil {
			return nil, errors.New("C2 registration audit unavailable")
		}
	}
	if err := s.recheck(ctx, id, worker, C2, target, "c2_agent_register", p); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed || s.generations[id] != epoch || s.leases[l.id] != l || ctx.Err() != nil {
		s.mu.Unlock()
		return nil, errors.New("task stopped during C2 registration")
	}
	if s.c2Agents == nil {
		s.c2Agents = map[string]*c2Agent{}
	}
	s.c2Agents[a.record.ID] = a
	record := a.record
	s.mu.Unlock()
	committed = true
	go s.acceptC2(a, l)
	return map[string]any{"agent": record, "address": l.address, "lport": l.port, "http_path": "/c2/" + a.record.ID, "expires_at": l.expires}, nil
}

// Use callbacks.go's lease representation, protocol/port reservation table and
// mutex. Callback allocation sees these TCP reservations, and C2 sees callbacks;
// both paths share the same TCP port pool. A placeholder reserves a port before
// binding so teardown can invalidate an in-flight bind safely.
func (s *Service) listenC2(ctx context.Context, id int64, worker, target string, epoch uint64, p Policy) (*lease, error) {
	if s.Listen == nil {
		return nil, errors.New("C2 listener factory unavailable")
	}
	for _, port := range effectivePorts(p) {
		s.mu.Lock()
		if s.closed || s.generations[id] != epoch || ctx.Err() != nil {
			s.mu.Unlock()
			return nil, errors.New("task stopped before C2 bind")
		}
		occupied, count := false, 0
		for _, old := range s.leases {
			// Port 0 is ephemeral: the OS assigns distinct ports, so two
			// ephemeral reservations never conflict with each other.
			if port != 0 && old.port == port && old.protocol != "dns" {
				occupied = true
			}
			if old.taskID == id && old.protocol == c2Protocol {
				count++
			}
		}
		if count >= c2MaxAgents {
			s.mu.Unlock()
			return nil, errors.New("C2 registration limit reached")
		}
		if occupied {
			s.mu.Unlock()
			continue
		}
		l := &lease{taskID: id, worker: worker, target: target, id: uuid.NewString(), protocol: c2Protocol, address: hostPort(effectiveCallbackIP(p), strconv.Itoa(port)), port: port, expires: effectiveExpiry(p), connections: map[net.Conn]bool{}}
		s.leases[l.id] = l
		s.mu.Unlock()
		for _, endpoint := range []string{l.address, hostPort(effectiveBindIP(p), strconv.Itoa(port))} {
			if err := s.outbound(ctx, id, endpoint, "tcp"); err != nil {
				s.closeLease(l.id, "c2_guard_denied")
				return nil, errors.New("C2 endpoint rejected by outbound guard")
			}
		}
		// Guard and policy checks precede every call to the injected listener.
		if err := s.recheck(ctx, id, worker, C2, target, "c2_listener_open", p); err != nil || !s.unchanged(id, epoch) {
			s.closeLease(l.id, "c2_policy_changed_before_bind")
			return nil, errors.New("C2 policy or task changed before bind")
		}
		listener, err := s.Listen(ctx, "tcp", hostPort(effectiveBindIP(p), strconv.Itoa(port)))
		if err != nil || listener == nil {
			if listener != nil {
				_ = listener.Close()
			}
			s.closeLease(l.id, "c2_bind_failed")
			continue
		}
		// An ephemeral (0) port is assigned by the OS; record the real one.
		if port == 0 {
			if addr, ok := listener.Addr().(*net.TCPAddr); ok {
				port = addr.Port
				l.port = port
				l.address = hostPort(effectiveCallbackIP(p), strconv.Itoa(port))
			}
		}
		s.mu.Lock()
		if s.closed || s.generations[id] != epoch || s.leases[l.id] != l || ctx.Err() != nil {
			s.mu.Unlock()
			_ = listener.Close()
			s.closeLease(l.id, "c2_stopped_during_bind")
			return nil, errors.New("task stopped during C2 bind")
		}
		l.listener = listener
		s.mu.Unlock()
		return l, nil
	}
	return nil, errors.New("no C2 callback port is available")
}

// Caller holds s.mu. Identity, ownership, epoch and policy fingerprint are immutable.
func (s *Service) liveC2Locked(a *c2Agent) bool {
	l := s.leases[a.leaseID]
	return !s.closed && s.c2Agents[a.record.ID] == a && s.generations[a.record.TaskID] == a.epoch && l != nil && time.Now().Before(l.expires)
}

func (s *Service) checkC2Agent(ctx context.Context, a *c2Agent, action string) error {
	s.mu.Lock()
	live := s.liveC2Locked(a)
	l := s.leases[a.leaseID]
	s.mu.Unlock()
	if !live {
		return errors.New("C2 registration is stopped or expired")
	}
	p, err := s.check(ctx, a.record.TaskID, a.worker, C2, a.record.Target, action)
	if err == nil && fingerprintC2(p) != a.policySHA256 {
		err = errors.New("C2 registration policy changed")
	}
	if err != nil {
		s.closeC2Agent(a.record.ID, "policy_or_task_changed")
		return err
	}
	for _, endpoint := range []string{a.record.Target, l.address, hostPort(a.bindIP, strconv.Itoa(l.port))} {
		if err := s.outbound(ctx, a.record.TaskID, endpoint, "tcp"); err != nil {
			s.closeC2Agent(a.record.ID, "outbound_guard_revoked")
			return errors.New("C2 registration rejected by outbound guard")
		}
	}
	if err := s.recheck(ctx, a.record.TaskID, a.worker, C2, a.record.Target, action, p); err != nil {
		s.closeC2Agent(a.record.ID, "policy_changed_during_validation")
		return err
	}
	s.mu.Lock()
	live = s.liveC2Locked(a)
	s.mu.Unlock()
	if !live || ctx.Err() != nil {
		return errors.New("C2 registration stopped during validation")
	}
	return nil
}

func (s *Service) acceptC2(a *c2Agent, l *lease) {
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			s.closeC2Agent(a.record.ID, "listener_closed")
			return
		}
		l.mu.Lock()
		if l.closed || len(l.connections) >= c2MaxConnections {
			l.mu.Unlock()
			_ = conn.Close()
			_ = s.denyC2(context.Background(), a.record.TaskID, a.worker, a.record.Target, a.record.ID, "C2 connection limit or closed listener")
			continue
		}
		l.connections[conn] = true
		l.mu.Unlock()
		go s.serveC2(a, l, conn)
	}
}

func (s *Service) serveC2(a *c2Agent, l *lease, conn net.Conn) {
	defer func() {
		_ = conn.Close()
		l.mu.Lock()
		delete(l.connections, conn)
		l.mu.Unlock()
	}()
	_ = conn.SetDeadline(time.Now().Add(c2ReadTimeout))
	ctx, cancel := context.WithTimeout(context.Background(), c2ReadTimeout)
	defer cancel()
	deny := func(reason string) {
		_ = s.denyC2(ctx, a.record.TaskID, a.worker, a.record.Target, a.record.ID, reason)
		writeC2(conn, http.StatusForbidden, nil)
	}
	if conn.RemoteAddr() == nil {
		deny("C2 source address unavailable")
		return
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	source, parseErr := canonicalIP(host)
	if err != nil || parseErr != nil || source != a.record.Target {
		deny("C2 source is outside registered task scope")
		return
	}
	if err := s.checkC2Agent(ctx, a, "c2_request"); err != nil {
		deny("C2 registration policy is no longer valid")
		return
	}
	wire := &io.LimitedReader{R: conn, N: c2MaxRequest + 1}
	request, err := http.ReadRequest(bufio.NewReader(wire))
	if err != nil {
		deny("C2 request is malformed or exceeds the read bound")
		return
	}
	defer request.Body.Close()
	if request.URL.IsAbs() || request.URL.RawQuery != "" || request.URL.RawPath != "" || len(request.TransferEncoding) != 0 || request.ContentLength < 0 || request.ContentLength > c2MaxBody {
		deny("C2 request framing or length is not permitted")
		return
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, c2MaxBody+1))
	if err != nil || len(data) > c2MaxBody || int64(len(data)) != request.ContentLength || wire.N == 0 {
		deny("C2 body is unreadable or exceeds the read bound")
		return
	}
	// Revalidate after bounded reads; a slow request cannot retain old authority.
	if err := s.checkC2Agent(ctx, a, "c2_request_read"); err != nil {
		deny("C2 registration changed while reading")
		return
	}
	path := "/c2/" + a.record.ID
	switch {
	case request.Method == http.MethodPost && request.URL.Path == path+"/beacon":
		digest := digestC2(data)
		if err := s.audit(ctx, Event{a.record.TaskID, a.worker, C2, "beacon_received", a.record.Target, a.record.ID, digest.reason()}); err != nil {
			deny("C2 heartbeat audit unavailable")
			return
		}
		if err := s.checkC2Agent(ctx, a, "c2_beacon_commit"); err != nil {
			return
		}
		now := time.Now().UTC()
		s.mu.Lock()
		live := s.liveC2Locked(a)
		if live {
			if a.record.FirstSeen == nil {
				a.record.FirstSeen = &now
			}
			a.record.LastSeen, a.record.Status = &now, "online"
		}
		s.mu.Unlock()
		if live {
			writeC2(conn, http.StatusNoContent, nil)
		}
	case request.Method == http.MethodGet && request.URL.Path == path+"/task" && len(data) == 0:
		v, err := s.takeC2(ctx, a)
		if err != nil {
			deny(err.Error())
			return
		}
		if v == nil {
			writeC2(conn, http.StatusNoContent, nil)
		} else {
			writeC2(conn, http.StatusOK, v)
		}
	case request.Method == http.MethodPost && strings.HasPrefix(request.URL.Path, path+"/result/"):
		taskID := strings.TrimPrefix(request.URL.Path, path+"/result/")
		if err := s.resultC2(ctx, a, taskID, digestC2(data)); err != nil {
			deny(err.Error())
			return
		}
		writeC2(conn, http.StatusNoContent, nil)
	default:
		deny("C2 endpoint requires the registered agent and exact route")
	}
}

func writeC2(conn net.Conn, status int, v any) {
	var body []byte
	if v != nil {
		body, _ = json.Marshal(v)
	}
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", status, http.StatusText(status), len(body))
	if len(body) != 0 {
		_, _ = conn.Write(body)
	}
}

func (s *Service) takeC2(ctx context.Context, a *c2Agent) (any, error) {
	s.mu.Lock()
	if !s.liveC2Locked(a) || a.record.FirstSeen == nil {
		s.mu.Unlock()
		return nil, errors.New("C2 task take requires a live registered heartbeat")
	}
	var next *c2Task
	for _, task := range a.tasks {
		if task.record.Status == "queued" && !task.busy {
			next, task.busy = task, true
			break
		}
	}
	if next == nil {
		s.mu.Unlock()
		return nil, nil
	}
	description := next.description
	s.mu.Unlock()
	defer func() { s.mu.Lock(); next.busy = false; s.mu.Unlock() }()
	if err := s.audit(ctx, Event{a.record.TaskID, a.worker, C2, "task_delivered", a.record.Target, next.record.ID, next.record.Description.reason()}); err != nil {
		return nil, errors.New("C2 delivery audit unavailable")
	}
	if err := s.checkC2Agent(ctx, a, "c2_task_take"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.liveC2Locked(a) || ctx.Err() != nil {
		return nil, errors.New("C2 registration stopped during task take")
	}
	now := time.Now().UTC()
	next.record.Status, next.record.DeliveredAt, next.description = "delivered", &now, ""
	return map[string]any{"task_id": next.record.ID, "description": description}, nil
}

func (s *Service) resultC2(ctx context.Context, a *c2Agent, taskID string, digest c2Digest) error {
	s.mu.Lock()
	var item *c2Task
	if s.liveC2Locked(a) {
		for _, task := range a.tasks {
			if task.record.ID == taskID && task.record.Status == "delivered" && !task.busy {
				item, task.busy = task, true
				break
			}
		}
	}
	s.mu.Unlock()
	if item == nil {
		return errors.New("C2 result requires an owned delivered task without a previous result")
	}
	defer func() { s.mu.Lock(); item.busy = false; s.mu.Unlock() }()
	if err := s.audit(ctx, Event{a.record.TaskID, a.worker, C2, "result_received", a.record.Target, item.record.ID, digest.reason()}); err != nil {
		return errors.New("C2 result audit unavailable")
	}
	if err := s.checkC2Agent(ctx, a, "c2_result_commit"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.liveC2Locked(a) || ctx.Err() != nil {
		return errors.New("C2 registration stopped during result receipt")
	}
	now := time.Now().UTC()
	item.record.Status, item.record.Result, item.record.CompletedAt = "completed", &digest, &now
	return nil
}

func (s *Service) closeC2Agent(agentID, reason string) {
	s.mu.Lock()
	a := s.c2Agents[agentID]
	delete(s.c2Agents, agentID)
	if a != nil {
		for _, task := range a.tasks {
			task.description = ""
		}
		a.tasks = nil
	}
	s.mu.Unlock()
	if a != nil {
		s.closeLease(a.leaseID, reason)
		_ = s.audit(context.Background(), Event{a.record.TaskID, a.worker, C2, "agent_recycled", a.record.Target, agentID, reason})
	}
}

func (s *Service) closeC2Task(id int64, reason string) {
	s.mu.Lock()
	var ids []string
	for key, a := range s.c2Agents {
		if a.record.TaskID == id {
			ids = append(ids, key)
		}
	}
	s.mu.Unlock()
	for _, key := range ids {
		s.closeC2Agent(key, reason)
	}
}

func (s *Service) reapC2(ctx context.Context, now time.Time) {
	s.mu.Lock()
	var agents []*c2Agent
	for _, a := range s.c2Agents {
		agents = append(agents, a)
	}
	s.mu.Unlock()
	for _, a := range agents {
		if !now.Before(a.expires) {
			s.closeC2Agent(a.record.ID, "approval_expired")
			continue
		}
		if err := s.checkC2Agent(ctx, a, "c2_reap"); err != nil {
			s.closeC2Agent(a.record.ID, "policy_task_or_listener_revoked")
		}
	}
}
