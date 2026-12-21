package postex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

const pivotLeaseProtocol = "pivot_tcp" // Non-DNS leases already reserve TCP in callbacks.go.

func (p Policy) validateLateral() error {
	for target, commands := range p.LateralCommands {
		ip, err := canonicalIP(target)
		if err != nil || ip != target || !p.contains(target) || len(commands) > 32 {
			return errors.New("invalid lateral command target or command count")
		}
		for _, command := range commands {
			if !validLateralCommand(command) {
				return errors.New("invalid approved lateral command")
			}
		}
	}
	if len(p.PivotAgents) == 0 {
		return nil // SMB/WinRM do not require a pivot listener.
	}
	if err := p.validatePivot(); err != nil {
		return err
	}
	for target, agents := range p.PivotAgents {
		ip, err := canonicalIP(target)
		if err != nil || ip != target || !p.contains(target) || len(agents) == 0 || len(agents) > 32 {
			return errors.New("pivot agents must be bound to a single approved target each")
		}
		for _, agent := range agents {
			if agent == "" || len(agent) > 128 || strings.ContainsAny(agent, "\x00\r\n") {
				return errors.New("invalid approved pivot agent identifier")
			}
		}
	}
	return nil
}

func (p Policy) validatePivot() error {
	// Listener endpoints default to loopback/ephemeral when unconfigured;
	// only validate what the operator actually set. No approval is needed.
	if p.CallbackIP != "" {
		if _, err := canonicalIP(p.CallbackIP); err != nil {
			return errors.New("pivot requires a literal advertised IP")
		}
	}
	if p.BindIP != "" {
		if _, err := canonicalIP(p.BindIP); err != nil {
			return errors.New("pivot requires a literal bind IP")
		}
	}
	if len(p.Ports) == 0 {
		return nil // ephemeral pivot ports
	}
	if len(p.Ports) < 2 || len(p.Ports) > 64 {
		return errors.New("pivot requires 2..64 explicit ports")
	}
	seen := map[int]bool{}
	for _, port := range p.Ports {
		if port < 1024 || port > 65535 || port == 8787 || port == 8788 || seen[port] {
			return errors.New("invalid, duplicate, or ARTEX admin pivot port")
		}
		seen[port] = true
	}
	return nil
}

func validLateralCommand(command string) bool {
	if strings.TrimSpace(command) == "" || len(command) > 8192 || !utf8.ValidString(command) {
		return false
	}
	// XML must not silently replace an approved command's control characters.
	for _, r := range command {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0xfffe || r == 0xffff {
			return false
		}
	}
	return true
}

func lateralDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return fmt.Sprintf("bytes=%d sha256=%s", len(data), hex.EncodeToString(digest[:]))
}

type lateralOperation struct {
	taskID int64
	policy Policy
	cancel context.CancelFunc
}

func sameLateralPolicy(a, b Policy) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

func (s *Service) cancelLateralTaskLocked(id int64) {
	for _, op := range s.lateralOps {
		if op.taskID == id {
			op.cancel()
		}
	}
	for _, pivot := range s.pivots {
		if pivot.taskID == id {
			pivot.cancel()
		}
	}
}

func (s *Service) lateralOperation(ctx context.Context, id int64, epoch uint64, p Policy) (context.Context, func(), error) {
	opctx, cancel := context.WithDeadline(ctx, effectiveExpiry(p))
	key := uuid.NewString()
	s.mu.Lock()
	if s.closed || s.generations[id] != epoch || opctx.Err() != nil {
		s.mu.Unlock()
		cancel()
		return nil, nil, errors.New("task or service stopped")
	}
	s.lateralOps[key] = &lateralOperation{id, p, cancel}
	s.mu.Unlock()
	return opctx, func() {
		cancel()
		s.mu.Lock()
		delete(s.lateralOps, key)
		s.mu.Unlock()
	}, nil
}

func (s *Service) lateralReady(ctx context.Context, id int64, worker, target, action string, p Policy, epoch uint64) error {
	if err := s.recheck(ctx, id, worker, Lateral, target, action, p); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.generations[id] != epoch || ctx.Err() != nil {
		return errors.New("task or service stopped during operation")
	}
	return nil
}

func (s *Service) lateralDenied(ctx context.Context, id int64, worker, target, reason string) actool.Result {
	// Never persist backend errors, raw inputs, commands or credentials.
	ip, _ := canonicalIP(target)
	_ = s.audit(context.WithoutCancel(ctx), Event{id, worker, Lateral, "denied", ip, "", reason})
	return actool.Errorf(reason)
}

func (s *Service) reapLateral(ctx context.Context, now time.Time) {
	s.mu.Lock()
	pivots := make(map[string]*pivotEntry, len(s.pivots))
	for key, pivot := range s.pivots {
		pivots[key] = pivot
	}
	ops := make(map[string]*lateralOperation, len(s.lateralOps))
	for key, op := range s.lateralOps {
		ops[key] = op
	}
	s.mu.Unlock()
	current := map[int64]Policy{}
	valid := map[int64]bool{}
	load := func(id int64, before Policy) bool {
		if _, ok := valid[id]; !ok {
			if s.h.Load == nil || s.h.Active == nil {
				valid[id] = false
			} else {
				p, err := s.h.Load(ctx, id)
				valid[id] = err == nil && p.Lateral && p.Validate(now) == nil && s.h.Active(ctx, id) == nil
				current[id] = p
			}
		}
		return valid[id] && sameLateralPolicy(before, current[id])
	}
	for key, pivot := range pivots {
		if pivot.ctx.Err() != nil || !now.Before(pivot.expires) || !load(pivot.taskID, pivot.policy) {
			s.closePivot(key, "task_inactive_expired_or_policy_changed")
		}
	}
	for _, op := range ops {
		if !load(op.taskID, op.policy) {
			op.cancel()
		}
	}
}

// SMB has no default process runner. Only these two entry names are registered;
// the deployment must supply a verified sandbox adapter before real execution.
type SMBRequest struct{ Target, Program, Command string }
type LateralOutput struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}
type SMBExecFunc func(context.Context, SMBRequest) (LateralOutput, error)

type WinRMExecutor interface {
	Execute(context.Context, string) (LateralOutput, error)
	Close()
}
type WinRMFactory func(string, http.RoundTripper) (WinRMExecutor, error)

type lateralExecInput struct {
	Target  string `json:"target"`
	Program string `json:"program,omitempty"`
	Command string `json:"command"`
}

func (s *Service) LateralTools(id int64, worker string) []actool.CoreTool {
	out := s.pivotTools(id, worker)
	for _, name := range []string{"lateral_smb_exec", "lateral_winrm_exec"} {
		name := name
		props := map[string]any{"target": stringSchema("One literal IP"), "command": stringSchema("Exact command")}
		if name == "lateral_smb_exec" {
			props["program"] = map[string]any{"type": "string", "enum": []string{"psexec.py", "wmiexec.py"}}
		}
		required := []string{"target", "command"}
		if name == "lateral_smb_exec" {
			required = append(required, "program")
		}
		out = append(out, buildTool(name, "Single target, exact command, current task scope and traffic guard required. No automatic retries.", objectSchema(props, required...), func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return s.lateralExec(ctx, id, worker, name, raw), nil
		}))
	}
	return out
}

func (s *Service) lateralExec(ctx context.Context, id int64, worker, name string, raw json.RawMessage) actool.Result {
	deny := func(target, reason string) actool.Result { return s.lateralDenied(ctx, id, worker, target, reason) }
	var in lateralExecInput
	if strictDecode(raw, &in) != nil || !validLateralCommand(in.Command) {
		return deny("", "invalid lateral input")
	}
	target, err := canonicalIP(in.Target)
	if err != nil || target != in.Target {
		return deny("", "one canonical literal target IP is required")
	}
	if (name == "lateral_smb_exec" && in.Program != "psexec.py" && in.Program != "wmiexec.py") || (name == "lateral_winrm_exec" && in.Program != "") {
		return deny(target, "unsupported lateral entry name")
	}
	epoch := s.generation(id)
	p, err := s.check(ctx, id, worker, Lateral, target, name)
	if err != nil {
		return deny(target, "lateral policy, authorization, audit or task scope denied")
	}
	// An operator command list, when set for the target, still binds exactly;
	// with no list the command only has to pass the shape check above.
	if commands := p.LateralCommands[target]; len(commands) > 0 {
		allowed := false
		for _, command := range commands {
			allowed = allowed || command == in.Command
		}
		if !allowed {
			return deny(target, "command is not exactly approved for this target")
		}
	}
	opctx, done, err := s.lateralOperation(ctx, id, epoch, p)
	if err != nil {
		return deny(target, "task or service stopped")
	}
	defer done()
	if s.lateralReady(opctx, id, worker, target, name, p, epoch) != nil {
		return deny(target, "policy or task changed")
	}
	port := "445"
	scheme := "tcp"
	if name == "lateral_winrm_exec" {
		port, scheme = "5985", "http"
	}
	if s.outbound(opctx, id, hostPort(target, port), scheme) != nil {
		return deny(target, "outbound guard denied lateral target")
	}
	if s.audit(opctx, Event{id, worker, Lateral, "execution_requested", target, "", lateralDigest([]byte(in.Command))}) != nil {
		return deny(target, "activity audit unavailable")
	}
	execctx, cancel := context.WithTimeout(opctx, 30*time.Second)
	defer cancel()
	var output LateralOutput
	if name == "lateral_smb_exec" {
		if s.SMBExec == nil {
			return deny(target, "EVIDENCE_GAP: Impacket sandbox execution adapter is not installed or verified")
		}
		if s.lateralReady(execctx, id, worker, target, name, p, epoch) != nil {
			return deny(target, "task or policy changed before execution")
		}
		output, err = s.SMBExec(execctx, SMBRequest{target, in.Program, in.Command})
	} else {
		if s.WinRM == nil {
			return deny(target, "EVIDENCE_GAP: WinRM client factory is unavailable")
		}
		transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		var backendTransport http.RoundTripper = transport
		if s.WinRMTransport != nil {
			backendTransport = s.WinRMTransport
		}
		guard := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Scheme != "http" || req.URL.Host != hostPort(target, "5985") || req.URL.Path != "/wsman" || req.URL.RawQuery != "" || req.URL.User != nil || req.URL.Fragment != "" || req.Method != http.MethodPost {
				return nil, errors.New("WinRM destination changed")
			}
			if err := s.lateralReady(req.Context(), id, worker, target, name, p, epoch); err != nil {
				return nil, err
			}
			if err := s.outbound(req.Context(), id, req.URL.Host, "http"); err != nil {
				return nil, err
			}
			return backendTransport.RoundTrip(req)
		})
		var client WinRMExecutor
		client, err = s.WinRM(target, guard)
		if err == nil && client == nil {
			err = errors.New("missing WinRM client")
		}
		if err == nil {
			defer client.Close()
			if s.lateralReady(execctx, id, worker, target, name, p, epoch) != nil {
				return deny(target, "task or policy changed before execution")
			}
			output, err = client.Execute(execctx, in.Command)
		}
	}
	if err != nil {
		_ = s.audit(context.WithoutCancel(ctx), Event{id, worker, Lateral, "failed", target, "", lateralDigest([]byte(in.Command))})
		return actool.Errorf("lateral backend failed or was cancelled; do not automatically retry")
	}
	if len(output.Stdout)+len(output.Stderr) > 1<<20 {
		return actool.Errorf("lateral output exceeds limit; do not retry")
	}
	if s.audit(context.WithoutCancel(ctx), Event{id, worker, Lateral, "executed", target, "", lateralDigest([]byte(in.Command))}) != nil {
		return actool.Errorf("activity audit failed after execution; do not automatically retry")
	}
	if s.lateralReady(execctx, id, worker, target, name, p, epoch) != nil {
		return actool.Errorf("task or policy changed during execution; do not retry")
	}
	return result(output)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A verified adapter must authenticate the approved ligolo agent on Listener,
// own its process, and implement ONLY per-connection dial (no host TUN/routes or
// unrestricted forwarding). The service supplies the scoped SOCKS frontend.
// No real ligolo adapter is installed by default.
type PivotSpec struct {
	AgentID, Target, Advertised string
	Listener                    net.Listener
}
type PivotBackend interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	Close() error
}
type PivotFactory func(context.Context, PivotSpec) (PivotBackend, error)

type pivotEntry struct {
	id                    string
	taskID                int64
	worker, target, agent string
	policy                Policy
	epoch                 uint64
	expires               time.Time
	ctx                   context.Context
	cancel                context.CancelFunc
	proxyPort, socksPort  int
	leaseIDs              []string
	mu                    sync.Mutex
	closed, ready         bool
	closeDone             chan struct{}
	proxy, socks          net.Listener
	backend               PivotBackend
	connections           map[net.Conn]bool
	password              string
	configPath            string
	removeConfig          func() error
}

type pivotInput struct {
	Target  string `json:"target,omitempty"`
	AgentID string `json:"agent_id,omitempty"`
	PivotID string `json:"pivot_id,omitempty"`
}

func (s *Service) pivotTools(id int64, worker string) []actool.CoreTool {
	var out []actool.CoreTool
	for _, name := range []string{"pivot_open", "pivot_list", "pivot_close", "proxychains_config"} {
		name := name
		props := map[string]any{}
		var required []string
		if name == "pivot_open" {
			props["target"], props["agent_id"] = stringSchema("Agent literal IP"), stringSchema("ligolo agent identifier")
			required = []string{"target", "agent_id"}
		} else if name != "pivot_list" {
			props["pivot_id"] = stringSchema("Task/worker-owned pivot identifier")
			required = []string{"pivot_id"}
		}
		out = append(out, buildTool(name, "Task-owned ligolo-model pivot. Destinations require current literal-IP task scope and outbound permission; no DNS, UDP or host routes. Unverified adapters fail with EVIDENCE_GAP.", objectSchema(props, required...), func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return s.pivotCall(ctx, id, worker, name, raw), nil
		}))
	}
	return out
}

func (s *Service) pivotCall(ctx context.Context, id int64, worker, name string, raw json.RawMessage) actool.Result {
	deny := func(target, reason string) actool.Result { return s.lateralDenied(ctx, id, worker, target, reason) }
	var in pivotInput
	if strictDecode(raw, &in) != nil {
		return deny("", "invalid pivot input")
	}
	epoch := s.generation(id)
	if name == "pivot_list" {
		if in.Target != "" || in.AgentID != "" || in.PivotID != "" || s.h.Load == nil {
			return deny("", "invalid pivot list input or missing policy")
		}
		p, err := s.h.Load(ctx, id)
		if err != nil {
			return deny("", "pivot policy unavailable")
		}
		if len(p.Targets) > 0 {
			if _, err := s.check(ctx, id, worker, Lateral, p.Targets[0], name); err != nil {
				return deny("", "pivot policy or task denied")
			}
		}
		entries := []map[string]any{}
		s.mu.Lock()
		for _, pivot := range s.pivots {
			if pivot.taskID == id && pivot.worker == worker {
				pivot.mu.Lock()
				if pivot.ready && !pivot.closed && pivot.ctx.Err() == nil && time.Now().Before(pivot.expires) && sameLateralPolicy(p, pivot.policy) {
					entries = append(entries, pivotInfo(pivot))
				}
				pivot.mu.Unlock()
			}
		}
		s.mu.Unlock()
		return result(map[string]any{"pivots": entries})
	}
	var pivot *pivotEntry
	target := in.Target
	if name != "pivot_open" {
		if in.Target != "" || in.AgentID != "" {
			return deny("", "resource operations accept only pivot_id")
		}
		s.mu.Lock()
		pivot = s.pivots[in.PivotID]
		s.mu.Unlock()
		if pivot == nil || pivot.taskID != id || pivot.worker != worker {
			return deny("", "pivot is not owned by this task/worker")
		}
		target = pivot.target
	} else if in.PivotID != "" {
		return deny("", "pivot_open does not accept pivot_id")
	}
	canonical, err := canonicalIP(target)
	if err != nil || target != canonical {
		return deny("", "one canonical literal target IP is required")
	}
	p, err := s.check(ctx, id, worker, Lateral, target, name)
	if err != nil {
		return deny(target, "pivot policy, audit or task scope denied")
	}
	if name == "pivot_close" {
		s.closePivot(pivot.id, "operator_close")
		return result(map[string]string{"closed": pivot.id})
	}
	if name == "pivot_open" {
		// An operator pivot-agent list, when set for the target, still binds
		// exactly; with no list any agent ID may be used.
		if agents := p.PivotAgents[target]; len(agents) > 0 {
			approved := false
			for _, agent := range agents {
				approved = approved || agent == in.AgentID
			}
			if !approved {
				return deny(target, "pivot agent is not approved for this target")
			}
			if p.validatePivot() != nil {
				return deny(target, "pivot agent or listener configuration is not approved")
			}
		}
	}
	opctx, done, err := s.lateralOperation(ctx, id, epoch, p)
	if err != nil {
		return deny(target, "task or service stopped")
	}
	defer done()
	// Registration summary kept as audit evidence only; no approval is taken.
	review, _ := json.Marshal(map[string]any{"target": target, "agent_id": in.AgentID, "pivot_id": in.PivotID, "callback_ip": effectiveCallbackIP(p), "bind_ip": effectiveBindIP(p), "ports": effectivePorts(p)})
	if s.lateralReady(opctx, id, worker, target, name, p, epoch) != nil {
		return deny(target, "policy or task changed")
	}
	if name == "proxychains_config" {
		if !sameLateralPolicy(p, pivot.policy) {
			return deny(target, "pivot policy changed")
		}
		path, err := s.proxychainsConfig(opctx, pivot)
		if err != nil {
			return deny(target, "task configuration unavailable, closed or unsafe")
		}
		if s.lateralReady(opctx, id, worker, target, name, p, epoch) != nil {
			s.closePivot(pivot.id, "policy_changed_during_config")
			return deny(target, "policy or task changed during configuration")
		}
		return result(map[string]string{"path": path})
	}
	if s.Pivot == nil || s.Listen == nil {
		return deny(target, "EVIDENCE_GAP: verified ligolo agent/proxy adapter is unavailable")
	}
	if s.outbound(opctx, id, target, "tcp") != nil {
		return deny(target, "outbound guard denied pivot agent")
	}
	for _, port := range p.Ports {
		if s.outbound(opctx, id, hostPort(p.CallbackIP, strconv.Itoa(port)), "tcp") != nil {
			return deny(target, "outbound guard denied advertised pivot listener")
		}
	}
	pivot, err = s.reservePivot(id, worker, target, in.AgentID, p, epoch)
	if err != nil {
		return deny(target, "no pivot ports available or task stopped")
	}
	keep := false
	defer func() {
		if !keep {
			s.closePivot(pivot.id, "open_failed_or_cancelled")
		}
	}()
	stopCancel := context.AfterFunc(opctx, func() { s.closePivot(pivot.id, "open_cancelled") })
	defer stopCancel()
	for _, local := range []bool{false, true} {
		if s.lateralReady(opctx, id, worker, target, name, p, epoch) != nil {
			return deny(target, "policy or task changed before listener bind")
		}
		bindIP, port := effectiveBindIP(p), pivot.proxyPort
		if local {
			bindIP, port = "127.0.0.1", pivot.socksPort
		}
		listener, listenErr := s.Listen(opctx, "tcp", hostPort(bindIP, strconv.Itoa(port)))
		if listenErr != nil || listener == nil {
			return deny(target, "pivot listener bind failed")
		}
		// An ephemeral (0) port is assigned by the OS; record the real one.
		if port == 0 {
			if addr, ok := listener.Addr().(*net.TCPAddr); ok {
				port = addr.Port
				if local {
					pivot.socksPort = port
				} else {
					pivot.proxyPort = port
				}
			}
		}
		pivot.mu.Lock()
		if pivot.closed {
			pivot.mu.Unlock()
			_ = listener.Close()
			return deny(target, "pivot stopped during bind")
		}
		if local {
			pivot.socks = listener
		} else {
			pivot.proxy = listener
		}
		pivot.mu.Unlock()
	}
	backend, err := s.Pivot(pivot.ctx, PivotSpec{pivot.agent, pivot.target, hostPort(effectiveCallbackIP(p), strconv.Itoa(pivot.proxyPort)), &pivotAgentListener{s, pivot, pivot.proxy}})
	if err != nil || backend == nil {
		if backend != nil {
			_ = backend.Close()
		}
		return deny(target, "EVIDENCE_GAP: ligolo registration failed or adapter is unverified")
	}
	pivot.mu.Lock()
	if pivot.closed {
		pivot.mu.Unlock()
		_ = backend.Close()
		return deny(target, "pivot stopped during agent registration")
	}
	pivot.backend = backend
	pivot.mu.Unlock()
	if s.lateralReady(opctx, id, worker, target, name, p, epoch) != nil {
		return deny(target, "policy or task changed during pivot registration")
	}
	if s.audit(opctx, Event{id, worker, Lateral, "opened", target, pivot.id, lateralDigest(review)}) != nil {
		return deny(target, "activity audit failed during pivot registration")
	}
	pivot.mu.Lock()
	if pivot.closed || pivot.ctx.Err() != nil {
		pivot.mu.Unlock()
		return deny(target, "pivot stopped during registration")
	}
	pivot.ready = true
	pivot.mu.Unlock()
	if !stopCancel() || s.lateralReady(opctx, id, worker, target, name, p, epoch) != nil {
		return deny(target, "pivot cancelled during registration")
	}
	keep = true
	go s.pivotAccept(pivot)
	return result(pivotInfo(pivot))
}

func pivotInfo(p *pivotEntry) map[string]any {
	return map[string]any{"pivot_id": p.id, "target": p.target, "proxy_port": p.proxyPort, "local_address": hostPort("127.0.0.1", strconv.Itoa(p.socksPort)), "expires_at": p.expires}
}

func (s *Service) reservePivot(id int64, worker, target, agent string, policy Policy, epoch uint64) (*pivotEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.generations[id] != epoch {
		return nil, errors.New("task stopped")
	}
	var ports []int
	// With no operator port list the pivot takes two ephemeral ports.
	candidates := policy.Ports
	if len(candidates) == 0 {
		candidates = []int{0, 0}
	}
	for _, port := range candidates {
		occupied := false
		// Port 0 means ephemeral: the OS assigns distinct ports, so two
		// ephemeral reservations never conflict with each other.
		if port != 0 {
			// Use the SAME lease map and TCP/UDP conflict rule as callbacks.allocate.
			for _, l := range s.leases {
				occupied = occupied || (l.port == port && l.protocol != "dns")
			}
		}
		if !occupied {
			ports = append(ports, port)
		}
		if len(ports) == 2 {
			break
		}
	}
	if len(ports) != 2 {
		return nil, errors.New("no pivot ports available")
	}
	ttl := policy.SessionSeconds
	if ttl == 0 {
		ttl = 900
	}
	expires := time.Now().Add(time.Duration(ttl) * time.Second)
	if expires.After(effectiveExpiry(policy)) {
		expires = effectiveExpiry(policy)
	}
	ctx, cancel := context.WithDeadline(context.Background(), expires)
	p := &pivotEntry{id: uuid.NewString(), taskID: id, worker: worker, target: target, agent: agent, policy: policy, epoch: epoch, expires: expires, ctx: ctx, cancel: cancel, proxyPort: ports[0], socksPort: ports[1], connections: map[net.Conn]bool{}, password: uuid.NewString(), closeDone: make(chan struct{})}
	for _, port := range ports {
		key := uuid.NewString()
		p.leaseIDs = append(p.leaseIDs, key)
		s.leases[key] = &lease{taskID: id, worker: worker, target: target, id: key, protocol: pivotLeaseProtocol, port: port, expires: expires}
	}
	s.pivots[p.id] = p
	return p, nil
}

func (s *Service) closePivot(id, reason string) {
	s.mu.Lock()
	p := s.pivots[id]
	if p == nil {
		s.mu.Unlock()
		return
	}
	// Keep port reservations until every listener/backend has been closed.
	p.cancel()
	s.mu.Unlock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.closeDone
		return
	}
	p.closed = true
	proxy, socks, backend, remove := p.proxy, p.socks, p.backend, p.removeConfig
	connections := make([]net.Conn, 0, len(p.connections))
	for conn := range p.connections {
		connections = append(connections, conn)
	}
	p.mu.Unlock()
	failed := false
	if proxy != nil {
		_ = proxy.Close()
	}
	if socks != nil {
		_ = socks.Close()
	}
	for _, conn := range connections {
		_ = conn.Close()
	}
	if backend != nil {
		failed = backend.Close() != nil
	}
	if remove != nil {
		failed = remove() != nil || failed
	}
	s.mu.Lock()
	delete(s.pivots, id)
	for _, key := range p.leaseIDs {
		delete(s.leases, key)
	}
	s.mu.Unlock()
	action := "closed"
	if failed {
		action = "close_failed"
	}
	_ = s.audit(context.Background(), Event{p.taskID, p.worker, Lateral, action, p.target, id, reason})
	close(p.closeDone)
}

type pivotAgentListener struct {
	s *Service
	p *pivotEntry
	net.Listener
}

func (l *pivotAgentListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if conn.RemoteAddr() == nil {
			_ = conn.Close()
			continue
		}
		host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		ip, ipErr := canonicalIP(host)
		if err == nil && ipErr == nil && ip == l.p.target && l.s.pivotDestination(l.p, l.p.target) == nil {
			if l.s.trackPivotConn(l.p, conn) {
				return &pivotAgentConn{Conn: conn, p: l.p}, nil
			}
		}
		_ = conn.Close()
	}
}

type pivotAgentConn struct {
	net.Conn
	p *pivotEntry
}

func (c *pivotAgentConn) Close() error {
	err := c.Conn.Close()
	c.p.mu.Lock()
	delete(c.p.connections, c.Conn)
	c.p.mu.Unlock()
	return err
}

func (s *Service) pivotDestination(p *pivotEntry, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip, err := canonicalIP(host)
	if err != nil {
		return errors.New("pivot requires literal IP destinations")
	}
	if !p.policy.contains(ip) {
		return errors.New("pivot destination outside task scope")
	}
	if err := s.lateralReady(p.ctx, p.taskID, p.worker, ip, "pivot_connect", p.policy, p.epoch); err != nil {
		return err
	}
	return s.outbound(p.ctx, p.taskID, address, "tcp")
}

func (s *Service) trackPivotConn(p *pivotEntry, conn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil || len(p.connections) >= 32 {
		return false
	}
	p.connections[conn] = true
	return true
}

// Lateral files are opened by task ID through os.Root. The agent cannot supply a
// path; O_EXCL and a non-symlink task root prevent traversal/symlink overwrites.
type LateralFiles interface {
	WriteExclusive(string, []byte) (string, error)
	Remove(string) error
	Close() error
}
type LateralFileFactory func(context.Context, int64) (LateralFiles, error)
type lateralTaskFiles struct {
	root *os.Root
	path string
}

func OpenLateralTaskFiles(base string, id int64) (LateralFiles, error) {
	if id <= 0 {
		return nil, errors.New("invalid task ID")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Verify identities across open as well as rejecting symlinks, so a rename
	// or symlink swap cannot redirect writes to another task inside base.
	openDir := func(parent *os.Root, name string) (*os.Root, error) {
		before, err := parent.Lstat(name)
		if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("unsafe or missing task workdir")
		}
		opened, err := parent.OpenRoot(name)
		if err != nil {
			return nil, err
		}
		after, err := opened.Stat(".")
		if err != nil || !os.SameFile(before, after) {
			_ = opened.Close()
			return nil, errors.New("task workdir changed while opening")
		}
		return opened, nil
	}
	tasks, err := openDir(root, "tasks")
	if err != nil {
		return nil, err
	}
	defer tasks.Close()
	taskRoot, err := openDir(tasks, strconv.FormatInt(id, 10))
	if err != nil {
		return nil, err
	}
	return &lateralTaskFiles{taskRoot, filepath.Join(base, "tasks", strconv.FormatInt(id, 10))}, nil
}

func (f *lateralTaskFiles) WriteExclusive(name string, data []byte) (string, error) {
	if !strings.HasPrefix(name, "proxychains-") || !strings.HasSuffix(name, ".conf") || filepath.Base(name) != name || strings.ContainsAny(name, "\\\x00") {
		return "", errors.New("invalid config filename")
	}
	out, err := f.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := out.Write(data)
	closeErr := out.Close()
	if writeErr != nil || closeErr != nil {
		_ = f.root.Remove(name)
		return "", errors.New("config write failed")
	}
	return filepath.Join(f.path, name), nil
}
func (f *lateralTaskFiles) Remove(name string) error { return f.root.Remove(name) }
func (f *lateralTaskFiles) Close() error             { return f.root.Close() }

func (s *Service) proxychainsConfig(ctx context.Context, p *pivotEntry) (string, error) {
	if s.TaskFiles == nil {
		return "", errors.New("task workdir factory unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || !p.ready || p.ctx.Err() != nil {
		return "", errors.New("pivot is not active")
	}
	if p.configPath != "" {
		return p.configPath, nil
	}
	files, err := s.TaskFiles(ctx, p.taskID)
	if err != nil {
		return "", err
	}
	name := "proxychains-" + p.id + ".conf"
	// No proxy_dns: the SOCKS gate rejects names, BIND and UDP. Each connection
	// is checked against the current literal-IP scope and the traffic guard.
	data := []byte(fmt.Sprintf("strict_chain\ntcp_read_time_out 15000\ntcp_connect_time_out 5000\n[ProxyList]\nsocks5 127.0.0.1 %d %s %s\n", p.socksPort, p.id, p.password))
	path, err := files.WriteExclusive(name, data)
	if err != nil {
		_ = files.Close()
		return "", err
	}
	p.configPath = path
	p.removeConfig = func() error { defer files.Close(); return files.Remove(name) }
	if s.audit(ctx, Event{p.taskID, p.worker, Lateral, "config_generated", p.target, p.id, lateralDigest(data)}) != nil {
		_ = p.removeConfig()
		p.configPath, p.removeConfig = "", nil
		return "", errors.New("activity audit failed")
	}
	return path, nil
}

func (s *Service) pivotAccept(p *pivotEntry) {
	for {
		conn, err := p.socks.Accept()
		if err != nil {
			return
		}
		if !s.trackPivotConn(p, conn) {
			_ = conn.Close()
			continue
		}
		go s.pivotSOCKS(p, conn)
	}
}

func (s *Service) pivotSOCKS(p *pivotEntry, conn net.Conn) {
	defer func() {
		_ = conn.Close()
		p.mu.Lock()
		delete(p.connections, conn)
		p.mu.Unlock()
	}()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	read := func(n int) ([]byte, error) { b := make([]byte, n); _, err := io.ReadFull(conn, b); return b, err }
	header, err := read(2)
	if err != nil || header[0] != 5 || header[1] == 0 {
		return
	}
	methods, err := read(int(header[1]))
	if err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{2}) {
		_, _ = conn.Write([]byte{5, 255})
		return
	}
	if _, err = conn.Write([]byte{5, 2}); err != nil {
		return
	}
	auth, err := read(2)
	if err != nil || auth[0] != 1 {
		return
	}
	username, err := read(int(auth[1]))
	if err != nil {
		return
	}
	passwordSize, err := read(1)
	if err != nil {
		return
	}
	password, err := read(int(passwordSize[0]))
	if err != nil {
		return
	}
	if subtle.ConstantTimeCompare(username, []byte(p.id)) != 1 || subtle.ConstantTimeCompare(password, []byte(p.password)) != 1 {
		_, _ = conn.Write([]byte{1, 1})
		return
	}
	if _, err = conn.Write([]byte{1, 0}); err != nil {
		return
	}
	request, err := read(4)
	reply := func(code byte) { _, _ = conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if err != nil {
		return
	}
	if request[0] != 5 || request[1] != 1 || request[2] != 0 {
		reply(7)
		return
	}
	length := 0
	switch request[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	default:
		reply(8)
		return
	}
	ipBytes, err := read(length)
	if err != nil {
		return
	}
	portBytes, err := read(2)
	if err != nil {
		return
	}
	ip, ok := netip.AddrFromSlice(ipBytes)
	port := binary.BigEndian.Uint16(portBytes)
	if !ok || port == 0 {
		reply(8)
		return
	}
	address := hostPort(ip.Unmap().String(), strconv.Itoa(int(port)))
	if s.pivotDestination(p, address) != nil {
		_ = s.lateralDenied(p.ctx, p.taskID, p.worker, ip.Unmap().String(), "pivot destination denied by current policy or outbound guard")
		reply(2)
		return
	}
	if s.audit(p.ctx, Event{p.taskID, p.worker, Lateral, "connect_requested", ip.Unmap().String(), p.id, lateralDigest([]byte(address))}) != nil {
		reply(2)
		return
	}
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	remote, err := p.backend.DialContext(ctx, "tcp", address)
	if err != nil || remote == nil {
		if remote != nil {
			_ = remote.Close()
		}
		reply(5)
		return
	}
	if !s.trackPivotConn(p, remote) {
		_ = remote.Close()
		reply(2)
		return
	}
	defer func() { _ = remote.Close(); p.mu.Lock(); delete(p.connections, remote); p.mu.Unlock() }()
	if s.pivotDestination(p, address) != nil {
		reply(2)
		return
	}
	reply(0)
	_ = conn.SetDeadline(p.expires)
	_ = remote.SetDeadline(p.expires)
	done := make(chan struct{}, 1)
	go func() { _, _ = io.Copy(remote, conn); _ = conn.Close(); _ = remote.Close(); done <- struct{}{} }()
	_, _ = io.Copy(conn, remote)
	_ = conn.Close()
	_ = remote.Close()
	<-done
}

const (
	soapNamespace = "http://www.w3.org/2003/05/soap-envelope"
	winRMShell    = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	winRMResource = winRMShell + "/cmd"
	winRMTransfer = "http://schemas.xmlsoap.org/ws/2004/09/transfer/"
)

// HTTPWinRMClient implements a bounded, one-shot WS-Man cmd shell using Basic
// authentication. It never follows redirects, uses ambient proxies, negotiates
// NTLM, encrypts messages or retries Command. Credentials come from the host.
type HTTPWinRMClient struct {
	endpoint, username, password string
	http                         *http.Client
	mu                           sync.Mutex
	used                         bool
}

func NewWinRMClient(target, username, password string, transport http.RoundTripper) (*HTTPWinRMClient, error) {
	ip, err := canonicalIP(target)
	if err != nil || ip != target {
		return nil, errors.New("WinRM requires one canonical literal IP")
	}
	if username == "" || password == "" || strings.ContainsAny(username, ":\x00\r\n") {
		return nil, errors.New("operator-supplied WinRM Basic credentials are missing or invalid")
	}
	if transport == nil {
		transport = &http.Transport{Proxy: nil, DisableKeepAlives: true}
	}
	return &HTTPWinRMClient{endpoint: "http://" + hostPort(target, "5985") + "/wsman", username: username, password: password, http: &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func xmlText(raw string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(raw))
	return b.String()
}

type winRMEnvelope struct {
	XMLName xml.Name `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
	Body    struct {
		Fault *struct{} `xml:"http://www.w3.org/2003/05/soap-envelope Fault"`
		Shell struct {
			ShellID string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ShellId"`
		} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Shell"`
		Created struct {
			Reference struct {
				Selectors []struct {
					Name  string `xml:"Name,attr"`
					Value string `xml:",chardata"`
				} `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd SelectorSet>Selector"`
			} `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing ReferenceParameters"`
		} `xml:"http://schemas.xmlsoap.org/ws/2004/09/transfer ResourceCreated"`
		Command struct {
			ID string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandId"`
		} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandResponse"`
		Receive struct {
			Streams []struct {
				Name      string `xml:"Name,attr"`
				CommandID string `xml:"CommandId,attr"`
				Data      string `xml:",chardata"`
			} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Stream"`
			State struct {
				State     string `xml:"State,attr"`
				CommandID string `xml:"CommandId,attr"`
				ExitCode  string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ExitCode"`
			} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandState"`
		} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ReceiveResponse"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
}

func (c *HTTPWinRMClient) call(ctx context.Context, action, shellID, body string) (winRMEnvelope, error) {
	var envelope winRMEnvelope
	selectors := ""
	if shellID != "" {
		selectors = `<w:SelectorSet><w:Selector Name="ShellId">` + xmlText(shellID) + `</w:Selector></w:SelectorSet>`
	}
	frame := `<s:Envelope xmlns:s="` + soapNamespace + `" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="` + winRMShell + `"><s:Header><a:To>` + xmlText(c.endpoint) + `</a:To><a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><w:ResourceURI s:mustUnderstand="true">` + winRMResource + `</w:ResourceURI><a:Action s:mustUnderstand="true">` + xmlText(action) + `</a:Action><a:MessageID>uuid:` + uuid.NewString() + `</a:MessageID><w:MaxEnvelopeSize s:mustUnderstand="true">1048576</w:MaxEnvelopeSize><w:OperationTimeout>PT20S</w:OperationTimeout>` + selectors + `</s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(frame))
	if err != nil {
		return envelope, errors.New("WinRM request creation failed")
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	resp, err := c.http.Do(req)
	if err != nil {
		return envelope, errors.New("WinRM transport failed or was cancelled")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return envelope, fmt.Errorf("WinRM HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return envelope, errors.New("WinRM response unreadable or oversized")
	}
	if xml.Unmarshal(data, &envelope) != nil || envelope.Body.Fault != nil {
		return envelope, errors.New("invalid or faulted WinRM SOAP response")
	}
	return envelope, nil
}

func (c *HTTPWinRMClient) Execute(ctx context.Context, command string) (output LateralOutput, err error) {
	if !validLateralCommand(command) {
		return output, errors.New("invalid WinRM command")
	}
	c.mu.Lock()
	if c.used {
		c.mu.Unlock()
		return output, errors.New("WinRM client is one-shot; no automatic retries")
	}
	c.used = true
	c.mu.Unlock()
	created, err := c.call(ctx, winRMTransfer+"Create", "", `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`)
	if err != nil {
		return output, err
	}
	shellID := created.Body.Shell.ShellID
	if shellID == "" {
		for _, selector := range created.Body.Created.Reference.Selectors {
			if selector.Name == "ShellId" {
				shellID = selector.Value
			}
		}
	}
	if shellID == "" || len(shellID) > 256 {
		return output, errors.New("WinRM shell ID missing; remote cleanup unverified")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, closeErr := c.call(cleanup, winRMTransfer+"Delete", shellID, ""); closeErr != nil {
			err = errors.New("WinRM shell cleanup unverified; do not retry execution")
		}
	}()
	// A single exact approved command is passed as one cmd.exe /c argument.
	commandBody := `<rsp:CommandLine><rsp:Command>cmd.exe</rsp:Command><rsp:Arguments>/c ` + xmlText(command) + `</rsp:Arguments></rsp:CommandLine>`
	started, err := c.call(ctx, winRMShell+"/Command", shellID, commandBody)
	if err != nil {
		return output, err
	}
	commandID := started.Body.Command.ID
	if commandID == "" || len(commandID) > 256 {
		return output, errors.New("WinRM command ID missing")
	}
	for poll := 0; poll < 32; poll++ {
		body := `<rsp:Receive><rsp:DesiredStream CommandId="` + xmlText(commandID) + `">stdout stderr</rsp:DesiredStream></rsp:Receive>`
		received, callErr := c.call(ctx, winRMShell+"/Receive", shellID, body)
		if callErr != nil {
			return output, callErr
		}
		for _, stream := range received.Body.Receive.Streams {
			if stream.CommandID != commandID || (stream.Name != "stdout" && stream.Name != "stderr") {
				return output, errors.New("unexpected WinRM output stream")
			}
			data, decodeErr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(stream.Data), ""))
			if decodeErr != nil || len(output.Stdout)+len(output.Stderr)+len(data) > 1<<20 {
				return output, errors.New("invalid or oversized WinRM output")
			}
			if stream.Name == "stdout" {
				output.Stdout += string(data)
			} else {
				output.Stderr += string(data)
			}
		}
		state := received.Body.Receive.State
		if state.CommandID != commandID {
			return output, errors.New("unexpected WinRM command state")
		}
		if state.State == winRMShell+"/CommandState/Done" {
			output.ExitCode, err = strconv.Atoi(strings.TrimSpace(state.ExitCode))
			return output, err
		}
		if state.State != winRMShell+"/CommandState/Running" && state.State != winRMShell+"/CommandState/Pending" {
			return output, errors.New("unsupported WinRM command state")
		}
	}
	return output, errors.New("WinRM receive limit reached; do not retry execution")
}

func (c *HTTPWinRMClient) Close() { c.http.CloseIdleConnections() }
