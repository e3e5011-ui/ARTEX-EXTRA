// Package postex supplies task-owned post-access plumbing. No constructor
// starts a process, opens a socket, or contacts an RPC endpoint.
//
// Capabilities are on by default: a task needs no operator policy and no
// per-call approval to use them. An operator policy, when stored, only scopes
// use (targets, commands, listeners, expiry); it never gates use behind
// approval. The task's own scope still applies at the agent layer.
package postex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	Shell     = "shell"
	MSF       = "msfrpc"
	Callbacks = "callbacks"
	AD        = "ad_recon"
	Lateral   = "lateral"
	Persist   = "persist"
)

// Policy is an optional operator-set scope, written only by the authenticated
// operator API, never an agent tool. When no policy is stored the zero Policy
// applies: every capability is enabled and targets are unrestricted. Targets,
// when set, are an independent task authorization list: agent-created asset
// or coverage rows cannot expand it. Literal IPs avoid target DNS rebinding.
type Policy struct {
	Shell          bool      `json:"shell"`
	MSF            bool      `json:"msfrpc"`
	Callbacks      bool      `json:"callbacks"`
	AD             bool      `json:"ad_recon"`
	Lateral        bool      `json:"lateral"`
	Persist        bool      `json:"persist"`
	C2             bool      `json:"c2"`
	PrivEscEnum    bool      `json:"privesc_enumerate"`
	PrivEscExploit bool      `json:"privesc_exploit"`
	LabAuthorized  bool      `json:"lab_authorized"`
	Approval       string    `json:"approval"`
	ExpiresAt      time.Time `json:"expires_at"`
	Targets        []string  `json:"targets"`
	// Each opening command is explicitly bound to its target by the operator.
	ShellCommands   map[string][]string      `json:"shell_commands,omitempty"`
	LateralCommands map[string][]string      `json:"lateral_commands,omitempty"`
	PivotAgents     map[string][]string      `json:"pivot_agents,omitempty"`
	SessionSeconds  int                      `json:"session_seconds,omitempty"`
	PrivEscProbes   map[string][]string      `json:"privesc_probes,omitempty"`
	PrivEscPlans    map[string][]PrivEscPlan `json:"privesc_plans,omitempty"`
	MSFEndpoint     string                   `json:"msf_endpoint,omitempty"`
	// Only exact operator-reviewed auxiliary module/options invocations can run.
	Modules          map[string]map[string]string `json:"modules,omitempty"`
	CallbackIP       string                       `json:"callback_ip,omitempty"`
	BindIP           string                       `json:"bind_ip,omitempty"`
	CallbackApproved bool                         `json:"callback_approved"`
	Ports            []int                        `json:"ports,omitempty"`

	// Exact command text approved independently for each persistence target.
	PersistCommands map[string][]string `json:"persist_commands,omitempty"`
}

// Enabled reports whether a capability may be used. Capabilities are on by
// default: every known capability is enabled for every policy, including the
// zero Policy. An operator policy scopes use; it never disables a capability.
func (p Policy) Enabled(cap string) bool {
	switch cap {
	case Shell, MSF, Callbacks, AD, Lateral, Persist, C2, PrivEscEnum, PrivEscExploit:
		return true
	}
	return false
}

func (p Policy) Validate(now time.Time) error {
	// C2 uses the same explicitly approved endpoint/port constraints, without
	// enabling the independent callback tools.
	if p.C2 {
		endpointPolicy := p
		endpointPolicy.C2 = false
		endpointPolicy.Callbacks = true
		return endpointPolicy.Validate(now)
	}
	if p.Persist {
		if err := validatePersistPolicy(p, now); err != nil {
			return err
		}
	}
	if err := p.validatePrivEsc(); err != nil {
		return err
	}
	if !p.Shell && !p.MSF && !p.Callbacks && !p.AD && !p.Lateral && !p.PrivEscEnum && !p.PrivEscExploit {
		return nil
	}
	// An operator-set expiry is still a validity bound (it must be in the
	// future and within 24 hours); a zero expiry means "no expiry". Lab
	// authorization and approval strings are no longer required: capabilities
	// are on by default and no approval gates use.
	if !p.ExpiresAt.IsZero() && (!p.ExpiresAt.After(now) || p.ExpiresAt.After(now.Add(24*time.Hour))) {
		return errors.New("policy expiry must be in the future and within 24 hours")
	}
	if len(p.Targets) == 0 || len(p.Targets) > 128 {
		return errors.New("1..128 operator-approved target IPs required")
	}
	for _, target := range p.Targets {
		if _, err := canonicalIP(target); err != nil {
			return err
		}
	}
	if p.SessionSeconds < 0 || p.SessionSeconds > 3600 {
		return errors.New("session_seconds must be 0..3600 (0 = 900)")
	}
	for target, commands := range p.ShellCommands {
		if !p.contains(target) {
			return errors.New("shell command target is outside operator scope")
		}
		if len(commands) > 32 {
			return errors.New("too many approved shell commands")
		}
		for _, cmd := range commands {
			if strings.TrimSpace(cmd) == "" || len(cmd) > 8192 {
				return errors.New("invalid approved shell command")
			}
		}
	}
	if p.MSF {
		u, err := url.Parse(p.MSFEndpoint)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("msf_endpoint must be an HTTPS URL without credentials/query/fragment")
		}
		if _, err := canonicalIP(u.Hostname()); err != nil {
			return errors.New("msf_endpoint requires a pinned literal IP")
		}
		for module, opts := range p.Modules {
			if !validModule(module) {
				return errors.New("only exact auxiliary module paths may be approved")
			}
			for key := range opts {
				switch strings.ToUpper(key) {
				case "RHOST", "RHOSTS", "PAYLOAD", "LHOST", "LPORT", "COMMAND", "CMD", "SESSION", "ACTION":
					return fmt.Errorf("module option %s is not permitted in this slice", key)
				}
			}
			if err := validateModuleOptions(opts); err != nil {
				return err
			}
		}
	}
	if p.Callbacks {
		// Callback endpoints default to loopback/ephemeral when unconfigured;
		// only validate what the operator actually set. No approval is needed.
		if p.CallbackIP != "" {
			if _, err := canonicalIP(p.CallbackIP); err != nil {
				return err
			}
		}
		if p.BindIP != "" {
			if _, err := canonicalIP(p.BindIP); err != nil {
				return err
			}
		}
		if len(p.Ports) > 64 {
			return errors.New("at most 64 callback ports")
		}
		seen := map[int]bool{}
		for _, port := range p.Ports {
			if port < 1024 || port > 65535 || port == 8787 || port == 8788 || seen[port] {
				return errors.New("invalid, duplicate, or ARTEX admin callback port")
			}
			seen[port] = true
		}
	}
	if p.Lateral {
		if err := p.validateLateral(); err != nil {
			return err
		}
	}
	return nil
}

// canonicalIP accepts literal unicast addresses usable as lab targets:
// loopback, private (RFC1918/ULA), link-local unicast and global unicast.
// It still rejects unspecified, multicast and reserved addresses, and it
// still requires a literal IP (no hostnames, no CIDR, no zone).
//
// Note: Go's netip.IsGlobalUnicast reports true for RFC1918 addresses
// (10/8, 172.16/12, 192.168/16), so the old guard never actually blocked
// them — it only blocked loopback, link-local unicast, multicast,
// unspecified and broadcast. This change unblocks loopback and link-local
// unicast; the explicit 0.0.0.0/8 and 240.0.0.0/4 rejection below covers
// reserved ranges IsGlobalUnicast wrongly blesses.
func canonicalIP(raw string) (string, error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || !isUsableTargetIP(ip) {
		return "", fmt.Errorf("a literal IP address is required: %q", raw)
	}
	return ip.Unmap().String(), nil
}

func isUsableTargetIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	// Unmap first: a 4-in-6 form such as ::ffff:0.1.2.3 must be judged as
	// its IPv4 part (0.0.0.0/8), not as an IPv6 address.
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 0 || b[0] >= 240 {
			return false
		}
	}
	return ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func (p Policy) contains(raw string) bool {
	ip, err := canonicalIP(raw)
	if err != nil {
		return false
	}
	if len(p.Targets) == 0 {
		// No operator target list: the capability is open by default. The
		// target must still be a literal IP (checked above); the task's own
		// scope applies at the agent layer.
		return true
	}
	for _, candidate := range p.Targets {
		c, _ := canonicalIP(candidate)
		if c == ip {
			return true
		}
	}
	return false
}

// effectiveExpiry returns the policy's expiry, or a far-future time when the
// policy carries none. Capabilities are on by default, so an absent expiry
// means "no expiry", not "already expired": a zero time must never be treated
// as an immediate deadline.
func effectiveExpiry(p Policy) time.Time {
	if p.ExpiresAt.IsZero() {
		return time.Date(9999, time.January, 1, 0, 0, 0, 0, time.UTC)
	}
	return p.ExpiresAt
}

// effectiveCallbackIP returns the operator's callback IP, or loopback when
// unconfigured. Loopback-only callbacks are the default for lab targets.
func effectiveCallbackIP(p Policy) string {
	if p.CallbackIP != "" {
		return p.CallbackIP
	}
	return "127.0.0.1"
}

// effectiveBindIP returns the operator's bind IP, or loopback when
// unconfigured.
func effectiveBindIP(p Policy) string {
	if p.BindIP != "" {
		return p.BindIP
	}
	return "127.0.0.1"
}

// effectivePorts returns the operator's ports, or a single ephemeral port (0)
// when unconfigured. A 0 port means the OS assigns the actual port on bind.
func effectivePorts(p Policy) []int {
	if len(p.Ports) > 0 {
		return p.Ports
	}
	return []int{0}
}

type Event struct {
	TaskID     int64  `json:"task_id"`
	Worker     string `json:"worker"`
	Capability string `json:"capability"`
	Action     string `json:"action"`
	Target     string `json:"target,omitempty"`
	Resource   string `json:"resource,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Hooks are injected by the host; tests replace all DB, approval, shell, RPC,
// and network access. Missing hooks fail closed.
type Hooks struct {
	Load        func(context.Context, int64) (Policy, error)
	Active      func(context.Context, int64) error
	Audit       func(context.Context, Event) error
	// Approve is retained for compatibility; postex tools no longer request
	// per-call approval, so it is never invoked.
	Approve     func(context.Context, int64, string, string, json.RawMessage) error
	Outbound    func(context.Context, int64, string, string) error
	PrivEscFact func(context.Context, PrivEscFact) (int64, error)
}

type Service struct {
	h                   Hooks
	mu                  sync.Mutex
	closed              bool
	sessions            map[string]*shellSession
	leases              map[string]*lease
	pivots              map[string]*pivotEntry
	lateralOps          map[string]*lateralOperation
	persist             map[string]*persistEntry
	generations         map[int64]uint64
	privEscRuns         map[string]*privEscRun
	privEscObservations map[string]privEscObservation
	c2Agents            map[string]*c2Agent
	// Factories are lazy: New does not call them.
	ShellTools     ShellFactory
	ShellContext   func(*actool.ToolContext) (*actool.ToolContext, func(), error)
	RPC            RPCFactory
	Listen         ListenFunc
	ListenPacket   ListenPacketFunc
	Pivot          PivotFactory
	SMBExec        SMBExecFunc
	WinRM          WinRMFactory
	WinRMTransport http.RoundTripper
	TaskFiles      LateralFileFactory
	// No platform executor ships in this slice. Tests inject an in-memory mock.
	PersistApply PersistApply
}

func New(h Hooks) *Service {
	return &Service{h: h, sessions: map[string]*shellSession{}, leases: map[string]*lease{}, pivots: map[string]*pivotEntry{}, lateralOps: map[string]*lateralOperation{}, generations: map[int64]uint64{}, privEscRuns: map[string]*privEscRun{}, privEscObservations: map[string]privEscObservation{}}
}

func (s *Service) audit(ctx context.Context, ev Event) error {
	if s.h.Audit == nil {
		return errors.New("postex activity audit is unavailable")
	}
	return s.h.Audit(ctx, ev)
}

func (s *Service) check(ctx context.Context, id int64, worker, cap, target, action string) (Policy, error) {
	var p Policy
	var err error
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		err = errors.New("post-access service has stopped")
	} else if ctx.Err() != nil {
		err = ctx.Err()
	} else if id <= 0 || s.h.Load == nil || s.h.Active == nil {
		err = errors.New("task policy is unavailable")
	} else {
		p, err = s.h.Load(ctx, id)
		if err == nil {
			// Capabilities are on by default; there is no enablement gate
			// here. Validate only checks the shape/expiry of an operator-set
			// policy, and contains enforces its target list when one is set.
			err = p.Validate(time.Now())
		}
		if err == nil && !p.contains(target) {
			err = errors.New("target is outside operator-approved task scope")
		}
		if err == nil {
			err = s.h.Active(ctx, id)
		}
	}
	if err != nil {
		_ = s.audit(ctx, Event{id, worker, cap, "denied", target, "", err.Error()})
		return Policy{}, err
	}
	if err = s.audit(ctx, Event{id, worker, cap, action + "_requested", target, "", ""}); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func (s *Service) outbound(ctx context.Context, id int64, address, scheme string) error {
	if s.h.Outbound == nil {
		return errors.New("outbound guard is unavailable")
	}
	return s.h.Outbound(ctx, id, address, scheme)
}

func (s *Service) CloseTask(id int64, reason string) {
	s.cancelPrivEscTask(id, reason)
	s.mu.Lock()
	s.cancelLateralTaskLocked(id)
	s.generations[id]++
	var sessions []string
	var leases []string
	var pivots []string
	for key, v := range s.sessions {
		if v.taskID == id {
			sessions = append(sessions, key)
		}
	}
	for key, v := range s.leases {
		if v.protocol == pivotLeaseProtocol {
			continue // closePivot releases these only after its backend is closed.
		}
		if v.taskID == id {
			leases = append(leases, key)
		}
	}
	for key, v := range s.pivots {
		if v.taskID == id {
			pivots = append(pivots, key)
		}
	}
	s.mu.Unlock()
	s.closeC2Task(id, reason)
	for _, key := range pivots {
		s.closePivot(key, reason)
	}
	for _, key := range sessions {
		s.closeShell(key, reason)
	}
	for _, key := range leases {
		s.closeLease(key, reason)
	}
	s.queuePersistTask(id, reason)
}

func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	ids := map[int64]bool{}
	for _, v := range s.sessions {
		ids[v.taskID] = true
	}
	for _, v := range s.leases {
		ids[v.taskID] = true
	}
	for _, v := range s.pivots {
		ids[v.taskID] = true
	}
	for _, v := range s.lateralOps {
		ids[v.taskID] = true
	}
	for _, v := range s.persist {
		ids[v.taskID] = true
	}
	s.mu.Unlock()
	for id := range ids {
		s.CloseTask(id, "server_shutdown")
	}
}

func (s *Service) generation(id int64) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generations[id]
}
func (s *Service) unchanged(id int64, before uint64) bool { return s.generation(id) == before }

// Reap also handles out-of-band task expiry/status changes. Hosts call it from
// one ticker; no per-resource polling process or networking is started.
func (s *Service) Reap(ctx context.Context, now time.Time) {
	s.reapPrivEsc(ctx, now)
	s.reapLateral(ctx, now)
	s.reapPersist(ctx, now)
	s.reapC2(ctx, now)
	s.mu.Lock()
	ids := map[int64]bool{}
	var expiredS, expiredL []string
	for key, v := range s.sessions {
		ids[v.taskID] = true
		if !now.Before(v.expires) {
			expiredS = append(expiredS, key)
		}
	}
	for key, v := range s.leases {
		if v.protocol == pivotLeaseProtocol {
			continue // Pivot reservations share the allocator, but have lateral policy.
		}
		if v.protocol == c2Protocol {
			continue // C2 checks its complete registration policy in reapC2.
		}
		ids[v.taskID] = true
		if !now.Before(v.expires) {
			expiredL = append(expiredL, key)
		}
	}
	s.mu.Unlock()
	for _, key := range expiredS {
		s.closeShell(key, "timeout")
	}
	for _, key := range expiredL {
		s.closeLease(key, "timeout")
	}
	for id := range ids {
		p, err := s.h.Load(ctx, id)
		if err != nil || !now.Before(effectiveExpiry(p)) || s.h.Active(ctx, id) != nil {
			s.CloseTask(id, "task_inactive_or_policy_expired")
			continue
		}
		s.mu.Lock()
		var revokedS, revokedL []string
		for key, v := range s.sessions {
			if v.taskID == id && (!p.Enabled(Shell) || !p.contains(v.target)) {
				revokedS = append(revokedS, key)
			}
		}
		for key, v := range s.leases {
			if v.protocol == pivotLeaseProtocol {
				continue
			}
			if v.protocol == c2Protocol {
				continue
			}
			if v.taskID == id && (!p.Enabled(Callbacks) || !p.contains(v.target)) {
				revokedL = append(revokedL, key)
			}
		}
		s.mu.Unlock()
		for _, key := range revokedS {
			s.closeShell(key, "policy_revoked")
		}
		for _, key := range revokedL {
			s.closeLease(key, "policy_revoked")
		}
	}
}
