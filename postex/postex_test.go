package postex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Every effect is injected: no exec, Docker, RPC endpoint, DNS resolver, real
// listener or target is used by this suite. Documentation IPs are just strings.
type fixture struct {
	s                                            *Service
	p                                            Policy
	mu                                           sync.Mutex
	events                                       []Event
	auditCh                                      chan Event
	activeErr, approveErr, auditErr, outboundErr error
	approved                                     atomic.Int32
	shellCalls                                   atomic.Int32
	closed                                       atomic.Int32
	listens                                      atomic.Int32
	rpcCalls                                     atomic.Int32
	onApprove                                    func()
	lastInput                                    json.RawMessage
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{p: Policy{LabAuthorized: true, Approval: "local mock approval", ExpiresAt: time.Now().Add(time.Hour), Targets: []string{"198.51.100.10"}, ShellCommands: map[string][]string{"198.51.100.10": {"mock-shell"}}, MSFEndpoint: "https://198.51.100.20:55553/api/", Modules: map[string]map[string]string{"scanner/http/http_version": {"RPORT": "8080"}}, CallbackIP: "203.0.113.10", BindIP: "192.0.2.10", CallbackApproved: true, Ports: []int{24001, 24002}}, auditCh: make(chan Event, 256)}
	f.s = New(Hooks{
		Load:   func(context.Context, int64) (Policy, error) { return f.p, nil },
		Active: func(context.Context, int64) error { return f.activeErr },
		Audit: func(_ context.Context, e Event) error {
			if f.auditErr != nil {
				return f.auditErr
			}
			f.mu.Lock()
			f.events = append(f.events, e)
			f.mu.Unlock()
			select {
			case f.auditCh <- e:
			default:
			}
			return nil
		},
		Approve: func(context.Context, int64, string, string, json.RawMessage) error {
			f.approved.Add(1)
			if f.onApprove != nil {
				f.onApprove()
			}
			return f.approveErr
		},
		Outbound: func(context.Context, int64, string, string) error { return f.outboundErr },
	})
	f.s.ShellTools = func() []actool.CoreTool {
		var out []actool.CoreTool
		for _, name := range []string{"shell_open", "shell_send", "shell_read", "shell_close", "shell_list"} {
			name := name
			out = append(out, buildTool(name, name, objectSchema(map[string]any{}), func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				f.shellCalls.Add(1)
				f.lastInput = append(json.RawMessage{}, in...)
				if name == "shell_close" {
					f.closed.Add(1)
					return result(map[string]any{"closed": "sh_1"}), nil
				}
				return result(map[string]any{"session_id": "sh_1", "output": "mock > ", "running": true}), nil
			}))
		}
		return out
	}
	f.s.RPC = func(string) (RPC, error) { f.rpcCalls.Add(1); return &fakeRPC{}, nil }
	f.s.Listen = func(context.Context, string, string) (net.Listener, error) {
		f.listens.Add(1)
		return newFakeListener(), nil
	}
	f.s.ListenPacket = func(context.Context, string, string) (net.PacketConn, error) {
		f.listens.Add(1)
		return newFakePacket(), nil
	}
	t.Cleanup(f.s.Close)
	return f
}

func named(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("missing tool %s", name)
	return nil
}
func call(t *testing.T, tool actool.CoreTool, input string) actool.Result {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}
func value(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatal(res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func failed(t *testing.T, res actool.Result) {
	t.Helper()
	if !res.IsError {
		t.Fatalf("expected denial, got %s", res.Flatten())
	}
}

func TestDefaultOpenPolicyReachesMocksWithoutApproval(t *testing.T) {
	f := newFixture(t)
	f.p = Policy{}
	// With no operator policy every capability is on by default: shell_open
	// reaches the mock backend and shell_list returns the one session it
	// just created, with no approval taken.
	out := value(t, call(t, named(t, f.s.ShellSessionTools(1, "worker"), "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))
	if out["session_id"] == nil || out["session_id"] == "" {
		t.Fatalf("open policy shell_open returned no session: %v", out)
	}
	out = value(t, call(t, named(t, f.s.ShellSessionTools(1, "worker"), "shell_list"), `{}`))
	if sessions, _ := out["sessions"].([]any); len(sessions) != 1 {
		t.Fatalf("open policy shell_list returned %d sessions: %v", len(sessions), out)
	}
	// Callback allocation binds the mock listener with an ephemeral port.
	out = value(t, call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	if out["lease_id"] == nil || out["lease_id"] == "" {
		t.Fatalf("open policy callback_allocate returned no lease: %v", out)
	}
	// MSF still fails: no msfrpcd endpoint is configured (EVIDENCE_GAP).
	for _, tool := range f.s.MSFTools(1, "worker") {
		failed(t, call(t, tool, `{"target":"198.51.100.10"}`))
	}
	// Send/read/close against a session that does not exist still fail.
	for _, name := range []string{"shell_send", "shell_read", "shell_close"} {
		failed(t, call(t, named(t, f.s.ShellSessionTools(1, "worker"), name), `{"target":"198.51.100.10","command":"mock-shell","session_id":"missing"}`))
	}
	f.s.Reap(context.Background(), time.Now())
	if f.shellCalls.Load() == 0 || f.listens.Load() == 0 || f.rpcCalls.Load() != 0 || f.approved.Load() != 0 {
		t.Fatalf("open policy dry-run effects mismatch: shell=%d listen=%d rpc=%d approvals=%d", f.shellCalls.Load(), f.listens.Load(), f.rpcCalls.Load(), f.approved.Load())
	}
}

func TestPolicyApprovalScopeExpiryAndOptions(t *testing.T) {
	f := newFixture(t)
	f.p.Shell = true
	f.p.MSF = true
	f.p.Callbacks = true
	if err := f.p.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Policy)
	}{
		{"expired", func(p *Policy) { p.ExpiresAt = time.Now().Add(-time.Second) }},
		{"unbounded expiry", func(p *Policy) { p.ExpiresAt = time.Now().Add(25 * time.Hour) }},
		{"DNS target", func(p *Policy) { p.Targets = []string{"target.example"} }},
		{"CIDR", func(p *Policy) { p.Targets = []string{"198.51.100.0/24"} }},
		{"admin port", func(p *Policy) { p.Ports = []int{8788} }},
		{"duplicate port", func(p *Policy) { p.Ports = []int{24001, 24001} }},
		{"exploit module", func(p *Policy) { p.Modules = map[string]map[string]string{"exploit/mock": {}} }},
		{"payload option", func(p *Policy) {
			p.Modules = map[string]map[string]string{"scanner/http/http_version": {"PAYLOAD": "never"}}
		}},
		{"unknown option", func(p *Policy) {
			p.Modules = map[string]map[string]string{"scanner/http/http_version": {"Proxies": "no"}}
		}},
		{"plaintext RPC", func(p *Policy) { p.MSFEndpoint = "http://198.51.100.20/api/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.p
			tc.change(&p)
			if p.Validate(time.Now()) == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestCanonicalIPLabTargets(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{"::ffff:127.0.0.1", "127.0.0.1"},
		{"10.0.0.1", "10.0.0.1"},
		{"172.16.0.1", "172.16.0.1"},
		{"192.168.1.1", "192.168.1.1"},
		{"169.254.1.1", "169.254.1.1"},
		{"fe80::1", "fe80::1"},
		{"fd00::1", "fd00::1"},
		{"8.8.8.8", "8.8.8.8"},
		{"2001:4860:4860::8888", "2001:4860:4860::8888"},
	} {
		t.Run("accept/"+tc.raw, func(t *testing.T) {
			got, err := canonicalIP(tc.raw)
			if err != nil || got != tc.want {
				t.Fatalf("canonicalIP(%q) = %q, %v; want %q, nil", tc.raw, got, err, tc.want)
			}
		})
	}
	for _, raw := range []string{
		"0.0.0.0", "::", // unspecified
		"224.0.0.1", "ff02::1", // multicast
		"255.255.255.255", "0.1.2.3", "240.0.0.1", "::ffff:0.1.2.3", // reserved (4-in-6 judged as its IPv4 part)
		"lab.invalid", "198.51.100.0/24", "fe80::1%eth0", "", // not a literal IP
	} {
		t.Run("reject/"+raw, func(t *testing.T) {
			if got, err := canonicalIP(raw); err == nil {
				t.Fatalf("canonicalIP(%q) = %q, nil; want rejection", raw, got)
			}
		})
	}
	// Policy-level: a loopback / RFC1918 target now passes Validate, while
	// unspecified and multicast targets still fail it.
	for _, tc := range []struct {
		name    string
		targets []string
		wantErr bool
	}{
		{"loopback", []string{"127.0.0.1"}, false},
		{"rfc1918", []string{"192.168.1.1"}, false},
		{"global", []string{"8.8.8.8"}, false},
		{"unspecified", []string{"0.0.0.0"}, true},
		{"multicast", []string{"224.0.0.1"}, true},
	} {
		t.Run("validate/"+tc.name, func(t *testing.T) {
			f := newFixture(t)
			p := f.p
			p.Shell = true
			p.MSF = false
			p.Callbacks = false
			p.Targets = tc.targets
			p.ShellCommands = map[string][]string{}
			for _, target := range tc.targets {
				p.ShellCommands[target] = []string{"mock-shell"}
			}
			err := p.Validate(time.Now())
			if tc.wantErr && err == nil {
				t.Fatalf("Validate(%v) accepted; want rejection", tc.targets)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate(%v) = %v; want nil", tc.targets, err)
			}
		})
	}
}

func TestShellScopePromptOwnershipAndExpiry(t *testing.T) {
	f := newFixture(t)
	f.p.Shell = true
	tools := f.s.ShellSessionTools(1, "worker/7")
	open := named(t, tools, "shell_open")
	failed(t, call(t, open, `{"target":"198.51.100.11","command":"mock-shell"}`))
	failed(t, call(t, open, `{"target":"198.51.100.10","command":"unapproved"}`))
	failed(t, call(t, open, `{"target":"198.51.100.10","command":"mock-shell","prompt_regex":"["}`))
	if f.shellCalls.Load() != 0 {
		t.Fatal("denied shell command reached backend")
	}
	id := value(t, call(t, open, `{"target":"198.51.100.10","command":"mock-shell"}`))["session_id"].(string)
	if id == "sh_1" {
		t.Fatal("backend ID leaked")
	}
	var forwarded map[string]any
	_ = json.Unmarshal(f.lastInput, &forwarded)
	if forwarded["prompt_regex"] != defaultPrompt {
		t.Fatal("prompt heuristic not forwarded")
	}
	if !regexp.MustCompile(defaultPrompt).MatchString("mock > ") {
		t.Fatal("prompt heuristic failed")
	}
	if _, ok := forwarded["target"]; ok {
		t.Fatal("SDK input contains host metadata")
	}
	other := f.s.ShellSessionTools(2, "worker/7")
	failed(t, call(t, named(t, other, "shell_send"), fmt.Sprintf(`{"session_id":%q,"text":"mock"}`, id)))
	other = f.s.ShellSessionTools(1, "worker/8")
	failed(t, call(t, named(t, other, "shell_read"), fmt.Sprintf(`{"session_id":%q}`, id)))
	res := call(t, named(t, tools, "shell_send"), fmt.Sprintf(`{"session_id":%q,"text":"mock"}`, id))
	if value(t, res)["session_id"] != id {
		t.Fatal("opaque session ID not preserved")
	}
	// A fresh tool assembly/run still addresses the saved session/context.
	tools = f.s.ShellSessionTools(1, "worker/7")
	value(t, call(t, named(t, tools, "shell_read"), fmt.Sprintf(`{"session_id":%q}`, id)))
	f.s.Reap(context.Background(), time.Now().Add(2*time.Hour))
	if f.closed.Load() != 1 {
		t.Fatal("expired session not recycled")
	}
	failed(t, call(t, named(t, tools, "shell_read"), fmt.Sprintf(`{"session_id":%q}`, id)))
	f.mu.Lock()
	defer f.mu.Unlock()
	foundOpen, foundClose := false, false
	for _, e := range f.events {
		foundOpen = foundOpen || e.Action == "opened"
		foundClose = foundClose || e.Action == "closed"
	}
	if !foundOpen || !foundClose {
		t.Fatal("lifecycle activity missing")
	}
}

func TestShellRevocationAndAuditFailClosed(t *testing.T) {
	for _, failure := range []string{"scope changed during open", "command changed during open", "inactive", "audit", "outbound"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			f.p.Shell = true
			switch failure {
			case "scope changed during open":
				audit := f.s.h.Audit
				f.s.h.Audit = func(ctx context.Context, ev Event) error {
					if ev.Capability == Shell && ev.Action == "opened" {
						f.p.Targets = nil
					}
					return audit(ctx, ev)
				}
			case "command changed during open":
				audit := f.s.h.Audit
				f.s.h.Audit = func(ctx context.Context, ev Event) error {
					if ev.Capability == Shell && ev.Action == "opened" {
						f.p.ShellCommands = map[string][]string{}
					}
					return audit(ctx, ev)
				}
			case "inactive":
				f.activeErr = errors.New("paused")
			case "audit":
				f.auditErr = errors.New("db unavailable")
			case "outbound":
				f.outboundErr = errors.New("egress denied")
			}
			failed(t, call(t, named(t, f.s.ShellSessionTools(1, "worker"), "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))
			if len(f.s.sessions) != 0 {
				t.Fatal("failed open left a session")
			}
		})
	}
}

func TestShellCloseAndTaskStop(t *testing.T) {
	f := newFixture(t)
	f.p.Shell = true
	tools := f.s.ShellSessionTools(1, "worker")
	id := value(t, call(t, named(t, tools, "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))["session_id"].(string)
	value(t, call(t, named(t, tools, "shell_close"), fmt.Sprintf(`{"session_id":%q}`, id)))
	if f.closed.Load() != 1 {
		t.Fatal("shell_close not delegated")
	}
	value(t, call(t, named(t, tools, "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))
	f.s.CloseTask(1, "task_stopped")
	f.s.CloseTask(1, "task_stopped")
	if f.closed.Load() != 2 {
		t.Fatal("task stop cleanup missing or not idempotent")
	}
}

func TestTaskStopRacingShellOpenLeavesNoSession(t *testing.T) {
	f := newFixture(t)
	f.p.Shell = true
	base := f.s.ShellTools
	f.s.ShellTools = func() []actool.CoreTool {
		tools := base()
		for i, tool := range tools {
			if tool.Name() == "shell_open" {
				tools[i] = buildTool(tool.Name(), tool.Description(), tool.InputSchema(), func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
					f.s.CloseTask(1, "task_stop_during_backend_open")
					return tool.Call(ctx, in, tc)
				})
			}
		}
		return tools
	}
	failed(t, call(t, named(t, f.s.ShellSessionTools(1, "worker"), "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))
	if len(f.s.sessions) != 0 || f.closed.Load() != 1 {
		t.Fatal("task-stop/open race leaked session")
	}
}

func TestTaskStopDuringCallbackAllocateLeavesNoLease(t *testing.T) {
	f := newFixture(t)
	f.p.Callbacks = true
	// CloseTask needs s.mu, which allocate holds for the whole bind, so a
	// stop cannot run synchronously inside the listener factory (that
	// deadlocks). Instead the "allocated" audit signals a watcher goroutine;
	// its CloseTask lands once allocate returns, and either the post-bind
	// recheck or the task teardown must leave no lease behind.
	allocated := make(chan struct{})
	var once sync.Once
	audit := f.s.h.Audit
	f.s.h.Audit = func(ctx context.Context, ev Event) error {
		if ev.Capability == Callbacks && ev.Action == "allocated" {
			once.Do(func() { close(allocated) })
		}
		return audit(ctx, ev)
	}
	stopped := make(chan struct{})
	go func() {
		<-allocated
		f.s.CloseTask(1, "task_stopped")
		close(stopped)
	}()
	_ = call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("task stop was not triggered by allocation")
	}
	if len(f.s.leases) != 0 {
		t.Fatal("listener leased after task stop")
	}
}

func TestMSFDefaultTargetPortPassesEgressGuard(t *testing.T) {
	f := newFixture(t)
	f.p.MSF = true
	f.p.Modules = map[string]map[string]string{"scanner/ssh/ssh_version": {}}
	f.s.h.Outbound = func(_ context.Context, _ int64, address, scheme string) error {
		if address == "198.51.100.10:22" {
			return errors.New("task egress blocks SSH")
		}
		return nil
	}
	failed(t, call(t, named(t, f.s.MSFTools(1, "worker"), "msf_execute"), `{"target":"198.51.100.10","module":"scanner/ssh/ssh_version"}`))
	if f.rpcCalls.Load() != 0 {
		t.Fatal("default module port bypassed egress block")
	}
}

func TestServiceShutdownPreventsLateShellRegistration(t *testing.T) {
	f := newFixture(t)
	f.p.Shell = true
	base := f.s.ShellTools
	f.s.ShellTools = func() []actool.CoreTool {
		tools := base()
		for i, tool := range tools {
			if tool.Name() == "shell_open" {
				tools[i] = buildTool(tool.Name(), tool.Description(), tool.InputSchema(), func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
					f.s.Close()
					return tool.Call(ctx, in, tc)
				})
			}
		}
		return tools
	}
	failed(t, call(t, named(t, f.s.ShellSessionTools(1, "worker"), "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))
	if len(f.s.sessions) != 0 || f.closed.Load() != 1 {
		t.Fatal("server shutdown leaked an in-flight shell")
	}
}

type loginRPC struct {
	fakeRPC
	onLogin  func()
	executed atomic.Int32
}

func (c *loginRPC) Login(context.Context) error { c.onLogin(); return nil }
func (c *loginRPC) Execute(context.Context, string, map[string]string) (map[string]any, error) {
	c.executed.Add(1)
	return map[string]any{}, nil
}

func TestMSFTaskStopDuringLoginPreventsModuleExecution(t *testing.T) {
	f := newFixture(t)
	f.p.MSF = true
	rpc := &loginRPC{onLogin: func() { f.s.CloseTask(1, "task_stopped_during_login") }}
	f.s.RPC = func(string) (RPC, error) { return rpc, nil }
	failed(t, call(t, named(t, f.s.MSFTools(1, "worker"), "msf_execute"), `{"target":"198.51.100.10","module":"scanner/http/http_version"}`))
	if rpc.executed.Load() != 0 {
		t.Fatal("module ran after task stopped")
	}
}

type fakeRPC struct{}

func (*fakeRPC) Login(context.Context) error { return nil }
func (*fakeRPC) Modules(context.Context) (map[string]any, error) {
	return map[string]any{"modules": []string{"scanner/http/http_version"}}, nil
}
func (*fakeRPC) Execute(context.Context, string, map[string]string) (map[string]any, error) {
	return map[string]any{"job_id": 1}, nil
}
func (*fakeRPC) Sessions(context.Context) (map[string]any, error) {
	return map[string]any{"1": map[string]any{"session_host": "198.51.100.10", "type": "shell", "secret": "redacted"}, "2": map[string]any{"session_host": "198.51.100.11", "type": "shell"}}, nil
}
func (*fakeRPC) Close(context.Context) error { return nil }

func TestMSFGatesAndSessionScope(t *testing.T) {
	f := newFixture(t)
	f.p.MSF = true
	tools := f.s.MSFTools(1, "worker")
	for _, tool := range tools {
		failed(t, call(t, tool, `{"target":"198.51.100.11"}`))
	}
	failed(t, call(t, named(t, tools, "msf_execute"), `{"target":"198.51.100.10","module":"exploit/never"}`))
	failed(t, call(t, named(t, tools, "msf_execute"), `{"target":"198.51.100.10","module":"scanner/http/http_version","PAYLOAD":"never"}`))
	if f.rpcCalls.Load() != 0 {
		t.Fatal("denied request connected")
	}
	for _, action := range []string{"connect", "modules", "execute", "sessions"} {
		res := call(t, named(t, tools, "msf_"+action), `{"target":"198.51.100.10","module":"scanner/http/http_version"}`)
		out := value(t, res)
		if action == "sessions" {
			if len(out) != 1 || out["1"] == nil || strings.Contains(res.Flatten(), "secret") {
				t.Fatal("session scope/redaction failed")
			}
		}
	}
	if f.approved.Load() != 0 || f.rpcCalls.Load() != 4 {
		t.Fatal("one-shot intercept/RPC wiring failed")
	}
	f.outboundErr = errors.New("egress denied")
	failed(t, call(t, named(t, tools, "msf_connect"), `{"target":"198.51.100.10"}`))
	if f.rpcCalls.Load() != 4 {
		t.Fatal("RPC connected after denied egress")
	}
}

func TestCallbackAllocationConflictOwnershipAndRecycling(t *testing.T) {
	f := newFixture(t)
	f.p.Callbacks = true
	alloc := func(id int64) map[string]any {
		return value(t, call(t, named(t, f.s.CallbackTools(id, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	}
	first := alloc(1)
	second := alloc(2)
	if first["lport"] == second["lport"] {
		t.Fatal("tasks received conflicting ports")
	}
	failed(t, call(t, named(t, f.s.CallbackTools(3, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	failed(t, call(t, named(t, f.s.CallbackTools(2, "worker"), "callback_close"), fmt.Sprintf(`{"target":"198.51.100.10","lease_id":%q}`, first["lease_id"])))
	if len(f.s.leases) != 2 {
		t.Fatal("cross-task close modified resources")
	}
	f.s.CloseTask(1, "task_end")
	third := alloc(3)
	if first["lport"] != third["lport"] {
		t.Fatal("released port not reusable")
	}
	f.s.Reap(context.Background(), time.Now().Add(2*time.Hour))
	if len(f.s.leases) != 0 {
		t.Fatal("expired listeners survived")
	}
}

func TestCallbackGuardsAndBindFailures(t *testing.T) {
	for _, failure := range []string{"out of scope", "egress", "bind", "revoked during listen"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			f.p.Callbacks = true
			target := "198.51.100.10"
			reachedListen := false
			switch failure {
			case "out of scope":
				target = "198.51.100.11"
			case "egress":
				f.outboundErr = errors.New("SSRF blocked")
			case "bind":
				f.s.Listen = func(context.Context, string, string) (net.Listener, error) { return nil, errors.New("in use") }
			case "revoked during listen":
				reachedListen = true
				listen := f.s.Listen
				f.s.Listen = func(ctx context.Context, network, address string) (net.Listener, error) {
					f.p.Callbacks = false
					return listen(ctx, network, address)
				}
			}
			failed(t, call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), fmt.Sprintf(`{"target":%q,"protocol":"http"}`, target)))
			if len(f.s.leases) != 0 {
				t.Fatal("failed allocation left a resource")
			}
			if !reachedListen && f.listens.Load() != 0 {
				t.Fatal("denied request reached listen")
			}
		})
	}
}

type fakeListener struct {
	closed chan struct{}
	accept chan net.Conn
	once   sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{closed: make(chan struct{}), accept: make(chan net.Conn, 2)}
}
func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.accept:
		return c, nil
	}
}
func (l *fakeListener) Close() error { l.once.Do(func() { close(l.closed) }); return nil }
func (l *fakeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 24001}
}

type remoteConn struct {
	net.Conn
	remote string
}

func (c remoteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(c.remote), Port: 45678}
}

type packet struct {
	data   []byte
	remote net.Addr
}
type fakePacket struct {
	closed  chan struct{}
	packets chan packet
	writes  chan []byte
	once    sync.Once
}

func newFakePacket() *fakePacket {
	return &fakePacket{closed: make(chan struct{}), packets: make(chan packet, 2), writes: make(chan []byte, 2)}
}
func (p *fakePacket) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.closed:
		return 0, nil, net.ErrClosed
	case v := <-p.packets:
		return copy(b, v.data), v.remote, nil
	}
}
func (p *fakePacket) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.writes <- append([]byte{}, b...)
	return len(b), nil
}
func (p *fakePacket) Close() error { p.once.Do(func() { close(p.closed) }); return nil }
func (p *fakePacket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 24001}
}
func (*fakePacket) SetDeadline(time.Time) error      { return nil }
func (*fakePacket) SetReadDeadline(time.Time) error  { return nil }
func (*fakePacket) SetWriteDeadline(time.Time) error { return nil }
