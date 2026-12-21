package postex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// All effects are fake processes, fake listeners, RoundTrippers or net.Pipe.
// The actual traffic guard is pure address/rule validation: it performs no I/O.
type lateralFixture struct {
	s                                                                                *Service
	mu                                                                               sync.Mutex
	policies                                                                         map[int64]Policy
	events                                                                           []Event
	reviews                                                                          []json.RawMessage
	listeners                                                                        []*fakeListener
	backends                                                                         []*lateralFakePivot
	onApprove, onListen, onPivot                                                  func()
	onAudit                                                                          func(Event)
	auditErr, approveErr, activeErr, outboundErr                                     error
	approvals, listens, registers, dials, smb, winrm, clientCloses, writes, outbound atomic.Int32
	root                                                                             string
}

func newLateralFixture(t *testing.T) *lateralFixture {
	t.Helper()
	f := &lateralFixture{policies: map[int64]Policy{}, root: t.TempDir()}
	p := Policy{Lateral: true, LabAuthorized: true, Approval: "local mock only", ExpiresAt: time.Now().Add(time.Hour), Targets: []string{"198.51.100.10", "198.51.100.11"}, LateralCommands: map[string][]string{"198.51.100.10": {"mock-command & <review>"}}, PivotAgents: map[string][]string{"198.51.100.10": {"mock-agent"}}, CallbackApproved: true, CallbackIP: "203.0.113.10", BindIP: "192.0.2.10", Ports: []int{24001, 24002, 24003, 24004}}
	f.policies[1], f.policies[2] = cloneLateralPolicy(p), cloneLateralPolicy(p)
	for _, id := range []string{"1", "2"} {
		if err := os.MkdirAll(filepath.Join(f.root, "tasks", id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	guard := &traffic.Traffic{}
	f.s = New(Hooks{
		Load: func(_ context.Context, id int64) (Policy, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return cloneLateralPolicy(f.policies[id]), nil
		},
		Active: func(context.Context, int64) error { f.mu.Lock(); defer f.mu.Unlock(); return f.activeErr },
		Audit: func(_ context.Context, event Event) error {
			f.mu.Lock()
			if f.auditErr != nil {
				f.mu.Unlock()
				return f.auditErr
			}
			f.events = append(f.events, event)
			hook := f.onAudit
			f.mu.Unlock()
			if hook != nil {
				hook(event)
			}
			return nil
		},
		Approve: func(_ context.Context, _ int64, _, _ string, raw json.RawMessage) error {
			f.approvals.Add(1)
			f.mu.Lock()
			f.reviews = append(f.reviews, append(json.RawMessage{}, raw...))
			hook, err := f.onApprove, f.approveErr
			f.mu.Unlock()
			if hook != nil {
				hook()
			}
			return err
		},
		Outbound: func(_ context.Context, id int64, address, scheme string) error {
			f.outbound.Add(1)
			f.mu.Lock()
			err := f.outboundErr
			f.mu.Unlock()
			if err != nil {
				return err
			}
			return guard.CheckPostAccessDestination(id, address, scheme)
		},
	})
	f.s.Listen = func(context.Context, string, string) (net.Listener, error) {
		f.listens.Add(1)
		listener := newFakeListener()
		f.mu.Lock()
		f.listeners = append(f.listeners, listener)
		hook := f.onListen
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		return listener, nil
	}
	f.s.Pivot = func(ctx context.Context, spec PivotSpec) (PivotBackend, error) {
		f.registers.Add(1)
		if spec.AgentID != "mock-agent" || spec.Target != "198.51.100.10" || spec.Listener == nil {
			return nil, errors.New("wrong agent binding")
		}
		backend := &lateralFakePivot{f: f, ctx: ctx, spec: spec}
		f.mu.Lock()
		f.backends = append(f.backends, backend)
		hook := f.onPivot
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		return backend, nil
	}
	f.s.SMBExec = func(ctx context.Context, request SMBRequest) (LateralOutput, error) {
		f.smb.Add(1)
		if ctx.Err() != nil {
			return LateralOutput{}, ctx.Err()
		}
		return LateralOutput{Stdout: "mock SMB", ExitCode: 0}, nil
	}
	f.s.WinRM = func(string, http.RoundTripper) (WinRMExecutor, error) { return &lateralFakeWinRM{f: f}, nil }
	f.s.TaskFiles = func(_ context.Context, id int64) (LateralFiles, error) {
		f.writes.Add(1)
		return OpenLateralTaskFiles(f.root, id)
	}
	t.Cleanup(f.s.Close)
	return f
}

func cloneLateralPolicy(p Policy) Policy {
	raw, _ := json.Marshal(p)
	var out Policy
	_ = json.Unmarshal(raw, &out)
	return out
}
func (f *lateralFixture) change(fn func(*Policy)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.policies[1]
	fn(&p)
	f.policies[1] = p
}
func (f *lateralFixture) tool(t *testing.T, name string) actool.CoreTool {
	t.Helper()
	return named(t, f.s.LateralTools(1, "worker/1"), name)
}
func lateralExecJSON(program string) string {
	raw, _ := json.Marshal(lateralExecInput{Target: "198.51.100.10", Command: "mock-command & <review>", Program: program})
	return string(raw)
}
func openLateralPivot(t *testing.T, f *lateralFixture) string {
	t.Helper()
	return value(t, call(t, f.tool(t, "pivot_open"), `{"target":"198.51.100.10","agent_id":"mock-agent"}`))["pivot_id"].(string)
}
func (f *lateralFixture) pivot(id string) *pivotEntry {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	return f.s.pivots[id]
}
func (f *lateralFixture) assertNoBackend(t *testing.T) {
	t.Helper()
	if f.listens.Load()+f.registers.Load()+f.dials.Load()+f.smb.Load()+f.winrm.Load()+f.writes.Load() != 0 {
		t.Fatalf("denial caused effects: listen=%d register=%d dial=%d smb=%d winrm=%d write=%d", f.listens.Load(), f.registers.Load(), f.dials.Load(), f.smb.Load(), f.winrm.Load(), f.writes.Load())
	}
}

type lateralFakeWinRM struct{ f *lateralFixture }

func (c *lateralFakeWinRM) Execute(ctx context.Context, command string) (LateralOutput, error) {
	c.f.winrm.Add(1)
	if ctx.Err() != nil {
		return LateralOutput{}, ctx.Err()
	}
	return LateralOutput{Stdout: "mock WinRM", ExitCode: 0}, nil
}
func (c *lateralFakeWinRM) Close() { c.f.clientCloses.Add(1) }

type lateralFakePivot struct {
	f      *lateralFixture
	ctx    context.Context
	spec   PivotSpec
	mu     sync.Mutex
	peers  []net.Conn
	closed bool
	closes atomic.Int32
}

func (b *lateralFakePivot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	b.f.dials.Add(1)
	if ctx.Err() != nil || b.ctx.Err() != nil {
		return nil, context.Canceled
	}
	server, peer := net.Pipe()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = server.Close()
		_ = peer.Close()
		return nil, net.ErrClosed
	}
	b.peers = append(b.peers, peer)
	b.mu.Unlock()
	go func() { defer peer.Close(); _, _ = io.Copy(peer, peer) }()
	return server, nil
}
func (b *lateralFakePivot) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		b.closes.Add(1)
		for _, peer := range b.peers {
			_ = peer.Close()
		}
	}
	return nil
}

func TestLateralDefaultOpenReachesMocksWithoutApproval(t *testing.T) {
	f := newLateralFixture(t)
	f.change(func(p *Policy) { *p = Policy{} })
	// With no operator policy every capability is on by default: pivot_open
	// reaches the mock ligolo adapter, both exec tools reach their mock
	// backends, and pivot_list returns the (empty) list, with no approval.
	value(t, call(t, f.tool(t, "pivot_open"), `{"target":"198.51.100.10","agent_id":"mock-agent"}`))
	value(t, call(t, f.tool(t, "pivot_list"), `{}`))
	value(t, call(t, f.tool(t, "lateral_smb_exec"), lateralExecJSON("psexec.py")))
	value(t, call(t, f.tool(t, "lateral_winrm_exec"), lateralExecJSON("")))
	// Resource operations against a pivot that does not exist still fail.
	failed(t, call(t, f.tool(t, "pivot_close"), `{"pivot_id":"missing"}`))
	failed(t, call(t, f.tool(t, "proxychains_config"), `{"pivot_id":"missing"}`))
	f.s.Reap(context.Background(), time.Now())
	if f.listens.Load() != 2 || f.registers.Load() != 1 || f.smb.Load() != 1 || f.winrm.Load() != 1 || f.approvals.Load() != 0 {
		t.Fatalf("open policy lateral effects mismatch: listen=%d register=%d smb=%d winrm=%d approvals=%d", f.listens.Load(), f.registers.Load(), f.smb.Load(), f.winrm.Load(), f.approvals.Load())
	}
}

func TestLateralPolicyValidation(t *testing.T) {
	f := newLateralFixture(t)
	base := cloneLateralPolicy(f.policies[1])
	if err := base.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	standalone := cloneLateralPolicy(base)
	standalone.PivotAgents = nil
	standalone.Ports = nil
	standalone.CallbackApproved = false
	if err := standalone.Validate(time.Now()); err != nil {
		t.Fatal("WinRM/SMB unnecessarily require listeners:", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Policy)
	}{
		{"expired", func(p *Policy) { p.ExpiresAt = time.Now().Add(-time.Second) }},
		{"target DNS", func(p *Policy) { p.Targets = []string{"lab.invalid"} }}, {"command scope", func(p *Policy) { p.LateralCommands = map[string][]string{"198.51.100.99": {"mock"}} }},
		{"empty command", func(p *Policy) { p.LateralCommands["198.51.100.10"] = []string{" "} }}, {"NUL command", func(p *Policy) { p.LateralCommands["198.51.100.10"] = []string{"x\x00"} }},
		{"XML control command", func(p *Policy) { p.LateralCommands["198.51.100.10"] = []string{"x\x01"} }},
		{"one port", func(p *Policy) { p.Ports = []int{24001} }}, {"duplicate ports", func(p *Policy) { p.Ports = []int{24001, 24001} }},
		{"admin port", func(p *Policy) { p.Ports = []int{24001, 8787} }}, {"bind DNS", func(p *Policy) { p.BindIP = "lab.invalid" }}, {"agent scope", func(p *Policy) { p.PivotAgents = map[string][]string{"198.51.100.99": {"mock-agent"}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := cloneLateralPolicy(base)
			tc.change(&p)
			if p.Validate(time.Now()) == nil {
				t.Fatal("invalid lateral policy accepted")
			}
		})
	}
	if !(Policy{}).Enabled(Lateral) {
		t.Fatal("Lateral zero value must be enabled by default")
	}
}

func TestLateralScopeRevocationAndShutdown(t *testing.T) {
	// Approval is gone: revocations are injected through the audit hook for
	// exec tools (fired at "execution_requested", before the pre-execution
	// recheck) and through the listen hook for pivot_open (fired at bind,
	// before the post-bind recheck).
	for _, name := range []string{"pivot_open", "lateral_smb_exec", "lateral_winrm_exec"} {
		for _, failure := range []string{"audit", "inactive", "outbound", "scope changed", "command changed", "other policy changed", "revoked", "task stopped", "service closed", "missing outbound hook"} {
			t.Run(name+"/"+failure, func(t *testing.T) {
				f := newLateralFixture(t)
				mutate := func(fn func(*Policy)) {
					if name == "pivot_open" {
						f.onListen = func() { f.change(fn) }
					} else {
						f.onAudit = func(ev Event) {
							if ev.Action == "execution_requested" {
								f.change(fn)
							}
						}
					}
				}
				stop := func(fn func()) {
					if name == "pivot_open" {
						f.onListen = fn
					} else {
						f.onAudit = func(ev Event) {
							if ev.Action == "execution_requested" {
								fn()
							}
						}
					}
				}
				switch failure {
				case "audit":
					// For pivot_open the audit must fail only at the
					// post-registration "opened" audit (after both binds
					// and the adapter call). A blanket audit failure would
					// fail check()'s "<action>_requested" audit first and
					// open nothing; the exec tools fail there, which is
					// what assertNoBackend covers.
					if name == "pivot_open" {
						audit := f.s.h.Audit
						f.s.h.Audit = func(ctx context.Context, ev Event) error {
							if ev.Action == "opened" {
								return errors.New("audit unavailable")
							}
							return audit(ctx, ev)
						}
					} else {
						f.auditErr = errors.New("audit unavailable")
					}
				case "inactive":
					f.activeErr = errors.New("paused")
				case "outbound":
					f.outboundErr = errors.New("guard denied")
				case "scope changed":
					mutate(func(p *Policy) { p.Targets = nil })
				case "command changed":
					mutate(func(p *Policy) { p.LateralCommands["198.51.100.10"] = []string{"changed"} })
				case "other policy changed":
					mutate(func(p *Policy) { p.Approval = "changed" })
				case "revoked":
					mutate(func(p *Policy) { p.Lateral = false })
				case "task stopped":
					stop(func() { f.s.CloseTask(1, "stopped during execution") })
				case "service closed":
					stop(f.s.Close)
				case "missing outbound hook":
					f.s.h.Outbound = nil
				}
				input := lateralExecJSON("")
				if name == "pivot_open" {
					input = `{"target":"198.51.100.10","agent_id":"mock-agent"}`
				} else if name == "lateral_smb_exec" {
					input = lateralExecJSON("psexec.py")
				}
				failed(t, call(t, f.tool(t, name), input))
				if name == "pivot_open" {
					// pivot_open binds before the post-bind recheck/audit, so
					// revocations are caught after the first bind (no
					// registration) and audit failures after registration;
					// in both cases the pivot must not survive.
					switch failure {
					case "audit":
						if f.listens.Load() != 2 || f.registers.Load() != 1 {
							t.Fatalf("audit denial effects mismatch: listen=%d register=%d", f.listens.Load(), f.registers.Load())
						}
					case "scope changed", "command changed", "other policy changed", "revoked", "task stopped", "service closed":
						if f.listens.Load() != 1 || f.registers.Load() != 0 {
							t.Fatalf("revocation denial effects mismatch: listen=%d register=%d", f.listens.Load(), f.registers.Load())
						}
					default:
						f.assertNoBackend(t)
					}
					f.s.mu.Lock()
					pivots := len(f.s.pivots)
					f.s.mu.Unlock()
					if pivots != 0 {
						t.Fatalf("denied pivot_open left %d pivots", pivots)
					}
				} else {
					f.assertNoBackend(t)
				}
			})
		}
	}
}

func TestLateralExactCommandsAndAuditDigests(t *testing.T) {
	f := newLateralFixture(t)
	for _, input := range []string{
		`{"target":"198.51.100.99","command":"mock-command & <review>","program":"psexec.py"}`,
		`{"target":"198.51.100.10/32","command":"mock-command & <review>","program":"psexec.py"}`,
		`{"target":"198.51.100.10","command":"unapproved","program":"psexec.py"}`,
		`{"target":"198.51.100.10","command":"mock-command & <review>","program":"/usr/bin/psexec.py"}`,
		`{"target":"198.51.100.10","command":"mock-command & <review>","program":"secretsdump.py"}`,
		`{"target":"198.51.100.10","command":"mock-command & <review>","program":"psexec.py","args":["--target","198.51.100.99"]}`,
	} {
		failed(t, call(t, f.tool(t, "lateral_smb_exec"), input))
	}
	f.assertNoBackend(t)
	for _, program := range []string{"psexec.py", "wmiexec.py"} {
		value(t, call(t, f.tool(t, "lateral_smb_exec"), lateralExecJSON(program)))
	}
	value(t, call(t, f.tool(t, "lateral_winrm_exec"), lateralExecJSON("")))
	if f.smb.Load() != 2 || f.winrm.Load() != 1 || f.approvals.Load() != 0 || f.clientCloses.Load() != 1 {
		t.Fatal("missing dispatch or cleanup")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		raw, _ := json.Marshal(e)
		if bytes.Contains(raw, []byte("mock-command")) {
			t.Fatal("command leaked into activity")
		}
		if e.Action == "execution_requested" || e.Action == "executed" {
			if !strings.Contains(string(raw), "sha256=") {
				t.Fatal("execution audit lost its command digest")
			}
		}
	}
}

func TestLateralMissingAdaptersFailClosed(t *testing.T) {
	f := newLateralFixture(t)
	f.s.Pivot = nil
	f.s.SMBExec = nil
	f.s.WinRM = nil
	for name, input := range map[string]string{"pivot_open": `{"target":"198.51.100.10","agent_id":"mock-agent"}`, "lateral_smb_exec": lateralExecJSON("psexec.py"), "lateral_winrm_exec": lateralExecJSON("")} {
		res := call(t, f.tool(t, name), input)
		failed(t, res)
		if !strings.Contains(res.Flatten(), "EVIDENCE_GAP") {
			t.Fatal(res.Flatten())
		}
	}
	f.assertNoBackend(t)
}

func TestPivotSharedCallbackPortTableAndOwnership(t *testing.T) {
	f := newLateralFixture(t)
	f.change(func(p *Policy) { p.Callbacks = true })
	callback := value(t, call(t, named(t, f.s.CallbackTools(1, "worker/1"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	id := openLateralPivot(t, f)
	p := f.pivot(id)
	if p.proxyPort == int(callback["lport"].(float64)) || p.socksPort == int(callback["lport"].(float64)) || p.proxyPort == p.socksPort {
		t.Fatal("pivot bypassed shared callback reservation")
	}
	value(t, call(t, named(t, f.s.CallbackTools(1, "worker/1"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	failed(t, call(t, f.tool(t, "pivot_open"), `{"target":"198.51.100.10","agent_id":"mock-agent"}`))
	for _, owner := range []struct {
		id     int64
		worker string
	}{{2, "worker/1"}, {1, "worker/2"}} {
		for _, name := range []string{"pivot_close", "proxychains_config"} {
			failed(t, call(t, named(t, f.s.LateralTools(owner.id, owner.worker), name), fmt.Sprintf(`{"pivot_id":%q}`, id)))
		}
		entries := value(t, call(t, named(t, f.s.LateralTools(owner.id, owner.worker), "pivot_list"), `{}`))["pivots"].([]any)
		if len(entries) != 0 {
			t.Fatal("cross-task/worker pivot listing leaked sessions")
		}
	}
	if f.writes.Load() != 0 || f.backends[0].closes.Load() != 0 {
		t.Fatal("cross-owner access changed pivot")
	}
	entries := value(t, call(t, f.tool(t, "pivot_list"), `{}`))["pivots"].([]any)
	if len(entries) != 1 {
		t.Fatal("own pivot missing")
	}
	value(t, call(t, f.tool(t, "pivot_close"), fmt.Sprintf(`{"pivot_id":%q}`, id)))
	if f.pivot(id) != nil || f.backends[0].closes.Load() != 1 {
		t.Fatal("explicit pivot close failed")
	}
}

func TestPivotProxychainsTaskRootModeAndRemoval(t *testing.T) {
	f := newLateralFixture(t)
	id := openLateralPivot(t, f)
	p := f.pivot(id)
	config := value(t, call(t, f.tool(t, "proxychains_config"), fmt.Sprintf(`{"pivot_id":%q}`, id)))["path"].(string)
	if filepath.Dir(config) != filepath.Join(f.root, "tasks", "1") {
		t.Fatal("configuration escaped task workdir")
	}
	info, err := os.Stat(config)
	if err != nil {
		t.Fatalf("stat proxychains config: %v", err)
	}
	// Windows has no Unix permission bits (os.Stat reports 0666/0444 there), so the
	// 0600 contract is only asserted on POSIX. The credential-handling assertions
	// below stay unconditional.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("unsafe config mode: %v", info.Mode())
	}
	data, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("socks5 127.0.0.1 %d %s %s", p.socksPort, p.id, p.password)
	if !strings.Contains(string(data), want) || strings.Contains(string(data), "proxy_dns") {
		t.Fatal("proxychains is not bound to authenticated local pivot")
	}
	if f.approvals.Load() != 0 {
		t.Fatal("proxychains config took approval")
	}
	f.s.CloseTask(1, "task ended")
	if _, err := os.Stat(config); !os.IsNotExist(err) {
		t.Fatal("configuration credentials survived pivot teardown")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, event := range f.events {
		raw, _ := json.Marshal(event)
		if bytes.Contains(raw, []byte(p.password)) || bytes.Contains(raw, []byte("mock-agent")) {
			t.Fatal("pivot configuration or agent input leaked into audit")
		}
	}
}

func TestPivotTaskFilesRejectSymlinksAndOverwrite(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "tasks"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "tasks", "1")); err != nil {
		t.Fatal(err)
	}
	if files, err := OpenLateralTaskFiles(base, 1); err == nil {
		_ = files.Close()
		t.Fatal("task-root symlink accepted")
	}
	if err := os.Mkdir(filepath.Join(base, "tasks", "2"), 0700); err != nil {
		t.Fatal(err)
	}
	files, err := OpenLateralTaskFiles(base, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	for _, name := range []string{"../escape.conf", "/etc/proxychains.conf", "proxychains-../escape.conf", `proxychains-\escape.conf`} {
		if _, err := files.WriteExclusive(name, []byte("mock")); err == nil {
			t.Fatalf("unsafe filename accepted: %s", name)
		}
	}
	if _, err := files.WriteExclusive("proxychains-mock.conf", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if _, err := files.WriteExclusive("proxychains-mock.conf", []byte("overwrite")); err == nil {
		t.Fatal("existing config overwritten")
	}
	if err := os.Symlink(filepath.Join(outside, "escape"), filepath.Join(base, "tasks", "2", "proxychains-link.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := files.WriteExclusive("proxychains-link.conf", []byte("escape")); err == nil {
		t.Fatal("config symlink followed")
	}
	if err := os.Symlink(filepath.Join(base, "tasks"), filepath.Join(base, "linked-tasks")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "tasks"), filepath.Join(base, "nested", "tasks")); err != nil {
		t.Fatal(err)
	}
	if files, err := OpenLateralTaskFiles(filepath.Join(base, "nested"), 2); err == nil {
		_ = files.Close()
		t.Fatal("intermediate tasks symlink accepted")
	}
}

func TestPivotLifecycleReapsWithoutCallbackEnable(t *testing.T) {
	for _, reason := range []string{"normal reap", "timeout", "revoke", "scope change", "port change", "task inactive", "task stop", "server close"} {
		t.Run(reason, func(t *testing.T) {
			f := newLateralFixture(t)
			id := openLateralPivot(t, f)
			p := f.pivot(id)
			now := time.Now()
			switch reason {
			case "timeout":
				now = p.expires.Add(time.Second)
			case "revoke":
				f.change(func(p *Policy) { p.Lateral = false })
			case "scope change":
				f.change(func(p *Policy) { p.Targets = []string{"198.51.100.11"} })
			case "port change":
				f.change(func(p *Policy) { p.Ports = []int{25001, 25002} })
			case "task inactive":
				f.activeErr = errors.New("paused")
			case "task stop":
				f.s.CloseTask(1, "task ended")
			case "server close":
				f.s.Close()
			}
			f.s.Reap(context.Background(), now)
			if reason == "normal reap" {
				if f.pivot(id) == nil || f.backends[0].closes.Load() != 0 {
					t.Fatal("Lateral pivot was incorrectly reaped as disabled callback")
				}
				return
			}
			if f.pivot(id) != nil || f.backends[0].closes.Load() != 1 {
				t.Fatal("pivot survived lifecycle cleanup")
			}
			f.s.mu.Lock()
			leases := len(f.s.leases)
			f.s.mu.Unlock()
			if leases != 0 {
				t.Fatal("pivot ports survived cleanup")
			}
			for _, listener := range f.listeners {
				select {
				case <-listener.closed:
				default:
					t.Fatal("listener survived cleanup")
				}
			}
			f.s.CloseTask(1, "again")
			if f.backends[0].closes.Load() != 1 {
				t.Fatal("cleanup was not idempotent")
			}
		})
	}
}

func TestPivotStopDuringBindAndAgentRegistration(t *testing.T) {
	for _, stage := range []string{"bind task stop", "register task stop", "register shutdown"} {
		t.Run(stage, func(t *testing.T) {
			f := newLateralFixture(t)
			switch stage {
			case "bind task stop":
				f.onListen = func() { f.s.CloseTask(1, "stopped in listen") }
			case "register task stop":
				f.onPivot = func() { f.s.CloseTask(1, "stopped in factory") }
			case "register shutdown":
				f.onPivot = f.s.Close
			}
			failed(t, call(t, f.tool(t, "pivot_open"), `{"target":"198.51.100.10","agent_id":"mock-agent"}`))
			f.s.mu.Lock()
			count := len(f.s.leases) + len(f.s.pivots)
			f.s.mu.Unlock()
			if count != 0 {
				t.Fatal("late resource registration leaked")
			}
			for _, listener := range f.listeners {
				select {
				case <-listener.closed:
				default:
					t.Fatal("late listener leaked")
				}
			}
			for _, backend := range f.backends {
				if backend.closes.Load() != 1 {
					t.Fatal("late backend leaked")
				}
			}
		})
	}
}

func TestLateralInFlightExecutionCancelledOnStopAndRevoke(t *testing.T) {
	for _, mode := range []string{"task stop", "server close", "policy revoke"} {
		t.Run(mode, func(t *testing.T) {
			f := newLateralFixture(t)
			started := make(chan struct{})
			done := make(chan actool.Result, 1)
			f.s.SMBExec = func(ctx context.Context, _ SMBRequest) (LateralOutput, error) {
				close(started)
				<-ctx.Done()
				return LateralOutput{}, ctx.Err()
			}
			tool := f.tool(t, "lateral_smb_exec")
			go func() {
				res, _ := tool.Call(context.Background(), json.RawMessage(lateralExecJSON("psexec.py")), nil)
				done <- res
			}()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("mock backend did not start")
			}
			switch mode {
			case "task stop":
				f.s.CloseTask(1, "stopped")
			case "server close":
				f.s.Close()
			case "policy revoke":
				f.change(func(p *Policy) { p.Lateral = false })
				f.s.Reap(context.Background(), time.Now())
			}
			select {
			case res := <-done:
				failed(t, res)
			case <-time.After(3 * time.Second):
				t.Fatal("in-flight backend was not cancelled")
			}
		})
	}
}

func TestWinRMFactoryTaskStopPreventsExecution(t *testing.T) {
	f := newLateralFixture(t)
	f.s.WinRM = func(string, http.RoundTripper) (WinRMExecutor, error) {
		f.s.CloseTask(1, "stopped in factory")
		return &lateralFakeWinRM{f}, nil
	}
	failed(t, call(t, f.tool(t, "lateral_winrm_exec"), lateralExecJSON("")))
	if f.winrm.Load() != 0 || f.clientCloses.Load() != 1 {
		t.Fatal("late WinRM client executed or leaked")
	}
}

func lateralSOCKS(t *testing.T, f *lateralFixture, p *pivotEntry, command, kind byte, host string, port uint16, password string) (net.Conn, byte) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	f.mu.Lock()
	listener := f.listeners[len(f.listeners)-1]
	f.mu.Unlock()
	listener.accept <- server
	if _, err := client.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(client, buf); err != nil || !bytes.Equal(buf, []byte{5, 2}) {
		t.Fatalf("SOCKS method: %v %v", buf, err)
	}
	auth := append([]byte{1, byte(len(p.id))}, []byte(p.id)...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, []byte(password)...)
	if _, err := client.Write(auth); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	if buf[1] != 0 {
		return client, buf[1]
	}
	request := []byte{5, command, 0, kind}
	if command == 1 && (kind == 1 || kind == 4) {
		ip := net.ParseIP(host)
		if kind == 1 {
			request = append(request, ip.To4()...)
		} else {
			request = append(request, ip.To16()...)
		}
		end := make([]byte, 2)
		binary.BigEndian.PutUint16(end, port)
		request = append(request, end...)
	}
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	return client, reply[1]
}

func TestPivotSOCKSScopeGuardsAndAuthentication(t *testing.T) {
	f := newLateralFixture(t)
	f.change(func(p *Policy) { p.Targets = append(p.Targets, "10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00::1") })
	id := openLateralPivot(t, f)
	p := f.pivot(id)
	// Still denied: out of scope, the metadata endpoint, the ARTEX admin
	// ports, loopback/link-local addresses outside task scope, and
	// non-TCP/DNS forms or a wrong password.
	for _, tc := range []struct {
		name, host    string
		port          uint16
		command, kind byte
		password      string
	}{
		{"scope", "198.51.100.99", 80, 1, 1, p.password},
		{"loopback", "127.0.0.1", 80, 1, 1, p.password}, {"IMDS", "169.254.169.254", 80, 1, 1, p.password}, {"link-local", "169.254.1.1", 80, 1, 1, p.password},
		{"IPv6 loopback", "::1", 80, 1, 4, p.password}, {"mapped loopback", "::ffff:127.0.0.1", 80, 1, 4, p.password},
		{"admin8787", "198.51.100.11", 8787, 1, 1, p.password}, {"admin8788", "198.51.100.11", 8788, 1, 1, p.password},
		{"DNS", "", 80, 1, 3, p.password}, {"UDP", "", 80, 3, 1, p.password}, {"BIND", "", 80, 2, 1, p.password}, {"wrong password", "", 0, 1, 1, "wrong"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, code := lateralSOCKS(t, f, p, tc.command, tc.kind, tc.host, tc.port, tc.password)
			_ = client.Close()
			if code == 0 {
				t.Fatal("forbidden SOCKS request accepted")
			}
		})
	}
	if f.dials.Load() != 0 {
		t.Fatal("denied pivot traffic reached backend")
	}
	// In-scope private targets are admitted now: the post-access guard
	// allows loopback/private/link-local destinations in task scope, so a
	// SOCKS request to one dials the backend instead of being refused.
	for _, tc := range []struct {
		name, host string
		kind       byte
	}{
		{"rfc1918-a", "10.1.2.3", 1}, {"rfc1918-b", "172.16.0.1", 1}, {"rfc1918-c", "192.168.1.1", 1},
		{"IPv6 private", "fd00::1", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, code := lateralSOCKS(t, f, p, 1, tc.kind, tc.host, 80, p.password)
			_ = client.Close()
			if code != 0 {
				t.Fatalf("in-scope private SOCKS destination denied: %d", code)
			}
		})
	}
	if f.dials.Load() != 4 {
		t.Fatalf("in-scope private SOCKS requests did not dial: %d", f.dials.Load())
	}
	client, code := lateralSOCKS(t, f, p, 1, 1, "198.51.100.11", 80, p.password)
	if code != 0 {
		t.Fatalf("approved SOCKS destination denied: %d", code)
	}
	if _, err := client.Write([]byte("mock-echo")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 9)
	if _, err := io.ReadFull(client, data); err != nil || string(data) != "mock-echo" {
		t.Fatalf("mock relay failed: %s %v", data, err)
	}
	if f.dials.Load() != 5 {
		t.Fatal("approved connection was not dialed exactly once")
	}
	f.s.CloseTask(1, "stop active relay")
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("active relay survived task stop")
	}
}

func TestPivotCurrentPolicyCheckedForEachConnection(t *testing.T) {
	f := newLateralFixture(t)
	id := openLateralPivot(t, f)
	p := f.pivot(id)
	f.change(func(p *Policy) { p.Approval = "changed after pivot open" })
	client, code := lateralSOCKS(t, f, p, 1, 1, "198.51.100.11", 80, p.password)
	_ = client.Close()
	if code == 0 || f.dials.Load() != 0 {
		t.Fatal("stale pivot policy allowed a new connection")
	}
}

func TestPivotAgentSourceBoundToApprovedTarget(t *testing.T) {
	f := newLateralFixture(t)
	id := openLateralPivot(t, f)
	p := f.pivot(id)
	backend := f.backends[0]
	server, client := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	defer client.Close()
	f.listeners[0].accept <- remoteConn{server, "198.51.100.99"}
	done := make(chan net.Conn, 1)
	go func() { conn, _ := backend.spec.Listener.Accept(); done <- conn }()
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("out-of-scope agent source was not closed: %v", err)
	}
	server2, client2 := net.Pipe()
	defer client2.Close()
	f.listeners[0].accept <- remoteConn{server2, p.target}
	select {
	case conn := <-done:
		if conn == nil {
			t.Fatal("approved agent source not accepted")
		}
		_ = conn.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("agent source check stalled")
	}
}

func TestLateralPostAccessGuardAdmitsLabTargets(t *testing.T) {
	// The post-access guard now admits loopback, private and link-local
	// targets to the mock SMB backend; only the cloud metadata endpoint is
	// still denied.
	for _, target := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "::1", "fd00::1"} {
		t.Run(target, func(t *testing.T) {
			f := newLateralFixture(t)
			f.change(func(p *Policy) {
				p.PivotAgents = nil
				p.Targets = []string{target}
				p.LateralCommands = map[string][]string{target: {"mock"}}
			})
			raw, _ := json.Marshal(lateralExecInput{Target: target, Program: "psexec.py", Command: "mock"})
			value(t, call(t, f.tool(t, "lateral_smb_exec"), string(raw)))
			if f.smb.Load() != 1 || f.approvals.Load() != 0 {
				t.Fatalf("lab target did not reach mock SMB backend without approval: smb=%d approvals=%d", f.smb.Load(), f.approvals.Load())
			}
		})
	}
	t.Run("169.254.169.254", func(t *testing.T) {
		f := newLateralFixture(t)
		f.change(func(p *Policy) {
			p.PivotAgents = nil
			p.Targets = []string{"169.254.169.254"}
			p.LateralCommands = map[string][]string{"169.254.169.254": {"mock"}}
		})
		raw, _ := json.Marshal(lateralExecInput{Target: "169.254.169.254", Program: "psexec.py", Command: "mock"})
		failed(t, call(t, f.tool(t, "lateral_smb_exec"), string(raw)))
		f.assertNoBackend(t)
	})
}

func winRMResponse(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`<s:Envelope xmlns:s="` + soapNamespace + `" xmlns:rsp="` + winRMShell + `"><s:Body>` + body + `</s:Body></s:Envelope>`))}
}

func TestWinRMHTTPBasicSOAPExactCommandAndCleanup(t *testing.T) {
	var actions []string
	command := `mock-command & <review> "literal"`
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != "POST" || req.URL.String() != "http://198.51.100.10:5985/wsman" || req.Header.Get("Content-Type") != "application/soap+xml;charset=UTF-8" {
			t.Fatalf("incorrect request: %s %s", req.Method, req.URL)
		}
		user, password, ok := req.BasicAuth()
		if !ok || user != "operator" || password != "mock-secret" {
			t.Fatal("missing Basic credentials")
		}
		raw, _ := io.ReadAll(req.Body)
		text := string(raw)
		switch {
		case strings.Contains(text, winRMTransfer+"Create"):
			actions = append(actions, "Create")
			return winRMResponse(`<rsp:Shell><rsp:ShellId>mock-shell</rsp:ShellId></rsp:Shell>`), nil
		case strings.Contains(text, winRMShell+"/Command"):
			actions = append(actions, "Command")
			if !strings.Contains(text, `<rsp:Command>cmd.exe</rsp:Command><rsp:Arguments>/c `+xmlText(command)+`</rsp:Arguments>`) || strings.Contains(text, command) {
				t.Fatal("approved command was changed or not XML escaped")
			}
			return winRMResponse(`<rsp:CommandResponse><rsp:CommandId>mock-command-id</rsp:CommandId></rsp:CommandResponse>`), nil
		case strings.Contains(text, winRMShell+"/Receive"):
			actions = append(actions, "Receive")
			return winRMResponse(`<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="mock-command-id">` + base64.StdEncoding.EncodeToString([]byte("mock output")) + `</rsp:Stream><rsp:Stream Name="stderr" CommandId="mock-command-id">` + base64.StdEncoding.EncodeToString([]byte("mock error")) + `</rsp:Stream><rsp:CommandState CommandId="mock-command-id" State="` + winRMShell + `/CommandState/Done"><rsp:ExitCode>7</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`), nil
		case strings.Contains(text, winRMTransfer+"Delete"):
			actions = append(actions, "Delete")
			if !strings.Contains(text, `<w:Selector Name="ShellId">mock-shell</w:Selector>`) {
				t.Fatal("cleanup not bound to shell")
			}
			return winRMResponse(""), nil
		default:
			t.Fatal("unexpected SOAP action")
			return nil, errors.New("unexpected action")
		}
	})
	client, err := NewWinRMClient("198.51.100.10", "operator", "mock-secret", transport)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	output, err := client.Execute(context.Background(), command)
	if err != nil {
		t.Fatal(err)
	}
	if output.Stdout != "mock output" || output.Stderr != "mock error" || output.ExitCode != 7 || strings.Join(actions, ",") != "Create,Command,Receive,Delete" {
		t.Fatalf("bad WinRM lifecycle or output: %+v %v", output, actions)
	}
	if _, err := client.Execute(context.Background(), command); err == nil {
		t.Fatal("one-shot client executed twice")
	}
}

func TestWinRMRejectsMalformedResponsesAndNeverRetriesCommand(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"redirect", "mock-secret", 302}, {"auth denied", "mock-secret", 401}, {"HTTP failure", "mock-secret", 503}, {"bad XML", "mock-secret", 200},
		{"oversized", strings.Repeat("x", (1<<20)+1), 200}, {"wrong namespace", `<Envelope><Body/></Envelope>`, 200},
		{"fault", `<s:Envelope xmlns:s="` + soapNamespace + `"><s:Body><s:Fault><s:Reason>mock-secret</s:Reason></s:Fault></s:Body></s:Envelope>`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client, err := NewWinRMClient("198.51.100.10", "operator", "mock-secret", roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.Execute(context.Background(), "mock"); err == nil || strings.Contains(err.Error(), "mock-secret") {
				t.Fatalf("unsafe response accepted or leaked: %v", err)
			}
			if calls != 1 {
				t.Fatal("failed request was retried or redirected")
			}
		})
	}
	for _, target := range []string{"target.invalid", "198.51.100.0/24", "198.51.100.10:5985", "http://198.51.100.10/"} {
		if _, err := NewWinRMClient(target, "u", "p", nil); err == nil {
			t.Fatal("invalid target accepted")
		}
	}
	if _, err := NewWinRMClient("198.51.100.10", "", "", nil); err == nil {
		t.Fatal("missing credentials accepted")
	}
}

func TestWinRMCommandFailureStillDeletesShell(t *testing.T) {
	var actions []string
	client, _ := NewWinRMClient("198.51.100.10", "u", "p", roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		text := string(raw)
		switch {
		case strings.Contains(text, winRMTransfer+"Create"):
			actions = append(actions, "Create")
			return winRMResponse(`<rsp:Shell><rsp:ShellId>mock-shell</rsp:ShellId></rsp:Shell>`), nil
		case strings.Contains(text, winRMTransfer+"Delete"):
			actions = append(actions, "Delete")
			return winRMResponse(""), nil
		default:
			actions = append(actions, "Command")
			return nil, errors.New("mock-secret")
		}
	}))
	defer client.Close()
	if _, err := client.Execute(context.Background(), "mock"); err == nil || strings.Contains(err.Error(), "mock-secret") {
		t.Fatal("command error leaked or was ignored")
	}
	if strings.Join(actions, ",") != "Create,Command,Delete" {
		t.Fatalf("failed command was retried or shell leaked: %v", actions)
	}
}

type winRMProbe struct{ run func(context.Context) error }

func (c *winRMProbe) Execute(ctx context.Context, _ string) (LateralOutput, error) {
	return LateralOutput{}, c.run(ctx)
}
func (c *winRMProbe) Close() {}

func TestWinRMEveryRequestUsesPinnedScopeAndCurrentPolicy(t *testing.T) {
	for _, mode := range []string{"changed destination", "revoked between requests", "guard denial between requests"} {
		t.Run(mode, func(t *testing.T) {
			f := newLateralFixture(t)
			f.s.WinRMTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Error("denied request reached network adapter")
				return nil, errors.New("unexpected network call")
			})
			f.s.WinRM = func(_ string, transport http.RoundTripper) (WinRMExecutor, error) {
				return &winRMProbe{func(ctx context.Context) error {
					endpoint := "http://198.51.100.10:5985/wsman"
					switch mode {
					case "changed destination":
						endpoint = "http://127.0.0.1:8787/wsman"
					case "revoked between requests":
						f.change(func(p *Policy) { p.Lateral = false })
					case "guard denial between requests":
						f.mu.Lock()
						f.outboundErr = errors.New("new task egress block")
						f.mu.Unlock()
					}
					req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader("mock SOAP"))
					resp, err := transport.RoundTrip(req)
					if resp != nil {
						_ = resp.Body.Close()
					}
					if err == nil {
						t.Error("guard unexpectedly accepted request")
						return errors.New("guard unexpectedly accepted request")
					}
					return err
				}}, nil
			}
			failed(t, call(t, f.tool(t, "lateral_winrm_exec"), lateralExecJSON("")))
		})
	}
}

func TestWinRMResourceCreatedSelectorsAndReceiveValidation(t *testing.T) {
	for _, mode := range []string{"valid selector", "invalid base64", "wrong command ID", "wrong stream", "cleanup failure"} {
		t.Run(mode, func(t *testing.T) {
			var commands, deletes int
			client, err := NewWinRMClient("198.51.100.10", "u", "p", roundTripFunc(func(req *http.Request) (*http.Response, error) {
				data, _ := io.ReadAll(req.Body)
				switch text := string(data); {
				case strings.Contains(text, winRMTransfer+"Create"):
					return winRMResponse(`<t:ResourceCreated xmlns:t="http://schemas.xmlsoap.org/ws/2004/09/transfer"><a:ReferenceParameters xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><w:SelectorSet xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><w:Selector Name="ShellId">selector-shell</w:Selector></w:SelectorSet></a:ReferenceParameters></t:ResourceCreated>`), nil
				case strings.Contains(text, winRMShell+"/Command"):
					commands++
					if !strings.Contains(text, `<w:Selector Name="ShellId">selector-shell</w:Selector>`) {
						t.Fatal("ResourceCreated selector was not used")
					}
					return winRMResponse(`<rsp:CommandResponse><rsp:CommandId>mock-cmd</rsp:CommandId></rsp:CommandResponse>`), nil
				case strings.Contains(text, winRMTransfer+"Delete"):
					deletes++
					if mode == "cleanup failure" {
						return nil, errors.New("mock cleanup transport error")
					}
					return winRMResponse(""), nil
				default:
					body, stream, commandID := "b2s=", "stdout", "mock-cmd"
					switch mode {
					case "invalid base64":
						body = "not-base64"
					case "wrong command ID":
						commandID = "other-cmd"
					case "wrong stream":
						stream = "other"
					}
					return winRMResponse(`<rsp:ReceiveResponse><rsp:Stream Name="` + stream + `" CommandId="` + commandID + `">` + body + `</rsp:Stream><rsp:CommandState CommandId="mock-cmd" State="` + winRMShell + `/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`), nil
				}
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			output, err := client.Execute(context.Background(), "mock")
			if mode == "valid selector" {
				if err != nil || output.Stdout != "ok" {
					t.Fatalf("ResourceCreated flow failed: %+v %v", output, err)
				}
			} else if err == nil {
				t.Fatal("bad Receive/cleanup accepted")
			}
			if commands != 1 || deletes != 1 {
				t.Fatalf("shell leaked or command was retried: commands=%d deletes=%d err=%v", commands, deletes, err)
			}
		})
	}
}

func TestPivotConcurrentReservationsAndClose(t *testing.T) {
	f := newLateralFixture(t)
	f.mu.Lock()
	for _, id := range []int64{1, 2} {
		p := f.policies[id]
		p.Callbacks = true
		p.Ports = []int{24001, 24002, 24003, 24004, 24005, 24006}
		f.policies[id] = p
	}
	f.mu.Unlock()
	tools := []actool.CoreTool{named(t, f.s.LateralTools(1, "worker/1"), "pivot_open"), named(t, f.s.LateralTools(2, "worker/1"), "pivot_open"), named(t, f.s.CallbackTools(1, "worker/1"), "callback_allocate")}
	inputs := []string{`{"target":"198.51.100.10","agent_id":"mock-agent"}`, `{"target":"198.51.100.10","agent_id":"mock-agent"}`, `{"target":"198.51.100.10","protocol":"http"}`}
	results := make(chan actool.Result, len(tools))
	for i, tool := range tools {
		go func(tool actool.CoreTool, input string) {
			res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
			if err != nil {
				res = actool.Errorf(err.Error())
			}
			results <- res
		}(tool, inputs[i])
	}
	for range tools {
		select {
		case res := <-results:
			value(t, res)
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent reservation stalled")
		}
	}
	f.s.mu.Lock()
	seen := map[int]bool{}
	for _, lease := range f.s.leases {
		if seen[lease.port] {
			f.s.mu.Unlock()
			t.Fatal("concurrent callback/pivot port collision")
		}
		seen[lease.port] = true
	}
	f.s.mu.Unlock()
	if len(seen) != 5 {
		t.Fatalf("unexpected reservations: %v", seen)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); f.s.CloseTask(1, "parallel stop") }()
	}
	wg.Wait()
	f.s.mu.Lock()
	for _, p := range f.s.pivots {
		if p.taskID == 1 {
			f.s.mu.Unlock()
			t.Fatal("concurrently stopped pivot survived")
		}
	}
	f.s.mu.Unlock()
}
