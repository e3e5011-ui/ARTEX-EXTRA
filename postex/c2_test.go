package postex

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// Independent thread-safe fixture: every policy/approval/audit/network effect is
// injected. Documentation IPs are strings, net.Pipe is memory only, no OS listen,
// shell, resolver, actual agent, database or remote endpoint is used.
type c2Fixture struct {
	s           *Service
	mu          sync.Mutex
	p           Policy
	activeErr   error
	approveErr  error
	auditAction string
	guard       func(int64, string, string) error
	onApprove   func()
	onAudit     func(Event)
	onListen    func()
	events      []Event
	reviews     []json.RawMessage
	listeners   []*fakeListener
	binds       []string
	approvals   atomic.Int32
	listens     atomic.Int32
	outbound    atomic.Int32
	shell       atomic.Int32
	rpc         atomic.Int32
}

func newC2Fixture(t *testing.T) *c2Fixture {
	t.Helper()
	f := &c2Fixture{p: Policy{C2: true, LabAuthorized: true, Approval: "mock lab only", ExpiresAt: time.Now().Add(time.Hour), Targets: []string{"198.51.100.10", "198.51.100.11"}, CallbackApproved: true, CallbackIP: "203.0.113.10", BindIP: "192.0.2.10", Ports: []int{24001, 24002}}}
	f.s = New(Hooks{
		Load: func(context.Context, int64) (Policy, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			// Mimic the immutable value loaded from persisted JSON, not aliased maps.
			raw, _ := json.Marshal(f.p)
			var p Policy
			_ = json.Unmarshal(raw, &p)
			return p, nil
		},
		Active: func(context.Context, int64) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.activeErr
		},
		Audit: func(_ context.Context, ev Event) error {
			f.mu.Lock()
			f.events = append(f.events, ev)
			onAudit, failure := f.onAudit, f.auditAction == ev.Action
			f.mu.Unlock()
			if onAudit != nil {
				onAudit(ev)
			}
			if failure {
				return errors.New("mock audit unavailable")
			}
			return nil
		},
		Approve: func(_ context.Context, _ int64, _, _ string, raw json.RawMessage) error {
			f.approvals.Add(1)
			f.mu.Lock()
			f.reviews = append(f.reviews, append(json.RawMessage(nil), raw...))
			onApprove, failure := f.onApprove, f.approveErr
			f.mu.Unlock()
			if onApprove != nil {
				onApprove()
			}
			return failure
		},
		Outbound: func(_ context.Context, id int64, address, scheme string) error {
			f.outbound.Add(1)
			f.mu.Lock()
			guard := f.guard
			f.mu.Unlock()
			if guard != nil {
				return guard(id, address, scheme)
			}
			return nil
		},
	})
	f.s.Listen = func(_ context.Context, network, address string) (net.Listener, error) {
		f.listens.Add(1)
		l := newFakeListener()
		f.mu.Lock()
		f.listeners = append(f.listeners, l)
		f.binds = append(f.binds, network+":"+address)
		onListen := f.onListen
		f.mu.Unlock()
		if onListen != nil {
			onListen()
		}
		return l, nil
	}
	f.s.ShellTools = func() []actool.CoreTool { f.shell.Add(1); return nil }
	f.s.RPC = func(string) (RPC, error) { f.rpc.Add(1); return nil, errors.New("must never be called") }
	t.Cleanup(f.s.Close)
	return f
}

func (f *c2Fixture) change(change func(*Policy)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.p)
}

func (f *c2Fixture) invoke(t *testing.T, id int64, worker, tool string, in any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return call(t, named(t, f.s.C2Tools(id, worker), tool), string(raw))
}

func (f *c2Fixture) register(t *testing.T, id int64, target string) (map[string]any, *c2Agent, *lease) {
	t.Helper()
	v := value(t, f.invoke(t, id, "worker", "c2_agent_register", map[string]any{"target": target}))
	agentID := v["agent"].(map[string]any)["id"].(string)
	f.s.mu.Lock()
	a := f.s.c2Agents[agentID]
	l := f.s.leases[a.leaseID]
	f.s.mu.Unlock()
	return v, a, l
}

func (f *c2Fixture) enqueue(t *testing.T, a *c2Agent, description string) string {
	t.Helper()
	v := value(t, f.invoke(t, a.record.TaskID, a.worker, "c2_task_enqueue", map[string]any{"target": a.record.Target, "agent_id": a.record.ID, "description": description}))
	return v["id"].(string)
}

func c2Exchange(t *testing.T, l *lease, remote, request string) (int, string) {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	select {
	case l.listener.(*fakeListener).accept <- remoteConn{server, remote}:
	case <-time.After(4 * time.Second):
		_ = server.Close()
		t.Fatal("mock listener did not accept")
	}
	writeDone := make(chan struct{})
	go func() { _, _ = io.WriteString(client, request); close(writeDone) }()
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		_ = client.Close()
		<-writeDone
		return 0, ""
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	_ = client.Close()
	<-writeDone
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body)
}

func c2Request(method, path, body string) string {
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: mock.invalid\r\nContent-Length: %d\r\n\r\n%s", method, path, len(body), body)
}

func c2Beacon(t *testing.T, a *c2Agent, l *lease, body string) {
	t.Helper()
	status, _ := c2Exchange(t, l, a.record.Target, c2Request("POST", "/c2/"+a.record.ID+"/beacon", body))
	if status != http.StatusNoContent {
		t.Fatalf("mock beacon status=%d", status)
	}
}

func assertC2Empty(t *testing.T, f *c2Fixture) {
	t.Helper()
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if len(f.s.c2Agents) != 0 || len(f.s.leases) != 0 {
		t.Fatalf("C2 resources survived: agents=%d leases=%d", len(f.s.c2Agents), len(f.s.leases))
	}
}

func TestC2PolicyDefaultAndExplicitEndpointValidation(t *testing.T) {
	if !(Policy{}).Enabled(C2) || (Policy{}).Validate(time.Now()) != nil {
		t.Fatal("zero policy must be enabled by default and valid")
	}
	f := newC2Fixture(t)
	f.mu.Lock()
	p := f.p
	f.mu.Unlock()
	if !p.Enabled(C2) || p.Callbacks || p.Validate(time.Now()) != nil {
		t.Fatal("C2-only policy should use callback endpoint validation without enabling callbacks")
	}
	for _, tc := range []struct {
		name   string
		change func(*Policy)
	}{
		{"expiry", func(p *Policy) { p.ExpiresAt = time.Now().Add(-time.Second) }},
		{"long expiry", func(p *Policy) { p.ExpiresAt = time.Now().Add(25 * time.Hour) }},
		{"scope", func(p *Policy) { p.Targets = nil }},
		{"literal target", func(p *Policy) { p.Targets = []string{"lab.invalid"} }},
		{"duplicate port", func(p *Policy) { p.Ports = []int{24001, 24001} }},
		{"admin port", func(p *Policy) { p.Ports = []int{8788} }},
		{"callback literal", func(p *Policy) { p.CallbackIP = "lab.invalid" }},
		{"bind unspecified", func(p *Policy) { p.BindIP = "0.0.0.0" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := p
			tc.change(&copy)
			if copy.Validate(time.Now()) == nil {
				t.Fatal("invalid C2-only policy accepted")
			}
		})
	}
}

func TestC2RegistrationRetainsPolicyFingerprintWithoutCommandText(t *testing.T) {
	f := newC2Fixture(t)
	secret := "private approved mock shell opening text"
	f.change(func(p *Policy) { p.ShellCommands = map[string][]string{"198.51.100.10": {secret}} })
	_, a, _ := f.register(t, 1, "198.51.100.10")
	f.s.mu.Lock()
	retained := fmt.Sprintf("%+v", a)
	fingerprint := a.policySHA256
	f.s.mu.Unlock()
	if len(fingerprint) != 64 || strings.Contains(retained, secret) {
		t.Fatal("registration retained command text instead of a full-policy fingerprint")
	}
	// Even another capability's exact command approval is part of the fingerprint.
	f.change(func(p *Policy) { p.ShellCommands["198.51.100.10"] = []string{"changed approved mock text"} })
	f.s.Reap(context.Background(), time.Now())
	assertC2Empty(t, f)
}

func TestC2DefaultOpenRegistersWithoutApproval(t *testing.T) {
	f := newC2Fixture(t)
	f.change(func(p *Policy) { *p = Policy{} })
	v := value(t, f.invoke(t, 1, "worker", "c2_agent_register", map[string]any{"target": "198.51.100.10"}))
	if v["agent"] == nil || v["address"] == nil {
		t.Fatalf("open policy C2 registration failed: %v", v)
	}
	listed := value(t, f.invoke(t, 1, "worker", "c2_agent_list", map[string]any{"target": "198.51.100.10"}))
	if agents, _ := listed["agents"].([]any); len(agents) != 1 {
		t.Fatalf("open policy C2 list returned %d agents: %v", len(agents), listed)
	}
	// Task tools against an agent that does not exist still fail.
	for _, tool := range []string{"c2_task_enqueue", "c2_task_list", "c2_task_result"} {
		in := map[string]any{"target": "198.51.100.10", "agent_id": "missing"}
		if tool == "c2_task_enqueue" {
			in["description"] = "mock observation only"
		}
		if tool == "c2_task_result" {
			in["task_id"] = "missing"
		}
		failed(t, f.invoke(t, 1, "worker", tool, in))
	}
	f.s.Reap(context.Background(), time.Now())
	if f.approvals.Load() != 0 || f.listens.Load() == 0 || f.shell.Load() != 0 || f.rpc.Load() != 0 {
		t.Fatalf("open C2 touched approval, shell or RPC backend, or bound no listener: approvals=%d listens=%d shell=%d rpc=%d", f.approvals.Load(), f.listens.Load(), f.shell.Load(), f.rpc.Load())
	}
	f.s.mu.Lock()
	agents := len(f.s.c2Agents)
	f.s.mu.Unlock()
	if agents != 1 {
		t.Fatalf("open C2 registration did not survive healthy reap: agents=%d", agents)
	}
}

func TestC2RegisterGatesAndFullPolicyRecheck(t *testing.T) {
	// Failures before the bind open no listener; failures detected by the
	// recheck after the bind (policy mutated by an audit hook) open one
	// mock listener that must be released. Approval no longer exists: the
	// "approval", "capability revoked" (stored flag no longer gates) and
	// "no approval hook" cases are gone with it.
	for _, failure := range []string{"scope", "scope revoked", "unrelated policy changed", "inactive", "audit", "guard", "task stop", "server close", "no outbound hook", "no listener"} {
		t.Run(failure, func(t *testing.T) {
			f := newC2Fixture(t)
			target := "198.51.100.10"
			afterBind := false
			switch failure {
			case "scope":
				target = "198.51.100.99"
			case "scope revoked":
				afterBind = true
				// check() audits "<action>_requested" before the bind, so the
				// mutation must wait for the post-bind "listener_opened"
				// audit; firing on the first audit would fail the pre-bind
				// recheck and open no listener.
				f.onAudit = func(ev Event) {
					if ev.Action == "listener_opened" {
						f.change(func(p *Policy) { p.Targets = []string{"198.51.100.99"} })
					}
				}
			case "unrelated policy changed":
				afterBind = true
				f.onAudit = func(ev Event) {
					if ev.Action == "listener_opened" {
						f.change(func(p *Policy) { p.SessionSeconds = 5 })
					}
				}
			case "inactive":
				f.activeErr = errors.New("paused")
			case "audit":
				afterBind = true
				f.auditAction = "listener_opened"
			case "guard":
				f.guard = func(int64, string, string) error { return errors.New("guard denied") }
			case "task stop":
				afterBind = true
				f.onAudit = func(ev Event) {
					if ev.Action == "listener_opened" {
						f.s.CloseTask(1, "mock_task_stop")
					}
				}
			case "server close":
				afterBind = true
				f.onAudit = func(ev Event) {
					if ev.Action == "listener_opened" {
						f.s.Close()
					}
				}
			case "no outbound hook":
				f.s.h.Outbound = nil
			case "no listener":
				f.s.Listen = nil
			}
			failed(t, f.invoke(t, 1, "worker", "c2_agent_register", map[string]any{"target": target}))
			assertC2Empty(t, f)
			if !afterBind && f.listens.Load() != 0 {
				t.Fatal("denied registration opened a listener")
			}
			if afterBind && f.listens.Load() != 1 {
				t.Fatalf("post-bind denial did not open exactly one mock listener: %d", f.listens.Load())
			}
		})
	}
}

func TestC2PostAccessGuardStillBlocksMetadata(t *testing.T) {
	// The post-access guard now admits loopback/private/link-local targets,
	// but the cloud metadata endpoint is still denied in every position,
	// even with an operator policy behind it.
	for _, kind := range []string{"target", "callback", "bind"} {
		t.Run(kind+"/169.254.169.254", func(t *testing.T) {
			f := newC2Fixture(t)
			target := "198.51.100.10"
			f.change(func(p *Policy) {
				switch kind {
				case "target":
					p.Targets, target = []string{"169.254.169.254"}, "169.254.169.254"
				case "callback":
					p.CallbackIP = "169.254.169.254"
				case "bind":
					p.BindIP = "169.254.169.254"
				}
			})
			tr := &traffic.Traffic{}
			f.guard = func(id int64, endpoint, scheme string) error {
				return tr.CheckPostAccessDestination(id, endpoint, scheme)
			}
			failed(t, f.invoke(t, 1, "worker", "c2_agent_register", map[string]any{"target": target}))
			assertC2Empty(t, f)
			if f.listens.Load() != 0 {
				t.Fatal("metadata endpoint bypassed the post-access guard")
			}
		})
	}
	// Loopback, private and link-local addresses now pass the same guard.
	for _, kind := range []string{"target", "callback", "bind"} {
		for _, address := range []string{"10.0.0.1", "127.0.0.1", "169.254.1.2", "::1", "fc00::1"} {
			t.Run(kind+"/"+address, func(t *testing.T) {
				f := newC2Fixture(t)
				target := "198.51.100.10"
				f.change(func(p *Policy) {
					switch kind {
					case "target":
						p.Targets, target = []string{address}, address
					case "callback":
						p.CallbackIP = address
					case "bind":
						p.BindIP = address
					}
				})
				tr := &traffic.Traffic{}
				f.guard = func(id int64, endpoint, scheme string) error {
					return tr.CheckPostAccessDestination(id, endpoint, scheme)
				}
				value(t, f.invoke(t, 1, "worker", "c2_agent_register", map[string]any{"target": target}))
			})
		}
	}
}

func TestC2SharedCallbackPortsAndMetadataOnlyRegistry(t *testing.T) {
	f := newC2Fixture(t)
	f.change(func(p *Policy) { p.Callbacks = true })
	callback := value(t, call(t, named(t, f.s.CallbackTools(2, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	out, a, _ := f.register(t, 1, "198.51.100.10")
	if out["lport"] == callback["lport"] {
		t.Fatal("C2 and callback allocated the same TCP port")
	}
	failed(t, f.invoke(t, 3, "worker", "c2_agent_register", map[string]any{"target": "198.51.100.10"}))
	list := value(t, f.invoke(t, 1, "worker", "c2_agent_list", map[string]any{"target": "198.51.100.10"}))
	entries := list["agents"].([]any)
	if len(entries) != 1 {
		t.Fatal("missing own registration")
	}
	entry := entries[0].(map[string]any)
	if len(entry) != 6 || entry["id"] != a.record.ID || entry["first_seen"] != nil || entry["last_seen"] != nil || entry["status"] != "registered" {
		t.Fatalf("registry contains unexpected fields/state: %v", entry)
	}
	for _, owner := range []struct {
		id             int64
		worker, target string
	}{{2, "worker", "198.51.100.10"}, {1, "other-worker", "198.51.100.10"}, {1, "worker", "198.51.100.11"}} {
		list := value(t, f.invoke(t, owner.id, owner.worker, "c2_agent_list", map[string]any{"target": owner.target}))
		if len(list["agents"].([]any)) != 0 {
			t.Fatal("cross-task/worker/target registry leak")
		}
	}
	f.s.CloseTask(2, "release_callback")
	newOut, _, _ := f.register(t, 3, "198.51.100.10")
	if newOut["lport"] != callback["lport"] {
		t.Fatal("released callback port not reusable by C2")
	}
}

func TestC2MockBeaconQueueResultDigests(t *testing.T) {
	f := newC2Fixture(t)
	_, a, l := f.register(t, 1, "198.51.100.10")
	description := "mock observation: report fixture version exactly\n(no execution)"
	taskID := f.enqueue(t, a, description)
	if f.approvals.Load() != 0 {
		t.Fatalf("enqueue took approval: approvals=%d", f.approvals.Load())
	}
	status, _ := c2Exchange(t, l, a.record.Target, c2Request("GET", "/c2/"+a.record.ID+"/task", ""))
	if status != http.StatusForbidden {
		t.Fatal("task delivered before a registered heartbeat")
	}
	beacon := "sensitive mock heartbeat"
	c2Beacon(t, a, l, beacon)
	status, body := c2Exchange(t, l, a.record.Target, c2Request("GET", "/c2/"+a.record.ID+"/task", ""))
	var delivery map[string]any
	_ = json.Unmarshal([]byte(body), &delivery)
	if status != http.StatusOK || delivery["task_id"] != taskID || delivery["description"] != description {
		t.Fatalf("unexpected exact mock task delivery: status=%d body=%s", status, body)
	}
	f.s.mu.Lock()
	remaining := a.tasks[0].description
	f.s.mu.Unlock()
	if remaining != "" {
		t.Fatal("delivered description remained in queue storage")
	}
	status, _ = c2Exchange(t, l, a.record.Target, c2Request("GET", "/c2/"+a.record.ID+"/task", ""))
	if status != http.StatusNoContent {
		t.Fatal("queue redelivered a taken task")
	}
	resultText := "sensitive mock result: fixture 7"
	status, _ = c2Exchange(t, l, a.record.Target, c2Request("POST", "/c2/"+a.record.ID+"/result/"+taskID, resultText))
	if status != http.StatusNoContent {
		t.Fatal("mock result receipt failed")
	}
	status, _ = c2Exchange(t, l, a.record.Target, c2Request("POST", "/c2/"+a.record.ID+"/result/"+taskID, "replacement"))
	if status != http.StatusForbidden {
		t.Fatal("replay overwrote a completed result")
	}
	res := f.invoke(t, 1, "worker", "c2_task_result", map[string]any{"target": a.record.Target, "agent_id": a.record.ID, "task_id": taskID})
	metadata := value(t, res)
	digest := metadata["result"].(map[string]any)
	want := digestC2([]byte(resultText))
	if metadata["status"] != "completed" || digest["sha256"] != want.SHA256 || digest["bytes"] != float64(len(resultText)) {
		t.Fatal("result length/SHA-256 receipt incorrect")
	}
	list := f.invoke(t, 1, "worker", "c2_task_list", map[string]any{"target": a.record.Target, "agent_id": a.record.ID})
	value(t, list)
	f.mu.Lock()
	audit, _ := json.Marshal(f.events)
	f.mu.Unlock()
	for _, secret := range []string{description, beacon, resultText} {
		if strings.Contains(res.Flatten(), secret) || strings.Contains(list.Flatten(), secret) || strings.Contains(string(audit), secret) {
			t.Fatal("raw task, heartbeat or result entered list/receipt/postex audit")
		}
	}
	if !strings.Contains(string(audit), digestC2([]byte(beacon)).SHA256) || !strings.Contains(string(audit), want.SHA256) || f.shell.Load() != 0 || f.rpc.Load() != 0 {
		t.Fatal("digest evidence absent or an execution backend was touched")
	}
}

func TestC2ScopeUnregisteredRoutesAndCrossTaskResultsDenied(t *testing.T) {
	f := newC2Fixture(t)
	_, a, l := f.register(t, 1, "198.51.100.10")
	_, other, _ := f.register(t, 2, "198.51.100.11")
	for _, owner := range []struct {
		id             int64
		worker, target string
	}{{2, "worker", a.record.Target}, {1, "other-worker", a.record.Target}, {1, "worker", other.record.Target}} {
		failed(t, f.invoke(t, owner.id, owner.worker, "c2_task_enqueue", map[string]any{"target": owner.target, "agent_id": a.record.ID, "description": "mock"}))
	}
	if f.approvals.Load() != 0 {
		t.Fatal("unowned agent reached enqueue approval")
	}
	taskID := f.enqueue(t, other, "mock other task")
	for _, tc := range []struct{ remote, path string }{
		{"198.51.100.99", "/c2/" + a.record.ID + "/beacon"},
		{a.record.Target, "/c2/unregistered/beacon"},
		{a.record.Target, "/c2/" + other.record.ID + "/beacon"},
		{a.record.Target, "/register"},
		{a.record.Target, "/c2/" + a.record.ID + "/result/" + taskID},
	} {
		status, _ := c2Exchange(t, l, tc.remote, c2Request("POST", tc.path, "mock"))
		if status != http.StatusForbidden {
			t.Fatalf("unregistered/out-of-scope request status=%d", status)
		}
	}
	failed(t, f.invoke(t, 1, "worker", "c2_task_result", map[string]any{"target": a.record.Target, "agent_id": a.record.ID, "task_id": taskID}))
	f.s.mu.Lock()
	first, pending := a.record.FirstSeen, other.tasks[0].record.Status
	f.s.mu.Unlock()
	if first != nil || pending != "queued" {
		t.Fatal("denied sign-in/result changed state")
	}
}

func TestC2EnqueueRevocationAndStrictInputs(t *testing.T) {
	for _, failure := range []string{"policy", "task stop", "server close", "audit"} {
		t.Run(failure, func(t *testing.T) {
			f := newC2Fixture(t)
			_, a, _ := f.register(t, 1, "198.51.100.10")
			f.mu.Lock()
			switch failure {
			case "policy":
				f.onAudit = func(Event) { f.change(func(p *Policy) { p.Approval = "different approval" }) }
			case "task stop":
				f.onAudit = func(Event) { f.s.CloseTask(1, "mock_stop_during_enqueue") }
			case "server close":
				f.onAudit = func(Event) { f.s.Close() }
			case "audit":
				f.auditAction = "task_enqueued"
			}
			f.mu.Unlock()
			failed(t, f.invoke(t, 1, "worker", "c2_task_enqueue", map[string]any{"target": a.record.Target, "agent_id": a.record.ID, "description": "mock exact task"}))
			f.s.mu.Lock()
			count := len(a.tasks)
			f.s.mu.Unlock()
			if count != 0 {
				t.Fatal("denied/revoked enqueue retained task text")
			}
		})
	}
	f := newC2Fixture(t)
	_, a, _ := f.register(t, 1, "198.51.100.10")
	for _, description := range []string{"", " \n ", strings.Repeat("x", c2MaxDescription+1)} {
		failed(t, f.invoke(t, 1, "worker", "c2_task_enqueue", map[string]any{"target": a.record.Target, "agent_id": a.record.ID, "description": description}))
	}
	for _, tc := range []struct{ tool, input string }{
		{"c2_agent_register", `{"target":"198.51.100.10","payload":"forbidden"}`},
		{"c2_agent_list", `{"target":"198.51.100.10","description":"smuggled"}`},
		{"c2_agent_register", `{"target":"198.51.100.10"} {}`},
		{"c2_agent_register", `null`},
		{"c2_agent_register", `{"target":"lab.invalid"}`},
		{"c2_task_result", fmt.Sprintf(`{"target":%q,"agent_id":%q,"task_id":"missing","result":"raw must be rejected"}`, a.record.Target, a.record.ID)},
	} {
		failed(t, call(t, named(t, f.s.C2Tools(1, "worker"), tc.tool), tc.input))
	}
	if f.approvals.Load() != 0 {
		t.Fatal("invalid input reached approval")
	}
}

func TestC2RecyclingExpiryRevocationStopShutdownAndBindRaces(t *testing.T) {
	for _, reason := range []string{"expiry", "capability", "scope", "ports", "bind", "approval", "lab", "inactive", "guard", "task stop", "shutdown"} {
		t.Run(reason, func(t *testing.T) {
			f := newC2Fixture(t)
			_, a, l := f.register(t, 1, "198.51.100.10")
			f.enqueue(t, a, "pending mock text to erase")
			switch reason {
			case "expiry":
				f.s.Reap(context.Background(), time.Now().Add(2*time.Hour))
			case "task stop":
				f.s.CloseTask(1, "task_stopped")
			case "shutdown":
				f.s.Close()
			default:
				f.mu.Lock()
				switch reason {
				case "capability":
					f.p.C2 = false
				case "scope":
					f.p.Targets = []string{"198.51.100.99"}
				case "ports":
					f.p.Ports = []int{24002}
				case "bind":
					f.p.BindIP = "192.0.2.99"
				case "approval":
					f.p.Approval = "changed"
				case "lab":
					f.p.LabAuthorized = false
				case "inactive":
					f.activeErr = errors.New("task terminal")
				case "guard":
					f.guard = func(int64, string, string) error { return errors.New("revoked") }
				}
				f.mu.Unlock()
				f.s.Reap(context.Background(), time.Now())
			}
			assertC2Empty(t, f)
			select {
			case <-l.listener.(*fakeListener).closed:
			default:
				t.Fatal("recycled C2 listener still open")
			}
			f.s.mu.Lock()
			count := len(a.tasks)
			f.s.mu.Unlock()
			if count != 0 {
				t.Fatal("queue survived registration recycling")
			}
			f.mu.Lock()
			found := false
			for _, ev := range f.events {
				found = found || ev.Action == "agent_recycled"
			}
			f.mu.Unlock()
			if !found {
				t.Fatal("recycling audit missing")
			}
		})
	}
	for _, race := range []string{"stop in bind", "close in bind", "revoke in bind", "stop in opened audit", "fail opened audit"} {
		t.Run(race, func(t *testing.T) {
			f := newC2Fixture(t)
			switch race {
			case "stop in bind":
				f.onListen = func() { f.s.CloseTask(1, "mock_stop_in_bind") }
			case "close in bind":
				f.onListen = f.s.Close
			case "revoke in bind":
				f.onListen = func() { f.change(func(p *Policy) { p.C2 = false }) }
			case "stop in opened audit":
				f.onAudit = func(ev Event) {
					if ev.Action == "listener_opened" {
						f.s.CloseTask(1, "mock_stop_in_audit")
					}
				}
			case "fail opened audit":
				f.auditAction = "listener_opened"
			}
			failed(t, f.invoke(t, 1, "worker", "c2_agent_register", map[string]any{"target": "198.51.100.10"}))
			assertC2Empty(t, f)
			f.mu.Lock()
			listeners := append([]*fakeListener(nil), f.listeners...)
			f.mu.Unlock()
			for _, l := range listeners {
				select {
				case <-l.closed:
				default:
					t.Fatal("late bind leaked a listener")
				}
			}
		})
	}
}

func TestC2HTTPReadBoundsConnectionLimitAndReadRevocation(t *testing.T) {
	for _, request := range []string{
		"POST /placeholder HTTP/1.1\r\nHost: mock.invalid\r\nContent-Length: 16385\r\n\r\n",
		"POST /placeholder HTTP/1.1\r\nHost: mock.invalid\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"GET /placeholder?unexpected=1 HTTP/1.1\r\nHost: mock.invalid\r\n\r\n",
		"GET /placeholder HTTP/1.1\r\nX-Long: " + strings.Repeat("x", c2MaxRequest) + "\r\n\r\n",
	} {
		f := newC2Fixture(t)
		_, a, l := f.register(t, 1, "198.51.100.10")
		request = strings.ReplaceAll(request, "/placeholder", "/c2/"+a.record.ID+"/beacon")
		status, _ := c2Exchange(t, l, a.record.Target, request)
		if status != http.StatusForbidden {
			t.Fatalf("unbounded/framed request status=%d", status)
		}
	}
	f := newC2Fixture(t)
	_, a, l := f.register(t, 1, "198.51.100.10")
	var clients []net.Conn
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
	}()
	for i := 0; i < c2MaxConnections; i++ {
		server, client := net.Pipe()
		clients = append(clients, client)
		l.listener.(*fakeListener).accept <- remoteConn{server, a.record.Target}
	}
	// Synchronize admission using the lease lock, rather than timing sleeps.
	deadline := time.Now().Add(time.Second)
	for {
		l.mu.Lock()
		count := len(l.connections)
		l.mu.Unlock()
		if count == c2MaxConnections {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mock connections not admitted")
		}
		time.Sleep(time.Millisecond)
	}
	status, _ := c2Exchange(t, l, a.record.Target, c2Request("POST", "/c2/"+a.record.ID+"/beacon", "extra"))
	if status != 0 {
		t.Fatal("connection limit accepted another request")
	}
	for _, client := range clients {
		_ = client.SetReadDeadline(time.Now().Add(4 * time.Second))
	}
	start := time.Now()
	for _, client := range clients {
		_, _ = io.ReadAll(client)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("read deadline did not bound incomplete requests")
	}
	f.s.mu.Lock()
	seen := a.record.FirstSeen
	f.s.mu.Unlock()
	if seen != nil {
		t.Fatal("slow/incomplete connection recorded a heartbeat")
	}

	// Read half a body, revoke the policy, then finish it. No heartbeat survives.
	g := newC2Fixture(t)
	_, agent, leased := g.register(t, 1, "198.51.100.10")
	server, client := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	leased.listener.(*fakeListener).accept <- remoteConn{server, agent.record.Target}
	_, err := io.WriteString(client, c2Request("POST", "/c2/"+agent.record.ID+"/beacon", "abcd")[:len(c2Request("POST", "/c2/"+agent.record.ID+"/beacon", "abcd"))-2])
	if err != nil {
		t.Fatal(err)
	}
	g.change(func(p *Policy) { p.C2 = false })
	_, _ = io.WriteString(client, "cd")
	_, _ = io.ReadAll(client)
	assertC2Empty(t, g)
}

func TestC2ConcurrentTakeResultAndStopDuringCommit(t *testing.T) {
	f := newC2Fixture(t)
	_, a, l := f.register(t, 1, "198.51.100.10")
	c2Beacon(t, a, l, "mock")
	taskID := f.enqueue(t, a, "single mock description")
	var wg sync.WaitGroup
	var deliveries, receipts atomic.Int32
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := f.s.takeC2(context.Background(), a)
			if err == nil && v != nil {
				deliveries.Add(1)
			}
		}()
	}
	wg.Wait()
	if deliveries.Load() != 1 {
		t.Fatalf("concurrent delivery count=%d", deliveries.Load())
	}
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.s.resultC2(context.Background(), a, taskID, digestC2([]byte("mock result"))) == nil {
				receipts.Add(1)
			}
		}()
	}
	wg.Wait()
	if receipts.Load() != 1 {
		t.Fatalf("concurrent result count=%d", receipts.Load())
	}
	for _, action := range []string{"task_enqueued", "task_delivered", "result_received", "beacon_received"} {
		t.Run(action, func(t *testing.T) {
			g := newC2Fixture(t)
			_, agent, leased := g.register(t, 1, "198.51.100.10")
			c2Beacon(t, agent, leased, "mock")
			queued := g.enqueue(t, agent, "must not survive stop")
			if action == "result_received" {
				if _, err := g.s.takeC2(context.Background(), agent); err != nil {
					t.Fatal(err)
				}
			}
			g.mu.Lock()
			g.onAudit = func(ev Event) {
				if ev.Action == action {
					g.s.CloseTask(1, "stop_in_commit_audit")
				}
			}
			g.mu.Unlock()
			switch action {
			case "task_enqueued":
				failed(t, g.invoke(t, 1, "worker", "c2_task_enqueue", map[string]any{"target": agent.record.Target, "agent_id": agent.record.ID, "description": "late mock"}))
			case "task_delivered":
				if v, err := g.s.takeC2(context.Background(), agent); err == nil || v != nil {
					t.Fatal("task delivered after stop")
				}
			case "result_received":
				if err := g.s.resultC2(context.Background(), agent, queued, digestC2([]byte("late mock result"))); err == nil {
					t.Fatal("result committed after stop")
				}
			case "beacon_received":
				_, _ = c2Exchange(t, leased, agent.record.Target, c2Request("POST", "/c2/"+agent.record.ID+"/beacon", "late mock"))
			}
			assertC2Empty(t, g)
		})
	}
}

func TestC2HealthyReapKeepsC2OnlyAndQueueBound(t *testing.T) {
	f := newC2Fixture(t)
	_, a, _ := f.register(t, 1, "198.51.100.10")
	f.s.Reap(context.Background(), time.Now())
	f.s.mu.Lock()
	live := f.s.liveC2Locked(a)
	f.s.mu.Unlock()
	if !live {
		t.Fatal("C2-only listener was reaped by independent callbacks switch")
	}
	for i := 0; i < c2MaxTasks; i++ {
		f.enqueue(t, a, fmt.Sprintf("mock item %d", i))
	}
	failed(t, f.invoke(t, 1, "worker", "c2_task_enqueue", map[string]any{"target": a.record.Target, "agent_id": a.record.ID, "description": "overflow"}))
	f.s.mu.Lock()
	count := len(a.tasks)
	f.s.mu.Unlock()
	if count != c2MaxTasks {
		t.Fatal("queue/receipt memory bound was exceeded")
	}
}

func TestC2BindFailureFallbackAndConcurrentCallbackReservation(t *testing.T) {
	f := newC2Fixture(t)
	base := f.s.Listen
	f.s.Listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		if address == "192.0.2.10:24001" {
			return nil, errors.New("mock OS port already bound")
		}
		return base(ctx, network, address)
	}
	out, _, _ := f.register(t, 1, "198.51.100.10")
	if out["lport"] != float64(24002) {
		t.Fatal("failed bind was issued instead of next explicitly approved port")
	}
	f.s.mu.Lock()
	reservations := len(f.s.leases)
	f.s.mu.Unlock()
	if reservations != 1 {
		t.Fatal("failed bind leaked a port reservation")
	}

	g := newC2Fixture(t)
	g.change(func(p *Policy) { p.Callbacks = true })
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	g.onListen = func() {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	tool := named(t, g.s.C2Tools(1, "worker"), "c2_agent_register")
	done := make(chan actool.Result, 1)
	go func() {
		res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"198.51.100.10"}`), nil)
		if err != nil {
			res = actool.Errorf("mock call failed")
		}
		done <- res
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("C2 bind did not enter injected factory")
	}
	callback := call(t, named(t, g.s.CallbackTools(2, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`)
	// Release before assertions so every failure path unblocks registration.
	close(release)
	cb := value(t, callback)
	select {
	case res := <-done:
		c2 := value(t, res)
		if cb["lport"] == c2["lport"] || cb["lport"] != float64(24002) {
			t.Fatal("callback ignored a pending C2 TCP reservation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("C2 registration remained blocked")
	}
}

func TestC2AuditFailuresDoNotCommitHeartbeatDeliveryOrResult(t *testing.T) {
	f := newC2Fixture(t)
	_, a, l := f.register(t, 1, "198.51.100.10")
	f.mu.Lock()
	f.auditAction = "beacon_received"
	f.mu.Unlock()
	status, _ := c2Exchange(t, l, a.record.Target, c2Request("POST", "/c2/"+a.record.ID+"/beacon", "private mock heartbeat"))
	f.s.mu.Lock()
	first := a.record.FirstSeen
	f.s.mu.Unlock()
	if status != http.StatusForbidden || first != nil {
		t.Fatal("heartbeat committed without audit")
	}
	f.mu.Lock()
	f.auditAction = ""
	f.mu.Unlock()
	c2Beacon(t, a, l, "mock")
	taskID := f.enqueue(t, a, "private approved mock task")
	f.mu.Lock()
	f.auditAction = "task_delivered"
	f.mu.Unlock()
	status, body := c2Exchange(t, l, a.record.Target, c2Request("GET", "/c2/"+a.record.ID+"/task", ""))
	if status != http.StatusForbidden || strings.Contains(body, "private approved mock task") {
		t.Fatal("description sent without delivery audit")
	}
	f.s.mu.Lock()
	state, text := a.tasks[0].record.Status, a.tasks[0].description
	f.s.mu.Unlock()
	if state != "queued" || text == "" {
		t.Fatal("audit failure consumed the queued task")
	}
	f.mu.Lock()
	f.auditAction = ""
	f.mu.Unlock()
	status, _ = c2Exchange(t, l, a.record.Target, c2Request("GET", "/c2/"+a.record.ID+"/task", ""))
	if status != http.StatusOK {
		t.Fatal("audited mock retry failed")
	}
	f.mu.Lock()
	f.auditAction = "result_received"
	f.mu.Unlock()
	status, _ = c2Exchange(t, l, a.record.Target, c2Request("POST", "/c2/"+a.record.ID+"/result/"+taskID, "private mock result"))
	f.s.mu.Lock()
	result := a.tasks[0].record.Result
	f.s.mu.Unlock()
	if status != http.StatusForbidden || result != nil {
		t.Fatal("result committed without audit")
	}
	// Cleanup remains fail safe even if the closing audit itself is unavailable.
	f.mu.Lock()
	f.auditAction = "closed"
	f.mu.Unlock()
	f.s.CloseTask(1, "stop_with_audit_failure")
	assertC2Empty(t, f)
	select {
	case <-l.listener.(*fakeListener).closed:
	default:
		t.Fatal("closing audit failure blocked listener release")
	}
}

func TestC2ShutdownClosesActiveReadAndRejectsForwardedSource(t *testing.T) {
	f := newC2Fixture(t)
	_, a, l := f.register(t, 1, "198.51.100.10")
	request := strings.Replace(c2Request("POST", "/c2/"+a.record.ID+"/beacon", "mock"), "Host: mock.invalid", "Host: mock.invalid\r\nX-Forwarded-For: "+a.record.Target, 1)
	status, _ := c2Exchange(t, l, "198.51.100.99", request)
	if status != http.StatusForbidden {
		t.Fatal("forwarded header expanded approved source scope")
	}
	server, client := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	l.listener.(*fakeListener).accept <- remoteConn{server, a.record.Target}
	// Reading these partial headers proves the connection has entered serveC2.
	if _, err := io.WriteString(client, "POST /c2/"); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("active connection survived service close: n=%d err=%v", n, err)
	}
	assertC2Empty(t, f)
}
