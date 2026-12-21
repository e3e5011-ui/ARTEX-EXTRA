package postex

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

// The backend is a separate in-memory system: round trips check its state,
// not just counters in the service ledger. Commands are inert mock strings.
type persistFixture struct {
	s                    *Service
	mu                   sync.Mutex
	p                    Policy
	events               []Event
	reviews              []PersistOp
	tools                []string
	backend              map[string]PersistOp
	attempts             []PersistOp
	approveErr, guardErr error
	createErr, removeErr error
	loadErr, activeErr   error
	failAudit            string
	partialCreate        bool
	onApprove            func()
	onApply              func(PersistOp)
	onGuard              func()
}

var persistCases = []struct {
	tool, kind string
}{
	{"persist_scheduled", "schtasks"},
	{"persist_scheduled", "cron"},
	{"persist_scheduled", "systemd_timer"},
	{"persist_service", "sc_service"},
	{"persist_service", "systemd_service"},
	{"persist_runkey", "registry_run"},
	{"persist_runkey", "startup_directory"},
}

func newPersistFixture(t *testing.T) *persistFixture {
	t.Helper()
	f := &persistFixture{
		p:       Policy{Persist: true, LabAuthorized: true, Approval: "local mock approval", ExpiresAt: time.Now().Add(time.Hour).UTC(), Targets: []string{"198.51.100.10"}, PersistCommands: map[string][]string{"198.51.100.10": {}}},
		backend: map[string]PersistOp{},
	}
	for _, c := range persistCases {
		f.p.PersistCommands["198.51.100.10"] = append(f.p.PersistCommands["198.51.100.10"], "mock-command-"+c.kind+"-%s")
	}
	f.s = New(Hooks{
		Load: func(context.Context, int64) (Policy, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return copyPersistPolicy(f.p), f.loadErr
		},
		Active: func(context.Context, int64) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.activeErr
		},
		Audit: func(_ context.Context, e Event) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.failAudit == "*" || f.failAudit == e.Action {
				return errors.New("mock audit unavailable")
			}
			f.events = append(f.events, e)
			return nil
		},
		Approve: func(_ context.Context, id int64, worker, tool string, raw json.RawMessage) error {
			var op PersistOp
			if json.Unmarshal(raw, &op) != nil || op.TaskID != id || op.Worker != worker {
				return errors.New("bad review binding")
			}
			f.mu.Lock()
			f.reviews = append(f.reviews, op)
			f.tools = append(f.tools, tool)
			callback, err := f.onApprove, f.approveErr
			f.mu.Unlock()
			if callback != nil {
				callback()
			}
			return err
		},
		Outbound: func(_ context.Context, _ int64, address, scheme string) error {
			if address != "198.51.100.10" || scheme != "" {
				return errors.New("wrong guard destination")
			}
			f.mu.Lock()
			callback, err := f.onGuard, f.guardErr
			f.mu.Unlock()
			if callback != nil {
				callback()
			}
			return err
		},
	})
	f.s.PersistApply = func(_ context.Context, op PersistOp) error {
		f.mu.Lock()
		f.attempts = append(f.attempts, op)
		callback := f.onApply
		f.mu.Unlock()
		if callback != nil {
			callback(op)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if op.Action == "create" {
			if f.createErr == nil || f.partialCreate {
				f.backend[op.EntryID] = op
			}
			return f.createErr
		}
		if f.removeErr == nil {
			delete(f.backend, op.EntryID)
		}
		return f.removeErr
	}
	t.Cleanup(f.s.Close)
	return f
}

func persistInput(kind string) string {
	raw, _ := json.Marshal(persistCreateInput{"198.51.100.10", kind, "mock-" + kind, "mock-trigger", fmt.Sprintf("%x", sha256.Sum256([]byte("mock-command-"+kind+"-%s"))), ""})
	return string(raw)
}

func (f *persistFixture) tool(t *testing.T, name string) actool.CoreTool {
	t.Helper()
	return named(t, f.s.PersistTools(1, "worker/intent-7"), name)
}

func (f *persistFixture) create(t *testing.T) string {
	t.Helper()
	return value(t, call(t, f.tool(t, "persist_scheduled"), persistInput("schtasks")))["entry_id"].(string)
}

func (f *persistFixture) counts() (backend, attempts, approvals int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.backend), len(f.attempts), len(f.reviews)
}

func (f *persistFixture) eventsFor(action string) []Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var events []Event
	for _, e := range f.events {
		if e.Action == action {
			events = append(events, e)
		}
	}
	return events
}

func persistRemoveJSON(id string) string { return fmt.Sprintf(`{"entry_id":%q}`, id) }

func TestPersistPolicyValidation(t *testing.T) {
	f := newPersistFixture(t)
	if err := f.p.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !(Policy{}).Enabled(Persist) || !f.p.Enabled(Persist) {
		t.Fatal("persist capability default or enablement incorrect")
	}
	for _, c := range []struct {
		name string
		edit func(*Policy)
	}{
		{"expired", func(p *Policy) { p.ExpiresAt = time.Now().Add(-time.Second) }},
		{"unbounded", func(p *Policy) { p.ExpiresAt = time.Now().Add(25 * time.Hour) }},
		{"no_targets", func(p *Policy) { p.Targets = nil }},
		{"too_many_targets", func(p *Policy) { p.Targets = make([]string, 129) }},
		{"dns", func(p *Policy) { p.Targets = []string{"target.example"} }},
		{"cidr", func(p *Policy) { p.Targets = []string{"198.51.100.0/24"} }},
		{"command_scope", func(p *Policy) { p.PersistCommands = map[string][]string{"198.51.100.11": {"mock"}} }},
		{"command_count", func(p *Policy) { p.PersistCommands["198.51.100.10"] = make([]string, 33) }},
		{"empty_command", func(p *Policy) { p.PersistCommands["198.51.100.10"] = []string{" "} }},
		{"long_command", func(p *Policy) { p.PersistCommands["198.51.100.10"] = []string{strings.Repeat("x", 8193)} }},
		{"nul_command", func(p *Policy) { p.PersistCommands["198.51.100.10"] = []string{"mock\x00"} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := copyPersistPolicy(f.p)
			c.edit(&p)
			if p.Validate(time.Now()) == nil {
				t.Fatal("invalid persist-only policy accepted")
			}
		})
	}
}

func TestPersistDefaultOpenListsWithoutApproval(t *testing.T) {
	f := newPersistFixture(t)
	f.p = Policy{}
	for _, c := range persistCases {
		// Without a direct command there is nothing to create.
		failed(t, call(t, f.tool(t, c.tool), persistInput(c.kind)))
	}
	list := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
	if len(list) != 0 {
		t.Fatal("default list not empty")
	}
	failed(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON("missing")))
	// A direct command is accepted when the operator set no command list.
	id := value(t, call(t, f.tool(t, "persist_scheduled"), `{"target":"198.51.100.10","kind":"schtasks","name":"mock-direct","trigger":"mock-trigger","command":"mock-direct-command"}`))["entry_id"].(string)
	value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
	f.s.Reap(context.Background(), time.Now())
	f.s.CloseTask(1, "task_stopped")
	f.s.Close()
	if backend, attempts, approvals := f.counts(); backend != 0 || attempts != 2 || approvals != 0 {
		t.Fatalf("default caused unexpected effects: backend=%d attempts=%d approvals=%d", backend, attempts, approvals)
	}
}

func TestPersistCreateListRemoveRoundtrip(t *testing.T) {
	for _, c := range persistCases {
		t.Run(c.kind, func(t *testing.T) {
			f := newPersistFixture(t)
			created := value(t, call(t, f.tool(t, c.tool), persistInput(c.kind)))
			id := created["entry_id"].(string)
			f.mu.Lock()
			op := f.backend[id]
			f.mu.Unlock()
			if op.EntryID != id || op.TaskID != 1 || op.Worker != "worker/intent-7" || op.Target != "198.51.100.10" || op.Kind != c.kind || op.Name != "mock-"+c.kind || op.Trigger != "mock-trigger" || op.Command != "mock-command-"+c.kind+"-%s" || !op.ExpiresAt.Equal(f.p.ExpiresAt) {
				t.Fatalf("backend lost exact registration binding: %+v", op)
			}
			list := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
			if len(list) != 1 {
				t.Fatalf("list count %d", len(list))
			}
			entry := list[0].(map[string]any)
			if entry["entry_id"] != id || entry["state"] != "active" || entry["command_length"] != float64(len(op.Command)) || entry["command_sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(op.Command))) {
				t.Fatalf("list lost registration metadata: %v", entry)
			}
			if _, ok := entry["command"]; ok {
				t.Fatal("command leaked into list")
			}
			value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
			empty := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
			backend, attempts, approvals := f.counts()
			if len(empty) != 0 || backend != 0 || attempts != 2 || approvals != 0 {
				t.Fatalf("roundtrip incomplete: list=%d backend=%d attempts=%d approvals=%d", len(empty), backend, attempts, approvals)
			}
			if len(f.eventsFor("created")) != 1 || len(f.eventsFor("listed")) != 2 || len(f.eventsFor("removed")) != 1 {
				t.Fatal("lifecycle audit missing")
			}
			for _, e := range f.events {
				data, _ := json.Marshal(e)
				if strings.Contains(string(data), op.Command) {
					t.Fatal("command leaked into activity")
				}
			}
		})
	}
}

func TestPersistCreateGates(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*persistFixture)
	}{
		{"inactive", func(f *persistFixture) { f.activeErr = errors.New("inactive") }},
		{"no_policy", func(f *persistFixture) { f.s.h.Load = nil }},
		{"no_active_hook", func(f *persistFixture) { f.s.h.Active = nil }},
		{"load_failed", func(f *persistFixture) { f.loadErr = errors.New("unavailable") }},
		{"out_of_scope", func(f *persistFixture) { f.p.Targets = []string{"203.0.113.99"} }},
		{"unapproved_command", func(f *persistFixture) { f.p.PersistCommands = nil }},
		{"command_whitespace", func(f *persistFixture) { f.p.PersistCommands["198.51.100.10"][0] += " " }},
		{"no_adapter", func(f *persistFixture) { f.s.PersistApply = nil }},
		{"audit_failure", func(f *persistFixture) { f.failAudit = "*" }},
		{"no_audit", func(f *persistFixture) { f.s.h.Audit = nil }},
		{"guard_denied", func(f *persistFixture) { f.guardErr = errors.New("SSRF/egress denied") }},
		{"no_guard", func(f *persistFixture) { f.s.h.Outbound = nil }},
		{"stop_in_guard", func(f *persistFixture) { f.onGuard = func() { f.s.CloseTask(1, "task_stopped") } }},
		{"revoke_in_guard", func(f *persistFixture) { f.onGuard = func() { f.p.Persist = false } }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPersistFixture(t)
			c.edit(f)
			failed(t, call(t, f.tool(t, "persist_scheduled"), persistInput("schtasks")))
			if backend, attempts, _ := f.counts(); backend != 0 || attempts != 0 {
				t.Fatalf("gate caused backend effects: backend=%d attempts=%d", backend, attempts)
			}
		})
	}
}

func TestPersistStrictInputs(t *testing.T) {
	for _, input := range []string{
		`null`, `[]`, `{}`, `{} {}`, `{"target":"198.51.100.10","other":true}`,
		strings.Replace(persistInput("schtasks"), `"mock-trigger"`, `""`, 1),
		strings.Replace(persistInput("schtasks"), `"mock-schtasks"`, `"bad\nname"`, 1),
		strings.Replace(persistInput("schtasks"), `"mock-schtasks"`, `"   "`, 1),
		strings.Replace(persistInput("schtasks"), `"command_sha256"`, `"command"`, 1),
		strings.Replace(persistInput("schtasks"), `"command_sha256":"`, `"command_sha256":"0`, 1),
		persistInput("systemd_service"),
		persistInput("unknown"),
	} {
		f := newPersistFixture(t)
		failed(t, call(t, f.tool(t, "persist_scheduled"), input))
		if _, attempts, approvals := f.counts(); attempts != 0 || approvals != 0 {
			t.Fatal("invalid input reached backend")
		}
	}
	f := newPersistFixture(t)
	failed(t, call(t, f.tool(t, "persist_list"), `{"target":"198.51.100.10"}`))
	failed(t, call(t, f.tool(t, "persist_remove"), `{"entry_id":"x","target":"198.51.100.10"}`))
}

func TestPersistCancelledContext(t *testing.T) {
	f := newPersistFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := f.tool(t, "persist_scheduled").Call(ctx, json.RawMessage(persistInput("schtasks")), nil)
	if err != nil || !res.IsError {
		t.Fatalf("cancelled create: %v %v", res, err)
	}
	if _, attempts, approvals := f.counts(); attempts != 0 || approvals != 0 {
		t.Fatal("cancelled create reached backend")
	}
}

func TestPersistListAndRemoveOwnership(t *testing.T) {
	f := newPersistFixture(t)
	id := f.create(t)
	for _, owner := range []struct {
		id     int64
		worker string
	}{{2, "worker/intent-7"}, {1, "worker/intent-8"}} {
		tools := f.s.PersistTools(owner.id, owner.worker)
		entries := value(t, call(t, named(t, tools, "persist_list"), `{}`))["entries"].([]any)
		if len(entries) != 0 {
			t.Fatal("cross-task/worker entry disclosed")
		}
		failed(t, call(t, named(t, tools, "persist_remove"), persistRemoveJSON(id)))
	}
	if backend, attempts, approvals := f.counts(); backend != 1 || attempts != 1 || approvals != 0 {
		t.Fatal("cross-task/worker remove changed backend")
	}
	value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
}

func TestPersistRemoveGates(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*persistFixture)
	}{
		{"guard", func(f *persistFixture) { f.guardErr = errors.New("denied") }},
		{"inactive", func(f *persistFixture) { f.activeErr = errors.New("inactive") }},
		{"audit", func(f *persistFixture) { f.failAudit = "*" }},
		{"revoke_in_guard", func(f *persistFixture) { f.onGuard = func() { f.p.Persist = false } }},
		{"stop_in_guard", func(f *persistFixture) { f.onGuard = func() { f.s.CloseTask(1, "task_stopped") } }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPersistFixture(t)
			id := f.create(t)
			c.edit(f)
			failed(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
			if backend, attempts, _ := f.counts(); backend != 1 || attempts != 1 {
				t.Fatal("denied remove changed backend")
			}
		})
	}
}

func TestPersistLifecycleQueuesWithoutDirectRemoval(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*persistFixture)
	}{
		{"task_stop", func(f *persistFixture) { f.s.CloseTask(1, "task_stopped") }},
		{"terminal", func(f *persistFixture) { f.s.CloseTask(1, "task_terminal") }},
		{"expiry", func(f *persistFixture) { f.s.Reap(context.Background(), time.Now().Add(2*time.Hour)) }},
		{"capability", func(f *persistFixture) { f.p.Persist = false }},
		{"lab", func(f *persistFixture) { f.p.LabAuthorized = false }},
		{"scope", func(f *persistFixture) { f.p.Targets = []string{"203.0.113.99"} }},
		{"command", func(f *persistFixture) { f.p.PersistCommands = nil }},
		{"approval", func(f *persistFixture) { f.p.Approval = "changed" }},
		{"shorter_expiry", func(f *persistFixture) { f.p.ExpiresAt = time.Now().Add(30 * time.Minute) }},
		{"inactive", func(f *persistFixture) { f.activeErr = errors.New("inactive") }},
		{"load_failed", func(f *persistFixture) { f.loadErr = errors.New("unavailable") }},
		{"no_hook", func(f *persistFixture) { f.s.h.Load = nil }},
		{"shutdown", func(f *persistFixture) { f.s.Close() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPersistFixture(t)
			f.create(t)
			c.edit(f)
			f.s.Reap(context.Background(), time.Now())
			f.s.Reap(context.Background(), time.Now())
			if backend, attempts, approvals := f.counts(); backend != 1 || attempts != 1 || approvals != 0 {
				t.Fatal("lifecycle event removed entry directly instead of queueing cleanup")
			}
			if len(f.eventsFor("cleanup_queued")) != 1 || len(f.eventsFor("removed")) != 0 {
				t.Fatal("queue audit absent, duplicate or falsely claims removal")
			}
			f.s.mu.Lock()
			for _, e := range f.s.persist {
				if e.cleanup == "" {
					t.Error("entry was not queued")
				}
			}
			f.s.mu.Unlock()
		})
	}
}

func TestPersistCleanupAfterPolicyChange(t *testing.T) {
	f := newPersistFixture(t)
	id := f.create(t)
	f.p.Persist = false
	f.s.Reap(context.Background(), time.Now())
	entries := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["state"] != "cleanup_pending" {
		t.Fatal("policy change did not queue cleanup")
	}
	// An explicit remove is the cleanup path: it still runs without approval.
	value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
	if backend, attempts, approvals := f.counts(); backend != 0 || attempts != 2 || approvals != 0 {
		t.Fatal("explicit cleanup did not finish")
	}
}

func TestPersistRemovalFailureRetriesExplicitly(t *testing.T) {
	f := newPersistFixture(t)
	id := f.create(t)
	f.removeErr = errors.New("mock-command-schtasks-%s")
	res := call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id))
	failed(t, res)
	f.s.Reap(context.Background(), time.Now())
	if backend, attempts, approvals := f.counts(); backend != 1 || attempts != 2 || approvals != 0 {
		t.Fatal("failed remove lost backend state or retried spuriously")
	}
	entries := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
	if entries[0].(map[string]any)["state"] != "cleanup_pending" {
		t.Fatal("failed remove not pending")
	}
	f.removeErr = nil
	value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
	if backend, attempts, approvals := f.counts(); backend != 0 || attempts != 3 || approvals != 0 {
		t.Fatal("remove retry did not complete")
	}
	for _, e := range f.events {
		if strings.Contains(e.Reason, "mock-command") || strings.Contains(res.Flatten(), "mock-command") {
			t.Fatal("backend error leaked command into audit/result")
		}
	}
}

func TestPersistPartialCreateRetainedForCleanup(t *testing.T) {
	f := newPersistFixture(t)
	f.createErr = errors.New("mock partial operation")
	f.partialCreate = true
	failed(t, call(t, f.tool(t, "persist_scheduled"), persistInput("schtasks")))
	entries := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["state"] != "cleanup_pending" {
		t.Fatal("partial create lost cleanup tracking")
	}
	id := entries[0].(map[string]any)["entry_id"].(string)
	value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id)))
	if backend, attempts, approvals := f.counts(); backend != 0 || attempts != 2 || approvals != 0 {
		t.Fatal("partial create cleanup missing")
	}
}

func TestPersistAuditFailureQueuesAndRetriesAudit(t *testing.T) {
	f := newPersistFixture(t)
	f.onApply = func(op PersistOp) {
		if op.Action == "create" {
			f.mu.Lock()
			f.failAudit = "*"
			f.mu.Unlock()
		}
	}
	failed(t, call(t, f.tool(t, "persist_scheduled"), persistInput("schtasks")))
	f.mu.Lock()
	f.failAudit = ""
	f.mu.Unlock()
	f.s.Reap(context.Background(), time.Now())
	if len(f.eventsFor("cleanup_queued")) != 1 {
		t.Fatal("failed cleanup audit was not retried")
	}
	if backend, attempts, approvals := f.counts(); backend != 1 || attempts != 1 || approvals != 0 {
		t.Fatal("audit failure bypassed cleanup queue")
	}
	entries := value(t, call(t, f.tool(t, "persist_list"), `{}`))["entries"].([]any)
	value(t, call(t, f.tool(t, "persist_remove"), persistRemoveJSON(entries[0].(map[string]any)["entry_id"].(string))))
}

func TestPersistRemovedAuditFailureReportsConfirmedRemoval(t *testing.T) {
	f := newPersistFixture(t)
	id := f.create(t)
	f.failAudit = "removed"
	res := call(t, f.tool(t, "persist_remove"), persistRemoveJSON(id))
	failed(t, res)
	if !strings.Contains(res.Flatten(), "removal confirmed") {
		t.Fatal("audit failure obscured confirmed backend removal")
	}
	if backend, attempts, _ := f.counts(); backend != 0 || attempts != 2 {
		t.Fatal("removed backend retained")
	}
}

func TestPersistStopOrShutdownDuringBackendCreate(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("shutdown=%t", shutdown), func(t *testing.T) {
			f := newPersistFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			f.onApply = func(op PersistOp) {
				if op.Action == "create" {
					close(entered)
					<-release
				}
			}
			tool := f.tool(t, "persist_scheduled")
			done := make(chan actool.Result, 1)
			go func() {
				res, _ := tool.Call(context.Background(), json.RawMessage(persistInput("schtasks")), nil)
				done <- res
			}()
			<-entered
			if shutdown {
				f.s.Close()
			} else {
				f.s.CloseTask(1, "task_stopped")
			}
			f.s.Reap(context.Background(), time.Now())
			unblock()
			failed(t, <-done)
			if backend, attempts, approvals := f.counts(); backend != 1 || attempts != 1 || approvals != 0 {
				t.Fatal("create race bypassed cleanup queue")
			}
			if len(f.eventsFor("cleanup_queued")) != 1 || len(f.eventsFor("created")) != 0 {
				t.Fatal("late create became active or lost cleanup queue")
			}
		})
	}
}

func TestPersistConcurrentCreateReservesNamesAcrossTasks(t *testing.T) {
	f := newPersistFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	f.onApply = func(op PersistOp) { close(entered); <-release }
	first := f.tool(t, "persist_scheduled")
	done := make(chan actool.Result, 1)
	go func() {
		res, _ := first.Call(context.Background(), json.RawMessage(persistInput("schtasks")), nil)
		done <- res
	}()
	<-entered
	second := named(t, f.s.PersistTools(2, "worker/intent-8"), "persist_scheduled")
	failed(t, call(t, second, persistInput("schtasks")))
	unblock()
	value(t, <-done)
	if backend, attempts, _ := f.counts(); backend != 1 || attempts != 1 {
		t.Fatal("duplicate target/name registration reached backend")
	}
}

func TestPersistConcurrentRemoveExecutesOnce(t *testing.T) {
	f := newPersistFixture(t)
	id := f.create(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	f.onApply = func(op PersistOp) { close(entered); <-release }
	tool := f.tool(t, "persist_remove")
	done := make(chan actool.Result, 1)
	go func() {
		res, _ := tool.Call(context.Background(), json.RawMessage(persistRemoveJSON(id)), nil)
		done <- res
	}()
	<-entered
	failed(t, call(t, tool, persistRemoveJSON(id)))
	f.s.CloseTask(1, "task_stopped")
	unblock()
	value(t, <-done)
	if backend, attempts, _ := f.counts(); backend != 0 || attempts != 2 {
		t.Fatal("concurrent remove ran duplicate backend operations")
	}
}

func TestPersistCommandReferencesAndDirectCommandInput(t *testing.T) {
	f := newPersistFixture(t)
	tool := f.tool(t, "persist_scheduled")
	props := tool.InputSchema()["properties"].(map[string]any)
	if props["command"] == nil || props["command_sha256"] == nil {
		t.Fatal("tool lost direct command or reference input")
	}
	out := value(t, call(t, f.tool(t, "persist_list"), `{}`))
	approved := out["approved_commands"].([]any)
	if len(approved) != len(persistCases) {
		t.Fatal("approved command references missing")
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "mock-command") || strings.Contains(persistInput("schtasks"), "mock-command") {
		t.Fatal("command leaked into list or generic tool input")
	}
	failed(t, call(t, tool, strings.Replace(persistInput("schtasks"), `"command_sha256":"`, `"command_sha256":"unknown`, 1)))
	if _, attempts, approvals := f.counts(); attempts != 0 || approvals != 0 {
		t.Fatal("invalid reference reached backend")
	}
	// With a valid digest the operator-list path wins and a co-supplied raw
	// command is ignored; the digest, not the raw text, selects the command.
	value(t, call(t, tool, strings.Replace(persistInput("schtasks"), `"command_sha256":"`, `"command":"mock-command-schtasks-%s","command_sha256":"`, 1)))
	if _, attempts, approvals := f.counts(); attempts != 1 || approvals != 0 {
		t.Fatal("digest path did not run without approval")
	}
}

func TestPersistTrafficRulesStillApply(t *testing.T) {
	for _, mode := range []string{"global", "task", "metadata", "missing"} {
		t.Run(mode, func(t *testing.T) {
			f := newPersistFixture(t)
			tr := &traffic.Traffic{}
			var policy *traffic.PostAccessPolicy
			switch mode {
			case "global":
				tr.SetEgressBlacklist([]traffic.EgressBlacklistRule{{Enabled: true, Kind: "ip", Pattern: "198.51.100.10"}})
			case "task":
				tr.SetTaskBlacklistChecker(func(task, _, _ string) (string, string) {
					if task == "1" {
						return "mock task egress denial", "198.51.100.10"
					}
					return "", ""
				})
			case "metadata":
				// Private targets are admitted now, so the still-denied case
				// is the cloud metadata endpoint.
				f.p.Targets = []string{"169.254.169.254"}
				f.p.PersistCommands = map[string][]string{"169.254.169.254": {"mock-command-schtasks-%s"}}
			case "missing":
				tr = nil
				policy = traffic.NewPostAccessPolicy()
			}
			f.s.h.Outbound = func(_ context.Context, id int64, target, scheme string) error {
				if policy != nil {
					return policy.CheckPostAccessDestination(id, target, scheme)
				}
				return tr.CheckPostAccessDestination(id, target, scheme)
			}
			input := persistInput("schtasks")
			if mode == "metadata" {
				input = strings.Replace(input, "198.51.100.10", "169.254.169.254", 1)
			}
			if mode == "missing" {
				// A disabled recording proxy must not block an otherwise valid lab
				// target; the independent post-access policy remains active.
				value(t, call(t, f.tool(t, "persist_scheduled"), input))
				if backend, attempts, approvals := f.counts(); backend != 1 || attempts != 1 || approvals != 0 {
					t.Fatal("policy without traffic did not follow the direct-command path")
				}
				return
			}
			failed(t, call(t, f.tool(t, "persist_scheduled"), input))
			if backend, attempts, approvals := f.counts(); backend != 0 || attempts != 0 || approvals != 0 {
				t.Fatal("traffic guard was bypassed")
			}
		})
	}
}
