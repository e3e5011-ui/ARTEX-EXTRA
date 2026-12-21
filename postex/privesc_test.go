package postex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// No real shell or network: a PTY-shaped fake returns only synthetic framed
// data. Even the approved "mock-elevate" command is never executed.
type privEscFixture struct {
	*fixture
	mu       sync.Mutex
	facts    []PrivEscFact
	wires    []string
	identity int
	mode     string
	platform string
	factErr  error
	sendHook func(context.Context, int) error
	review   json.RawMessage
}

var fakeFrameMarker = regexp.MustCompile(`ARTEX_[a-f0-9]+_(?:BEGIN|END)`)

func newPrivEscFixture(t *testing.T) *privEscFixture {
	t.Helper()
	f := &privEscFixture{fixture: newFixture(t), platform: "posix"}
	f.p.Shell, f.p.PrivEscEnum, f.p.PrivEscExploit = true, true, true
	f.p.PrivEscProbes = map[string][]string{"198.51.100.10": {"linux_sudo"}}
	f.p.PrivEscPlans = map[string][]PrivEscPlan{"198.51.100.10": {{ID: "mock-plan", Probe: "linux_sudo", EvidenceLine: "MOCK_SURFACE", Command: "mock-elevate"}}}
	f.s.h.PrivEscFact = func(_ context.Context, fact PrivEscFact) (int64, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.factErr != nil {
			return 0, f.factErr
		}
		f.facts = append(f.facts, fact)
		return int64(len(f.facts)), nil
	}
	approve := f.s.h.Approve
	f.s.h.Approve = func(ctx context.Context, id int64, worker, tool string, input json.RawMessage) error {
		f.review = append(json.RawMessage{}, input...)
		return approve(ctx, id, worker, tool, input)
	}
	f.s.ShellTools = func() []actool.CoreTool {
		var tools []actool.CoreTool
		for _, name := range []string{"shell_open", "shell_send", "shell_read", "shell_close", "shell_list"} {
			name := name
			tools = append(tools, buildTool(name, name, objectSchema(map[string]any{}), func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				f.shellCalls.Add(1)
				if name == "shell_close" {
					f.closed.Add(1)
					return result(map[string]any{"closed": "fake-backend"}), nil
				}
				if name != "shell_send" {
					return result(map[string]any{"session_id": "fake-backend", "output": "", "running": true}), nil
				}
				var a struct {
					Text         string `json:"text"`
					Submit, Wait bool
					SessionID    string `json:"session_id"`
				}
				_ = json.Unmarshal(in, &a)
				if a.SessionID != "fake-backend" || !a.Submit || !a.Wait {
					return actool.Errorf("fake requires exact adapter parameters"), nil
				}
				f.mu.Lock()
				f.wires = append(f.wires, a.Text)
				n := len(f.wires)
				f.mu.Unlock()
				if f.sendHook != nil {
					if err := f.sendHook(ctx, n); err != nil {
						return actool.Result{}, err
					}
				}
				markers := fakeFrameMarker.FindAllString(a.Text, -1)
				if len(markers) != 2 {
					return result(map[string]any{"session_id": "fake-backend", "output": "generic input", "running": true}), nil
				}
				output, code := "MOCK_SURFACE", 0
				if strings.Contains(a.Text, identityCommand(f.platform)) {
					f.identity++
					if f.platform == "posix" {
						output = "1000"
						if f.identity > 1 && f.mode != "no-elevation" {
							output = "0"
						}
					} else {
						output = `"Medium","Label","S-1-16-8192","Mandatory"`
						if f.identity > 1 && f.mode != "no-elevation" {
							output = `"High","Label","S-1-16-12288","Mandatory"`
						}
					}
				} else if strings.Contains(a.Text, "mock-elevate") {
					output = "agent says success is not evidence"
					if f.mode == "exit-failure" {
						code = 1
					}
				}
				raw := a.Text + "\r\n" + markers[0] + "\r\n" + output + "\r\n" + markers[1] + fmt.Sprintf(":%d\r\nmock > ", code)
				if f.mode == "incomplete" {
					raw = a.Text + "\r\n" + markers[0] + "\r\n" + output
				}
				return result(map[string]any{"session_id": "fake-backend", "output": raw, "running": true, "omitted": f.mode == "omitted"}), nil
			}))
		}
		return tools
	}
	return f
}

func (f *privEscFixture) open(t *testing.T) string {
	t.Helper()
	return value(t, call(t, named(t, f.s.ShellSessionTools(1, "worker/intent-7"), "shell_open"), `{"target":"198.51.100.10","command":"mock-shell"}`))["session_id"].(string)
}

func privEscJSON(session string, fields map[string]any) string {
	a := map[string]any{"target": "198.51.100.10", "session_id": session}
	for k, v := range fields {
		a[k] = v
	}
	raw, _ := json.Marshal(a)
	return string(raw)
}

func (f *privEscFixture) enumerate(t *testing.T, session string) string {
	t.Helper()
	probe := f.p.PrivEscProbes["198.51.100.10"][0]
	out := value(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscEnum), privEscJSON(session, map[string]any{"probe": probe})))
	if out["state"] != "observed" {
		t.Fatal("enumeration claimed elevation", out)
	}
	return out["observation_id"].(string)
}

func (f *privEscFixture) exploitInput(session, observation string) string {
	return privEscJSON(session, map[string]any{"plan_id": "mock-plan", "observation_id": observation, "command": "mock-elevate"})
}

func TestPrivEscPolicyExactAllowlists(t *testing.T) {
	f := newPrivEscFixture(t)
	if err := f.p.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !(Policy{}).Enabled(PrivEscEnum) || !(Policy{}).Enabled(PrivEscExploit) {
		t.Fatal("not enabled by default")
	}
	for name, change := range map[string]func(*Policy){
		"no shell":              func(p *Policy) { p.Shell = false },
		"no enum":               func(p *Policy) { p.PrivEscEnum = false },
		"unknown probe":         func(p *Policy) { p.PrivEscProbes = map[string][]string{"198.51.100.10": {"arbitrary"}} },
		"out of scope":          func(p *Policy) { p.PrivEscProbes = map[string][]string{"198.51.100.11": {"linux_sudo"}} },
		"unapproved plan probe": func(p *Policy) { p.PrivEscProbes = nil },
		"expired":               func(p *Policy) { p.ExpiresAt = time.Now().Add(-time.Second) },
		"overlong lifetime":     func(p *Policy) { p.SessionSeconds = 3601 },
	} {
		t.Run(name, func(t *testing.T) {
			p := f.p
			change(&p)
			if p.Validate(time.Now()) == nil {
				t.Fatal("invalid policy allowed")
			}
		})
	}
	for _, cmd := range []string{"mock*", "mock?", "mock;id", "mock && id", "mock | id", "mock\nid", "mock\r", "mock $(id)", "mock `id`", "mock %PATH%", "mock {path}", "mock @splat", " mock", "mock ", `mock "unclosed`, `mock \"`, "mock\x1b"} {
		t.Run(cmd, func(t *testing.T) {
			p := f.p
			p.PrivEscPlans = map[string][]PrivEscPlan{"198.51.100.10": {{ID: "plan", Probe: "linux_sudo", EvidenceLine: "MOCK_SURFACE", Command: cmd}}}
			if p.Validate(time.Now()) == nil {
				t.Fatal("nonliteral command allowed")
			}
		})
	}
	for _, cmd := range []string{"mock-elevate", `C:\Lab\mock.exe /exact`, `mock 'literal argument'`, `mock "literal argument"`} {
		if err := validatePrivEscCommand(cmd); err != nil {
			t.Fatalf("%q: %v", cmd, err)
		}
	}
}

func TestPrivEscDefaultOpenEnumeratesWithoutApproval(t *testing.T) {
	f := newPrivEscFixture(t)
	session := f.open(t)
	f.p = Policy{}
	f.shellCalls.Store(0)
	f.approved.Store(0)
	// The enumerate reaches the egress guard (privEscRecheck checks the
	// target on every step); the base fixture's outbound hook allows it.
	out := value(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscEnum), privEscJSON(session, map[string]any{"probe": "linux_sudo"})))
	if out["state"] != "observed" {
		t.Fatal("default policy blocked read-only enumeration", out)
	}
	if f.approved.Load() != 0 || len(f.facts) != 1 {
		t.Fatal("default enumerate took approval or lost the fact")
	}
	// Exploitation still needs a real observation and an exact command.
	failed(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, "none")))
	if f.approved.Load() != 0 {
		t.Fatal("default exploit took approval")
	}
}

func TestPrivEscReadOnlyProbeCatalogAndRawFacts(t *testing.T) {
	for name, probe := range privEscProbes {
		t.Run(name, func(t *testing.T) {
			f := newPrivEscFixture(t)
			f.p.PrivEscPlans = nil
			f.p.PrivEscProbes["198.51.100.10"] = []string{name}
			session := f.open(t)
			f.enumerate(t, session)
			if len(f.wires) != 1 || !strings.Contains(f.wires[0], probe.command) || f.approved.Load() != 0 {
				t.Fatal("probe bypassed exact command")
			}
			fact := f.facts[len(f.facts)-1]
			if fact.State != "observed" || len(fact.Evidence) != 1 || !strings.Contains(fact.Evidence[0].Raw, "MOCK_SURFACE") || fact.Evidence[0].Command != probe.command {
				t.Fatalf("raw evidence missing: %+v", fact)
			}
			if fact.TaskID != 1 || fact.Target != "198.51.100.10" || fact.SessionID != session {
				t.Fatal("fact ownership incorrect")
			}
		})
	}
}

func TestPrivEscEnumerationDeniesScopeOwnershipAndUnlistedCommands(t *testing.T) {
	for _, variant := range []string{"scope", "task", "worker", "missing session", "unlisted", "injected command", "unknown field", "extra plan", "inactive", "audit", "egress", "missing fact hook"} {
		t.Run(variant, func(t *testing.T) {
			f := newPrivEscFixture(t)
			session := f.open(t)
			id, worker := int64(1), "worker/intent-7"
			fields := map[string]any{"probe": "linux_sudo"}
			switch variant {
			case "scope":
				fields["target"] = "198.51.100.11"
			case "task":
				id = 2
			case "worker":
				worker = "worker/intent-8"
			case "missing session":
				session = "missing"
			case "unlisted":
				fields["probe"] = "linux_writable"
			case "injected command":
				fields["command"] = "id"
			case "unknown field":
				fields["text"] = "id"
			case "extra plan":
				fields["plan_id"] = "mock-plan"
			case "inactive":
				f.activeErr = errors.New("paused")
			case "audit":
				f.auditErr = errors.New("no audit")
			case "egress":
				f.outboundErr = errors.New("blocked")
			case "missing fact hook":
				f.s.h.PrivEscFact = nil
			}
			failed(t, call(t, named(t, f.s.PrivEscTools(id, worker), PrivEscEnum), privEscJSON(session, fields)))
			if len(f.wires) != 0 {
				t.Fatal("denied request sent command")
			}
			for _, fact := range f.facts {
				if fact.State == "confirmed" {
					t.Fatal("denied request confirmed")
				}
			}
		})
	}
}

func TestPrivEscExploitRequiresSameSessionSurfaceAndExactCommand(t *testing.T) {
	for _, variant := range []string{"no observation", "different session", "different task", "different target", "wrong evidence", "partial evidence", "command mismatch", "wildcard", "missing plan", "generic input invalidated"} {
		t.Run(variant, func(t *testing.T) {
			f := newPrivEscFixture(t)
			if variant == "wrong evidence" || variant == "partial evidence" {
				plan := f.p.PrivEscPlans["198.51.100.10"][0]
				plan.EvidenceLine = "OTHER_SURFACE"
				if variant == "partial evidence" {
					plan.EvidenceLine = "MOCK"
				}
				f.p.PrivEscPlans["198.51.100.10"][0] = plan
			}
			session := f.open(t)
			observation := f.enumerate(t, session)
			fields := map[string]any{"plan_id": "mock-plan", "observation_id": observation, "command": "mock-elevate"}
			id := int64(1)
			switch variant {
			case "no observation":
				fields["observation_id"] = "made-up"
			case "different session":
				session = f.open(t)
			case "different task":
				id = 2
			case "different target":
				fields["target"] = "198.51.100.11"
			case "command mismatch":
				fields["command"] = "mock-elevate changed"
			case "wildcard":
				fields["command"] = "mock-*"
			case "missing plan":
				fields["plan_id"] = "other"
			case "generic input invalidated":
				value(t, call(t, named(t, f.s.ShellSessionTools(1, "worker/intent-7"), "shell_send"), fmt.Sprintf(`{"session_id":%q,"text":"mock-generic","submit":true,"wait":true}`, session)))
			}
			before := len(f.wires)
			failed(t, call(t, named(t, f.s.PrivEscTools(id, "worker/intent-7"), PrivEscExploit), privEscJSON(session, fields)))
			if len(f.wires) != before {
				t.Fatal("unmatched evidence or command reached backend")
			}
		})
	}
}

func TestPrivEscExactExecutionIdentityAndAudit(t *testing.T) {
	for _, platform := range []string{"posix", "powershell"} {
		t.Run(platform, func(t *testing.T) {
			f := newPrivEscFixture(t)
			f.platform = platform
			if platform == "powershell" {
				f.p.PrivEscProbes["198.51.100.10"] = []string{"windows_services"}
				f.p.PrivEscPlans["198.51.100.10"][0].Probe = "windows_services"
			}
			session := f.open(t)
			observation := f.enumerate(t, session)
			out := value(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, observation)))
			if out["state"] != "confirmed" || f.approved.Load() != 0 || len(f.wires) != 4 {
				t.Fatalf("identity mismatch: %v", out)
			}
			found := false
			for _, e := range f.events {
				if e.Capability == PrivEscExploit && e.Action == "requested" {
					found = strings.Contains(e.Reason, "mock-elevate") && strings.Contains(e.Reason, identityCommand(platform)) && strings.Contains(e.Reason, "MOCK_SURFACE")
				}
			}
			if !found {
				t.Fatal("audit omitted exact commands/evidence")
			}
			fact := f.facts[len(f.facts)-1]
			if fact.State != "confirmed" || len(fact.Evidence) != 3 || fact.Evidence[1].Command != "mock-elevate" {
				t.Fatal("confirmed fact lacks command/evidence")
			}
			seen := map[string]int{}
			for _, e := range f.events {
				if e.Capability == PrivEscExploit {
					seen[e.Action]++
				}
			}
			if seen["accepted"] != 1 || seen["command_requested"] != 3 || seen["command_result"] != 3 || seen["result"] != 1 {
				t.Fatal("incomplete postex audit", seen)
			}
			before := len(f.wires)
			failed(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, observation)))
			if len(f.wires) != before {
				t.Fatal("consumed observation reused")
			}
		})
	}
}

func TestPrivEscFailureNeverConfirmed(t *testing.T) {
	for _, mode := range []string{"no-elevation", "exit-failure", "incomplete", "omitted", "transport", "fact failure"} {
		t.Run(mode, func(t *testing.T) {
			f := newPrivEscFixture(t)
			session := f.open(t)
			observation := f.enumerate(t, session)
			f.mode = mode
			if mode == "transport" {
				f.sendHook = func(context.Context, int) error { return errors.New("unreachable") }
			}
			if mode == "fact failure" {
				f.factErr = errors.New("write failed")
			}
			res := call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, observation))
			if mode == "no-elevation" {
				if value(t, res)["state"] != "unconfirmed" {
					t.Fatal("exit success treated as elevation")
				}
			} else {
				failed(t, res)
			}
			for _, fact := range f.facts {
				if fact.State == "confirmed" {
					t.Fatal("failure marked confirmed")
				}
			}
		})
	}
}

func TestPrivEscFullPolicyRecheck(t *testing.T) {
	for _, variant := range []string{"disable", "scope", "command", "nested mutation", "expiry", "lab", "stop", "shutdown"} {
		t.Run(variant, func(t *testing.T) {
			f := newPrivEscFixture(t)
			session := f.open(t)
			observation := f.enumerate(t, session)
			// Mutations land during the "requested" audit, before any frame
			// runs; the recheck after acceptance must catch them.
			audit := f.s.h.Audit
			f.s.h.Audit = func(ctx context.Context, ev Event) error {
				if ev.Capability == PrivEscExploit && ev.Action == "requested" {
					switch variant {
					case "disable":
						f.p.PrivEscExploit = false
					case "scope":
						f.p.Targets = []string{"198.51.100.11"}
					case "command":
						f.p.PrivEscPlans = map[string][]PrivEscPlan{}
					case "nested mutation":
						f.p.PrivEscPlans["198.51.100.10"][0].Command = "changed"
					case "expiry":
						f.p.ExpiresAt = time.Now().Add(-time.Second)
					case "lab":
						f.p.LabAuthorized = false
					case "stop":
						f.s.CloseTask(1, "stopped")
					case "shutdown":
						f.s.Close()
					}
				}
				return audit(ctx, ev)
			}
			before := len(f.wires)
			failed(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, observation)))
			if len(f.wires) != before {
				t.Fatal("changed policy executed")
			}
		})
	}
}

func TestPrivEscInFlightRevocationExpiryAndStopRecycle(t *testing.T) {
	for _, variant := range []string{"revoke capability", "change command", "lab revoked", "expire", "pause", "stop", "shutdown"} {
		t.Run(variant, func(t *testing.T) {
			f := newPrivEscFixture(t)
			session := f.open(t)
			observation := f.enumerate(t, session)
			started := make(chan struct{})
			done := make(chan actool.Result, 1)
			f.sendHook = func(ctx context.Context, n int) error {
				if n == 3 {
					close(started)
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			}
			tool := named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit)
			go func() {
				res, _ := tool.Call(context.Background(), json.RawMessage(f.exploitInput(session, observation)), &actool.ToolContext{})
				done <- res
			}()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("mock command did not start")
			}
			switch variant {
			case "revoke capability":
				f.p.PrivEscExploit = false
			case "change command":
				f.p.PrivEscPlans["198.51.100.10"][0].Command = "changed"
			case "lab revoked":
				f.p.LabAuthorized = false
			case "expire":
			case "pause":
				f.activeErr = errors.New("paused")
			case "stop":
				f.s.CloseTask(1, "task_stopped")
			case "shutdown":
				f.s.Close()
			}
			if variant != "stop" && variant != "shutdown" {
				now := time.Now()
				if variant == "expire" {
					now = now.Add(2 * time.Hour)
				}
				f.s.Reap(context.Background(), now)
			}
			select {
			case res := <-done:
				failed(t, res)
			case <-time.After(3 * time.Second):
				t.Fatal("in-flight operation was not cancelled")
			}
			if f.closed.Load() != 1 || len(f.s.sessions) != 0 || len(f.s.privEscRuns) != 0 || len(f.s.privEscObservations) != 0 {
				t.Fatal("revoked operation/session not recycled")
			}
			for _, fact := range f.facts {
				if fact.State == "confirmed" {
					t.Fatal("revoked command confirmed")
				}
			}
			found := false
			for _, e := range f.events {
				found = found || e.Capability == PrivEscExploit && e.Action == "revoked"
			}
			if !found {
				t.Fatal("missing revocation activity")
			}
		})
	}
}

func TestPrivEscInFlightEnumerateHoldsSessionExclusive(t *testing.T) {
	f := newPrivEscFixture(t)
	session := f.open(t)
	started := make(chan struct{})
	done := make(chan actool.Result, 1)
	f.sendHook = func(ctx context.Context, n int) error {
		if n == 1 {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	tool := named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscEnum)
	go func() {
		res, _ := tool.Call(context.Background(), json.RawMessage(privEscJSON(session, map[string]any{"probe": "linux_sudo"})), &actool.ToolContext{})
		done <- res
	}()
	<-started
	failed(t, call(t, named(t, f.s.ShellSessionTools(1, "worker/intent-7"), "shell_send"), fmt.Sprintf(`{"session_id":%q,"text":"mock"}`, session)))
	failed(t, call(t, named(t, f.s.ShellSessionTools(1, "worker/intent-7"), "shell_read"), fmt.Sprintf(`{"session_id":%q}`, session)))
	f.s.CloseTask(1, "task_stopped_while_running")
	select {
	case res := <-done:
		failed(t, res)
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight enumerate not cancelled")
	}
	if len(f.wires) != 1 {
		t.Fatal("unexpected commands sent")
	}
}

func TestPrivEscIdentityEvidenceRejectsAmbiguousClaims(t *testing.T) {
	good := func(output string) CommandEvidence {
		zero := 0
		return CommandEvidence{Output: output, Complete: true, ExitCode: &zero}
	}
	for _, tc := range []struct {
		before, after string
		elevated      bool
	}{{"1000", "0", true}, {"0", "0", false}, {"1000", "1000", false}, {"1000", "uid=0 claims", false}, {"1000", "0\n0", false}} {
		if identityElevated("posix", good(tc.before), good(tc.after)) != tc.elevated {
			t.Fatal(tc)
		}
	}
	medium := `"Medium","Label","S-1-16-8192","Mandatory"`
	high := `"High","Label","S-1-16-12288","Mandatory"`
	if !identityElevated("powershell", good(medium), good(high)) || identityElevated("powershell", good(high), good(high)) || identityElevated("powershell", good(medium), good("Administrator says success")) || identityElevated("powershell", good(medium), good(high+"\n"+medium)) {
		t.Fatal("Windows evidence parser accepted invalid claim")
	}
	frame := newPrivEscFrame("posix", "id -u", "abc123")
	for _, raw := range []string{frame.wire + "\n0", frame.begin + "\n0\n" + frame.end + ":0\n" + frame.end + ":0", frame.begin + "\n0\n" + frame.end + ":bad"} {
		if _, err := frame.parse(raw); err == nil {
			t.Fatal("ambiguous/incomplete frame accepted")
		}
	}
}

func TestPrivEscEvidencePaginationOmissionAndBound(t *testing.T) {
	for _, variant := range []string{"paged", "omitted", "too large", "malformed", "read error"} {
		t.Run(variant, func(t *testing.T) {
			f := newPrivEscFixture(t)
			frame := newPrivEscFrame("posix", "mock-readonly", "abc123")
			body := frame.begin + "\r\n" + strings.Repeat("mock evidence\n", 800) + frame.end + ":0\r\n"
			parts := []string{body[:8192], body[8192:]}
			sends, reads := 0, 0
			if variant == "too large" {
				parts = []string{strings.Repeat("x", privEscOutputLimit+1)}
			}
			sess := &shellSession{backendID: "fake-backend", tools: map[string]actool.CoreTool{}}
			sess.tools["shell_send"] = buildTool("shell_send", "mock", nil, func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				sends++
				if variant == "malformed" {
					return actool.Text("not JSON"), nil
				}
				return result(map[string]any{"output": parts[0], "cursor": len(parts[0]), "omitted": variant == "omitted"}), nil
			})
			sess.tools["shell_read"] = buildTool("shell_read", "mock", nil, func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				reads++
				if variant == "read error" {
					return actool.Result{}, errors.New("mock read error")
				}
				var input map[string]any
				_ = json.Unmarshal(in, &input)
				if input["since_cursor"] != float64(len(parts[0])) {
					t.Fatal("read cursor changed", input)
				}
				return result(map[string]any{"output": parts[1], "cursor": len(body)}), nil
			})
			evidence, err := f.s.privEscCommand(context.Background(), sess, frame)
			if sends != 1 {
				t.Fatal("command was retried")
			}
			if variant == "paged" {
				if err != nil || !evidence.Complete || evidence.Raw != body || reads != 1 {
					t.Fatal("buffered evidence pagination failed", err)
				}
			} else {
				if err == nil || evidence.Complete {
					t.Fatal("bad evidence accepted")
				}
				if (variant == "too large" || variant == "omitted") && (!evidence.Truncated || evidence.Raw == "" || len(evidence.Raw) > privEscOutputLimit) {
					t.Fatal("truncated raw evidence not preserved with an explicit flag")
				}
			}
		})
	}
}

func TestPrivEscLatestObservationReplacesOldEvidence(t *testing.T) {
	f := newPrivEscFixture(t)
	session := f.open(t)
	first := f.enumerate(t, session)
	second := f.enumerate(t, session)
	if first == second || len(f.s.privEscObservations) != 1 || f.s.privEscObservations[second].factID == 0 {
		t.Fatal("live evidence was not replaced/bounded")
	}
	before := len(f.wires)
	failed(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, first)))
	if len(f.wires) != before {
		t.Fatal("obsolete observation reached backend")
	}
}

func TestPrivEscVerifiedElevationRejectsFabricatedStatus(t *testing.T) {
	f := newPrivEscFixture(t)
	session := f.open(t)
	observation := f.enumerate(t, session)
	value(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, observation)))
	valid := f.facts[len(f.facts)-1]
	for _, variant := range []string{"no identity transition", "bad exit", "truncated", "incomplete", "wrong command", "wrong probe", "no plan"} {
		t.Run(variant, func(t *testing.T) {
			fact := valid
			fact.Evidence = append([]CommandEvidence{}, valid.Evidence...)
			switch variant {
			case "no identity transition":
				fact.Evidence[2].Output = "1000"
			case "bad exit":
				one := 1
				fact.Evidence[1].ExitCode = &one
			case "truncated":
				fact.Evidence[1].Truncated = true
			case "incomplete":
				fact.Evidence[2].Complete = false
			case "wrong command":
				fact.Evidence[1].Command = "unapproved"
			case "wrong probe":
				fact.Probe = "unknown"
			case "no plan":
				fact.PlanID = ""
			}
			if fact.VerifiedElevation() {
				t.Fatal("fabricated status accepted")
			}
		})
	}
}

func TestPrivEscRevocationDuringFinalAuditCannotConfirmFact(t *testing.T) {
	for _, variant := range []string{"policy revoked", "task stopped", "audit failure"} {
		t.Run(variant, func(t *testing.T) {
			f := newPrivEscFixture(t)
			session := f.open(t)
			observation := f.enumerate(t, session)
			audit := f.s.h.Audit
			f.s.h.Audit = func(ctx context.Context, ev Event) error {
				if ev.Capability == PrivEscExploit && ev.Action == "result" {
					switch variant {
					case "policy revoked":
						f.p.PrivEscExploit = false
					case "task stopped":
						f.s.CloseTask(1, "stopped_during_final_result_audit")
					case "audit failure":
						return errors.New("mock final audit unavailable")
					}
				}
				return audit(ctx, ev)
			}
			failed(t, call(t, named(t, f.s.PrivEscTools(1, "worker/intent-7"), PrivEscExploit), f.exploitInput(session, observation)))
			for _, fact := range f.facts {
				if fact.State == "confirmed" {
					t.Fatal("revocation/audit failure produced a confirmed fact")
				}
			}
			if f.facts[len(f.facts)-1].State != "unconfirmed" {
				t.Fatal("missing unconfirmed final result")
			}
		})
	}
}
