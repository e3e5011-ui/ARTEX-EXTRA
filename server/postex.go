package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/postex"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

func postexPolicyKey(id int64) string { return "postex.task." + strconv.FormatInt(id, 10) }

func (m *Manager) loadPostexPolicy(_ context.Context, id int64) (postex.Policy, error) {
	var p postex.Policy
	if m.pg == nil {
		return p, errors.New("task policy database unavailable")
	}
	raw, ok, err := m.pg.GetSetting(postexPolicyKey(id))
	if err != nil || !ok {
		return p, err
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return postex.Policy{}, errors.New("invalid post-access task policy")
	}
	return p, nil
}

func (m *Manager) postexActive(ctx context.Context, id int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t, err := m.pg.GetTask(id)
	if err != nil {
		return err
	}
	if t == nil || db.IsTerminal(t.Status) || t.Paused || t.Queued || t.StopReason != "" || (t.DeadlineAt != nil && !time.Now().Before(*t.DeadlineAt)) {
		return errors.New("task is inactive, paused, queued, stopping or expired")
	}
	return nil
}

func (m *Manager) auditPostex(_ context.Context, ev postex.Event) error {
	t, err := m.pg.GetTask(ev.TaskID)
	if err != nil {
		return err
	}
	if t == nil {
		return errors.New("audit task not found")
	}
	metadata, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = m.pg.Exploration(t.ExplorationID).AppendActivity(db.Activity{Worker: ev.Worker, Kind: "postex", Tool: ev.Capability, IsError: ev.Action == "denied" || ev.Action == "failed" || ev.Action == "close_failed", Summary: ev.Capability + ": " + ev.Action, Metadata: metadata})
	return err
}

func (s *Server) initPostex() {
	m := s.m
	m.postex = postex.New(postex.Hooks{
		Load: m.loadPostexPolicy, Active: m.postexActive, Audit: m.auditPostex,
		PrivEscFact: m.recordPrivEscFact,
		// No Approve hook: postex tools run without per-call human approval.
		Outbound: func(_ context.Context, id int64, address, scheme string) error {
			return m.PostAccessPolicy().CheckPostAccessDestination(id, address, scheme)
		},
	})
	// Persistence executor is deliberately NOT wired in this slice: there is no
	// verified channel for creating real scheduled tasks, services or registry
	// entries on an authorized target. persist_* tools therefore fail with an
	// EVIDENCE_GAP; the ledger, gating and removal machinery is exercised by
	// mocked unit tests only.
	m.postex.PersistApply = nil
	m.postex.ShellTools = actool.ShellSessionTools
	m.postex.ShellContext = func(tc *actool.ToolContext) (*actool.ToolContext, func(), error) {
		// norma v0.4.3 PTY opens a host process. Never silently escape a Docker
		// task sandbox; a sandbox-native PTY adapter remains an evidence gap.
		if sm := sandbox.Default(); sm != nil && sm.Enabled() {
			return nil, nil, errors.New("EVIDENCE_GAP: norma PTY has no verified Docker sandbox adapter")
		}
		manager, err := actool.NewManager("postex-" + uuid.NewString())
		if err != nil {
			return nil, nil, err
		}
		copyTC := *tc
		copyTC.Tasks = manager
		return &copyTC, manager.Cleanup, nil
	}
	m.postex.RPC = func(endpoint string) (postex.RPC, error) {
		return postex.NewClient(endpoint, os.Getenv("ARTEX_MSFRPC_USER"), os.Getenv("ARTEX_MSFRPC_PASSWORD"), nil)
	}
	m.postex.Listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, network, address)
	}
	m.postex.ListenPacket = func(ctx context.Context, network, address string) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	}
	m.postex.WinRM = func(target string, transport http.RoundTripper) (postex.WinRMExecutor, error) {
		return postex.NewWinRMClient(target, os.Getenv("ARTEX_WINRM_USERNAME"), os.Getenv("ARTEX_WINRM_PASSWORD"), transport)
	}
	m.postex.TaskFiles = func(_ context.Context, id int64) (postex.LateralFiles, error) {
		return postex.OpenLateralTaskFiles(m.dir, id)
	}
	// Pivot/SMB factories remain nil until their ligolo/Impacket sandbox adapters
	// are verified. Opting in never silently falls back to a host process.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				m.postex.Close()
				return
			case now := <-ticker.C:
				m.postex.Reap(s.ctx, now)
			}
		}
	}()
}

// These routes are registered behind the normal operator JWT middleware. No
// agent tool is provided for granting/changing authorization.
func (s *Server) getPostexPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, err := s.m.pg.GetTask(id)
	if err != nil {
		writeErr(w, 503, "task data unavailable")
		return
	}
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	p, err := s.m.loadPostexPolicy(r.Context(), id)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) putPostexPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var p postex.Policy
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		writeErr(w, 400, "invalid policy JSON")
		return
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		writeErr(w, 400, "trailing policy JSON")
		return
	}
	if err := p.Validate(time.Now()); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	t, err := s.m.pg.GetTask(id)
	if err != nil {
		writeErr(w, 503, "task data unavailable")
		return
	}
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	// Persist gets the same live-task gate as the other capabilities; kept as
	// a separate inserted block so the shared condition below stays untouched.
	if p.Persist {
		if err := s.m.postexActive(r.Context(), id); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
	}
	if p.Shell || p.MSF || p.Callbacks || p.AD || p.PrivEscEnum || p.PrivEscExploit {
		if err := s.m.postexActive(r.Context(), id); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
	}
	if p.Lateral {
		if err := s.m.postexActive(r.Context(), id); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
	}
	if p.AD {
		writeErr(w, 400, "EVIDENCE_GAP: AD runtime is not wired; install and verify Impacket in a lab sandbox first")
		return
	}
	if p.C2 {
		if err := s.m.postexActive(r.Context(), id); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		for _, target := range p.Targets {
			if err := s.m.PostAccessPolicy().CheckPostAccessDestination(id, target, ""); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		for _, port := range p.Ports {
			for _, ip := range []string{p.CallbackIP, p.BindIP} {
				if err := s.m.PostAccessPolicy().CheckPostAccessDestination(id, net.JoinHostPort(ip, strconv.Itoa(port)), "tcp"); err != nil {
					writeErr(w, 400, err.Error())
					return
				}
			}
		}
	}
	// Guard validation uses literal IPs and performs no dial or DNS lookup.
	if p.Callbacks {
		for _, port := range p.Ports {
			if err := s.m.PostAccessPolicy().CheckPostAccessDestination(id, net.JoinHostPort(p.CallbackIP, strconv.Itoa(port)), "tcp"); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	if p.Lateral {
		for _, target := range p.Targets {
			if err := s.m.PostAccessPolicy().CheckPostAccessDestination(id, target, "tcp"); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if len(p.PivotAgents) != 0 {
			for _, port := range p.Ports {
				if err := s.m.PostAccessPolicy().CheckPostAccessDestination(id, net.JoinHostPort(p.CallbackIP, strconv.Itoa(port)), "tcp"); err != nil {
					writeErr(w, 400, err.Error())
					return
				}
			}
		}
	}
	metadata, _ := json.Marshal(p)
	if err := s.m.auditPostex(r.Context(), postex.Event{TaskID: id, Worker: "operator", Capability: "policy", Action: "update_requested", Reason: p.Approval}); err != nil {
		writeErr(w, 503, "activity audit unavailable")
		return
	}
	if err := s.m.pg.SetSetting(postexPolicyKey(id), string(metadata)); err != nil {
		writeErr(w, 503, "policy persistence failed")
		return
	}
	if s.m.postex != nil {
		s.m.postex.CloseTask(id, "operator_policy_changed")
	}
	if err := s.m.auditPostex(r.Context(), postex.Event{TaskID: id, Worker: "operator", Capability: "policy", Action: "updated", Reason: fmt.Sprintf("shell=%t msfrpc=%t callbacks=%t ad_recon=%t privesc_enumerate=%t privesc_exploit=%t", p.Shell, p.MSF, p.Callbacks, p.AD, p.PrivEscEnum, p.PrivEscExploit)}); err != nil {
		writeErr(w, 503, "policy saved but final activity audit failed")
		return
	}
	if p.Lateral {
		if err := s.m.auditPostex(r.Context(), postex.Event{TaskID: id, Worker: "operator", Capability: postex.Lateral, Action: "policy_updated", Reason: "lateral=true"}); err != nil {
			writeErr(w, 503, "policy saved but lateral activity audit failed")
			return
		}
	}
	writeJSON(w, 200, p)
}

func (m *Manager) closePostexTask(taskID, reason string) {
	if m == nil || m.postex == nil {
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err == nil {
		m.postex.CloseTask(id, reason)
	}
}
