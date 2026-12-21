package server

import (
	"context"
	"fmt"
	"iter"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// 廉价模型槽（待办 P2-8）：把「不决定主线质量、但会烧 token」的四类调用——compactor、
// 自动标题（会话/任务）、凭证提取回退——可选地路由到一个独立 profile，失败立刻回退原模型。
//
// 默认关闭：未配置 `llm_cheap_profile_id` 时所有调用点行为与本改动前完全一致。
// 本文件不碰校验/审批链路，只决定「这一调用用哪个 provider」。

const settingLLMCheapProfile = "llm_cheap_profile_id"

// cheapSlotSites lists the call sites that honour the cheap slot. Keep in sync with the
// wiring in task_llm.go / conversations.go / orchestration.go / credentials.go.
var cheapSlotSites = []string{"compactor", "auto_title_chat", "auto_title_task", "credential_agent"}

// cheapSlotMetrics counts, per site, how often the cheap provider was used and how often
// it failed over to the original model. In-memory on purpose: it answers "is the slot
// actually being used and is it falling back", not accounting.
type cheapSlotMetrics struct {
	mu        sync.Mutex
	calls     map[string]int
	fallbacks map[string]int
	lastError string
	lastAt    time.Time
}

func newCheapSlotMetrics() *cheapSlotMetrics {
	m := &cheapSlotMetrics{calls: map[string]int{}, fallbacks: map[string]int{}}
	for _, site := range cheapSlotSites {
		m.calls[site] = 0
		m.fallbacks[site] = 0
	}
	return m
}

func (m *cheapSlotMetrics) recordCall(site string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.calls[site]++
	m.mu.Unlock()
}

func (m *cheapSlotMetrics) recordFallback(site string, err error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.fallbacks[site]++
	if err != nil {
		m.lastError = err.Error()
		m.lastAt = time.Now()
	}
	m.mu.Unlock()
	log.Printf("[cheap-slot] %s 回退原模型: %v", site, err)
}

// snapshot returns a copy safe to marshal from an HTTP handler.
func (m *cheapSlotMetrics) snapshot() map[string]any {
	if m == nil {
		return map[string]any{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	calls := make(map[string]int, len(m.calls))
	fallbacks := make(map[string]int, len(m.fallbacks))
	for site, n := range m.calls {
		calls[site] = n
	}
	for site, n := range m.fallbacks {
		fallbacks[site] = n
	}
	out := map[string]any{"calls": calls, "fallbacks": fallbacks}
	if m.lastError != "" {
		out["last_error"] = m.lastError
		out["last_error_at"] = m.lastAt.UTC().Format(time.RFC3339)
	}
	return out
}

// fallbackProvider tries the cheap provider first and falls back to the original model
// on failure. Streaming only falls back when the cheap provider fails *before emitting
// anything* — switching mid-stream would splice two different responses together.
type fallbackProvider struct {
	primary   llm.Provider // cheap profile
	secondary llm.Provider // original model, unchanged behaviour
	site      string
	metrics   *cheapSlotMetrics
}

func (p *fallbackProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.metrics.recordCall(p.site)
	msg, model, usage, err := p.primary.Complete(ctx, req)
	if err == nil {
		return msg, model, usage, nil
	}
	if p.secondary == nil {
		return msg, model, usage, err
	}
	p.metrics.recordFallback(p.site, err)
	return p.secondary.Complete(ctx, req)
}

func (p *fallbackProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.metrics.recordCall(p.site)
		emitted := false
		var firstErr error
		for ev, err := range p.primary.Stream(ctx, req) {
			if err != nil {
				if !emitted {
					firstErr = err
					break
				}
				yield(ev, err) // 已经吐出内容：切换会拼接两段回答，直接上报错误
				return
			}
			emitted = true
			if !yield(ev, nil) {
				return
			}
		}
		if firstErr == nil || p.secondary == nil {
			if firstErr != nil {
				yield(llm.StreamEvent{}, firstErr)
			}
			return
		}
		p.metrics.recordFallback(p.site, firstErr)
		for ev, err := range p.secondary.Stream(ctx, req) {
			if !yield(ev, err) {
				return
			}
		}
	}
}

// cheapProfileID reads the configured profile id (0 = slot disabled).
func (s *Server) cheapProfileID() int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	raw, ok, err := s.m.pg.GetSetting(settingLLMCheapProfile)
	if err != nil || !ok {
		return 0
	}
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// cheapFor returns the provider a call site should use: the cheap profile wrapped so it
// falls back to primary, or (nil, false) when the slot is off/unresolvable.
func (s *Server) cheapFor(site string, primary llm.Provider) (llm.Provider, string, bool) {
	id := s.cheapProfileID()
	if id <= 0 {
		return nil, "", false
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok || prov == nil {
		log.Printf("[cheap-slot] %s: profile %d 不可用，沿用原模型", site, id)
		return nil, "", false
	}
	if primary == nil || primary == prov {
		return prov, cfg.Model, true
	}
	return &fallbackProvider{primary: prov, secondary: primary, site: site, metrics: s.cheapSlot}, cfg.Model, true
}

// cheapSlotStatus reports whether the slot is on and how it behaved so far.
func (s *Server) cheapSlotStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := s.cheapProfileID()
	out := map[string]any{
		"profile_id": id,
		"enabled":    id > 0,
		"sites":      cheapSlotSites,
		"metrics":    s.cheapSlot.snapshot(),
	}
	if id > 0 && s.m != nil && s.m.pg != nil {
		if profile, err := s.m.pg.ProfileByID(id); err == nil && profile != nil {
			out["profile_name"] = profile.Name
		} else {
			out["warning"] = fmt.Sprintf("profile %d 不存在或不可读", id)
		}
	}
	writeJSON(w, 200, out)
}
