package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// cheapFakeProv is a controllable provider: it can succeed, fail before streaming, or
// fail after emitting some events (the case where mid-stream fallback must NOT happen).
type cheapFakeProv struct {
	name        string
	text        string
	completeErr error
	streamErr   error
	afterEvents int // emit this many deltas, then streamErr

	completeCalls int
	streamCalls   int
}

func (p *cheapFakeProv) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completeCalls++
	if p.completeErr != nil {
		return llm.Message{}, "", llm.Usage{}, p.completeErr
	}
	msg := llm.Message{}
	if p.text != "" {
		msg.Content = append(msg.Content, llm.TextBlock(p.text))
	}
	return msg, p.name, llm.Usage{}, nil
}

func (p *cheapFakeProv) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.streamCalls++
		for i := 0; i < p.afterEvents; i++ {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.text}, nil) {
				return
			}
		}
		if p.streamErr != nil {
			yield(llm.StreamEvent{}, p.streamErr)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func newCheapTestServer() *Server {
	return &Server{m: &Manager{}, cheapSlot: newCheapSlotMetrics()}
}

func TestFallbackProviderCompleteFallsBackOnError(t *testing.T) {
	cheap := &cheapFakeProv{name: "cheap", completeErr: errors.New("cheap model 429")}
	orig := &cheapFakeProv{name: "orig", text: "ok"}
	p := &fallbackProvider{primary: cheap, secondary: orig, site: "compactor", metrics: newCheapSlotMetrics()}

	msg, model, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if model != "orig" || len(msg.Content) == 0 {
		t.Fatalf("did not use the original model: model=%q content=%d", model, len(msg.Content))
	}
	if cheap.completeCalls != 1 || orig.completeCalls != 1 {
		t.Fatalf("calls cheap=%d orig=%d, want 1/1", cheap.completeCalls, orig.completeCalls)
	}
	snap := p.metrics.snapshot()
	if snap["calls"].(map[string]int)["compactor"] != 1 {
		t.Fatalf("call counter not recorded: %+v", snap)
	}
	if snap["fallbacks"].(map[string]int)["compactor"] != 1 {
		t.Fatalf("fallback counter not recorded: %+v", snap)
	}
	if snap["last_error"] == nil {
		t.Fatalf("last error not recorded: %+v", snap)
	}
}

func TestFallbackProviderCompleteKeepsCheapOnSuccess(t *testing.T) {
	cheap := &cheapFakeProv{name: "cheap", text: "cheap answer"}
	orig := &cheapFakeProv{name: "orig", text: "orig answer"}
	p := &fallbackProvider{primary: cheap, secondary: orig, site: "auto_title_chat", metrics: newCheapSlotMetrics()}

	if _, model, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); err != nil || model != "cheap" {
		t.Fatalf("Complete = model %q err %v, want cheap", model, err)
	}
	if orig.completeCalls != 0 {
		t.Fatalf("original model called %d times on a healthy cheap provider", orig.completeCalls)
	}
	if fb := p.metrics.snapshot()["fallbacks"].(map[string]int)["auto_title_chat"]; fb != 0 {
		t.Fatalf("fallback counter = %d, want 0", fb)
	}
}

func TestFallbackProviderStreamOnlyFallsBackBeforeOutput(t *testing.T) {
	// (a) cheap fails before emitting anything → original model serves the stream.
	cheap := &cheapFakeProv{name: "cheap", streamErr: errors.New("dial tcp: connection refused")}
	orig := &cheapFakeProv{name: "orig", text: "hello", afterEvents: 1}
	p := &fallbackProvider{primary: cheap, secondary: orig, site: "auto_title_task", metrics: newCheapSlotMetrics()}

	var texts int
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("stream error after fallback: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			texts++
		}
	}
	if texts != 1 || orig.streamCalls != 1 {
		t.Fatalf("fallback stream not used: deltas=%d orig calls=%d", texts, orig.streamCalls)
	}

	// (b) cheap fails after emitting → do NOT splice two responses; surface the error.
	cheap2 := &cheapFakeProv{name: "cheap", text: "partial", afterEvents: 1, streamErr: errors.New("upstream reset")}
	orig2 := &cheapFakeProv{name: "orig", text: "hello", afterEvents: 1}
	p2 := &fallbackProvider{primary: cheap2, secondary: orig2, site: "auto_title_task", metrics: newCheapSlotMetrics()}

	var gotErr error
	var deltas int
	for ev, err := range p2.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			gotErr = err
			break
		}
		if ev.Type == llm.SETextDelta {
			deltas++
		}
	}
	if gotErr == nil {
		t.Fatal("mid-stream failure was swallowed")
	}
	if deltas != 1 {
		t.Fatalf("deltas = %d, want the single cheap delta before the error", deltas)
	}
	if orig2.streamCalls != 0 {
		t.Fatalf("original model streamed after partial output (calls=%d)", orig2.streamCalls)
	}
}

func TestCheapSlotDisabledByDefault(t *testing.T) {
	s := newCheapTestServer()
	if id := s.cheapProfileID(); id != 0 {
		t.Fatalf("cheapProfileID = %d, want 0 with no settings store", id)
	}
	orig := &cheapFakeProv{name: "orig"}
	if prov, model, ok := s.cheapFor("compactor", orig); ok || prov != nil || model != "" {
		t.Fatalf("cheapFor returned (%v,%q,%v) while the slot is off", prov, model, ok)
	}
	// A nil Server must not panic either (defensive: shutdown races).
	var nilSrv *Server
	if id := nilSrv.cheapProfileID(); id != 0 {
		t.Fatalf("nil server returned profile %d", id)
	}
}

func TestCheapSlotStatusEndpoint(t *testing.T) {
	s := newCheapTestServer()
	rec := httptest.NewRecorder()
	s.cheapSlotStatus(rec, httptest.NewRequest(http.MethodGet, "/api/llm/cheap-slot", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("payload is not JSON: %v (%s)", err, rec.Body.String())
	}
	if out["enabled"] != false {
		t.Fatalf("enabled = %v, want false by default", out["enabled"])
	}
	sites, _ := out["sites"].([]any)
	if len(sites) != len(cheapSlotSites) {
		t.Fatalf("sites = %v, want %v", out["sites"], cheapSlotSites)
	}
	metrics, _ := out["metrics"].(map[string]any)
	if metrics["calls"] == nil || metrics["fallbacks"] == nil {
		t.Fatalf("metrics missing counters: %+v", metrics)
	}
}
