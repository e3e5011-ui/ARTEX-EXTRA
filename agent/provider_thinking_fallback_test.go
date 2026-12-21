package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type thinkingFakeProvider struct {
	calls []llm.CompletionRequest
}

func (p *thinkingFakeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *thinkingFakeProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls = append(p.calls, req)
	if req.Thinking == "disabled" {
		return llm.Message{}, "", llm.Usage{}, errors.New(`openai: status 400: {"error":{"message":"Model does not support disabling thinking. Please use low, high, or max.","type":"invalid_request_error","code":"400005"}}`)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "stop", llm.Usage{}, nil
}

// Without a translating transport the wrapper must still land on a working
// request: disabled (reject) → disabled again post-verdict (reject) →
// enabled (ok). With the transport wired, the second call is rewritten to
// reasoning_effort=low on the wire and succeeds there.
func TestThinkingFallbackLadder(t *testing.T) {
	fake := &thinkingFakeProvider{}
	verdict := &thinkingVerdict{openAI: true}
	p := &thinkingFallbackProvider{inner: fake, model: "auto", verdict: verdict}
	req := llm.CompletionRequest{Thinking: "disabled", MaxTokens: 1500}

	msg, _, _, err := p.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if msg.Text() != "ok" {
		t.Fatalf("reply = %q, want ok", msg.Text())
	}
	if !verdict.noDisable.Load() {
		t.Fatal("verdict not recorded")
	}
	if len(fake.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (reject, retry, enabled)", len(fake.calls))
	}
	if fake.calls[2].Thinking != "enabled" || fake.calls[2].MaxTokens != 3548 {
		t.Fatalf("ladder call = %+v, want enabled/3548", fake.calls[2])
	}

	// Memoized: disabled is tried once (transport would rewrite it in
	// production), then the ladder, no verdict re-logging path.
	if _, _, _, err := p.Complete(context.Background(), req); err != nil {
		t.Fatalf("second Complete: %v", err)
	}
	if len(fake.calls) != 5 {
		t.Fatalf("calls = %d, want 5", len(fake.calls))
	}
}

func TestThinkingFallbackPassesThroughOtherErrors(t *testing.T) {
	fake := &thinkingFakeProvider{}
	p := &thinkingFallbackProvider{inner: fake, model: "auto", verdict: &thinkingVerdict{openAI: true}}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{MaxTokens: 10}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if len(fake.calls) != 1 || fake.calls[0].MaxTokens != 10 {
		t.Fatalf("calls = %+v, want one untouched call", fake.calls)
	}
	if isThinkingDisableRejection(errors.New("openai: status 400: bad request")) {
		t.Fatal("generic 400 must not classify as thinking-disable rejection")
	}
}

func TestRewriteThinkingDisabledToLowEffort(t *testing.T) {
	var sent []byte
	base := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sent, _ = io.ReadAll(req.Body)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
	})
	verdict := &thinkingVerdict{openAI: true}
	transport := quotaAwareTransport{base: base, verdict: verdict}
	body := `{"model":"auto","max_tokens":1500,"thinking":{"type":"disabled"},"messages":[{"role":"user","content":"hi"}]}`

	// Verdict not tripped: body passes through byte-identical.
	req, _ := http.NewRequest(http.MethodPost, "https://example.invalid/v1/chat/completions", bytes.NewReader([]byte(body)))
	if _, err := transport.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if string(sent) != body {
		t.Fatalf("untripped body rewritten: %s", sent)
	}

	verdict.noDisable.Store(true)
	req, _ = http.NewRequest(http.MethodPost, "https://example.invalid/v1/chat/completions", bytes.NewReader([]byte(body)))
	if _, err := transport.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(sent, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["thinking"]; ok {
		t.Fatalf("thinking field survived rewrite: %s", sent)
	}
	if decoded["reasoning_effort"] != "low" {
		t.Fatalf("reasoning_effort = %v, want low (%s)", decoded["reasoning_effort"], sent)
	}
	if decoded["model"] != "auto" || decoded["max_tokens"] != float64(1500) {
		t.Fatalf("other fields disturbed: %s", sent)
	}
}
