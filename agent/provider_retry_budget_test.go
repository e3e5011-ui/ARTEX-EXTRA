package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestProviderConnectRetryBudgetAcrossFormats(t *testing.T) {
	for _, format := range []string{"openai", "openai-responses", "anthropic", "gemini"} {
		for _, rule := range []struct {
			name     string
			attempts int
			requests int32
		}{
			{"default", 0, 3}, // initial call + two retries
			{"disabled", -1, 1},
			{"override", 4, 5},
		} {
			t.Run(format+"/"+rule.name, func(t *testing.T) {
				var requests atomic.Int32
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":{"message":"local fixture unavailable"}}`)
				}))
				defer upstream.Close()
				cfg := ConfigFrom(format, "fixture-model", upstream.URL, "fixture-key", "")
				cfg.Retry = RetryConfig{ConnectAttempts: rule.attempts, ConnectInterval: time.Millisecond}
				provider, err := cfg.NewProvider()
				if err != nil {
					t.Fatal(err)
				}
				var streamErr error
				for _, err := range provider.Stream(t.Context(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("local fixture")}}) {
					if err != nil {
						streamErr = err
					}
				}
				if streamErr == nil || requests.Load() != rule.requests {
					t.Fatalf("requests=%d want=%d err=%v", requests.Load(), rule.requests, streamErr)
				}
			})
		}
	}
}

func TestProviderEmptyRetryBudgetUnchanged(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"stop"}]}`)
	}))
	defer upstream.Close()
	cfg := ConfigFrom("openai", "fixture-model", upstream.URL, "fixture-key", "")
	cfg.Retry.EmptyInterval = time.Millisecond
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = provider.Complete(t.Context(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("local empty fixture")}})
	if requests.Load() != 3 {
		t.Fatalf("empty response requests=%d, want initial + 2 retries", requests.Load())
	}
}
