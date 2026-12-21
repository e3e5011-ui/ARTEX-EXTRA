package postex

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/vmihailenco/msgpack/v5"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMSFMessagePackOneShotProtocol(t *testing.T) {
	var methods []string
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.String() != "https://198.51.100.20:55553/api/" || r.Header.Get("Content-Type") != "binary/message-pack" {
			t.Fatalf("invalid RPC request: %s %s", r.Method, r.URL)
		}
		body, _ := io.ReadAll(r.Body)
		var frame []any
		if err := msgpack.Unmarshal(body, &frame); err != nil {
			t.Fatal(err)
		}
		method := frame[0].(string)
		methods = append(methods, method)
		var out any = map[string]any{"result": "success"}
		switch method {
		case "auth.login":
			if len(frame) != 3 || frame[1] != "operator" || frame[2] != "mock-secret" {
				t.Fatal("invalid login frame")
			}
			out = map[string]any{"result": "success", "token": "mock-token"}
		case "module.auxiliary":
			out = map[string]any{"modules": []string{"scanner/http/http_version"}}
		case "session.list":
			out = map[string]any{"1": map[string]any{"session_host": "198.51.100.10", "type": "shell"}}
		case "module.execute":
			if len(frame) != 5 || frame[2] != "auxiliary" || frame[3] != "scanner/http/http_version" {
				t.Fatal("invalid module frame")
			}
			opts, ok := frame[4].(map[string]any)
			if !ok || opts["RHOSTS"] != "198.51.100.10" || opts["RPORT"] != "8080" {
				t.Fatalf("invalid approved options: %#v", frame[4])
			}
			out = map[string]any{"job_id": 7, "uuid": "mock-job"}
		case "auth.logout":
			if len(frame) != 3 || frame[2] != "mock-token" {
				t.Fatal("invalid logout frame")
			}
		default:
			t.Fatalf("unexpected method %s", method)
		}
		if method != "auth.login" && frame[1] != "mock-token" {
			t.Fatal("missing auth token")
		}
		data, _ := msgpack.Marshal(out)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), Header: make(http.Header)}, nil
	})
	c, err := NewClient("https://198.51.100.20:55553/", "operator", "mock-secret", rt)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Modules(ctx); err == nil {
		t.Fatal("unauthenticated call accepted")
	}
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Modules(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Execute(ctx, "scanner/http/http_version", map[string]string{"RHOSTS": "198.51.100.10", "RPORT": "8080"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sessions(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(methods, ",") != "auth.login,module.auxiliary,module.execute,session.list,auth.logout" || c.token != "" {
		t.Fatalf("unexpected RPC lifecycle: %v", methods)
	}
}

func TestMSFRejectsPayloadsEndpointsAndMalformedResponses(t *testing.T) {
	for _, endpoint := range []string{"http://198.51.100.20/", "https://localhost/", "https://198.51.100.20/?token=x", "https://user:pass@198.51.100.20/"} {
		if _, err := NewClient(endpoint, "u", "p", nil); err == nil {
			t.Fatalf("invalid endpoint accepted: %s", endpoint)
		}
	}
	if _, err := NewClient("https://198.51.100.20/", "", "", nil); err == nil {
		t.Fatal("missing credentials accepted")
	}
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
	}{
		{"redirect", 302, []byte("mock-secret")},
		{"HTTP error", 503, []byte("mock-secret")},
		{"bad frame", 200, []byte("not messagepack")},
		{"oversized", 200, make([]byte, (4<<20)+1)},
		{"authentication denied", 200, mustMessagePack(t, map[string]any{"result": "failure"})},
		{"RPC error", 200, mustMessagePack(t, map[string]any{"error": true, "error_message": "mock-secret"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(bytes.NewReader(tc.body)), Header: make(http.Header)}, nil
			})
			c, _ := NewClient("https://198.51.100.20/", "u", "p", rt)
			if err := c.Login(context.Background()); err == nil || strings.Contains(err.Error(), "mock-secret") {
				t.Fatalf("bad response accepted or secret leaked: %v", err)
			}
			if calls != 1 {
				t.Fatal("request was retried or redirected")
			}
		})
	}
	var calls int
	c, _ := NewClient("https://198.51.100.20/", "u", "p", roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		t.Fatal("invalid execution attempted RPC")
		return nil, nil
	}))
	for _, opts := range []map[string]string{{"RHOSTS": "198.51.100.10", "PAYLOAD": "never"}, {"RHOSTS": "target.example"}, {"RHOSTS": "198.51.100.10", "THREADS": "10"}} {
		if _, err := c.Execute(context.Background(), "scanner/http/http_version", opts); err == nil {
			t.Fatal("unsafe options accepted")
		}
	}
	if _, err := c.Execute(context.Background(), "exploit/mock", map[string]string{"RHOSTS": "198.51.100.10"}); err == nil {
		t.Fatal("exploit module accepted")
	}
	if calls != 0 {
		t.Fatal("invalid command reached transport")
	}
}

func mustMessagePack(t *testing.T, v any) []byte {
	t.Helper()
	b, err := msgpack.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
