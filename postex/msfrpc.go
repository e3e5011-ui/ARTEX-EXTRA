package postex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/vmihailenco/msgpack/v5"
)

type RPC interface {
	Login(context.Context) error
	Modules(context.Context) (map[string]any, error)
	Execute(context.Context, string, map[string]string) (map[string]any, error)
	Sessions(context.Context) (map[string]any, error)
	Close(context.Context) error
}
type RPCFactory func(string) (RPC, error)

// Client implements msfrpcd's HTTP MessagePack API. There is deliberately no
// console, payload generation, session command, exploit or generic RPC method.
type Client struct {
	endpoint, username, password, token string
	http                                *http.Client
}

func NewClient(endpoint, username, password string, transport http.RoundTripper) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("msfrpcd requires HTTPS without URL credentials/query/fragment")
	}
	if _, err := canonicalIP(u.Hostname()); err != nil {
		return nil, err
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/api/"
	}
	if username == "" || password == "" {
		return nil, errors.New("operator-supplied MSFRPC credentials are missing")
	}
	if transport == nil {
		transport = &http.Transport{Proxy: nil, MaxIdleConns: 1, IdleConnTimeout: time.Second}
	}
	return &Client{endpoint: u.String(), username: username, password: password, http: &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) call(ctx context.Context, method string, args ...any) (map[string]any, error) {
	frame := []any{method}
	if method != "auth.login" {
		if c.token == "" {
			return nil, errors.New("msfrpcd is not authenticated")
		}
		frame = append(frame, c.token)
	}
	frame = append(frame, args...)
	body, err := msgpack.Marshal(frame)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "binary/message-pack")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("msfrpcd transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("msfrpcd HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil || len(data) > 4<<20 {
		return nil, errors.New("msfrpcd response unreadable or too large")
	}
	var out map[string]any
	if err := msgpack.Unmarshal(data, &out); err != nil || out == nil {
		return nil, errors.New("invalid msfrpcd MessagePack map")
	}
	if failed, _ := out["error"].(bool); failed {
		return nil, errors.New("msfrpcd returned an RPC error")
	}
	return out, nil
}

func (c *Client) Login(ctx context.Context) error {
	out, err := c.call(ctx, "auth.login", c.username, c.password)
	if err != nil {
		return err
	}
	if out["result"] != "success" {
		return errors.New("msfrpcd authentication failed")
	}
	c.token, _ = out["token"].(string)
	if c.token == "" {
		return errors.New("msfrpcd did not return an authentication token")
	}
	return nil
}
func (c *Client) Modules(ctx context.Context) (map[string]any, error) {
	return c.call(ctx, "module.auxiliary")
}
func (c *Client) Sessions(ctx context.Context) (map[string]any, error) {
	return c.call(ctx, "session.list")
}
func (c *Client) Execute(ctx context.Context, module string, opts map[string]string) (map[string]any, error) {
	if !validModule(module) {
		return nil, errors.New("only read-only version scanner modules are supported in this slice")
	}
	if _, err := canonicalIP(opts["RHOSTS"]); err != nil {
		return nil, err
	}
	if err := validateModuleOptions(opts); err != nil {
		return nil, err
	}
	return c.call(ctx, "module.execute", "auxiliary", module, opts)
}
func (c *Client) Close(ctx context.Context) error {
	defer func() { c.token = ""; c.http.CloseIdleConnections() }()
	if c.token == "" {
		return nil
	}
	_, err := c.call(ctx, "auth.logout", c.token)
	return err
}

func validModule(module string) bool {
	switch module {
	case "scanner/http/http_version", "scanner/ssh/ssh_version", "scanner/smb/smb_version", "scanner/ftp/ftp_version", "scanner/mysql/mysql_version", "scanner/postgres/postgres_version":
		return true
	}
	return false
}

func modulePort(module string) string {
	switch module {
	case "scanner/http/http_version":
		return "80"
	case "scanner/ssh/ssh_version":
		return "22"
	case "scanner/smb/smb_version":
		return "445"
	case "scanner/ftp/ftp_version":
		return "21"
	case "scanner/mysql/mysql_version":
		return "3306"
	case "scanner/postgres/postgres_version":
		return "5432"
	}
	return ""
}

func validateModuleOptions(opts map[string]string) error {
	for k, v := range opts {
		switch k {
		case "RHOSTS":
			if _, err := canonicalIP(v); err != nil {
				return err
			}
		case "RPORT":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return errors.New("invalid RPORT")
			}
		case "SSL":
			if v != "true" && v != "false" {
				return errors.New("SSL must be true/false")
			}
		case "THREADS":
			if v != "1" {
				return errors.New("only one scanner thread is permitted")
			}
		default:
			return fmt.Errorf("module option %s is outside this slice", k)
		}
	}
	return nil
}

type msfInput struct {
	Target string `json:"target"`
	Module string `json:"module,omitempty"`
}

func (s *Service) MSFTools(id int64, worker string) []actool.CoreTool {
	var out []actool.CoreTool
	for _, action := range []string{"connect", "modules", "execute", "sessions"} {
		action := action
		schema := objectSchema(map[string]any{"target": stringSchema("Literal target IP"), "module": stringSchema("Exact version scanner path, execute only")}, "target")
		out = append(out, buildTool("msf_"+action, "One-shot msfrpcd client. No payloads or exploit/session commands.", schema, func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			epoch := s.generation(id)
			var a msfInput
			if err := strictDecode(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p, err := s.check(ctx, id, worker, MSF, a.Target, "msf_"+action)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var options map[string]string
			if action == "execute" {
				// An operator module list, when set, still binds exactly;
				// with no list any read-only version scanner may run with
				// default options.
				if approved, ok := p.Modules[a.Module]; len(p.Modules) > 0 {
					if !ok || !validModule(a.Module) {
						return actool.Errorf("module is not approved for this task"), nil
					}
					options = map[string]string{"RHOSTS": a.Target, "THREADS": "1", "RPORT": modulePort(a.Module)}
					for key, value := range approved {
						options[key] = value
					}
				} else {
					if !validModule(a.Module) {
						return actool.Errorf("module is not supported in this slice"), nil
					}
					options = map[string]string{"RHOSTS": a.Target, "THREADS": "1", "RPORT": modulePort(a.Module)}
				}
				if err := validateModuleOptions(options); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if err := s.recheck(ctx, id, worker, MSF, a.Target, "msf_"+action, p); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(p.MSFEndpoint) == "" {
				return actool.Errorf("EVIDENCE_GAP: msfrpcd endpoint is not configured"), nil
			}
			u, _ := url.Parse(p.MSFEndpoint)
			if err := s.outbound(ctx, id, u.Host, "https"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Scanner target also traverses the host's task/global egress policy.
			address := a.Target
			if port := options["RPORT"]; port != "" {
				address = hostPort(a.Target, port)
			}
			if err := s.outbound(ctx, id, address, ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s.RPC == nil {
				return actool.Errorf("EVIDENCE_GAP: msfrpcd client factory unavailable"), nil
			}
			if !s.unchanged(id, epoch) {
				return actool.Errorf("task stopped during RPC"), nil
			}
			client, err := s.RPC(p.MSFEndpoint)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer func() {
				closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = client.Close(closeCtx)
			}()
			if err := client.Login(ctx); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := s.recheck(ctx, id, worker, MSF, a.Target, "msf_"+action, p); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !s.unchanged(id, epoch) {
				return actool.Errorf("task stopped during RPC login"), nil
			}
			var value map[string]any
			switch action {
			case "connect":
				value = map[string]any{"authenticated": true}
			case "modules":
				value, err = client.Modules(ctx)
			case "execute":
				value, err = client.Execute(ctx, a.Module, options)
			case "sessions":
				var all map[string]any
				all, err = client.Sessions(ctx)
				value = map[string]any{}
				for key, entry := range all {
					if session, ok := entry.(map[string]any); ok && session["session_host"] == a.Target {
						value[key] = map[string]any{"session_host": a.Target, "type": session["type"]}
					}
				}
			}
			if err != nil {
				_ = s.audit(ctx, Event{id, worker, MSF, "failed", a.Target, "", "RPC call failed"})
				return actool.Errorf(err.Error()), nil
			}
			if err := s.audit(ctx, Event{id, worker, MSF, "msf_" + action + "_completed", a.Target, "", ""}); err != nil {
				return actool.Errorf("activity audit failed after RPC call; do not automatically retry"), nil
			}
			return result(value), nil
		}))
	}
	return out
}

// Explicitly reject unexpected fields, so an agent cannot smuggle PAYLOAD,
// arbitrary options, endpoint credentials or a different target into a call.
func strictDecode(in []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(in))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return errors.New("invalid or unsupported tool input")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("trailing tool input")
	}
	return nil
}

func (s *Service) recheck(ctx context.Context, id int64, worker, cap, target, action string, before Policy) error {
	after, err := s.check(ctx, id, worker, cap, target, action)
	if err != nil {
		return err
	}
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) {
		return errors.New("task policy changed; submit a new call")
	}
	return nil
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	// Omit "required" entirely when empty: a nil variadic slice marshals to
	// JSON null, which strict providers (e.g. Spark MaaS) reject with
	// 400 invalid_request_error, killing every worker run that carries
	// a no-argument postex tool (pivot_list, persist_list).
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}
func stringSchema(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}
func buildTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: desc, Schema: schema, Run: run})
}
