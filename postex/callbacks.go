package postex

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
	"github.com/miekg/dns"
)

type ListenFunc func(context.Context, string, string) (net.Listener, error)
type ListenPacketFunc func(context.Context, string, string) (net.PacketConn, error)

type lease struct {
	taskID                                       int64
	worker, target, id, protocol, address, token string
	port                                         int
	expires                                      time.Time
	listener                                     net.Listener
	packet                                       net.PacketConn
	mu                                           sync.Mutex
	connections                                  map[net.Conn]bool
	events                                       []map[string]any
	closed                                       bool
}

type callbackInput struct {
	Target   string `json:"target"`
	Protocol string `json:"protocol,omitempty"`
	LeaseID  string `json:"lease_id,omitempty"`
}

func (s *Service) CallbackTools(id int64, worker string) []actool.CoreTool {
	var out []actool.CoreTool
	for _, action := range []string{"allocate", "status", "close"} {
		action := action
		schema := objectSchema(map[string]any{"target": stringSchema("Literal target IP"), "protocol": stringSchema("http | dns | reverse_tcp (allocate only)"), "lease_id": stringSchema("Task/worker-owned lease identifier")}, "target")
		out = append(out, buildTool("callback_"+action, "Only use the assigned callback address/port. Other ports are not provisioned. No payload execution or automatic shell handoff.", schema, func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			epoch := s.generation(id)
			var a callbackInput
			if err := strictDecode(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			p, err := s.check(ctx, id, worker, Callbacks, a.Target, "callback_"+action)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if action == "allocate" {
				if a.Protocol != "http" && a.Protocol != "dns" && a.Protocol != "reverse_tcp" {
					return actool.Errorf("protocol must be http, dns or reverse_tcp"), nil
				}
				if err := s.recheck(ctx, id, worker, Callbacks, a.Target, "callback_allocate", p); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if !s.unchanged(id, epoch) {
					return actool.Errorf("task resources stopped"), nil
				}
				l, err := s.allocate(ctx, id, worker, a, p)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.recheck(ctx, id, worker, Callbacks, a.Target, "callback_allocate", p); err != nil {
					s.closeLease(l.id, "policy_or_task_changed")
					return actool.Errorf(err.Error()), nil
				}
				if !s.unchanged(id, epoch) {
					s.closeLease(l.id, "task_stopped_during_allocation")
					return actool.Errorf("task resources stopped during allocation"), nil
				}
				return result(map[string]any{"lease_id": l.id, "protocol": l.protocol, "address": l.address, "lport": l.port, "token": l.token, "http_path": "/" + l.token, "dns_label": l.token, "expires_at": l.expires, "instruction": "Only this allocated address/port is provisioned; use it as LPORT. External NAT/forwarding/DNS delegation requires operator setup. reverse_tcp records acceptance only; no payload or shell execution."}), nil
			}
			s.mu.Lock()
			l := s.leases[a.LeaseID]
			s.mu.Unlock()
			if l == nil || l.taskID != id || l.worker != worker || l.target != a.Target {
				return actool.Errorf("callback lease is not owned by this task/worker/target"), nil
			}
			if action == "close" {
				s.closeLease(l.id, "operator_close")
				return result(map[string]any{"closed": l.id}), nil
			}
			l.mu.Lock()
			events := append([]map[string]any{}, l.events...)
			l.mu.Unlock()
			return result(map[string]any{"lease_id": l.id, "events": events, "expires_at": l.expires}), nil
		}))
	}
	return out
}

func hostPort(ip, port string) string { return net.JoinHostPort(ip, port) }

func (s *Service) allocate(ctx context.Context, id int64, worker string, a callbackInput, p Policy) (*lease, error) {
	network := "tcp"
	if a.Protocol == "dns" {
		network = "udp"
	}
	s.mu.Lock()
	// Lock reservation and binding together: two tasks can never both be issued
	// the same protocol/port, including when bind addresses overlap/wildcard.
	defer s.mu.Unlock()
	for _, port := range effectivePorts(p) {
		occupied := false
		for _, old := range s.leases {
			oldNet := "tcp"
			if old.protocol == "dns" {
				oldNet = "udp"
			}
			// Port 0 is ephemeral: the OS assigns distinct ports, so two
			// ephemeral reservations never conflict with each other.
			if port != 0 && old.port == port && oldNet == network {
				occupied = true
				break
			}
		}
		if occupied {
			continue
		}
		advertised := hostPort(effectiveCallbackIP(p), strconv.Itoa(port))
		if err := s.outbound(ctx, id, advertised, network); err != nil {
			return nil, err
		}
		l := &lease{taskID: id, worker: worker, target: a.Target, id: uuid.NewString(), protocol: a.Protocol, address: advertised, token: strings.ReplaceAll(uuid.NewString(), "-", ""), port: port, expires: effectiveExpiry(p), connections: map[net.Conn]bool{}}
		bind := hostPort(effectiveBindIP(p), strconv.Itoa(port))
		var err error
		if network == "tcp" {
			if s.Listen == nil {
				return nil, errors.New("listener factory unavailable")
			}
			l.listener, err = s.Listen(ctx, network, bind)
		} else {
			if s.ListenPacket == nil {
				return nil, errors.New("packet listener factory unavailable")
			}
			l.packet, err = s.ListenPacket(ctx, network, bind)
		}
		if err != nil {
			continue
		} // OS-reserved ports are never handed to an agent.
		// An ephemeral (0) port is assigned by the OS; record the real one.
		if port == 0 {
			if l.listener != nil {
				if addr, ok := l.listener.Addr().(*net.TCPAddr); ok {
					port = addr.Port
				}
			} else if l.packet != nil {
				if addr, ok := l.packet.LocalAddr().(*net.UDPAddr); ok {
					port = addr.Port
				}
			}
			l.port = port
			l.address = hostPort(effectiveCallbackIP(p), strconv.Itoa(port))
		}
		if err := s.audit(ctx, Event{id, worker, Callbacks, "allocated", a.Target, l.id, l.address}); err != nil {
			if l.listener != nil {
				_ = l.listener.Close()
			}
			if l.packet != nil {
				_ = l.packet.Close()
			}
			return nil, err
		}
		s.leases[l.id] = l
		if l.listener != nil {
			go s.acceptLoop(l)
		} else {
			go s.packetLoop(l)
		}
		return l, nil
	}
	return nil, errors.New("no callback port is available")
}

func (s *Service) callbackAllowed(l *lease, remote net.Addr) bool {
	if remote == nil {
		return false
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	ip, err := canonicalIP(host)
	target, _ := canonicalIP(l.target)
	if err != nil || ip != target {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	p, err := s.h.Load(ctx, l.taskID)
	if err != nil || !p.Enabled(Callbacks) || !p.contains(l.target) || !time.Now().Before(l.expires) || p.Validate(time.Now()) != nil || s.h.Active(ctx, l.taskID) != nil {
		return false
	}
	if l.address != hostPort(effectiveCallbackIP(p), strconv.Itoa(l.port)) {
		return false
	}
	// With no operator port list any port is provisioned; with a list the
	// lease port must be one of it.
	approvedPort := len(p.Ports) == 0
	for _, port := range p.Ports {
		if port == l.port {
			approvedPort = true
		}
	}
	network := "tcp"
	if l.protocol == "dns" {
		network = "udp"
	}
	return approvedPort && s.outbound(ctx, l.taskID, l.address, network) == nil
}

func (s *Service) acceptLoop(l *lease) {
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			return
		}
		if !s.callbackAllowed(l, conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		l.mu.Lock()
		if l.closed || len(l.connections) >= 8 {
			l.mu.Unlock()
			_ = conn.Close()
			continue
		}
		l.connections[conn] = true
		l.mu.Unlock()
		go func() {
			defer func() { _ = conn.Close(); l.mu.Lock(); delete(l.connections, conn); l.mu.Unlock() }()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if l.protocol == "reverse_tcp" {
				s.recordCallback(l, nil, "accepted")
				return
			}
			capture := new(bytes.Buffer)
			request, err := http.ReadRequest(bufio.NewReader(io.TeeReader(io.LimitReader(conn, 4096), capture)))
			// Only a parsed HTTP request with the exact lease path is evidence;
			// fragmented headers use bounded reads and only a digest is persisted.
			if err == nil && request.URL.Path == "/"+l.token {
				s.recordCallback(l, capture.Bytes(), "http_observed")
			}
			_, _ = conn.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		}()
	}
}

func (s *Service) packetLoop(l *lease) {
	buf := make([]byte, 4096)
	for {
		n, remote, err := l.packet.ReadFrom(buf)
		if err != nil {
			return
		}
		if !s.callbackAllowed(l, remote) {
			continue
		}
		var query dns.Msg
		if query.Unpack(buf[:n]) != nil || query.Response || len(query.Question) != 1 {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(query.Question[0].Name), l.token+".") {
			continue
		}
		s.recordCallback(l, buf[:n], "dns_observed")
		// No recursion, forwarding, resolution or outbound lookup is performed.
		reply := new(dns.Msg)
		reply.SetRcode(&query, dns.RcodeNameError)
		if data, err := reply.Pack(); err == nil && len(data) <= n {
			_, _ = l.packet.WriteTo(data, remote)
		}
	}
}

func (s *Service) recordCallback(l *lease, data []byte, kind string) {
	l.mu.Lock()
	full := l.closed || len(l.events) >= 128
	l.mu.Unlock()
	if full {
		return
	}
	digest := sha256.Sum256(data)
	event := map[string]any{"kind": kind, "bytes": len(data), "sha256": hex.EncodeToString(digest[:]), "at": time.Now().UTC()}
	if err := s.audit(context.Background(), Event{l.taskID, l.worker, Callbacks, kind, l.target, l.id, fmt.Sprintf("bytes=%d sha256=%s", len(data), event["sha256"])}); err != nil {
		return
	}
	l.mu.Lock()
	if len(l.events) < 128 {
		l.events = append(l.events, event)
	}
	l.mu.Unlock()
}

func (s *Service) closeLease(id, reason string) {
	s.mu.Lock()
	l := s.leases[id]
	delete(s.leases, id)
	s.mu.Unlock()
	if l == nil {
		return
	}
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	if l.listener != nil {
		_ = l.listener.Close()
	}
	if l.packet != nil {
		_ = l.packet.Close()
	}
	l.mu.Lock()
	for conn := range l.connections {
		_ = conn.Close()
	}
	l.mu.Unlock()
	_ = s.audit(context.Background(), Event{l.taskID, l.worker, Callbacks, "closed", l.target, l.id, reason})
}
