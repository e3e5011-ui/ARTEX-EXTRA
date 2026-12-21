package postex

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func waitEvent(t *testing.T, f *fixture, action string) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-f.auditCh:
			if ev.Action == action {
				return
			}
		case <-timer.C:
			t.Fatalf("missing audit action %s", action)
		}
	}
}

func TestCallbackHTTPSourceTokenAndDigest(t *testing.T) {
	f := newFixture(t)
	f.p.Callbacks = true
	out := value(t, call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	l := f.s.leases[out["lease_id"].(string)]
	listener := l.listener.(*fakeListener)
	// net.Pipe is an in-memory pipe; it creates no OS socket or target request.
	server, client := net.Pipe()
	listener.accept <- remoteConn{server, "198.51.100.11"}
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("out-of-scope source accepted: n=%d err=%v", n, err)
	}
	_ = client.Close()
	for _, path := range []string{"wrong-token", l.token} {
		server, client := net.Pipe()
		listener.accept <- remoteConn{server, "198.51.100.10"}
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		mid := len(path) / 2
		if _, err := fmt.Fprintf(client, "GET /%s", path[:mid]); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(client, "%s HTTP/1.1\r\nHost: mock.invalid\r\n\r\n", path[mid:]); err != nil {
			t.Fatal(err)
		}
		response, err := io.ReadAll(client)
		_ = client.Close()
		if err != nil || !strings.Contains(string(response), "204 No Content") {
			t.Fatalf("bad mock response: %s %v", response, err)
		}
	}
	waitEvent(t, f, "http_observed")
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) != 1 {
		t.Fatalf("unexpected callbacks: %v", l.events)
	}
	if l.events[0]["sha256"] == "" || l.events[0]["bytes"].(int) == 0 {
		t.Fatal("callback evidence missing digest/count")
	}
}

func TestCallbackDNSUsesAllocatedUDPOnly(t *testing.T) {
	f := newFixture(t)
	f.p.Callbacks = true
	out := value(t, call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"dns"}`))
	l := f.s.leases[out["lease_id"].(string)]
	pc := l.packet.(*fakePacket)
	q := new(dns.Msg)
	q.SetQuestion(l.token+".lab.invalid.", dns.TypeA)
	data, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	pc.packets <- packet{data, &net.UDPAddr{IP: net.ParseIP("198.51.100.11"), Port: 30000}}
	pc.packets <- packet{data, &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 30000}}
	select {
	case reply := <-pc.writes:
		var response dns.Msg
		if response.Unpack(reply) != nil || response.Rcode != dns.RcodeNameError || response.RecursionAvailable {
			t.Fatal("unexpected DNS recursion/response")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mock DNS callback not handled")
	}
	waitEvent(t, f, "dns_observed")
	l.mu.Lock()
	count := len(l.events)
	l.mu.Unlock()
	if count != 1 {
		t.Fatalf("out-of-scope DNS source recorded: %d", count)
	}
	f.s.CloseTask(1, "task_end")
	select {
	case <-pc.closed:
	default:
		t.Fatal("UDP listener survived task end")
	}
}

func TestCallbackReverseTCPRecordsAcceptanceOnly(t *testing.T) {
	f := newFixture(t)
	f.p.Callbacks = true
	out := value(t, call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"reverse_tcp"}`))
	l := f.s.leases[out["lease_id"].(string)]
	server, client := net.Pipe()
	defer client.Close()
	l.listener.(*fakeListener).accept <- remoteConn{server, "198.51.100.10"}
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("reverse listener wrote data or ran an interactive protocol")
	}
	waitEvent(t, f, "accepted")
	if f.shellCalls.Load() != 0 || f.rpcCalls.Load() != 0 {
		t.Fatal("callback triggered payload/shell/RPC")
	}
}

func TestCallbackPolicyRevocationReapsWithoutRequests(t *testing.T) {
	f := newFixture(t)
	f.p.Callbacks = true
	value(t, call(t, named(t, f.s.CallbackTools(1, "worker"), "callback_allocate"), `{"target":"198.51.100.10","protocol":"http"}`))
	// Revocation now happens by narrowing scope: the capability flag no
	// longer gates, so flipping it cannot revoke a live lease. Excluding
	// the lease target from the operator scope must reap it.
	f.p.Targets = []string{"203.0.113.99"}
	f.s.Reap(context.Background(), time.Now())
	if len(f.s.leases) != 0 {
		t.Fatal("revoked listener survived reaper")
	}
}
