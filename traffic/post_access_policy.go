package traffic

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PostAccessPolicy owns the outbound rules used by post-access tools without
// depending on the recording proxy, its SQLite index, or a listening socket.
// Server keeps one policy alive even when capture is disabled, so global and
// task blacklists remain enforceable for postex policy validation.
type PostAccessPolicy struct {
	blacklist atomic.Pointer[egressBlacklist]
	attrMu    sync.RWMutex
	taskFn    TaskBlacklistChecker
	blockLog  *blockEventLog
}

// NewPostAccessPolicy returns an empty policy. An empty policy still enforces
// the literal-IP, reserved-address, metadata and ARTEX admin-port rules.
func NewPostAccessPolicy() *PostAccessPolicy {
	return &PostAccessPolicy{blockLog: &blockEventLog{}}
}

// SetEgressBlacklist hot-reloads the global rules used by post-access tools.
func (p *PostAccessPolicy) SetEgressBlacklist(rules []EgressBlacklistRule) {
	if p == nil {
		return
	}
	p.blacklist.Store(newEgressBlacklist(rules))
}

// SetTaskBlacklistChecker installs the task-scoped rule evaluator.
func (p *PostAccessPolicy) SetTaskBlacklistChecker(fn TaskBlacklistChecker) {
	if p == nil {
		return
	}
	p.attrMu.Lock()
	p.taskFn = fn
	p.attrMu.Unlock()
}

// BlockEvents returns recent post-access blacklist denials, newest first.
func (p *PostAccessPolicy) BlockEvents(limit int) []EgressBlockEvent {
	if p == nil || p.blockLog == nil {
		return []EgressBlockEvent{}
	}
	return p.blockLog.List(limit)
}

// ClearBlockEvents clears the in-memory post-access denial ring buffer.
func (p *PostAccessPolicy) ClearBlockEvents() {
	if p == nil || p.blockLog == nil {
		return
	}
	p.blockLog.Clear()
}

// CheckPostAccessDestination applies the post-access address rules and then
// the global and task blacklists. A nil policy fails closed.
func (p *PostAccessPolicy) CheckPostAccessDestination(taskID int64, address, scheme string) error {
	if p == nil {
		return fmt.Errorf("post-access outbound policy unavailable")
	}
	p.attrMu.RLock()
	taskFn := p.taskFn
	p.attrMu.RUnlock()
	return checkPostAccessDestination(taskID, address, scheme, p.blacklist.Load(), taskFn, p.blockLog)
}

// CheckPostAccessDestination keeps the recording-proxy receiver compatible.
// New server code should use PostAccessPolicy so rules remain available when
// Traffic itself is disabled.
func (t *Traffic) CheckPostAccessDestination(taskID int64, address, scheme string) error {
	if t == nil {
		return fmt.Errorf("post-access outbound policy unavailable")
	}
	t.attrMu.RLock()
	taskFn := t.taskBlacklistFn
	t.attrMu.RUnlock()
	return checkPostAccessDestination(taskID, address, scheme, t.blacklist.Load(), taskFn, t.blockLog)
}

func checkPostAccessDestination(taskID int64, address, scheme string, blacklist *egressBlacklist, taskFn TaskBlacklistChecker, log *blockEventLog) error {
	host, port := splitHostAndPort(address)
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return fmt.Errorf("post-access endpoint must use a pinned literal IP")
	}
	if reason := postAccessIPDenied(ip); reason != "" {
		return fmt.Errorf("post-access destination: %s", reason)
	}
	if port == "8787" || port == "8788" {
		return fmt.Errorf("ARTEX admin callback/RPC port is blocked")
	}
	if blacklist != nil {
		if match := blacklist.Check(address, scheme); match != nil {
			log.Record(EgressBlockEvent{
				At: time.Now().UTC(), Host: host, Port: port, Scope: "postex",
				OwnerID: strconv.FormatInt(taskID, 10), Reason: match.Reason,
				RuleKind: match.RuleKind, RuleID: match.RuleID, Pattern: match.Pattern, Source: match.Source,
			})
			return fmt.Errorf("post-access egress blacklist: %s", match.Reason)
		}
	}
	if taskFn != nil {
		if reason, pattern := taskFn(strconv.FormatInt(taskID, 10), address, scheme); reason != "" {
			log.Record(EgressBlockEvent{
				At: time.Now().UTC(), Host: host, Port: port, Scope: "postex",
				OwnerID: strconv.FormatInt(taskID, 10), Reason: reason,
				RuleKind: "task", Pattern: pattern, Source: "task",
			})
			return fmt.Errorf("post-access task egress blacklist: %s (%s)", reason, pattern)
		}
	}
	return nil
}

// postAccessIPDenied returns a reason when a literal IP may not be a
// post-access destination. Allowed: loopback, RFC1918/ULA private,
// link-local unicast (except the cloud metadata endpoint), and global
// unicast. Denied: unspecified, multicast, reserved ranges, and the cloud
// metadata endpoint 169.254.169.254.
func postAccessIPDenied(ip net.IP) string {
	addr, err := netip.ParseAddr(ip.String())
	if err != nil {
		return fmt.Sprintf("unparseable address %s", ip.String())
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return fmt.Sprintf("unspecified address %s is blocked", addr)
	}
	if addr.IsMulticast() {
		return fmt.Sprintf("multicast address %s is blocked", addr)
	}
	if addr == netip.MustParseAddr("169.254.169.254") {
		return "cloud metadata endpoint 169.254.169.254 is blocked"
	}
	// Reserved ranges: 0.0.0.0/8 ("this network") and 240.0.0.0/4.
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b[0] >= 240 {
			return fmt.Sprintf("reserved address %s is blocked", addr)
		}
	}
	return ""
}
