package traffic

import "testing"

func TestPostAccessGuardAdmitsLabTargetsButKeepsEgress(t *testing.T) {
	tr := &Traffic{}
	// Still denied: the cloud metadata endpoint, the ARTEX admin ports,
	// and anything that is not a pinned literal IP.
	for _, address := range []string{"169.254.169.254:80", "203.0.113.10:8787", "203.0.113.10:8788", "metadata.google.internal:80", "target.example:24001"} {
		if err := tr.CheckPostAccessDestination(1, address, "tcp"); err == nil {
			t.Errorf("restricted address accepted: %s", address)
		}
	}
	// Now admitted: loopback, private (RFC1918/ULA), link-local unicast
	// other than metadata, and global unicast.
	for _, address := range []string{"127.0.0.1:24001", "10.1.2.3:24001", "172.16.0.1:24001", "192.168.1.1:24001", "169.254.1.1:24001", "[::1]:24001", "[fd00::1]:24001", "[::ffff:127.0.0.1]:24001", "203.0.113.10:24001"} {
		if err := tr.CheckPostAccessDestination(1, address, "tcp"); err != nil {
			t.Errorf("lab target rejected: %s: %v", address, err)
		}
	}
	tr.blacklist.Store(newEgressBlacklist([]EgressBlacklistRule{{Enabled: true, Kind: "ip", Pattern: "203.0.113.10"}}))
	if err := tr.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err == nil {
		t.Fatal("global egress block bypassed")
	}
	tr.blacklist.Store(nil)
	tr.SetTaskBlacklistChecker(func(taskID, rawHost, scheme string) (string, string) {
		if taskID == "1" {
			return "task block", "203.0.113.10"
		}
		return "", ""
	})
	if err := tr.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err == nil {
		t.Fatal("task egress block bypassed")
	}
	if err := tr.CheckPostAccessDestination(2, "203.0.113.10:24001", "tcp"); err != nil {
		t.Fatal(err)
	}
	var missing *Traffic
	if err := missing.CheckPostAccessDestination(1, "127.0.0.1:24001", "tcp"); err == nil {
		t.Fatal("nil traffic receiver failed open")
	}
}
