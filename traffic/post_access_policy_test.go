package traffic

import "testing"

func TestPostAccessPolicyEnforcesBlacklistsWithoutTraffic(t *testing.T) {
	policy := NewPostAccessPolicy()
	policy.SetEgressBlacklist([]EgressBlacklistRule{{Enabled: true, Kind: "ip", Pattern: "203.0.113.10"}})
	policy.SetTaskBlacklistChecker(func(taskID, rawHost, scheme string) (string, string) {
		if taskID == "1" && rawHost == "198.51.100.10:24001" {
			return "task block", "198.51.100.10"
		}
		return "", ""
	})

	if err := policy.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err == nil {
		t.Fatal("global blacklist bypassed without a Traffic instance")
	}
	if err := policy.CheckPostAccessDestination(1, "198.51.100.10:24001", "tcp"); err == nil {
		t.Fatal("task blacklist bypassed without a Traffic instance")
	}
	if err := policy.CheckPostAccessDestination(2, "198.51.100.10:24001", "tcp"); err != nil {
		t.Fatalf("task blacklist applied to the wrong task: %v", err)
	}
	if err := policy.CheckPostAccessDestination(1, "127.0.0.1:24001", "tcp"); err != nil {
		t.Fatalf("valid lab target rejected: %v", err)
	}

	events := policy.BlockEvents(10)
	if len(events) != 2 {
		t.Fatalf("expected two policy block events, got %d: %+v", len(events), events)
	}
	if events[0].Scope != "postex" || events[0].OwnerID != "1" {
		t.Fatalf("policy event lost task attribution: %+v", events[0])
	}
}

func TestPostAccessPolicyKeepsPureAddressGuards(t *testing.T) {
	policy := NewPostAccessPolicy()
	for _, address := range []string{"169.254.169.254:80", "127.0.0.1:8787", "target.example:24001", "0.0.0.0:24001", "[ff02::1]:24001"} {
		if err := policy.CheckPostAccessDestination(1, address, "tcp"); err == nil {
			t.Errorf("restricted address accepted: %s", address)
		}
	}
	for _, address := range []string{"127.0.0.1:24001", "10.1.2.3:24001", "192.168.1.1:24001", "169.254.1.1:24001", "[::1]:24001", "[fd00::1]:24001"} {
		if err := policy.CheckPostAccessDestination(1, address, "tcp"); err != nil {
			t.Errorf("lab target rejected: %s: %v", address, err)
		}
	}
}

func TestPostAccessPolicyHotReloadAndNilFailClosed(t *testing.T) {
	policy := NewPostAccessPolicy()
	if err := policy.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err != nil {
		t.Fatalf("empty policy rejected a valid target: %v", err)
	}
	policy.SetEgressBlacklist([]EgressBlacklistRule{{Enabled: true, Kind: "cidr", Pattern: "203.0.113.0/24"}})
	if err := policy.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err == nil {
		t.Fatal("hot-loaded CIDR rule was not enforced")
	}
	policy.SetEgressBlacklist(nil)
	if err := policy.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err != nil {
		t.Fatalf("cleared blacklist remained active: %v", err)
	}

	var missing *PostAccessPolicy
	if err := missing.CheckPostAccessDestination(1, "127.0.0.1:24001", "tcp"); err == nil {
		t.Fatal("nil policy failed open")
	}
}
