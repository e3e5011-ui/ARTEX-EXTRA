package server

import (
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestManagerPostAccessPolicyDoesNotRequireTraffic(t *testing.T) {
	m := &Manager{}
	policy := m.PostAccessPolicy()
	if policy == nil {
		t.Fatal("manager did not create a post-access policy")
	}
	if m.traffic != nil {
		t.Fatal("test unexpectedly created a recording proxy")
	}
	if again := m.PostAccessPolicy(); again != policy {
		t.Fatal("manager returned a different policy instance")
	}

	policy.SetEgressBlacklist([]traffic.EgressBlacklistRule{{Enabled: true, Kind: "ip", Pattern: "203.0.113.10"}})
	if err := policy.CheckPostAccessDestination(1, "203.0.113.10:24001", "tcp"); err == nil {
		t.Fatal("global blacklist was not enforced without traffic capture")
	}
	if err := policy.CheckPostAccessDestination(1, "127.0.0.1:24001", "tcp"); err != nil {
		t.Fatalf("valid lab target rejected without traffic capture: %v", err)
	}
}
