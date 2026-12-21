package honeydetect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestEvaluateRules(t *testing.T) {
	port, zero := 8080, 0
	view := ServiceView{
		Port: 8080, Banner: "SSH-2.0-Example", Title: "Example Login",
		Body: "<script src=\"/X.JS\"></script>", CertSubject: "O=Example Team",
		CertIssuer: "CN=Example CA", FaviconHash: "abc123",
	}
	tests := []struct {
		name string
		rule MatchRule
		hit  bool
	}{
		{"empty", MatchRule{}, false},
		{"banner", MatchRule{BannerSubstr: "ssh-2.0-example"}, true},
		{"missing banner", MatchRule{BannerSubstr: "OpenSSH"}, false},
		{"title", MatchRule{HTTPTitleSubstr: "EXAMPLE LOGIN"}, true},
		{"body", MatchRule{HTTPBodySubstr: "x.js"}, true},
		{"subject", MatchRule{CertSubjectSubstr: "example team"}, true},
		{"issuer", MatchRule{CertIssuerSubstr: "example ca"}, true},
		{"favicon", MatchRule{FaviconHash: "abc123"}, true},
		{"favicon exact", MatchRule{FaviconHash: "abc"}, false},
		{"favicon case", MatchRule{FaviconHash: "ABC123"}, false},
		{"port only", MatchRule{Port: &port}, true},
		{"zero port is set", MatchRule{Port: &zero}, false},
		{"port and body", MatchRule{Port: &port, HTTPBodySubstr: "X.JS"}, true},
		{"all fields", MatchRule{Port: &port, BannerSubstr: "example", HTTPTitleSubstr: "login", HTTPBodySubstr: "x.js", CertSubjectSubstr: "team", CertIssuerSubstr: "ca", FaviconHash: "abc123"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score, evidence := Evaluate(view, []Signature{{Name: "test", Product: "Example", Confidence: 0.95, Match: tt.rule}})
			if tt.hit {
				if score != 0.95 || !reflect.DeepEqual(evidence, []string{"test(Example, 0.95)"}) {
					t.Fatalf("got (%v, %v)", score, evidence)
				}
			} else if score != 0 || len(evidence) != 0 {
				t.Fatalf("unexpected match: (%v, %v)", score, evidence)
			}
		})
	}
}

func TestEvaluateAND(t *testing.T) {
	port := 8080
	view := ServiceView{Port: port, Banner: "banner", Title: "title", Body: "body", CertSubject: "subject", CertIssuer: "issuer", FaviconHash: "hash"}
	rule := MatchRule{Port: &port, BannerSubstr: "banner", HTTPTitleSubstr: "title", HTTPBodySubstr: "body", CertSubjectSubstr: "subject", CertIssuerSubstr: "issuer", FaviconHash: "hash"}
	// Independently remove each observation: every populated rule condition matters.
	for _, field := range []string{"Port", "Banner", "Title", "Body", "CertSubject", "CertIssuer", "FaviconHash"} {
		t.Run(field, func(t *testing.T) {
			missing := view
			value := reflect.ValueOf(&missing).Elem().FieldByName(field)
			value.Set(reflect.Zero(value.Type()))
			if score, evidence := Evaluate(missing, []Signature{{Confidence: 0.99, Match: rule}}); score != 0 || len(evidence) != 0 {
				t.Fatalf("matched without %s: (%v, %v)", field, score, evidence)
			}
		})
	}
}

func TestEvaluateMaximumAndEvidenceOrder(t *testing.T) {
	sigs := []Signature{
		{Name: "first", Product: "A", Confidence: 0.99, Match: MatchRule{BannerSubstr: "ssh"}},
		{Name: "second", Product: "B", Confidence: 0.85, Match: MatchRule{BannerSubstr: "ssh"}},
		{Name: "miss", Product: "C", Confidence: 1, Match: MatchRule{BannerSubstr: "http"}},
	}
	score, evidence := Evaluate(ServiceView{Banner: "SSH"}, sigs)
	if score != 0.99 || !reflect.DeepEqual(evidence, []string{"first(A, 0.99)", "second(B, 0.85)"}) {
		t.Fatalf("got (%v, %v)", score, evidence)
	}
	if score, evidence := Evaluate(ServiceView{}, nil); score != 0 || len(evidence) != 0 {
		t.Fatalf("nil signatures matched: (%v, %v)", score, evidence)
	}
}

func TestEmbedded(t *testing.T) {
	sigs, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) < 11 {
		t.Fatalf("expected at least eleven signatures, got %d", len(sigs))
	}
	names := make(map[string]bool)
	for _, sig := range sigs {
		if strings.TrimSpace(sig.Name) == "" || strings.TrimSpace(sig.Product) == "" || strings.TrimSpace(sig.Source) == "" {
			t.Errorf("missing provenance: %+v", sig)
		}
		if sig.Confidence < 0.85 || sig.Confidence > 0.99 {
			t.Errorf("invalid confidence: %+v", sig)
		}
		if names[sig.Name] {
			t.Errorf("duplicate signature name: %s", sig.Name)
		}
		names[sig.Name] = true
	}
	if score, evidence := Evaluate(ServiceView{Port: 22, Banner: "SSH-2.0-OpenSSH_9.9p2 Ubuntu-1"}, sigs); score != 0 || len(evidence) != 0 {
		t.Fatalf("modern OpenSSH matched: (%v, %v)", score, evidence)
	}
	// Callers cannot mutate future copies of the embedded defaults.
	sigs[0].Name = "modified"
	fresh, err := Embedded()
	if err != nil || fresh[0].Name == "modified" {
		t.Fatalf("defaults not independent: %v", err)
	}
}

func TestEmbeddedFingerprints(t *testing.T) {
	sigs, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		view    ServiceView
		product string
		score   float64
	}{
		{ServiceView{Banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"}, "Cowrie", 0.99},
		{ServiceView{Banner: "SSH-2.0-OpenSSH_5.1p1 Debian-4"}, "OpenCanary", 0.95},
		{ServiceView{Banner: "Server: Apache/2.2.22 (Ubuntu)"}, "OpenCanary", 0.85},
		{ServiceView{Banner: "5.5.43-0ubuntu0.14.04.1"}, "OpenCanary", 0.85},
		{ServiceView{CertSubject: "O=Nepenthes Development Team"}, "Dionaea", 0.95},
		{ServiceView{Port: 8080, Body: "<script src='/x.js'></script>"}, "HFish", 0.85},
		{ServiceView{Body: "<h2>Blog Comments</h2>"}, "Glastopf", 0.85},
	}
	for _, tt := range tests {
		t.Run(tt.product+tt.view.Banner, func(t *testing.T) {
			score, evidence := Evaluate(tt.view, sigs)
			if score != tt.score || len(evidence) != 1 || !strings.Contains(evidence[0], "("+tt.product+",") {
				t.Fatalf("got (%v, %v)", score, evidence)
			}
		})
	}
	if score, evidence := Evaluate(ServiceView{Port: 80, Body: "x.js"}, sigs); score != 0 || len(evidence) != 0 {
		t.Fatalf("HFish matched on wrong port: (%v, %v)", score, evidence)
	}
}

func TestExtendedFingerprints(t *testing.T) {
	sigs, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	const stats = "STAT pid 2345\r\nSTAT rusage_user 0.550000\r\nSTAT rusage_system 0.253000\r\nEND\r\n"
	tests := []struct {
		name     string
		view     ServiceView
		evidence string
	}{
		{"FTP greeting", ServiceView{Port: 21, Banner: "220 FTP server ready\r\n"}, "opencanary-default-ftp(OpenCanary, 0.85)"},
		{"FTP case insensitive", ServiceView{Port: 21, Banner: "220 ftp SERVER READY\r\n"}, "opencanary-default-ftp(OpenCanary, 0.85)"},
		{"FTP wrong port", ServiceView{Port: 2121, Banner: "220 FTP server ready\r\n"}, ""},
		{"FTP other greeting", ServiceView{Port: 21, Banner: "220 Welcome to Pure-FTPd\r\n"}, ""},
		{"memcache fixed pair", ServiceView{Port: 11211, Banner: stats}, "dionaea-memcache-fixed-rusage(Dionaea, 0.85)"},
		{"memcache wrong port", ServiceView{Port: 11212, Banner: stats}, ""},
		{"memcache changed user time", ServiceView{Port: 11211, Banner: strings.Replace(stats, "0.550000", "0.550001", 1)}, ""},
		{"memcache changed system time", ServiceView{Port: 11211, Banner: strings.Replace(stats, "0.253000", "0.253001", 1)}, ""},
		{"memcache missing second stat", ServiceView{Port: 11211, Banner: "STAT rusage_user 0.550000\r\nEND\r\n"}, ""},
		{"memcache ordinary version", ServiceView{Port: 11211, Banner: "STAT version 1.4.25\r\nSTAT libevent 2.0.22-stable\r\nEND\r\n"}, ""},
		// S7 SZL strings are embedded in binary packets, not only text banners.
		{"S7 binary response", ServiceView{Port: 102, Banner: "\x03\x00\x00\x80\x00\x04Original Siemens Equipment\x00\x00"}, "conpot-s7-default-copyright(Conpot, 0.85)"},
		{"S7 alternate default port", ServiceView{Port: 10201, Banner: "\x00\x04Original Siemens Equipment\x00"}, "conpot-s7-default-copyright(Conpot, 0.85)"},
		{"S7 other copyright", ServiceView{Port: 102, Banner: "\x00\x04Copyright Siemens AG\x00"}, ""},
		{"S7 module type alone", ServiceView{Port: 102, Banner: "IM151-8 PN/DP CPU"}, ""},
		{"ENIP identity response", ServiceView{Port: 44818, Banner: "\x63\x00\x00\x001756-L61/B LOGIX5561\xff"}, "conpot-enip-default-product(Conpot, 0.85)"},
		{"ENIP wrong port", ServiceView{Port: 80, Banner: "1756-L61/B LOGIX5561"}, ""},
		{"ENIP other product", ServiceView{Port: 44818, Banner: "1756-L62/B LOGIX5562"}, ""},
		{"unverified Telnet response", ServiceView{Port: 23, Banner: "test\r\n", Body: "test\r\n"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score, evidence := Evaluate(tt.view, sigs)
			if tt.evidence == "" {
				if score != 0 || len(evidence) != 0 {
					t.Fatalf("unexpected match: (%v, %v)", score, evidence)
				}
				return
			}
			if score != 0.85 || !reflect.DeepEqual(evidence, []string{tt.evidence}) {
				t.Fatalf("got (%v, %v), want (0.85, [%s])", score, evidence, tt.evidence)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	defaults, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, content := range []string{"{", "{}", `[{"confidence":"bad"}]`} {
		path := filepath.Join(dir, "invalid.json")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := Load(path)
		if err != nil || !reflect.DeepEqual(got, defaults) {
			t.Fatalf("invalid JSON fallback: %v, %v", got, err)
		}
	}
	got, err := Load(filepath.Join(dir, "missing.json"))
	if err != nil || !reflect.DeepEqual(got, defaults) {
		t.Fatalf("missing file fallback: %v, %v", got, err)
	}
	custom := []Signature{{Name: "custom", Product: "Test", Source: "test", Confidence: 0.9, Match: MatchRule{BannerSubstr: "test"}}}
	data, err := json.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = Load(path)
	if err != nil || !reflect.DeepEqual(got, custom) {
		t.Fatalf("custom signatures: %v, %v", got, err)
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = Load(path)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty signature array: %v, %v", got, err)
	}
}
