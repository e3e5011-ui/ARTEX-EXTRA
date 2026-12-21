package vulndb

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Opt-in integration test against the actual supplemented DB copy. It performs
// only read-only package calls; the referenced PoCs are never opened or run.
func TestSupplementDatabase(t *testing.T) {
	path := os.Getenv("VULNDB_SUPPLEMENT_DB")
	if path == "" {
		t.Skip("set VULNDB_SUPPLEMENT_DB to check the reviewed supplement")
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = "CVE-2026-142748"
	record, err := db.LookupCVE(id)
	if err != nil {
		t.Fatal(err)
	}
	if record.Vulnerability == nil || record.Knowledge == nil {
		t.Fatalf("missing CSV or knowledge: %#v", record)
	}
	k := record.Knowledge
	if k.SourceFile != "kb/supplements/CVE-2026-142748.json" || k.SourceLine != 1 || k.Completeness != len([]rune(k.Analysis)) {
		t.Fatalf("incorrect source attribution: %#v", k)
	}
	for _, token := range []string{"LegacyNormalizePath", "IsSuspiciousPhysicalPath", "savedQuery", "aspnet_filter", "VBCodeGenerator", "U+201D", "U+2028", "Shared Sub New", "targetFramework < 4.6.2", "4.8.9366.0", "KB5137282", "Method Summary", "KNOWN_WINSXS", "winsxs_list.txt"} {
		if !strings.Contains(k.Analysis, token) {
			t.Errorf("knowledge missing %q", token)
		}
	}
	for _, token := range []string{"192.168.31.", "WIN-7NLAPV8ONM5", "user-attachments", "def build_payload", "def build_revshell_ps", "New-NetFirewallRule", "Net.Sockets.TcpClient"} {
		if strings.Contains(k.Analysis+k.ConversationJSON, token) {
			t.Errorf("unsanitized or executable material %q", token)
		}
	}
	method, err := db.MethodFor(id)
	if err != nil {
		t.Fatal(err)
	}
	if method.AttackVector != k.AttackVector || method.Impact != k.Impact || method.Remediation != k.Remediation {
		t.Fatal("MethodFor did not return exact supplemental method fields")
	}
	var sources []MethodSource
	for _, source := range method.Sources {
		if source.SourceFile == k.SourceFile {
			sources = append(sources, source)
		}
	}
	if len(sources) != 1 || sources[0].Analysis != k.Analysis || sources[0].FieldEvidenceJSON != k.FieldEvidenceJSON || sources[0].SourceRecord != 1 {
		t.Fatalf("method source mismatch: %#v", sources)
	}
	if !strings.Contains(method.AttackVector, "WinSxS") || !strings.Contains(method.Remediation, "KB5137282") || !strings.Contains(sources[0].Analysis, "Method Summary") {
		t.Fatal("method summary or extracted fields missing")
	}
	hits, err := db.Search("KB5137282", Filters{Knowledge: true, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, hit := range hits {
		found = found || hit.ID == id
	}
	if !found {
		t.Fatal("knowledge FTS does not find the supplement")
	}
	stats, err := db.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Vulnerabilities != 252668 || stats.Knowledge != 347928 || stats.DistinctCVEs != 248920 {
		t.Fatalf("unexpected counts: %#v", stats)
	}
	// Match the independently exported SQLite row, including every stored field.
	if rowPath := os.Getenv("VULNDB_SUPPLEMENT_SQLITE_ROW"); rowPath != "" {
		raw, err := os.ReadFile(rowPath)
		if err != nil {
			t.Fatal(err)
		}
		var want map[string]any
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		refs, err := json.Marshal(k.References)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]any{"cve_id": k.CVEID, "analysis": k.Analysis, "attack_vector": k.AttackVector,
			"impact": k.Impact, "remediation": k.Remediation, "references": string(refs),
			"conversation_json": k.ConversationJSON, "source_file": k.SourceFile,
			"source_line": float64(k.SourceLine), "completeness": float64(k.Completeness),
			"field_evidence_json": k.FieldEvidenceJSON}
		if !reflect.DeepEqual(got, want) {
			t.Fatal("Go LookupCVE differs from the direct SQLite row export")
		}
	}
	analysisHash := sha256.Sum256([]byte(k.Analysis))
	report, err := json.MarshalIndent(map[string]any{"database": path, "lookup": record, "method": method,
		"stats": stats, "knowledge_search_hits": len(hits), "target_found_in_knowledge_fts": found,
		"analysis_sha256": hex.EncodeToString(analysisHash[:])}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if output := os.Getenv("VULNDB_SUPPLEMENT_REPORT"); output != "" {
		if err := os.WriteFile(output, append(report, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("LookupCVE + MethodFor + Search passed; vuln=%d knowledge=%d analysis_sha256=%s",
		stats.Vulnerabilities, stats.Knowledge, hex.EncodeToString(analysisHash[:]))
}
