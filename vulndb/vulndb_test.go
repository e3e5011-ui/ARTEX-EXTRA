package vulndb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func ptr[T any](v T) *T { return &v }

// sqliteFileURI builds a writable file: URI for a local path. A Windows drive path
// is not URL-absolute, so passing it as url.Path puts the drive in the authority
// and SQLite rejects the URI; prefixing a slash keeps POSIX paths unchanged.
func sqliteFileURI(path string) string {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

// fixture is created locally from the builder's actual schema, with no real
// source records and no dependence on the full database or Python.
func fixture(t *testing.T) (*DB, string) {
	t.Helper()
	// Spaces, "#" and "$" exercise URI escaping while staying legal on Windows
	// too ("?" is forbidden in Windows file names, so it cannot be used here).
	path := filepath.Join(t.TempDir(), "fixture #1 $.db")
	conn, err := sql.Open("sqlite", sqliteFileURI(path))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("../kb/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(string(schema)); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO vuln (id,cve_id,ghsa_id,title,description,published,modified,
	 cvss_score,cvss_severity,cvss_version,vendor_product,affected_packages,cwe,kev,
	 kev_date_added,kev_ransomware,epss,epss_percentile,exploit_available,exploit_links,
	 sources,"references",source_row) VALUES (?,?,?,?,'Synthetic SSRF WordPress issue',?,
	 '2026-01-01',?,'HIGH','3.1',?,'',?,?,'','',?,NULL,'no','','fixture','https://fixture.invalid',?)`
	for i := 1; i <= 36; i++ {
		id := fmt.Sprintf("CVE-2024-%04d", i)
		var cid any = id
		var score any = 8.0
		var epss any = .8
		product, cwe, kev, published := "vendor:wordpress", "CWE-862", "yes", "2024-06-01T12:00:00"
		switch i {
		case 2:
			score = 8.1
		case 3:
			score = 7.5
		case 4:
			cwe = "CWE-86" // must not substring-match CWE-862
		case 5:
			product = "other:wordpress"
		case 6:
			product = "vendor:wordpress-pro"
		case 7:
			product, cwe, score = "vendor:wordpress", "CWE-79;CWE-862", nil
		case 8:
			product, kev, epss = "vendor:wordpress", "no", nil
		case 9:
			id, cid = "GHSA-synthetic", nil
		case 10:
			product = "vendor:100%_literal"
		default:
			if i > 10 {
				product, cwe, published = "else:product", "CWE-79", "2025-01-01T00:00:00"
			}
		}
		if _, err := conn.Exec(insert, id, cid, "", "Synthetic title", published, score, product, cwe, kev, epss, i); err != nil {
			t.Fatal(err)
		}
		for _, token := range strings.Split(cwe, ";") {
			if _, err := conn.Exec("INSERT INTO vuln_cwe VALUES (?,?)", id, token); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := conn.Exec("INSERT INTO vuln_product VALUES (?,?)", id, product); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"CVE-2024-0001", "CVE-1999-0095"} {
		if _, err := conn.Exec(`INSERT INTO cve_knowledge VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			id, "Synthetic knowledge-only needle. CWE-862", "CVSS:3.1/AV:N/AC:L", "exact fixture impact", "",
			`["https://fixture.invalid/master"]`, `{}`, "fixture/master.jsonl", 1, 42, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(`INSERT INTO guides VALUES (1,'cve-instruction','Fixture','exact guide body','{}',
	 'fixture/instruction.json',2,'','','exact fixture patch','["https://fixture.invalid/patch"]','{}');
	 INSERT INTO guide_cve VALUES (1,'CVE-2024-0001');
	 INSERT INTO mitre_technique VALUES ('T1190','Synthetic','Synthetic evidence','[]','[]','','{}','fixture/techniques.json',1);
	 INSERT INTO mitre_tactic VALUES ('TA0001','Initial Access','Synthetic','initial-access','{}','fixture/tactics.json',1);
	 INSERT INTO mitre_group VALUES ('G0001','Synthetic','Synthetic','[]','Unknown','{}','fixture/groups.json',1);
	 INSERT INTO cve_cwe VALUES ('CVE-2024-0001','CWE-862','fixture/vuln.csv',1,'CWE-862');
	 INSERT INTO cwe_technique VALUES ('CWE-862','T1190','fixture/instruction.json',2,'CWE-862 maps to T1190');
	 INSERT INTO vuln_fts(vuln_fts) VALUES ('rebuild');
	 INSERT INTO knowledge_fts(knowledge_fts) VALUES ('rebuild');`); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, path
}

func TestLookupAndReadOnly(t *testing.T) {
	db, path := fixture(t)
	r, err := db.LookupCVE(" cve-2024-0001 ")
	if err != nil || r.Vulnerability == nil || r.Knowledge == nil {
		t.Fatalf("lookup: %#v %v", r, err)
	}
	if !r.Vulnerability.KEV || *r.Vulnerability.CVSSScore != 8 || r.Knowledge.Impact != "exact fixture impact" {
		t.Fatal(r)
	}
	r, err = db.LookupCVE("CVE-1999-0095")
	if err != nil || r.Vulnerability != nil || r.Knowledge == nil {
		t.Fatalf("historical lookup: %#v %v", r, err)
	}
	r, err = db.LookupCVE("CVE-2024-0007")
	if err != nil || r.Vulnerability.CVSSScore != nil {
		t.Fatal(r, err)
	}
	if _, err := db.LookupCVE("CVE-2099-9999"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := db.LookupCVE("' OR 1=1"); err == nil {
		t.Fatal("invalid ID accepted")
	}
	if _, err := db.conn.Exec("DELETE FROM vuln"); err == nil {
		t.Fatal("write succeeded")
	}
	if _, err := db.conn.Exec("PRAGMA query_only=OFF; DELETE FROM vuln"); err == nil {
		t.Fatal("mode=ro bypassed")
	}
	if _, err := Open(path + ".missing"); err == nil {
		t.Fatal("missing DB accepted")
	}
	if _, err := os.Stat(path + ".missing"); !os.IsNotExist(err) {
		t.Fatal("Open created missing DB")
	}
	if _, err := Open(filepath.Dir(path)); err == nil {
		t.Fatal("directory accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad.db")
	if err := os.WriteFile(bad, []byte("not sqlite"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bad); err == nil {
		t.Fatal("invalid DB accepted")
	}
}

func TestSearchFilters(t *testing.T) {
	db, _ := fixture(t)
	f := Filters{MinCVSS: ptr(8.0), MaxCVSS: ptr(8.2), MinEPSS: ptr(.7),
		CWE: "CWE-862", KEV: ptr(true), VendorProduct: "vendor:wordpress",
		PublishedFrom: "2024-06-01", PublishedTo: "2024-06-01", Limit: 100}
	rows, err := db.Search("SSRF WordPress", f)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("filters got %d: %#v", len(rows), rows)
	}
	for _, v := range rows {
		if v.ID != "CVE-2024-0001" && v.ID != "CVE-2024-0002" && v.ID != "CVE-2024-0006" && v.ID != "GHSA-synthetic" {
			t.Fatal(v.ID)
		}
	}
	rows, err = db.Search("CWE-862", Filters{Limit: 100})
	if err != nil || len(rows) != 9 {
		t.Fatalf("exact CWE: %d, %v", len(rows), err)
	}
	rows, err = db.Search("", Filters{KEV: ptr(false)})
	if err != nil || len(rows) != 1 || rows[0].ID != "CVE-2024-0008" || rows[0].EPSS != nil {
		t.Fatal(rows, err)
	}
	rows, err = db.Search("needle", Filters{Knowledge: true})
	if err != nil || len(rows) != 1 || rows[0].ID != "CVE-2024-0001" {
		t.Fatal(rows, err)
	}
	rows, err = db.Search("", Filters{VendorProduct: "%_"})
	if err != nil || len(rows) != 1 || rows[0].ID != "CVE-2024-0010" {
		t.Fatal(rows, err)
	}
	rows, err = db.Search(`" OR description:*`, Filters{})
	if err != nil || len(rows) != 0 {
		t.Fatalf("FTS quoting: %d %v", len(rows), err)
	}
	rows, err = db.Search("SSRF", Filters{Limit: 2, Offset: 2})
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, bounds := range []Filters{
		{PublishedFrom: "2024-06-01T12:00:00", PublishedTo: "2024-06-01", Limit: 100},
		{PublishedFrom: "2024-06-01T14:00:00+02:00", PublishedTo: "2024-06-01T12:00:00Z", Limit: 100},
	} {
		rows, err := db.Search("", bounds)
		if err != nil || len(rows) != 10 {
			t.Fatalf("date boundary %v: %d %v", bounds, len(rows), err)
		}
	}
	for _, bad := range []Filters{{MinCVSS: ptr(-1.0)}, {MaxCVSS: ptr(11.0)}, {MinEPSS: ptr(1.1)},
		{MinCVSS: ptr(9.0), MaxCVSS: ptr(8.0)}, {CWE: "CWE-8'"}, {Limit: -1}, {Limit: 1001},
		{Offset: -1}, {PublishedFrom: "today"}, {PublishedFrom: "2025-01-01", PublishedTo: "2024-01-01"},
		{MinCVSS: ptr(math.NaN())}, {MinEPSS: ptr(math.Inf(1))}} {
		if _, err := db.Search("", bad); err == nil {
			t.Fatalf("accepted invalid filter: %#v", bad)
		}
	}
}

func TestSimilarAndMethods(t *testing.T) {
	db, _ := fixture(t)
	rows, err := db.SimilarCVE("CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, v := range rows {
		ids = append(ids, v.ID)
	}
	want := []string{"CVE-2024-0008", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0007"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("similar: %v want %v", ids, want)
	}
	rows, err = db.SimilarCVE("CVE-2024-0007")
	if err != nil || len(rows) != 4 || rows[0].ID != "CVE-2024-0001" || rows[3].ID != "CVE-2024-0008" {
		t.Fatalf("similar without source score: %#v %v", rows, err)
	}
	if _, err := db.SimilarCVE("CVE-1999-0095"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	m, err := db.MethodFor("CVE-2024-0001")
	if err != nil || len(m.Sources) != 3 || m.Remediation != "exact fixture patch" || len(m.Mappings) != 1 {
		t.Fatalf("method: %#v %v", m, err)
	}
	if len(m.References) != 3 || m.Mappings[0].TechniqueEvidence != "CWE-862 maps to T1190" {
		t.Fatal(m)
	}
	m, err = db.MethodFor("CVE-2024-0002")
	if err != nil || len(m.Sources) != 1 || len(m.References) != 1 || m.Remediation != "" || len(m.Mappings) != 0 {
		t.Fatal(m, err)
	}
	if _, err := db.MethodFor("CVE-2099-9999"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestStatsAndConcurrentReads(t *testing.T) {
	db, _ := fixture(t)
	s, err := db.Stats()
	if err != nil || s.Vulnerabilities != 36 || s.DistinctCVEs != 35 || s.Knowledge != 2 || s.KEV != 35 || s.NonCVEs != 1 || !reflect.DeepEqual(s.PublishedYears, []int{2024, 2025}) {
		t.Fatalf("stats: %#v %v", s, err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				if _, err := db.LookupCVE("CVE-2024-0001"); err != nil {
					t.Error(err)
				}
				if _, err := db.Search("SSRF", Filters{}); err != nil {
					t.Error(err)
				}
				if _, err := db.conn.Exec("UPDATE vuln SET title='mutated'"); err == nil {
					t.Error("pooled connection writable")
				}
			}
		})
	}
	wg.Wait()
}

// TestFullDatabase is explicitly opt-in; normal tests always use the small fixture.
// It records Go/modernc first-access and warm timings, including scans and JSON parsing.
func TestFullDatabase(t *testing.T) {
	path := os.Getenv("VULNDB_FULL_DB")
	if path == "" {
		t.Skip("set VULNDB_FULL_DB for full-data acceptance and latency measurement")
	}
	result, err := measureFull(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(b))
	if output := os.Getenv("VULNDB_FULL_REPORT"); output != "" {
		if err := os.WriteFile(output, append(b, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if !result["latency_targets_met"].(bool) {
		t.Error("full-data latency targets not met; measured values retained in the report")
	}
}
