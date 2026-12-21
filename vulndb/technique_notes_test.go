package vulndb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestTechniqueNoteSynthetic(t *testing.T) {
	db, path := fixture(t)
	writable, err := sql.Open("sqlite", sqliteFileURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer writable.Close()
	_, err = writable.Exec(`PRAGMA foreign_keys=ON;
	 INSERT INTO mitre_technique VALUES ('T1574.001','Synthetic technique','','[]','[]','','{}','fixture',2);
	 INSERT INTO technique_notes VALUES ('T1574.001','Synthetic note','Fixture mechanism',
	 'Source-reported evasion','[{"name":"inspect","summary":"Fixture inspection","recommended":false}]',
	 'Fixture requirements','Fixture example','Not independently reproduced','Fixture mapping',
	 '[{"file":"README.md","bytes":42,"sha256":"fixture-digest","urls":["https://fixture.invalid"]}]',
	 '{"example":[{"source":"README.md","section":"Fixture","line_start":2,"line_end":3,"excerpt_sha256":"excerpt-digest"}]}',
	 'fixture/note.json',1)`)
	if err != nil {
		t.Fatal(err)
	}
	note, err := db.TechniqueNote(" t1574.001 ")
	if err != nil {
		t.Fatal(err)
	}
	want := &TechniqueKnowledge{
		TechniqueID: "T1574.001", TechniqueName: "Synthetic technique", Title: "Synthetic note",
		MechanismSummary: "Fixture mechanism", EDREvasion: "Source-reported evasion",
		Modes:         []TechniqueMode{{Name: "inspect", Summary: "Fixture inspection"}},
		Prerequisites: "Fixture requirements", Example: "Fixture example", Limitations: "Not independently reproduced",
		MappingEvidence: "Fixture mapping",
		Sources:         []TechniqueSource{{File: "README.md", Bytes: 42, SHA256: "fixture-digest", URLs: []string{"https://fixture.invalid"}}},
		FieldEvidence:   map[string][]TechniqueEvidence{"example": {{Source: "README.md", Section: "Fixture", LineStart: 2, LineEnd: 3, ExcerptSHA256: "excerpt-digest"}}},
		SourceFile:      "fixture/note.json", SourceRecord: 1,
	}
	if !reflect.DeepEqual(note, want) {
		t.Fatalf("got %#v, want %#v", note, want)
	}
	for _, id := range []string{"T1190", "T9999", "T1574"} {
		if _, err := db.TechniqueNote(id); !errors.Is(err, ErrTechniqueNotFound) {
			t.Fatalf("missing %q: %v", id, err)
		}
	}
	for _, id := range []string{"", "PhantomCtx", "CVE-2026-1234", "T1574.1", "T1574.001' OR 1=1"} {
		if _, err := db.TechniqueNote(id); err == nil || errors.Is(err, ErrTechniqueNotFound) {
			t.Fatalf("invalid ID accepted: %q, %v", id, err)
		}
	}
	if _, err := db.LookupCVE("PhantomCtx"); err == nil {
		t.Fatal("technique treated as a CVE")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 5 {
				if _, err := db.TechniqueNote("T1574.001"); err != nil {
					t.Error(err)
				}
				if _, err := db.conn.Exec("DELETE FROM technique_notes"); err == nil {
					t.Error("technique connection writable")
				}
			}
		})
	}
	wg.Wait()
}

func TestTechniqueNoteCoreV1Compatibility(t *testing.T) {
	_, path := fixture(t)
	writable, err := sql.Open("sqlite", sqliteFileURI(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writable.Exec("DROP TABLE technique_notes"); err != nil {
		t.Fatal(err)
	}
	writable.Close()
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.LookupCVE("CVE-2024-0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TechniqueNote("T1574.001"); !errors.Is(err, ErrTechniqueNotesUnavailable) {
		t.Fatal(err)
	}
}

// TestTechniqueNoteFromBuilder is opt-in and compares every note field against
// the curated JSON after Python has built a synthetic DB or copied a real DB.
func TestTechniqueNoteFromBuilder(t *testing.T) {
	path := os.Getenv("PHANTOMCTX_TEST_DB")
	if path == "" {
		t.Skip("set PHANTOMCTX_TEST_DB to verify a Python-built database")
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	note, err := db.TechniqueNote(" t1574.001 ")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "kb", "supplements", "phantomctx.json"))
	if err != nil {
		t.Fatal(err)
	}
	var input struct {
		Notes []struct {
			TechniqueID      string                         `json:"technique_id"`
			Title            string                         `json:"title"`
			MechanismSummary string                         `json:"mechanism_summary"`
			EDREvasion       string                         `json:"edr_evasion"`
			Modes            []TechniqueMode                `json:"modes"`
			Prerequisites    string                         `json:"prerequisites"`
			Example          string                         `json:"example"`
			Limitations      string                         `json:"limitations"`
			MappingEvidence  string                         `json:"mapping_evidence"`
			Sources          []TechniqueSource              `json:"sources"`
			FieldEvidence    map[string][]TechniqueEvidence `json:"field_evidence"`
		} `json:"notes"`
	}
	if err := json.Unmarshal(data, &input); err != nil || len(input.Notes) != 1 {
		t.Fatalf("input: %v", err)
	}
	want := input.Notes[0]
	if note.TechniqueID != want.TechniqueID || note.Title != want.Title ||
		note.MechanismSummary != want.MechanismSummary || note.EDREvasion != want.EDREvasion ||
		note.Prerequisites != want.Prerequisites || note.Example != want.Example ||
		note.Limitations != want.Limitations || note.MappingEvidence != want.MappingEvidence ||
		!reflect.DeepEqual(note.Modes, want.Modes) || !reflect.DeepEqual(note.Sources, want.Sources) {
		t.Fatalf("queried note differs from curated source: %#v", note)
	}
	if len(note.FieldEvidence) != len(want.FieldEvidence) {
		t.Fatal("field evidence missing")
	}
	for field, spans := range note.FieldEvidence {
		for i, span := range spans {
			if len(span.ExcerptSHA256) != 64 {
				t.Fatal("excerpt digest missing")
			}
			spans[i].ExcerptSHA256 = "" // Derived by the importer, checked independently in Python.
		}
		if !reflect.DeepEqual(spans, want.FieldEvidence[field]) {
			t.Fatalf("field evidence mismatch: %s", field)
		}
	}
	if !strings.HasSuffix(note.SourceFile, "kb/supplements/phantomctx.json") || note.SourceRecord != 1 {
		t.Fatalf("supplement attribution: %s:%d", note.SourceFile, note.SourceRecord)
	}
	if _, err := db.LookupCVE("CVE-2023-5877"); err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	t.Logf("Python build -> Go query: %s, modes=%d, sources=%d, evidenced_fields=%d", note.TechniqueID, len(note.Modes), len(note.Sources), len(note.FieldEvidence))
}
