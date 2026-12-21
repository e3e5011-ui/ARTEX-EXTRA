package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vulndb"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeVulnStore lets the service-level tests exercise lazy open, timeout wiring,
// truncation and error mapping without a 3.5GB fixture database.
type fakeVulnStore struct {
	lookup    func(ctx context.Context, id string) (*vulndb.CVERecord, error)
	search    func(ctx context.Context, q string, f vulndb.Filters) ([]vulndb.Vulnerability, error)
	similar   func(ctx context.Context, id string) ([]vulndb.Vulnerability, error)
	technique func(ctx context.Context, id string) (*vulndb.TechniqueKnowledge, error)
	stats     func(ctx context.Context) (vulndb.Statistics, error)
	closed    bool
}

func (f *fakeVulnStore) LookupCVEContext(ctx context.Context, id string) (*vulndb.CVERecord, error) {
	if f.lookup == nil {
		return nil, vulndb.ErrNotFound
	}
	return f.lookup(ctx, id)
}

func (f *fakeVulnStore) SearchContext(ctx context.Context, q string, fl vulndb.Filters) ([]vulndb.Vulnerability, error) {
	if f.search == nil {
		return nil, nil
	}
	return f.search(ctx, q, fl)
}

func (f *fakeVulnStore) SimilarCVEContext(ctx context.Context, id string) ([]vulndb.Vulnerability, error) {
	if f.similar == nil {
		return nil, vulndb.ErrNotFound
	}
	return f.similar(ctx, id)
}

func (f *fakeVulnStore) TechniqueNoteContext(ctx context.Context, id string) (*vulndb.TechniqueKnowledge, error) {
	if f.technique == nil {
		return nil, vulndb.ErrTechniqueNotFound
	}
	return f.technique(ctx, id)
}

func (f *fakeVulnStore) StatsContext(ctx context.Context) (vulndb.Statistics, error) {
	if f.stats == nil {
		return vulndb.Statistics{}, nil
	}
	return f.stats(ctx)
}

func (f *fakeVulnStore) Close() error { f.closed = true; return nil }

// newFakeService wires a service to a fake store and a controllable clock.
func newFakeService(t *testing.T, store vulnStore) (*vulnDBService, *int, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "vulndb.db")
	if err := os.WriteFile(path, []byte("fake"), 0o644); err != nil {
		t.Fatal(err)
	}
	opens := 0
	clock := time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC)
	svc := newVulnDBService(path)
	svc.openFn = func(string) (vulnStore, error) {
		opens++
		if store == nil {
			return nil, errors.New("vulndb: schema: file is not a database")
		}
		return store, nil
	}
	svc.now = func() time.Time { return clock }
	return svc, &opens, &clock
}

func callTool(t *testing.T, tool actool.CoreTool, input string) actool.Result {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s returned handler error: %v", tool.Name(), err)
	}
	return res
}

func decodeJSON(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v (%q)", err, res.Flatten())
	}
	return out
}

func TestVulnDBServiceOpensLazilyAndReusesHandle(t *testing.T) {
	store := &fakeVulnStore{}
	svc, opens, _ := newFakeService(t, store)
	defer svc.Close()

	if *opens != 0 {
		t.Fatal("service opened the database before any query")
	}
	if st := svc.status(); st.State != vulnDBNotOpened {
		t.Fatalf("state = %s, want not_opened", st.State)
	}
	if *opens != 0 {
		t.Fatal("status opened the database")
	}

	var calls int
	run := func() {
		if err := svc.withStore(func(v vulnStore) error { calls++; return nil }); err != nil {
			t.Fatalf("withStore: %v", err)
		}
	}
	run()
	run()
	if *opens != 1 {
		t.Fatalf("open count = %d, want 1", *opens)
	}
	if calls != 2 {
		t.Fatalf("query calls = %d, want 2", calls)
	}
	if st := svc.status(); st.State != vulnDBReady || st.Error != "" {
		t.Fatalf("status = %+v, want ready with no error", st)
	}
}

func TestVulnDBServiceMissingFileDegradesAndRecovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kb", "vulndb.db")
	opens := 0
	clock := time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC)
	svc := newVulnDBService(path)
	svc.openFn = func(string) (vulnStore, error) { opens++; return &fakeVulnStore{}, nil }
	svc.now = func() time.Time { return clock }
	defer svc.Close()

	err := svc.withStore(func(vulnStore) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "未安装") {
		t.Fatalf("missing database error = %v, want 未安装 hint", err)
	}
	if opens != 0 {
		t.Fatal("opener called for a missing file")
	}
	if st := svc.status(); st.State != vulnDBMissing || st.Exists {
		t.Fatalf("status = %+v, want missing and not existing", st)
	}

	// A missing file is re-stat'ed on every call: dropping the database in must work
	// immediately, without waiting out the failed-open cooldown.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("db"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := svc.withStore(func(vulnStore) error { return nil }); err != nil {
		t.Fatalf("service did not recover after the database appeared: %v", err)
	}
	if opens != 1 {
		t.Fatalf("open count = %d, want 1", opens)
	}
	if st := svc.status(); st.State != vulnDBReady || !st.Exists || st.SizeBytes != 2 {
		t.Fatalf("status = %+v, want ready with size 2", st)
	}
}

func TestVulnDBServiceOpenFailureIsRetriedAfterCooldown(t *testing.T) {
	svc, opens, clock := newFakeService(t, nil) // opener always fails
	defer svc.Close()

	err := svc.withStore(func(vulnStore) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "不可用") {
		t.Fatalf("open failure error = %v, want 不可用 hint", err)
	}
	if st := svc.status(); st.State != vulnDBFailed || st.Error == "" {
		t.Fatalf("status = %+v, want failed with message", st)
	}
	for i := 0; i < 3; i++ {
		if err := svc.withStore(func(vulnStore) error { return nil }); err == nil {
			t.Fatal("service retried inside the cooldown")
		}
	}
	if *opens != 1 {
		t.Fatalf("open count = %d, want 1 inside cooldown", *opens)
	}
	*clock = clock.Add(vulnDBRetryCooldown + time.Second)
	if err := svc.withStore(func(vulnStore) error { return nil }); err == nil {
		t.Fatal("retry unexpectedly succeeded")
	}
	if *opens != 2 {
		t.Fatalf("open count = %d, want 2 after cooldown", *opens)
	}
}

func TestVulnDBServiceCloseIsTerminal(t *testing.T) {
	store := &fakeVulnStore{}
	svc, _, _ := newFakeService(t, store)
	if err := svc.withStore(func(vulnStore) error { return nil }); err != nil {
		t.Fatal(err)
	}
	svc.Close()
	svc.Close() // idempotent
	if !store.closed {
		t.Fatal("store was not closed")
	}
	err := svc.withStore(func(vulnStore) error { return nil })
	if !errors.Is(err, errVulnDBClosed) {
		t.Fatalf("post-close error = %v, want errVulnDBClosed", err)
	}
	if st := svc.status(); st.State != vulnDBClosed {
		t.Fatalf("state = %s, want closed", st.State)
	}
}

func TestVulnDBCVEToolTruncatesAndOmitsProvenance(t *testing.T) {
	long := strings.Repeat("A", 5000)
	cve := "CVE-2023-5877"
	store := &fakeVulnStore{
		lookup: func(ctx context.Context, id string) (*vulndb.CVERecord, error) {
			if !strings.EqualFold(strings.TrimSpace(id), cve) {
				return nil, vulndb.ErrNotFound
			}
			return &vulndb.CVERecord{
				CVEID: cve,
				Vulnerability: &vulndb.Vulnerability{
					ID: "row-1", CVEID: &cve, Title: "T", Description: long,
					References: long, CWE: "CWE-862", KEV: true,
				},
				Knowledge: &vulndb.Knowledge{
					CVEID: cve, Analysis: long, AttackVector: long, Impact: long,
					Remediation: long, ConversationJSON: `{"raw":"` + long + `"}`,
					FieldEvidenceJSON: `{"evidence":"` + long + `"}`,
					References:        []string{"r1", "r2"},
				},
			}, nil
		},
	}
	svc, _, _ := newFakeService(t, store)
	defer svc.Close()
	s := &Server{vulnSvc: svc}

	res := callTool(t, s.toolVulnDBCVE(), `{"cve_id":"cve-2023-5877"}`)
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	out := decodeJSON(t, res)
	v, ok := out["vulnerability"].(map[string]any)
	if !ok {
		t.Fatalf("missing vulnerability block: %s", res.Flatten())
	}
	desc, _ := v["description"].(string)
	if len([]rune(desc)) > vulnDBDescriptionKeep+1 || !strings.HasSuffix(desc, "…") {
		t.Fatalf("description not truncated: %d runes", len([]rune(desc)))
	}
	fields, _ := out["truncated_fields"].([]any)
	want := map[string]bool{"description": true, "references": true, "knowledge.analysis": true}
	for _, f := range fields {
		if s, _ := f.(string); strings.HasPrefix(s, "knowledge.") {
			want[s] = true
		}
	}
	for name, present := range want {
		if !present {
			t.Errorf("%s missing from truncated_fields: %v", name, fields)
		}
	}
	if strings.Contains(res.Flatten(), "conversation_json") || strings.Contains(res.Flatten(), "field_evidence_json") {
		t.Fatal("provenance blobs leaked into the tool result")
	}
}

func TestVulnDBCVEToolNotFoundIsExplicit(t *testing.T) {
	store := &fakeVulnStore{}
	svc, _, _ := newFakeService(t, store)
	defer svc.Close()
	s := &Server{vulnSvc: svc}

	res := callTool(t, s.toolVulnDBCVE(), `{"cve_id":"CVE-1999-0001"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "未收录") {
		t.Fatalf("not-found result = %q (isError=%v)", res.Flatten(), res.IsError)
	}
	if res := callTool(t, s.toolVulnDBCVE(), `{"cve_id":""}`); !res.IsError {
		t.Fatal("empty cve_id should be rejected")
	}
}

func TestVulnDBSearchClampsLimitAndReturnsSummaries(t *testing.T) {
	var got vulndb.Filters
	store := &fakeVulnStore{
		search: func(ctx context.Context, q string, f vulndb.Filters) ([]vulndb.Vulnerability, error) {
			got = f
			cve := "CVE-2024-0001"
			out := make([]vulndb.Vulnerability, 0, f.Limit)
			for i := 0; i < f.Limit; i++ {
				out = append(out, vulndb.Vulnerability{ID: "x", CVEID: &cve, Title: "T", Description: "secret"})
			}
			return out, nil
		},
	}
	svc, _, _ := newFakeService(t, store)
	defer svc.Close()
	s := &Server{vulnSvc: svc}

	res := callTool(t, s.toolVulnDBSearch(), `{"query":"ssrf","limit":500,"offset":10}`)
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if got.Limit != vulnDBMaxToolLimit || got.Offset != 10 {
		t.Fatalf("filters = limit %d offset %d, want %d/10", got.Limit, got.Offset, vulnDBMaxToolLimit)
	}
	out := decodeJSON(t, res)
	if out["count"].(float64) != vulnDBMaxToolLimit || out["limit"].(float64) != vulnDBMaxToolLimit {
		t.Fatalf("count/limit = %v/%v", out["count"], out["limit"])
	}
	if out["has_more"] != true {
		t.Fatal("a full page should flag has_more")
	}
	notes, _ := out["notes"].([]any)
	if len(notes) != 1 || !strings.Contains(notes[0].(string), "夹紧") {
		t.Fatalf("notes = %v, want a clamp note", notes)
	}
	items, _ := out["items"].([]any)
	first, _ := items[0].(map[string]any)
	if _, leaked := first["description"]; leaked {
		t.Fatal("search rows must not carry descriptions")
	}
	if res := callTool(t, s.toolVulnDBSearch(), `{"query":"x","offset":200000}`); !res.IsError {
		t.Fatal("offset above the cap should be rejected")
	}
}

func TestVulnDBToolsPassDeadlineAndMapErrors(t *testing.T) {
	var sawDeadline bool
	store := &fakeVulnStore{
		search: func(ctx context.Context, q string, f vulndb.Filters) ([]vulndb.Vulnerability, error) {
			_, sawDeadline = ctx.Deadline()
			return nil, context.DeadlineExceeded
		},
		similar: func(ctx context.Context, id string) ([]vulndb.Vulnerability, error) {
			return nil, errors.New("vulndb: invalid score bounds")
		},
		technique: func(ctx context.Context, id string) (*vulndb.TechniqueKnowledge, error) {
			return nil, vulndb.ErrTechniqueNotesUnavailable
		},
	}
	svc, _, _ := newFakeService(t, store)
	defer svc.Close()
	s := &Server{vulnSvc: svc}

	res := callTool(t, s.toolVulnDBSearch(), `{"query":"ssrf"}`)
	if !sawDeadline {
		t.Fatal("search did not receive a deadline")
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "超时") {
		t.Fatalf("timeout result = %q", res.Flatten())
	}
	if got := svc.status().LastQuery; !strings.Contains(got, "deadline") {
		t.Fatalf("last query error = %q, want the deadline error recorded", got)
	}

	res = callTool(t, s.toolVulnDBSimilar(), `{"cve_id":"CVE-2024-0001"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "invalid score bounds") {
		t.Fatalf("filter error result = %q", res.Flatten())
	}

	res = callTool(t, s.toolVulnDBTechnique(), `{"technique_id":"T1574.001"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "core-v1") {
		t.Fatalf("technique-unavailable result = %q", res.Flatten())
	}
}

func TestVulnDBToolReadOnlyAndSchemas(t *testing.T) {
	svc, _, _ := newFakeService(t, &fakeVulnStore{})
	defer svc.Close()
	s := &Server{vulnSvc: svc}
	tools := s.vulndbTools()
	if len(tools) != len(vulndbToolKeys) {
		t.Fatalf("tool count = %d, want %d", len(tools), len(vulndbToolKeys))
	}
	// 本地叠加库写工具故意非只读;其余查询工具必须只读。
	writeTools := map[string]bool{
		"vulndb_add": true, "vulndb_add_technique": true, "vulndb_delete_local": true,
	}
	seen := map[string]bool{}
	for _, tool := range tools {
		seen[tool.Name()] = true
		if !writeTools[tool.Name()] && !tool.IsReadOnly(nil) {
			t.Errorf("%s is not read-only", tool.Name())
		}
		if writeTools[tool.Name()] && tool.IsReadOnly(nil) {
			t.Errorf("%s should not be read-only", tool.Name())
		}
		schema := tool.InputSchema()
		if schema["type"] != "object" || schema["properties"] == nil {
			t.Errorf("%s schema is not an object with properties", tool.Name())
		}
	}
	for _, key := range vulndbToolKeys {
		if !seen[key] {
			t.Errorf("tool %s not registered", key)
		}
	}
	if tools := (&Server{}).vulndbTools(); tools != nil {
		t.Fatal("a server without the service must expose no vulndb tools")
	}
}

func TestVulnDBStatusHandlerIsStatOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vulndb.db")
	if err := os.WriteFile(path, make([]byte, 128), 0o644); err != nil {
		t.Fatal(err)
	}
	opens := 0
	svc := newVulnDBService(path)
	svc.openFn = func(string) (vulnStore, error) { opens++; return &fakeVulnStore{}, nil }
	defer svc.Close()
	s := &Server{vulnSvc: svc}

	rec := httptest.NewRecorder()
	s.vulnDBStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vulndb/status", nil))
	if rec.Code != 200 {
		t.Fatalf("status code = %d", rec.Code)
	}
	if opens != 0 {
		t.Fatal("status handler opened the database")
	}
	out := decodeJSON(t, actool.Text(rec.Body.String()))
	st, _ := out["status"].(map[string]any)
	if st["state"] != string(vulnDBNotOpened) || st["exists"] != true {
		t.Fatalf("status payload = %v", out["status"])
	}
	if st["size_bytes"].(float64) != 128 {
		t.Fatalf("size_bytes = %v, want 128", st["size_bytes"])
	}
}

func TestDefaultVulnDBPath(t *testing.T) {
	t.Setenv("ARTEX_VULNDB", "/opt/artex/vulndb.db")
	if got := defaultVulnDBPath("/srv/artex/data"); got != "/opt/artex/vulndb.db" {
		t.Fatalf("env override = %q", got)
	}
	t.Setenv("ARTEX_VULNDB", "")
	want := filepath.Join("srv", "artex", "kb", "vulndb.db")
	got := defaultVulnDBPath(filepath.Join("srv", "artex", "data"))
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("layout default = %q, want %q", got, want)
	}
}
