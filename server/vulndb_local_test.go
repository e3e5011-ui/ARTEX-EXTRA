package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalVulnStore(t *testing.T) {
	ctx := context.Background()
	st, err := openLocalVulnStore(filepath.Join(t.TempDir(), "kb_local.db"))
	if err != nil {
		t.Fatal(err)
	}
	score := 9.8
	e := &localVulnEntry{
		CVEID: "cve-2026-12345", Title: "TestProduct RCE", Description: "远程代码执行 via SSRF chain",
		CVSSScore: &score, CWE: "cwe-862", VendorProduct: "TestProduct", Verified: true,
	}
	id, created, err := st.upsert(ctx, e)
	if err != nil || !created || id != "CVE-2026-12345" {
		t.Fatalf("upsert: id=%s created=%v err=%v", id, created, err)
	}
	// 同 CVE 重复写 = 更新
	e.Title = "TestProduct RCE (updated)"
	if _, created, err = st.upsert(ctx, e); err != nil || created {
		t.Fatalf("re-upsert: created=%v err=%v", created, err)
	}
	got, err := st.getByCVE(ctx, "CVE-2026-12345")
	if err != nil || got == nil || got.Title != "TestProduct RCE (updated)" || got.CVSSSeverity != "CRITICAL" {
		t.Fatalf("getByCVE: %+v err=%v", got, err)
	}
	// 无 CVE 条目按标题哈希生成 id,同标题更新
	e2 := &localVulnEntry{Title: "某 CMS 后台未授权", Description: "desc"}
	id2, created, err := st.upsert(ctx, e2)
	if err != nil || !created || len(id2) < 7 || id2[:6] != "LOCAL-" {
		t.Fatalf("local id: %s created=%v err=%v", id2, created, err)
	}
	// 搜索:关键词 + CWE 过滤
	hits, err := st.search(ctx, vulnSearchInput{Query: "SSRF", CWE: "CWE-862"}, 10)
	if err != nil || len(hits) != 1 || hits[0].ID != "CVE-2026-12345" {
		t.Fatalf("search: %v err=%v", hits, err)
	}
	hits, err = st.search(ctx, vulnSearchInput{Query: "不存在的词xyz"}, 10)
	if err != nil || len(hits) != 0 {
		t.Fatalf("search empty: %v err=%v", hits, err)
	}
	// EPSS 过滤时本地不混入
	epss := 0.5
	hits, err = st.search(ctx, vulnSearchInput{MinEPSS: &epss}, 10)
	if err != nil || len(hits) != 0 {
		t.Fatalf("search epss: %v err=%v", hits, err)
	}
	// technique note
	created, err = st.upsertTechnique(ctx, &localTechniqueNote{
		TechniqueID: "t1574.001", Title: "DLL 侧载", MechanismSummary: "机制",
	})
	if err != nil || !created {
		t.Fatalf("upsertTechnique: created=%v err=%v", created, err)
	}
	note, err := st.getTechnique(ctx, "T1574.001")
	if err != nil || note == nil || note.Title != "DLL 侧载" {
		t.Fatalf("getTechnique: %+v err=%v", note, err)
	}
	vulns, techniques, err := st.counts(ctx)
	if err != nil || vulns != 2 || techniques != 1 {
		t.Fatalf("counts: %d %d err=%v", vulns, techniques, err)
	}
	// 删除
	n, err := st.delete(ctx, id2)
	if err != nil || n != 1 {
		t.Fatalf("delete: n=%d err=%v", n, err)
	}
	n, err = st.delete(ctx, "T1574.001")
	if err != nil || n != 1 {
		t.Fatalf("delete technique: n=%d err=%v", n, err)
	}
}

// 写→搜→查全链路:主库查不到的 CVE,本地写入后 search/cve 都能命中并标注 local。
func TestVulnDBLocalMergeTools(t *testing.T) {
	svc, _, _ := newFakeService(t, &fakeVulnStore{})
	defer svc.Close()
	s := &Server{vulnSvc: svc, dataDir: t.TempDir()}

	res := callTool(t, s.toolVulnDBAdd(), `{"cve_id":"CVE-2026-99999","title":"LocalOnly RCE","description":"本地沉淀的漏洞","verified":true}`)
	if res.IsError {
		t.Fatalf("vulndb_add: %s", res.Flatten())
	}
	res = callTool(t, s.toolVulnDBSearch(), `{"query":"LocalOnly"}`)
	if res.IsError || !containsAll(res.Flatten(), "CVE-2026-99999", `"source":"local"`) {
		t.Fatalf("search merge: %s", res.Flatten())
	}
	res = callTool(t, s.toolVulnDBCVE(), `{"cve_id":"CVE-2026-99999"}`)
	if res.IsError || !containsAll(res.Flatten(), "LocalOnly RCE", `"local"`) {
		t.Fatalf("cve merge: %s", res.Flatten())
	}
	res = callTool(t, s.toolVulnDBAddTechnique(), `{"technique_id":"T1059.001","title":"PowerShell","mechanism_summary":"机制"}`)
	if res.IsError {
		t.Fatalf("add_technique: %s", res.Flatten())
	}
	res = callTool(t, s.toolVulnDBTechnique(), `{"technique_id":"T1059.001"}`)
	if res.IsError || !containsAll(res.Flatten(), "PowerShell", `"source":"local"`) {
		t.Fatalf("technique merge: %s", res.Flatten())
	}
	res = callTool(t, s.toolVulnDBStatus(), `{}`)
	if res.IsError || !containsAll(res.Flatten(), `"vuln_entries":1`, `"technique_notes":1`) {
		t.Fatalf("status local counts: %s", res.Flatten())
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
