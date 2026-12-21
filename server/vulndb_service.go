package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/vulndb"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件把只读的 vulndb 查询包接入 server/Agent 工具链(P1-4)。
//
// 设计约束:
//   - ARTEX 主服务启动不打开 3.5GB 数据库；首次真实查询才打开(懒加载)。
//   - 数据库缺失或损坏只影响知识库能力，不阻止主服务启动，也不影响其它工具。
//   - 查询一律只读、受超时与条数上限约束，结果按字段截断，避免把整库塞进上下文。
//   - 打开失败后按冷却时间重试，不在每次调用都撞一次坏路径。

type vulnDBState string

const (
	vulnDBNotOpened vulnDBState = "not_opened"
	vulnDBReady     vulnDBState = "ready"
	vulnDBMissing   vulnDBState = "missing"
	vulnDBFailed    vulnDBState = "failed"
	vulnDBClosed    vulnDBState = "closed"
)

const (
	// vulnDBRetryCooldown bounds how often a failed open is retried, so an operator
	// who drops the database in later gets it picked up without restarting ARTEX.
	vulnDBRetryCooldown = 30 * time.Second

	// Per-call deadlines. Opening and point lookups are cheap on the real database
	// (p95 < 5ms); FTS and stats scans are the only expensive paths.
	vulnDBLookupTimeout    = 3 * time.Second
	vulnDBSearchTimeout    = 10 * time.Second
	vulnDBSimilarTimeout   = 5 * time.Second
	vulnDBTechniqueTimeout = 3 * time.Second
	vulnDBStatsTimeout     = 20 * time.Second

	// Tool-level answer caps: a search never returns more than this many rows even
	// if the model asks for more, and long prose fields are shortened in place.
	vulnDBMaxToolLimit    = 50
	vulnDBMaxOffset       = 100000
	vulnDBDescriptionKeep = 2000
	vulnDBAnalysisKeep    = 4000
	vulnDBRefsKeep        = 2000
	vulnDBFieldKeep       = 2500
)

// vulnStore is the subset of *vulndb.DB this service needs. It exists so tests can
// drive truncation/timeout/error paths without a 3.5GB fixture database.
type vulnStore interface {
	LookupCVEContext(ctx context.Context, id string) (*vulndb.CVERecord, error)
	SearchContext(ctx context.Context, q string, f vulndb.Filters) ([]vulndb.Vulnerability, error)
	SimilarCVEContext(ctx context.Context, id string) ([]vulndb.Vulnerability, error)
	TechniqueNoteContext(ctx context.Context, id string) (*vulndb.TechniqueKnowledge, error)
	StatsContext(ctx context.Context) (vulndb.Statistics, error)
	Close() error
}

// vulnDBService owns the lazily opened read-only handle.
type vulnDBService struct {
	path   string
	openFn func(string) (vulnStore, error)
	now    func() time.Time

	mu       sync.Mutex   // guards the open state machine
	rw       sync.RWMutex // held for reading while a query runs; closed under mu+rw
	store    vulnStore
	state    vulnDBState
	errMsg   string
	failedAt time.Time
	openedAt time.Time

	statsMu sync.Mutex
	stats   *vulndb.Statistics
	statsAt time.Time

	queryMu      sync.Mutex
	lastQueryErr string
	lastQueryAt  time.Time
}

func newVulnDBService(path string) *vulnDBService {
	return &vulnDBService{
		path: path,
		openFn: func(p string) (vulnStore, error) {
			return vulndb.Open(p)
		},
		now:   time.Now,
		state: vulnDBNotOpened,
	}
}

// defaultVulnDBPath resolves kb/vulndb.db next to the data directory (i.e. next to
// the executable under the default layout), with an explicit override for
// unpacked/installed layouts. Nothing is opened here.
func defaultVulnDBPath(dataDir string) string {
	if p := strings.TrimSpace(os.Getenv("ARTEX_VULNDB")); p != "" {
		return p
	}
	base := "."
	if d := strings.TrimSpace(dataDir); d != "" {
		base = filepath.Dir(d)
	}
	return filepath.Join(base, "kb", "vulndb.db")
}

var errVulnDBClosed = errors.New("vulndb: service closed")

// acquire returns an open store, opening it on first use. Concurrency: the open
// state machine is serialized by mu; callers then hold rw for reading so Close
// cannot pull the handle out from under a running query.
func (s *vulnDBService) acquire() (vulnStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == vulnDBClosed {
		return nil, errVulnDBClosed
	}
	if s.store != nil {
		return s.store, nil
	}
	if s.state == vulnDBFailed && s.now().Sub(s.failedAt) < vulnDBRetryCooldown {
		return nil, errors.New(s.errMsg)
	}
	if _, err := os.Stat(s.path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			s.state, s.errMsg, s.failedAt = vulnDBMissing, err.Error(), s.now()
			return nil, s.degradedError()
		}
		s.state, s.errMsg, s.failedAt = vulnDBFailed, err.Error(), s.now()
		return nil, s.degradedError()
	}
	st, err := s.openFn(s.path)
	if err != nil {
		s.state, s.errMsg, s.failedAt = vulnDBFailed, err.Error(), s.now()
		return nil, s.degradedError()
	}
	s.store, s.state, s.errMsg, s.openedAt = st, vulnDBReady, "", s.now()
	return st, nil
}

// degradedError explains why the knowledge base is unavailable without leaking a
// stack trace, and keeps the main service's other tools unaffected.
func (s *vulnDBService) degradedError() error {
	if s.state == vulnDBMissing {
		return errors.New("漏洞知识库未安装: 未找到 " + s.path +
			"（核心程序可正常运行；将库文件放到该路径或设置 ARTEX_VULNDB 后立即可用）")
	}
	return errors.New("漏洞知识库不可用: " + s.errMsg + "（路径 " + s.path + "；已降级，主服务不受影响）")
}

// withStore runs fn against the open handle under the read lock.
func (s *vulnDBService) withStore(fn func(vulnStore) error) error {
	st, err := s.acquire()
	if err != nil {
		return err
	}
	s.rw.RLock()
	defer s.rw.RUnlock()
	if s.store == nil {
		return errVulnDBClosed
	}
	return fn(st)
}

// recordQueryErr keeps the newest query failure for the status surface.
func (s *vulnDBService) recordQueryErr(err error) {
	if err == nil {
		return
	}
	s.queryMu.Lock()
	defer s.queryMu.Unlock()
	s.lastQueryErr = err.Error()
	s.lastQueryAt = s.now()
}

// Close releases the handle. Safe to call multiple times and with no handle open.
func (s *vulnDBService) Close() {
	s.mu.Lock()
	st := s.store
	s.store = nil
	if s.state != vulnDBClosed {
		s.state = vulnDBClosed
	}
	s.mu.Unlock()
	if st != nil {
		s.rw.Lock()
		_ = st.Close()
		s.rw.Unlock()
	}
}

// vulnDBStatus is the read-only health snapshot shared by the status tool and the
// HTTP endpoint. It never opens the database; size/mtime come from stat only.
type vulnDBStatus struct {
	State      vulnDBState `json:"state"`
	Path       string      `json:"path"`
	Exists     bool        `json:"exists"`
	SizeBytes  int64       `json:"size_bytes,omitempty"`
	ModifiedAt string      `json:"modified_at,omitempty"`
	OpenedAt   string      `json:"opened_at,omitempty"`
	Error      string      `json:"error,omitempty"`
	LastQuery  string      `json:"last_query_error,omitempty"`
	QueryAt    string      `json:"last_query_at,omitempty"`
}

func (s *vulnDBService) status() vulnDBStatus {
	s.mu.Lock()
	out := vulnDBStatus{State: s.state, Path: s.path, Error: s.errMsg}
	if !s.openedAt.IsZero() {
		out.OpenedAt = s.openedAt.UTC().Format(time.RFC3339)
	}
	s.mu.Unlock()
	if info, err := os.Stat(s.path); err == nil {
		out.Exists = true
		out.SizeBytes = info.Size()
		out.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
	}
	s.queryMu.Lock()
	out.LastQuery, out.QueryAt = s.lastQueryErr, ""
	if !s.lastQueryAt.IsZero() {
		out.QueryAt = s.lastQueryAt.UTC().Format(time.RFC3339)
	}
	s.queryMu.Unlock()
	return out
}

// statsCached returns statistics, reusing a previous successful read. Stats walk
// the whole vuln table, so they are never computed implicitly by status calls.
func (s *vulnDBService) statsCached(ctx context.Context, force bool) (vulndb.Statistics, time.Time, error) {
	s.statsMu.Lock()
	if !force && s.stats != nil {
		st, at := *s.stats, s.statsAt
		s.statsMu.Unlock()
		return st, at, nil
	}
	s.statsMu.Unlock()

	var (
		st  vulndb.Statistics
		at  time.Time
		err error
	)
	err = s.withStore(func(vs vulnStore) error {
		cctx, cancel := context.WithTimeout(ctx, vulnDBStatsTimeout)
		defer cancel()
		got, e := vs.StatsContext(cctx)
		if e != nil {
			return e
		}
		st, at = got, s.now()
		return nil
	})
	if err != nil {
		s.recordQueryErr(err)
		return st, at, err
	}
	s.statsMu.Lock()
	s.stats, s.statsAt = &st, at
	s.statsMu.Unlock()
	return st, at, nil
}

// ---- result shaping ----

// truncRunes shortens s to at most n runes and reports whether it did.
func truncRunes(s string, n int) (string, bool) {
	r := []rune(s)
	if len(r) <= n {
		return s, false
	}
	return string(r[:n]) + "…", true
}

// vulnSummary is the compact list form: no description, so a 50-row answer stays
// small enough to put in a model context.
type vulnSummary struct {
	ID             string   `json:"id"`
	CVEID          *string  `json:"cve_id,omitempty"`
	Title          string   `json:"title,omitempty"`
	CVSSScore      *float64 `json:"cvss_score,omitempty"`
	CVSSSeverity   string   `json:"cvss_severity,omitempty"`
	CWE            string   `json:"cwe,omitempty"`
	VendorProduct  string   `json:"vendor_product,omitempty"`
	Published      string   `json:"published,omitempty"`
	KEV            bool     `json:"kev"`
	EPSS           *float64 `json:"epss,omitempty"`
	ExploitAvail   bool     `json:"exploit_available"`
	TitleTruncated bool     `json:"title_truncated,omitempty"`
	Source         string   `json:"source,omitempty"` // builtin=主库, local=agent 本地叠加库
	Verified       *bool    `json:"verified,omitempty"`
}

func toVulnSummary(v vulndb.Vulnerability) vulnSummary {
	title, cut := truncRunes(v.Title, 300)
	return vulnSummary{
		ID: v.ID, CVEID: v.CVEID, Title: title, CVSSScore: v.CVSSScore,
		CVSSSeverity: v.CVSSSeverity, CWE: v.CWE, VendorProduct: v.VendorProduct,
		Published: v.Published, KEV: v.KEV, EPSS: v.EPSS,
		ExploitAvail: v.ExploitAvailable, TitleTruncated: cut, Source: "builtin",
	}
}

func toLocalVulnSummary(e *localVulnEntry) vulnSummary {
	title, cut := truncRunes(e.Title, 300)
	var cve *string
	if e.CVEID != "" {
		cve = &e.CVEID
	}
	verified := e.Verified
	return vulnSummary{
		ID: e.ID, CVEID: cve, Title: title, CVSSScore: e.CVSSScore,
		CVSSSeverity: e.CVSSSeverity, CWE: e.CWE, VendorProduct: e.VendorProduct,
		Published: e.Published, KEV: e.KEV, ExploitAvail: e.ExploitAvail,
		TitleTruncated: cut, Source: "local", Verified: &verified,
	}
}

// ---- tool error mapping ----

func vulnToolError(op string, err error) actool.Result {
	switch {
	case errors.Is(err, errVulnDBClosed):
		return actool.Errorf("漏洞知识库服务已关闭")
	case errors.Is(err, vulndb.ErrNotFound):
		return actool.Errorf(op + ": 知识库未收录该 CVE（vuln 与 cve_knowledge 均无记录）")
	case errors.Is(err, vulndb.ErrTechniqueNotFound):
		return actool.Errorf(op + ": 知识库未收录该 technique 的方法说明")
	case errors.Is(err, vulndb.ErrTechniqueNotesUnavailable):
		return actool.Errorf(op + ": 当前数据库为 core-v1，不含 technique_notes 扩展；其余查询仍可用")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return actool.Errorf(op + ": 查询超时或被取消（已按上限中断，未返回部分结果）")
	default:
		return actool.Errorf(op + ": " + err.Error())
	}
}

// ---- tools ----

// vulndbTools returns the knowledge-base tools: read-only queries against the
// builtin database merged with the agent-writable local overlay, plus the
// overlay write tools. Bound to analysis-capable agents in seedOrchestrationTools.
func (s *Server) vulndbTools() []actool.CoreTool {
	if s.vulnSvc == nil {
		return nil
	}
	return []actool.CoreTool{
		s.toolVulnDBStatus(),
		s.toolVulnDBCVE(),
		s.toolVulnDBSearch(),
		s.toolVulnDBSimilar(),
		s.toolVulnDBTechnique(),
		s.toolVulnDBAdd(),
		s.toolVulnDBAddTechnique(),
		s.toolVulnDBDeleteLocal(),
	}
}

// vulndbToolKeys are the keys seeded with a default agent binding.
var vulndbToolKeys = []string{
	"vulndb_status", "vulndb_cve", "vulndb_search", "vulndb_similar", "vulndb_technique",
	"vulndb_add", "vulndb_add_technique", "vulndb_delete_local",
}

func (s *Server) toolVulnDBStatus() actool.CoreTool {
	return roTool("vulndb_status",
		"查询内置离线漏洞知识库状态：库路径、是否安装、大小、是否已打开、最近一次查询错误。\n"+
			"不打开数据库、不扫描全库，可安全频繁调用；查询其它 vulndb_* 工具返回「未安装/不可用」时先看这里。\n"+
			"stats=true 才统计全库计数与覆盖年份（较慢，有缓存）。",
		objSchema(map[string]any{
			"stats": map[string]any{"type": "boolean", "description": "是否读取全库计数/覆盖年份（默认 false）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Stats bool `json:"stats"`
			}
			_ = json.Unmarshal(in, &a)
			out := map[string]any{"status": s.vulnSvc.status()}
			if st, err := s.localKB(); err == nil {
				vulns, techniques, _ := st.counts(ctx)
				out["local"] = map[string]any{
					"path": st.path, "vuln_entries": vulns, "technique_notes": techniques,
				}
			} else {
				out["local_error"] = err.Error()
			}
			if a.Stats {
				st, at, err := s.vulnSvc.statsCached(ctx, false)
				if err != nil {
					out["stats_error"] = err.Error()
				} else {
					out["stats"] = st
					out["stats_at"] = at.UTC().Format(time.RFC3339)
				}
			}
			return jsonResult(out)
		})
}

func (s *Server) toolVulnDBCVE() actool.CoreTool {
	return roTool("vulndb_cve",
		"按 CVE 编号精确查询内置离线漏洞知识库：CVSS/EPSS/KEV/CWE/受影响产品/引用，以及库内保留的分析(攻击向量/危害/修复)。\n"+
			"只读、离线，不联网、不执行任何利用。长文本按上限截断并标记 truncated；未收录时明确返回未找到。\n"+
			"本地叠加库有同 CVE 条目时一并返回在 local 字段。需要列表筛选时用 vulndb_search，找同类漏洞用 vulndb_similar；沉淀新漏洞知识用 vulndb_add。",
		objSchema(map[string]any{
			"cve_id": strParam("CVE 编号，如 CVE-2023-5877"),
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id 不能为空"), nil
			}
			// 本地条目 id(LOCAL-xxxx 等非 CVE 格式)直接查叠加库。
			if !reLocalCVE.MatchString(strings.ToUpper(strings.TrimSpace(a.CVEID))) {
				if st, lerr := s.localKB(); lerr == nil {
					if local, _ := st.getByCVE(ctx, a.CVEID); local != nil {
						return jsonResult(map[string]any{
							"cve_id": local.CVEID, "vulnerability": nil,
							"knowledge": nil, "local": local,
						})
					}
				}
				return actool.Errorf("vulndb_cve: 不是合法 CVE 编号,本地库也无此 id: " + a.CVEID), nil
			}
			var (
				rec    *vulndb.CVERecord
				qerr   error
				loaded bool
			)
			err := s.vulnSvc.withStore(func(vs vulnStore) error {
				cctx, cancel := context.WithTimeout(ctx, vulnDBLookupTimeout)
				defer cancel()
				rec, qerr = vs.LookupCVEContext(cctx, a.CVEID)
				loaded = true
				return qerr
			})
			// 本地叠加库:主库未收录或不可用时,本地条目仍可返回;两边都有则合并。
			var local *localVulnEntry
			if st, lerr := s.localKB(); lerr == nil {
				local, _ = st.getByCVE(ctx, a.CVEID)
			}
			if err != nil {
				if local != nil && (errors.Is(err, vulndb.ErrNotFound) || !loaded) {
					return jsonResult(map[string]any{
						"cve_id":        strings.ToUpper(strings.TrimSpace(a.CVEID)),
						"vulnerability": nil, "knowledge": nil, "local": local,
					})
				}
				s.vulnSvc.recordQueryErr(err)
				if !loaded {
					return actool.Errorf("vulndb_cve: " + err.Error()), nil
				}
				return vulnToolError("vulndb_cve", err), nil
			}
			out := vulnDetail(rec)
			if local != nil {
				out["local"] = local
			}
			return jsonResult(out)
		})
}

// vulnDetail renders one CVE record with bounded prose. ConversationJSON and
// FieldEvidenceJSON are deliberately excluded: they are large provenance blobs.
func vulnDetail(rec *vulndb.CVERecord) map[string]any {
	out := map[string]any{"cve_id": rec.CVEID, "vulnerability": nil, "knowledge": nil}
	truncated := []string{}
	if v := rec.Vulnerability; v != nil {
		desc, cut := truncRunes(v.Description, vulnDBDescriptionKeep)
		if cut {
			truncated = append(truncated, "description")
		}
		refs, refsCut := truncRunes(v.References, vulnDBRefsKeep)
		if refsCut {
			truncated = append(truncated, "references")
		}
		out["vulnerability"] = map[string]any{
			"id": v.ID, "ghsa_id": v.GHSAID, "title": v.Title, "description": desc,
			"published": v.Published, "modified": v.Modified,
			"cvss_score": v.CVSSScore, "cvss_severity": v.CVSSSeverity, "cvss_version": v.CVSSVersion,
			"vendor_product": v.VendorProduct, "affected_packages": v.AffectedPackages, "cwe": v.CWE,
			"kev": v.KEV, "kev_date_added": v.KEVDateAdded, "kev_ransomware": v.KEVRansomware,
			"epss": v.EPSS, "epss_percentile": v.EPSSPercentile,
			"exploit_available": v.ExploitAvailable, "exploit_links": v.ExploitLinks,
			"sources": v.Sources, "references": refs, "source_row": v.SourceRow,
		}
	}
	if k := rec.Knowledge; k != nil {
		analysis, aCut := truncRunes(k.Analysis, vulnDBAnalysisKeep)
		if aCut {
			truncated = append(truncated, "knowledge.analysis")
		}
		vector, vCut := truncRunes(k.AttackVector, vulnDBFieldKeep)
		impact, iCut := truncRunes(k.Impact, vulnDBFieldKeep)
		remedy, rCut := truncRunes(k.Remediation, vulnDBFieldKeep)
		if vCut {
			truncated = append(truncated, "knowledge.attack_vector")
		}
		if iCut {
			truncated = append(truncated, "knowledge.impact")
		}
		if rCut {
			truncated = append(truncated, "knowledge.remediation")
		}
		refs := k.References
		if len(refs) > 10 {
			refs = refs[:10]
			truncated = append(truncated, "knowledge.references")
		}
		out["knowledge"] = map[string]any{
			"analysis": analysis, "attack_vector": vector, "impact": impact,
			"remediation": remedy, "references": refs,
			"completeness": k.Completeness, "source_file": k.SourceFile, "source_line": k.SourceLine,
		}
	}
	if len(truncated) > 0 {
		out["truncated_fields"] = truncated
	}
	return out
}

// vulnSearchInput mirrors the exposed filter surface. Numeric bounds are pointers so
// "not supplied" stays distinguishable from 0.
type vulnSearchInput struct {
	Query         string   `json:"query"`
	MinCVSS       *float64 `json:"min_cvss"`
	MaxCVSS       *float64 `json:"max_cvss"`
	MinEPSS       *float64 `json:"min_epss"`
	CWE           string   `json:"cwe"`
	KEV           *bool    `json:"kev"`
	VendorProduct string   `json:"vendor_product"`
	PublishedFrom string   `json:"published_from"`
	PublishedTo   string   `json:"published_to"`
	Knowledge     bool     `json:"knowledge"`
	Limit         int      `json:"limit"`
	Offset        int      `json:"offset"`
}

func (s *Server) toolVulnDBSearch() actool.CoreTool {
	return roTool("vulndb_search",
		"在内置离线漏洞知识库中检索：关键词(标题/描述 FTS，空白分词 AND)、CVSS 区间、CWE、KEV、EPSS 下限、厂商/产品、发布时间区间。\n"+
			"只返回摘要(编号/标题/评分/CWE/发布时间)，不含描述；要看细节再调 vulndb_cve。\n"+
			"limit 上限 50(超出自动夹紧)，只读、离线。本地叠加库命中前置返回并标注 source=local。knowledge=true 改为匹配库内分析文本。",
		objSchema(map[string]any{
			"query":          strParam("关键词，如 SSRF 或 WordPress；单独填 CWE-862 表示按该 CWE 精确检索"),
			"min_cvss":       map[string]any{"type": "number", "description": "CVSS 下限(含)，0-10"},
			"max_cvss":       map[string]any{"type": "number", "description": "CVSS 上限(含)，0-10"},
			"min_epss":       map[string]any{"type": "number", "description": "EPSS 下限(含)，0-1"},
			"cwe":            strParam("CWE 过滤，如 CWE-862"),
			"kev":            map[string]any{"type": "boolean", "description": "true=只看已知在野利用(KEV)，false=只看非 KEV，省略=不限"},
			"vendor_product": strParam("厂商/产品字面子串(不区分大小写，% 与 _ 不当作通配符)"),
			"published_from": strParam("发布时间下限，YYYY-MM-DD 或 ISO-8601"),
			"published_to":   strParam("发布时间上限，YYYY-MM-DD(含当天) 或 ISO-8601"),
			"knowledge":      map[string]any{"type": "boolean", "description": "true=匹配库内分析文本而非标题/描述"},
			"limit":          map[string]any{"type": "integer", "description": "条数，默认 20，上限 50"},
			"offset":         map[string]any{"type": "integer", "description": "偏移，默认 0，上限 100000"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a vulnSearchInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			notes := []string{}
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > vulnDBMaxToolLimit {
				limit = vulnDBMaxToolLimit
				notes = append(notes, "limit 已夹紧到 50")
			}
			offset := a.Offset
			if offset < 0 {
				offset = 0
			}
			if offset > vulnDBMaxOffset {
				return actool.Errorf(fmt.Sprintf("offset 超出上限 %d", vulnDBMaxOffset)), nil
			}
			f := vulndb.Filters{
				MinCVSS: a.MinCVSS, MaxCVSS: a.MaxCVSS, MinEPSS: a.MinEPSS,
				CWE: a.CWE, KEV: a.KEV, VendorProduct: a.VendorProduct,
				PublishedFrom: a.PublishedFrom, PublishedTo: a.PublishedTo,
				Knowledge: a.Knowledge, Limit: limit, Offset: offset,
			}
			var (
				hits   []vulndb.Vulnerability
				loaded bool
			)
			err := s.vulnSvc.withStore(func(vs vulnStore) error {
				cctx, cancel := context.WithTimeout(ctx, vulnDBSearchTimeout)
				defer cancel()
				var e error
				hits, e = vs.SearchContext(cctx, a.Query, f)
				loaded = true
				return e
			})
			// 本地叠加库命中前置(仅第一页),标注 source=local。
			var localItems []vulnSummary
			if offset == 0 {
				if st, lerr := s.localKB(); lerr == nil {
					if entries, e := st.search(ctx, a, limit); e == nil {
						for _, entry := range entries {
							localItems = append(localItems, toLocalVulnSummary(entry))
						}
					}
				}
			}
			if err != nil {
				if len(localItems) > 0 && !loaded {
					return jsonResult(map[string]any{
						"count": len(localItems), "limit": limit, "offset": offset,
						"items": localItems, "notes": []string{"主库不可用,仅返回本地叠加库结果"},
					})
				}
				s.vulnSvc.recordQueryErr(err)
				if !loaded {
					return actool.Errorf("vulndb_search: " + err.Error()), nil
				}
				return vulnToolError("vulndb_search", err), nil
			}
			items := make([]vulnSummary, 0, len(localItems)+len(hits))
			items = append(items, localItems...)
			for _, v := range hits {
				if len(items) >= limit {
					break
				}
				items = append(items, toVulnSummary(v))
			}
			out := map[string]any{
				"count": len(items), "limit": limit, "offset": offset, "items": items,
			}
			if len(items) == limit {
				out["has_more"] = true // 保守提示：满页就可能还有下一页
			}
			if len(notes) > 0 {
				out["notes"] = notes
			}
			return jsonResult(out)
		})
}

func (s *Server) toolVulnDBSimilar() actool.CoreTool {
	return roTool("vulndb_similar",
		"查找与给定 CVE 相似的已知漏洞：要求共享精确 CWE 且厂商/产品重叠，按 CVSS 接近程度排序(最多 20 条)。\n"+
			"只返回摘要，只读、离线；输入 CVE 未收录时明确返回未找到。",
		objSchema(map[string]any{
			"cve_id": strParam("基准 CVE 编号"),
			"limit":  map[string]any{"type": "integer", "description": "条数，默认 20，上限 20"},
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEID string `json:"cve_id"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id 不能为空"), nil
			}
			var (
				hits   []vulndb.Vulnerability
				loaded bool
			)
			err := s.vulnSvc.withStore(func(vs vulnStore) error {
				cctx, cancel := context.WithTimeout(ctx, vulnDBSimilarTimeout)
				defer cancel()
				var e error
				hits, e = vs.SimilarCVEContext(cctx, a.CVEID)
				loaded = true
				return e
			})
			if err != nil {
				s.vulnSvc.recordQueryErr(err)
				if !loaded {
					return actool.Errorf("vulndb_similar: " + err.Error()), nil
				}
				return vulnToolError("vulndb_similar", err), nil
			}
			limit := a.Limit
			if limit <= 0 || limit > 20 {
				limit = 20
			}
			if len(hits) > limit {
				hits = hits[:limit]
			}
			items := make([]vulnSummary, 0, len(hits))
			for _, v := range hits {
				items = append(items, toVulnSummary(v))
			}
			return jsonResult(map[string]any{"cve_id": strings.ToUpper(strings.TrimSpace(a.CVEID)), "count": len(items), "items": items})
		})
}

func (s *Server) toolVulnDBTechnique() actool.CoreTool {
	return roTool("vulndb_technique",
		"按 MITRE ATT&CK technique 编号(Txxxx 或 Txxxx.yyy)查询库内整理的方法说明：机制、EDR 规避、模式、前置条件、示例、局限与来源证据。\n"+
			"只读、离线，返回的是来源摘录与整理说明，不含执行命令；长字段按上限截断并标记。",
		objSchema(map[string]any{
			"technique_id": strParam("technique 编号，如 T1574.001"),
		}, "technique_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TechniqueID string `json:"technique_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.TechniqueID) == "" {
				return actool.Errorf("technique_id 不能为空"), nil
			}
			var (
				note   *vulndb.TechniqueKnowledge
				loaded bool
			)
			err := s.vulnSvc.withStore(func(vs vulnStore) error {
				cctx, cancel := context.WithTimeout(ctx, vulnDBTechniqueTimeout)
				defer cancel()
				var e error
				note, e = vs.TechniqueNoteContext(cctx, a.TechniqueID)
				loaded = true
				return e
			})
			var local *localTechniqueNote
			if st, lerr := s.localKB(); lerr == nil {
				local, _ = st.getTechnique(ctx, a.TechniqueID)
			}
			if err != nil {
				if local != nil {
					return jsonResult(map[string]any{"source": "local", "local": local})
				}
				s.vulnSvc.recordQueryErr(err)
				if !loaded {
					return actool.Errorf("vulndb_technique: " + err.Error()), nil
				}
				return vulnToolError("vulndb_technique", err), nil
			}
			out := techniqueDetail(note)
			out["source"] = "builtin"
			if local != nil {
				out["local"] = local
			}
			return jsonResult(out)
		})
}

// techniqueDetail bounds every free-text field; evidence line ranges and source
// hashes are kept so a reader can audit the excerpt without trusting the summary.
func techniqueDetail(n *vulndb.TechniqueKnowledge) map[string]any {
	truncated := []string{}
	cut := func(field, value string, keep int) string {
		out, wasCut := truncRunes(value, keep)
		if wasCut {
			truncated = append(truncated, field)
		}
		return out
	}
	modes := make([]map[string]any, 0, len(n.Modes))
	for _, m := range n.Modes {
		modes = append(modes, map[string]any{
			"name": m.Name, "summary": cut("modes.summary", m.Summary, 600),
			"recommended": m.Recommended,
		})
	}
	sources := make([]map[string]any, 0, len(n.Sources))
	for _, src := range n.Sources {
		urls := src.URLs
		if len(urls) > 5 {
			urls = urls[:5]
			truncated = append(truncated, "sources.urls")
		}
		sources = append(sources, map[string]any{"file": src.File, "urls": urls, "sha256": src.SHA256})
	}
	out := map[string]any{
		"technique_id":      n.TechniqueID,
		"technique_name":    n.TechniqueName,
		"title":             n.Title,
		"mechanism_summary": cut("mechanism_summary", n.MechanismSummary, vulnDBFieldKeep),
		"edr_evasion":       cut("edr_evasion", n.EDREvasion, vulnDBFieldKeep),
		"modes":             modes,
		"prerequisites":     cut("prerequisites", n.Prerequisites, vulnDBFieldKeep),
		"example":           cut("example", n.Example, vulnDBFieldKeep),
		"limitations":       cut("limitations", n.Limitations, vulnDBFieldKeep),
		"source_file":       n.SourceFile,
		"source_record":     n.SourceRecord,
		"sources":           sources,
	}
	if len(truncated) > 0 {
		out["truncated_fields"] = truncated
	}
	return out
}

// ---- HTTP surface ----

// vulnDBStatusHandler reports knowledge-base health for the UI. It is stat-only and
// never opens the 3.5GB file, so polling it is cheap; ?stats=1 adds cached counts.
func (s *Server) vulnDBStatusHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out := map[string]any{}
	if s.vulnSvc == nil {
		out["status"] = map[string]any{"state": string(vulnDBNotOpened), "error": "漏洞知识库未接入"}
		writeJSON(w, 200, out)
		return
	}
	out["status"] = s.vulnSvc.status()
	if r.URL.Query().Get("stats") == "1" {
		st, at, err := s.vulnSvc.statsCached(r.Context(), false)
		if err != nil {
			out["stats_error"] = err.Error()
		} else {
			out["stats"] = st
			out["stats_at"] = at.UTC().Format(time.RFC3339)
		}
	}
	writeJSON(w, 200, out)
}
