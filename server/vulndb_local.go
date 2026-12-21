package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

// 本地叠加漏洞库:agent 自主沉淀的漏洞知识写这里,不写 3.5GB 主库。
// 理由:主库是上游整包更新的只读文件,写进去会在下次手动更新时被冲掉;
// 叠加库独立持久化(随 data 卷),查询时与主库合并返回并标注 source=local。

type localVulnEntry struct {
	ID            string   `json:"id"`
	CVEID         string   `json:"cve_id,omitempty"`
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	CVSSScore     *float64 `json:"cvss_score,omitempty"`
	CVSSSeverity  string   `json:"cvss_severity,omitempty"`
	CWE           string   `json:"cwe,omitempty"`
	VendorProduct string   `json:"vendor_product,omitempty"`
	Published     string   `json:"published,omitempty"`
	KEV           bool     `json:"kev"`
	ExploitAvail  bool     `json:"exploit_available"`
	ExploitLinks  string   `json:"exploit_links,omitempty"`
	References    string   `json:"references,omitempty"`
	Analysis      string   `json:"analysis,omitempty"`
	AttackVector  string   `json:"attack_vector,omitempty"`
	Impact        string   `json:"impact,omitempty"`
	Remediation   string   `json:"remediation,omitempty"`
	Tags          string   `json:"tags,omitempty"`
	Verified      bool     `json:"verified"`
	Source        string   `json:"source,omitempty"`
	CreatedBy     string   `json:"created_by,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

type localTechniqueNote struct {
	TechniqueID      string `json:"technique_id"`
	Title            string `json:"title"`
	MechanismSummary string `json:"mechanism_summary"`
	EDREvasion       string `json:"edr_evasion,omitempty"`
	Prerequisites    string `json:"prerequisites,omitempty"`
	Example          string `json:"example,omitempty"`
	Limitations      string `json:"limitations,omitempty"`
	CreatedBy        string `json:"created_by,omitempty"`
	CreatedAt        string `json:"created_at,omitempty"`
	UpdatedAt        string `json:"updated_at,omitempty"`
}

type localVulnStore struct {
	db   *sql.DB
	path string
	mu   sync.Mutex // 串行化写,避免 SQLite 锁竞争
}

func localVulnDBPath(dataDir string) string {
	if p := strings.TrimSpace(os.Getenv("ARTEX_VULNDB_LOCAL")); p != "" {
		return p
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "data"
	}
	return filepath.Join(dataDir, "kb_local.db")
}

const localVulnSchema = `
CREATE TABLE IF NOT EXISTS local_vuln (
  id TEXT PRIMARY KEY,
  cve_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  cvss_score REAL,
  cvss_severity TEXT NOT NULL DEFAULT '',
  cwe TEXT NOT NULL DEFAULT '',
  vendor_product TEXT NOT NULL DEFAULT '',
  published TEXT NOT NULL DEFAULT '',
  kev INTEGER NOT NULL DEFAULT 0,
  exploit_available INTEGER NOT NULL DEFAULT 0,
  exploit_links TEXT NOT NULL DEFAULT '',
  "references" TEXT NOT NULL DEFAULT '',
  analysis TEXT NOT NULL DEFAULT '',
  attack_vector TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_local_vuln_cve ON local_vuln(cve_id);
CREATE TABLE IF NOT EXISTS local_technique_notes (
  technique_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  mechanism_summary TEXT NOT NULL,
  edr_evasion TEXT NOT NULL DEFAULT '',
  prerequisites TEXT NOT NULL DEFAULT '',
  example TEXT NOT NULL DEFAULT '',
  limitations TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`

func openLocalVulnStore(path string) (*localVulnStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(localVulnSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("本地漏洞库初始化失败: %w", err)
	}
	return &localVulnStore{db: db, path: path}, nil
}

// localKB 懒打开叠加库;失败时返回 error,读路径降级为只查主库。
func (s *Server) localKB() (*localVulnStore, error) {
	s.localKBOnce.Do(func() {
		s.localKBStore, s.localKBErr = openLocalVulnStore(localVulnDBPath(s.dataDir))
	})
	return s.localKBStore, s.localKBErr
}

var (
	reLocalCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	reLocalCWE = regexp.MustCompile(`^CWE-[0-9]+$`)
	reTechID   = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

func severityFromCVSS(score float64) string {
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "NONE"
	}
}

// upsert 写入或更新一条本地漏洞条目,返回 (id, 是否新建, error)。
func (st *localVulnStore) upsert(ctx context.Context, e *localVulnEntry) (string, bool, error) {
	e.CVEID = strings.ToUpper(strings.TrimSpace(e.CVEID))
	e.CWE = strings.ToUpper(strings.TrimSpace(e.CWE))
	if e.ID == "" {
		if e.CVEID != "" {
			e.ID = e.CVEID
		} else {
			sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(e.Title))))
			e.ID = "LOCAL-" + hex.EncodeToString(sum[:])[:12]
		}
	}
	if e.CVSSScore != nil && e.CVSSSeverity == "" {
		e.CVSSSeverity = severityFromCVSS(*e.CVSSScore)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	st.mu.Lock()
	defer st.mu.Unlock()
	var exists int
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM local_vuln WHERE id=?`, e.ID).Scan(&exists); err != nil {
		return "", false, err
	}
	_, err := st.db.ExecContext(ctx, `
INSERT INTO local_vuln(id,cve_id,title,description,cvss_score,cvss_severity,cwe,vendor_product,
  published,kev,exploit_available,exploit_links,"references",analysis,attack_vector,impact,
  remediation,tags,verified,source,created_by,created_at,updated_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  cve_id=excluded.cve_id, title=excluded.title, description=excluded.description,
  cvss_score=excluded.cvss_score, cvss_severity=excluded.cvss_severity, cwe=excluded.cwe,
  vendor_product=excluded.vendor_product, published=excluded.published, kev=excluded.kev,
  exploit_available=excluded.exploit_available, exploit_links=excluded.exploit_links,
  "references"=excluded."references", analysis=excluded.analysis,
  attack_vector=excluded.attack_vector, impact=excluded.impact, remediation=excluded.remediation,
  tags=excluded.tags, verified=excluded.verified, source=excluded.source,
  updated_at=excluded.updated_at`,
		e.ID, e.CVEID, e.Title, e.Description, e.CVSSScore, e.CVSSSeverity, e.CWE, e.VendorProduct,
		e.Published, boolInt(e.KEV), boolInt(e.ExploitAvail), e.ExploitLinks, e.References,
		e.Analysis, e.AttackVector, e.Impact, e.Remediation, e.Tags, boolInt(e.Verified),
		e.Source, e.CreatedBy, now, now)
	if err != nil {
		return "", false, err
	}
	return e.ID, exists == 0, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const localVulnCols = `id,cve_id,title,description,cvss_score,cvss_severity,cwe,vendor_product,
published,kev,exploit_available,exploit_links,"references",analysis,attack_vector,impact,
remediation,tags,verified,source,created_by,created_at,updated_at`

func scanLocalVuln(rows interface{ Scan(...any) error }) (*localVulnEntry, error) {
	var e localVulnEntry
	var kev, exploit, verified int
	err := rows.Scan(&e.ID, &e.CVEID, &e.Title, &e.Description, &e.CVSSScore, &e.CVSSSeverity,
		&e.CWE, &e.VendorProduct, &e.Published, &kev, &exploit, &e.ExploitLinks, &e.References,
		&e.Analysis, &e.AttackVector, &e.Impact, &e.Remediation, &e.Tags, &verified,
		&e.Source, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, err
	}
	e.KEV, e.ExploitAvail, e.Verified = kev == 1, exploit == 1, verified == 1
	return &e, nil
}

func (st *localVulnStore) getByCVE(ctx context.Context, cveID string) (*localVulnEntry, error) {
	e, err := scanLocalVuln(st.db.QueryRowContext(ctx,
		`SELECT `+localVulnCols+` FROM local_vuln WHERE cve_id=? OR id=? ORDER BY updated_at DESC LIMIT 1`,
		strings.ToUpper(strings.TrimSpace(cveID)), strings.ToUpper(strings.TrimSpace(cveID))))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return e, err
}

// search 本地条目关键词+过滤检索。本地库规模小,LIKE 全表扫足够且对中文友好。
func (st *localVulnStore) search(ctx context.Context, a vulnSearchInput, limit int) ([]*localVulnEntry, error) {
	where := []string{"1=1"}
	args := []any{}
	for _, term := range strings.Fields(a.Query) {
		like := "%" + term + "%"
		if a.Knowledge {
			where = append(where, `(analysis LIKE ? OR attack_vector LIKE ? OR impact LIKE ? OR remediation LIKE ?)`)
			args = append(args, like, like, like, like)
		} else {
			where = append(where, `(title LIKE ? OR description LIKE ? OR vendor_product LIKE ? OR cwe LIKE ? OR cve_id LIKE ? OR tags LIKE ?)`)
			args = append(args, like, like, like, like, like, like)
		}
	}
	if a.MinCVSS != nil {
		where = append(where, `cvss_score >= ?`)
		args = append(args, *a.MinCVSS)
	}
	if a.MaxCVSS != nil {
		where = append(where, `cvss_score <= ?`)
		args = append(args, *a.MaxCVSS)
	}
	if a.MinEPSS != nil {
		return nil, nil // 本地条目无 EPSS 数据,带 EPSS 下限时不混入
	}
	if strings.TrimSpace(a.CWE) != "" {
		where = append(where, `cwe = ?`)
		args = append(args, strings.ToUpper(strings.TrimSpace(a.CWE)))
	}
	if a.KEV != nil {
		where = append(where, `kev = ?`)
		args = append(args, boolInt(*a.KEV))
	}
	if strings.TrimSpace(a.VendorProduct) != "" {
		where = append(where, `vendor_product LIKE ?`)
		args = append(args, "%"+a.VendorProduct+"%")
	}
	if a.PublishedFrom != "" {
		where = append(where, `published >= ?`)
		args = append(args, a.PublishedFrom)
	}
	if a.PublishedTo != "" {
		where = append(where, `published <= ?`)
		args = append(args, a.PublishedTo+"~") // 含当天:字符串上界
	}
	q := `SELECT ` + localVulnCols + ` FROM local_vuln WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY verified DESC, updated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := st.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*localVulnEntry
	for rows.Next() {
		e, err := scanLocalVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (st *localVulnStore) delete(ctx context.Context, id string) (int64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	res, err := st.db.ExecContext(ctx, `DELETE FROM local_vuln WHERE id=?`, id)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		res, err = st.db.ExecContext(ctx, `DELETE FROM local_technique_notes WHERE technique_id=?`,
			strings.ToUpper(strings.TrimSpace(id)))
		if err != nil {
			return 0, err
		}
		n, _ = res.RowsAffected()
	}
	return n, nil
}

func (st *localVulnStore) counts(ctx context.Context) (vulns, techniques int64, err error) {
	err = st.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM local_vuln),
		(SELECT count(*) FROM local_technique_notes)`).Scan(&vulns, &techniques)
	return
}

func (st *localVulnStore) upsertTechnique(ctx context.Context, n *localTechniqueNote) (bool, error) {
	n.TechniqueID = strings.ToUpper(strings.TrimSpace(n.TechniqueID))
	now := time.Now().UTC().Format(time.RFC3339)
	st.mu.Lock()
	defer st.mu.Unlock()
	var exists int
	if err := st.db.QueryRowContext(ctx,
		`SELECT count(*) FROM local_technique_notes WHERE technique_id=?`, n.TechniqueID).Scan(&exists); err != nil {
		return false, err
	}
	_, err := st.db.ExecContext(ctx, `
INSERT INTO local_technique_notes(technique_id,title,mechanism_summary,edr_evasion,prerequisites,
  example,limitations,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(technique_id) DO UPDATE SET title=excluded.title,
  mechanism_summary=excluded.mechanism_summary, edr_evasion=excluded.edr_evasion,
  prerequisites=excluded.prerequisites, example=excluded.example,
  limitations=excluded.limitations, updated_at=excluded.updated_at`,
		n.TechniqueID, n.Title, n.MechanismSummary, n.EDREvasion, n.Prerequisites,
		n.Example, n.Limitations, n.CreatedBy, now, now)
	return exists == 0, err
}

func (st *localVulnStore) getTechnique(ctx context.Context, id string) (*localTechniqueNote, error) {
	var n localTechniqueNote
	err := st.db.QueryRowContext(ctx, `SELECT technique_id,title,mechanism_summary,edr_evasion,
		prerequisites,example,limitations,created_by,created_at,updated_at
		FROM local_technique_notes WHERE technique_id=?`,
		strings.ToUpper(strings.TrimSpace(id))).Scan(
		&n.TechniqueID, &n.Title, &n.MechanismSummary, &n.EDREvasion, &n.Prerequisites,
		&n.Example, &n.Limitations, &n.CreatedBy, &n.CreatedAt, &n.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &n, err
}

// ---- 写工具 ----

func (s *Server) toolVulnDBAdd() actool.CoreTool {
	return evoTool("vulndb_add",
		"把一条漏洞知识写入本地叠加漏洞库(kb_local.db,跨任务持久,主库手动更新不会冲掉)。"+
			"写入后 vulndb_search/vulndb_cve 立即可查到,结果标注 source=local。\n"+
			"适用:任务中实测验证的新漏洞/新利用方式、主库未收录的 CVE、已有 CVE 的本地补充分析。"+
			"同 cve_id(或同 id)重复写入是更新而非新增。只写验证过的事实,verified=true 表示在本任务实测成功;"+
			"未验证的情报 verified=false 并在 source 里注明出处。不要写目标凭据与客户数据。",
		objSchema(map[string]any{
			"title":             strParam("标题(必填)"),
			"description":       strParam("漏洞描述(必填):是什么、影响什么、触发条件"),
			"cve_id":            strParam("CVE 编号(可选),如 CVE-2026-12345;有则以它为条目 id"),
			"id":                strParam("条目 id(可选,无 CVE 时自定义;不填按标题哈希生成 LOCAL-xxxx)"),
			"cvss_score":        map[string]any{"type": "number", "description": "CVSS 分数 0-10(可选)"},
			"cwe":               strParam("CWE 编号(可选),如 CWE-862"),
			"vendor_product":    strParam("厂商/产品(可选)"),
			"published":         strParam("公开日期 YYYY-MM-DD(可选)"),
			"kev":               map[string]any{"type": "boolean", "description": "是否已知在野利用"},
			"exploit_available": map[string]any{"type": "boolean", "description": "是否有公开利用/PoC"},
			"exploit_links":     strParam("利用/PoC 链接(可选)"),
			"references":        strParam("参考链接(可选)"),
			"analysis":          strParam("分析(可选):成因、利用链、检测要点"),
			"attack_vector":     strParam("攻击向量(可选)"),
			"impact":            strParam("危害(可选)"),
			"remediation":       strParam("修复/缓解(可选)"),
			"tags":              strParam("标签,逗号分隔(可选)"),
			"verified":          map[string]any{"type": "boolean", "description": "是否已实测验证"},
			"source":            strParam("出处(可选):任务编号/目标类型/情报来源,不要写客户标识与凭据"),
		}, "title", "description"),
		false,
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var e localVulnEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			e.Title = strings.TrimSpace(e.Title)
			e.Description = strings.TrimSpace(e.Description)
			if e.Title == "" || e.Description == "" {
				return actool.Errorf("title 与 description 必填"), nil
			}
			if len(e.Title) > 500 || len(e.Description) > 20000 || len(e.Analysis) > 20000 {
				return actool.Errorf("字段过长(title≤500,description/analysis≤20000)"), nil
			}
			if e.CVEID != "" && !reLocalCVE.MatchString(strings.ToUpper(strings.TrimSpace(e.CVEID))) {
				return actool.Errorf("cve_id 格式不合法"), nil
			}
			if e.CWE != "" && !reLocalCWE.MatchString(strings.ToUpper(strings.TrimSpace(e.CWE))) {
				return actool.Errorf("cwe 格式不合法(应如 CWE-862)"), nil
			}
			if e.CVSSScore != nil && (*e.CVSSScore < 0 || *e.CVSSScore > 10) {
				return actool.Errorf("cvss_score 须在 0-10"), nil
			}
			st, err := s.localKB()
			if err != nil {
				return actool.Errorf("本地漏洞库不可用: " + err.Error()), nil
			}
			e.CreatedBy = callerOf(tc)
			id, created, err := st.upsert(ctx, &e)
			if err != nil {
				return actool.Errorf("写入失败: " + err.Error()), nil
			}
			s.auditEvolution(callerOf(tc), "vulndb_add",
				fmt.Sprintf("%s created=%v verified=%v title=%s", id, created, e.Verified, e.Title), 1)
			return jsonResult(map[string]any{
				"id": id, "created": created, "source": "local",
				"note": "已写入本地叠加库,vulndb_search/vulndb_cve 可查",
			})
		})
}

func (s *Server) toolVulnDBAddTechnique() actool.CoreTool {
	return evoTool("vulndb_add_technique",
		"把一条 ATT&CK technique 方法说明写入本地叠加库。主库 technique_notes 覆盖很少,"+
			"任务中验证过的方法(机制/规避/前置条件/局限)沉淀到这里,vulndb_technique 查询时优先返回本地版。"+
			"同 technique_id 重复写入是更新。",
		objSchema(map[string]any{
			"technique_id":      strParam("technique 编号,如 T1574.001"),
			"title":             strParam("标题(必填)"),
			"mechanism_summary": strParam("机制说明(必填)"),
			"edr_evasion":       strParam("EDR/检测规避要点(可选)"),
			"prerequisites":     strParam("前置条件(可选)"),
			"example":           strParam("示例说明(可选,不要写客户数据)"),
			"limitations":       strParam("局限与失败模式(可选)"),
		}, "technique_id", "title", "mechanism_summary"),
		false,
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var n localTechniqueNote
			if err := json.Unmarshal(in, &n); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if !reTechID.MatchString(strings.ToUpper(strings.TrimSpace(n.TechniqueID))) {
				return actool.Errorf("technique_id 格式不合法(应如 T1574.001)"), nil
			}
			if strings.TrimSpace(n.Title) == "" || strings.TrimSpace(n.MechanismSummary) == "" {
				return actool.Errorf("title 与 mechanism_summary 必填"), nil
			}
			st, err := s.localKB()
			if err != nil {
				return actool.Errorf("本地漏洞库不可用: " + err.Error()), nil
			}
			n.CreatedBy = callerOf(tc)
			created, err := st.upsertTechnique(ctx, &n)
			if err != nil {
				return actool.Errorf("写入失败: " + err.Error()), nil
			}
			s.auditEvolution(callerOf(tc), "vulndb_add_technique",
				fmt.Sprintf("%s created=%v title=%s", strings.ToUpper(n.TechniqueID), created, n.Title), 1)
			return jsonResult(map[string]any{
				"technique_id": strings.ToUpper(strings.TrimSpace(n.TechniqueID)),
				"created":      created, "source": "local",
			})
		})
}

func (s *Server) toolVulnDBDeleteLocal() actool.CoreTool {
	return evoTool("vulndb_delete_local",
		"删除一条本地叠加库条目(按 id 或 technique_id)。只能删本地条目,主库只读不受影响。"+
			"用于纠正写错/过时的本地知识;能更新修正就不要删。",
		objSchema(map[string]any{
			"id":     strParam("本地条目 id 或 technique_id"),
			"reason": strParam("删除原因(记入审计)"),
		}, "id", "reason"),
		false,
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID     string `json:"id"`
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.Reason) == "" {
				return actool.Errorf("id 与 reason 必填"), nil
			}
			st, err := s.localKB()
			if err != nil {
				return actool.Errorf("本地漏洞库不可用: " + err.Error()), nil
			}
			n, err := st.delete(ctx, strings.TrimSpace(a.ID))
			if err != nil {
				return actool.Errorf("删除失败: " + err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf("本地库无此条目: " + a.ID), nil
			}
			s.auditEvolution(callerOf(tc), "vulndb_delete_local", a.ID+": "+a.Reason, n)
			return jsonResult(map[string]any{"id": a.ID, "deleted": n})
		})
}
