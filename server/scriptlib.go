package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

// 脚本复用库:worker 打靶脚本的可检索复用层(第四层)。
//
// 背景:skill 是散文方法论、custom tool 是平台能力、worker 沙箱脚本写完即随 intent
// 工作区沉底——不索引、不可检索、跨任务不复用,于是目录枚举/JS 端点提取/注入探针被每个
// worker 重写一遍,烧 token 还重复踩坑。本库把"上次真能跑的那段代码"落到 DB:按 tag/
// 关键词检索,拿到即改参数跑;跑通的改版存回去(带 based_on 血缘),配合已有自我进化能力
// 形成脚本层面的进化,与 skill/漏洞库沉淀同构。
//
// 信任边界:库里的脚本是 agent 自产或内置骨架,复用前仍在 sandbox 内执行、仍过拦截规则;
// 平台不直接运行库内脚本。内置脚本只读,改必须 fork 成新条目。

//go:embed scriptlib_builtins/*.py
var scriptLibBuiltinFS embed.FS

type scriptEntry struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Lang      string `json:"lang"`
	Tags      string `json:"tags"` // comma-separated, lowercased
	Purpose   string `json:"purpose"`
	Params    string `json:"params"`
	Risk      string `json:"risk"`   // low | medium | high
	Output    string `json:"output"` // e.g. jsonl
	Code      string `json:"code"`
	SHA256    string `json:"sha256"`
	Origin    string `json:"origin"` // builtin | agent | task
	BasedOn   string `json:"based_on,omitempty"`
	Version   int    `json:"version"`
	Uses      int    `json:"uses"`
	Successes int    `json:"successes"`
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type scriptLibStore struct {
	db  *sql.DB
	mu  sync.Mutex // serialize writes (SQLite single writer)
	py  string     // python interpreter for syntax checks ("" = skip)
}

func scriptLibPath(dataDir string) string {
	if p := strings.TrimSpace(os.Getenv("ARTEX_SCRIPTLIB")); p != "" {
		return p
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "data"
	}
	return filepath.Join(dataDir, "scriptlib.db")
}

const scriptLibSchema = `
CREATE TABLE IF NOT EXISTS scripts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  lang TEXT NOT NULL DEFAULT 'python',
  tags TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT '',
  params TEXT NOT NULL DEFAULT '',
  risk TEXT NOT NULL DEFAULT 'low',
  output TEXT NOT NULL DEFAULT 'jsonl',
  code TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  origin TEXT NOT NULL DEFAULT 'agent',
  based_on TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  uses INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_scripts_sha ON scripts(sha256);
CREATE INDEX IF NOT EXISTS idx_scripts_name ON scripts(name);`

func openScriptLibStore(path, py string) (*scriptLibStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(scriptLibSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("脚本库初始化失败: %w", err)
	}
	st := &scriptLibStore{db: db, py: py}
	if err := st.seedBuiltins(context.Background()); err != nil {
		// Seeding failure must not disable the whole tool; log via returned err is
		// swallowed by caller which only logs. Keep the store usable.
		return st, nil
	}
	return st, nil
}

// scriptLib lazily opens the library; on failure the tools degrade to an error
// message rather than breaking the agent toolset.
func (s *Server) scriptLib() (*scriptLibStore, error) {
	s.scriptLibOnce.Do(func() {
		s.scriptLibStore, s.scriptLibErr = openScriptLibStore(scriptLibPath(s.dataDir), s.pythonInterpreter())
	})
	return s.scriptLibStore, s.scriptLibErr
}

var reScriptID = regexp.MustCompile(`[^a-z0-9_]+`)

func scriptID(name string) string {
	id := reScriptID.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "_")
	return strings.Trim(id, "_")
}

func shaHex(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// parseMetaHeader reads the @name/@tags/... comment header a builtin (or a saved
// script) carries, so the model can retrieve by tag without reading the whole body.
var reMeta = regexp.MustCompile(`(?m)^\s*#\s*@(\w+)\s+(.*?)\s*$`)

func parseMetaHeader(code string) map[string]string {
	m := map[string]string{}
	for _, mm := range reMeta.FindAllStringSubmatch(code, -1) {
		k := strings.ToLower(mm[1])
		if _, ok := m[k]; !ok {
			m[k] = strings.TrimSpace(mm[2])
		}
	}
	return m
}

func (st *scriptLibStore) seedBuiltins(ctx context.Context) error {
	entries, err := scriptLibBuiltinFS.ReadDir("scriptlib_builtins")
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		raw, err := scriptLibBuiltinFS.ReadFile("scriptlib_builtins/" + de.Name())
		if err != nil {
			continue
		}
		code := string(raw)
		meta := parseMetaHeader(code)
		name := meta["name"]
		if name == "" {
			name = strings.TrimSuffix(de.Name(), filepath.Ext(de.Name()))
		}
		lang := meta["lang"]
		if lang == "" {
			if strings.HasSuffix(de.Name(), ".sh") {
				lang = "bash"
			} else {
				lang = "python"
			}
		}
		e := &scriptEntry{
			ID: scriptID(name), Name: name, Lang: lang, Tags: strings.ToLower(meta["tags"]),
			Purpose: meta["purpose"], Params: meta["params"], Risk: orDefault(meta["risk"], "low"),
			Output: orDefault(meta["output"], "jsonl"), Code: code, SHA256: shaHex(code),
			Origin: "builtin", Version: 1, CreatedBy: "builtin", CreatedAt: now, UpdatedAt: now,
		}
		// First-insert-only: never overwrite a builtin an operator edited in place,
		// and never clobber uses/successes counters.
		_, _ = st.db.ExecContext(ctx, `
INSERT INTO scripts(id,name,lang,tags,purpose,params,risk,output,code,sha256,origin,based_on,version,uses,successes,created_by,created_at,updated_at)
VALUES (?,?,?,?,?,?,?,?,?,?, 'builtin','',1,0,0,?,?,?)
ON CONFLICT(id) DO NOTHING`,
			e.ID, e.Name, e.Lang, e.Tags, e.Purpose, e.Params, e.Risk, e.Output, e.Code, e.SHA256,
			e.CreatedBy, e.CreatedAt, e.UpdatedAt)
	}
	return nil
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

const scriptCols = `id,name,lang,tags,purpose,params,risk,output,code,sha256,origin,based_on,version,uses,successes,created_by,created_at,updated_at`

func scanScript(r interface{ Scan(...any) error }) (*scriptEntry, error) {
	var e scriptEntry
	err := r.Scan(&e.ID, &e.Name, &e.Lang, &e.Tags, &e.Purpose, &e.Params, &e.Risk, &e.Output,
		&e.Code, &e.SHA256, &e.Origin, &e.BasedOn, &e.Version, &e.Uses, &e.Successes,
		&e.CreatedBy, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (st *scriptLibStore) get(ctx context.Context, idOrName string) (*scriptEntry, error) {
	key := scriptID(idOrName)
	e, err := scanScript(st.db.QueryRowContext(ctx,
		`SELECT `+scriptCols+` FROM scripts WHERE id=? OR name=? LIMIT 1`, key, strings.TrimSpace(idOrName)))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return e, err
}

func (st *scriptLibStore) search(ctx context.Context, query, tag, lang string, limit int) ([]*scriptEntry, error) {
	where := []string{"1=1"}
	args := []any{}
	for _, term := range strings.Fields(strings.ToLower(query)) {
		like := "%" + term + "%"
		where = append(where, `(lower(name) LIKE ? OR tags LIKE ? OR lower(purpose) LIKE ? OR lower(params) LIKE ?)`)
		args = append(args, like, like, like, like)
	}
	for _, tg := range strings.FieldsFunc(strings.ToLower(tag), func(r rune) bool { return r == ',' || r == ' ' }) {
		where = append(where, `tags LIKE ?`)
		args = append(args, "%"+strings.TrimSpace(tg)+"%")
	}
	if strings.TrimSpace(lang) != "" {
		where = append(where, `lang = ?`)
		args = append(args, strings.ToLower(strings.TrimSpace(lang)))
	}
	q := `SELECT ` + scriptCols + ` FROM scripts WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY (origin='builtin') DESC, successes DESC, uses DESC, name ASC LIMIT ?`
	args = append(args, limit)
	rows, err := st.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*scriptEntry
	for rows.Next() {
		e, err := scanScript(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// save inserts a new (forked) script version. Builtins are read-only: a change to
// one becomes a new agent-origin entry with based_on set. sha256 dedup means an
// identical body is a no-op that returns the existing id.
func (st *scriptLibStore) save(ctx context.Context, e *scriptEntry) (id string, created bool, err error) {
	e.SHA256 = shaHex(e.Code)
	now := time.Now().UTC().Format(time.RFC3339)
	st.mu.Lock()
	defer st.mu.Unlock()
	// Dedup by content.
	var existing string
	if err := st.db.QueryRowContext(ctx, `SELECT id FROM scripts WHERE sha256=?`, e.SHA256).Scan(&existing); err == nil {
		return existing, false, nil
	}
	base := scriptID(e.Name)
	if base == "" {
		base = "script_" + e.SHA256[:8]
	}
	// If base id is taken (by a builtin or an earlier version), suffix with a version.
	id = base
	ver := 1
	for {
		var n int
		if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM scripts WHERE id=?`, id).Scan(&n); err != nil {
			return "", false, err
		}
		if n == 0 {
			break
		}
		ver++
		id = fmt.Sprintf("%s_v%d", base, ver)
	}
	_, err = st.db.ExecContext(ctx, `
INSERT INTO scripts(id,name,lang,tags,purpose,params,risk,output,code,sha256,origin,based_on,version,uses,successes,created_by,created_at,updated_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,?,?,?)`,
		id, e.Name, orDefault(e.Lang, "python"), strings.ToLower(e.Tags), e.Purpose, e.Params,
		orDefault(e.Risk, "medium"), orDefault(e.Output, "jsonl"), e.Code, e.SHA256,
		orDefault(e.Origin, "agent"), e.BasedOn, ver, e.CreatedBy, now, now)
	if err != nil {
		return "", false, err
	}
	return id, true, nil
}

func (st *scriptLibStore) markUsed(ctx context.Context, id string, success bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if success {
		_, _ = st.db.ExecContext(ctx, `UPDATE scripts SET uses=uses+1, successes=successes+1 WHERE id=?`, id)
	} else {
		_, _ = st.db.ExecContext(ctx, `UPDATE scripts SET uses=uses+1 WHERE id=?`, id)
	}
}

func (st *scriptLibStore) list(ctx context.Context, limit int) ([]*scriptEntry, error) {
	rows, err := st.db.QueryContext(ctx,
		`SELECT `+scriptCols+` FROM scripts ORDER BY (origin='builtin') DESC, name ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*scriptEntry
	for rows.Next() {
		e, err := scanScript(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- guardrails on save ----

// reHardcodedTarget flags a concrete target/credential baked into the body instead
// of being parameterised: a literal http(s):// host, an RFC1918 address, or an
// obvious secret assignment. These make a script non-reusable and leak scope.
var (
	reLiteralURL  = regexp.MustCompile(`(?i)https?://(?:[a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`)
	reLiteralCred = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)\s*=\s*["'][^"']{6,}["']`)
	// Allow-listed hosts are infrastructure/placeholders, not the engagement target:
	// example domains, loopback, cloud metadata, and well-known public services a
	// recon script legitimately talks to (CT logs, cloud storage endpoints).
	rePlaceholder = regexp.MustCompile(`(?i)(example\.(com|org|net)|TARGET|HOST|localhost|127\.0\.0\.1|169\.254\.169\.254|metadata\.google|100\.100\.100\.200|your-|<[a-z]+>|crt\.sh|s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|\.s3\.amazonaws\.com)`)
)

const scriptMaxBytes = 64 * 1024

func lintScriptBody(code string) []string {
	var warns []string
	for _, m := range reLiteralURL.FindAllString(code, -1) {
		// allow well-known non-target hosts (metadata, examples, placeholders)
		if rePlaceholder.MatchString(m) {
			continue
		}
		warns = append(warns, "hardcoded URL/host: "+m+" — parameterise via env/argv")
	}
	if reLiteralCred.FindString(code) != "" && !rePlaceholder.MatchString(reLiteralCred.FindString(code)) {
		warns = append(warns, "hardcoded credential assignment — read from env/argv instead")
	}
	return warns
}

// syntaxCheck runs py_compile (python) or bash -n (bash) on the body in a temp file.
// Returns a non-empty error string on failure; empty when ok or unavailable.
func (st *scriptLibStore) syntaxCheck(lang, code string) string {
	lang = strings.ToLower(lang)
	tmp, err := os.CreateTemp("", "scriptlib-*."+map[string]string{"python": "py", "bash": "sh"}[lang])
	if err != nil {
		return ""
	}
	defer os.Remove(tmp.Name())
	_, _ = tmp.WriteString(code)
	_ = tmp.Close()
	var argv []string
	switch lang {
	case "python":
		if st.py == "" {
			return ""
		}
		argv = []string{st.py, "-m", "py_compile", tmp.Name()}
	case "bash":
		if _, err := exec.LookPath("bash"); err != nil {
			return ""
		}
		argv = []string{"bash", "-n", tmp.Name()}
	default:
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out))
	}
	return ""
}

// ---- tools ----

func (s *Server) scriptLibTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolScriptSearch(),
		s.toolScriptGet(),
		s.toolScriptSave(),
		s.toolScriptList(),
	}
}

var scriptLibToolKeys = []string{"script_search", "script_get", "script_save", "script_list"}

func scriptMeta(e *scriptEntry) map[string]any {
	return map[string]any{
		"id": e.ID, "name": e.Name, "lang": e.Lang, "tags": e.Tags, "risk": e.Risk,
		"output": e.Output, "purpose": e.Purpose, "params": e.Params, "origin": e.Origin,
		"based_on": e.BasedOn, "version": e.Version, "uses": e.Uses, "successes": e.Successes,
	}
}

func (s *Server) toolScriptSearch() actool.CoreTool {
	return roTool("script_search",
		"在脚本复用库里按 tag/关键词找可直接复用的打靶脚本(目录枚举、JS 端点/密钥提取、注入/SSRF 探针、"+
			"子域、端口、JWT、哈希识别、云桶、SMB/LDAP、WP、API schema 等)。写脚本前先搜这里:命中就改参数跑,"+
			"不用现写。只返回元数据(name/tags/purpose/params/risk),拿到 id 后用 script_get 取全文。",
		objSchema(map[string]any{
			"query": strParam("关键词(可空),匹配 name/tags/purpose/params"),
			"tag":   strParam("按标签过滤(可空),逗号或空格分隔,如 'web,fuzz'"),
			"lang":  strParam("语言过滤(可空):python 或 bash"),
			"limit": map[string]any{"type": "integer", "description": "返回条数上限(默认 20,最大 50)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query, Tag, Lang string
				Limit            int
			}
			_ = json.Unmarshal(in, &a)
			lib, err := s.scriptLib()
			if err != nil {
				return actool.Errorf("脚本库不可用: " + err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 || limit > 50 {
				limit = 20
			}
			rows, err := lib.search(ctx, a.Query, a.Tag, a.Lang, limit)
			if err != nil {
				return actool.Errorf("检索失败: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(rows))
			for _, e := range rows {
				out = append(out, scriptMeta(e))
			}
			b, _ := json.Marshal(map[string]any{"count": len(out), "scripts": out})
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolScriptGet() actool.CoreTool {
	return roTool("script_get",
		"按 id 或 name 取脚本全文与用法。拿到后在 sandbox 里按 params 说明设置环境变量/命令行参数运行;"+
			"参数化的脚本不要改写死目标。跑通后若做了有用改动,用 script_save 存回去(带 based_on)。",
		objSchema(map[string]any{
			"id": strParam("脚本 id 或 name(必填)"),
		}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id 必填"), nil
			}
			lib, err := s.scriptLib()
			if err != nil {
				return actool.Errorf("脚本库不可用: " + err.Error()), nil
			}
			e, err := lib.get(ctx, a.ID)
			if err != nil {
				return actool.Errorf("读取失败: " + err.Error()), nil
			}
			if e == nil {
				return actool.Text(`{"found":false}`), nil
			}
			lib.markUsed(ctx, e.ID, false) // retrieval counts as a use; success is marked by script_save
			meta := scriptMeta(e)
			meta["found"] = true
			meta["code"] = e.Code
			b, _ := json.Marshal(meta)
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolScriptSave() actool.CoreTool {
	return evoTool("script_save",
		"把一个跑通的打靶脚本存入复用库,供后续任务检索复用(脚本层面的沉淀/进化)。规则:\n"+
			"- 参数走环境变量/命令行,不要写死目标 URL/IP/凭据(保存时会 lint 拦截)。\n"+
			"- 保存前做语法检查(python: py_compile / bash: bash -n),不过不保存。\n"+
			"- 内置脚本只读;基于内置或别的脚本改的,填 based_on=原 id,会存成新条目(fork)。\n"+
			"- 同内容(sha256)已存在则不重复建,返回已有 id。执行仍在 sandbox,本工具只入库不运行。",
		objSchema(map[string]any{
			"name":     strParam("脚本名(必填),小写+下划线,如 dir_backup_fuzz"),
			"code":     strParam("完整可运行脚本(必填),含 @tags/@purpose/@params 元数据头更好"),
			"lang":     strParam("python 或 bash(默认 python)"),
			"tags":     strParam("标签,逗号分隔(如 web,fuzz,sqli)"),
			"purpose":  strParam("一句话用途"),
			"params":   strParam("参数说明(env/argv),便于复用时直接设置"),
			"risk":     strParam("风险等级 low|medium|high(默认 medium)"),
			"output":   strParam("输出格式(默认 jsonl)"),
			"based_on": strParam("若基于已有脚本改写,填原 id(血缘)"),
		}, "name", "code"),
		false,
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var e scriptEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			e.Name = strings.TrimSpace(e.Name)
			if e.Name == "" || strings.TrimSpace(e.Code) == "" {
				return actool.Errorf("name 与 code 必填"), nil
			}
			if len(e.Code) > scriptMaxBytes {
				return actool.Errorf(fmt.Sprintf("脚本过大(>%dKB)", scriptMaxBytes/1024)), nil
			}
			e.Lang = orDefault(strings.ToLower(e.Lang), "python")
			if e.Lang != "python" && e.Lang != "bash" {
				return actool.Errorf("lang 仅支持 python 或 bash"), nil
			}
			lib, err := s.scriptLib()
			if err != nil {
				return actool.Errorf("脚本库不可用: " + err.Error()), nil
			}
			// Builtins are read-only: refuse to overwrite one by name; require a fork.
			if existing, _ := lib.get(ctx, e.Name); existing != nil && existing.Origin == "builtin" {
				if e.BasedOn == "" {
					e.BasedOn = existing.ID
				}
				if shaHex(e.Code) != existing.SHA256 {
					e.Name = e.Name + "_fork"
				}
			}
			// Metadata header fallback: harvest @tags/@purpose if the caller left fields blank.
			meta := parseMetaHeader(e.Code)
			e.Tags = orDefault(strings.ToLower(e.Tags), strings.ToLower(meta["tags"]))
			e.Purpose = orDefault(e.Purpose, meta["purpose"])
			e.Params = orDefault(e.Params, meta["params"])
			e.Risk = orDefault(e.Risk, orDefault(meta["risk"], "medium"))
			e.Output = orDefault(e.Output, orDefault(meta["output"], "jsonl"))
			// Syntax check.
			if msg := lib.syntaxCheck(e.Lang, e.Code); msg != "" {
				return actool.Errorf("语法检查未通过,未保存:\n" + msg), nil
			}
			// Lint for hardcoded target/creds.
			warns := lintScriptBody(e.Code)
			if len(warns) > 0 {
				return actool.Errorf("保存被拦截(写死目标/凭据,请参数化后重试):\n- " + strings.Join(warns, "\n- ")), nil
			}
			e.Origin = "agent"
			e.CreatedBy = callerOf(tc)
			id, created, err := lib.save(ctx, &e)
			if err != nil {
				return actool.Errorf("保存失败: " + err.Error()), nil
			}
			if e.BasedOn != "" {
				lib.markUsed(ctx, e.BasedOn, true) // the parent script produced a working result
			}
			s.auditEvolution(callerOf(tc), "script_save",
				fmt.Sprintf("id=%s name=%s lang=%s based_on=%s created=%v", id, e.Name, e.Lang, e.BasedOn, created), 1)
			verb := "已更新(内容相同,复用已有)"
			if created {
				verb = "已入库"
			}
			b, _ := json.Marshal(map[string]any{"id": id, "created": created, "message": verb})
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolScriptList() actool.CoreTool {
	return roTool("script_list",
		"列出脚本复用库的全部条目(元数据),用于总览有哪些可复用脚本。细节/全文用 script_get。",
		objSchema(map[string]any{
			"limit": map[string]any{"type": "integer", "description": "条数上限(默认 100,最大 300)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Limit int }
			_ = json.Unmarshal(in, &a)
			lib, err := s.scriptLib()
			if err != nil {
				return actool.Errorf("脚本库不可用: " + err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 || limit > 300 {
				limit = 100
			}
			rows, err := lib.list(ctx, limit)
			if err != nil {
				return actool.Errorf("列举失败: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(rows))
			for _, e := range rows {
				out = append(out, scriptMeta(e))
			}
			b, _ := json.Marshal(map[string]any{"count": len(out), "scripts": out})
			return actool.Text(string(b)), nil
		})
}
