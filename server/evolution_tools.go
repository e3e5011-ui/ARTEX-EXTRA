package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 自我进化工具:给核心 agent 平台数据库的受控读写 + prompt 版本发布 + skill
// 可见性调整。配合 create_skill/update_skill_file/create_custom_tool,agent 能把
// 任务中验证过的打法沉淀为跨任务持久的 skill/工具/prompt/配置(见 skills/self-evolution)。
//
// 边界(工具层强制,不靠模型自觉):
//   - db_query 只读事务 + 单语句 + 屏蔽含密钥的表与 pg_* 函数(连接账号是超级用户,
//     SELECT pg_read_file 这类必须挡在工具层)。
//   - db_write 只允许进化相关表的 INSERT/UPDATE/DELETE,UPDATE/DELETE 必须带 WHERE,
//     单次影响行数有上限;settings(含鉴权哈希)、llm_profiles(含 API key)、
//     intercept_rules(安全拦截)不在白名单内。
//   - 所有写操作落 evolution_audit 表,可回看、可追责。

// evolutionAgents 是拿到进化工具集的核心 agent。
var evolutionAgents = []string{"auto", "mainagent", "planner", "worker", "pentest"}

// evolutionToolKeys 是本文件新增的工具 key。
var evolutionToolKeys = []string{"db_query", "db_write", "update_agent_prompt", "set_skill_visibility"}

// platformToolBindings 返回平台工具的默认绑定(seed 首插入 + 一次性迁移共用)。
func platformToolBindings(name string) []string {
	switch name {
	case "create_skill", "update_skill_file", "create_custom_tool", "update_custom_tool",
		"db_query", "db_write", "update_agent_prompt", "set_skill_visibility":
		return evolutionAgents
	case "create_mcp", "update_mcp":
		// MCP stdio 在宿主进程拉起,权限面更大,只给编排层。
		return []string{"auto", "mainagent"}
	default: // delete_assets_by_host 等
		return []string{"auto"}
	}
}

func (s *Server) evolutionTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolDBQuery(),
		s.toolDBWrite(),
		s.toolUpdateAgentPrompt(),
		s.toolSetSkillVisibility(),
	}
}

// evoTool 像 wrTool,但把 ToolContext 传给 handler 以便审计记录调用方。
func evoTool(name, desc string, schema map[string]any, readOnly bool,
	run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	spec := actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	}
	if readOnly {
		spec.ReadOnly = func(json.RawMessage) bool { return true }
		spec.Concurrent = func(json.RawMessage) bool { return true }
	}
	return actool.Build(spec)
}

func callerOf(tc *actool.ToolContext) string {
	if tc != nil && strings.TrimSpace(tc.AgentID) != "" {
		return tc.AgentID
	}
	return "unknown"
}

// auditEvolution 把一次进化写操作记入 evolution_audit(尽力而为,失败只记日志,
// 不阻断操作本身——操作已经生效,审计失败不该让模型以为没生效而重试)。
func (s *Server) auditEvolution(caller, tool, detail string, rows int64) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if len(detail) > 8000 {
		detail = detail[:8000] + "…(truncated)"
	}
	if _, err := s.m.pg.Exec(
		`INSERT INTO evolution_audit(caller, tool, detail, rows_affected) VALUES ($1,$2,$3,$4)`,
		caller, tool, detail, rows); err != nil {
		log.Printf("[evolution] 审计写入失败 tool=%s: %v", tool, err)
	}
}

// ---- SQL 守卫(纯函数,单测覆盖) ----

// dbWriteTables 是 db_write 允许写的进化相关表。
var dbWriteTables = map[string]bool{
	"agents": true, "agent_prompts": true, "agent_prompt_vars": true,
	"agent_skill_visibility": true, "agent_visibility": true,
	"tools": true, "task_templates": true, "agent_triggers": true,
}

// dbBannedTables 含密钥/鉴权/原始流量,db_query 与 db_write 都不许碰
// (含子查询引用)。
var dbBannedTables = []string{
	"llm_profiles", "task_llm_profiles", "api_tokens", "api_token_tasks",
	"settings", "mcp_servers", "notification_channels", "llm_records",
	"intercept_rules", "task_intercept_rules", "asset_intercept_rules",
	"traffic_evidence_snapshots", "server_logs",
}

var (
	reSQLWord     = regexp.MustCompile(`[a-z_][a-z0-9_]*`)
	reWriteTarget = regexp.MustCompile(`^(?:insert\s+into|update|delete\s+from)\s+(?:public\.)?([a-z_][a-z0-9_]*)`)
)

// normalizeSQL 做单语句/注释层面的统一检查,返回去掉尾部分号的语句。
func normalizeSQL(raw string) (string, error) {
	sqlText := strings.TrimSpace(raw)
	if sqlText == "" {
		return "", fmt.Errorf("sql 不能为空")
	}
	if strings.Contains(sqlText, "--") || strings.Contains(sqlText, "/*") {
		return "", fmt.Errorf("不允许 SQL 注释")
	}
	sqlText = strings.TrimSuffix(sqlText, ";")
	if strings.Contains(sqlText, ";") {
		return "", fmt.Errorf("只允许单条语句")
	}
	return strings.TrimSpace(sqlText), nil
}

// checkBannedRefs 检查语句是否引用了屏蔽表或危险函数/关键字。
// 在小写化、去掉字符串字面量后的文本上按词匹配,避免字面量里的词误伤,
// 也避免用引号标识符绕过(双引号标识符同样会被词匹配命中)。
func checkBannedRefs(sqlText string) error {
	lower := strings.ToLower(sqlText)
	// 去掉单引号字符串字面量('' 转义)再匹配。
	var b strings.Builder
	inStr := false
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if inStr {
			if c == '\'' {
				if i+1 < len(lower) && lower[i+1] == '\'' {
					i++
					continue
				}
				inStr = false
			}
			continue
		}
		if c == '\'' {
			inStr = true
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	clean := b.String()
	words := map[string]bool{}
	for _, w := range reSQLWord.FindAllString(clean, -1) {
		words[w] = true
		if strings.HasPrefix(w, "pg_") || strings.HasPrefix(w, "lo_") {
			return fmt.Errorf("不允许引用 %s", w)
		}
	}
	for _, t := range dbBannedTables {
		if words[t] {
			return fmt.Errorf("表 %s 不在可访问范围(含密钥/鉴权/原始数据)", t)
		}
	}
	for _, kw := range []string{"copy", "dblink", "grant", "revoke", "alter", "drop", "truncate", "create", "vacuum", "reindex", "cluster", "listen", "notify", "do", "call"} {
		if words[kw] {
			return fmt.Errorf("不允许关键字 %s", kw)
		}
	}
	return nil
}

func validateDBQuery(raw string) (string, error) {
	sqlText, err := normalizeSQL(raw)
	if err != nil {
		return "", err
	}
	lower := strings.ToLower(sqlText)
	if !strings.HasPrefix(lower, "select ") && !strings.HasPrefix(lower, "select\n") &&
		!strings.HasPrefix(lower, "with ") && lower != "select" {
		return "", fmt.Errorf("db_query 只允许 SELECT")
	}
	if err := checkBannedRefs(sqlText); err != nil {
		return "", err
	}
	return sqlText, nil
}

func validateDBWrite(raw string) (string, string, error) {
	sqlText, err := normalizeSQL(raw)
	if err != nil {
		return "", "", err
	}
	lower := strings.ToLower(sqlText)
	m := reWriteTarget.FindStringSubmatch(lower)
	if m == nil {
		return "", "", fmt.Errorf("db_write 只允许 INSERT INTO / UPDATE / DELETE FROM 单表语句")
	}
	table := m[1]
	if !dbWriteTables[table] {
		return "", "", fmt.Errorf("表 %s 不在可写范围;可写表: agents, agent_prompts, agent_prompt_vars, agent_skill_visibility, agent_visibility, tools, task_templates, agent_triggers", table)
	}
	if (strings.HasPrefix(lower, "update ") || strings.HasPrefix(lower, "delete ")) &&
		!regexp.MustCompile(`\bwhere\b`).MatchString(lower) {
		return "", "", fmt.Errorf("UPDATE/DELETE 必须带 WHERE")
	}
	if err := checkBannedRefs(sqlText); err != nil {
		return "", "", err
	}
	return sqlText, table, nil
}

// ---- db_query ----

func (s *Server) toolDBQuery() actool.CoreTool {
	return evoTool("db_query",
		"只读查询平台数据库(PostgreSQL 单条 SELECT)。用于进化前查现状:agent 当前 prompt、工具绑定、skill 可见性、资产/发现统计等。"+
			"含密钥的表(llm_profiles/settings/api_tokens 等)被屏蔽;结果最多 200 行、单格截断 2000 字符。"+
			"常用:SELECT a.key,p.version,p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key='worker';"+
			"SELECT key,agents,enabled FROM tools;SELECT * FROM evolution_audit ORDER BY id DESC LIMIT 20。",
		objSchema(map[string]any{
			"sql": strParam("单条 SELECT 语句"),
		}, "sql"),
		true,
		func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SQL string `json:"sql"`
			}
			_ = json.Unmarshal(in, &a)
			q, err := validateDBQuery(a.SQL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库未初始化"), nil
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			tx, err := s.m.pg.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout = '8s'`); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rows, err := tx.QueryContext(ctx, "SELECT * FROM ("+q+") AS _evo LIMIT 201")
			if err != nil {
				return actool.Errorf("查询失败: " + err.Error()), nil
			}
			defer rows.Close()
			cols, _ := rows.Columns()
			out := []map[string]any{}
			truncated := false
			for rows.Next() {
				if len(out) >= 200 {
					truncated = true
					break
				}
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				row := make(map[string]any, len(cols))
				for i, c := range cols {
					row[c] = jsonCell(vals[i])
				}
				out = append(out, row)
			}
			if err := rows.Err(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"columns": cols, "rows": out, "row_count": len(out), "truncated": truncated,
			})
		})
}

func jsonCell(v any) any {
	switch x := v.(type) {
	case nil, bool, int64, float64:
		return x
	case []byte:
		s := string(x)
		// JSONB 列以 []byte 返回;能解析就还原成结构,方便模型读 agents 数组等。
		var j any
		if json.Unmarshal(x, &j) == nil {
			return j
		}
		return truncateCell(s)
	case time.Time:
		return x.Format(time.RFC3339)
	default:
		return truncateCell(fmt.Sprint(x))
	}
}

func truncateCell(s string) string {
	if len(s) > 2000 {
		return s[:2000] + "…(truncated)"
	}
	return s
}

// ---- db_write ----

const dbWriteMaxRows = 500

func (s *Server) toolDBWrite() actool.CoreTool {
	return evoTool("db_write",
		"写平台数据库的进化相关表(单条 INSERT/UPDATE/DELETE)。可写表:agents, agent_prompts, agent_prompt_vars, "+
			"agent_skill_visibility, agent_visibility, tools, task_templates, agent_triggers。"+
			"UPDATE/DELETE 必须带 WHERE;单次影响超过 500 行会回滚。settings/llm_profiles/intercept_rules 等不在可写范围。"+
			"改 prompt 请优先用 update_agent_prompt(走版本管理);改 skill 可见性优先用 set_skill_visibility。"+
			"写前先用 db_query 查现状,写后复查。所有写操作记入 evolution_audit。",
		objSchema(map[string]any{
			"sql":    strParam("单条 INSERT/UPDATE/DELETE 语句"),
			"reason": strParam("为什么改(一句话,记入审计)"),
		}, "sql", "reason"),
		false,
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SQL    string `json:"sql"`
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Reason) == "" {
				return actool.Errorf("reason 必填(记入审计)"), nil
			}
			q, table, err := validateDBWrite(a.SQL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库未初始化"), nil
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			tx, err := s.m.pg.BeginTx(ctx, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout = '10s'`); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := tx.ExecContext(ctx, q)
			if err != nil {
				return actool.Errorf("写入失败: " + err.Error()), nil
			}
			n, _ := res.RowsAffected()
			if n > dbWriteMaxRows {
				return actool.Errorf(fmt.Sprintf("影响 %d 行超过上限 %d,已回滚;请缩小 WHERE 范围", n, dbWriteMaxRows)), nil
			}
			if err := tx.Commit(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditEvolution(callerOf(tc), "db_write", table+": "+a.Reason+" | "+q, n)
			return jsonResult(map[string]any{"table": table, "rows_affected": n})
		})
}

// ---- update_agent_prompt ----

func (s *Server) toolUpdateAgentPrompt() actool.CoreTool {
	return evoTool("update_agent_prompt",
		"给某个 agent 发布 prompt 新版本(版本管理,旧版保留可回滚,下个新会话生效)。"+
			"发布前必须先用 db_query 读当前版本全文,在原文基础上小步修改,不要整篇重写丢掉历次调优。"+
			"note 必填:改了什么、为什么(依据哪次任务的什么证据)。",
		objSchema(map[string]any{
			"agent_key": strParam("agent key,如 worker/planner/mainagent/pentest/auto"),
			"template":  strParam("prompt 全文(修改后的完整版本,不是增量)"),
			"note":      strParam("变更说明:改了什么、为什么"),
		}, "agent_key", "template", "note"),
		false,
		func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				AgentKey string `json:"agent_key"`
				Template string `json:"template"`
				Note     string `json:"note"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Template) == "" {
				return actool.Errorf("template 不能为空"), nil
			}
			if len(a.Template) > 200000 {
				return actool.Errorf("template 过长(>200KB)"), nil
			}
			if strings.TrimSpace(a.Note) == "" {
				return actool.Errorf("note 必填"), nil
			}
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库未初始化"), nil
			}
			agent, err := s.m.pg.GetAgentByKey(strings.TrimSpace(a.AgentKey))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if agent == nil {
				return actool.Errorf("agent 不存在: " + a.AgentKey), nil
			}
			ver, err := s.m.pg.SavePrompt(agent.ID, a.Template, a.Note, "self-evolution:"+callerOf(tc))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditEvolution(callerOf(tc), "update_agent_prompt",
				fmt.Sprintf("%s → v%d: %s", agent.Key, ver, a.Note), 1)
			return jsonResult(map[string]any{
				"agent_key": agent.Key, "version": ver,
				"note": "新版本已发布,下个新会话生效;旧版保留可回滚",
			})
		})
}

// ---- set_skill_visibility ----

func (s *Server) toolSetSkillVisibility() actool.CoreTool {
	return evoTool("set_skill_visibility",
		"调整某个 skill 对某个 agent 的可见性。新建 skill 后必须用它开给要用的 agent,否则没人看得到。"+
			"skill 必须已存在于 skills 目录。",
		objSchema(map[string]any{
			"agent_key":  strParam("agent key,如 worker/planner/mainagent/pentest/auto"),
			"skill_name": strParam("skill 目录名"),
			"visible":    map[string]any{"type": "boolean", "description": "true=可见,false=不可见"},
		}, "agent_key", "skill_name", "visible"),
		false,
		func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				AgentKey  string `json:"agent_key"`
				SkillName string `json:"skill_name"`
				Visible   *bool  `json:"visible"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Visible == nil {
				return actool.Errorf("visible 必填"), nil
			}
			if !validSkillName(a.SkillName) {
				return actool.Errorf("skill 名不合法"), nil
			}
			if _, err := os.Stat(filepath.Join(s.skillDir, a.SkillName, "SKILL.md")); err != nil {
				return actool.Errorf("skill 不存在或缺 SKILL.md: " + a.SkillName), nil
			}
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库未初始化"), nil
			}
			agent, err := s.m.pg.GetAgentByKey(strings.TrimSpace(a.AgentKey))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if agent == nil {
				return actool.Errorf("agent 不存在: " + a.AgentKey), nil
			}
			if err := s.m.pg.ToggleSkillVisibility(agent.ID, a.SkillName, *a.Visible); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			s.auditEvolution(callerOf(tc), "set_skill_visibility",
				fmt.Sprintf("%s skill=%s visible=%v", agent.Key, a.SkillName, *a.Visible), 1)
			return jsonResult(map[string]any{
				"agent_key": agent.Key, "skill_name": a.SkillName, "visible": *a.Visible,
			})
		})
}

// seedEvolutionBindings 一次性迁移:把进化工具集补绑到核心 agent(老库的平台
// 工具行只绑了 auto)。flag 守卫,用户之后手动解绑不会被重启刷回。
func (s *Server) seedEvolutionBindings() {
	const flag = "evolution_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := []string{"create_skill", "update_skill_file", "create_custom_tool", "update_custom_tool"}
	keys = append(keys, evolutionToolKeys...)
	for _, agentKey := range evolutionAgents {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, keys); err != nil {
			log.Printf("[evolution] %s 绑定失败: %v", agentKey, err)
			return
		}
	}
	if err := s.m.pg.AddAgentToToolBinding("mainagent", []string{"create_mcp", "update_mcp"}); err != nil {
		log.Printf("[evolution] mainagent MCP 绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[evolution] 进化工具集已绑定核心 agent")
}
