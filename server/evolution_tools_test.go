package server

import "testing"

func TestValidateDBQuery(t *testing.T) {
	ok := []string{
		"SELECT key, agents FROM tools",
		"select a.key, p.version from agents a join agent_prompts p on p.id=a.current_prompt_id where a.key='worker'",
		"WITH x AS (SELECT 1 AS n) SELECT * FROM x",
		"SELECT * FROM evolution_audit ORDER BY id DESC LIMIT 20;",
		"SELECT count(*) FROM assets WHERE host LIKE '%settings%'", // 字面量里的词不误伤
		"SELECT column_name FROM information_schema.columns WHERE table_name='tools'",
	}
	for _, q := range ok {
		if _, err := validateDBQuery(q); err != nil {
			t.Errorf("应放行 %q: %v", q, err)
		}
	}
	bad := []string{
		"DELETE FROM tools WHERE key='x'",
		"SELECT * FROM llm_profiles",
		"SELECT value FROM settings WHERE key='auth.password_hash'",
		"SELECT * FROM tools JOIN settings ON true",
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT * FROM pg_catalog.pg_tables",
		"SELECT 1; DROP TABLE tools",
		"SELECT * FROM tools -- comment",
		"UPDATE tools SET enabled=false WHERE key='x'",
		"COPY tools TO '/tmp/x'",
		"SELECT * FROM \"settings\"",
		"",
	}
	for _, q := range bad {
		if _, err := validateDBQuery(q); err == nil {
			t.Errorf("应拒绝 %q", q)
		}
	}
}

func TestValidateDBWrite(t *testing.T) {
	ok := map[string]string{
		"UPDATE tools SET agents='[\"worker\"]'::jsonb WHERE key='create_skill'":                                    "tools",
		"INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES (1,'x',true)":                       "agent_skill_visibility",
		"DELETE FROM agent_visibility WHERE agent_id=1 AND resource_kind='mcp'":                                     "agent_visibility",
		"update public.agents set max_turns=100 where key='worker'":                                                 "agents",
		"INSERT INTO agent_prompts(agent_id,version,template_text) SELECT id,99,'x' FROM agents WHERE key='worker'": "agent_prompts",
	}
	for q, wantTable := range ok {
		_, table, err := validateDBWrite(q)
		if err != nil {
			t.Errorf("应放行 %q: %v", q, err)
		} else if table != wantTable {
			t.Errorf("%q 表=%s want %s", q, table, wantTable)
		}
	}
	bad := []string{
		"UPDATE tools SET enabled=false", // 无 WHERE
		"DELETE FROM tools",              // 无 WHERE
		"UPDATE settings SET value='x' WHERE key='auth.password_hash'",
		"UPDATE llm_profiles SET api_key='x' WHERE id=1",
		"DELETE FROM intercept_rules WHERE id=1",
		"INSERT INTO assets(host) VALUES ('x')", // 不在白名单
		"UPDATE tools SET enabled=false WHERE key IN (SELECT key FROM settings)",
		"DROP TABLE tools",
		"UPDATE tools SET enabled=false WHERE key='x'; DELETE FROM agents WHERE id=1",
		"INSERT INTO tools(key) VALUES ('x') RETURNING pg_sleep(1)",
		"WITH x AS (DELETE FROM tools WHERE key='a' RETURNING *) SELECT * FROM x",
	}
	for _, q := range bad {
		if _, _, err := validateDBWrite(q); err == nil {
			t.Errorf("应拒绝 %q", q)
		}
	}
}

func TestPlatformToolBindings(t *testing.T) {
	for _, k := range []string{"create_skill", "db_write", "update_agent_prompt", "set_skill_visibility"} {
		got := platformToolBindings(k)
		if len(got) != len(evolutionAgents) {
			t.Errorf("%s 绑定=%v want %v", k, got, evolutionAgents)
		}
	}
	if got := platformToolBindings("create_mcp"); len(got) != 2 {
		t.Errorf("create_mcp 绑定=%v want auto+mainagent", got)
	}
	if got := platformToolBindings("delete_assets_by_host"); len(got) != 1 || got[0] != "auto" {
		t.Errorf("delete_assets_by_host 绑定=%v want [auto]", got)
	}
}
